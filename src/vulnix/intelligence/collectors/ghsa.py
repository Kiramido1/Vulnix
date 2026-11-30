"""GitHub Advisory Database collector, REST API ``GET /advisories``
(https://docs.github.com/en/rest/security-advisories/global-advisories).

Used sparingly (60 requests/hour unauthenticated). Version ranges arrive as text
(``vulnerable_version_range``) and are stored as ``range_text``; they are not evaluated here.
Ecosystems without an OSV counterpart in the supported set are skipped.
"""

from __future__ import annotations

import os
import re
from collections.abc import AsyncIterator
from typing import Any

from vulnix.core.config import Settings
from vulnix.core.errors import IntelError
from vulnix.intelligence.http import IntelHttpClient, IntelResponse, check_url
from vulnix.intelligence.records import AdvisoryRecord, AffectedPackage
from vulnix.intelligence.store import is_cve_id

URL = "https://api.github.com/advisories"
ECOSYSTEMS = {
    "pip": "PyPI", "npm": "npm", "composer": "Packagist", "maven": "Maven", "go": "Go", "rust": "crates.io",
    "rubygems": "RubyGems", "nuget": "NuGet",
}
_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
_LINK_NEXT = re.compile(r'<([^<>\s]+)>\s*;\s*rel="next"')


def _s(value: Any) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _cvss(data: dict[str, Any]) -> tuple[float | None, str | None]:
    severities = data.get("cvss_severities") if isinstance(data.get("cvss_severities"), dict) else {}
    for block in (severities.get("cvss_v3"), data.get("cvss")):
        if isinstance(block, dict) and _s(block.get("vector_string")):
            score = block.get("score")
            valid = isinstance(score, (int, float)) and not isinstance(score, bool) and score > 0
            return (float(score) if valid else None), block["vector_string"].strip()
    return None, None


def parse_advisory(data: dict[str, Any]) -> AdvisoryRecord:
    """Map one global advisory object to an AdvisoryRecord (source ``ghsa``)."""
    if not isinstance(data, dict) or not _s(data.get("ghsa_id")):
        raise IntelError("GitHub advisory without a ghsa_id")
    cve = _s(data.get("cve_id"))
    cve_ids = [cve.upper()] if cve and is_cve_id(cve) else []
    severity = (_s(data.get("severity")) or "").upper()
    score, vector = _cvss(data)

    affected: list[AffectedPackage] = []
    for vuln in data.get("vulnerabilities") or []:
        package = vuln.get("package") if isinstance(vuln, dict) else None
        if not isinstance(package, dict):
            continue
        ecosystem, name = ECOSYSTEMS.get(_s(package.get("ecosystem")) or ""), _s(package.get("name"))
        if not ecosystem or not name:
            continue
        patched = _s(vuln.get("first_patched_version"))
        affected.append(AffectedPackage(ecosystem=ecosystem, package=name, fixed=[patched] if patched else [],
                                        range_text=_s(vuln.get("vulnerable_version_range"))))

    cwes = [c["cwe_id"].strip() for c in data.get("cwes") or [] if isinstance(c, dict) and _s(c.get("cwe_id"))]
    return AdvisoryRecord(
        advisory_id=data["ghsa_id"].strip(), source="ghsa", summary=_s(data.get("summary")),
        details=_s(data.get("description")), severity=severity if severity in _SEVERITIES else None,
        cvss_score=score, cvss_vector=vector, published=_s(data.get("published_at")),
        modified=_s(data.get("updated_at")), withdrawn=_s(data.get("withdrawn_at")), aliases=list(cve_ids),
        cve_ids=cve_ids, cwes=cwes,
        references=[r.strip() for r in data.get("references") or [] if isinstance(r, str) and r.strip()],
        affected=affected,
    )


def parse_page(payload: Any) -> list[AdvisoryRecord]:
    if not isinstance(payload, list):
        raise IntelError("GitHub advisories response is not a list")
    records: list[AdvisoryRecord] = []
    for item in payload:
        try:
            records.append(parse_advisory(item))
        except IntelError:
            continue
    return records


def next_link(headers: dict[str, str]) -> str | None:
    """URL of the ``rel="next"`` entry of a Link header, if any."""
    match = _LINK_NEXT.search(headers.get("link", ""))
    return match.group(1) if match else None


class GhsaCollector:
    def __init__(self, client: IntelHttpClient, settings: Settings) -> None:
        self.client = client
        self._headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        token = os.environ.get(settings.intel.github_token_env, "").strip()
        if token:
            self._headers["Authorization"] = f"Bearer {token}"

    async def _get(self, url: str, params: dict[str, Any] | None = None) -> IntelResponse:
        return await self.client.get(url, params=params, headers=self._headers)

    async def fetch_updated(self, since_iso: str, max_pages: int = 5) -> AsyncIterator[list[AdvisoryRecord]]:
        """Yield pages of reviewed advisories updated since ``since_iso``, oldest update first."""
        params = {"type": "reviewed", "updated": f">={since_iso}", "per_page": 100, "sort": "updated",
                  "direction": "asc"}
        resp = await self._get(URL, params)
        for page in range(max_pages):
            yield parse_page(resp.json())
            following = next_link(resp.headers)
            if not following or page + 1 >= max_pages:
                return
            if check_url(following) != "api.github.com":
                raise IntelError("GitHub pagination link points to another host")
            resp = await self._get(following)

    async def fetch_by_cve(self, cve_id: str) -> list[AdvisoryRecord]:
        if not is_cve_id(cve_id):
            return []
        return parse_page((await self._get(URL, {"cve_id": cve_id.upper()})).json())


__all__ = ["ECOSYSTEMS", "GhsaCollector", "next_link", "parse_advisory", "parse_page"]
