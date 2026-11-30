"""OSV.dev collector (https://google.github.io/osv.dev/api/, schema https://ossf.github.io/osv-schema/).

``POST /v1/querybatch`` returns only ``id`` + ``modified`` per vulnerability; details come from
``GET /v1/vulns/{id}``. Range evaluation is not done here: ranges are stored verbatim for the matcher.
CVSS v4 vectors are kept as the vector but not scored locally.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import quote

from vulnix.core.config import Settings
from vulnix.core.errors import IntelError, VulnixError
from vulnix.intelligence.cvss import cvss3_base_score, severity_from_score
from vulnix.intelligence.http import IntelHttpClient
from vulnix.intelligence.records import AdvisoryRecord, AffectedPackage
from vulnix.intelligence.store import is_cve_id

BASE = "https://api.osv.dev/v1"
MAX_BATCH = 1000
MAX_PAGES_PER_QUERY = 20
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$")
_SEVERITY = {"LOW": "LOW", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "HIGH": "HIGH", "CRITICAL": "CRITICAL"}


def _s(value: Any) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _strings(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str) and v] if isinstance(value, list) else []


def _affected(entry: Any) -> AffectedPackage | None:
    package = entry.get("package") if isinstance(entry, dict) else None
    if not isinstance(package, dict):
        return None
    name, ecosystem = _s(package.get("name")), _s(package.get("ecosystem"))
    if not name or not ecosystem:
        return None
    ranges = [r for r in entry.get("ranges") or [] if isinstance(r, dict)]
    fixed: list[str] = []
    for rng in ranges:
        for event in rng.get("events") or []:
            value = event.get("fixed") if isinstance(event, dict) else None
            if isinstance(value, str) and value and value not in fixed:
                fixed.append(value)
    return AffectedPackage(ecosystem=ecosystem.split(":")[0], package=name, ranges=ranges,
                           versions=_strings(entry.get("versions")), fixed=fixed)


def parse_vuln(data: dict[str, Any]) -> AdvisoryRecord:
    """Map one OSV record to an AdvisoryRecord (source ``osv``)."""
    if not isinstance(data, dict) or not _s(data.get("id")):
        raise IntelError("OSV record without an id")
    advisory_id = data["id"].strip()
    aliases = _strings(data.get("aliases"))
    cve_ids: list[str] = []
    for candidate in [advisory_id, *aliases]:
        if is_cve_id(candidate) and candidate.upper() not in cve_ids:
            cve_ids.append(candidate.upper())

    severities = [s for s in data.get("severity") or [] if isinstance(s, dict) and _s(s.get("score"))]
    chosen = next((s for s in severities if s.get("type") == "CVSS_V3"), severities[0] if severities else None)
    vector = chosen["score"].strip() if chosen else None
    score = cvss3_base_score(vector) if vector else None

    specific = data.get("database_specific") if isinstance(data.get("database_specific"), dict) else {}
    stated = _s(specific.get("severity"))
    severity = _SEVERITY.get(stated.upper()) if stated else None
    if severity is None and score:
        severity = severity_from_score(score)

    references: list[str] = []
    for ref in data.get("references") or []:
        url = _s(ref.get("url")) if isinstance(ref, dict) else None
        if url and url not in references:
            references.append(url)

    return AdvisoryRecord(
        advisory_id=advisory_id, source="osv", summary=_s(data.get("summary")), details=_s(data.get("details")),
        severity=severity, cvss_score=score, cvss_vector=vector, published=_s(data.get("published")),
        modified=_s(data.get("modified")), withdrawn=_s(data.get("withdrawn")), aliases=aliases, cve_ids=cve_ids,
        cwes=[c for c in _strings(specific.get("cwe_ids")) if c.startswith("CWE-")], references=references,
        affected=[a for a in (_affected(e) for e in data.get("affected") or []) if a is not None],
    )


def parse_batch(payload: Any, expected: int) -> list[tuple[list[tuple[str, str | None]], str | None]]:
    """Per query: ([(id, modified)], next_page_token). The result list must align with the queries sent."""
    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list) or len(results) != expected:
        raise IntelError("OSV querybatch response does not match the queries sent")
    out: list[tuple[list[tuple[str, str | None]], str | None]] = []
    for result in results:
        result = result if isinstance(result, dict) else {}
        vulns = [(v["id"], _s(v.get("modified"))) for v in result.get("vulns") or []
                 if isinstance(v, dict) and _s(v.get("id"))]
        out.append((vulns, _s(result.get("next_page_token"))))
    return out


class OsvCollector:
    def __init__(self, client: IntelHttpClient, settings: Settings) -> None:
        self.client = client
        self.concurrency = max(1, settings.concurrency)

    async def query_batch(self, packages: list[tuple[str, str, str]]) -> list[list[tuple[str, str | None]]]:
        """For each (ecosystem, name, version): the (id, modified) pairs of the vulnerabilities affecting it.

        ``version == ""`` returns all vulnerabilities known for the package, whatever the version.
        """
        found: list[list[tuple[str, str | None]]] = [[] for _ in packages]
        for offset in range(0, len(packages), MAX_BATCH):
            chunk = packages[offset:offset + MAX_BATCH]
            pending: list[tuple[int, dict[str, Any]]] = [
                # An empty version asks OSV for every vulnerability of the package (used for range-only declarations).
                (offset + i, {"package": {"name": name, "ecosystem": eco}, **({"version": version} if version else {})})
                for i, (eco, name, version) in enumerate(chunk)
            ]
            for _ in range(MAX_PAGES_PER_QUERY):
                resp = await self.client.post_json(f"{BASE}/querybatch", {"queries": [q for _, q in pending]})
                parsed = parse_batch(resp.json(), len(pending))
                following: list[tuple[int, dict[str, Any]]] = []
                for (index, query), (vulns, token) in zip(pending, parsed, strict=True):
                    found[index].extend(vulns)
                    if token:
                        following.append((index, {**query, "page_token": token}))
                pending = following
                if not pending:
                    break
            else:
                raise IntelError("OSV querybatch pagination did not terminate")
        return found

    async def fetch_vuln(self, vuln_id: str) -> AdvisoryRecord:
        if not _ID_RE.match(vuln_id):
            raise IntelError("refusing to request a malformed OSV id")
        resp = await self.client.get(f"{BASE}/vulns/{quote(vuln_id, safe='')}")
        return parse_vuln(resp.json())

    async def fetch_vulns(self, ids: list[str], *, errors: list[str] | None = None) -> list[AdvisoryRecord]:
        """Fetch full records with bounded concurrency. With ``errors`` given, failures are collected there
        (one short message per id) and the remaining records are still returned; otherwise the first raises."""
        gate = asyncio.Semaphore(self.concurrency)

        async def one(vuln_id: str) -> AdvisoryRecord | None:
            async with gate:
                try:
                    return await self.fetch_vuln(vuln_id)
                except VulnixError as exc:
                    if errors is None:
                        raise
                    errors.append(f"{vuln_id}: {exc}")
                    return None

        records = await asyncio.gather(*(one(i) for i in dict.fromkeys(ids)))
        return [r for r in records if r is not None]


__all__ = ["OsvCollector", "parse_batch", "parse_vuln"]
