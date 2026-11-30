"""NVD CVE API 2.0 collector (https://nvd.nist.gov/developers/vulnerabilities).

Pure parsing (``parse_cve`` / ``parse_response``) is separate from the network class. Only documented
parameters are used: cveId, keywordSearch, lastModStartDate + lastModEndDate (window <= 120 days),
startIndex, resultsPerPage (<= 2000). No full mirror is attempted.
"""

from __future__ import annotations

import os
import re
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

from vulnix.core.config import Settings
from vulnix.core.errors import IntelError
from vulnix.intelligence.http import IntelHttpClient
from vulnix.intelligence.records import CpeMatch, CveRecord
from vulnix.intelligence.store import is_cve_id

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
HOST = "services.nvd.nist.gov"
MAX_WINDOW = timedelta(days=120)
MAX_PAGE_SIZE = 2000
INTERVAL_NO_KEY = 6.0
INTERVAL_WITH_KEY = 0.7
_METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")  # newest first
_CPE_COMPONENT = re.compile(r"[A-Za-z0-9._+~-]{1,64}")
_CWE_PLACEHOLDERS = {"NVD-CWE-Other", "NVD-CWE-noinfo"}


def _s(value: Any) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _pick_metric(metrics: Any) -> dict[str, Any] | None:
    """Newest CVSS version available; within it the Primary entry, else the first usable one."""
    if not isinstance(metrics, dict):
        return None
    for key in _METRIC_KEYS:
        entries = [e for e in metrics.get(key) or [] if isinstance(e, dict) and isinstance(e.get("cvssData"), dict)]
        if entries:
            return next((e for e in entries if e.get("type") == "Primary"), entries[0])
    return None


def parse_cve(item: dict[str, Any]) -> CveRecord:
    """Map one NVD ``cve`` object (or its ``{"cve": {...}}`` wrapper) to a CveRecord."""
    cve = item.get("cve", item) if isinstance(item, dict) else None
    if not isinstance(cve, dict) or not isinstance(cve.get("id"), str) or not is_cve_id(cve["id"]):
        raise IntelError("NVD record without a valid CVE id")
    record = CveRecord(
        cve_id=cve["id"].upper(), published=_s(cve.get("published")), last_modified=_s(cve.get("lastModified")),
        vuln_status=_s(cve.get("vulnStatus")),
    )
    descriptions = [d for d in cve.get("descriptions") or [] if isinstance(d, dict)]
    record.description = next((_s(d.get("value")) for d in descriptions if d.get("lang") == "en"), None)

    metric = _pick_metric(cve.get("metrics"))
    if metric is not None:
        data = metric["cvssData"]
        score = data.get("baseScore")
        record.cvss_score = float(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else None
        record.cvss_vector = _s(data.get("vectorString"))
        record.cvss_version = _s(data.get("version"))
        record.cvss_source = _s(metric.get("source"))
        severity = _s(data.get("baseSeverity")) or _s(metric.get("baseSeverity"))  # v2: beside cvssData
        record.severity = severity.upper() if severity else None

    for weakness in cve.get("weaknesses") or []:
        for desc in (weakness.get("description") or []) if isinstance(weakness, dict) else []:
            value = _s(desc.get("value")) if isinstance(desc, dict) else None
            if value and value.startswith("CWE-") and value not in _CWE_PLACEHOLDERS and value not in record.cwes:
                record.cwes.append(value)

    for config in cve.get("configurations") or []:
        for node in (config.get("nodes") or []) if isinstance(config, dict) else []:
            for match in (node.get("cpeMatch") or []) if isinstance(node, dict) else []:
                criteria = _s(match.get("criteria")) if isinstance(match, dict) else None
                if not criteria or not criteria.startswith("cpe:2.3:"):
                    continue
                record.cpe_matches.append(
                    CpeMatch(
                        criteria=criteria, vulnerable=match.get("vulnerable") is not False,
                        version_start_including=_s(match.get("versionStartIncluding")),
                        version_start_excluding=_s(match.get("versionStartExcluding")),
                        version_end_including=_s(match.get("versionEndIncluding")),
                        version_end_excluding=_s(match.get("versionEndExcluding")),
                    )
                )

    for ref in cve.get("references") or []:
        url = _s(ref.get("url")) if isinstance(ref, dict) else None
        if url and url not in record.references:
            record.references.append(url)
    return record


def parse_response(payload: Any) -> tuple[int, list[CveRecord]]:
    """(totalResults, records) of one API page. Individual malformed items are skipped."""
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise IntelError("NVD response has no 'vulnerabilities' list")
    records: list[CveRecord] = []
    for item in payload["vulnerabilities"]:
        try:
            records.append(parse_cve(item))
        except IntelError:
            continue
    total = payload.get("totalResults")
    return (total if isinstance(total, int) else len(records)), records


def split_windows(start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
    """Split [start, end] into consecutive windows of at most 120 days."""
    windows: list[tuple[datetime, datetime]] = []
    while start < end:
        stop = min(start + MAX_WINDOW, end)
        windows.append((start, stop))
        start = stop
    return windows


def _stamp(value: datetime) -> str:
    if value.tzinfo is not None:
        value = value.astimezone(UTC).replace(tzinfo=None)
    return value.strftime("%Y-%m-%dT%H:%M:%S.000Z")


class NvdCollector:
    def __init__(self, client: IntelHttpClient, settings: Settings, *, page_size: int = MAX_PAGE_SIZE) -> None:
        self.client = client
        self.page_size = max(1, min(page_size, MAX_PAGE_SIZE))
        self.ttl = timedelta(hours=settings.intel.cache_ttl_hours)
        key = os.environ.get(settings.intel.nvd_api_key_env, "").strip()
        self._headers = {"apiKey": key} if key else {}
        client.set_min_interval(HOST, INTERVAL_WITH_KEY if key else INTERVAL_NO_KEY)

    async def _page(self, params: dict[str, Any], *, cache: bool) -> tuple[int, list[CveRecord]]:
        resp = await self.client.get(URL, params=params, headers=self._headers, ttl=self.ttl if cache else None)
        return parse_response(resp.json())

    async def fetch_cves(self, ids: list[str]) -> list[CveRecord]:
        """One request per CVE id (the API takes a single ``cveId``). Unknown ids yield nothing."""
        out: list[CveRecord] = []
        for cve_id in ids:
            if not is_cve_id(cve_id):
                continue
            _, records = await self._page({"cveId": cve_id.upper()}, cache=True)
            out.extend(records)
        return out

    async def fetch_keyword(self, term: str, limit: int = 25) -> list[CveRecord]:
        limit = max(1, min(limit, MAX_PAGE_SIZE))
        _, records = await self._page({"keywordSearch": term, "resultsPerPage": limit, "startIndex": 0}, cache=True)
        return records[:limit]

    async def fetch_product(self, vendor: str | None, product: str, version: str, limit: int = 200) -> list[CveRecord]:
        """CVEs applicable to a product version, selected by NVD with ``virtualMatchString`` (a CPE match string)."""
        for part in (vendor or "*", product, version):
            if not part or (part != "*" and not _CPE_COMPONENT.fullmatch(part)):
                raise IntelError("product, vendor and version must be plain CPE components")
        match = f"cpe:2.3:a:{(vendor or '*').lower()}:{product.lower()}:{version.lower()}"
        _, records = await self._page(
            {"virtualMatchString": match, "resultsPerPage": max(1, min(limit, MAX_PAGE_SIZE)), "startIndex": 0}, cache=True
        )
        return records

    async def fetch_modified(self, start: datetime, end: datetime) -> AsyncIterator[list[CveRecord]]:
        """Yield pages of CVEs modified in [start, end] (UTC), window by window, so callers can persist as they go."""
        for win_start, win_end in split_windows(start, end):
            index = 0
            while True:
                params = {"lastModStartDate": _stamp(win_start), "lastModEndDate": _stamp(win_end),
                          "startIndex": index, "resultsPerPage": self.page_size}
                total, records = await self._page(params, cache=False)
                yield records
                index += self.page_size
                if index >= total:
                    break


__all__ = ["NvdCollector", "parse_cve", "parse_response", "split_windows"]
