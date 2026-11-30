"""CVE.org collector: official CVE Records through CVE Services (https://cveawg.mitre.org/api-docs/).

Access method: ``GET https://cveawg.mitre.org/api/cve/{CVE-ID}`` (public, no authentication). The
service returns CVE JSON 5.x records (older 4.0 records are served converted). A CVE id that is
RESERVED or does not exist answers HTTP 404 with ``{"error": "CVE_RECORD_DNE"}``.

This is the *original* record from the assigning CNA. It is stored beside, not on top of, NVD data:
see ``IntelStore.reconcile`` for the precedence rules.
"""

from __future__ import annotations

from typing import Any

from vulnix.core.errors import IntelError
from vulnix.intelligence.http import IntelHttpClient
from vulnix.intelligence.records import CveOrgRecord
from vulnix.intelligence.store import is_cve_id

URL = "https://cveawg.mitre.org/api/cve/"
SUPPORTED_MAJOR = "5"
_CVSS_KEYS = (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0"))  # newest first
_PLACEHOLDERS = {"n/a", "unknown", "unspecified", ""}


def _s(value: Any) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _english(entries: Any) -> str | None:
    items = [e for e in entries or [] if isinstance(e, dict) and _s(e.get("value"))]
    preferred = next((e for e in items if str(e.get("lang", "")).lower().startswith("en")), None)
    chosen = preferred or (items[0] if items else None)
    return _s(chosen["value"]) if chosen else None


def _cvss(container: dict[str, Any]) -> tuple[float, str | None, str] | None:
    """Newest CVSS metric stated in one container: (score, vector, version)."""
    metrics = [m for m in container.get("metrics") or [] if isinstance(m, dict)]
    for key, version in _CVSS_KEYS:
        for metric in metrics:
            data = metric.get(key)
            score = data.get("baseScore") if isinstance(data, dict) else None
            if isinstance(score, (int, float)) and not isinstance(score, bool) and 0.0 <= float(score) <= 10.0:
                return float(score), _s(data.get("vectorString")), _s(data.get("version")) or version
    return None


def _affected(entries: Any) -> list[dict[str, Any]]:
    """Affected products exactly as the CNA stated them (vendor, product, version entries)."""
    out: list[dict[str, Any]] = []
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        vendor, product = _s(entry.get("vendor")), _s(entry.get("product")) or _s(entry.get("packageName"))
        versions = [
            {k: v for k, v in ver.items() if k in ("version", "status", "lessThan", "lessThanOrEqual", "versionType", "changes")}
            for ver in entry.get("versions") or [] if isinstance(ver, dict)
        ]
        if (vendor or "").lower() in _PLACEHOLDERS and (product or "").lower() in _PLACEHOLDERS and not versions:
            continue
        out.append({
            "vendor": vendor, "product": product, "default_status": _s(entry.get("defaultStatus")),
            "collection_url": _s(entry.get("collectionURL")), "versions": versions[:200],
        })
    return out


def parse_record(payload: Any) -> CveOrgRecord:
    """Map one CVE JSON 5.x record to a CveOrgRecord. Raises IntelError for anything else."""
    if not isinstance(payload, dict) or payload.get("dataType") != "CVE_RECORD":
        raise IntelError("not a CVE record (dataType != CVE_RECORD)")
    version = _s(payload.get("dataVersion")) or ""
    if version.split(".")[0] != SUPPORTED_MAJOR:
        raise IntelError(f"unsupported CVE record version '{version or '?'}' (supported: {SUPPORTED_MAJOR}.x)")
    meta = payload.get("cveMetadata")
    cve_id = _s(meta.get("cveId")) if isinstance(meta, dict) else None
    if not cve_id or not is_cve_id(cve_id):
        raise IntelError("CVE record without a valid cveId")
    state = (_s(meta.get("state")) or "").upper()
    if state not in ("PUBLISHED", "REJECTED"):
        raise IntelError(f"{cve_id}: unexpected record state '{state or '?'}'")
    containers = payload.get("containers") if isinstance(payload.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    adps = [a for a in containers.get("adp") or [] if isinstance(a, dict)]
    record = CveOrgRecord(
        cve_id=cve_id.upper(), state=state, data_version=version,
        cna=_s(meta.get("assignerShortName")), assigner_org_id=_s(meta.get("assignerOrgId")),
        date_reserved=_s(meta.get("dateReserved")), date_published=_s(meta.get("datePublished")),
        date_updated=_s(meta.get("dateUpdated")), date_rejected=_s(meta.get("dateRejected")),
        title=_s(cna.get("title")), description=_english(cna.get("descriptions")),
        rejected_reason=_english(cna.get("rejectedReasons")),
        affected=_affected(cna.get("affected")),
    )
    for problem in cna.get("problemTypes") or []:
        for desc in (problem.get("descriptions") or []) if isinstance(problem, dict) else []:
            if not isinstance(desc, dict):
                continue
            cwe = _s(desc.get("cweId"))
            if cwe and cwe.upper().startswith("CWE-") and cwe.upper() not in record.cwes:
                record.cwes.append(cwe.upper())
            elif not cwe:
                text = _s(desc.get("description"))
                if text and text.lower() not in _PLACEHOLDERS and text not in record.problem_types:
                    record.problem_types.append(text[:300])
    for ref in cna.get("references") or []:
        url = _s(ref.get("url")) if isinstance(ref, dict) else None
        if url and url not in record.references:
            record.references.append(url)
    # CVSS: the CNA's own assessment first, then an Authorized Data Publisher's (e.g. CISA-ADP).
    for container, provider in [(cna, record.cna or "CNA")] + [
        (a, _s((a.get("providerMetadata") or {}).get("shortName")) or "ADP") for a in adps
    ]:
        found = _cvss(container)
        if found:
            record.cvss_score, record.cvss_vector, record.cvss_version = found
            record.cvss_provider = provider
            break
    record.adp = [n for n in (_s((a.get("providerMetadata") or {}).get("shortName")) for a in adps) if n]
    return record


class CveOrgCollector:
    def __init__(self, client: IntelHttpClient) -> None:
        self.client = client

    async def fetch(self, cve_id: str) -> CveOrgRecord | None:
        """The official record, or None when CVE Services has no public record (reserved / nonexistent)."""
        if not is_cve_id(cve_id):
            raise IntelError(f"not a CVE identifier: {cve_id[:40]}")
        resp = await self.client.get(URL + cve_id.upper(), allow_status=(404,))
        if resp.status == 404:
            return None
        return parse_record(resp.json())


__all__ = ["CveOrgCollector", "parse_record"]
