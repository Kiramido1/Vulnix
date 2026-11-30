"""CISA Known Exploited Vulnerabilities catalog collector (single JSON feed, conditional GET)."""

from __future__ import annotations

import json
from typing import Any

from vulnix.core.errors import IntelError
from vulnix.intelligence.http import IntelHttpClient
from vulnix.intelligence.records import KevRecord
from vulnix.intelligence.store import SOURCES, is_cve_id

URL = SOURCES["kev"]
_META_KEYS = ("title", "catalogVersion", "dateReleased", "count")


def _s(value: Any) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def parse_catalog(data: bytes) -> tuple[dict[str, Any], list[KevRecord]]:
    """(catalog metadata, entries). Entries without a valid ``cveID`` are skipped."""
    try:
        payload = json.loads(data)
    except (ValueError, UnicodeDecodeError) as exc:
        raise IntelError("KEV catalog is not valid JSON") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise IntelError("KEV catalog has no 'vulnerabilities' list")
    records: list[KevRecord] = []
    for item in payload["vulnerabilities"]:
        cve_id = _s(item.get("cveID")) if isinstance(item, dict) else None
        if not cve_id or not is_cve_id(cve_id):
            continue
        records.append(
            KevRecord(
                cve_id=cve_id.upper(), vendor=_s(item.get("vendorProject")), product=_s(item.get("product")),
                name=_s(item.get("vulnerabilityName")), date_added=_s(item.get("dateAdded")),
                due_date=_s(item.get("dueDate")), required_action=_s(item.get("requiredAction")),
                ransomware=_s(item.get("knownRansomwareCampaignUse")),
            )
        )
    meta = {k: payload[k] for k in _META_KEYS if isinstance(payload.get(k), (str, int))}
    return meta, records


class KevCollector:
    def __init__(self, client: IntelHttpClient) -> None:
        self.client = client

    async def fetch(self, *, conditional: bool = True) -> tuple[bool, dict[str, Any], list[KevRecord]]:
        """(not_modified, meta, records). On 304 nothing is parsed: the stored flags are already current."""
        resp = await self.client.get(URL, conditional=conditional)
        if resp.not_modified:
            return True, {}, []
        try:
            meta, records = parse_catalog(resp.body)
        except IntelError:
            self.client.forget(URL)  # never revalidate against a body we could not parse
            raise
        if not records:
            self.client.forget(URL)
            raise IntelError("KEV catalog is empty; refusing to clear the stored flags")
        return False, meta, records


__all__ = ["KevCollector", "parse_catalog"]
