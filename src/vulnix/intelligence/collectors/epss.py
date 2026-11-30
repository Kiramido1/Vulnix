"""FIRST EPSS collector (https://www.first.org/epss/api). Scores arrive as strings and become floats."""

from __future__ import annotations

import json
from typing import Any

from vulnix.core.errors import IntelError
from vulnix.intelligence.http import IntelHttpClient
from vulnix.intelligence.records import EpssRecord
from vulnix.intelligence.store import SOURCES, is_cve_id

URL = SOURCES["epss"]
MAX_URL_CHARS = 2000
MAX_IDS_PER_REQUEST = 100  # the API's default page size: one page per request, no offset handling needed
_SEPARATOR_CHARS = 3  # a comma may be sent percent-encoded (%2C)


def parse_response(data: bytes | dict[str, Any]) -> list[EpssRecord]:
    if isinstance(data, (bytes, bytearray)):
        try:
            data = json.loads(data)
        except (ValueError, UnicodeDecodeError) as exc:
            raise IntelError("EPSS response is not valid JSON") from exc
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        raise IntelError("EPSS response has no 'data' list")
    records: list[EpssRecord] = []
    for row in data["data"]:
        if not isinstance(row, dict) or not isinstance(row.get("cve"), str) or not is_cve_id(row["cve"]):
            continue
        try:
            score, percentile = float(row["epss"]), float(row["percentile"])
        except (KeyError, TypeError, ValueError):
            continue
        if not (0.0 <= score <= 1.0 and 0.0 <= percentile <= 1.0):
            continue
        date = row.get("date")
        records.append(EpssRecord(cve_id=row["cve"].upper(), score=score, percentile=percentile,
                                  date=date if isinstance(date, str) else ""))
    return records


def chunk_ids(cve_ids: list[str]) -> list[list[str]]:
    """Split ids so that each request URL stays under 2000 characters and under 100 ids."""
    budget = MAX_URL_CHARS - len(URL) - len("?cve=") - 1
    chunks: list[list[str]] = []
    current: list[str] = []
    used = 0
    for cve_id in dict.fromkeys(c.upper() for c in cve_ids if is_cve_id(c)):
        cost = len(cve_id) + _SEPARATOR_CHARS
        if current and (used + cost > budget or len(current) >= MAX_IDS_PER_REQUEST):
            chunks.append(current)
            current, used = [], 0
        current.append(cve_id)
        used += cost
    if current:
        chunks.append(current)
    return chunks


class EpssCollector:
    def __init__(self, client: IntelHttpClient) -> None:
        self.client = client

    async def fetch_chunk(self, chunk: list[str]) -> list[EpssRecord]:
        resp = await self.client.get(URL, params={"cve": ",".join(chunk)})
        return parse_response(resp.body)

    async def fetch(self, cve_ids: list[str]) -> list[EpssRecord]:
        """Scores for the given CVEs; CVEs unknown to EPSS are simply absent from the result."""
        out: list[EpssRecord] = []
        for chunk in chunk_ids(cve_ids):
            out.extend(await self.fetch_chunk(chunk))
        return out


__all__ = ["EpssCollector", "chunk_ids", "parse_response"]
