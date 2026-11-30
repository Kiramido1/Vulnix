"""Deterministic network double for the intelligence layer (no real traffic)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from vulnix.intelligence.http import IntelHttpClient
from vulnix.intelligence.sync import SyncManager

FIX = Path(__file__).resolve().parents[2] / "fixtures" / "intel"
HOSTS = {
    "nvd": "services.nvd.nist.gov", "osv": "api.osv.dev", "ghsa": "api.github.com", "kev": "www.cisa.gov",
    "epss": "api.first.org", "exploitdb": "gitlab.com", "cveorg": "cveawg.mitre.org",
}


def fixture_bytes(name: str) -> bytes:
    return (FIX / name).read_bytes()


def fixture_json(name: str):
    return json.loads(fixture_bytes(name))


def cve_record(cve_id: str, *, state: str = "PUBLISHED", cna: str = "apache", updated: str = "2025-01-01T00:00:00.000Z",
               description: str | None = "official description", cvss: float | None = None, cwe: str | None = None) -> dict:
    """A minimal CVE JSON 5.1 record in the shape returned by CVE Services."""
    cna_container: dict = {"providerMetadata": {"shortName": cna}, "references": [{"url": f"https://example.org/{cve_id}"}]}
    if state == "REJECTED":
        cna_container["rejectedReasons"] = [{"lang": "en", "value": "duplicate assignment"}]
    else:
        if description is not None:
            cna_container["descriptions"] = [{"lang": "en", "value": description}]
        cna_container["affected"] = [{"vendor": "Acme", "product": "Widget", "versions": [{"version": "1.0", "status": "affected", "lessThan": "1.5"}]}]
        if cwe:
            cna_container["problemTypes"] = [{"descriptions": [{"type": "CWE", "lang": "en", "cweId": cwe, "description": cwe}]}]
        if cvss is not None:
            cna_container["metrics"] = [{"cvssV3_1": {"baseScore": cvss, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "version": "3.1"}}]
    return {
        "dataType": "CVE_RECORD", "dataVersion": "5.1",
        "cveMetadata": {"cveId": cve_id, "state": state, "assignerShortName": cna, "assignerOrgId": "org-1",
                        "dateReserved": "2024-01-01T00:00:00.000Z", "datePublished": "2024-02-01T00:00:00.000Z", "dateUpdated": updated},
        "containers": {"cna": cna_container},
    }


class Net:
    """Programmable upstream: ``net.route("kev", fn)`` where fn(request) -> httpx.Response."""

    def __init__(self) -> None:
        self.routes: dict[str, Callable[[httpx.Request], httpx.Response]] = {}
        self.calls: list[httpx.Request] = []
        self.sleeps: list[float] = []

    def route(self, source: str, fn: Callable[[httpx.Request], httpx.Response]) -> None:
        self.routes[HOSTS[source]] = fn

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        fn = self.routes.get(request.url.host)
        if fn is None:
            raise httpx.ConnectError(f"no route for {request.url.host}")
        return fn(request)

    def count(self, source: str) -> int:
        return sum(1 for c in self.calls if c.url.host == HOSTS[source])

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)


@pytest.fixture
def net() -> Net:
    return Net()


@pytest.fixture
def manager(net: Net, store, settings):
    """SyncManager wired to the fake network with instant sleeps."""
    client = IntelHttpClient(store, settings, transport=httpx.MockTransport(net.handler), sleep=net.sleep)
    return SyncManager(store, settings, client=client)


def json_response(payload, status: int = 200, headers: dict | None = None) -> httpx.Response:
    return httpx.Response(status, json=payload, headers=headers or {})


def status(store, name: str) -> dict:
    return next(s for s in store.source_status() if s["name"] == name)


def known(store, *cve_ids: str) -> None:
    """Make CVE ids known to the cache without any source data (as KEV/advisory references do)."""
    from vulnix.database import models as m

    with store.db.session() as s:
        for cve_id in cve_ids:
            if s.get(m.Cve, cve_id) is None:
                s.add(m.Cve(cve_id=cve_id))
