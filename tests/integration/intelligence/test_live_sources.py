"""Live checks against the seven real public sources. Run with:  VULNIX_LIVE=1 uv run pytest -m live

Skipped by default so the normal suite is deterministic and offline. These tests assert on
properties of real data (structure, ranges, cross-source agreement), not on exact counts that
change daily. Only public read-only endpoints are contacted; nothing is scanned.
"""

from __future__ import annotations

import os

import pytest

from vulnix.intelligence import versions as V
from vulnix.intelligence.store import is_cve_id
from vulnix.intelligence.sync import SyncManager

from .conftest import known, status

pytestmark = [pytest.mark.live, pytest.mark.skipif(os.environ.get("VULNIX_LIVE") != "1", reason="set VULNIX_LIVE=1 to contact the real sources")]

LOG4SHELL = "CVE-2021-44228"


@pytest.fixture
async def live(store, settings):
    settings.timeout = 60
    manager = SyncManager(store, settings)
    yield manager
    await manager.aclose()


async def test_kev_live(live, store):
    result = (await live.update(["kev"]))[0]
    assert result.status == "ok", result.error
    assert result.retrieved == result.added > 1000
    rec = store.get_cve(LOG4SHELL)
    assert rec.kev and rec.kev_date_added == "2021-12-10" and rec.kev_due_date == "2021-12-24"
    assert rec.kev_vendor == "Apache" and rec.kev_required_action and rec.kev_ransomware == "Known"
    assert all(is_cve_id(c) for c in store.all_cve_ids())
    assert (await live.update(["kev"]))[0].status == "not_modified"  # conditional request honoured by the real server
    assert store.get_cursor("kev")["catalogVersion"]


async def test_exploitdb_live(live, store):
    result = (await live.update(["exploitdb"]))[0]
    assert result.status == "ok", result.error
    assert result.added > 40000 and result.invalid == 0
    assert result.details["duplicate_rows_merged"] > 0 and result.skipped == result.details["duplicate_rows_merged"]
    multi = next(e for e in store.search_exploits("48129") if e.edb_id == 48129)  # listed once per tag upstream
    assert "," in multi.tags and multi.cve_ids == ["CVE-2019-2215"]
    hits = store.exploits_for_cves([LOG4SHELL])[LOG4SHELL]
    assert any(e.edb_id == 50592 and e.platform == "java" and e.type == "remote" and e.date_published == "2021-12-14" for e in hits)
    assert all(e.title and e.url.startswith("https://www.exploit-db.com/exploits/") for e in hits)
    with store.db.engine.connect() as conn:
        total, distinct = conn.exec_driver_sql("select count(*), count(distinct edb_id) from exploits").one()
        linked = conn.exec_driver_sql("select count(distinct cve_id) from exploit_cves").scalar_one()
        files = conn.exec_driver_sql("select count(*) from http_cache where url like '%/exploits/%'").scalar_one()
    assert total == distinct and linked > 10000
    assert files == 0  # only the metadata index is ever downloaded, never an exploit file
    assert store.search_exploits("log4j")  # offline search
    assert (await live.update(["exploitdb"]))[0].status == "not_modified"


async def test_epss_live(live, store):
    known(store, LOG4SHELL, "CVE-2022-22965", "CVE-2014-0160", "CVE-1900-0001")
    result = (await live.update(["epss"]))[0]
    assert result.status == "ok", result.error
    assert result.retrieved == 3 and result.details["not_found"] == 1  # the nonexistent CVE has no score and is not invented
    for cve_id in (LOG4SHELL, "CVE-2022-22965", "CVE-2014-0160"):
        rec = store.get_cve(cve_id)
        assert 0.0 <= rec.epss_score <= 1.0 and 0.0 <= rec.epss_percentile <= 1.0 and len(rec.epss_date) == 10
    assert store.get_cve(LOG4SHELL).epss_score > 0.9
    assert store.get_cve("CVE-1900-0001").epss_score is None


async def test_nvd_live(live, store):
    known(store, LOG4SHELL)
    result = await live.enrich_cves([LOG4SHELL], cveorg_budget=0)
    assert result.status == "ok", result.error
    rec = store.get_cve(LOG4SHELL)
    assert rec.has_nvd_data and rec.cvss_score == 10.0 and rec.cvss_version == "3.1" and rec.severity == "CRITICAL"
    assert rec.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert "CWE-502" in rec.cwes and rec.published.startswith("2021-12-10") and rec.references
    log4j = [c for c in rec.cpe_matches if c.vendor == "apache" and c.product == "log4j"]
    assert any(c.version_start_including == "2.13.0" and c.version_end_excluding == "2.15.0" for c in log4j)
    assert V.match_cpe("2.14.1", next(c for c in log4j if c.version_end_excluding == "2.15.0")).verdict is V.Verdict.AFFECTED
    assert all(V.match_cpe("2.17.1", c).verdict is not V.Verdict.AFFECTED for c in log4j)
    # product lookup by CPE match string, then keyword search with result paging
    product = await live.fetch_product("f5", "nginx", "1.18.0")
    assert product.status == "ok" and product.retrieved >= 1
    assert "CVE-2021-23017" in {c.cve_id for c in store.cves_for_product("nginx", "f5")}
    assert (await live.enrich_cves([LOG4SHELL], cveorg_budget=0)).requests == 0  # already cached: no duplicate fetch


async def test_nvd_incremental_window_live(live, store):
    """Date-based incremental sync against the real API over a short recent window."""
    from datetime import timedelta

    from vulnix.database.session import utcnow

    start = utcnow() - timedelta(hours=6)
    pages = [page async for page in live.nvd.fetch_modified(start, utcnow())]
    seen = [r for page in pages for r in page]
    assert all(is_cve_id(r.cve_id) and r.last_modified for r in seen)
    assert len({r.cve_id for r in seen}) == len(seen)  # pagination returned no duplicates


async def test_cveorg_live(live, store):
    known(store, LOG4SHELL, "CVE-2024-3094", "CVE-1999-0001", "CVE-2024-99999")
    result = (await live.update(["cveorg"]))[0]
    assert result.status == "ok", result.error
    assert result.added == 3 and result.details["not_found"] == 1  # nonexistent id reported, not fabricated
    org = store.get_cveorg([LOG4SHELL, "CVE-2024-3094", "CVE-1999-0001"])
    assert org[LOG4SHELL].state == "PUBLISHED" and org[LOG4SHELL].cna == "apache" and org[LOG4SHELL].data_version.startswith("5.")
    assert "CWE-502" in org[LOG4SHELL].cwes and org[LOG4SHELL].affected[0]["product"] == "Apache Log4j2"
    assert org["CVE-2024-3094"].cvss_score == 10.0 and org["CVE-2024-3094"].cna == "redhat"  # CNA-supplied CVSS
    assert org["CVE-1999-0001"].description and org["CVE-1999-0001"].cwes == []  # legacy record with incomplete data
    rec = store.get_cve("CVE-2024-3094")  # no NVD data cached: CVE.org fills the gaps and says so
    assert rec.cvss_score == 10.0 and "via CVE.org" in rec.cvss_source and rec.provenance["cvss_score"] == "cve.org"
    assert status(store, "cveorg")["rate_limit"]["ratelimit-limit"]


async def test_ghsa_live(live, store):
    result = (await live.update(["github"]))[0]
    assert result.status in ("ok", "partial"), result.error  # partial = anonymous rate limit reached, reported honestly
    assert result.added > 0
    with store.db.engine.connect() as conn:
        rows = conn.exec_driver_sql("select advisory_id, severity from advisories where source='ghsa'").all()
        affected = conn.exec_driver_sql("select count(*) from advisory_affected where range_text is not null").scalar_one()
    assert rows and all(r[0].startswith("GHSA-") for r in rows) and affected > 0
    assert {r[1] for r in rows} <= {"LOW", "MEDIUM", "HIGH", "CRITICAL", None}
    assert status(store, "ghsa")["rate_limit"]["x-ratelimit-limit"]
    by_cve = await live.ghsa.fetch_by_cve(LOG4SHELL)
    assert any(a.advisory_id == "GHSA-jfh8-c2jp-5v3q" and LOG4SHELL in a.cve_ids for a in by_cve)
    ranges = [x for a in by_cve for x in a.affected if x.package == "org.apache.logging.log4j:log4j-core"]
    assert ranges and V.match_range_text("Maven", "2.14.1", ranges[0].range_text).verdict in (V.Verdict.AFFECTED, V.Verdict.NOT_AFFECTED)


OSV_CASES = [  # (ecosystem, package, vulnerable version, patched version, an advisory expected for the vulnerable one)
    ("npm", "lodash", "4.17.15", "4.17.21", "CVE-2020-8203"),
    ("PyPI", "django", "3.2.0", "3.2.25", "CVE-2021-35042"),
    ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "2.17.1", LOG4SHELL),
    ("Go", "golang.org/x/text", "v0.3.5", "v0.3.8", "CVE-2021-38561"),
    ("RubyGems", "rack", "2.2.2", "2.2.6.4", "CVE-2022-30122"),
    ("crates.io", "smallvec", "1.6.0", "1.6.1", "CVE-2021-25900"),
    ("NuGet", "Newtonsoft.Json", "12.0.1", "13.0.1", "CVE-2024-21907"),
    ("Packagist", "guzzlehttp/guzzle", "7.4.0", "7.4.5", "CVE-2022-31090"),
]


async def test_osv_live_eight_ecosystems_and_local_matcher_agrees(live, store):
    packages = [(e, p, v) for e, p, v, _, _ in OSV_CASES] + [(e, p, fixed) for e, p, _, fixed, _ in OSV_CASES]
    result = await live.query_packages(packages)
    assert result.status == "ok", result.error
    server_side = await live.osv.query_batch(packages)  # OSV's own verdict per package version
    for (eco, name, version), server in zip(packages, server_side, strict=True):
        server_ids = {vid for vid, _ in server}
        local_ids = set()
        for adv in store.advisories_for_package(eco, name):
            verdicts = [V.match_osv(eco, version, a.ranges, a.versions).verdict for a in adv.affected]
            assert V.Verdict.UNKNOWN not in verdicts, f"{eco} {name} {version}: could not evaluate {adv.advisory_id}"
            if V.Verdict.AFFECTED in verdicts:
                local_ids.add(adv.advisory_id)
        # Independent check of the version-range engine: it must reach OSV's own conclusion.
        assert local_ids == server_ids, f"{eco} {name} {version}: local {sorted(local_ids ^ server_ids)} differ"
    for eco, name, vulnerable, patched, cve in OSV_CASES:
        def affecting(version: str, eco: str = eco, name: str = name) -> set[str]:
            return {c for adv in store.advisories_for_package(eco, name) for c in adv.cve_ids
                    if any(V.match_osv(eco, version, a.ranges, a.versions).verdict is V.Verdict.AFFECTED for a in adv.affected)}
        assert cve in affecting(vulnerable), f"{eco} {name} {vulnerable} should be affected by {cve}"
        assert cve not in affecting(patched), f"{eco} {name} {patched} should not be affected by {cve}"
    assert (await live.query_packages(packages)).requests == 0  # second lookup served from the cache


async def test_single_query_endpoint_live(live):
    resp = await live.client.post_json("https://api.osv.dev/v1/query", {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.15"})
    vulns = resp.json()["vulns"]
    assert any("CVE-2020-8203" in v.get("aliases", []) for v in vulns)
    assert all({"id", "modified", "affected"} <= set(v) for v in vulns)


async def test_cross_source_correlation_log4shell_live(live, store):
    """One CVE seen through all seven sources must reconcile into a single consistent record."""
    await live.update(["kev", "exploitdb"])
    await live.query_packages([("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")])
    await live.enrich_cves([LOG4SHELL])
    store.upsert_advisories(await live.ghsa.fetch_by_cve(LOG4SHELL))
    rec = store.get_cve(LOG4SHELL)
    assert rec.has_nvd_data and rec.kev and rec.epss_score > 0.9 and rec.cna == "apache" and not rec.rejected
    assert rec.provenance == {"description": "nvd", "cvss_score": "nvd", "published": "nvd", "cwes": "nvd", "state": "cve.org",
                              "cna": "cve.org", "epss": "epss", "kev": "kev"} or rec.provenance["cwes"] == "nvd+cve.org"
    advisories = store.advisories_for_cve(LOG4SHELL)
    assert "GHSA-jfh8-c2jp-5v3q" in {a.advisory_id for a in advisories}
    assert len({a.advisory_id for a in advisories}) == len(advisories)  # GHSA via OSV and via GitHub stored once
    assert store.get_advisory("GHSA-jfh8-c2jp-5v3q").source == "osv"  # structured ranges kept
    assert store.exploits_for_cves([LOG4SHELL])[LOG4SHELL]
    with store.db.engine.connect() as conn:
        assert conn.exec_driver_sql("select count(*) from cves where cve_id=?", (LOG4SHELL,)).scalar_one() == 1
