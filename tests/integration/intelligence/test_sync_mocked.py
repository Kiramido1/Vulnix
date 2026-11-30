"""Deterministic failure and behaviour scenarios for all seven intelligence sources.

These prove the pipeline's logic. They are NOT evidence that the live integrations work;
``test_live_sources.py`` does that against the real endpoints.
"""

from __future__ import annotations

import json
from datetime import timedelta

import httpx
import pytest

from vulnix.core.errors import NetworkDisabledError, VulnixError
from vulnix.intelligence.records import CveRecord

from .conftest import cve_record, fixture_bytes, fixture_json, json_response, known, status

KEV = fixture_json("kev.json")
KEV_IDS = [v["cveID"] for v in KEV["vulnerabilities"]]


def kev_ok(request):
    if request.headers.get("if-none-match") == '"kev-v1"':
        return httpx.Response(304)
    return httpx.Response(200, json=KEV, headers={"ETag": '"kev-v1"'})


def edb_ok(request):
    if request.headers.get("if-none-match") == '"edb-v1"':
        return httpx.Response(304)
    return httpx.Response(200, content=fixture_bytes("exploitdb.csv"), headers={"ETag": '"edb-v1"'})


def epss_ok(request):
    ids = request.url.params["cve"].split(",")
    return json_response({"status": "OK", "status-code": 200, "total": len(ids), "data": [
        {"cve": i, "epss": "0.500000000", "percentile": "0.900000000", "date": "2026-11-30"} for i in ids if not i.endswith("-0001")]})


def nvd_item(cve_id: str, modified: str = "2026-01-01T00:00:00.000", status_: str = "Analyzed") -> dict:
    return {"cve": {"id": cve_id, "published": "2024-01-01T00:00:00.000", "lastModified": modified, "vulnStatus": status_,
                    "descriptions": [{"lang": "en", "value": f"nvd description of {cve_id}"}],
                    "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
                        "version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-89"}]}],
                    "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.5"}]}]}],
                    "references": [{"url": "https://nvd.example/ref"}]}}


def nvd_by_id(request):
    cve_id = request.url.params.get("cveId")
    return json_response({"resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "vulnerabilities": [nvd_item(cve_id)]})


# ------------------------------------------------------------------ 1/2/14: connectivity, validation, persistence
async def test_all_seven_sources_synchronize_and_persist(manager, net, store):
    net.route("kev", kev_ok)
    net.route("exploitdb", edb_ok)
    net.route("epss", epss_ok)
    net.route("nvd", nvd_by_id)
    net.route("cveorg", lambda r: json_response(cve_record(r.url.path.rsplit("/", 1)[1])))
    net.route("ghsa", lambda r: json_response(fixture_json("ghsa.json")))
    net.route("osv", lambda r: json_response({"results": []}))
    results = {r.source: r for r in await manager.update()}
    assert set(results) == {"kev", "exploitdb", "epss", "osv", "nvd", "cveorg", "ghsa"}
    assert {r.status for r in results.values()} == {"ok"}, {k: (v.status, v.error) for k, v in results.items()}
    assert results["kev"].retrieved == 3 and results["kev"].added == 3
    assert results["exploitdb"].added == results["exploitdb"].retrieved - results["exploitdb"].invalid > 0
    assert results["cveorg"].added == len(set(store.all_cve_ids()) & set(store.get_cveorg(store.all_cve_ids())))
    for name in results:
        st = status(store, name)
        assert st["status"] == "ok" and st["last_success"] is not None and st["last_error"] is None
        assert st["last_run"]["status"] == "ok"
    kev_cve = store.get_cve(KEV_IDS[0])
    assert kev_cve.kev and kev_cve.kev_due_date and kev_cve.kev_required_action and kev_cve.kev_ransomware
    assert kev_cve.epss_score == 0.5 and kev_cve.cna == "apache" and kev_cve.cvss_score == 9.8


# ------------------------------------------------------------------ 3: authentication
async def test_api_keys_are_sent_but_never_cached_or_logged(net, store, settings, monkeypatch):
    from vulnix.intelligence.http import IntelHttpClient
    from vulnix.intelligence.sync import SyncManager

    monkeypatch.setenv("NVD_API_KEY", "nvd-key-ABCDEFGH12345678")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_fake_token_for_tests_0000000000")
    seen = {}

    def nvd(request):
        seen["nvd"] = request.headers.get("apikey")
        return nvd_by_id(request)

    def ghsa(request):
        seen["ghsa"] = request.headers.get("authorization")
        return json_response([])

    net.route("nvd", nvd)
    net.route("ghsa", ghsa)
    manager = SyncManager(store, settings, client=IntelHttpClient(store, settings, transport=httpx.MockTransport(net.handler), sleep=net.sleep))
    known(store, "CVE-2024-0002")
    await manager.enrich_cves(["CVE-2024-0002"], cveorg_budget=0)
    await manager.update(["github"])  # alias for ghsa
    assert seen == {"nvd": "nvd-key-ABCDEFGH12345678", "ghsa": "Bearer ghp_fake_token_for_tests_0000000000"}
    with store.db.engine.connect() as conn:
        dump = " ".join(str(row) for row in conn.exec_driver_sql("select url, body from http_cache"))
        dump += " ".join(str(row) for row in conn.exec_driver_sql("select * from synchronization_history"))
    assert "nvd-key-ABCDEFGH12345678" not in dump and "ghp_fake_token" not in dump


async def test_unauthenticated_requests_carry_no_credentials(manager, net, store):
    seen = {}

    def nvd(request):
        seen["apikey"] = request.headers.get("apikey")
        return nvd_by_id(request)

    net.route("nvd", nvd)
    known(store, "CVE-2024-0002")
    await manager.enrich_cves(["CVE-2024-0002"], cveorg_budget=0)
    assert seen == {"apikey": None}


# ------------------------------------------------------------------ 4: pagination
async def test_nvd_incremental_window_paginates_and_splits_at_120_days(manager, net, store):
    store.upsert_cves([CveRecord(cve_id=f"CVE-2024-{n:04d}") for n in range(1, 6)])
    hid = store.begin_sync("nvd")
    store.finish_sync(hid, "ok", cursor={"last_modified_end": "2026-01-01T00:00:00"})  # ~11 months ago: > 120 days
    manager.nvd.page_size = 2
    windows = []

    def nvd(request):
        p = request.url.params
        windows.append((p["lastModStartDate"], p["lastModEndDate"], p["startIndex"]))
        first_window = p["lastModStartDate"].startswith("2026-01-01")
        items = [nvd_item(f"CVE-2024-{n:04d}", modified="2026-06-01T00:00:00.000") for n in (1, 2, 3)] + [nvd_item("CVE-2099-9999")]
        if not first_window:
            return json_response({"totalResults": 0, "vulnerabilities": []})
        start = int(p["startIndex"])
        return json_response({"totalResults": len(items), "vulnerabilities": items[start:start + 2]})

    net.route("nvd", nvd)
    result = (await manager.update(["nvd"]))[0]
    assert result.status == "ok", result.error
    assert [w[2] for w in windows[:2]] == ["0", "2"]  # two pages of the first window
    assert len({w[0] for w in windows}) >= 3  # the range was split into several <=120-day windows
    assert result.updated == 3 and result.retrieved == 4 and result.skipped == 1  # untracked CVE-2099-9999 not stored
    assert store.get_cve("CVE-2099-9999") is None
    assert store.get_cursor("nvd")["last_modified_end"] > "2026-11"


async def test_ghsa_follows_link_header_pagination(manager, net, store):
    advisory = fixture_json("ghsa.json")[0]
    second = {**advisory, "ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2024-7777", "updated_at": "2026-11-29T00:00:00Z"}

    def ghsa(request):
        if "after" in request.url.params:
            return json_response([second])
        return json_response([advisory], headers={"Link": '<https://api.github.com/advisories?after=CUR>; rel="next"', "x-ratelimit-limit": "60", "x-ratelimit-remaining": "58"})

    net.route("ghsa", ghsa)
    result = (await manager.update(["ghsa"]))[0]
    assert result.status == "ok" and result.added == 2 and net.count("ghsa") == 2
    assert status(store, "ghsa")["rate_limit"]["x-ratelimit-remaining"] in ("58", "60") or status(store, "ghsa")["rate_limit"]
    assert store.get_advisory("GHSA-aaaa-bbbb-cccc").cve_ids == ["CVE-2024-7777"]


async def test_osv_batch_pagination_token(manager, net, store):
    calls = []

    def osv(request):
        if request.url.path.endswith("/querybatch"):
            body = json.loads(request.content)
            calls.append(body)
            if "page_token" in body["queries"][0]:
                return json_response({"results": [{"vulns": [{"id": "GHSA-2222-2222-2222", "modified": "2026-01-01T00:00:00Z"}]}]})
            return json_response({"results": [{"vulns": [{"id": "GHSA-1111-1111-1111", "modified": "2026-01-01T00:00:00Z"}], "next_page_token": "T"}]})
        vid = request.url.path.rsplit("/", 1)[1]
        return json_response({"id": vid, "modified": "2026-01-01T00:00:00Z", "affected": [
            {"package": {"name": "left-pad", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.0"}]}]}]})

    net.route("osv", osv)
    result = await manager.query_packages([("npm", "left-pad", "1.0.0")])
    assert result.status == "ok" and result.added == 2 and len(calls) == 2
    assert {a.advisory_id for a in store.advisories_for_package("npm", "left-pad")} == {"GHSA-1111-1111-1111", "GHSA-2222-2222-2222"}


# ------------------------------------------------------------------ 5/6/7: rate limits, retry/backoff, timeouts
async def test_rate_limit_retry_after_is_honoured_then_succeeds(manager, net, store):
    attempts = {"n": 0}

    def kev(request):
        attempts["n"] += 1
        if attempts["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "7"})
        return kev_ok(request)

    net.route("kev", kev)
    result = (await manager.update(["kev"]))[0]
    assert result.status == "ok" and attempts["n"] == 2 and 7.0 in net.sleeps


async def test_rate_limit_beyond_cap_fails_loudly_not_silently(manager, net, store):
    net.route("kev", lambda r: httpx.Response(429, headers={"Retry-After": "3600"}))
    result = (await manager.update(["kev"]))[0]
    assert result.status == "failed" and "rate limited" in result.error
    assert net.sleeps == [] and result.requests == 1  # gave up at once: never waits an hour, never hammers
    st = status(store, "kev")
    assert st["status"] == "failed" and st["last_success"] is None and st["consecutive_failures"] == 1
    assert st["rate_limit"]["retry-after"] == "3600"


async def test_server_errors_are_retried_with_growing_backoff(manager, net, store):
    attempts = {"n": 0}

    def kev(request):
        attempts["n"] += 1
        return httpx.Response(503) if attempts["n"] <= 2 else kev_ok(request)

    net.route("kev", kev)
    assert (await manager.update(["kev"]))[0].status == "ok"
    assert attempts["n"] == 3 and len(net.sleeps) == 2 and net.sleeps[1] > net.sleeps[0]


async def test_timeout_and_connection_failure_are_reported(manager, net, store):
    def boom(request):
        raise httpx.ReadTimeout("timed out")

    net.route("kev", boom)
    result = (await manager.update(["kev"]))[0]
    assert result.status == "failed" and "ReadTimeout" in result.error and result.requests == 5  # 1 + 4 retries
    assert status(store, "kev")["last_error"]


# ------------------------------------------------------------------ 8/9/10: invalid JSON, empty, partial
@pytest.mark.parametrize("source,body", [
    ("kev", b"<html>maintenance</html>"), ("kev", b"{\"vulnerabilities\": 5}"), ("kev", json.dumps({**KEV, "vulnerabilities": []}).encode()),
    ("exploitdb", b""), ("exploitdb", b"not,a,valid\nheader,row,here\n"),
])
async def test_invalid_or_empty_payload_fails_and_keeps_existing_data(manager, net, store, source, body):
    net.route("kev", kev_ok)
    net.route("exploitdb", edb_ok)
    await manager.update(["kev", "exploitdb"])
    kev_before, edb_before = status(store, "kev")["record_count"], status(store, "exploitdb")["record_count"]
    net.route(source, lambda r: httpx.Response(200, content=body))
    result = (await manager.update([source], full=True))[0]
    assert result.status == "failed" and result.error
    assert status(store, source)["status"] == "failed"
    assert (status(store, "kev")["record_count"], status(store, "exploitdb")["record_count"]) == (kev_before, edb_before)


async def test_epss_empty_and_malformed_responses(manager, net, store):
    known(store, "CVE-2024-0002")
    net.route("epss", lambda r: json_response({"status": "OK", "data": []}))
    result = (await manager.update(["epss"]))[0]
    assert result.status == "ok" and result.retrieved == 0 and result.details["not_found"] == 1  # no score is not an error
    assert store.get_cve("CVE-2024-0002").epss_score is None
    net.route("epss", lambda r: httpx.Response(200, content=b"{broken"))
    assert (await manager.update(["epss"], full=True))[0].status == "failed"


async def test_partial_sync_keeps_first_page_and_is_reported_partial(manager, net, store):
    advisory = fixture_json("ghsa.json")[0]

    def ghsa(request):
        if "after" in request.url.params:
            return httpx.Response(200, content=b"{truncated")
        return json_response([advisory], headers={"Link": '<https://api.github.com/advisories?after=CUR>; rel="next"'})

    net.route("ghsa", ghsa)
    result = (await manager.update(["ghsa"]))[0]
    assert result.status == "partial" and result.added == 1 and result.error
    st = status(store, "ghsa")
    assert st["status"] == "degraded" and st["record_count"] == 1
    assert store.get_cursor("ghsa")["updated_since"] == advisory["updated_at"]  # resumes after what was stored


async def test_osv_detail_failure_is_partial_and_lookup_not_marked_complete(manager, net, store):
    def osv(request):
        if request.url.path.endswith("/querybatch"):
            return json_response({"results": [{"vulns": [{"id": "GHSA-1111-1111-1111", "modified": "m"}, {"id": "GHSA-2222-2222-2222", "modified": "m"}]}]})
        if request.url.path.endswith("GHSA-2222-2222-2222"):
            return httpx.Response(404)
        return json_response({"id": "GHSA-1111-1111-1111", "modified": "m", "affected": [{"package": {"name": "x", "ecosystem": "npm"}}]})

    net.route("osv", osv)
    result = await manager.query_packages([("npm", "x", "1.0.0")])
    assert result.status == "partial" and result.added == 1
    assert store.lookup_age("npm", "x", "1.0.0") is None  # will be retried, never treated as fully checked


# ------------------------------------------------------------------ 11/12/13: duplicates, incremental, full
async def test_resync_creates_no_duplicates_and_uses_conditional_requests(manager, net, store):
    net.route("kev", kev_ok)
    net.route("exploitdb", edb_ok)
    first = await manager.update(["kev", "exploitdb"])
    second = await manager.update(["kev", "exploitdb"])
    assert [r.status for r in second] == ["not_modified", "not_modified"]
    full = await manager.update(["kev", "exploitdb"], full=True)
    assert [(r.status, r.added, r.updated) for r in full] == [("ok", 0, 0), ("ok", 0, 0)]
    assert full[0].skipped == first[0].retrieved == 3  # everything received again, nothing rewritten
    with store.db.engine.connect() as conn:
        assert conn.exec_driver_sql("select count(*), count(distinct cve_id) from cves").one() == (3, 3)
        n, distinct = conn.exec_driver_sql("select count(*), count(distinct edb_id) from exploits").one()
        assert n == distinct == first[1].added


async def test_osv_incremental_fetches_only_changed_advisories(manager, net, store):
    stamps = {"GHSA-1111-1111-1111": "2026-01-01T00:00:00Z", "GHSA-2222-2222-2222": "2026-01-01T00:00:00Z"}
    detail_calls = []

    def osv(request):
        if request.url.path.endswith("/querybatch"):
            return json_response({"results": [{"vulns": [{"id": i, "modified": m} for i, m in stamps.items()]}]})
        vid = request.url.path.rsplit("/", 1)[1]
        detail_calls.append(vid)
        return json_response({"id": vid, "modified": stamps[vid], "summary": f"s {stamps[vid]}", "affected": [{"package": {"name": "x", "ecosystem": "npm"}}]})

    net.route("osv", osv)
    await manager.query_packages([("npm", "x", "1.0.0")])
    assert sorted(detail_calls) == sorted(stamps)
    detail_calls.clear()
    stamps["GHSA-2222-2222-2222"] = "2026-06-01T00:00:00Z"
    result = (await manager.update(["osv"]))[0]
    assert detail_calls == ["GHSA-2222-2222-2222"] and (result.added, result.updated, result.skipped) == (0, 1, 1)
    assert store.get_advisory("GHSA-2222-2222-2222").summary == "s 2026-06-01T00:00:00Z"
    detail_calls.clear()
    await manager.update(["osv"], full=True)
    assert sorted(detail_calls) == sorted(stamps)  # full sync re-fetches everything


# ------------------------------------------------------------------ 15: update and deletion
async def test_kev_removal_and_exploit_removal_propagate(manager, net, store):
    net.route("kev", kev_ok)
    net.route("exploitdb", edb_ok)
    await manager.update(["kev", "exploitdb"])
    smaller = {**KEV, "catalogVersion": "next", "vulnerabilities": KEV["vulnerabilities"][:1]}
    net.route("kev", lambda r: httpx.Response(200, json=smaller, headers={"ETag": '"kev-v2"'}))
    lines = fixture_bytes("exploitdb.csv").splitlines(keepends=True)
    net.route("exploitdb", lambda r: httpx.Response(200, content=b"".join(lines[:2]), headers={"ETag": '"edb-v2"'}))
    await manager.update(["kev", "exploitdb"])
    assert store.get_cve(KEV_IDS[0]).kev is True and store.get_cve(KEV_IDS[1]).kev is False
    assert status(store, "kev")["record_count"] == 1 and status(store, "exploitdb")["record_count"] == 1
    assert store.get_cursor("kev")["catalogVersion"] == "next"


async def test_cveorg_update_rejection_and_unknown_ids(manager, net, store):
    known(store, "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0004", "CVE-2024-0005", "CVE-2024-0006")
    records = {
        "CVE-2024-0002": json_response(cve_record("CVE-2024-0002", cvss=7.5, cwe="CWE-79")),
        "CVE-2024-0003": json_response(cve_record("CVE-2024-0003", state="REJECTED")),
        "CVE-2024-0004": json_response({"error": "CVE_RECORD_DNE", "message": "does not exist"}, status=404),  # reserved
        "CVE-2024-0005": json_response({"dataType": "CVE_RECORD", "dataVersion": "4.0", "cveMetadata": {"cveId": "CVE-2024-0005", "state": "PUBLISHED"}}),
        "CVE-2024-0006": json_response(cve_record("CVE-2024-0006", state="RESERVED")),  # a state the public API should never serve
    }
    net.route("cveorg", lambda r: records[r.url.path.rsplit("/", 1)[1]])
    result = (await manager.update(["cveorg"]))[0]
    assert (result.status, result.added, result.invalid, result.details["not_found"]) == ("ok", 2, 2, 1)
    published, rejected = store.get_cve("CVE-2024-0002"), store.get_cve("CVE-2024-0003")
    assert published.cvss_score == 7.5 and "via CVE.org" in published.cvss_source and published.cwes == ["CWE-79"]
    assert published.provenance["cvss_score"] == "cve.org" and published.cna == "apache" and not published.rejected
    assert rejected.rejected and rejected.state == "REJECTED"
    assert store.get_cveorg(["CVE-2024-0004", "CVE-2024-0005", "CVE-2024-0006"]) == {}
    # a later revision of the record updates it in place
    records["CVE-2024-0002"] = json_response(cve_record("CVE-2024-0002", cvss=8.1, updated="2026-01-01T00:00:00.000Z"))
    again = (await manager.update(["cveorg"], full=True))[0]
    assert again.updated == 1 and store.get_cve("CVE-2024-0002").cvss_score == 8.1
    with store.db.engine.connect() as conn:
        assert conn.exec_driver_sql("select count(*) from cve_org_records").scalar_one() == 2


# ------------------------------------------------------------------ 16/17: identifier normalization, cross-source correlation
async def test_nvd_data_is_never_overwritten_by_cveorg(manager, net, store):
    net.route("nvd", nvd_by_id)
    net.route("epss", epss_ok)
    net.route("cveorg", lambda r: json_response(cve_record("CVE-2024-0002", cvss=5.0, cwe="CWE-20", description="CNA text", cna="acme")))
    await manager.enrich_cves(["cve-2024-0002"])  # lower-case input is normalized
    rec = store.get_cve("CVE-2024-0002")
    assert rec.cvss_score == 9.8 and rec.cvss_source == "nvd@nist.gov"  # NVD assessment kept
    assert rec.description == "nvd description of CVE-2024-0002"
    assert rec.cwes == ["CWE-89", "CWE-20"] and rec.provenance["cwes"] == "nvd+cve.org"
    assert rec.cna == "acme" and rec.provenance["cna"] == "cve.org" and rec.provenance["cvss_score"] == "nvd"
    assert "https://example.org/CVE-2024-0002" in rec.references and "https://nvd.example/ref" in rec.references
    assert store.get_cveorg(["CVE-2024-0002"])["CVE-2024-0002"].cvss_score == 5.0  # original record preserved separately


async def test_ghsa_and_osv_records_for_the_same_advisory_do_not_duplicate(manager, net, store):
    gh = fixture_json("ghsa.json")[0]
    osv_record = {"id": gh["ghsa_id"], "modified": "2026-11-30T00:00:00Z", "aliases": [gh["cve_id"]], "summary": "from osv", "affected": [
        {"package": {"name": gh["vulnerabilities"][0]["package"]["name"], "ecosystem": "PyPI"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}]}]}

    def osv(request):
        if request.url.path.endswith("/querybatch"):
            return json_response({"results": [{"vulns": [{"id": gh["ghsa_id"], "modified": osv_record["modified"]}]}]})
        return json_response(osv_record)

    net.route("osv", osv)
    net.route("ghsa", lambda r: json_response([gh]))
    await manager.update(["ghsa"])
    await manager.query_packages([("PyPI", gh["vulnerabilities"][0]["package"]["name"], "1.0")])
    await manager.update(["ghsa"], full=True)  # GHSA must not clobber the structured OSV ranges
    with store.db.engine.connect() as conn:
        assert conn.exec_driver_sql("select count(*) from advisories").scalar_one() == 1
    adv = store.get_advisory(gh["ghsa_id"])
    assert adv.source == "osv" and adv.affected[0].ranges and adv.cve_ids == [gh["cve_id"].upper()]


# ------------------------------------------------------------------ 18/19/20: offline cache, availability, recovery
async def test_offline_mode_uses_cache_and_never_touches_network(manager, net, store, settings):
    net.route("kev", kev_ok)
    await manager.update(["kev"])
    before = len(net.calls)
    settings.no_network = True
    results = await manager.update()
    assert {r.status for r in results} == {"skipped"} and len(net.calls) == before
    assert (await manager.query_packages([("npm", "x", "1")])).status == "skipped"
    assert store.get_cve(KEV_IDS[0]).kev is True  # cached intelligence still served
    with pytest.raises(NetworkDisabledError):
        await manager.client.get("https://www.cisa.gov/x")
    assert status(store, "kev")["status"] == "ok"  # a skipped run does not masquerade as success or failure


async def test_one_source_failing_never_blocks_or_taints_the_others(manager, net, store):
    net.route("kev", lambda r: httpx.Response(500))
    net.route("exploitdb", edb_ok)
    results = {r.source: r for r in await manager.update(["kev", "exploitdb"])}
    assert results["kev"].status == "failed" and results["exploitdb"].status == "ok"
    assert status(store, "kev")["status"] == "failed" and status(store, "exploitdb")["status"] == "ok"
    assert status(store, "kev")["last_success"] is None and "HTTP 500" in status(store, "kev")["last_error"]


async def test_recovery_after_temporary_failure_resets_health(manager, net, store):
    net.route("kev", lambda r: httpx.Response(500))
    await manager.update(["kev"])
    await manager.update(["kev"])
    assert status(store, "kev")["consecutive_failures"] == 2
    net.route("kev", kev_ok)
    assert (await manager.update(["kev"]))[0].status == "ok"
    st = status(store, "kev")
    assert st["status"] == "ok" and st["consecutive_failures"] == 0 and st["last_error"] is None and st["record_count"] == 3
    assert [h["status"] for h in store.sync_history(3)] == ["ok", "failed", "failed"]


async def test_hosts_outside_the_allowlist_and_plain_http_are_refused(manager):
    from vulnix.core.errors import IntelError

    for url in ("https://evil.example/feed.json", "http://www.cisa.gov/feed.json", "https://www.cisa.gov:8443/x"):
        with pytest.raises(IntelError):
            await manager.client.get(url)


async def test_redirect_to_foreign_host_is_refused(manager, net, store):
    net.route("kev", lambda r: httpx.Response(302, headers={"Location": "https://evil.example/kev.json"}))
    result = (await manager.update(["kev"]))[0]
    assert result.status == "failed" and "allowlist" in result.error


async def test_unknown_source_name_is_an_error(manager):
    with pytest.raises(VulnixError, match="unknown intelligence source"):
        await manager.update(["shodan"])


async def test_fresh_cache_avoids_second_request_and_stale_cache_refetches(manager, net, store):
    net.route("nvd", nvd_by_id)
    await manager.nvd.fetch_cves(["CVE-2024-0002"])
    await manager.nvd.fetch_cves(["CVE-2024-0002"])
    assert net.count("nvd") == 1
    with store.db.session() as s:
        from vulnix.database import models as m
        from vulnix.database.session import utcnow

        for row in s.query(m.HttpCache):
            row.expires_at = utcnow() - timedelta(seconds=1)
    await manager.nvd.fetch_cves(["CVE-2024-0002"])
    assert net.count("nvd") == 2


async def test_nvd_rejected_record_is_flagged(manager, net, store):
    net.route("nvd", lambda r: json_response({"totalResults": 1, "vulnerabilities": [
        {"cve": {"id": "CVE-2024-0009", "vulnStatus": "Rejected", "lastModified": "2026-01-01T00:00:00.000",
                 "descriptions": [{"lang": "en", "value": "Rejected reason: not a vulnerability"}], "metrics": {}}}]}))
    await manager.enrich_cves(["CVE-2024-0009"], cveorg_budget=0)
    rec = store.get_cve("CVE-2024-0009")
    assert rec.rejected and rec.cvss_score is None and rec.cwes == []  # missing CVSS/CWE handled, not invented
