from __future__ import annotations

from datetime import timedelta

import httpx
import pytest
import yaml

from vulnix.core.config import load_settings
from vulnix.core.errors import ConfigError, NetworkDisabledError, ScopeError
from vulnix.core.net import host_in_scope, is_public_ip
from vulnix.core.orchestrator import finalize_findings, run_scan
from vulnix.core.scanner import _REGISTRY, ScanContext, ScanKind, Scanner
from vulnix.database import Database
from vulnix.database.repository import ScanRepository
from vulnix.intelligence.records import (
    AdvisoryRecord,
    AffectedPackage,
    CpeMatch,
    CveRecord,
    EpssRecord,
    ExploitRecord,
    KevRecord,
)
from vulnix.models import (
    Category,
    Confidence,
    Evidence,
    EvidenceType,
    Finding,
    FindingStatus,
    Intel,
    Severity,
)
from vulnix.risk.scoring import score_finding
from vulnix.utils.redact import MASK, redact_headers, redact_text


# ----------------------------------------------------------------------------- config
def test_config_precedence_and_profiles(tmp_path):
    cfg = tmp_path / "v.yaml"
    cfg.write_text(yaml.safe_dump({"concurrency": 3, "http": {"timeout": 7}, "profile": "quick"}))
    s = load_settings(cfg)
    assert s.concurrency == 16 and s.http.timeout == 5.0 and s.min_severity == "MEDIUM"  # profile beats file
    s = load_settings(cfg, profile="standard", overrides={"concurrency": 2})
    assert s.concurrency == 2 and s.http.timeout == 7  # CLI beats file; file beats default


def test_config_errors(tmp_path):
    with pytest.raises(ConfigError):
        load_settings(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [unclosed")
    with pytest.raises(ConfigError):
        load_settings(bad)
    bad.write_text("- just\n- a list\n")
    with pytest.raises(ConfigError):
        load_settings(bad)
    with pytest.raises(ConfigError):
        load_settings(profile="nope")


# ----------------------------------------------------------------------------- redaction
SECRET = "s3cr3tValue9876"


@pytest.mark.parametrize("text", [
    f'password = "{SECRET}"', f"API_KEY={SECRET}", f"Authorization: Bearer {SECRET}",
    f"postgres://user:{SECRET}@db.internal/app", f'"client_secret": "{SECRET}"',
])
def test_redact_text_removes_secret_entirely(text):
    out = redact_text(text)
    assert MASK in out
    assert SECRET not in out and SECRET[:4] not in out and SECRET[-4:] not in out


def test_redact_private_key_and_known_secret():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEabcdef\n-----END RSA PRIVATE KEY-----"
    assert "MIIEabcdef" not in redact_text(pem)
    assert "zzz-opaque" not in redact_text("value zzz-opaque here", ["zzz-opaque"])


def test_redact_headers_keeps_cookie_attributes():
    h = redact_headers({"Set-Cookie": "sid=abc123; Secure; HttpOnly", "Authorization": "Basic Zm9v", "Server": "nginx"})
    assert h == {"Set-Cookie": f"sid={MASK}; Secure; HttpOnly", "Authorization": MASK, "Server": "nginx"}


# ----------------------------------------------------------------------------- network safety
@pytest.mark.parametrize("ip,public", [
    ("93.184.216.34", True), ("127.0.0.1", False), ("10.0.0.5", False), ("192.168.1.1", False),
    ("169.254.169.254", False), ("::1", False), ("fe80::1", False), ("::ffff:127.0.0.1", False),
    ("0.0.0.0", False), ("100.64.0.1", False), ("224.0.0.1", False),
])
def test_is_public_ip(ip, public):
    assert is_public_ip(ip) is public


def test_host_scope_matching():
    assert host_in_scope("Example.com.", ["example.com"])
    assert host_in_scope("a.example.com", ["*.example.com"])
    assert not host_in_scope("example.com", ["*.example.com"])
    assert not host_in_scope("evilexample.com", ["example.com"])
    assert not host_in_scope("example.com.evil.net", ["example.com"])


def ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="hi", headers={"X-Seen-Host": request.headers["host"]})


async def test_http_pins_ip_and_sends_host_header(make_http):
    seen = {}

    def handler(request):
        seen["url"], seen["host"], seen["sni"] = str(request.url), request.headers["host"], request.extensions.get("sni_hostname")
        return httpx.Response(200, text="ok")

    client = make_http(handler)
    resp = await client.get("https://example.com/path?x=1")
    assert resp.status == 200 and resp.resolved_ip == "93.184.216.34"
    assert seen == {"url": "https://93.184.216.34/path?x=1", "host": "example.com", "sni": "example.com"}


async def test_http_out_of_scope_host_rejected(make_http):
    client = make_http(ok)
    with pytest.raises(ScopeError, match="not in the authorized scope"):
        await client.get("https://other.example.org/")


async def test_http_private_address_blocked_unless_allowed(make_http):
    async def private(host, port):
        return ["93.184.216.34", "10.0.0.7"]  # one private record poisons the name

    with pytest.raises(ScopeError, match="non-public"):
        await make_http(ok, resolver=private).get("https://example.com/")
    with pytest.raises(ScopeError, match="non-public"):
        await make_http(ok, hosts=("127.0.0.1",)).get("http://127.0.0.1:8000/")
    resp = await make_http(ok, hosts=("127.0.0.1",), allow_private=True).get("http://127.0.0.1:8000/")
    assert resp.headers["x-seen-host"] == "127.0.0.1:8000"


async def test_http_unsafe_method_needs_opt_in(make_http):
    with pytest.raises(ScopeError, match="active check"):
        await make_http(ok).request("POST", "https://example.com/")
    assert (await make_http(ok, allow_active=True).request("POST", "https://example.com/")).status == 200


async def test_http_rejects_bad_urls_and_no_network(make_http, settings):
    client = make_http(ok)
    for url in ("ftp://example.com/", "file:///etc/passwd", "https://user:pw@example.com/"):
        with pytest.raises(ScopeError):
            await client.get(url)
    settings.no_network = True
    with pytest.raises(NetworkDisabledError):
        await client.get("https://example.com/")


async def test_http_redirects_follow_in_scope_only(make_http):
    def handler(request):
        path = request.url.path
        if path == "/a":
            return httpx.Response(302, headers={"Location": "/b"})
        if path == "/b":
            return httpx.Response(302, headers={"Location": "https://evil.example.net/steal"})
        return httpx.Response(200, text="final")

    resp = await make_http(handler).get("https://example.com/a", follow_redirects=True)
    # stopped at the hop that pointed out of scope; never contacted evil.example.net
    assert resp.status == 302 and resp.url == "https://example.com/b"
    assert resp.headers["location"] == "https://evil.example.net/steal"
    assert [h.url for h in resp.history] == ["https://example.com/a"]


async def test_http_redirect_loop_and_size_cap(make_http, settings):
    loop = make_http(lambda r: httpx.Response(302, headers={"Location": "/again"}))
    with pytest.raises(ScopeError, match="too many redirects"):
        await loop.get("https://example.com/", follow_redirects=True)
    settings.http.max_response_bytes = 100
    big = await make_http(lambda r: httpx.Response(200, content=b"A" * 5000)).get("https://example.com/")
    assert len(big.body) == 100 and big.truncated


# ----------------------------------------------------------------------------- database / store
def test_migrations_are_versioned_and_idempotent(tmp_path):
    path = tmp_path / "m.db"
    Database(path).dispose()
    db = Database(path)  # reopening applies nothing new
    with db.engine.connect() as conn:
        assert conn.exec_driver_sql("select max(version), count(*) from schema_version").one() == (3, 3)
        assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
    assert db.integrity_ok()
    backup = db.backup(tmp_path / "bk" / "copy.db")
    assert Database(backup).integrity_ok()


def test_corrupted_database_reports_clean_error(tmp_path):
    from vulnix.core.errors import VulnixError

    path = tmp_path / "corrupt.db"
    path.write_bytes(b"this is not a sqlite database" * 50)
    with pytest.raises(VulnixError, match="cannot open database"):
        Database(path)


def test_store_cve_epss_kev_merge_without_duplicates(store):
    rec = CveRecord(cve_id="CVE-2021-44228", description="log4j", last_modified="2024-01-01", cvss_score=10.0,
                    cpe_matches=[CpeMatch(criteria="cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", version_start_including="2.0", version_end_excluding="2.15.0")])
    assert store.upsert_cves([rec, rec]) == (1, 0)
    assert store.upsert_cves([rec]) == (0, 0)  # unchanged upstream
    rec.last_modified = "2024-02-02"
    assert store.upsert_cves([rec]) == (0, 1)
    store.upsert_epss([EpssRecord(cve_id="CVE-2021-44228", score=0.97, percentile=0.99, date="2026-01-01")])
    store.apply_kev([KevRecord(cve_id="CVE-2021-44228", name="Log4Shell", date_added="2021-12-10", due_date="2021-12-24")])
    got = store.get_cve("cve-2021-44228")
    assert got.cvss_score == 10.0 and got.epss_score == 0.97 and got.kev and len(got.cpe_matches) == 1
    assert got.cpe_matches[0].product == "log4j"
    assert [c.cve_id for c in store.cves_for_product("log4j", "apache")] == ["CVE-2021-44228"]
    store.apply_kev([])  # removed from the catalog upstream
    assert store.get_cve("CVE-2021-44228").kev is False
    # EPSS-only row has no NVD data and is reported as such
    store.upsert_epss([EpssRecord(cve_id="CVE-2020-0001", score=0.1, percentile=0.5, date="2026-01-01")])
    assert store.get_cve("CVE-2020-0001").has_nvd_data is False
    assert store.cves_missing_nvd(["CVE-2020-0001", "CVE-2021-44228", "CVE-1999-0001"]) == ["CVE-1999-0001", "CVE-2020-0001"]
    assert store.cves_missing_epss(["CVE-2020-0001", "CVE-1999-0001"], timedelta(hours=1)) == ["CVE-1999-0001"]


def test_store_advisories_lookup_by_normalized_package(store):
    adv = AdvisoryRecord(
        advisory_id="GHSA-xxxx-yyyy-zzzz", source="osv", summary="Django SQLi", modified="2026-01-01",
        aliases=["CVE-2024-1111"], cve_ids=["CVE-2024-1111", "not-a-cve"],
        affected=[AffectedPackage(ecosystem="PyPI", package="Django", ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.2.1"}]}], fixed=["4.2.1"]),
                  AffectedPackage(ecosystem="npm", package="django", ranges=[])],
    )
    assert store.upsert_advisories([adv]) == (1, 0)
    assert store.upsert_advisories([adv]) == (0, 0)
    got = store.advisories_for_package("PyPI", "django")
    assert len(got) == 1 and got[0].cve_ids == ["CVE-2024-1111"] and len(got[0].affected) == 1
    assert store.advisories_for_package("PyPI", "Django_") == [] and store.advisories_for_package("Maven", "django") == []
    assert [a.advisory_id for a in store.advisories_for_cve("CVE-2024-1111")] == ["GHSA-xxxx-yyyy-zzzz"]
    assert store.advisory_modified(["GHSA-xxxx-yyyy-zzzz", "GHSA-none"]) == {"GHSA-xxxx-yyyy-zzzz": "2026-01-01"}
    adv.withdrawn = "2026-02-01"
    adv.modified = "2026-02-01"
    store.upsert_advisories([adv])
    assert store.advisories_for_package("PyPI", "django") == []
    assert store.search("django")["advisories"]


def test_store_exploits_sync_and_offline_search(store):
    a = ExploitRecord(edb_id=50592, title="Apache Log4j 2 - Remote Code Execution (RCE)", type="remote", platform="java",
                      verified=True, date_published="2021-12-14", date_updated="2021-12-14", cve_ids=["CVE-2021-44228"])
    b = ExploitRecord(edb_id=1, title="nginx 1.3.9 - 100%_weird Overflow", type="dos", platform="linux")
    assert store.replace_exploits([a, b]) == (2, 0)
    assert store.replace_exploits([a, b]) == (0, 0)
    assert [e.edb_id for e in store.search_exploits("log4j rce")] == [50592]
    assert [e.edb_id for e in store.search_exploits("CVE-2021-44228")] == [50592]
    assert [e.edb_id for e in store.search_exploits("50592")] == [50592]
    assert [e.edb_id for e in store.search_exploits("100%_weird")] == [1]  # LIKE wildcards are literal
    assert [e.edb_id for e in store.search_exploits("%")] == [1]  # literal percent, not match-all
    assert store.exploits_for_cves(["cve-2021-44228"])["CVE-2021-44228"][0].verified is True
    assert store.replace_exploits([a]) == (0, 0) and store.search_exploits("nginx") == []  # removed upstream


def test_store_sync_history_and_health(store):
    hid = store.begin_sync("kev")
    store.finish_sync(hid, "failed", error="boom")
    st = {s["name"]: s for s in store.source_status()}
    assert st["kev"]["status"] == "failed" and st["kev"]["consecutive_failures"] == 1 and st["kev"]["last_success"] is None
    hid = store.begin_sync("kev")
    store.finish_sync(hid, "ok", added=3, cursor={"etag": "abc"})
    st = {s["name"]: s for s in store.source_status()}
    assert st["kev"]["status"] == "ok" and st["kev"]["consecutive_failures"] == 0 and st["kev"]["cursor"] == {"etag": "abc"}
    assert set(st) == {"nvd", "osv", "ghsa", "kev", "epss", "exploitdb", "cveorg"}
    assert [h["status"] for h in store.sync_history()] == ["ok", "failed"]


def test_store_http_cache_expiry(store):
    store.cache_put("k", "https://x", 200, b"body", ttl=timedelta(hours=1), etag='"e"')
    assert store.cache_get("k")["fresh"] and store.cache_get("k")["etag"] == '"e"'
    store.cache_put("k", "https://x", 200, b"body2", ttl=timedelta(seconds=-5))
    assert store.cache_get("k")["fresh"] is False and store.cache_get("k")["body"] == b"body2"
    assert store.cache_purge(timedelta(0)) == 1 and store.cache_get("k") is None
    store.record_lookup("PyPI", "Django", "4.2.0", ["GHSA-a"])
    assert store.lookup_age("PyPI", "django", "4.2.0") < timedelta(seconds=5)
    assert store.lookup_age("PyPI", "django", "4.2.1") is None


# ----------------------------------------------------------------------------- risk
def _f(**kw) -> Finding:
    base = {"rule_id": "R", "title": "t", "category": Category.DEPENDENCY, "severity": Severity.HIGH, "confidence": Confidence.HIGH,
                "status": FindingStatus.CONFIRMED, "target": "x"}
    return Finding(**{**base, **kw})


def test_risk_score_is_explained_and_keeps_original_severity():
    plain = score_finding(_f(intel=Intel(cvss_score=7.5, cvss_source="nvd")))
    assert plain.score == 47.0 and plain.priority == "P3"  # 75*0.6 + 0 + 2
    kev = score_finding(_f(intel=Intel(cvss_score=7.5, known_exploited=True, epss_score=0.1)))
    assert kev.score == 77.0 and any("CISA KEV" in r for r in kev.rationale)
    epss = score_finding(_f(intel=Intel(cvss_score=7.5, epss_score=0.9, public_exploits=[{"verified": False}])))
    assert epss.factors["exploitation"] == 27.0
    exploit = score_finding(_f(intel=Intel(cvss_score=7.5, epss_score=0.01, public_exploits=[{"verified": True}])))
    assert exploit.factors["exploitation"] == 15.0 and any("does not prove" in r for r in exploit.rationale)
    assert plain.score < exploit.score < epss.score < kev.score
    f = _f()
    f.risk = score_finding(f)
    assert f.severity is Severity.HIGH  # severity untouched by scoring


def test_risk_evidence_and_exposure_modifiers():
    low_conf = score_finding(_f(confidence=Confidence.LOW, status=FindingStatus.POTENTIAL))
    assert low_conf.score < score_finding(_f()).score
    assert score_finding(_f(status=FindingStatus.NOT_AFFECTED)).score == 0
    runtime = score_finding(_f(status=FindingStatus.RUNTIME_EXPOSURE_CONFIRMED))
    assert runtime.factors["exposure"] == 10
    live_public = score_finding(_f(category=Category.TLS), internet_facing=True)
    live_private = score_finding(_f(category=Category.TLS), internet_facing=False)
    assert live_public.score > live_private.score
    assert score_finding(_f(), business_criticality="high").score > score_finding(_f()).score
    assert score_finding(_f(severity=Severity.CRITICAL, intel=Intel(cvss_score=10, known_exploited=True)), business_criticality="high").score == 100.0


# ----------------------------------------------------------------------------- orchestrator
class _Good(Scanner):
    name, title, kind = "t-good", "good", ScanKind.SOURCE

    async def run(self, ctx):
        ev = [Evidence(type=EvidenceType.FILE, description="d", file="a.py", line=3)]
        return [
            _f(rule_id="A", severity=Severity.LOW, evidence=ev),
            _f(rule_id="A", severity=Severity.LOW, evidence=[ev[0].model_copy(update={"description": "second view"})]),
            _f(rule_id="B", severity=Severity.CRITICAL),
            _f(rule_id="OFF", severity=Severity.HIGH),
            _f(rule_id="I", severity=Severity.INFO),
        ]


class _Boom(Scanner):
    name, title, kind = "t-boom", "boom", ScanKind.SOURCE

    async def run(self, ctx):
        raise RuntimeError("kaput")


class _Live(Scanner):
    name, title, kind = "t-live", "live", ScanKind.LIVE

    async def run(self, ctx):
        return []


@pytest.fixture
def test_scanners():
    for cls in (_Good, _Boom, _Live):
        _REGISTRY[cls.name] = cls
    yield
    for cls in (_Good, _Boom, _Live):
        _REGISTRY.pop(cls.name, None)


async def test_orchestrator_isolates_failures_dedups_and_orders(settings, tmp_path, test_scanners, db):
    settings.disabled_rules = ["OFF"]
    settings.min_severity = "LOW"
    ctx = ScanContext(settings=settings, root=tmp_path)
    report = await run_scan(ctx, ["t-good", "t-boom", "t-live", "nope"], command="all", target=str(tmp_path))
    mods = {m.name: m for m in report.modules}
    assert mods["t-good"].status == "ok" and mods["t-boom"].status == "failed" and "kaput" in mods["t-boom"].reason
    assert mods["t-live"].status == "skipped" and mods["nope"].status == "skipped"
    assert report.status == "partial"
    assert [(f.finding_id, f.rule_id) for f in report.findings] == [("SEC-00001", "B"), ("SEC-00002", "A")]
    assert len(report.findings[1].evidence) == 2  # duplicate merged, evidence kept
    assert all(f.scanner == "t-good" and f.risk is not None for f in report.findings)
    assert report.summary["by_severity"]["CRITICAL"] == 1 and report.max_severity() is Severity.CRITICAL

    repo = ScanRepository(db)
    run_id = repo.save(report, project_identifier=str(tmp_path), project_name="p", asset_type="directory")
    repo.save(report, project_identifier=str(tmp_path), project_name="p", asset_type="directory")  # same project reused
    loaded = repo.load(run_id)
    assert [f.model_dump() for f in loaded.findings] == [f.model_dump() for f in report.findings]
    assert repo.latest_run_id() == run_id + 1 and len(repo.list_runs()) == 2
    with db.engine.connect() as conn:
        assert conn.exec_driver_sql("select count(*) from projects").scalar_one() == 1
        assert conn.exec_driver_sql("select count(*) from evidence").scalar_one() == 4


def test_finding_ids_are_stable_across_scans_of_a_project(settings, tmp_path, db):
    from vulnix.core.orchestrator import ScanReport
    from vulnix.database.session import utcnow

    repo, ctx = ScanRepository(db), ScanContext(settings=settings, root=tmp_path)

    def scan(project: str, *findings: Finding) -> dict[str, str]:
        report = ScanReport(command="all", target=project, profile="standard", started_at=utcnow(),
                            findings=finalize_findings(list(findings), ctx))
        repo.assign_ids(report.findings, project)
        run_id = repo.save(report, project_identifier=project, project_name="p", asset_type="directory")
        loaded = repo.load(run_id)
        assert [f.finding_id for f in loaded.findings] == [f.finding_id for f in report.findings]  # rank order survives
        return {f.rule_id: f.finding_id for f in report.findings}

    def crit():
        return _f(rule_id="CRIT", severity=Severity.CRITICAL)

    def high():
        return _f(rule_id="HIGH")

    def low():
        return _f(rule_id="LOW", severity=Severity.LOW)

    first = scan("proj", crit(), high(), low())
    assert first == {"CRIT": "SEC-00001", "HIGH": "SEC-00002", "LOW": "SEC-00003"}
    assert scan("proj", crit(), high(), low()) == first  # unchanged project: unchanged ids
    # the top finding is fixed: the others keep their ids instead of moving up
    assert scan("proj", high(), low()) == {"HIGH": "SEC-00002", "LOW": "SEC-00003"}
    # a new finding that outranks everything gets a fresh id, never the id of the fixed one
    assert scan("proj", _f(rule_id="NEW", severity=Severity.CRITICAL), high(), low()) == {
        "NEW": "SEC-00004", "HIGH": "SEC-00002", "LOW": "SEC-00003"}
    # the fixed finding comes back: it is recognised
    assert scan("proj", crit(), low())["CRIT"] == "SEC-00001"
    # another project has its own numbering
    assert scan("other", low()) == {"LOW": "SEC-00001"}


async def test_orchestrator_all_failed_is_failed(settings, tmp_path, test_scanners):
    report = await run_scan(ScanContext(settings=settings, root=tmp_path), ["t-boom"], command="x", target="t")
    assert report.status == "failed" and finalize_findings([], ScanContext(settings=settings)) == []


def test_iter_files_respects_excludes_and_symlinks(settings, tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x")
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "index.js").write_text("x")
    (tmp_path / "bin.dat").write_bytes(b"\x00\x01")
    (tmp_path / "link.py").symlink_to(tmp_path / "src" / "app.py")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "x.py").write_text("x")
    settings.excludes.append("docs/*")
    ctx = ScanContext(settings=settings, root=tmp_path)
    assert [ctx.rel(p) for p in ctx.iter_files(suffixes=[".py", ".js"])] == ["src/app.py"]
    assert ctx.read_text(tmp_path / "bin.dat") is None and ctx.read_text(tmp_path / "missing") is None
    settings.max_file_bytes = 0
    assert ctx.read_text(tmp_path / "src" / "app.py") is None


def test_same_secret_reported_by_several_engines_becomes_one_finding(settings):
    def secret(rule, sev, line=7, scanner="x", tags=()):
        return Finding(rule_id=rule, title=rule, category=Category.SECRET, severity=sev, target="app.py", scanner=scanner, tags=list(tags),
                       evidence=[Evidence(type=EvidenceType.CODE, description="d", file="app.py", line=line, snippet="k = [REDACTED]")])

    found = finalize_findings([
        secret("SECRET-GENERIC-API-KEY", Severity.MEDIUM), secret("SAST-PY-HARDCODED-CREDENTIAL", Severity.HIGH),
        secret("SECRET-GITHUB-TOKEN", Severity.MEDIUM, line=9), secret("SECRET-GENERIC-API-KEY", Severity.HIGH, line=9),
        secret("SECRET-GENERIC-PASSWORD", Severity.MEDIUM, line=20),  # alone on its line: kept
        secret("SECRET-GENERIC-PASSWORD", Severity.MEDIUM, line=7, tags=["git-history"]),  # history findings are separate facts
        secret("SAST-PY-SQLI", Severity.HIGH, line=7),  # not a secret rule: untouched
    ], ScanContext(settings=settings))
    got = sorted((f.rule_id, f.evidence[0].line, f.severity.value, "git-history" in f.tags) for f in found)
    assert got == [
        ("SAST-PY-HARDCODED-CREDENTIAL", 7, "HIGH", False), ("SAST-PY-SQLI", 7, "HIGH", False), ("SECRET-GENERIC-PASSWORD", 7, "MEDIUM", True),
        ("SECRET-GENERIC-PASSWORD", 20, "MEDIUM", False), ("SECRET-GITHUB-TOKEN", 9, "HIGH", False),
    ]
    kept = next(f for f in found if f.rule_id == "SECRET-GITHUB-TOKEN")
    assert kept.tags == ["also-detected-by:SECRET-GENERIC-API-KEY"]  # the most specific description wins, highest severity kept


@pytest.mark.parametrize("text", [
    "rejectUnauthorized: false", "credentials: true,", "const agent = new https.Agent({ rejectUnauthorized: false });",
    "token_expiry = 3600", "PASSWORD_MIN_LENGTH=12", "allow_credentials=True)", "authorized = check(user)",
])
def test_redaction_leaves_flags_and_settings_readable(text):
    assert redact_text(text) == text


@pytest.mark.parametrize("text,secret", [
    ("auth_token = 'zzTopSecretValue99'", "zzTopSecretValue99"), ("dbPassword: hunter2hunter2", "hunter2hunter2"),
    ("credentials = 'user:pw-12345678'", "pw-12345678"), ("passphrase=correcthorsebattery", "correcthorsebattery"),
    ("api-key: 123456789012345", "123456789012345"), ("secret = truely-not-a-boolean", "truely-not-a-boolean"),
])
def test_redaction_still_masks_real_values(text, secret):
    assert secret not in redact_text(text) and MASK in redact_text(text)


async def test_scanner_module_that_fails_to_import_is_reported_as_failed(settings, tmp_path, monkeypatch):
    from vulnix.core import scanner as registry

    monkeypatch.setitem(registry.LOAD_ERRORS, "vulnix.scanners.dependencies.scanner", "ImportError: cannot import name 'hygiene'")
    monkeypatch.setattr(registry, "all_scanners", dict)
    monkeypatch.setattr("vulnix.core.orchestrator.all_scanners", dict)
    report = await run_scan(ScanContext(settings=settings, root=tmp_path), ["dependencies", "nope"], command="x", target="t")
    mods = {m.name: m for m in report.modules}
    assert mods["dependencies"].status == "failed" and "cannot import name 'hygiene'" in mods["dependencies"].reason
    assert mods["nope"].status == "skipped" and report.status == "failed"


def test_log_line_is_withheld_when_redaction_fails(monkeypatch):
    import logging

    from vulnix.utils import logging as vlog

    def boom(_):
        raise RuntimeError("regex engine exploded")

    monkeypatch.setattr(vlog, "redact_text", boom)
    record = logging.LogRecord("vulnix.x", logging.INFO, "f", 1, "password=%s", ("hunter2hunter2",), None)
    assert vlog.RedactingFilter().filter(record) is True
    assert "hunter2" not in record.getMessage() and "withheld" in record.getMessage()


def test_virtualenvs_and_gitignored_directories_are_skipped_but_ignored_files_are_not(settings, tmp_path):
    for rel in ("src/app.py", ".weird-venv/lib/x.py", "vendored/tool/y.py", "build-out/z.py", "sub/cache/k.py", ".env", "keep/.env"):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x")
    (tmp_path / ".weird-venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    (tmp_path / ".gitignore").write_text("# comment\nvendored/\n/build-out\ncache\n.env\n!keep/.env\n")
    ctx = ScanContext(settings=settings, root=tmp_path)
    assert [ctx.rel(p) for p in ctx.iter_files()] == [".env", ".gitignore", "keep/.env", "src/app.py"]
    note = next(n for n in ctx.inventory.notes if n.startswith("Not scanned"))
    assert ".weird-venv (virtual environment)" in note and "vendored (.gitignore)" in note and "--include-ignored" in note
    assert sum(n.startswith("Not scanned") for n in ctx.inventory.notes) == 1  # one consolidated note
    settings.include_ignored = True
    everything = [ctx.rel(p) for p in ScanContext(settings=settings, root=tmp_path).iter_files()]
    assert ".weird-venv/lib/x.py" in everything and "vendored/tool/y.py" in everything and "sub/cache/k.py" in everything


def test_permission_checks_only_where_modes_are_real(monkeypatch):
    from vulnix.scanners.infrastructure import permissions

    monkeypatch.setattr(permissions, "filesystem_type", lambda path: "fuseblk")
    assert permissions.modes_are_meaningful("/media/x") is False
    monkeypatch.setattr(permissions, "filesystem_type", lambda path: "ext4")
    assert permissions.modes_are_meaningful("/home/x") is True
    monkeypatch.setattr(permissions, "filesystem_type", lambda path: None)
    assert permissions.modes_are_meaningful("/x") is True  # unknown: keep checking


def test_data_directory_follows_the_platform_convention(monkeypatch, tmp_path):
    from vulnix.core.config import default_data_dir

    monkeypatch.delenv("VULNIX_HOME", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "AppData" / "Local"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert default_data_dir(windows=True) == tmp_path / "AppData" / "Local" / "vulnix"
    assert default_data_dir(windows=False) == tmp_path / "xdg" / "vulnix"
    monkeypatch.setenv("VULNIX_HOME", str(tmp_path / "custom"))
    assert default_data_dir(windows=True) == default_data_dir(windows=False) == tmp_path / "custom"


def test_excludes_from_a_config_file_add_to_the_built_in_list(tmp_path):
    from vulnix.core.config import DEFAULT_EXCLUDES, load_settings

    config = tmp_path / "vulnix.yaml"
    config.write_text("excludes:\n  - docs/*\n  - node_modules\n", encoding="utf-8")
    excludes = load_settings(config).excludes
    assert excludes[: len(DEFAULT_EXCLUDES)] == list(DEFAULT_EXCLUDES) and excludes[-1] == "docs/*"
    assert excludes.count("node_modules") == 1


def test_no_network_keeps_the_ai_provider_off_even_with_a_key(monkeypatch):
    from vulnix.cli.ai import make_provider
    from vulnix.core.config import Settings

    monkeypatch.setenv("GROQ_API_KEY", "gsk_" + "unit" * 8)
    assert make_provider(Settings(no_network=True)) is None
    assert make_provider(Settings()) is not None
