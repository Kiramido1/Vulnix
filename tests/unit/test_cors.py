import httpx

from vulnix.core.scanner import ScanContext
from vulnix.models import Category, EvidenceType, FindingStatus, Severity
from vulnix.scanners.cors.analyzer import Probe, analyze_cors
from vulnix.scanners.cors.scanner import CorsScanner, build_probe_requests

URL = "https://example.com/api"
EVIL = "https://vulnix-probe.example"
OWN = "https://example.com"
ORIGINS = {
    "arbitrary": EVIL,
    "null": "null",
    "same-origin": OWN,
    "http-downgrade": "http://example.com",
    "prefix-lookalike": "https://example.com.vulnix-probe.example",
    "suffix-lookalike": "https://vulnix-probe-example.com",
    "subdomain": "https://sub.example.com",
}


def probe_set(policy, *, preflight=None, sensitive=False, vary="Origin"):
    """Hand-built probes: policy(origin) -> (acao tuple, acac) for GETs; preflight -> Probe kwargs."""
    probes = [Probe("baseline", None, "GET", 200, *policy(None), vary=vary, sensitive=sensitive)]
    for kind, origin in ORIGINS.items():
        acao, acac = policy(origin)
        probes.append(Probe(kind, origin, "GET", 200, acao, acac, vary=vary))
    probes.append(Probe("preflight", EVIL, "OPTIONS", 204, **(preflight or {})))
    return probes


def rules(probes, url=URL):
    return {f.rule_id: f for f in analyze_cors(url, probes)}


def allowlist(origin):
    return ((origin,), "true") if origin in (OWN, "https://partner.example.net") else ((), None)


def reflect(creds):
    return lambda origin: ((origin,), creds) if origin else ((), None)


# -- analyzer ----------------------------------------------------------------------------------
def test_no_cors_headers_no_findings():
    assert analyze_cors(URL, probe_set(lambda origin: ((), None))) == []
    assert analyze_cors(URL, []) == []


def test_restricted_allowlist_server_is_clean():
    assert rules(probe_set(allowlist)) == {}


def test_reflected_origin_with_credentials():
    probes = probe_set(reflect("true"), preflight={"acao": (EVIL,), "acac": "true", "acam": "GET, POST", "vary": "Origin"})
    r = rules(probes)
    assert set(r) == {"CORS-REFLECTED-ORIGIN-CREDENTIALS"}
    f = r["CORS-REFLECTED-ORIGIN-CREDENTIALS"]
    assert f.severity is Severity.HIGH and f.status is FindingStatus.CONFIRMED and f.category is Category.CORS
    assert f.cwe_ids == ["CWE-942"] and f.target == URL
    assert (
        "the server answered GET with Origin: https://vulnix-probe.example with "
        "Access-Control-Allow-Origin: https://vulnix-probe.example and Access-Control-Allow-Credentials: true"
    ) in f.description
    e = f.evidence[0]
    assert e.type is EvidenceType.HTTP_EXCHANGE
    assert e.data["request"] == {"method": "GET", "origin": "https://vulnix-probe.example"}
    assert e.data["response_headers"] == {
        "Access-Control-Allow-Origin": ["https://vulnix-probe.example"],
        "Access-Control-Allow-Credentials": "true",
        "Vary": "Origin",
    }


def test_reflected_origin_without_credentials_severity_depends_on_baseline():
    pre = {"acao": (EVIL,), "vary": "Origin"}
    low = rules(probe_set(reflect(None), preflight=pre))
    assert set(low) == {"CORS-REFLECTED-ORIGIN"} and low["CORS-REFLECTED-ORIGIN"].severity is Severity.LOW
    medium = rules(probe_set(reflect(None), preflight=pre, sensitive=True))
    assert medium["CORS-REFLECTED-ORIGIN"].severity is Severity.MEDIUM
    # "True" is not the literal the Fetch standard requires, so credentials are not enabled
    assert "CORS-REFLECTED-ORIGIN" in rules(probe_set(reflect("True"), preflight=pre))


def test_wildcard_public_api_is_info():
    star = lambda origin: (("*",), None)
    r = rules(probe_set(star, preflight={"acao": ("*",), "acam": "GET, HEAD"}, vary=None))
    assert set(r) == {"CORS-WILDCARD"} and r["CORS-WILDCARD"].severity is Severity.INFO
    assert "legitimately" in r["CORS-WILDCARD"].description
    sensitive = rules(probe_set(star, preflight={"acao": ("*",)}, sensitive=True, vary=None))
    assert sensitive["CORS-WILDCARD"].severity is Severity.LOW


def test_wildcard_with_credentials():
    r = rules(probe_set(lambda origin: (("*",), "true"), preflight={"acao": ("*",)}, vary=None))
    assert set(r) == {"CORS-WILDCARD-CREDENTIALS"} and r["CORS-WILDCARD-CREDENTIALS"].severity is Severity.LOW
    assert "browsers refuse" in r["CORS-WILDCARD-CREDENTIALS"].description


def test_null_origin():
    def policy(creds):
        return lambda origin: ((origin,), creds) if origin in (OWN, "null") else ((), None)

    with_creds = rules(probe_set(policy("true")))
    assert set(with_creds) == {"CORS-NULL-ORIGIN"} and with_creds["CORS-NULL-ORIGIN"].severity is Severity.HIGH
    assert "Origin: null with Access-Control-Allow-Origin: null" in with_creds["CORS-NULL-ORIGIN"].description
    assert rules(probe_set(policy(None)))["CORS-NULL-ORIGIN"].severity is Severity.LOW


def test_http_origin_trusted_only_matters_for_https_target():
    def policy(origin):
        return ((origin,), "true") if origin in (OWN, "http://example.com") else ((), None)

    r = rules(probe_set(policy))
    assert set(r) == {"CORS-HTTP-ORIGIN-TRUSTED"} and r["CORS-HTTP-ORIGIN-TRUSTED"].severity is Severity.MEDIUM
    assert rules(probe_set(policy), url="http://example.com/api") == {}


def test_suffix_match_bug():
    def endswith(origin):  # the classic origin.endswith("example.com") bug
        return ((origin,), "true") if origin and origin.endswith("example.com") else ((), None)

    r = rules(probe_set(endswith))
    f = r["CORS-PREFIX-SUFFIX-MATCH"]
    assert f.severity is Severity.HIGH and f.cwe_ids == ["CWE-346"]
    assert [e.data["request"]["origin"] for e in f.evidence] == ["https://vulnix-probe-example.com"]
    # the same bug also trusts subdomains and the http:// origin
    assert set(r) == {"CORS-PREFIX-SUFFIX-MATCH", "CORS-SUBDOMAIN-TRUST", "CORS-HTTP-ORIGIN-TRUSTED"}


def test_prefix_match_bug_without_credentials():
    def startswith(origin):
        return ((origin,), None) if origin and origin.startswith("https://example.com") else ((), None)

    f = rules(probe_set(startswith))["CORS-PREFIX-SUFFIX-MATCH"]
    assert f.severity is Severity.LOW
    assert [e.data["request"]["origin"] for e in f.evidence] == ["https://example.com.vulnix-probe.example"]


def test_subdomain_trust():
    def policy(creds):
        return lambda origin: ((origin,), creds) if origin in (OWN, "https://sub.example.com") else ((), None)

    assert rules(probe_set(policy(None)))["CORS-SUBDOMAIN-TRUST"].severity is Severity.INFO
    r = rules(probe_set(policy("true")))
    assert set(r) == {"CORS-SUBDOMAIN-TRUST"} and r["CORS-SUBDOMAIN-TRUST"].severity is Severity.LOW


def test_preflight_permissive_and_safe_variants():
    star = lambda origin: (("*",), None)
    r = rules(probe_set(star, preflight={"acao": ("*",), "acam": "GET, PUT, DELETE", "acah": "Content-Type"}, vary=None))
    assert r["CORS-PREFLIGHT-PERMISSIVE"].severity is Severity.LOW
    assert "DELETE, PUT" in r["CORS-PREFLIGHT-PERMISSIVE"].description
    pre = r["CORS-PREFLIGHT-PERMISSIVE"].evidence[0].data
    assert pre["request"]["method"] == "OPTIONS" and pre["status"] == 204
    strong = rules(probe_set(reflect(None), preflight={"acao": (EVIL,), "acah": "authorization, x-vulnix-probe", "vary": "Origin"}))
    assert strong["CORS-PREFLIGHT-PERMISSIVE"].severity is Severity.MEDIUM
    # read-only methods for anyone: fine
    assert "CORS-PREFLIGHT-PERMISSIVE" not in rules(probe_set(star, preflight={"acao": ("*",), "acam": "GET, HEAD, OPTIONS"}, vary=None))
    # dangerous methods, but only advertised without allowing the arbitrary origin: fine
    assert rules(probe_set(allowlist, preflight={"acam": "GET, PUT, DELETE"})) == {}


def test_missing_vary_origin():
    r = rules(probe_set(allowlist, vary="Accept-Encoding"))
    assert set(r) == {"CORS-MISSING-VARY-ORIGIN"} and r["CORS-MISSING-VARY-ORIGIN"].severity is Severity.LOW
    assert rules(probe_set(allowlist, vary="Accept-Encoding, origin")) == {}
    # a fixed single origin does not vary, so Vary is not needed
    assert rules(probe_set(lambda origin: (("https://app.example.org",), None), vary=None)) == {}


def test_multiple_acao_values_are_rejected_by_browsers():
    two_lines = rules(probe_set(lambda origin: ((OWN, "https://b.example.org"), None), vary=None))
    assert set(two_lines) == {"CORS-INCONSISTENT"} and two_lines["CORS-INCONSISTENT"].severity is Severity.LOW
    listed = rules(probe_set(lambda origin: ((f"{OWN}, https://b.example.org",), None), vary=None))
    assert set(listed) == {"CORS-INCONSISTENT"}
    # a reflected origin inside a list is not usable by a browser: no reflection finding
    both = rules(probe_set(lambda origin: ((origin, "*") if origin else (), "true")))
    assert "CORS-REFLECTED-ORIGIN-CREDENTIALS" not in both and "CORS-INCONSISTENT" in both


def test_get_and_preflight_disagree():
    r = rules(probe_set(reflect(None), preflight={}))
    assert r["CORS-INCONSISTENT"].severity is Severity.INFO and len(r["CORS-INCONSISTENT"].evidence) == 2
    other_way = rules(probe_set(allowlist, preflight={"acao": (EVIL,), "acam": "GET", "vary": "Origin"}))
    assert set(other_way) == {"CORS-INCONSISTENT"}
    # a server that does not implement OPTIONS (405) is not a CORS disagreement
    probes = probe_set(reflect(None))[:-1] + [Probe("preflight", EVIL, "OPTIONS", 405)]
    assert "CORS-INCONSISTENT" not in rules(probes)


def test_long_max_age():
    pre = {"acam": "GET", "acma": "31536000"}
    assert rules(probe_set(allowlist, preflight=pre))["CORS-LONG-MAX-AGE"].severity is Severity.INFO
    assert rules(probe_set(allowlist, preflight={"acam": "GET", "acma": "600"})) == {}
    assert rules(probe_set(allowlist, preflight={"acam": "GET", "acma": "forever"})) == {}


# -- probe construction --------------------------------------------------------------------------
def test_probe_requests_for_https_host():
    reqs = build_probe_requests("https://shop.example.com:8443/api?x=1")
    assert [(k, m, h["Origin"]) for k, m, h in reqs] == [
        ("arbitrary", "GET", "https://vulnix-probe.example"),
        ("null", "GET", "null"),
        ("same-origin", "GET", "https://shop.example.com:8443"),
        ("http-downgrade", "GET", "http://shop.example.com"),
        ("prefix-lookalike", "GET", "https://shop.example.com.vulnix-probe.example"),
        ("suffix-lookalike", "GET", "https://vulnix-probe-shop.example.com"),
        ("subdomain", "GET", "https://sub.shop.example.com"),
        ("preflight", "OPTIONS", "https://vulnix-probe.example"),
    ]
    assert reqs[-1][2]["Access-Control-Request-Method"] == "PUT"
    assert reqs[-1][2]["Access-Control-Request-Headers"] == "X-Vulnix-Probe, Authorization"


def test_probe_requests_skip_meaningless_origins():
    kinds = [k for k, _, _ in build_probe_requests("http://203.0.113.7/")]
    assert kinds == ["arbitrary", "null", "same-origin", "preflight"]


# -- scanner through the HTTP client ---------------------------------------------------------------
async def scan(make_http, settings, respond, url="https://example.com/api"):
    """Run the scanner against respond(origin, method, request) -> (status, header list)."""
    log = []

    def handler(request: httpx.Request) -> httpx.Response:
        log.append((request.method, request.headers["host"], request.url.host, request.url.path, request.headers.get("origin")))
        status, headers = respond(request.headers.get("origin"), request.method, request)
        return httpx.Response(status, headers=headers, text="{}")

    async with make_http(handler) as http:
        ctx = ScanContext(settings=settings, url=url, http=http)
        findings = await CorsScanner().run(ctx)
    assert {m for m, *_ in log} <= {"GET", "OPTIONS"}
    assert {host for _, host, *_ in log} == {"example.com"}  # only the target is ever contacted ...
    assert {ip for _, _, ip, *_ in log} == {"93.184.216.34"}  # ... on its pinned address
    return {f.rule_id: f for f in findings}, log, ctx


async def test_scanner_cors_not_enabled(make_http, settings):
    r, log, ctx = await scan(make_http, settings, lambda origin, method, request: (200, []))
    assert r == {}
    assert [(m, o) for m, _, _, _, o in log] == [
        ("GET", None),
        ("GET", "https://vulnix-probe.example"),
        ("GET", "null"),
        ("GET", "https://example.com"),
        ("GET", "http://example.com"),
        ("GET", "https://example.com.vulnix-probe.example"),
        ("GET", "https://vulnix-probe-example.com"),
        ("GET", "https://sub.example.com"),
        ("OPTIONS", "https://vulnix-probe.example"),
    ]
    assert len(ctx.inventory.notes) == 1 and "no Access-Control-* headers" in ctx.inventory.notes[0]


async def test_scanner_allowlist_server_clean(make_http, settings):
    def respond(origin, method, request):
        headers = [("Vary", "Origin")]
        if origin == "https://example.com":
            headers += [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
        return (204 if method == "OPTIONS" else 200), headers

    r, _, ctx = await scan(make_http, settings, respond)
    assert r == {} and ctx.inventory.notes == []


async def test_scanner_reflecting_server(make_http, settings):
    def respond(origin, method, request):
        if not origin:
            return 200, [("Set-Cookie", "sessionid=abc; Secure; HttpOnly")]
        headers = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
        if method == "OPTIONS":
            assert request.headers["access-control-request-method"] == "PUT"
            headers += [("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE"),
                        ("Access-Control-Allow-Headers", "X-Vulnix-Probe, Authorization"),
                        ("Access-Control-Max-Age", "604800")]
        return 200, headers

    r, _, _ = await scan(make_http, settings, respond)
    assert set(r) == {"CORS-REFLECTED-ORIGIN-CREDENTIALS", "CORS-PREFLIGHT-PERMISSIVE", "CORS-MISSING-VARY-ORIGIN",
                      "CORS-LONG-MAX-AGE"}
    assert r["CORS-REFLECTED-ORIGIN-CREDENTIALS"].severity is Severity.HIGH
    assert r["CORS-PREFLIGHT-PERMISSIVE"].severity is Severity.MEDIUM
    pre = r["CORS-PREFLIGHT-PERMISSIVE"].evidence[0].data["request"]
    assert pre == {"method": "OPTIONS", "origin": "https://vulnix-probe.example", "Access-Control-Request-Method": "PUT",
                   "Access-Control-Request-Headers": "X-Vulnix-Probe, Authorization"}


async def test_scanner_wildcard_server_sensitive_baseline(make_http, settings):
    def respond(origin, method, request):
        return 401, [("Access-Control-Allow-Origin", "*"), ("WWW-Authenticate", "Bearer")]

    r, _, _ = await scan(make_http, settings, respond)
    assert set(r) == {"CORS-WILDCARD"} and r["CORS-WILDCARD"].severity is Severity.LOW


async def test_scanner_null_and_suffix_bug_servers(make_http, settings):
    def null_server(origin, method, request):
        ok = origin in ("null", "https://example.com")
        return 200, [("Vary", "Origin")] + ([("Access-Control-Allow-Origin", origin)] if ok else [])

    r, _, _ = await scan(make_http, settings, null_server)
    assert set(r) == {"CORS-NULL-ORIGIN"}

    def suffix_server(origin, method, request):
        ok = bool(origin) and origin.startswith("https://") and origin.endswith("example.com")
        cors = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")] if ok else []
        return 200, [("Vary", "Origin"), *cors]

    r, _, _ = await scan(make_http, settings, suffix_server)
    assert set(r) == {"CORS-PREFIX-SUFFIX-MATCH", "CORS-SUBDOMAIN-TRUST"}
    assert r["CORS-PREFIX-SUFFIX-MATCH"].severity is Severity.HIGH


async def test_scanner_duplicate_acao_lines_and_redirected_baseline(make_http, settings):
    def respond(origin, method, request):
        if request.url.path == "/api":
            return 301, [("Location", "/v2/api")]
        return 200, [("Access-Control-Allow-Origin", "https://example.com"), ("Access-Control-Allow-Origin", "*")]

    r, log, _ = await scan(make_http, settings, respond)
    assert set(r) == {"CORS-INCONSISTENT"} and r["CORS-INCONSISTENT"].target == "https://example.com/v2/api"
    assert [path for _, _, _, path, _ in log] == ["/api"] + ["/v2/api"] * 9


async def test_scanner_survives_failing_probe(make_http, settings):
    def respond(origin, method, request):
        if method == "OPTIONS":
            raise httpx.ReadTimeout("timeout")
        return 200, [("Access-Control-Allow-Origin", "*")]

    r, _, ctx = await scan(make_http, settings, respond)
    assert set(r) == {"CORS-WILDCARD"}
    assert ctx.inventory.notes == ["cors: preflight probe against https://example.com/api failed (ReadTimeout)"]
