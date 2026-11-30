"""Web-server scanner tests: scanner runs through make_http handlers, plus pure analyzer tests."""

from __future__ import annotations

import json
from collections.abc import Callable

import httpx
import pytest

from vulnix.core.config import Settings
from vulnix.core.net import HttpResponse
from vulnix.core.scanner import ScanContext, ScanKind, all_scanners, get_scanner
from vulnix.models import Category, Component, Confidence, Finding, FindingStatus, Severity
from vulnix.scanners.webserver import behaviour
from vulnix.scanners.webserver.analyzer import (
    SNIPPET_MAX,
    analyze_path,
    detect_default_page,
    detect_directory_listing,
    linked_directories,
    safe_snippet,
)
from vulnix.scanners.webserver.checks import PATH_CHECKS, Baseline, checks_for, env_key_names, is_exposed
from vulnix.scanners.webserver.scanner import BUDGET_QUICK, BUDGET_STANDARD

HOST = "example.com"
URL = f"https://{HOST}/"
SECRET = "Zx9-FAKE-s3cr3t-Value-4471"
C, P = FindingStatus.CONFIRMED, FindingStatus.POTENTIAL
EXPOSURE_PREFIXES = ("WEB-EXPOSED-", "WEB-ADMIN-", "WEB-DIRECTORY-", "WEB-DEFAULT-", "WEB-DEBUG-")
NOT_FOUND = (404, "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>",
             {"content-type": "text/html"})
HOME = (200, "<html><head><title>Shop</title></head><body><h1>Welcome to the shop</h1></body></html>",
        {"content-type": "text/html"})
NGINX_WELCOME = (
    "<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n<style>\nhtml { color-scheme: light dark; }\n"
    "</style>\n</head>\n<body>\n<h1>Welcome to nginx!</h1>\n<p>If you see this page, the nginx web server is "
    'successfully installed and\nworking. Further configuration is required.</p>\n<p>For online documentation and '
    'support please refer to\n<a href="http://nginx.org/">nginx.org</a>.<br/>\nCommercial support is available at\n'
    '<a href="http://nginx.com/">nginx.com</a>.</p>\n</body>\n</html>\n'
)
APACHE_WELCOME = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN">\n<html><head>\n'
    "<title>Apache2 Debian Default Page: It works</title></head>\n<body><div>Apache2 Debian Default Page</div>\n"
    "<p>This is the default welcome page used to test the correct operation of the Apache2 server</p></body></html>"
)
DJANGO_404 = (
    '<!DOCTYPE html>\n<html lang="en">\n<head><title>Page not found at /nope</title></head>\n<body>\n'
    "<div id=\"summary\"><h1>Page not found <span>(404)</span></h1></div>\n"
    "<div id=\"info\"><p>Using the URLconf defined in <code>shop.urls</code>, Django tried these URL patterns</p></div>\n"
    "<div id=\"explanation\"><p>\n      You’re seeing this error because you have <code>DEBUG = True</code> in\n"
    "      your Django settings file. Change that to <code>False</code>, and Django\n"
    "      will display a standard 404 page.\n    </p></div>\n</body>\n</html>"
)
Route = tuple[int, str | bytes, dict[str, str]]


class Site:
    """A fake web server: exact (method, path) or path routes, a default answer, and a request log."""

    def __init__(self, routes: dict[str, Route] | None = None, default: Route | Callable[[httpx.Request], Route] = NOT_FOUND,
                 methods: dict[tuple[str, str], Route | Callable[[httpx.Request], Route]] | None = None) -> None:
        self.routes, self.default, self.methods = routes or {}, default, methods or {}
        self.log: list[tuple[str, str, str, str]] = []  # method, host header, scheme, path

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.log.append((request.method, request.headers["host"], request.url.scheme, request.url.raw_path.decode()))
        route = self.methods.get((request.method, path)) or self.routes.get(path) or self.default
        status, body, headers = route(request) if callable(route) else route
        content = b"" if request.method == "HEAD" else (body if isinstance(body, bytes) else body.encode())
        return httpx.Response(status, content=content, headers=headers)

    @property
    def sent_methods(self) -> set[str]:
        return {m for m, *_ in self.log}

    @property
    def hosts(self) -> set[str]:
        return {h for _, h, *_ in self.log}

    @property
    def paths(self) -> list[str]:
        return [p for *_, p in self.log]


@pytest.fixture
def scan(make_http, settings: Settings):
    async def _scan(site: Site, url: str = URL, **scope) -> tuple[dict[str, list[Finding]], ScanContext]:
        async with make_http(site, hosts=(HOST,), **scope) as http:
            ctx = ScanContext(settings=settings, url=url, http=http)
            findings = await get_scanner("webserver").run(ctx)
        check_contract(findings)
        grouped: dict[str, list[Finding]] = {}
        for f in findings:
            grouped.setdefault(f.rule_id, []).append(f)
        return grouped, ctx

    return _scan


def check_contract(findings: list[Finding]) -> None:
    """Rules every web-server finding must follow."""
    for f in findings:
        assert f.rule_id.startswith("WEB-"), f.rule_id
        assert f.category is Category.WEB_SERVER and f.component is Component.SERVER
        assert f.description.startswith("Externally observed: ")
        low = (f.title + " " + f.description).lower()
        for claim in ("was inspected", "is configured", "nginx.conf", "httpd.conf", "is set to", "directive is"):
            assert claim not in low, (f.rule_id, claim)
        assert f.impact and f.remediation and f.target.startswith(("http://", "https://"))
        assert len(f.evidence) == 1
        for e in f.evidence:
            assert e.snippet is None or len(e.snippet) <= SNIPPET_MAX
            assert e.data["method"] in ("GET", "HEAD", "OPTIONS", "TRACE") and "status" in e.data


def exposures(found: dict[str, list[Finding]]) -> set[str]:
    return {r for r in found if r.startswith(EXPOSURE_PREFIXES)}


def test_scanner_registered_as_live() -> None:
    cls = all_scanners()["webserver"]
    assert cls.kind is ScanKind.LIVE and cls.name == "webserver"


# -- (a) soft 404 --------------------------------------------------------------------------------------
async def test_soft_404_same_page_for_every_path_yields_no_exposure(scan) -> None:
    site = Site(default=HOME)
    found, ctx = await scan(site)
    assert exposures(found) == set()
    assert set(found) <= {"WEB-SECURITY-TXT-MISSING"}
    assert any("soft 404" in n for n in ctx.inventory.notes)
    assert "/.git/HEAD" in site.paths and "/.env" in site.paths  # the paths really were probed


@pytest.mark.parametrize(
    "page",
    [
        lambda path: f"Not found: {path}\n",  # plain text that happens to be valid YAML / "key: value"
        lambda path: f"<html><body><h1>Oops</h1><p>The page {path} does not exist.</p></body></html>",
        lambda path: json.dumps({"error": "not found", "path": path, "status": 200}),
        lambda path: "",  # empty 200
        lambda path: f"FROM here you cannot reach {path}\nDB_PASSWORD is not for you\n<?php echo 'nope'; ?>\n[core]\n",
    ],
)
async def test_soft_404_that_echoes_the_path_yields_no_exposure(scan, page) -> None:
    site = Site(default=lambda req: (200, page(req.url.path), {"content-type": "text/plain"}))
    found, _ = await scan(site)
    assert exposures(found) == set(), {r: [f.target for f in fs] for r, fs in found.items()}


# -- (b) exposed git and env ----------------------------------------------------------------------------
ENV_BODY = (f"# production\nAPP_ENV=production\nDB_HOST=db.internal\nDB_PASSWORD={SECRET}\n"
            f"export STRIPE_SECRET_KEY=\"{SECRET}\"\nSESSION_TOKEN={SECRET}\nPLAIN_VALUE={SECRET}\n")


async def test_exposed_git_and_env_are_confirmed_and_secret_is_never_stored(scan) -> None:
    site = Site({
        "/": HOME,
        "/.git/HEAD": (200, "ref: refs/heads/main\n", {"content-type": "application/octet-stream"}),
        "/.git/config": (200, (f"[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n"
                              f"\turl = https://deploy:{SECRET}@git.example.com/shop.git\n"), {}),
        "/.env": (200, ENV_BODY, {"content-type": "text/plain"}),
    })
    found, _ = await scan(site)
    assert exposures(found) == {"WEB-EXPOSED-GIT", "WEB-EXPOSED-ENV"}
    git = {f.evidence[0].data["path"]: f for f in found["WEB-EXPOSED-GIT"]}
    assert set(git) == {"/.git/HEAD", "/.git/config"}
    head = git["/.git/HEAD"]
    assert (head.severity, head.status, head.confidence) == (Severity.HIGH, C, Confidence.HIGH)
    assert head.target == "https://example.com/.git/HEAD" and head.cwe_ids == ["CWE-527"]
    assert head.evidence[0].snippet == "ref: refs/heads/main" and head.evidence[0].redacted
    assert head.evidence[0].data["validator"] == "git_head" and head.evidence[0].data["status"] == 200
    assert git["/.git/config"].evidence[0].snippet is None  # may hold credentials: no excerpt is kept
    (env,) = found["WEB-EXPOSED-ENV"]
    assert (env.severity, env.status) == (Severity.CRITICAL, C)
    assert env.target == "https://example.com/.env"
    assert env.evidence[0].data["key_names"] == [
        "APP_ENV", "DB_HOST", "DB_PASSWORD", "STRIPE_SECRET_KEY", "SESSION_TOKEN", "PLAIN_VALUE"]
    assert "DB_PASSWORD" in env.evidence[0].snippet and "values not recorded" in env.evidence[0].snippet
    for f in [*found["WEB-EXPOSED-GIT"], env]:
        dump = f.model_dump_json()
        assert SECRET not in dump and "db.internal" not in dump and SECRET[:8] not in dump


# -- (c) directory listing --------------------------------------------------------------------------------
LISTING = ('<html>\n<head><title>Index of /uploads/</title></head>\n<body>\n<h1>Index of /uploads/</h1><hr><pre>'
           '<a href="../">../</a>\n<a href="invoice-2024.pdf">invoice-2024.pdf</a>   01-Jan-2025 10:00   12345\n'
           "</pre><hr></body>\n</html>\n")


async def test_directory_listing_of_linked_directory_is_detected(scan) -> None:
    home = (200, ('<html><head><title>Shop</title></head><body><img src="/uploads/logo.png">'
                 '<script src="/static/app.js"></script></body></html>'), {"content-type": "text/html"})
    site = Site({"/": home, "/uploads/": (200, LISTING, {"content-type": "text/html"}),
                 "/static/": (403, "Forbidden", {})})
    found, _ = await scan(site)
    assert exposures(found) == {"WEB-DIRECTORY-LISTING"}
    (f,) = found["WEB-DIRECTORY-LISTING"]
    assert (f.severity, f.status, f.target) == (Severity.MEDIUM, C, "https://example.com/uploads/")
    assert "Index of /uploads/" in f.evidence[0].snippet and f.cwe_ids == ["CWE-548"]
    assert "/uploads/" in site.paths and "/static/" in site.paths


async def test_directory_listing_at_target_url_itself(scan) -> None:
    site = Site({"/uploads": (200, LISTING.replace("/uploads/", "/uploads"), {})})
    found, _ = await scan(site, url=f"https://{HOST}/uploads")
    assert [f.target for f in found["WEB-DIRECTORY-LISTING"]] == ["https://example.com/uploads"]


# -- (d) default pages ------------------------------------------------------------------------------------
@pytest.mark.parametrize(("body", "product"), [(NGINX_WELCOME, "nginx"), (APACHE_WELCOME, "Apache httpd"),
                                               ("<html><body><h1>It works!</h1></body></html>\n", "Apache httpd")])
async def test_default_welcome_page_detected(scan, body: str, product: str) -> None:
    found, _ = await scan(Site({"/": (200, body, {"content-type": "text/html"})}))
    assert exposures(found) == {"WEB-DEFAULT-PAGE"}
    (f,) = found["WEB-DEFAULT-PAGE"]
    assert (f.severity, f.status) == (Severity.LOW, C)
    assert f.evidence[0].data["product"] == product and product in f.title


async def test_default_page_at_root_when_target_is_a_sub_path_and_dirs_are_linked(scan) -> None:
    app = (200, '<html><head><title>App</title></head><body><script src="/static/a.js"></script></body></html>', {})
    site = Site({"/app/": app, "/": (200, NGINX_WELCOME, {}), "/static/": (403, "no", {})})
    found, _ = await scan(site, url=f"https://{HOST}/app/")
    assert [f.target for f in found["WEB-DEFAULT-PAGE"]] == ["https://example.com/"]


async def test_default_page_on_target_even_when_a_directory_page_was_fetched(scan) -> None:
    # regression: the welcome-page check used to look only at the last fetched directory page
    body = NGINX_WELCOME.replace("</body>", '<img src="/images/x.png"></body>')
    site = Site({"/": (200, body, {}), "/images/": (200, "<html><body>gallery</body></html>", {})})
    found, _ = await scan(site)
    assert "WEB-DEFAULT-PAGE" in found


# -- (e) methods ------------------------------------------------------------------------------------------
async def test_advertised_methods_are_potential_low_and_trace_is_not_sent(scan) -> None:
    site = Site({"/": HOME}, methods={("OPTIONS", "/"): (200, "", {"allow": "GET, HEAD, POST, OPTIONS, TRACE, PUT, DELETE"})})
    found, _ = await scan(site)
    (trace,) = found["WEB-METHOD-TRACE"]
    (dangerous,) = found["WEB-METHODS-DANGEROUS-ADVERTISED"]
    for f in (trace, dangerous):
        assert (f.severity, f.status) == (Severity.LOW, P)
        assert "advertise" in f.description and f.evidence[0].data["method"] == "OPTIONS"
        assert f.evidence[0].data["advertised"] == {"allow": ["GET", "HEAD", "POST", "OPTIONS", "TRACE", "PUT", "DELETE"]}
    assert "DELETE, PUT" in dangerous.description and "not sent" in dangerous.description
    assert "not" in trace.description and "tested" in trace.description
    assert "WEB-METHOD-TRACE-ENABLED" not in found
    assert site.sent_methods == {"GET", "HEAD", "OPTIONS"}
    assert [m for m, *_ in site.log].count("OPTIONS") == 1


async def test_no_allow_header_or_safe_methods_only_yields_no_method_finding(scan) -> None:
    for headers in ({}, {"allow": "GET, HEAD, OPTIONS"}, {"access-control-allow-methods": "GET, PUT, DELETE"}):
        found, _ = await scan(Site({"/": HOME}, methods={("OPTIONS", "/"): (204, "", headers)}))
        assert not any(r.startswith("WEB-METHOD") for r in found), headers


def _echo_trace(request: httpx.Request) -> Route:
    lines = [f"TRACE {request.url.raw_path.decode()} HTTP/1.1"] + [f"{k}: {v}" for k, v in request.headers.items()]
    return 200, "\r\n".join(lines), {"content-type": "message/http"}


async def test_active_trace_probe_only_with_allow_active(scan) -> None:
    site = Site({"/": HOME}, methods={("OPTIONS", "/"): (200, "", {"allow": "GET, HEAD, TRACE"}),
                                     ("TRACE", "/"): _echo_trace})
    found, _ = await scan(site, allow_active=True)
    (enabled,) = found["WEB-METHOD-TRACE-ENABLED"]
    assert (enabled.severity, enabled.status, enabled.confidence) == (Severity.LOW, C, Confidence.HIGH)
    assert enabled.evidence[0].data["method"] == "TRACE" and enabled.evidence[0].data["echoed_marker"] is True
    assert found["WEB-METHOD-TRACE"][0].status is P  # the advertisement stays a separate, weaker statement
    assert [m for m, *_ in site.log].count("TRACE") == 1
    assert site.sent_methods == {"GET", "HEAD", "OPTIONS", "TRACE"} and site.hosts == {HOST}
    assert len(site.log) <= 60


async def test_active_trace_not_echoed_or_rejected_is_not_a_finding(scan) -> None:
    for answer in ((405, "Method Not Allowed", {}), (200, "<html>hello</html>", {}), (501, "", {})):
        found, _ = await scan(Site({"/": HOME}, methods={("TRACE", "/"): answer}), allow_active=True)
        assert "WEB-METHOD-TRACE-ENABLED" not in found


async def test_open_redirect_probe_is_active_only_and_never_contacts_the_probe_host(scan) -> None:
    def home(request: httpx.Request) -> Route:
        nxt = request.url.params.get("next")
        return (302, "", {"location": nxt}) if nxt else HOME

    site = Site({"/": home})
    found, _ = await scan(site)
    assert "WEB-OPEN-REDIRECT" not in found and not any("?" in p for p in site.paths)
    site = Site({"/": home})
    found, _ = await scan(site, allow_active=True)
    (f,) = found["WEB-OPEN-REDIRECT"]
    assert (f.severity, f.status) == (Severity.MEDIUM, C) and f.evidence[0].data["parameter"] == "next"
    assert site.hosts == {HOST} and len(site.log) <= 60


# -- (f) debug pages --------------------------------------------------------------------------------------
async def test_django_debug_page_detected(scan) -> None:
    site = Site({"/": HOME}, default=(404, DJANGO_404, {"content-type": "text/html"}))
    found, _ = await scan(site)
    assert exposures(found) == {"WEB-DEBUG-PAGE"}
    (f,) = found["WEB-DEBUG-PAGE"]  # reported once although every probe returns the page
    assert (f.severity, f.status) == (Severity.HIGH, C) and "Django" in f.title
    assert "DEBUG = True" in f.evidence[0].snippet and f.cwe_ids == ["CWE-489"]
    assert "/vx-" in f.target


@pytest.mark.parametrize(
    ("body", "status", "rule", "severity", "needle"),
    [
        ("<h1>Whoops, looks like something went wrong.</h1>", 500, "WEB-DEBUG-PAGE", Severity.HIGH, "Laravel"),
        ("<title>Werkzeug Debugger</title>", 500, "WEB-DEBUG-PAGE", Severity.HIGH, "Werkzeug"),
        ("Traceback (most recent call last):\n  File \"/srv/app/views.py\", line 12", 500, "WEB-DEBUG-PAGE",
         Severity.MEDIUM, "Python traceback"),
        ("Error: boom\n    at Object.<anonymous> (/srv/app/server.js:10:15)", 500, "WEB-DEBUG-PAGE", Severity.MEDIUM,
         "Node.js"),
        ("java.lang.NullPointerException\n\tat com.shop.Cart.total(Cart.java:42)", 500, "WEB-DEBUG-PAGE",
         Severity.MEDIUM, "Java"),
        ("<html><body><h1>404 Not Found</h1><hr><center>nginx/1.18.0 (Ubuntu)</center></body></html>", 404,
         "WEB-ERROR-DISCLOSURE", Severity.LOW, "nginx/1.18.0"),
        ("<address>Apache/2.4.41 (Ubuntu) Server at example.com Port 443</address>", 404, "WEB-ERROR-DISCLOSURE",
         Severity.LOW, "Apache/2.4.41"),
    ],
)
def test_error_page_analysis(body: str, status: int, rule: str, severity: Severity, needle: str) -> None:
    (f,) = behaviour.analyze_error_page(resp("/nope", body, status), "a non-existent path")
    check_contract([f])
    assert (f.rule_id, f.severity, f.status) == (rule, severity, C)
    assert needle in f.title + f.description


def test_error_page_without_disclosure() -> None:
    assert behaviour.analyze_error_page(resp("/nope", NOT_FOUND[1], 404), "x") == []
    # a version string on a normal 200 page (e.g. documentation) is not an error-page disclosure
    assert behaviour.analyze_error_page(resp("/", "We run nginx/1.18.0 here", 200), "x") == []


# -- (g) redirects ----------------------------------------------------------------------------------------
async def test_https_to_http_downgrade_detected(scan) -> None:
    def root(request: httpx.Request) -> Route:
        return (301, "", {"location": f"http://{HOST}/"}) if request.url.scheme == "https" else HOME

    found, _ = await scan(Site({"/": root}))
    (f,) = found["WEB-REDIRECT-DOWNGRADE"]
    assert (f.severity, f.status, f.target) == (Severity.MEDIUM, C, URL)
    assert f.evidence[0].data["location"] == "http://example.com/" and f.evidence[0].data["status"] == 301
    assert exposures(found) == set()


async def test_http_to_https_upgrade_is_not_a_finding(scan) -> None:
    def root(request: httpx.Request) -> Route:
        return (301, "", {"location": f"https://{HOST}/"}) if request.url.scheme == "http" else HOME

    found, _ = await scan(Site({"/": root}), url=f"http://{HOST}/")
    assert not any(r.startswith("WEB-REDIRECT") for r in found)


async def test_redirect_to_out_of_scope_host_is_reported_and_not_followed(scan) -> None:
    site = Site({"/": (302, "", {"location": "https://other.example.net/login?token=abcdef123456"})})
    found, _ = await scan(site)
    (f,) = found["WEB-REDIRECT-EXTERNAL"]
    assert f.severity is Severity.INFO and "other.example.net" in f.description
    assert "abcdef123456" not in f.model_dump_json()
    assert site.hosts == {HOST}


# -- (h) request discipline -------------------------------------------------------------------------------
async def test_default_scan_uses_safe_methods_one_host_and_a_bounded_budget(scan, make_http) -> None:
    home = (200, ('<html><head><title>Shop</title></head><body>'
                 '<a href="https://evil.example.net/uploads/x">x</a><script src="//cdn.example.org/js/a.js"></script>'
                 '<img src="/images/a.png"><link href="/css/site.css"><a href="/files/">f</a><a href="/media/a/b">m</a>'
                 '<a href="/static/x.js">s</a><a href="javascript:alert(1)">j</a><a href="http://[bad/uploads/x">b</a>'
                 "</body></html>"), {"content-type": "text/html"})
    site = Site({"/": home})
    found, ctx = await scan(site)
    assert site.sent_methods <= {"GET", "HEAD", "OPTIONS"} and site.sent_methods == {"GET", "HEAD", "OPTIONS"}
    assert site.hosts == {HOST}
    assert len(site.log) <= BUDGET_STANDARD <= 60
    assert ctx.http.request_count == len(site.log)
    heads = [p for m, _, _, p in site.log if m == "HEAD"]
    assert heads == ["/actuator/heapdump"]  # the heap dump is never downloaded
    assert sum(p in ("/images/", "/css/", "/files/", "/media/", "/static/") for p in site.paths) == 3
    assert len(site.log) == len(set(site.log))  # no request is sent twice
    assert not any("budget" in n for n in ctx.inventory.notes)
    assert exposures(found) == set()


async def test_quick_profile_uses_a_smaller_budget(scan, settings: Settings) -> None:
    settings.profile = "quick"
    site = Site({"/": HOME})
    await scan(site)
    assert len(site.log) <= BUDGET_QUICK and site.hosts == {HOST}


async def test_every_listed_path_fits_in_the_budget() -> None:
    assert len(checks_for(HOST)) + 9 <= BUDGET_STANDARD
    assert len(checks_for(HOST, quick=True)) + 7 <= BUDGET_QUICK
    assert all(c.method in ("GET", "HEAD") and c.path.startswith("/") and c.rule.startswith("WEB-") for c in PATH_CHECKS)


async def test_unresponsive_target_stops_early(scan) -> None:
    calls = {"n": 0}

    def flaky(request: httpx.Request) -> Route:
        calls["n"] += 1
        if calls["n"] > 1:
            raise httpx.ConnectError("refused")
        return HOME

    site = Site(default=flaky)
    found, ctx = await scan(site)
    assert exposures(found) == set() and len(site.log) <= 6
    assert any("stopped answering" in n for n in ctx.inventory.notes)


async def test_out_of_scope_target_is_refused_before_any_request(make_http, settings: Settings) -> None:
    from vulnix.core.errors import ScopeError

    site = Site(default=HOME)
    async with make_http(site, hosts=(HOST,)) as http:
        with pytest.raises(ScopeError):
            await get_scanner("webserver").run(ScanContext(settings=settings, url="https://other.example.net/", http=http))
    assert site.log == []


# -- (i) access denied ------------------------------------------------------------------------------------
@pytest.mark.parametrize("status", [401, 403])
async def test_denied_sensitive_paths_are_not_exposures(scan, status: int) -> None:
    denied = (status, "<html><body><h1>Access denied</h1></body></html>", {"www-authenticate": 'Basic realm="site"'})
    site = Site({"/": HOME}, default=denied)
    found, _ = await scan(site)
    assert found == {}  # not even 'security.txt missing': a 401/403 does not establish absence


async def test_denied_with_sensitive_looking_body_is_still_not_an_exposure(scan) -> None:
    site = Site({"/": HOME, "/.env": (403, ENV_BODY, {}), "/.git/HEAD": (401, "ref: refs/heads/main\n", {}),
                 "/backup.sql": (500, "-- MySQL dump 10.13\nCREATE TABLE users", {})})
    found, _ = await scan(site)
    assert exposures(found) == set()


# -- (j) hardened -----------------------------------------------------------------------------------------
async def test_hardened_server_yields_nothing_above_info(scan) -> None:
    site = Site(default=(404, "Not Found", {"content-type": "text/plain"}))
    found, ctx = await scan(site)
    assert set(found) == {"WEB-SECURITY-TXT-MISSING"}
    assert all(f.severity is Severity.INFO for fs in found.values() for f in fs)
    assert ctx.inventory.notes == []


async def test_hardened_site_with_security_txt_yields_no_findings(scan) -> None:
    site = Site({"/": HOME, "/.well-known/security.txt": (
        200, "Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00Z\n", {"content-type": "text/plain"})},
        methods={("OPTIONS", "/"): (204, "", {"allow": "GET, HEAD, OPTIONS"})})
    found, _ = await scan(site)
    assert found == {}


# -- pure: path validators --------------------------------------------------------------------------------
def resp(path: str, body: str | bytes = "", status: int = 200, headers: dict[str, str] | None = None,
         method: str = "GET") -> HttpResponse:
    raw = body if isinstance(body, bytes) else body.encode()
    return HttpResponse(url=f"https://{HOST}{path}", method=method, status=status, headers=httpx.Headers(headers or {}),
                        body=raw)


HARD_404 = Baseline.from_responses([resp("/vx-aaaa", "Not Found", 404)])
SOFT_404 = Baseline.from_responses([resp("/vx-aaaa", HOME[1]), resp("/vx-bbbb/cc.txt", HOME[1])])
CHECKS = {c.path: c for c in PATH_CHECKS}
POSITIVE = {
    "/.git/HEAD": "0123456789abcdef0123456789abcdef01234567\n",
    "/.git/config": "[core]\n\tbare = false\n",
    "/.svn/entries": "12\n\ndir\n1234\nhttps://svn.example.com/repo\n",
    "/.hg/requires": "dotencode\nfncache\nrevlogv1\nstore\n",
    "/.env.production": "A=1\nB=2\n",
    "/config.php.bak": "<?php\n$db = 'x';\n",
    "/wp-config.php.bak": "<?php define( 'DB_PASSWORD', 'x' );",
    "/web.config": '<?xml version="1.0"?>\n<configuration>\n</configuration>',
    "/.htaccess": "RewriteEngine On\nRewriteRule ^(.*)$ index.php [L]\n",
    "/.htpasswd": "admin:$apr1$abcdefgh$1234567890123456789012\n",
    "/config.yml": "database:\n  host: db\n  port: 5432\ndebug: true\n",
    "/application.properties": "spring.datasource.url=jdbc:postgresql://db/shop\nserver.port=8080\n",
    "/appsettings.json": '{"Logging": {"LogLevel": {"Default": "Information"}}, "AllowedHosts": "*"}',
    "/backup.zip": b"PK\x03\x04\x14\x00\x00\x00",
    "/backup.sql": "-- MySQL dump 10.13\nCREATE TABLE users (id int);\n",
    "/site.tar.gz": b"\x1f\x8b\x08\x00\x00",
    "/phpinfo.php": '<html><body><table><tr><td><h1 class="p">PHP Version 8.1.2</h1></td></tr></table></body></html>',
    "/server-status": "<html><head><title>Apache Status</title></head><body><h1>Apache Server Status for x</h1></body></html>",
    "/nginx_status": "Active connections: 2 \nserver accepts handled requests\n 10 10 20 \n",
    "/actuator": '{"_links": {"self": {"href": "https://example.com/actuator"}}}',
    "/actuator/env": '{"activeProfiles": [], "propertySources": []}',
    "/.DS_Store": b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00",
    "/package.json": '{"name": "shop", "version": "1.0.0", "dependencies": {}}',
    "/composer.lock": '{"content-hash": "abc", "packages": []}',
    "/Dockerfile": "FROM python:3.12-slim\nRUN pip install x\n",
    "/docker-compose.yml": "services:\n  web:\n    image: nginx\n",
    "/adminer.php": "<html><head><title>Login - Adminer</title></head></html>",
    "/phpmyadmin/": '<html><title>phpMyAdmin</title><input name="pma_username"></html>',
}


@pytest.mark.parametrize("path", sorted(POSITIVE))
def test_genuine_content_is_exposed_and_wrong_content_is_not(path: str) -> None:
    check = CHECKS[path]
    for baseline in (HARD_404, SOFT_404):
        f = analyze_path(check, resp(path, POSITIVE[path]), baseline)
        assert f is not None and f.rule_id == check.rule and f.status is C and f.severity is check.severity
        check_contract([f])
        assert f.evidence[0].data["validator"] == check.validator_name
    for wrong in (HOME[1], "Not found", "", '{"error": "not found"}', "404"):
        assert analyze_path(check, resp(path, wrong), HARD_404) is None, wrong
    for status in (401, 403, 404, 500, 301):
        assert analyze_path(check, resp(path, POSITIVE[path], status), HARD_404) is None, status


def test_env_evidence_never_contains_values() -> None:
    f = analyze_path(CHECKS["/.env"], resp("/.env", ENV_BODY), HARD_404)
    assert f is not None and SECRET not in f.model_dump_json()
    assert env_key_names(ENV_BODY.encode())[:2] == ["APP_ENV", "DB_HOST"]
    assert env_key_names(b"<html><body>A=1</body></html>") == []
    assert env_key_names(b"just some words\nand more words\nA=1\n") == []
    assert env_key_names(b"") == []
    many = "\n".join(f"KEY_{i}={SECRET}" for i in range(300)).encode()
    big = analyze_path(CHECKS["/.env"], resp("/.env", many), HARD_404)
    assert big is not None and len(big.evidence[0].data["key_names"]) == 40 and len(big.evidence[0].snippet) <= 200


def test_heapdump_is_head_only_and_potential() -> None:
    check = CHECKS["/actuator/heapdump"]
    assert check.method == "HEAD"
    hit = resp("/actuator/heapdump", b"", headers={"content-type": "application/octet-stream"}, method="HEAD")
    f = analyze_path(check, hit, HARD_404)
    assert f is not None and (f.status, f.confidence, f.severity) == (P, Confidence.MEDIUM, Severity.HIGH)
    assert "not" in f.description and "downloaded" in f.description
    assert analyze_path(check, hit, SOFT_404) is None  # a server that says 200 to everything proves nothing
    html = resp("/actuator/heapdump", b"", headers={"content-type": "text/html"}, method="HEAD")
    assert analyze_path(check, html, HARD_404) is None


def test_tomcat_manager_401_needs_the_tomcat_realm() -> None:
    check = CHECKS["/manager/html"]
    tomcat = resp("/manager/html", "", 401, {"www-authenticate": 'Basic realm="Tomcat Manager Application"'})
    f = analyze_path(check, tomcat, HARD_404)
    assert f is not None and f.rule_id == "WEB-ADMIN-CONSOLE" and f.severity is Severity.INFO
    assert analyze_path(check, resp("/manager/html", "", 401, {"www-authenticate": 'Basic realm="site"'}), HARD_404) is None


def test_security_txt_rules() -> None:
    check = CHECKS["/.well-known/security.txt"]
    ok = resp(check.path, "# our policy\nContact: mailto:sec@example.com\n")
    assert analyze_path(check, ok, HARD_404) is None
    for missing in (resp(check.path, "Not Found", 404), resp(check.path, HOME[1]), resp(check.path, "hello")):
        f = analyze_path(check, missing, SOFT_404)
        assert f is not None and (f.rule_id, f.severity) == ("WEB-SECURITY-TXT-MISSING", Severity.INFO)
    for unknown in (401, 403, 429, 500, 503):
        assert analyze_path(check, resp(check.path, "x", unknown), HARD_404) is None


def test_baseline_resembles() -> None:
    page = "<html><body>" + "lorem ipsum dolor sit amet " * 40 + "</body></html>"
    base = Baseline.from_responses([resp("/vx-1", page.replace("lorem", "LOREM", 1))])
    assert base.soft_404 and base.resembles(resp("/x", page))
    assert not base.resembles(resp("/x", page, 404))  # another status is another kind of answer
    assert not base.resembles(resp("/x", "ref: refs/heads/main\n"))
    assert not HARD_404.soft_404 and HARD_404.resembles(resp("/x", "Not Found", 404))
    echo = Baseline.from_responses([resp("/vx-0123456789abcdef0123456789abcdef", "Not found: /vx-0123456789abcdef0123456789abcdef")])
    assert echo.resembles(resp("/config.yml", "Not found: /config.yml"))
    assert not Baseline.from_responses([]).soft_404
    assert is_exposed(CHECKS["/.git/HEAD"], resp("/.git/HEAD", "ref: refs/heads/main\n"), Baseline.from_responses([]))


def test_soft_404_page_that_passes_a_validator_is_still_rejected() -> None:
    page = "<html><title>phpMyAdmin</title><input name='pma_username'></html>"  # every path shows a login page
    base = Baseline.from_responses([resp("/vx-1", page)])
    assert analyze_path(CHECKS["/phpmyadmin/"], resp("/phpmyadmin/", page), base) is None


# -- pure: listings, default pages, links -------------------------------------------------------------------
@pytest.mark.parametrize(
    "body",
    [LISTING, "<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1></body></html>",
     "<!DOCTYPE HTML><html><title>Directory listing for /files/</title><body><h1>Directory listing for /files/</h1>",
     '<pre><A HREF="/">[To Parent Directory]</A><br>'],
)
def test_directory_listing_signatures(body: str) -> None:
    f = detect_directory_listing(resp("/uploads/", body))
    assert f is not None and f.rule_id == "WEB-DIRECTORY-LISTING"
    check_contract([f])
    assert detect_directory_listing(resp("/uploads/", body, 403)) is None


def test_ordinary_pages_are_not_listings_or_default_pages() -> None:
    blog = "<html><title>Blog</title><body><p>The index of /uploads is disabled. Welcome to nginx tips!</p></body></html>"
    assert detect_directory_listing(resp("/", blog)) is None
    assert detect_default_page(resp("/", blog)) is None
    assert detect_default_page(resp("/", NGINX_WELCOME, 404)) is None
    assert detect_default_page(resp("/", "<html><body><h1>It works!</h1><p>My real site with content</p>"
                                         "<div>more</div></body></html>")) is None


def test_linked_directories_same_host_only() -> None:
    html = ('<a href="/uploads/a.png">a</a><img src="https://example.com/images/b.png"><script src="//other.net/js/x.js">'
            '</script><a href="/uploads/c.png">c</a><a href="/about">about</a><a href="/static">s</a>'
            '<link href="css/site.css"><a href="mailto:x@example.com">m</a>')
    assert linked_directories(html, URL, 5) == ["/uploads/", "/images/", "/css/"]
    assert linked_directories(html, URL, 1) == ["/uploads/"]
    assert linked_directories("<<<not html", URL, 3) == []


# -- pure: behaviour ----------------------------------------------------------------------------------------
def test_advertised_methods_parsing() -> None:
    r = HttpResponse(url=URL, method="OPTIONS", status=200, body=b"",
                     headers=httpx.Headers([("allow", "get, HEAD"), ("allow", "propfind"),
                                            ("access-control-allow-methods", "GET, TRACE")]))
    assert behaviour.advertised_methods(r) == {"allow": ["GET", "HEAD", "PROPFIND"],
                                               "access-control-allow-methods": ["GET", "TRACE"]}
    rules = {f.rule_id: f for f in behaviour.analyze_methods(r)}
    assert set(rules) == {"WEB-METHOD-TRACE", "WEB-METHODS-DANGEROUS-ADVERTISED"}
    assert "PROPFIND" in rules["WEB-METHODS-DANGEROUS-ADVERTISED"].description
    assert all(f.status is P and f.severity is Severity.LOW for f in rules.values())


def test_trace_analysis_requires_the_marker() -> None:
    assert behaviour.analyze_trace(resp("/", "TRACE / HTTP/1.1\r\nx-vulnix-trace: m-123", method="TRACE"), "m-123")
    assert behaviour.analyze_trace(resp("/", "TRACE / HTTP/1.1", method="TRACE"), "m-123") is None
    assert behaviour.analyze_trace(resp("/", "m-123", 405, method="TRACE"), "m-123") is None


def test_open_redirect_analysis() -> None:
    probe = behaviour.OPEN_REDIRECT_PROBE_HOST
    hit = resp("/?next=x", "", 302, {"location": f"https://{probe}/"})
    assert behaviour.analyze_open_redirect(hit, "next") is not None
    assert behaviour.analyze_open_redirect(resp("/?next=x", "", 302, {"location": f"//{probe}/a"}), "next") is not None
    for location in (f"/login?next=https://{probe}/", f"https://{HOST}/?u=https://{probe}/", f"https://{probe}.example.com/"):
        assert behaviour.analyze_open_redirect(resp("/?next=x", "", 302, {"location": location}), "next") is None
    assert behaviour.analyze_open_redirect(resp("/?next=x", "", 200, {"location": f"https://{probe}/"}), "next") is None


def test_proxy_indicators_and_inventory() -> None:
    r = resp("/", "x", headers={"cf-ray": "8c1-FRA", "server": "cloudflare", "via": "1.1 varnish"})
    findings, techs = behaviour.analyze_proxy(r)
    check_contract(findings)
    assert [(f.rule_id, f.severity) for f in findings] == [("WEB-REVERSE-PROXY", Severity.INFO)]
    assert [t.name for t in techs] == ["Cloudflare", "Varnish"]
    assert behaviour.analyze_proxy(resp("/", "x", headers={"server": "nginx"})) == ([], [])


def test_server_header_consistency() -> None:
    normal = resp("/", "x", headers={"server": "cloudflare"})
    f = behaviour.analyze_server_consistency(normal, resp("/nope", "x", 404, {"server": "nginx/1.18.0"}))
    assert f is not None and f.rule_id == "WEB-INCONSISTENT-SERVER" and f.severity is Severity.INFO
    check_contract([f])
    assert behaviour.analyze_server_consistency(normal, resp("/nope", "x", 404, {"server": "cloudflare"})) is None
    assert behaviour.analyze_server_consistency(normal, resp("/nope", "x", 404)) is None
    same_product = resp("/", "x", headers={"server": "nginx/1.18.0 (Ubuntu)"})
    assert behaviour.analyze_server_consistency(same_product, resp("/n", "x", 404, {"server": "nginx"})) is None


def test_safe_snippet_redacts_and_bounds() -> None:
    out = safe_snippet("password=" + SECRET + "\n" + "x" * 500)
    assert SECRET not in out and len(out) <= 200 and "\n" not in out
    f = detect_directory_listing(resp("/uploads/", f"<title>Index of /uploads?api_key={SECRET}</title>"))
    assert f is not None and SECRET not in f.model_dump_json()
