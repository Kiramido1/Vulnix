import httpx
import pytest

from vulnix.core.scanner import ScanContext
from vulnix.scanners.fingerprint.analyzer import fingerprint, parse_products
from vulnix.scanners.fingerprint.scanner import FingerprintScanner


def techs(headers=(), body="", cookies=()):
    return {t.name: t for t in fingerprint(list(headers), body, list(cookies))}


def summary(headers=(), body="", cookies=()):
    return {name: (t.category, t.version, t.version_source) for name, t in techs(headers, body, cookies).items()}


# -- header parsing ----------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("header", "value", "expected"),
    [
        ("Server", "nginx/1.18.0 (Ubuntu)", {"NGINX": ("server", "1.18.0", "Server header")}),
        ("Server", "nginx", {"NGINX": ("server", None, None)}),
        (
            "Server",
            "Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3",
            {
                "Apache HTTP Server": ("server", "2.4.49", "Server header"),
                "OpenSSL": ("server", "1.1.1k", "Server header"),
                "PHP": ("language", "7.4.3", "Server header"),
            },
        ),
        ("Server", "Apache", {"Apache HTTP Server": ("server", None, None)}),
        ("Server", "Microsoft-IIS/10.0", {"IIS": ("server", "10.0", "Server header")}),
        ("Server", "Apache-Coyote/1.1", {"Apache Tomcat": ("server", "1.1", "Server header")}),
        ("Server", "Jetty(9.4.43.v20210629)", {"Jetty": ("server", "9.4.43.v20210629", "Server header")}),
        ("Server", "cloudflare", {"Cloudflare": ("server", None, None)}),
        (
            "Server",
            "Werkzeug/2.3.0 Python/3.11.2",
            {"Werkzeug": ("backend", "2.3.0", "Server header"), "Python": ("language", "3.11.2", "Server header")},
        ),
        ("server", "gunicorn", {"Gunicorn": ("server", None, None)}),
        ("X-Powered-By", "PHP/8.1.2-1ubuntu2.14", {"PHP": ("language", "8.1.2-1ubuntu2.14", "X-Powered-By header")}),
        ("X-Powered-By", "Express", {"Express": ("backend", None, None), "Node.js": ("language", None, None)}),
        ("X-Powered-By", "ASP.NET", {"ASP.NET": ("backend", None, None)}),
        ("X-Powered-By", "Next.js", {"Next.js": ("frontend", None, None), "React": ("frontend", None, None)}),
        ("X-AspNet-Version", "4.0.30319", {"ASP.NET": ("backend", "4.0.30319", "X-AspNet-Version header")}),
        ("X-AspNetMvc-Version", "5.2", {"ASP.NET MVC": ("backend", "5.2", "X-AspNetMvc-Version header")}),
        ("Via", "1.1 varnish (Varnish/6.0)", {"Varnish": ("server", "6.0", "Via header")}),
        ("Via", "1.1 varnish", {"Varnish": ("server", None, None)}),
        ("Via", "1.1 abc123.cloudfront.net (CloudFront)", {"Amazon CloudFront": ("server", None, None)}),
        (
            "X-Generator",
            "Drupal 10 (https://www.drupal.org)",
            {"Drupal": ("backend", "10", "X-Generator header"), "PHP": ("language", None, None)},
        ),
        ("X-Drupal-Cache", "HIT", {"Drupal": ("backend", None, None), "PHP": ("language", None, None)}),
        ("X-Runtime", "0.012345", {"Ruby on Rails": ("backend", None, None), "Ruby": ("language", None, None)}),
        # values that must not produce anything
        ("Server", "", {}),
        ("Server", "Unknown", {}),
        ("Server", "(((", {}),
        ("X-Runtime", "fast", {}),
        ("X-Generator", "Homegrown CMS 3", {}),
        ("Via", "1.1 proxy.internal", {}),
        ("X-Other", "nginx/1.2.3", {}),
    ],
)
def test_header_table(header, value, expected):
    assert summary([(header, value)]) == expected


def test_no_version_is_invented():
    for t in fingerprint(
        [("Server", "nginx"), ("X-Powered-By", "PHP"), ("X-Powered-By", "Express"), ("Server", "Apache/ (Unix)"),
         ("X-AspNet-Version", "n/a")],
        '<meta name="generator" content="WordPress"><div ng-version="latest"></div><script src="/js/react.min.js"></script>',
        ["PHPSESSID", "laravel_session"],
    ):
        assert t.version is None and t.version_source is None, t.name


def test_unknown_server_product_kept_only_with_version():
    t = techs([("Server", "AcmeHTTPd/3.2")])["AcmeHTTPd"]
    assert (t.category, t.version, t.confidence.value) == ("server", "3.2", "MEDIUM")
    assert techs([("Server", "AcmeHTTPd")]) == {}


def test_parse_products_tokens():
    assert parse_products("Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3") == [
        ("Apache", "2.4.49"), ("OpenSSL", "1.1.1k"), ("PHP", "7.4.3"),
    ]
    assert parse_products("nginx/latest") == [("nginx", None)]


def test_repeated_sightings_merge_with_evidence():
    t = techs([("Server", "nginx"), ("Server", "nginx/1.25.3")], "<html><body><hr><center>nginx/1.25.3</center></body></html>")
    nginx = t["NGINX"]
    assert nginx.version == "1.25.3" and nginx.version_source == "Server header"
    assert [e.source for e in nginx.evidence] == ["http", "http", "http"]
    assert nginx.evidence[0].detail == "Server: nginx"


# -- cookies -----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("cookies", "expected"),
    [
        (["PHPSESSID"], {"PHP": "HIGH"}),
        (["JSESSIONID"], {"Java Servlet": "HIGH"}),
        (["laravel_session", "XSRF-TOKEN"], {"Laravel": "HIGH", "PHP": "MEDIUM"}),
        (["connect.sid"], {"Express": "MEDIUM", "Node.js": "MEDIUM"}),
        (["csrftoken", "sessionid"], {"Django": "MEDIUM", "Python": "MEDIUM"}),
        (["csrftoken"], {"Django": "LOW", "Python": "LOW"}),
        (["sessionid"], {}),
        (["ASP.NET_SessionId"], {"ASP.NET": "HIGH"}),
        ([".AspNetCore.Antiforgery.abc"], {"ASP.NET Core": "HIGH"}),
        (["_myapp_session"], {"Ruby on Rails": "LOW", "Ruby": "LOW"}),
        (["_ga", "theme", "session"], {}),
    ],
)
def test_cookie_names(cookies, expected):
    assert {n: t.confidence.value for n, t in techs(cookies=cookies).items()} == expected


# -- HTML --------------------------------------------------------------------------------------
NEXT_PAGE = """<!doctype html><html><head><link rel="stylesheet" href="/_next/static/css/a1b2.css"></head>
<body><div id="__next"></div><script id="__NEXT_DATA__" type="application/json">{"props":{}}</script></body></html>"""
WORDPRESS_PAGE = """<html><head><meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="https://blog.example.com/wp-content/themes/x/style.css">
<script src="https://blog.example.com/wp-includes/js/jquery/jquery.min.js"></script></head><body></body></html>"""
DJANGO_ADMIN = """<html><head><title>Log in | Django site admin</title>
<link rel="stylesheet" href="/static/admin/css/base.css"></head><body><form method="post">
<input type="hidden" name="csrfmiddlewaretoken" value="x"></form></body></html>"""


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (NEXT_PAGE, {"Next.js": ("frontend", None, None), "React": ("frontend", None, None)}),
        ('<div id="__nuxt"></div><script src="/_nuxt/entry.abc.js"></script>',
         {"Nuxt": ("frontend", None, None), "Vue": ("frontend", None, None)}),
        ('<div id="root" data-reactroot=""></div>', {"React": ("frontend", None, None)}),
        ('<script src="https://unpkg.com/react@18.2.0/umd/react.production.min.js"></script>',
         {"React": ("frontend", "18.2.0", "script URL")}),
        ('<app-root ng-version="17.0.8"></app-root>', {"Angular": ("frontend", "17.0.8", "ng-version attribute")}),
        ('<div ng-app="shop"></div>', {"AngularJS": ("frontend", None, None)}),
        ('<div id="app" data-v-app=""><p data-v-7ba5bd90>hi</p></div>', {"Vue": ("frontend", None, None)}),
        ('<main><p data-v-7ba5bd90>hi</p></main>', {"Vue": ("frontend", None, None)}),
        ('<h1 class="title svelte-1tky8bj">hi</h1>', {"Svelte": ("frontend", None, None)}),
        ('<script type="module" src="/@vite/client"></script>', {"Vite": ("frontend", None, None)}),
        (WORDPRESS_PAGE, {"WordPress": ("backend", "6.4.2", "meta generator tag"), "PHP": ("language", None, None),
                          "jQuery": ("frontend", None, None)}),
        ('<script src="/assets/jquery-3.6.0.min.js"></script>', {"jQuery": ("frontend", "3.6.0", "script URL")}),
        ('<script type="application/json" data-drupal-selector="drupal-settings-json">{}</script>',
         {"Drupal": ("backend", None, None), "PHP": ("language", None, None)}),
        (DJANGO_ADMIN, {"Django": ("backend", None, None), "Python": ("language", None, None)}),
        ('<meta name="generator" content="Hugo 0.120.4">', {"Hugo": ("frontend", "0.120.4", "meta generator tag")}),
        # error pages
        ("<html><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.18.0</center></body></html>",
         {"NGINX": ("server", "1.18.0", "error page body")}),
        ("<html><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>",
         {"NGINX": ("server", None, None)}),
        ("<address>Apache/2.4.41 (Ubuntu) Server at example.com Port 443</address>",
         {"Apache HTTP Server": ("server", "2.4.41", "error page body")}),
        ("<html><body><h1>Whitelabel Error Page</h1></body></html>", {"Spring Boot": ("backend", None, None)}),
        ("<html><body><pre>Cannot GET /nope</pre></body></html>",
         {"Express": ("backend", None, None), "Node.js": ("language", None, None)}),
        ("<h3>Apache Tomcat/9.0.65</h3>", {"Apache Tomcat": ("server", "9.0.65", "error page body")}),
        # safe / look-alike input
        ("", {}),
        ("plain text mentioning nginx, react and wp-content", {}),
        ("<html><body><p>We love WordPress and Next.js and __NEXT_DATA__</p></body></html>", {}),
        ('<div class="svelte">x</div><p data-view="1" data-v="2"></p><script src="/js/reactive-forms.js"></script>', {}),
        ('<meta name="generator" content="">', {}),
        ("<html><<<>>><div ng-version=></div><script src=", {"Angular": ("frontend", None, None)}),
        ('{"json": "not html", "server": "nginx/1.0"}', {}),
    ],
)
def test_html_samples(body, expected):
    assert summary(body=body) == expected


def test_technology_shape():
    t = techs([("Server", "nginx/1.18.0 (Ubuntu)")])["NGINX"]
    assert t.root is None and t.confidence.value == "HIGH"
    assert [(e.source, e.detail, e.file) for e in t.evidence] == [("http", "Server: nginx/1.18.0 (Ubuntu)", None)]


# -- scanner -----------------------------------------------------------------------------------
async def test_scanner_adds_inventory_and_no_findings(make_http, settings):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.headers["host"], request.url.path))
        if request.url.path == "/":
            return httpx.Response(301, headers={"Location": "/app", "Server": "nginx/1.18.0"})
        return httpx.Response(
            200,
            headers=[("X-Powered-By", "Express"), ("Set-Cookie", "connect.sid=s%3Aabc; Path=/; HttpOnly"),
                     ("Content-Type", "text/html")],
            text=NEXT_PAGE,
        )

    async with make_http(handler) as http:
        ctx = ScanContext(settings=settings, url="https://example.com/", http=http)
        scanner = FingerprintScanner()
        assert scanner.name == "fingerprint" and scanner.stage == 0 and scanner.applicable(ctx)
        assert await scanner.run(ctx) == []
    assert calls == [("GET", "example.com", "/"), ("GET", "example.com", "/app")]
    inv = {t.name: t for t in ctx.inventory.technologies}
    assert set(inv) == {"NGINX", "Express", "Node.js", "Next.js", "React"}
    assert (inv["NGINX"].version, inv["NGINX"].version_source) == ("1.18.0", "Server header")
    assert inv["NGINX"].evidence[0].detail == "Server: nginx/1.18.0 (from https://example.com/)"
    assert inv["Express"].version is None
    assert len(inv["Express"].evidence) == 2  # header + cookie name
    assert "abc" not in ctx.inventory.technologies[1].model_dump_json()  # cookie values are never recorded
    assert ctx.inventory.notes == []


async def test_scanner_nothing_recognised_adds_note(make_http, settings):
    async with make_http(lambda request: httpx.Response(200, text="hello")) as http:
        ctx = ScanContext(settings=settings, url="https://example.com/", http=http)
        assert await FingerprintScanner().run(ctx) == []
    assert ctx.inventory.technologies == []
    assert len(ctx.inventory.notes) == 1 and ctx.inventory.notes[0].startswith("fingerprint: ")
