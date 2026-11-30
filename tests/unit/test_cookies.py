from datetime import UTC, datetime

import httpx
import pytest

from vulnix.core.scanner import ScanContext
from vulnix.models import Category, EvidenceType, FindingStatus, Severity
from vulnix.scanners.cookies.analyzer import analyze_cookies
from vulnix.scanners.cookies.classify import CookieKind, classify
from vulnix.scanners.cookies.parser import parse_cookie_date, parse_set_cookie
from vulnix.scanners.cookies.scanner import CookiesScanner

NOW = datetime(2026, 1, 15, 12, 0, 0, tzinfo=UTC)
URL = "https://app.example.com/login"
# header {"alg":"HS256","typ":"JWT"} . payload {"sub":"1234567890"} . fake signature
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXBsYWNlaG9sZGVy"


def rules(lines, *, url=URL, https=True):
    out = {}
    for f in analyze_cookies(url, lines, https, now=NOW):
        out.setdefault(f.rule_id, []).append(f)
    return out


# -- parser ----------------------------------------------------------------------------------
def test_parse_basic_and_no_attributes():
    c = parse_set_cookie("sid=abc123")
    assert (c.name, c.value) == ("sid", "abc123")
    assert c.domain is None and c.path is None and c.same_site is None
    assert not c.secure and not c.http_only and not c.persistent and not c.partitioned


def test_parse_value_containing_equals_and_quotes():
    c = parse_set_cookie('data=a=b==; Path=/')
    assert (c.name, c.value, c.path) == ("data", "a=b==", "/")
    q = parse_set_cookie('pref="dark mode"; Secure')
    assert q.value == '"dark mode"' and q.secure


def test_parse_attribute_case_and_whitespace():
    c = parse_set_cookie("id=1;  SECURE ;httponly; sAmEsItE=sTrIcT; PATH=/app; DOMAIN=.Example.COM; Partitioned; Priority=high")
    assert c.secure and c.http_only and c.partitioned
    assert c.same_site == "Strict" and c.path == "/app" and c.domain == "example.com" and c.priority == "High"


def test_parse_duplicate_attributes_last_wins():
    c = parse_set_cookie("id=1; Path=/a; Path=/b; Domain=a.example.com; Domain=b.example.com; SameSite=Strict; SameSite=None")
    assert c.path == "/b" and c.domain == "b.example.com" and c.same_site == "None"


def test_parse_invalid_values_are_ignored():
    c = parse_set_cookie("id=1; SameSite=Banana; Max-Age=soon; Expires=never; Path=relative; Domain=")
    assert c.same_site is None and c.same_site_raw == "Banana"
    assert c.max_age is None and c.expires is None and c.path is None and c.domain is None


@pytest.mark.parametrize("line", ["", "novalue", "; Secure", "=orphan; Path=/", "   "])
def test_parse_lines_browsers_ignore(line):
    assert parse_set_cookie(line) is None


@pytest.mark.parametrize(
    "text",
    [
        "Sun, 06 Nov 1994 08:49:37 GMT",  # RFC 1123
        "Sunday, 06-Nov-94 08:49:37 GMT",  # RFC 850, two-digit year
        "Sun Nov  6 08:49:37 1994",  # asctime
        "06 Nov 1994 08:49:37",
        "Sun, 06-Nov-1994 08:49:37 GMT",
    ],
)
def test_expires_formats(text):
    assert parse_cookie_date(text) == datetime(1994, 11, 6, 8, 49, 37, tzinfo=UTC)


@pytest.mark.parametrize("text", ["", "tomorrow", "32 Nov 1994 08:49:37", "06 Nov 1994 25:00:00", "06 Foo 1994 08:49:37", "06 Nov 1994"])
def test_expires_garbage(text):
    assert parse_cookie_date(text) is None


def test_two_digit_year_pivot():
    assert parse_cookie_date("01 Jan 30 00:00:00").year == 2030
    assert parse_cookie_date("01 Jan 70 00:00:00").year == 1970


def test_max_age_takes_precedence_over_expires():
    c = parse_set_cookie("id=1; Expires=Wed, 01 Jan 2020 00:00:00 GMT; Max-Age=3600")
    assert c.expiry(NOW) == datetime(2026, 1, 15, 13, 0, 0, tzinfo=UTC)
    assert not c.is_deletion(NOW)
    d = parse_set_cookie("id=1; Max-Age=0; Expires=Wed, 01 Jan 2099 00:00:00 GMT")
    assert d.is_deletion(NOW)
    assert parse_set_cookie("id=1; Max-Age=-5").is_deletion(NOW)
    assert parse_set_cookie("id=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT").is_deletion(NOW)
    assert not parse_set_cookie("id=1").is_deletion(NOW)


# -- classification ----------------------------------------------------------------------------
@pytest.mark.parametrize(
    "name", ["sessionid", "session", "sid", "PHPSESSID", "JSESSIONID", "ASP.NET_SessionId", "connect.sid", "laravel_session",
             "auth", "token", "jwt", "access_token", "refresh_token", "remember", "__Host-id", "__Secure-app"],
)
def test_classify_session(name):
    assert classify(name) is CookieKind.SESSION


@pytest.mark.parametrize("name", ["csrftoken", "XSRF-TOKEN", "_csrf", "__Host-csrf"])
def test_classify_csrf(name):
    assert classify(name) is CookieKind.CSRF


@pytest.mark.parametrize("name", ["_ga", "_gid", "lang", "theme", "consent", "considered"])
def test_classify_ordinary(name):
    assert classify(name) is CookieKind.ORDINARY


# -- rules -------------------------------------------------------------------------------------
def test_hardened_session_cookie_has_no_findings():
    assert rules(["__Host-session=abc; Secure; HttpOnly; SameSite=Lax; Path=/"]) == {}
    assert rules(["sessionid=abc; Secure; HttpOnly; SameSite=Strict; Path=/"]) == {}


def test_no_cookies_and_malformed_lines():
    assert rules([]) == {}
    assert rules(["", "garbage", ";;;", "=x"]) == {}


def test_no_secure_severity_by_kind():
    r = rules(["sessionid=abc; HttpOnly; SameSite=Lax", "theme=dark; HttpOnly; SameSite=Lax"])
    sev = {f.evidence[0].data["name"]: f.severity for f in r["CKY-NO-SECURE"]}
    assert sev == {"sessionid": Severity.MEDIUM, "theme": Severity.LOW}
    f = r["CKY-NO-SECURE"][0]
    assert f.category is Category.COOKIE_SECURITY and f.status is FindingStatus.CONFIRMED and f.cwe_ids == ["CWE-614"]
    assert f.target == "https://app.example.com/login [cookie sessionid]"
    assert "CKY-SENT-OVER-HTTP" not in r


def test_http_url_reports_cleartext_instead_of_missing_secure():
    r = rules(["sessionid=abc; HttpOnly; SameSite=Lax"], url="http://app.example.com/", https=False)
    assert "CKY-NO-SECURE" not in r
    assert r["CKY-SENT-OVER-HTTP"][0].severity is Severity.MEDIUM
    assert r["CKY-SENT-OVER-HTTP"][0].cwe_ids == ["CWE-319"]
    ordinary = rules(["theme=dark; HttpOnly; SameSite=Lax"], url="http://app.example.com/", https=False)
    assert ordinary["CKY-SENT-OVER-HTTP"][0].severity is Severity.LOW


def test_httponly_session_csrf_and_ordinary():
    r = rules(["PHPSESSID=abc; Secure; SameSite=Lax"])
    assert r["CKY-NO-HTTPONLY"][0].severity is Severity.MEDIUM
    assert "CKY-NO-HTTPONLY" not in rules(["XSRF-TOKEN=abc; Secure; SameSite=Lax"])
    assert "CKY-NO-HTTPONLY" not in rules(["csrftoken=abc; Secure; SameSite=Lax"])
    ga = rules(["_ga=GA1.2.1; Secure; SameSite=Lax"])
    assert [f.severity for f in ga["CKY-NO-HTTPONLY"]] == [Severity.INFO]
    assert set(ga) == {"CKY-NO-HTTPONLY"}


def test_samesite_absent_invalid_and_present():
    r = rules(["sessionid=abc; Secure; HttpOnly"])
    f = r["CKY-NO-SAMESITE"][0]
    assert f.severity is Severity.LOW and "default to Lax" in f.description
    invalid = rules(["sessionid=abc; Secure; HttpOnly; SameSite=Yes"])
    assert "invalid" in invalid["CKY-NO-SAMESITE"][0].title
    assert rules(["_ga=1; Secure; HttpOnly"])["CKY-NO-SAMESITE"][0].severity is Severity.INFO
    assert "CKY-NO-SAMESITE" not in rules(["sessionid=abc; Secure; HttpOnly; SameSite=lax"])


def test_samesite_none_variants():
    insecure = rules(["widget=1; HttpOnly; SameSite=None"])
    assert insecure["CKY-SAMESITE-NONE-INSECURE"][0].severity is Severity.MEDIUM
    assert "CKY-SAMESITE-NONE" not in insecure
    session = rules(["sessionid=abc; Secure; HttpOnly; SameSite=None"])
    assert set(session) == {"CKY-SAMESITE-NONE"} and session["CKY-SAMESITE-NONE"][0].severity is Severity.LOW
    # an ordinary cross-site cookie that is correctly marked is fine
    assert rules(["widget=1; Secure; HttpOnly; SameSite=None"]) == {}


def test_host_prefix_requirements():
    assert "CKY-PREFIX-HOST-INVALID" not in rules(["__Host-sid=a; Secure; HttpOnly; SameSite=Lax; Path=/"])
    for line in (
        "__Host-sid=a; HttpOnly; SameSite=Lax; Path=/",
        "__Host-sid=a; Secure; HttpOnly; SameSite=Lax; Path=/app",
        "__Host-sid=a; Secure; HttpOnly; SameSite=Lax",
        "__Host-sid=a; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=example.com",
    ):
        assert rules([line])["CKY-PREFIX-HOST-INVALID"][0].severity is Severity.MEDIUM, line


def test_secure_prefix_requirements():
    assert rules(["__Secure-sid=a; Secure; HttpOnly; SameSite=Lax; Domain=example.com"]).keys() == {"CKY-BROAD-DOMAIN"}
    bad = rules(["__Secure-sid=a; HttpOnly; SameSite=Lax"])
    assert "CKY-PREFIX-SECURE-INVALID" in bad and "CKY-PREFIX-HOST-INVALID" not in bad


def test_broad_domain_only_for_session_cookie_on_parent_domain():
    base = "; Secure; HttpOnly; SameSite=Lax"
    assert rules([f"sessionid=a; Domain=.example.com{base}"])["CKY-BROAD-DOMAIN"][0].severity is Severity.LOW
    assert "CKY-BROAD-DOMAIN" not in rules([f"sessionid=a; Domain=app.example.com{base}"])  # own host
    assert "CKY-BROAD-DOMAIN" not in rules([f"sessionid=a{base}"])  # host-only
    assert "CKY-BROAD-DOMAIN" not in rules([f"theme=dark; Domain=example.com{base}"])  # not a session cookie
    assert "CKY-BROAD-DOMAIN" not in rules([f"sessionid=a; Domain=notexample.com{base}"])  # not a parent


def test_session_lifetime():
    base = "; Secure; HttpOnly; SameSite=Lax"
    long_lived = rules([f"sessionid=a; Max-Age=7776000{base}"])  # 90 days
    f = long_lived["CKY-LONG-LIVED-SESSION"][0]
    assert f.severity is Severity.LOW and f.evidence[0].data["lifetime_days"] == 90
    via_expires = rules([f"sessionid=a; Expires=Fri, 15 Jan 2027 12:00:00 GMT{base}"])
    assert via_expires["CKY-LONG-LIVED-SESSION"][0].evidence[0].data["lifetime_days"] == 365
    week = rules([f"sessionid=a; Max-Age=604800{base}"])
    assert set(week) == {"CKY-PERSISTENT-SESSION"} and week["CKY-PERSISTENT-SESSION"][0].severity is Severity.INFO
    assert rules([f"sessionid=a{base}"]) == {}  # browser-session cookie
    assert rules([f"theme=dark; Max-Age=31536000{base}"]) == {}  # ordinary cookie may live long


def test_deletion_cookies_produce_no_findings():
    assert rules(["sessionid=deleted; Max-Age=0", "token=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"]) == {}


def test_jwt_in_script_readable_cookie():
    r = rules([f"token={JWT}; Secure; SameSite=Strict"])
    f = r["CKY-SENSITIVE-VALUE"][0]
    assert f.severity is Severity.LOW and f.evidence[0].data["value_type"] == "jwt"
    assert f.evidence[0].data["value_type"] == "jwt" and "jwt_alg" not in f.evidence[0].data  # nothing derived from the value
    assert "CKY-SENSITIVE-VALUE" not in rules([f"token={JWT}; Secure; HttpOnly; SameSite=Strict"])
    # three dot-separated chunks that are not a JWT
    assert "CKY-SENSITIVE-VALUE" not in rules(["token=aaaaaaaaaaaa.bbbbbbbb.cccccccc; Secure; SameSite=Strict"])


def test_embedded_data_in_value():
    r = rules(["prefs=user%3Dalice%26password%3Dhunter2hunter2; Secure; HttpOnly; SameSite=Lax"])
    f = r["CKY-SENSITIVE-VALUE"][0]
    assert f.severity is Severity.MEDIUM and f.status is FindingStatus.POTENTIAL
    assert f.evidence[0].data["value_type"] == ["password-parameter", "user-parameter"]
    email = rules(["who=alice%40corp.example.org; Secure; HttpOnly; SameSite=Lax"])
    assert email["CKY-SENSITIVE-VALUE"][0].evidence[0].data["value_type"] == ["email"]
    assert rules(["prefs=dGhlbWU9ZGFyaw; Secure; HttpOnly; SameSite=Lax"]) == {}  # opaque
    assert rules(["theme=superuser; Secure; HttpOnly; SameSite=Lax"]) == {}  # 'user' without '='


def test_duplicate_name_with_different_attributes():
    r = rules(["sessionid=a; Secure; HttpOnly; SameSite=Lax; Path=/", "sessionid=b; Secure; SameSite=Lax; Path=/"])
    dup = r["CKY-DUPLICATE-NAME"][0]
    assert len(dup.evidence) == 2 and dup.severity is Severity.LOW
    assert len(r["CKY-NO-HTTPONLY"]) == 1  # the last line is what the browser stores
    same = rules(["sessionid=a; Secure; HttpOnly; SameSite=Lax; Path=/", "sessionid=b; Secure; HttpOnly; SameSite=Lax; Path=/"])
    assert same == {}
    other_path = rules(["sessionid=a; Secure; HttpOnly; SameSite=Lax; Path=/", "sessionid=b; Secure; SameSite=Lax; Path=/api"])
    assert "CKY-DUPLICATE-NAME" not in other_path


def test_values_never_appear_in_serialized_findings():
    secret = "s3cr3tSessionValue987"
    lines = [
        f"sessionid={secret}; Domain=example.com; Max-Age=99999999",
        f"token={JWT}",
        "prefs=password%3Dhunter2hunter2%26user%3Dalice%40corp.example.org",
        f"__Host-x={secret}xyz; Path=/nope",
    ]
    findings = analyze_cookies(URL, lines, True, now=NOW) + analyze_cookies("http://app.example.com/", lines, False, now=NOW)
    assert len(findings) > 15
    blob = "\n".join(f.model_dump_json() for f in findings)
    for needle in (secret, JWT, JWT.split(".")[1], JWT.split(".")[2], "hunter2", "alice", "corp.example.org"):
        assert needle not in blob
    for f in findings:
        assert f.rule_id.startswith("CKY-") and f.description and f.impact and f.remediation and f.references
        e = f.evidence[0]
        assert e.type is EvidenceType.HTTP_RESPONSE and e.redacted and "[REDACTED]" in e.snippet
        assert "value" not in e.data and e.data["set_by"]
    assert any(f.evidence[0].snippet == "Set-Cookie: sessionid=[REDACTED]; Domain=example.com; Max-Age=99999999" for f in findings)


# -- scanner -----------------------------------------------------------------------------------
async def test_scanner_follows_chain_and_attributes_cookies(make_http, settings):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.headers["host"], request.url.path))
        if request.url.path == "/":
            return httpx.Response(302, headers=[("Location", "/home"), ("Set-Cookie", "sessionid=abc; Secure; SameSite=Lax; Path=/")])
        return httpx.Response(
            200,
            headers=[
                ("Set-Cookie", "sessionid=abc; Secure; SameSite=Lax; Path=/"),
                ("Set-Cookie", "lang=en; Secure; HttpOnly; SameSite=Lax"),
                ("Set-Cookie", "tracker=1; Secure; HttpOnly"),
            ],
        )

    async with make_http(handler) as http:
        ctx = ScanContext(settings=settings, url="https://example.com/", http=http)
        findings = await CookiesScanner().run(ctx)
    assert seen == [("GET", "example.com", "/"), ("GET", "example.com", "/home")]
    got = sorted((f.rule_id, f.target) for f in findings)
    assert got == [
        ("CKY-NO-HTTPONLY", "https://example.com/ [cookie sessionid]"),  # reported once, at the URL that first set it
        ("CKY-NO-SAMESITE", "https://example.com/home [cookie tracker]"),
    ]
    assert findings[0].evidence[0].data["redirect_chain"] == ["https://example.com/", "https://example.com/home"]
    assert ctx.inventory.notes == []


async def test_scanner_no_cookies_adds_note(make_http, settings):
    async with make_http(lambda request: httpx.Response(200, text="ok")) as http:
        ctx = ScanContext(settings=settings, url="https://example.com/", http=http)
        assert await CookiesScanner().run(ctx) == []
    assert len(ctx.inventory.notes) == 1 and ctx.inventory.notes[0].startswith("cookies: ")
