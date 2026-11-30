from vulnix.models import Severity
from vulnix.scanners.headers.analyzer import HeaderAnalyzer

GOOD = [
    ("Content-Security-Policy", "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Cross-Origin-Embedder-Policy", "require-corp"),
    ("Server", "nginx"),
]


def rules(lines, https=True, html=True):
    return {f.rule_id: f for f in HeaderAnalyzer("https://example.com/", lines, is_https=https, is_html=html).analyze()}


def replace(name, *values):
    return [(n, v) for n, v in GOOD if n != name] + [(name, v) for v in values]


def test_hardened_response_has_no_findings():
    assert rules(GOOD) == {}


def test_all_missing():
    r = rules([])
    assert {"HDR-CSP-MISSING", "HDR-HSTS-MISSING", "HDR-XCTO-MISSING", "HDR-FRAMING-UNRESTRICTED",
            "HDR-REFERRER-MISSING", "HDR-PERMISSIONS-MISSING", "HDR-COOP-MISSING", "HDR-CORP-MISSING",
            "HDR-COEP-MISSING"} <= set(r)
    assert r["HDR-CSP-MISSING"].severity is Severity.MEDIUM
    assert r["HDR-CSP-MISSING"].evidence[0].data["values"] == []


def test_non_html_does_not_demand_csp():
    r = rules([], html=False)
    assert "HDR-CSP-MISSING" not in r and "HDR-FRAMING-UNRESTRICTED" not in r
    assert "HDR-XCTO-MISSING" in r


def test_csp_weak_directives_detected_not_just_presence():
    r = rules(replace("Content-Security-Policy", "default-src *; script-src 'unsafe-inline' 'unsafe-eval' https:"))
    assert {"HDR-CSP-UNSAFE-INLINE", "HDR-CSP-UNSAFE-EVAL", "HDR-CSP-BROAD-SOURCE", "HDR-CSP-OBJECT-SRC",
            "HDR-CSP-BASE-URI", "HDR-CSP-NO-FRAME-ANCESTORS"} <= set(r)
    assert "HDR-CSP-MISSING" not in r


def test_csp_unsafe_inline_neutralised_by_nonce():
    r = rules(replace("Content-Security-Policy", "script-src 'nonce-x' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"))
    assert "HDR-CSP-UNSAFE-INLINE" not in r


def test_csp_default_src_self_covers_object_src():
    r = rules(replace("Content-Security-Policy", "default-src 'self'; base-uri 'self'; frame-ancestors 'self'"))
    assert "HDR-CSP-OBJECT-SRC" not in r and "HDR-CSP-NO-SCRIPT-SRC" not in r


def test_csp_no_script_restriction():
    r = rules(replace("Content-Security-Policy", "img-src 'self'"))
    assert "HDR-CSP-NO-SCRIPT-SRC" in r


def test_multiple_csp_policies_intersect():
    # the second policy forbids inline script, so the first one's unsafe-inline is not effective
    strict = "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    r = rules(replace("Content-Security-Policy", "script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'", strict))
    assert "HDR-CSP-UNSAFE-INLINE" not in r and "HDR-CSP-MULTIPLE" in r


def test_csp_report_only_is_not_enforcement():
    lines = [(n, v) for n, v in GOOD if n != "Content-Security-Policy"] + [("Content-Security-Policy-Report-Only", "default-src 'self'")]
    r = rules(lines)
    assert "HDR-CSP-REPORT-ONLY" in r and "HDR-CSP-MISSING" not in r


def test_hsts_variants():
    assert "HDR-HSTS-SHORT" in rules(replace("Strict-Transport-Security", "max-age=3600; includeSubDomains"))
    assert "HDR-HSTS-DISABLED" in rules(replace("Strict-Transport-Security", "max-age=0"))
    assert "HDR-HSTS-INVALID" in rules(replace("Strict-Transport-Security", "includeSubDomains"))
    assert "HDR-HSTS-NO-SUBDOMAINS" in rules(replace("Strict-Transport-Security", "max-age=31536000"))
    assert set(rules(replace("Strict-Transport-Security", 'max-age="31536000"; includeSubDomains'))) == set()


def test_hsts_over_http_is_ignored_not_missing():
    r = rules(GOOD, https=False)
    assert "HDR-HSTS-OVER-HTTP" in r and "HDR-HSTS-MISSING" not in r
    assert "HDR-HSTS-MISSING" not in rules([], https=False)


def test_duplicate_and_conflicting_headers():
    r = rules(replace("X-Frame-Options", "DENY", "SAMEORIGIN"))
    assert r["HDR-XFO-CONFLICT"].evidence[0].data["values"] == ["DENY", "SAMEORIGIN"]
    assert "HDR-XFO-DUPLICATE" in rules(replace("X-Frame-Options", "DENY", "DENY"))
    r = rules(replace("Strict-Transport-Security", "max-age=31536000; includeSubDomains", "max-age=0"))
    assert r["HDR-HSTS-DUPLICATE"].severity is Severity.MEDIUM


def test_xfo_invalid_values():
    assert "HDR-XFO-ALLOW-FROM" in rules(replace("X-Frame-Options", "ALLOW-FROM https://a.example"))
    assert "HDR-XFO-INVALID" in rules(replace("X-Frame-Options", "ALLOWALL"))


def test_frame_ancestors_substitutes_for_xfo():
    lines = [(n, v) for n, v in GOOD if n != "X-Frame-Options"]
    assert "HDR-FRAMING-UNRESTRICTED" not in rules(lines)
    wild = replace("Content-Security-Policy", "default-src 'self'; base-uri 'self'; frame-ancestors *")
    assert "HDR-FRAME-ANCESTORS-WILDCARD" in rules(wild)


def test_xcto_wrong_value():
    assert "HDR-XCTO-INVALID" in rules(replace("X-Content-Type-Options", "sniff"))
    assert "HDR-XCTO-INVALID" not in rules(replace("X-Content-Type-Options", "NoSniff"))


def test_referrer_policy_uses_last_valid_token():
    assert "HDR-REFERRER-LEAKY" in rules(replace("Referrer-Policy", "unsafe-url"))
    assert "HDR-REFERRER-LEAKY" not in rules(replace("Referrer-Policy", "unsafe-url, strict-origin"))
    assert "HDR-REFERRER-INVALID" in rules(replace("Referrer-Policy", "bogus"))


def test_permissions_policy_wildcard():
    assert "HDR-PERMISSIONS-WILDCARD" in rules(replace("Permissions-Policy", "camera=*, fullscreen=*"))
    assert "HDR-PERMISSIONS-WILDCARD" not in rules(replace("Permissions-Policy", "fullscreen=*"))


def test_cross_origin_invalid_and_unsafe():
    assert "HDR-COOP-INVALID" in rules(replace("Cross-Origin-Opener-Policy", "sameorigin"))
    assert "HDR-COEP-UNSAFE-NONE" in rules(replace("Cross-Origin-Embedder-Policy", "unsafe-none"))


def test_information_disclosure():
    r = rules(replace("Server", "nginx/1.18.0 (Ubuntu)") + [("X-Powered-By", "Express")])
    assert r["HDR-SERVER-VERSION"].severity is Severity.LOW
    assert r["HDR-X-POWERED-BY"].severity is Severity.INFO
    assert "HDR-SERVER-VERSION" not in rules(GOOD)
