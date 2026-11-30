"""Pure analysis of server behaviour: advertised methods, error pages, redirects, proxy indicators.

All functions take recorded ``HttpResponse`` objects. They describe what was externally observed;
an advertised method is reported as advertised (not as working) unless an opt-in active probe
exercised it.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from vulnix.core.net import HttpResponse, normalize_host
from vulnix.models import Confidence, Finding, FindingStatus, Severity, TechEvidence, Technology
from vulnix.scanners.webserver.analyzer import (
    REF_ERRORS,
    REF_METHODS,
    REF_REDIRECT,
    make_finding,
    response_evidence,
    safe_snippet,
)

OPEN_REDIRECT_PROBE_HOST = "vulnix-probe.example"
OPEN_REDIRECT_PARAMS = ("next", "url", "redirect", "return")
_DANGEROUS_ALLOW = ("PUT", "DELETE", "PATCH", "CONNECT")
_WEBDAV = ("PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK")

# (framework, signature) - pages that only appear when a debug mode is switched on.
_DEBUG_PAGES = [
    ("Django (DEBUG = True)", re.compile(r"seeing this error because you have\s*(?:<code>)?\s*DEBUG\s*=\s*True", re.IGNORECASE)),
    ("Laravel (Ignition / Whoops)", re.compile(
        r"Whoops\\\\?Run|Whoops, looks like something went wrong|spatie/laravel-ignition|facade/ignition|"
        r"window\.ignite\(|class=\"Whoops", re.IGNORECASE)),
    ("Ruby on Rails (development error page)", re.compile(
        r"Rails\.root:|Action Controller: Exception caught|<h1>Routing Error</h1>[\s\S]{0,4000}Rails\.root", re.IGNORECASE)),
    ("ASP.NET (detailed error page)", re.compile(
        r"Server Error in '[^']*' Application\.[\s\S]{0,20000}(?:Stack Trace:|Source Error:)", re.IGNORECASE)),
    ("ASP.NET Core (developer exception page)", re.compile(
        r"An unhandled exception occurred while processing the request", re.IGNORECASE)),
    ("Spring Boot (Whitelabel error page with trace)", re.compile(
        r"Whitelabel Error Page[\s\S]{0,20000}\bat [\w.$]+\([\w$]+\.java:\d+\)")),
    ("Werkzeug / Flask debugger", re.compile(r"Werkzeug Debugger|<div class=\"debugger\">", re.IGNORECASE)),
]
_STACK_TRACES = [
    ("Node.js stack trace", re.compile(r"\bat (?:Object\.(?:<|&lt;)anonymous(?:>|&gt;)|[\w.$<>]+ \()?/[^\s()]+\.[cm]?js:\d+:\d+")),
    ("Node.js stack trace", re.compile(r"\bat Object\.(?:<|&lt;)anonymous(?:>|&gt;)")),
    ("Python traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("Java stack trace", re.compile(r"\bat [\w.$]+\([\w$]+\.java:\d+\)")),
    ("PHP error", re.compile(r"(?:Fatal error|Warning|Parse error)</b>:[\s\S]{0,300} on line <b>\d+|PHP Stack trace:|Stack trace:\s*#0 ")),
    (".NET stack trace", re.compile(r"\bat [\w.]+\([^)]*\) in [^\n]+:line \d+")),
]
_VERSION_BANNER = re.compile(
    r"\b(Apache Tomcat|Apache|nginx|openresty|Microsoft-IIS|lighttpd|Jetty|PHP|Werkzeug|gunicorn|Express)"
    r"/(\d+(?:\.\d+){1,3})"
)
_FRAMEWORK_ERROR = [
    ("Spring Boot Whitelabel error page", re.compile(r"Whitelabel Error Page")),
    ("ASP.NET version footer", re.compile(r"Version Information:[\s\S]{0,80}Microsoft \.NET Framework Version:\s*[\d.]+")),
]

# header -> product for well-known intermediaries
_PROXY_PRODUCTS = [
    ("cf-ray", None, "Cloudflare"),
    ("server", "cloudflare", "Cloudflare"),
    ("x-amz-cf-id", None, "Amazon CloudFront"),
    ("via", "cloudfront", "Amazon CloudFront"),
    ("x-varnish", None, "Varnish"),
    ("via", "varnish", "Varnish"),
    ("x-fastly-request-id", None, "Fastly"),
    ("x-served-by", "cache-", "Fastly"),
    ("server", "akamaighost", "Akamai"),
    ("x-akamai-transformed", None, "Akamai"),
    ("x-azure-ref", None, "Azure Front Door"),
    ("x-vercel-id", None, "Vercel"),
    ("x-nf-request-id", None, "Netlify"),
]
_PROXY_GENERIC = ("via", "x-cache", "x-cache-hits", "x-cache-status", "x-proxy-cache", "x-forwarded-for",
                  "x-forwarded-host", "x-forwarded-proto", "x-forwarded-server")


def advertised_methods(resp: HttpResponse) -> dict[str, list[str]]:
    """Methods listed in Allow / Access-Control-Allow-Methods, upper-cased, per header."""
    out: dict[str, list[str]] = {}
    for header in ("allow", "access-control-allow-methods"):
        methods: list[str] = []
        for value in resp.header_values(header):
            methods += [m.strip().upper() for m in value.split(",") if m.strip()]
        if methods:
            out[header] = list(dict.fromkeys(methods))
    return out


def analyze_methods(resp: HttpResponse) -> list[Finding]:
    """Findings from an OPTIONS response. Advertising a method is not proof that it succeeds."""
    advertised = advertised_methods(resp)
    if not advertised:
        return []
    every = {m for methods in advertised.values() for m in methods}
    findings: list[Finding] = []
    evidence = response_evidence(resp, "Methods advertised in the OPTIONS response", advertised=advertised)
    if "TRACE" in every or "TRACK" in every:
        findings.append(make_finding(
            "WEB-METHOD-TRACE", "TRACE method is advertised", Severity.LOW, resp.url,
            "the OPTIONS response lists TRACE among the allowed methods. The method was advertised, not "
            "exercised; whether a TRACE request actually succeeds was not tested.",
            "If TRACE is really enabled it echoes request headers back, which can help bypass HttpOnly "
            "protections in combination with other flaws.",
            "Disable TRACE (Apache 'TraceEnable off'; nginx rejects it by default; remove it from any "
            "Allow header generated by the application).",
            evidence, status=FindingStatus.POTENTIAL, confidence=Confidence.MEDIUM, cwe="CWE-693",
            refs=(REF_METHODS,),
        ))
    dangerous = sorted(
        {m for m in advertised.get("allow", []) if m in _DANGEROUS_ALLOW} | {m for m in every if m in _WEBDAV}
    )
    if dangerous:
        findings.append(make_finding(
            "WEB-METHODS-DANGEROUS-ADVERTISED", "State-changing HTTP methods advertised on the site root",
            Severity.LOW, resp.url,
            f"the OPTIONS response for the root path advertises: {', '.join(dangerous)}. This is an "
            "advertisement only; the methods were not sent, so it is unknown whether they are accepted "
            "or require authentication.",
            "If the server accepts these methods without authorization, content could be uploaded, "
            "modified or deleted (e.g. via WebDAV).",
            "Disable methods the site does not need (WebDAV modules, PUT/DELETE handlers) or make sure "
            "they require authentication.",
            evidence, status=FindingStatus.POTENTIAL, confidence=Confidence.LOW, cwe="CWE-650", refs=(REF_METHODS,),
        ))
    return findings


def analyze_trace(resp: HttpResponse, marker: str) -> Finding | None:
    """Result of an opt-in active TRACE request that carried ``marker`` in a request header."""
    if resp.status != 200 or marker.encode() not in resp.body:
        return None
    return make_finding(
        "WEB-METHOD-TRACE-ENABLED", "TRACE method is enabled", Severity.LOW, resp.url,
        "a TRACE request was answered with status 200 and the response body echoed the marker header "
        "that the scanner sent.",
        "Request headers are reflected to the client, which can expose HttpOnly cookies or "
        "proxy-added authentication headers in combination with other flaws (cross-site tracing).",
        "Disable TRACE on the web server and on any proxy in front of it.",
        response_evidence(resp, "TRACE response echoed the scanner's marker header", echoed_marker=True),
        cwe="CWE-693", refs=(REF_METHODS,),
    )


def analyze_error_page(resp: HttpResponse, trigger: str) -> list[Finding]:
    """Information disclosure in an error response (``trigger`` says how it was provoked)."""
    text = resp.body[:300_000].decode("utf-8", errors="replace")
    for framework, rx in _DEBUG_PAGES:
        match = rx.search(text)
        if match:
            evidence = response_evidence(resp, f"Error page matches the debug-page signature of {framework}",
                                         trigger=trigger, signature=framework)
            evidence.snippet = safe_snippet(match.group(0)[:160])
            return [make_finding(
                "WEB-DEBUG-PAGE", f"Framework debug page exposed: {framework}", Severity.HIGH, resp.url,
                f"a request for {trigger} returned a detailed debug error page ({framework}).",
                "Debug pages reveal source code, file paths, settings and environment details, and some "
                "debuggers allow code execution.",
                "Turn off debug mode in production and serve a generic error page.",
                evidence, cwe="CWE-489", refs=(REF_ERRORS,),
            )]
    for kind, rx in _STACK_TRACES:
        match = rx.search(text)
        if match:
            evidence = response_evidence(resp, f"Error page contains a {kind}", trigger=trigger, signature=kind)
            evidence.snippet = safe_snippet(match.group(0)[:160])
            return [make_finding(
                "WEB-DEBUG-PAGE", f"Stack trace in error response ({kind})", Severity.MEDIUM, resp.url,
                f"a request for {trigger} returned an error page containing a {kind}.",
                "Stack traces disclose internal file paths, library names and code structure.",
                "Catch errors centrally and return a generic error page; log details server-side only.",
                evidence, cwe="CWE-209", refs=(REF_ERRORS,),
            )]
    disclosures = [f"{m.group(1)}/{m.group(2)}" for m in _VERSION_BANNER.finditer(text)]
    disclosures += [name for name, rx in _FRAMEWORK_ERROR if rx.search(text)]
    disclosures = list(dict.fromkeys(disclosures))[:5]
    if resp.status >= 400 and disclosures:
        return [make_finding(
            "WEB-ERROR-DISCLOSURE", "Error page discloses server software details", Severity.LOW, resp.url,
            f"a request for {trigger} returned status {resp.status} with an error page that names: "
            f"{', '.join(disclosures)}.",
            "Exact product and version information lets attackers match the server against known "
            "vulnerabilities.",
            "Use custom error pages and suppress version banners (e.g. nginx 'server_tokens off', Apache "
            "'ServerSignature Off').",
            response_evidence(resp, "Error page body names server software", trigger=trigger, disclosed=disclosures),
            cwe="CWE-209", refs=(REF_ERRORS,),
        )]
    return []


def analyze_redirects(resp: HttpResponse, target_url: str) -> list[Finding]:
    """Insecure redirect behaviour in the chain recorded for the main URL."""
    findings: list[Finding] = []
    target_host = normalize_host(urlsplit(target_url).hostname or "")
    for hop in [*resp.history, resp]:
        location = hop.headers.get("location")
        if hop.status not in (301, 302, 303, 307, 308) or not location:
            continue
        nxt = urljoin(hop.url, location)
        nxt_parts = urlsplit(nxt)
        evidence = response_evidence(hop, f"Redirect from {hop.url} to {safe_snippet(nxt)}", location=safe_snippet(nxt))
        if urlsplit(hop.url).scheme == "https" and nxt_parts.scheme == "http":
            findings.append(make_finding(
                "WEB-REDIRECT-DOWNGRADE", "HTTPS URL redirects to plain HTTP", Severity.MEDIUM, hop.url,
                f"{hop.url} answered with status {hop.status} and a Location using http://.",
                "Users are moved from an encrypted to an unencrypted connection, where traffic can be "
                "read or modified.",
                "Redirect only to https:// URLs and enable HSTS.",
                evidence, cwe="CWE-319",
            ))
        elif hop is resp and normalize_host(nxt_parts.hostname or "") != target_host:
            findings.append(make_finding(
                "WEB-REDIRECT-EXTERNAL", "Target redirects to a host outside the scan scope", Severity.INFO, hop.url,
                f"{hop.url} redirects to host '{nxt_parts.hostname}', which is outside the authorized "
                "scope; the redirect was not followed and that host was not assessed.",
                "The content users actually receive is served by a host this scan did not cover.",
                "If that host belongs to you, add it to the scope and scan it as well.",
                evidence, confidence=Confidence.HIGH,
            ))
    return findings


def analyze_open_redirect(resp: HttpResponse, param: str) -> Finding | None:
    """Result of an opt-in probe that put ``https://<probe host>/`` into query parameter ``param``."""
    location = resp.headers.get("location", "")
    if resp.status not in (301, 302, 303, 307, 308) or not location:
        return None
    parts = urlsplit(urljoin(resp.url, location))
    if normalize_host(parts.hostname or "") != OPEN_REDIRECT_PROBE_HOST:
        return None
    return make_finding(
        "WEB-OPEN-REDIRECT", f"Open redirect via the '{param}' parameter", Severity.MEDIUM, resp.url,
        f"a GET with {param}=https://{OPEN_REDIRECT_PROBE_HOST}/ was answered with a redirect whose "
        "Location points to that external host.",
        "Links to this site can be crafted that forward victims to an attacker-controlled site, which "
        "supports phishing and can leak tokens in OAuth-style flows.",
        "Only redirect to relative paths or to an allowlist of known destinations.",
        response_evidence(resp, f"Location header points to the probe host supplied in '{param}'",
                          parameter=param, location=safe_snippet(location)),
        cwe="CWE-601", refs=(REF_REDIRECT,),
    )


def analyze_proxy(resp: HttpResponse) -> tuple[list[Finding], list[Technology]]:
    """Reverse-proxy / CDN indicators in response headers."""
    indicators: dict[str, str] = {}
    products: list[str] = []
    for header, needle, product in _PROXY_PRODUCTS:
        value = resp.headers.get(header)
        if value is not None and (needle is None or needle in value.lower()):
            indicators[header] = value[:120]
            if product not in products:
                products.append(product)
    for header in _PROXY_GENERIC:
        value = resp.headers.get(header)
        if value is not None:
            indicators.setdefault(header, value[:120])
    if not indicators:
        return [], []
    technologies = [
        Technology(
            name=product, category="infrastructure", confidence=Confidence.MEDIUM,
            evidence=[TechEvidence(source="http", detail="response headers: " + ", ".join(sorted(indicators)))],
        )
        for product in products
    ]
    named = f" ({', '.join(products)})" if products else ""
    finding = make_finding(
        "WEB-REVERSE-PROXY", "Responses pass through a reverse proxy or CDN" + named, Severity.INFO, resp.url,
        f"the response carries intermediary headers: {', '.join(sorted(indicators))}. Headers, banners and "
        "TLS settings seen by this scan may be those of the intermediary; the origin server behind it "
        "may be configured differently and was not reached directly.",
        "Findings about server software and transport security describe the edge, not necessarily the origin.",
        "No action required. Make sure the origin only accepts traffic from the intermediary and review "
        "the origin's configuration separately.",
        response_evidence(resp, "Intermediary indicators in response headers", indicators=indicators, products=products),
        confidence=Confidence.MEDIUM,
    )
    return [finding], technologies


def _server_product(resp: HttpResponse) -> str:
    return resp.headers.get("server", "").split("/")[0].split(" ")[0].strip().lower()


def analyze_server_consistency(normal: HttpResponse, error: HttpResponse) -> Finding | None:
    """Different Server header on a normal and an error response (often two layers answering)."""
    a, b = _server_product(normal), _server_product(error)
    if not a or not b or a == b:
        return None
    return make_finding(
        "WEB-INCONSISTENT-SERVER", "Server header differs between normal and error responses", Severity.INFO,
        normal.url,
        f"{normal.url} identified itself as '{normal.headers.get('server')}' while the error response for "
        f"{error.url} identified itself as '{error.headers.get('server')}'. This usually means different "
        "layers (proxy and origin/application) answer different requests.",
        "Each layer has its own configuration and patch level; error handling is done by a component "
        "whose settings may differ from the one serving normal pages.",
        "Handle errors consistently at the edge and suppress product banners on every layer.",
        response_evidence(normal, "Server header on normal vs. error response",
                          normal_server=normal.headers.get("server"), error_server=error.headers.get("server"),
                          error_url=error.url, error_status=error.status),
        confidence=Confidence.MEDIUM,
    )
