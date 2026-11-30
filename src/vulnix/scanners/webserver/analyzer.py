"""Pure analysis of recorded HTTP responses for exposed files, directory listings and default pages.

Every finding states what was externally observed over HTTP. Nothing here inspects (or claims to have
inspected) the remote server's configuration files. Evidence never contains response bodies of
credential-bearing files: for dotenv files only the key *names* are kept.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from vulnix.core.net import HttpResponse, normalize_host
from vulnix.models import (
    Category,
    Component,
    Confidence,
    Evidence,
    EvidenceType,
    Finding,
    FindingStatus,
    Severity,
)
from vulnix.scanners.webserver.checks import Baseline, PathCheck, env_key_names, is_exposed
from vulnix.utils.redact import redact_text

_WSTG = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
REF_FILES = _WSTG + (
    "02-Configuration_and_Deployment_Management_Testing/"
    "04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"
)
REF_ADMIN = _WSTG + (
    "02-Configuration_and_Deployment_Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces"
)
REF_METHODS = _WSTG + "02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"
REF_ERRORS = _WSTG + "08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling"
REF_REDIRECT = _WSTG + "11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect"
REF_SECURITY_TXT = "https://www.rfc-editor.org/rfc/rfc9116"
OBSERVED = "Externally observed: "
SNIPPET_MAX = 200

_GROUP = {
    # group: (title prefix, cwe, impact, remediation)
    "vcs": (
        "Version-control metadata is downloadable", "CWE-527",
        ("Repository metadata usually allows reconstructing source code and history, including any "
        "credentials that were ever committed."),
        "Do not deploy VCS directories to the web root; deny access to dot-directories at the web server.",
    ),
    "env": (
        "Environment file is downloadable", "CWE-538",
        ("Environment files typically hold database passwords, API keys and signing secrets; anyone who "
        "can fetch the file can read them."),
        "Remove the file from the web root, deny access to dot-files, and rotate every credential it contains.",
    ),
    "config": (
        "Configuration file is downloadable", "CWE-538",
        "Configuration files disclose internal settings and frequently credentials or connection strings.",
        "Remove the file from the web root or deny access to it; rotate any credentials it contains.",
    ),
    "backup": (
        "Backup file is downloadable", "CWE-530",
        "Backups commonly contain full source code or database contents.",
        "Store backups outside the web root and restrict access; treat the contents as disclosed.",
    ),
    "diagnostic": (
        "Diagnostic endpoint is publicly reachable", "CWE-200",
        ("Diagnostic pages disclose runtime internals (versions, paths, environment, requests) that help "
        "an attacker and may include secrets."),
        "Disable the endpoint in production or restrict it to administrators / internal networks.",
    ),
    "metadata": (
        "Project metadata file is downloadable", "CWE-200",
        "The file discloses internal structure such as dependency names and versions or file names.",
        "Do not deploy development metadata to the web root, or deny access to it.",
    ),
    "admin": (
        "Administrative console is reachable", "CWE-200",
        ("An internet-reachable admin interface is exposed to password guessing and to vulnerabilities in "
        "the console itself. Whether login is possible was not tested."),
        "Restrict the console to trusted networks or a VPN, or remove it if unused.",
    ),
}

_LISTING_SIGNATURES = [
    ("apache_or_nginx_autoindex", re.compile(r"<(?:title|h1)>\s*Index of /", re.IGNORECASE)),
    ("python_http_server", re.compile(r"<(?:title|h1)>\s*Directory listing for /", re.IGNORECASE)),
    ("tomcat_listing", re.compile(r"<(?:title|h1)>\s*Directory Listing For", re.IGNORECASE)),
    ("iis_directory_browsing", re.compile(r"\[To Parent Directory\]</a>", re.IGNORECASE)),
    ("jetty_listing", re.compile(r"<(?:title|h1)>\s*Directory: /", re.IGNORECASE)),
]
_DEFAULT_PAGES = [
    ("nginx", re.compile(r"<title>\s*Welcome to nginx!", re.IGNORECASE)),
    ("OpenResty", re.compile(r"<title>\s*Welcome to OpenResty!", re.IGNORECASE)),
    ("Apache httpd", re.compile(
        r"Apache2 (?:Ubuntu|Debian) Default Page|Test Page for the Apache HTTP Server|"
        r"Apache HTTP Server Test Page|"
        r"\A\s*<html><body><h1>It works!</h1>\s*(?:<p>[^<]*</p>\s*)*</body></html>\s*\Z", re.IGNORECASE)),
    ("Microsoft IIS", re.compile(r"<title>\s*IIS Windows(?: Server)?\s*</title>|<title>\s*IIS\d", re.IGNORECASE)),
    ("Apache Tomcat", re.compile(r"If you're seeing this, you've successfully installed Tomcat", re.IGNORECASE)),
]
LISTING_DIRS = ("static", "assets", "uploads", "images", "img", "js", "css", "files", "media")


def make_finding(
    rule: str, title: str, severity: Severity, target: str, description: str, impact: str, remediation: str,
    evidence: Evidence, *, status: FindingStatus = FindingStatus.CONFIRMED,
    confidence: Confidence = Confidence.HIGH, cwe: str | None = None, refs: tuple[str, ...] = (),
) -> Finding:
    return Finding(
        rule_id=rule, title=title, category=Category.WEB_SERVER, component=Component.SERVER, severity=severity,
        confidence=confidence, status=status, target=target, cwe_ids=[cwe] if cwe else [],
        description=OBSERVED + description, impact=impact, remediation=remediation, references=list(refs),
        evidence=[evidence],
    )


def response_evidence(resp: HttpResponse, description: str, **extra: object) -> Evidence:
    data: dict[str, object] = {
        "url": resp.url,
        "path": urlsplit(resp.url).path or "/",
        "method": resp.method,
        "status": resp.status,
        "content_type": resp.headers.get("content-type", ""),
        "body_size": len(resp.body),
        **extra,
    }
    return Evidence(type=EvidenceType.HTTP_RESPONSE, description=description, data=data)


def safe_snippet(text: str) -> str:
    """Redacted, single-line, bounded excerpt for evidence."""
    return redact_text(" ".join(text.split()))[:SNIPPET_MAX]


def analyze_path(check: PathCheck, resp: HttpResponse, baseline: Baseline) -> Finding | None:
    """Finding for one sensitive-path probe, or None when the path is not (verifiably) exposed."""
    if check.group == "policy":
        return _security_txt(check, resp, baseline)
    if not is_exposed(check, resp, baseline):
        return None
    title, cwe, impact, remediation = _GROUP[check.group]
    evidence = response_evidence(
        resp, f"{check.method} {check.path} returned {resp.status}; content matched validator "
        f"'{check.validator_name}'", validator=check.validator_name,
    )
    if check.group == "env":
        keys = env_key_names(resp.body)[:40]
        evidence.data["key_names"] = keys
        evidence.snippet = f"keys: {', '.join(keys)} (values not recorded)"[:SNIPPET_MAX]
        evidence.redacted = True
    elif check.snippet:
        evidence.snippet = safe_snippet(resp.text[:400])
        evidence.redacted = True
    if check.confirmed:
        detail = f"content matching the expected format of {check.what} was returned"
    else:
        detail = (f"the response headers are consistent with {check.what}; the body was deliberately not "
                  "downloaded, so the content is unverified")
    return make_finding(
        check.rule, f"{title}: {check.path}", check.severity, resp.url,
        f"a {check.method} request for {check.path} answered with status {resp.status} and {detail}.",
        impact, remediation, evidence,
        status=FindingStatus.CONFIRMED if check.confirmed else FindingStatus.POTENTIAL,
        confidence=Confidence.HIGH if check.confirmed else Confidence.MEDIUM, cwe=cwe,
        refs=(REF_ADMIN,) if check.group == "admin" else (REF_FILES,),
    )


def _security_txt(check: PathCheck, resp: HttpResponse, baseline: Baseline) -> Finding | None:
    if is_exposed(check, resp, baseline):
        return None  # present and well-formed: nothing to report
    if resp.status in (401, 403, 429) or resp.status >= 500:
        return None  # access denied or server error: absence was not established
    return make_finding(
        check.rule, "No security.txt contact file", Severity.INFO, resp.url,
        f"a GET for {check.path} returned status {resp.status} without a 'Contact:' field, so no "
        "RFC 9116 security contact is published at this host.",
        "Researchers who find a vulnerability have no documented way to report it.",
        "Publish /.well-known/security.txt with at least Contact and Expires fields.",
        response_evidence(resp, f"GET {check.path} returned {resp.status}", validator=check.validator_name),
        refs=(REF_SECURITY_TXT,),
    )


def detect_directory_listing(resp: HttpResponse) -> Finding | None:
    if resp.status != 200:
        return None
    text = resp.body[:20_000].decode("utf-8", errors="replace")
    for name, rx in _LISTING_SIGNATURES:
        match = rx.search(text)
        if not match:
            continue
        path = urlsplit(resp.url).path or "/"
        evidence = response_evidence(resp, f"Response body matches the '{name}' listing format", validator=name)
        evidence.snippet = safe_snippet(text[match.start(): match.start() + 120])
        return make_finding(
            "WEB-DIRECTORY-LISTING", f"Directory listing enabled: {path}", Severity.MEDIUM, resp.url,
            f"a GET for {path} returned an automatically generated index of the directory's files.",
            "Visitors can enumerate every file in the directory, including files that are not linked "
            "anywhere (backups, exports, temporary files).",
            "Disable automatic directory indexes (e.g. nginx 'autoindex off', Apache 'Options -Indexes') "
            "or place an index document in the directory.",
            evidence, cwe="CWE-548", refs=(REF_FILES,),
        )
    return None


def detect_default_page(resp: HttpResponse) -> Finding | None:
    if resp.status != 200:
        return None
    text = resp.body[:20_000].decode("utf-8", errors="replace")
    for product, rx in _DEFAULT_PAGES:
        if not rx.search(text):
            continue
        return make_finding(
            "WEB-DEFAULT-PAGE", f"Default {product} welcome page is served", Severity.LOW, resp.url,
            f"the response body is the stock {product} installation page.",
            "A default page indicates an unconfigured or forgotten virtual host and discloses the server "
            "product; such hosts are often left unpatched.",
            "Replace the default site with the intended content or disable the unused virtual host.",
            response_evidence(resp, f"Body matches the default page signature of {product}", product=product),
            confidence=Confidence.HIGH, cwe="CWE-1188",
        )
    return None


def linked_directories(html: str, base_url: str, limit: int) -> list[str]:
    """Same-host top-level asset directories (``/static/`` ...) referenced by the page, in document order."""
    try:
        soup = BeautifulSoup(html[:500_000], "html.parser")
    except Exception:  # noqa: BLE001 - malformed markup must never abort the scan
        return []
    host = normalize_host(urlsplit(base_url).hostname or "")
    found: list[str] = []
    for tag in soup.find_all(["a", "link", "script", "img", "source"]):
        ref = tag.get("href") or tag.get("src")
        if not isinstance(ref, str):
            continue
        try:
            parts = urlsplit(urljoin(base_url, ref.strip()))
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or normalize_host(parts.hostname or "") != host:
            continue
        segments = [s for s in parts.path.split("/") if s]
        if segments and segments[0].lower() in LISTING_DIRS and (len(segments) >= 2 or parts.path.endswith("/")):
            directory = f"/{segments[0]}/"
            if directory not in found:
                found.append(directory)
                if len(found) >= limit:
                    break
    return found
