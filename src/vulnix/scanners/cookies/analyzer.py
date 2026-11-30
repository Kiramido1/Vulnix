"""Pure cookie security analysis: Set-Cookie header lines in, findings out. No I/O.

Each cookie is parsed like a browser would (see parser.py), classified by name (session /
CSRF token / ordinary) and its attributes are evaluated in that context, so an analytics
cookie without HttpOnly is not reported like a session cookie without it. Cookie values are
never copied into a finding: evidence carries the header line with the value masked.

Limits: classification is name based; only cookies set on the fetched responses are seen
(cookies set by JavaScript or on other paths are not); no public-suffix list is used.
"""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import urlsplit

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
from vulnix.scanners.cookies.classify import CookieKind, classify
from vulnix.scanners.cookies.parser import Cookie, parse_set_cookie
from vulnix.scanners.cookies.values import embedded_data_types, jwt_algorithm
from vulnix.utils.redact import redact_set_cookie

_MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie"
_BIS = "https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis"
_OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"
THIRTY_DAYS = 30 * 86400
_LABEL = {CookieKind.SESSION: "session/authentication", CookieKind.CSRF: "CSRF token", CookieKind.ORDINARY: "ordinary"}


def cookie_attributes(cookie: Cookie, kind: CookieKind) -> dict[str, object]:
    """Parsed attributes for evidence. Deliberately has no 'value' key."""
    return {
        "name": cookie.name, "classification": kind.value, "domain": cookie.domain, "path": cookie.path,
        "secure": cookie.secure, "http_only": cookie.http_only, "same_site": cookie.same_site,
        "same_site_raw": cookie.same_site_raw, "max_age": cookie.max_age,
        "expires": cookie.expires.isoformat() if cookie.expires else None,
        "partitioned": cookie.partitioned, "priority": cookie.priority,
    }


class _Analysis:
    def __init__(self, url: str, is_https: bool, now: datetime) -> None:
        self.url = url
        self.is_https = is_https
        self.now = now
        self.host = (urlsplit(url).hostname or "").lower()
        self.findings: list[Finding] = []

    def add(
        self, cookies: Cookie | list[Cookie], rule: str, title: str, severity: Severity, description: str,
        impact: str, remediation: str, *, cwe: str | None = None, status: FindingStatus = FindingStatus.CONFIRMED,
        confidence: Confidence = Confidence.HIGH, extra: dict[str, object] | None = None,
    ) -> None:
        group = cookies if isinstance(cookies, list) else [cookies]
        kind = classify(group[0].name)
        self.findings.append(
            Finding(
                rule_id=rule, title=title, category=Category.COOKIE_SECURITY, component=Component.BACKEND,
                severity=severity, confidence=confidence, status=status,
                target=f"{self.url} [cookie {group[0].name[:64]}]",
                cwe_ids=[cwe] if cwe else [], description=description, impact=impact, remediation=remediation,
                references=[_MDN, _BIS, _OWASP],
                evidence=[
                    Evidence(
                        type=EvidenceType.HTTP_RESPONSE,
                        description=f"Set-Cookie header received from {self.url} (value redacted)",
                        snippet=f"Set-Cookie: {redact_set_cookie(c.raw)}", redacted=True,
                        data={**cookie_attributes(c, kind), "set_by": self.url, **(extra or {})},
                    )
                    for c in group
                ],
            )
        )

    # -- per-cookie checks ---------------------------------------------------------------------
    def check(self, c: Cookie) -> None:
        kind = classify(c.name)
        self._transport(c, kind)
        self._http_only(c, kind)
        self._same_site(c, kind)
        self._prefixes(c)
        if kind is CookieKind.SESSION:
            self._domain(c)
            self._lifetime(c)
        self._value(c)

    def _transport(self, c: Cookie, kind: CookieKind) -> None:
        sensitive = kind is not CookieKind.ORDINARY
        severity = Severity.MEDIUM if kind is CookieKind.SESSION else Severity.LOW
        if not self.is_https:
            self.add(
                c, "CKY-SENT-OVER-HTTP", f"Cookie '{c.name}' is set over unencrypted HTTP", severity,
                f"The {_LABEL[kind]} cookie '{c.name}' was delivered in a plain http:// response, so it crossed "
                "the network in cleartext"
                + (". It carries the Secure attribute, which browsers do not honour for cookies set over http://."
                   if c.secure else "."),
                "Anyone able to observe or modify the traffic can read"
                + (" or replace the cookie and take over the session." if sensitive else " or replace the cookie."),
                "Serve the site over HTTPS only, redirect http:// to https:// before any cookie is set, and mark "
                "cookies Secure.",
                cwe="CWE-319",
            )
        elif not c.secure:
            self.add(
                c, "CKY-NO-SECURE", f"Cookie '{c.name}' is missing the Secure attribute", severity,
                f"The {_LABEL[kind]} cookie '{c.name}' is set over HTTPS without Secure, so the browser will also "
                "attach it to plain http:// requests to the same host.",
                "A network attacker who triggers one http:// request can capture the cookie"
                + (" and hijack the session." if kind is CookieKind.SESSION else "."),
                "Add the Secure attribute to the cookie.",
                cwe="CWE-614",
            )

    def _http_only(self, c: Cookie, kind: CookieKind) -> None:
        if c.http_only or kind is CookieKind.CSRF:  # double-submit CSRF tokens must be readable by scripts
            return
        if kind is CookieKind.SESSION:
            self.add(
                c, "CKY-NO-HTTPONLY", f"Session cookie '{c.name}' is readable by JavaScript (no HttpOnly)",
                Severity.MEDIUM,
                f"The session/authentication cookie '{c.name}' is set without HttpOnly.",
                "A cross-site scripting flaw anywhere on the origin can read the cookie through document.cookie "
                "and send it to an attacker.",
                "Add the HttpOnly attribute. If client-side code needs the token, keep it out of cookies or split "
                "it from the session identifier.",
                cwe="CWE-1004",
            )
        else:
            self.add(
                c, "CKY-NO-HTTPONLY", f"Cookie '{c.name}' is set without HttpOnly", Severity.INFO,
                f"The cookie '{c.name}' does not look like a session cookie and is set without HttpOnly. This is "
                "expected for cookies that scripts read (analytics, preferences).",
                "None if the cookie holds no sensitive data.",
                "Add HttpOnly unless client-side code has to read the cookie.",
                cwe="CWE-1004", confidence=Confidence.MEDIUM,
            )

    def _same_site(self, c: Cookie, kind: CookieKind) -> None:
        if c.same_site is None:
            invalid = c.same_site_raw is not None
            self.add(
                c, "CKY-NO-SAMESITE",
                f"Cookie '{c.name}' has " + ("an invalid SameSite value" if invalid else "no SameSite attribute"),
                Severity.INFO if kind is CookieKind.ORDINARY else Severity.LOW,
                ("The SameSite attribute has an unrecognised value, which browsers treat as if it were absent. "
                 if invalid else "The cookie does not declare SameSite. ")
                + "Chromium-based browsers then default to Lax, but that default is not applied uniformly by all "
                "browsers, so cross-site behaviour depends on the client.",
                "In browsers without the Lax default the cookie is sent on cross-site requests, which cross-site "
                "request forgery relies on.",
                "Set SameSite=Lax or SameSite=Strict explicitly (SameSite=None; Secure only when cross-site use "
                "is required).",
                cwe="CWE-1275",
            )
        elif c.same_site == "None" and not c.secure:
            self.add(
                c, "CKY-SAMESITE-NONE-INSECURE", f"Cookie '{c.name}' uses SameSite=None without Secure",
                Severity.MEDIUM,
                "SameSite=None is only accepted together with Secure. Current browsers reject this cookie "
                "outright; older ones send it on every cross-site request, including over http://.",
                "The cookie is either dropped (the feature depending on it breaks) or exposed cross-site in "
                "cleartext, depending on the browser.",
                "Send SameSite=None; Secure, or use SameSite=Lax if cross-site delivery is not needed.",
                cwe="CWE-1275",
            )
        elif c.same_site == "None" and kind is CookieKind.SESSION:
            self.add(
                c, "CKY-SAMESITE-NONE", f"Session cookie '{c.name}' is sent on cross-site requests (SameSite=None)",
                Severity.LOW,
                f"The session/authentication cookie '{c.name}' explicitly opts into cross-site delivery.",
                "Requests triggered by other sites carry the session, so the application depends entirely on "
                "its own CSRF defences and on a strict CORS policy.",
                "Use SameSite=Lax or Strict unless the application is embedded or called cross-site by design.",
                cwe="CWE-1275",
            )

    def _prefixes(self, c: Cookie) -> None:
        low = c.name.lower()
        if low.startswith("__host-"):
            missing = [
                label for bad, label in (
                    (not self.is_https, "must be set from an https:// origin"), (not c.secure, "Secure is missing"),
                    (c.path != "/", "Path is not /"), (c.domain is not None, "a Domain attribute is present"),
                ) if bad
            ]
            if missing:
                self.add(
                    c, "CKY-PREFIX-HOST-INVALID", f"Cookie '{c.name}' violates the __Host- prefix requirements",
                    Severity.MEDIUM,
                    "A __Host- cookie must be Secure, have Path=/ and no Domain attribute: " + "; ".join(missing) + ". "
                    "Browsers that implement cookie prefixes refuse to store it.",
                    "The cookie is silently dropped by browsers, or stored without the host-locking guarantee "
                    "the prefix was meant to give.",
                    "Set the cookie as: __Host-name=value; Secure; Path=/ (no Domain attribute), over HTTPS.",
                    extra={"violations": missing},
                )
        elif low.startswith("__secure-") and (not c.secure or not self.is_https):
            self.add(
                c, "CKY-PREFIX-SECURE-INVALID", f"Cookie '{c.name}' violates the __Secure- prefix requirements",
                Severity.MEDIUM,
                "A __Secure- cookie must carry the Secure attribute and be set from an https:// origin. Browsers "
                "that implement cookie prefixes refuse to store it.",
                "The cookie is silently dropped by browsers, breaking whatever depends on it.",
                "Add the Secure attribute and set the cookie over HTTPS.",
            )

    def _domain(self, c: Cookie) -> None:
        if c.domain and self.host != c.domain and self.host.endswith("." + c.domain):
            self.add(
                c, "CKY-BROAD-DOMAIN", f"Session cookie '{c.name}' is shared with every subdomain of {c.domain}",
                Severity.LOW,
                f"The cookie was set by {self.host} with Domain={c.domain}, a parent domain, so browsers send it "
                f"to {c.domain} and all of its subdomains.",
                "Any subdomain (including a compromised, abandoned or user-controlled one) receives the session "
                "cookie and can also overwrite it.",
                "Omit the Domain attribute so the cookie is host-only, or use the __Host- prefix.",
            )

    def _lifetime(self, c: Cookie) -> None:
        expiry = c.expiry(self.now)
        if expiry is None:
            return
        seconds = (expiry - self.now).total_seconds()
        days = int(seconds // 86400)
        if seconds > THIRTY_DAYS:
            self.add(
                c, "CKY-LONG-LIVED-SESSION", f"Session cookie '{c.name}' stays valid in the browser for {days} days",
                Severity.LOW,
                f"The session/authentication cookie '{c.name}' is persistent and expires in about {days} days "
                f"(via {'Max-Age' if c.max_age is not None else 'Expires'}).",
                "A stolen or left-behind cookie (shared computer, backup, malware) remains usable for a long time.",
                "Shorten the lifetime, rotate the identifier, and enforce an idle and absolute timeout server-side.",
                cwe="CWE-613", extra={"lifetime_days": days},
            )
        else:
            self.add(
                c, "CKY-PERSISTENT-SESSION", f"Session cookie '{c.name}' is persistent", Severity.INFO,
                f"The session/authentication cookie '{c.name}' survives a browser restart (expires in about "
                f"{days} days). This is normal for 'remember me' features.",
                "The session outlives the browser session on shared devices.",
                "Confirm the persistence is intended and that the server enforces its own expiry.",
                cwe="CWE-613", extra={"lifetime_days": days},
            )

    def _value(self, c: Cookie) -> None:
        alg = jwt_algorithm(c.value)
        if alg is not None and not c.http_only:
            self.add(
                c, "CKY-SENSITIVE-VALUE", f"Cookie '{c.name}' holds a JSON Web Token readable by JavaScript",
                Severity.LOW,
                f"The value of '{c.name}' has the structure of a JSON Web Token and the "
                "cookie is not HttpOnly. The token itself is not reproduced here.",
                "JWT payloads are only encoded, not encrypted: any script on the origin can read the claims and "
                "reuse the token.",
                "Mark the cookie HttpOnly and keep personal data out of token claims, or use an opaque session id.",
                cwe="CWE-315", extra={"value_type": "jwt"},  # nothing decoded from the value is recorded
            )
            return
        types = [] if alg is not None else embedded_data_types(c.value)
        if types:
            self.add(
                c, "CKY-SENSITIVE-VALUE", f"Cookie '{c.name}' appears to embed readable data ({', '.join(types)})",
                Severity.MEDIUM if "password-parameter" in types else Severity.LOW,
                f"After URL-decoding, the value of '{c.name}' matches patterns for: {', '.join(types)}. It looks "
                "like application data rather than an opaque identifier. The value is not reproduced here.",
                "Data stored in cookies is sent with every request, kept on disk by the browser, and can be "
                "read or altered by the user.",
                "Store such data server-side and keep only an opaque, random identifier in the cookie.",
                cwe="CWE-315", status=FindingStatus.POTENTIAL, confidence=Confidence.MEDIUM,
                extra={"value_type": types},
            )

    # -- cross-cookie check --------------------------------------------------------------------
    def duplicates(self, group: list[Cookie]) -> None:
        shapes = {(c.secure, c.http_only, c.same_site, c.max_age, c.expires, c.partitioned) for c in group}
        if len(shapes) > 1:
            name = group[0].name
            self.add(
                group, "CKY-DUPLICATE-NAME", f"Cookie '{name}' is set {len(group)} times with different attributes",
                Severity.LOW,
                f"The same response sets '{name}' {len(group)} times for the same domain and path with differing "
                "attributes. Browsers keep the last one; the others are overwritten.",
                "The effective protection of the cookie depends on header order, which usually means two "
                "components (application and proxy/framework) both set it.",
                "Set the cookie in exactly one place with the intended attributes.",
            )


def analyze_cookies(
    url: str, set_cookie_lines: list[str], is_https: bool, *, now: datetime | None = None
) -> list[Finding]:
    """Analyze the Set-Cookie lines of one response. ``now`` is injectable for deterministic tests."""
    analysis = _Analysis(url, is_https, now or datetime.now(UTC))
    groups: dict[tuple[str, str | None, str | None], list[Cookie]] = {}
    for line in set_cookie_lines:
        cookie = parse_set_cookie(line)
        if cookie is None or cookie.is_deletion(analysis.now):
            continue  # unparseable lines are ignored by browsers; deletions carry nothing to protect
        groups.setdefault((cookie.name, cookie.domain, cookie.path), []).append(cookie)
    for group in groups.values():
        analysis.check(group[-1])  # the last one is what the browser stores
        if len(group) > 1:
            analysis.duplicates(group)
    return analysis.findings
