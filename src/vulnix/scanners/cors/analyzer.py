"""Pure CORS analysis: recorded probe exchanges in, findings out. No I/O.

The scanner sends requests with crafted Origin headers; each exchange is a ``Probe``. This
module decides only from what the server actually answered, so every finding quotes the
Origin that was sent and the Access-Control-* headers that came back. It never infers the
server's configuration, and a target that sends no Access-Control-* header at all yields no
finding (cross-origin reads are then blocked by the same-origin policy).

Limits: only the scanned URL is probed (policies often differ per path), and only the
probe origins listed in scanner.py are tried, so an allowlist bug with another shape is missed.
"""

from __future__ import annotations

from dataclasses import dataclass, field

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

BASELINE, ARBITRARY, NULL, SAME_ORIGIN, HTTP_DOWNGRADE = "baseline", "arbitrary", "null", "same-origin", "http-downgrade"
PREFIX, SUFFIX, SUBDOMAIN, PREFLIGHT = "prefix-lookalike", "suffix-lookalike", "subdomain", "preflight"

_MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS"
_FETCH = "https://fetch.spec.whatwg.org/#http-cors-protocol"
_OWASP = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
    "11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing"
)
_DANGEROUS_METHODS = {"PUT", "DELETE", "PATCH"}
MAX_AGE_LIMIT = 86400


@dataclass(frozen=True)
class Probe:
    """One request/response exchange. ``acao`` keeps one entry per header line received."""

    kind: str
    origin: str | None  # exact Origin header sent (None = no Origin header)
    method: str
    status: int
    acao: tuple[str, ...] = ()
    acac: str | None = None
    acam: str | None = None
    acah: str | None = None
    vary: str | None = None
    acma: str | None = None
    sensitive: bool = False  # baseline only: response set a session cookie or demanded authentication
    request_headers: dict[str, str] = field(default_factory=dict)

    @property
    def has_cors(self) -> bool:
        return bool(self.acao or self.acac or self.acam or self.acah or self.acma)

    @property
    def malformed(self) -> bool:
        return len(self.acao) > 1 or any("," in v or " " in v.strip() for v in self.acao)

    @property
    def allow_origin(self) -> str | None:
        """The single usable ACAO value, or None when absent or malformed (browsers then block)."""
        return None if self.malformed or not self.acao else self.acao[0].strip()

    @property
    def echoed(self) -> bool:
        return self.origin is not None and self.allow_origin == self.origin

    @property
    def credentials(self) -> bool:
        return (self.acac or "").strip() == "true"

    def observed(self) -> str:
        sent = f"Origin: {self.origin}" if self.origin is not None else "no Origin header"
        got = ", ".join(self.acao) if self.acao else "(absent)"
        text = f"the server answered {self.method} with {sent} with Access-Control-Allow-Origin: {got}"
        if self.acac is not None:
            text += f" and Access-Control-Allow-Credentials: {self.acac}"
        return text

    def evidence(self) -> Evidence:
        response = {
            "Access-Control-Allow-Origin": list(self.acao), "Access-Control-Allow-Credentials": self.acac,
            "Access-Control-Allow-Methods": self.acam, "Access-Control-Allow-Headers": self.acah,
            "Access-Control-Max-Age": self.acma, "Vary": self.vary,
        }
        return Evidence(
            type=EvidenceType.HTTP_EXCHANGE, description=f"{self.kind} probe: {self.observed()}",
            data={
                "probe": self.kind, "request": {"method": self.method, "origin": self.origin, **self.request_headers},
                "status": self.status, "response_headers": {k: v for k, v in response.items() if v not in (None, [])},
            },
        )


def _tokens(value: str | None) -> set[str]:
    return {t.strip().lower() for t in (value or "").split(",") if t.strip()}


class _Analysis:
    def __init__(self, url: str, probes: list[Probe]) -> None:
        self.url = url
        self.probes = probes
        self.by_kind = {p.kind: p for p in probes}
        self.sensitive = any(p.sensitive for p in probes)
        self.is_https = url.lower().startswith("https://")
        self.findings: list[Finding] = []

    def add(
        self, rule: str, title: str, severity: Severity, probes: list[Probe], description: str, impact: str,
        remediation: str, *, cwe: str = "CWE-942", confidence: Confidence = Confidence.HIGH,
    ) -> None:
        observed = "; ".join(p.observed() for p in probes)
        self.findings.append(
            Finding(
                rule_id=rule, title=title, category=Category.CORS, component=Component.BACKEND, severity=severity,
                confidence=confidence, status=FindingStatus.CONFIRMED, target=self.url, cwe_ids=[cwe],
                description=f"{description} Observed: {observed}.", impact=impact, remediation=remediation,
                references=[_MDN, _FETCH, _OWASP], evidence=[p.evidence() for p in probes],
            )
        )

    def run(self) -> list[Finding]:
        if not any(p.has_cors for p in self.probes):
            return []
        self._malformed()
        arbitrary = self.by_kind.get(ARBITRARY)
        reflected = arbitrary is not None and arbitrary.echoed
        if reflected:
            self._reflected(arbitrary)
        else:
            self._wildcard()
            self._null()
            self._http_downgrade()
            self._lookalike()
            self._subdomain()
        self._preflight()
        self._vary()
        self._get_vs_preflight()
        self._max_age()
        return self.findings

    def _malformed(self) -> None:
        bad = [p for p in self.probes if p.malformed]
        if bad:
            self.add(
                "CORS-INCONSISTENT", "Access-Control-Allow-Origin carries more than one value", Severity.LOW, bad[:3],
                "The response contains several Access-Control-Allow-Origin values (repeated header or a "
                "comma/space separated list). The header accepts exactly one origin, so browsers reject the "
                "response for every cross-origin caller.",
                "Cross-origin access is broken for legitimate callers, and the header is probably being set in "
                "two places (application and proxy), one of which may be more permissive than intended.",
                "Emit a single Access-Control-Allow-Origin value chosen per request from an exact-match allowlist.",
            )

    def _reflected(self, p: Probe) -> None:
        if p.credentials:
            self.add(
                "CORS-REFLECTED-ORIGIN-CREDENTIALS", "CORS reflects any origin and allows credentials", Severity.HIGH,
                [p],
                "An origin that cannot be on any allowlist was echoed back in Access-Control-Allow-Origin "
                "together with Access-Control-Allow-Credentials: true.",
                "Any website a logged-in user visits can send credentialed requests to this URL and read the "
                "responses (account data, CSRF tokens), subject to the session cookie's SameSite setting.",
                "Compare the Origin header against an explicit allowlist with exact string matching and only "
                "then echo it; never combine reflection with Access-Control-Allow-Credentials.",
            )
        else:
            self.add(
                "CORS-REFLECTED-ORIGIN", "CORS reflects any origin (without credentials)",
                Severity.MEDIUM if self.sensitive else Severity.LOW, [p],
                "An origin that cannot be on any allowlist was echoed back in Access-Control-Allow-Origin. "
                "Credentials are not allowed, so this is equivalent to a wildcard policy.",
                "Any website can read this URL's unauthenticated responses through a visitor's browser, which "
                "matters when access is restricted by network position (intranet, IP allowlist).",
                "If the resource is public use Access-Control-Allow-Origin: *; otherwise validate the Origin "
                "against an exact-match allowlist.",
            )

    def _wildcard(self) -> None:
        wild = [p for p in self.probes if p.kind != PREFLIGHT and p.allow_origin == "*"]
        if not wild:
            return
        p = next((w for w in wild if w.credentials), wild[0])
        if p.credentials:
            self.add(
                "CORS-WILDCARD-CREDENTIALS", "CORS wildcard origin combined with Allow-Credentials", Severity.LOW, [p],
                "Access-Control-Allow-Origin: * was sent with Access-Control-Allow-Credentials: true. The Fetch "
                "standard forbids this combination and browsers refuse credentialed responses, so it is not "
                "directly exploitable.",
                "It shows the intent to allow credentialed access from everywhere; a later 'fix' that reflects "
                "the Origin instead would expose authenticated data to any site.",
                "Decide which origins need credentialed access, allowlist exactly those, and drop the wildcard.",
            )
        else:
            self.add(
                "CORS-WILDCARD", "CORS allows any origin (wildcard)",
                Severity.LOW if self.sensitive else Severity.INFO, [p],
                "Access-Control-Allow-Origin: * lets any website read this response without credentials. Public "
                "APIs and static assets legitimately use it."
                + (" The baseline response set a session cookie or demanded authentication, so the content may "
                   "not be meant for everyone." if self.sensitive else ""),
                "Responses that are reachable without credentials can be read by any site through a visitor's "
                "browser (relevant for resources protected only by network location).",
                "Keep the wildcard only on resources that are public by design.",
            )

    def _null(self) -> None:
        p = self.by_kind.get(NULL)
        if p is None or p.allow_origin != "null":
            return
        self.add(
            "CORS-NULL-ORIGIN", "CORS trusts the 'null' origin" + (" with credentials" if p.credentials else ""),
            Severity.HIGH if p.credentials else Severity.LOW, [p],
            "The server allowed Origin: null. Sandboxed iframes, data: and file: documents all send this origin, "
            "so any website can produce it.",
            "Any site can read the response from a sandboxed iframe"
            + (", including authenticated content because credentials are allowed." if p.credentials else "."),
            "Remove 'null' from the origin allowlist.",
        )

    def _http_downgrade(self) -> None:
        p = self.by_kind.get(HTTP_DOWNGRADE)
        if p is None or not self.is_https or not p.echoed:
            return
        self.add(
            "CORS-HTTP-ORIGIN-TRUSTED", "HTTPS site trusts its plain-HTTP origin via CORS",
            Severity.MEDIUM if p.credentials else Severity.LOW, [p],
            "The https:// target allowed an http:// origin" + (" with credentials." if p.credentials else "."),
            "A network attacker can serve script from the unencrypted origin and use it to read responses from "
            "the HTTPS site" + (" with the victim's session." if p.credentials else "."),
            "Allow only https:// origins.",
        )

    def _lookalike(self) -> None:
        accepted = [p for kind in (PREFIX, SUFFIX) if (p := self.by_kind.get(kind)) is not None and p.echoed]
        if not accepted:
            return
        creds = any(p.credentials for p in accepted)
        self.add(
            "CORS-PREFIX-SUFFIX-MATCH", "CORS origin check accepts look-alike domains",
            Severity.HIGH if creds else Severity.LOW, accepted,
            "An origin on a different registrable domain that merely starts or ends with the target's host name "
            "was allowed, while an unrelated origin was not. The origin check behaves like a prefix/suffix or "
            "unanchored pattern match.",
            "An attacker can register a matching domain and read responses cross-origin"
            + (", including authenticated ones because credentials are allowed." if creds else "."),
            "Match the full origin (scheme, host, port) exactly against an allowlist; anchor any regular expression.",
            cwe="CWE-346",
        )

    def _subdomain(self) -> None:
        p = self.by_kind.get(SUBDOMAIN)
        if p is None or not p.echoed:
            return
        self.add(
            "CORS-SUBDOMAIN-TRUST", "CORS trusts arbitrary subdomains",
            Severity.LOW if p.credentials else Severity.INFO, [p],
            "A subdomain that was made up for this probe was allowed, so every subdomain appears to be trusted.",
            "A cross-site scripting flaw or takeover on any subdomain becomes a cross-origin read of this site"
            + (" with the user's credentials." if p.credentials else "."),
            "Allowlist the specific subdomains that need access.",
        )

    def _preflight(self) -> None:
        p = self.by_kind.get(PREFLIGHT)
        if p is None or not (p.echoed or p.allow_origin == "*"):
            return
        methods, headers = _tokens(p.acam), _tokens(p.acah)
        reasons = []
        dangerous = sorted(m.upper() for m in methods if m.upper() in _DANGEROUS_METHODS)
        if dangerous or "*" in methods:
            reasons.append("methods " + (", ".join(dangerous) if dangerous else "*"))
        if "*" in headers:
            reasons.append("any request header (*)")
        if "authorization" in headers:
            reasons.append("the Authorization header")
        if not reasons:
            return
        strong = p.credentials or ("authorization" in headers and p.echoed)
        self.add(
            "CORS-PREFLIGHT-PERMISSIVE", "CORS preflight grants state-changing access to an arbitrary origin",
            Severity.MEDIUM if strong else Severity.LOW, [p],
            f"The preflight for an origin that cannot be on any allowlist was approved for {' and '.join(reasons)}.",
            "Any website can issue these cross-origin requests from a visitor's browser; whether they succeed "
            "then depends only on the endpoint's own authentication.",
            "Approve preflights only for allowlisted origins and list just the methods and headers the API needs.",
        )

    def _vary(self) -> None:
        gets = [p for p in self.probes if p.kind != PREFLIGHT]
        if len({p.acao for p in gets}) < 2:
            return  # the header does not depend on the request origin
        missing = [
            p for p in gets
            if p.allow_origin not in (None, "*") and not ({"origin", "*"} & _tokens(p.vary))
        ]
        if missing:
            self.add(
                "CORS-MISSING-VARY-ORIGIN", "Access-Control-Allow-Origin varies by origin without Vary: Origin",
                Severity.LOW, missing[:2],
                "Access-Control-Allow-Origin changed with the request's Origin header, but the response does not "
                "list Origin in Vary.",
                "A shared cache or CDN may store the response generated for one origin and serve it to another: "
                "legitimate callers get blocked, or a response allowing an attacker's origin is replayed.",
                "Send Vary: Origin on every response whose CORS headers depend on the request origin.",
                cwe="CWE-524", confidence=Confidence.MEDIUM,
            )

    def _get_vs_preflight(self) -> None:
        get, pre = self.by_kind.get(ARBITRARY), self.by_kind.get(PREFLIGHT)
        if get is None or pre is None or get.origin != pre.origin:
            return
        get_ok = get.echoed or get.allow_origin == "*"
        pre_ok = pre.echoed or pre.allow_origin == "*"
        if (get_ok and not pre_ok and pre.status < 400) or (pre_ok and not get_ok):
            self.add(
                "CORS-INCONSISTENT", "GET and preflight responses disagree about the same origin", Severity.INFO,
                [get, pre],
                "The same origin was " + ("allowed on GET but not on the preflight" if get_ok else
                                          "approved by the preflight but not allowed on GET") + ".",
                "CORS is probably configured in two places with different rules; the less strict one defines "
                "the real exposure and cross-origin clients behave unpredictably.",
                "Configure CORS in one layer so simple requests and preflights are answered from the same allowlist.",
                confidence=Confidence.MEDIUM,
            )

    def _max_age(self) -> None:
        for p in self.probes:
            value = (p.acma or "").strip()
            if value.isdigit() and int(value) > MAX_AGE_LIMIT:
                self.add(
                    "CORS-LONG-MAX-AGE", "CORS preflight cache lifetime exceeds one day", Severity.INFO, [p],
                    f"Access-Control-Max-Age is {value} seconds. Browsers cap the value (Chromium at 2 hours, "
                    "Firefox at 24 hours), so the excess has no effect.",
                    "Within the browser cap, a tightened CORS policy takes effect only after cached preflights expire.",
                    "Use a value of at most 86400 seconds.",
                    cwe="CWE-16",
                )
                return


def analyze_cors(url: str, probes: list[Probe]) -> list[Finding]:
    """Decide from recorded exchanges. Returns [] when the target sent no Access-Control-* header."""
    return _Analysis(url, probes).run()
