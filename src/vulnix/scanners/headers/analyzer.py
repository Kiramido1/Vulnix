"""Pure analysis of HTTP security headers. No I/O: takes header lines, returns findings.

Values are *evaluated*, not merely checked for presence. Header lines are passed as a list of
(name, value) pairs so duplicated headers are visible (they are never comma-joined first).
"""

from __future__ import annotations

import re

from vulnix.models import Category, Component, Confidence, Evidence, EvidenceType, Finding, FindingStatus, Severity

HeaderLines = list[tuple[str, str]]

_REF = {
    "csp": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy",
    "hsts": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security",
    "xcto": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options",
    "xfo": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options",
    "rp": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy",
    "pp": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy",
    "coop": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy",
    "corp": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Resource-Policy",
    "coep": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy",
    "owasp": "https://owasp.org/www-project-secure-headers/",
}

SIX_MONTHS = 15552000
ONE_YEAR = 31536000
REFERRER_VALUES = {
    "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin",
    "strict-origin", "strict-origin-when-cross-origin", "unsafe-url",
}
REFERRER_LEAKY = {"unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin"}
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")


class HeaderAnalyzer:
    def __init__(self, url: str, lines: HeaderLines, *, is_https: bool, is_html: bool) -> None:
        self.url = url
        self.is_https = is_https
        self.is_html = is_html
        self.lines = lines
        self.by_name: dict[str, list[str]] = {}
        for name, value in lines:
            self.by_name.setdefault(name.lower(), []).append(value.strip())
        self.findings: list[Finding] = []

    # -- helpers -------------------------------------------------------------------------------
    def _add(
        self, rule: str, title: str, severity: Severity, description: str, remediation: str, *,
        header: str, ref: str, impact: str = "", confidence: Confidence = Confidence.HIGH, cwe: str = "CWE-693",
    ) -> None:
        values = self.by_name.get(header.lower(), [])
        self.findings.append(
            Finding(
                rule_id=rule, title=title, category=Category.HTTP_SECURITY, component=Component.FRONTEND,
                severity=severity, confidence=confidence, status=FindingStatus.CONFIRMED, target=self.url,
                cwe_ids=[cwe], description=description, impact=impact, remediation=remediation,
                references=[_REF[ref], _REF["owasp"]],
                evidence=[
                    Evidence(
                        type=EvidenceType.HTTP_RESPONSE,
                        description=f"{header} header " + ("absent from the response" if not values else "as received"),
                        data={"header": header, "values": values, "url": self.url},
                    )
                ],
            )
        )

    def _duplicates(self, header: str, rule: str, ref: str) -> None:
        values = self.by_name.get(header.lower(), [])
        if len(values) > 1:
            distinct = len({v.lower() for v in values}) > 1
            self._add(
                rule,
                f"{header} sent {len(values)} times" + (" with conflicting values" if distinct else ""),
                Severity.MEDIUM if distinct else Severity.LOW,
                f"The response contains {len(values)} {header} header lines"
                + (". The values differ, so browsers may apply a different policy than intended." if distinct else "."),
                f"Emit {header} exactly once (check for the header being set by both the application and a proxy).",
                header=header, ref=ref,
            )

    def analyze(self) -> list[Finding]:
        self._csp()
        self._hsts()
        self._xcto()
        self._framing()
        self._referrer()
        self._permissions()
        self._cross_origin()
        self._disclosure()
        return self.findings

    # -- Content-Security-Policy ---------------------------------------------------------------
    @staticmethod
    def parse_csp(value: str) -> dict[str, list[str]]:
        policy: dict[str, list[str]] = {}
        for part in value.split(";"):
            tokens = part.split()
            if tokens and tokens[0].lower() not in policy:  # per spec the first occurrence of a directive wins
                policy[tokens[0].lower()] = tokens[1:]
        return policy

    def _csp(self) -> None:
        values = self.by_name.get("content-security-policy", [])
        report_only = self.by_name.get("content-security-policy-report-only", [])
        if not values:
            if not self.is_html:
                return
            if report_only:
                self._add(
                    "HDR-CSP-REPORT-ONLY", "Content-Security-Policy is report-only (not enforced)", Severity.MEDIUM,
                    "Only Content-Security-Policy-Report-Only is sent. Violations are reported but nothing is blocked.",
                    "Once the policy is tuned, send it as Content-Security-Policy to enforce it.",
                    header="Content-Security-Policy-Report-Only", ref="csp",
                    impact="No CSP mitigation is active against cross-site scripting or data injection.",
                )
            else:
                self._add(
                    "HDR-CSP-MISSING", "Missing Content-Security-Policy", Severity.MEDIUM,
                    "The HTML response does not set a Content-Security-Policy.",
                    "Define a Content-Security-Policy; start from default-src 'self' with nonce- or hash-based script-src.",
                    header="Content-Security-Policy", ref="csp",
                    impact="Increased exposure to cross-site scripting and other client-side injection attacks.",
                )
            return
        if len(values) > 1:
            # Multiple CSP headers are legal (policies intersect) - worth knowing, not a weakness.
            self._add(
                "HDR-CSP-MULTIPLE", f"Content-Security-Policy sent {len(values)} times", Severity.INFO,
                "Multiple policies are enforced together (a resource must satisfy every one). "
                "This is valid but often indicates the header is set in two places.",
                "Confirm both the application and the proxy are meant to set a policy; consolidate if not.",
                header="Content-Security-Policy", ref="csp",
            )
        # A weakness only matters if *every* enforced policy permits it (policies intersect).
        weak_sets = [self._csp_weaknesses(self.parse_csp(v)) for v in values]
        common = set(weak_sets[0]).intersection(*[set(w) for w in weak_sets[1:]]) if weak_sets else set()
        for rule in sorted(common):
            title, severity, description, remediation = weak_sets[0][rule]
            self._add(rule, title, severity, description, remediation, header="Content-Security-Policy", ref="csp",
                      impact="The policy does not provide the protection its presence suggests.", cwe="CWE-1021" if "FRAME" in rule else "CWE-693")

    @staticmethod
    def _csp_weaknesses(policy: dict[str, list[str]]) -> dict[str, tuple[str, Severity, str, str]]:
        out: dict[str, tuple[str, Severity, str, str]] = {}
        default = policy.get("default-src")
        script = policy.get("script-src-elem") or policy.get("script-src") or default
        if script is None:
            out["HDR-CSP-NO-SCRIPT-SRC"] = (
                "CSP does not restrict scripts", Severity.MEDIUM,
                "Neither script-src nor default-src is defined, so the policy places no restriction on script loading.",
                "Add script-src (or default-src) limited to trusted sources, nonces or hashes.",
            )
        else:
            low = [s.lower() for s in script]
            has_nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in low)
            strict_dynamic = "'strict-dynamic'" in low
            # Per CSP3, 'unsafe-inline' is ignored when a nonce or hash is present.
            if "'unsafe-inline'" in low and not has_nonce_or_hash:
                out["HDR-CSP-UNSAFE-INLINE"] = (
                    "CSP allows inline scripts ('unsafe-inline')", Severity.MEDIUM,
                    "script-src includes 'unsafe-inline' without a nonce or hash, so injected inline scripts execute.",
                    "Remove 'unsafe-inline' and authorize inline scripts with nonces or hashes.",
                )
            if "'unsafe-eval'" in low:
                out["HDR-CSP-UNSAFE-EVAL"] = (
                    "CSP allows eval() ('unsafe-eval')", Severity.LOW,
                    "script-src includes 'unsafe-eval', permitting string-to-code execution (eval, new Function).",
                    "Remove 'unsafe-eval'; refactor code that depends on eval-like APIs.",
                )
            # With 'strict-dynamic', host and scheme sources are ignored by CSP3 browsers.
            if not strict_dynamic:
                broad = [s for s in low if s in ("*", "http:", "https:", "data:", "blob:") or s.startswith("*.") and s.count(".") == 1]
                if broad:
                    out["HDR-CSP-BROAD-SOURCE"] = (
                        f"CSP script-src allows overly broad sources ({', '.join(sorted(set(broad)))})", Severity.MEDIUM,
                        "Wildcard or scheme-only sources let scripts load from any host, defeating the allowlist.",
                        "List specific trusted origins, or use nonces with 'strict-dynamic'.",
                    )
        obj = policy["object-src"] if "object-src" in policy else default
        if obj is None or not all(s.lower() in ("'none'", "'self'") for s in obj):
            out["HDR-CSP-OBJECT-SRC"] = (
                "CSP does not lock down plugins (object-src)", Severity.LOW,
                "object-src is not restricted to 'none' (directly or through a restrictive default-src).",
                "Add object-src 'none'.",
            )
        if "base-uri" not in policy:
            out["HDR-CSP-BASE-URI"] = (
                "CSP is missing base-uri", Severity.LOW,
                "base-uri does not fall back to default-src; without it an injected <base> tag can redirect "
                "relative script URLs (bypassing nonce-based policies).",
                "Add base-uri 'none' or base-uri 'self'.",
            )
        if "frame-ancestors" not in policy:
            out["HDR-CSP-NO-FRAME-ANCESTORS"] = (
                "CSP is missing frame-ancestors", Severity.INFO,
                "frame-ancestors does not fall back to default-src, so this policy does not control framing.",
                "Add frame-ancestors 'none' or 'self' (it supersedes X-Frame-Options).",
            )
        return out

    # -- Strict-Transport-Security -------------------------------------------------------------
    def _hsts(self) -> None:
        values = self.by_name.get("strict-transport-security", [])
        if not self.is_https:
            if values:
                self._add(
                    "HDR-HSTS-OVER-HTTP", "Strict-Transport-Security sent over plain HTTP (ignored)", Severity.LOW,
                    "Browsers ignore HSTS received over an insecure connection, so this header has no effect here.",
                    "Serve the site over HTTPS, redirect HTTP to HTTPS, and send HSTS on the HTTPS responses.",
                    header="Strict-Transport-Security", ref="hsts", cwe="CWE-319",
                )
            return
        if not values:
            self._add(
                "HDR-HSTS-MISSING", "Missing Strict-Transport-Security", Severity.MEDIUM,
                "The HTTPS response does not set Strict-Transport-Security.",
                f"Send Strict-Transport-Security: max-age={ONE_YEAR}; includeSubDomains.",
                header="Strict-Transport-Security", ref="hsts", cwe="CWE-319",
                impact="Users can be downgraded to HTTP by a network attacker on first or subsequent visits.",
            )
            return
        # RFC 6797 8.1: only the first HSTS header field is processed.
        self._duplicates("Strict-Transport-Security", "HDR-HSTS-DUPLICATE", "hsts")
        directives = [d.strip().lower() for d in values[0].split(";") if d.strip()]
        max_age: int | None = None
        for d in directives:
            m = re.fullmatch(r'max-age\s*=\s*"?(\d+)"?', d)
            if m:
                max_age = int(m.group(1))
        if max_age is None:
            self._add(
                "HDR-HSTS-INVALID", "Strict-Transport-Security has no valid max-age (ignored)", Severity.MEDIUM,
                "max-age is required; without a valid value browsers discard the header.",
                f"Set max-age={ONE_YEAR}.", header="Strict-Transport-Security", ref="hsts", cwe="CWE-319",
            )
            return
        if max_age == 0:
            self._add(
                "HDR-HSTS-DISABLED", "Strict-Transport-Security max-age=0 removes HSTS protection", Severity.MEDIUM,
                "max-age=0 instructs browsers to delete the HSTS entry for this host.",
                f"Set max-age={ONE_YEAR} unless HSTS is being deliberately retired.",
                header="Strict-Transport-Security", ref="hsts", cwe="CWE-319",
            )
        elif max_age < SIX_MONTHS:
            self._add(
                "HDR-HSTS-SHORT", f"Strict-Transport-Security max-age is short ({max_age}s)", Severity.LOW,
                f"max-age is below six months ({SIX_MONTHS}s), leaving frequent windows for downgrade attacks.",
                f"Raise max-age to at least {ONE_YEAR}.", header="Strict-Transport-Security", ref="hsts", cwe="CWE-319",
            )
        if max_age and "includesubdomains" not in directives:
            self._add(
                "HDR-HSTS-NO-SUBDOMAINS", "Strict-Transport-Security lacks includeSubDomains", Severity.INFO,
                "Subdomains are not covered, so cookies scoped to the parent domain can leak over HTTP via a subdomain.",
                "Add includeSubDomains once every subdomain supports HTTPS.",
                header="Strict-Transport-Security", ref="hsts", cwe="CWE-319",
            )

    # -- X-Content-Type-Options ----------------------------------------------------------------
    def _xcto(self) -> None:
        values = self.by_name.get("x-content-type-options", [])
        if not values:
            self._add(
                "HDR-XCTO-MISSING", "Missing X-Content-Type-Options", Severity.LOW,
                "X-Content-Type-Options: nosniff is not set.", "Send X-Content-Type-Options: nosniff on every response.",
                header="X-Content-Type-Options", ref="xcto",
                impact="Browsers may MIME-sniff responses, allowing content to be interpreted as script or style.",
            )
            return
        # Fetch spec: the header values are combined and the *first* token must be "nosniff".
        combined = ",".join(values).split(",")[0].strip().lower()
        if combined != "nosniff":
            self._add(
                "HDR-XCTO-INVALID", "X-Content-Type-Options value is not 'nosniff' (ineffective)", Severity.LOW,
                "The only recognised value is nosniff; any other value (or nosniff not listed first) is ignored.",
                "Send exactly X-Content-Type-Options: nosniff.", header="X-Content-Type-Options", ref="xcto",
            )

    # -- framing -------------------------------------------------------------------------------
    def _framing(self) -> None:
        xfo = self.by_name.get("x-frame-options", [])
        csp_fa = [
            self.parse_csp(v)["frame-ancestors"]
            for v in self.by_name.get("content-security-policy", [])
            if "frame-ancestors" in self.parse_csp(v)
        ]
        if csp_fa:
            if all(any(s == "*" or s.lower() in ("http:", "https:") for s in fa) for fa in csp_fa):
                self._add(
                    "HDR-FRAME-ANCESTORS-WILDCARD", "CSP frame-ancestors allows any origin", Severity.MEDIUM,
                    "frame-ancestors permits framing from any site.", "Restrict frame-ancestors to 'none', 'self' or named origins.",
                    header="Content-Security-Policy", ref="csp", cwe="CWE-1021",
                    impact="The page can be embedded by an attacker site (clickjacking).",
                )
        if not xfo:
            if not csp_fa and self.is_html:
                self._add(
                    "HDR-FRAMING-UNRESTRICTED", "No framing protection (X-Frame-Options / frame-ancestors)", Severity.MEDIUM,
                    "Neither X-Frame-Options nor a CSP frame-ancestors directive is set.",
                    "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'); add X-Frame-Options: DENY for older browsers.",
                    header="X-Frame-Options", ref="xfo", cwe="CWE-1021",
                    impact="The page can be embedded by an attacker site (clickjacking).",
                )
            return
        tokens = [t.strip().upper() for v in xfo for t in v.split(",") if t.strip()]
        distinct = set(tokens)
        if len(distinct) > 1:
            self._add(
                "HDR-XFO-CONFLICT", "X-Frame-Options has conflicting values (ignored by browsers)", Severity.MEDIUM,
                f"Values {sorted(distinct)} conflict. Browsers treat a multi-valued X-Frame-Options as invalid and apply none.",
                "Send a single X-Frame-Options value (DENY or SAMEORIGIN).",
                header="X-Frame-Options", ref="xfo", cwe="CWE-1021",
            )
        elif len(tokens) > 1:
            self._add(
                "HDR-XFO-DUPLICATE", "X-Frame-Options sent more than once", Severity.LOW,
                "The same value is repeated; some browsers treat repeated values as invalid.",
                "Emit X-Frame-Options exactly once.", header="X-Frame-Options", ref="xfo", cwe="CWE-1021",
            )
        elif tokens[0].startswith("ALLOW-FROM"):
            self._add(
                "HDR-XFO-ALLOW-FROM", "X-Frame-Options ALLOW-FROM is obsolete (ignored)", Severity.MEDIUM if not csp_fa else Severity.LOW,
                "Modern browsers do not support ALLOW-FROM and ignore the header entirely.",
                "Use Content-Security-Policy: frame-ancestors <origin> instead.",
                header="X-Frame-Options", ref="xfo", cwe="CWE-1021",
            )
        elif tokens[0] not in ("DENY", "SAMEORIGIN"):
            self._add(
                "HDR-XFO-INVALID", f"X-Frame-Options has an unrecognised value ({tokens[0][:40]})", Severity.MEDIUM if not csp_fa else Severity.LOW,
                "Only DENY and SAMEORIGIN are valid; other values are ignored.",
                "Send X-Frame-Options: DENY or SAMEORIGIN.", header="X-Frame-Options", ref="xfo", cwe="CWE-1021",
            )

    # -- Referrer-Policy -----------------------------------------------------------------------
    def _referrer(self) -> None:
        values = self.by_name.get("referrer-policy", [])
        if not values:
            if self.is_html:
                self._add(
                    "HDR-REFERRER-MISSING", "Missing Referrer-Policy", Severity.LOW,
                    "No Referrer-Policy is set; browsers fall back to their default (strict-origin-when-cross-origin in "
                    "current browsers, weaker in older ones).",
                    "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).",
                    header="Referrer-Policy", ref="rp", cwe="CWE-200", confidence=Confidence.MEDIUM,
                )
            return
        # The spec uses the last *recognised* token across all header values (fallback list).
        tokens = [t.strip().lower() for v in values for t in v.split(",") if t.strip()]
        valid = [t for t in tokens if t in REFERRER_VALUES]
        if not valid:
            self._add(
                "HDR-REFERRER-INVALID", "Referrer-Policy has no recognised value (ignored)", Severity.LOW,
                f"None of {tokens[:5]} is a valid policy, so the browser default applies.",
                "Send Referrer-Policy: strict-origin-when-cross-origin.", header="Referrer-Policy", ref="rp", cwe="CWE-200",
            )
        elif valid[-1] in REFERRER_LEAKY:
            self._add(
                "HDR-REFERRER-LEAKY", f"Referrer-Policy '{valid[-1]}' leaks full URLs", Severity.LOW,
                f"The effective policy '{valid[-1]}' sends the full URL (path and query string) to other origins"
                + (" , including over plain HTTP." if valid[-1] == "unsafe-url" else "."),
                "Use strict-origin-when-cross-origin or stricter.", header="Referrer-Policy", ref="rp", cwe="CWE-200",
                impact="Sensitive data in URLs (tokens, identifiers) is disclosed to third-party sites.",
            )

    # -- Permissions-Policy --------------------------------------------------------------------
    def _permissions(self) -> None:
        values = self.by_name.get("permissions-policy", [])
        if not values:
            if self.is_html:
                self._add(
                    "HDR-PERMISSIONS-MISSING", "Missing Permissions-Policy", Severity.INFO,
                    "No Permissions-Policy restricts powerful browser features (camera, microphone, geolocation...).",
                    "Send a Permissions-Policy disabling features the site does not use, e.g. camera=(), microphone=(), geolocation=().",
                    header="Permissions-Policy", ref="pp",
                )
            if "feature-policy" in self.by_name:
                self._add(
                    "HDR-FEATURE-POLICY-DEPRECATED", "Deprecated Feature-Policy header used without Permissions-Policy",
                    Severity.INFO, "Feature-Policy was replaced by Permissions-Policy and is not honoured by current browsers.",
                    "Translate the policy to Permissions-Policy syntax.", header="Feature-Policy", ref="pp",
                )
            return
        wildcard = []
        for v in values:
            for item in v.split(","):
                feature, _, allow = item.strip().partition("=")
                if allow.strip() == "*" and feature.lower() in (
                    "camera", "microphone", "geolocation", "payment", "usb", "display-capture", "clipboard-read",
                ):
                    wildcard.append(feature.lower())
        if wildcard:
            self._add(
                "HDR-PERMISSIONS-WILDCARD", f"Permissions-Policy grants sensitive features to all origins ({', '.join(sorted(set(wildcard)))})",
                Severity.LOW, "A '*' allowlist lets every embedded cross-origin frame request these features.",
                "Restrict each feature to () or (self) unless a specific origin needs it.",
                header="Permissions-Policy", ref="pp",
            )

    # -- COOP / CORP / COEP --------------------------------------------------------------------
    def _cross_origin(self) -> None:
        specs = [
            ("Cross-Origin-Opener-Policy", "coop", "COOP", {"same-origin", "same-origin-allow-popups", "noopener-allow-popups", "unsafe-none"},
             "isolates the browsing context from cross-origin windows (cross-origin leaks, tab-napping)", "same-origin"),
            ("Cross-Origin-Resource-Policy", "corp", "CORP", {"same-origin", "same-site", "cross-origin"},
             "prevents other origins from embedding this resource (side-channel reads such as Spectre)", "same-origin"),
            ("Cross-Origin-Embedder-Policy", "coep", "COEP", {"require-corp", "credentialless", "unsafe-none"},
             "requires embedded resources to opt in, enabling cross-origin isolation", "require-corp"),
        ]
        for header, ref, short, allowed, purpose, recommended in specs:
            values = self.by_name.get(header.lower(), [])
            if not values:
                if self.is_html or short == "CORP":
                    self._add(
                        f"HDR-{short}-MISSING", f"Missing {header}", Severity.INFO,
                        f"{header} is not set. It {purpose}.",
                        f"Consider {header}: {recommended} after confirming it does not break legitimate cross-origin use.",
                        header=header, ref=ref, confidence=Confidence.MEDIUM,
                    )
                continue
            self._duplicates(header, f"HDR-{short}-DUPLICATE", ref)
            token = values[0].split(";")[0].strip().lower()
            if token not in allowed:
                self._add(
                    f"HDR-{short}-INVALID", f"{header} has an unrecognised value (ignored)", Severity.LOW,
                    f"'{token[:40]}' is not a valid {header} value.", f"Use one of: {', '.join(sorted(allowed))}.",
                    header=header, ref=ref,
                )
            elif token == "unsafe-none" and short != "CORP":
                self._add(
                    f"HDR-{short}-UNSAFE-NONE", f"{header} is explicitly disabled (unsafe-none)", Severity.INFO,
                    f"unsafe-none is the default and provides no protection; {header} {purpose}.",
                    f"Use {header}: {recommended} where compatible.", header=header, ref=ref,
                )

    # -- information disclosure ----------------------------------------------------------------
    def _disclosure(self) -> None:
        for header, rule in (("Server", "HDR-SERVER-VERSION"), ("X-Powered-By", "HDR-X-POWERED-BY"),
                             ("X-AspNet-Version", "HDR-ASPNET-VERSION"), ("X-AspNetMvc-Version", "HDR-ASPNETMVC-VERSION"),
                             ("X-Generator", "HDR-X-GENERATOR")):
            values = self.by_name.get(header.lower(), [])
            if not values:
                continue
            value = values[0]
            has_version = bool(_VERSION_RE.search(value))
            if header == "Server" and not has_version:
                continue  # a bare product token ("nginx") is low-value on its own
            self.findings.append(
                Finding(
                    rule_id=rule,
                    title=f"{header} header discloses " + ("software version" if has_version else "technology") + f" ({value[:60]})",
                    category=Category.HTTP_SECURITY, component=Component.SERVER,
                    severity=Severity.LOW if has_version else Severity.INFO,
                    confidence=Confidence.HIGH, status=FindingStatus.CONFIRMED, target=self.url, cwe_ids=["CWE-200"],
                    description=f"The response advertises '{value[:120]}'. Precise versions help attackers select known exploits.",
                    impact="Eases fingerprinting and targeting of known vulnerabilities for the disclosed software.",
                    remediation=f"Remove or genericise the {header} header (e.g. server_tokens off; in NGINX, ServerTokens Prod in Apache, "
                    "or disable the framework banner).",
                    references=[_REF["owasp"]],
                    evidence=[Evidence(type=EvidenceType.HTTP_RESPONSE, description=f"{header} header as received",
                                       data={"header": header, "values": values, "url": self.url})],
                )
            )
