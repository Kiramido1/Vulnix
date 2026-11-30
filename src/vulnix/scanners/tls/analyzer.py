"""Pure TLS analysis: turns a recorded ``TlsObservation`` into findings. No I/O, no wall clock.

Everything reported here is what a remote handshake from the scanning machine established: the leaf
certificate the server presented, the protocol versions it agreed to, and the cipher suites that were
actually negotiated in those probes. It does not enumerate the server's full cipher list and cannot see
server-side configuration; see ``REMOTE_LIMITS_NOTE``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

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
from vulnix.scanners.tls.certificate import CertInfo, hostname_matches

SUPPORTED = "supported"
NOT_SUPPORTED = "not_supported"
UNTESTABLE = "untestable"  # could not be tested from this machine (local OpenSSL limitation / network error)

REMOTE_LIMITS_NOTE = (
    "TLS: results come from remote handshakes made by this machine. Not determinable remotely: the "
    "server's full cipher list and preference order (only ciphers actually negotiated are reported), "
    "private key storage and protection, OCSP stapling configuration details, and server-side session "
    "settings (tickets, cache, resumption lifetime). SSLv2/SSLv3 cannot be tested with a modern OpenSSL "
    "build and were not probed."
)

_REF_BCP = "https://www.rfc-editor.org/rfc/rfc9325"
_REF_DEPRECATE = "https://www.rfc-editor.org/rfc/rfc8996"
_REF_IDENTITY = "https://www.rfc-editor.org/rfc/rfc6125"
_REF_OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"
_REF_CABF = "https://cabforum.org/working-groups/server/baseline-requirements/"
_REF_HSTS = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security"

_OBSERVED = "Observed in a remote TLS handshake from this machine: "
# OpenSSL verify codes that are explained by a more specific finding (validity period, name, self-signed).
_VERIFY_EXPIRED, _VERIFY_NOT_YET, _VERIFY_SELF_SIGNED = 10, 9, 18
_VERIFY_HOSTNAME = {62, 64}


@dataclass(frozen=True)
class ProtocolResult:
    status: str  # SUPPORTED | NOT_SUPPORTED | UNTESTABLE
    cipher: str | None = None  # cipher negotiated in this probe, when supported
    detail: str = ""


@dataclass(frozen=True)
class PlainHttp:
    outcome: str  # "redirect_https" | "redirect_other_host" | "redirect_http" | "serves_content" | "closed" | "not_tested"
    status: int | None = None
    location: str | None = None


@dataclass
class TlsObservation:
    host: str
    port: int
    scheme: str = "https"
    handshake_error: str | None = None  # set when no handshake at all could be completed
    version: str | None = None  # negotiated with default client settings, e.g. "TLSv1.3"
    cipher: str | None = None
    alpn: str | None = None
    verified: bool | None = None  # chain + host name validation against this machine's CA store
    verify_code: int | None = None
    verify_message: str | None = None
    leaf: CertInfo | None = None
    chain_length: int | None = None  # certificates presented by the server, None when not retrievable
    protocols: dict[str, ProtocolResult] = field(default_factory=dict)  # keys "TLSv1.0" .. "TLSv1.3"
    plain_http: PlainHttp | None = None


def cipher_weaknesses(cipher: str, version: str | None) -> list[str]:
    """Reasons an OpenSSL cipher-suite name negotiated under ``version`` is considered weak."""
    name = cipher.upper()
    parts = name.replace("_", "-").split("-")
    reasons: list[str] = []
    if "RC4" in parts:
        reasons.append("RC4 stream cipher")
    if "3DES" in parts or "CBC3" in parts:
        reasons.append("3DES (64-bit block cipher)")
    elif "DES" in parts or "DES40" in parts:
        reasons.append("single DES")
    if "NULL" in parts:
        reasons.append("NULL encryption")
    if "EXP" in parts or "EXPORT" in parts:
        reasons.append("export-grade cipher")
    if "MD5" in parts:
        reasons.append("MD5 message authentication")
    aead = any(p in parts for p in ("GCM", "CCM", "CCM8", "CHACHA20", "POLY1305"))
    if version in ("TLSv1", "TLSv1.0") and not aead and "RC4" not in parts and "NULL" not in parts:
        reasons.append("CBC-mode cipher with TLS 1.0")
    tls13_suite = version == "TLSv1.3" or name.startswith("TLS_")
    if not tls13_suite and not any(p in parts for p in ("ECDHE", "DHE", "EDH", "EECDH")):
        reasons.append("no forward secrecy (static key exchange)")
    return reasons


class _Builder:
    def __init__(self, target: str, obs: TlsObservation) -> None:
        self.target = target
        self.obs = obs
        self.findings: list[Finding] = []

    def evidence(self, description: str) -> Evidence:
        obs = self.obs
        data: dict[str, object] = {
            "host": obs.host,
            "port": obs.port,
            "negotiated_version": obs.version,
            "negotiated_cipher": obs.cipher,
            "alpn": obs.alpn,
            "verified_against_local_ca_store": obs.verified,
            "verify_code": obs.verify_code,
            "verify_message": obs.verify_message,
            "chain_length": obs.chain_length,
            "protocols": {
                v: {"status": r.status, "cipher": r.cipher, "detail": r.detail} for v, r in obs.protocols.items()
            },
        }
        if obs.leaf is not None:
            data["certificate"] = obs.leaf.metadata()
        if obs.plain_http is not None:
            data["plain_http"] = {
                "outcome": obs.plain_http.outcome, "status": obs.plain_http.status, "location": obs.plain_http.location,
            }
        return Evidence(type=EvidenceType.TLS_HANDSHAKE, description=description, data=data)

    def add(
        self, rule: str, title: str, severity: Severity, description: str, impact: str, remediation: str, *,
        evidence: str, cwe: str | None = None, refs: tuple[str, ...] = (_REF_OWASP,),
        confidence: Confidence = Confidence.HIGH,
    ) -> None:
        self.findings.append(
            Finding(
                rule_id=rule, title=title, category=Category.TLS, component=Component.SERVER, severity=severity,
                confidence=confidence, status=FindingStatus.CONFIRMED, target=self.target,
                cwe_ids=[cwe] if cwe else [], description=_OBSERVED + description, impact=impact,
                remediation=remediation, references=list(refs), evidence=[self.evidence(evidence)],
            )
        )


def _certificate(b: _Builder, cert: CertInfo, now: datetime) -> None:
    obs = b.obs
    validity = f"valid from {cert.not_before.isoformat()} to {cert.not_after.isoformat()}"
    if now > cert.not_after:
        b.add(
            "TLS-CERT-EXPIRED", "TLS certificate has expired", Severity.HIGH,
            f"the presented leaf certificate expired on {cert.not_after.isoformat()}.",
            "Clients reject the connection or users are trained to click through certificate warnings, "
            "which removes protection against interception.",
            "Renew and deploy the certificate; automate renewal (e.g. ACME) and monitor expiry.",
            evidence=f"Leaf certificate {validity}", cwe="CWE-298",
        )
    elif now < cert.not_before:
        b.add(
            "TLS-CERT-NOT-YET-VALID", "TLS certificate is not yet valid", Severity.MEDIUM,
            f"the presented leaf certificate only becomes valid on {cert.not_before.isoformat()} "
            "(compared with this machine's clock).",
            "Clients with a correct clock reject the certificate.",
            "Deploy a certificate whose validity period has started; check the clocks of the server and "
            "of this machine.",
            evidence=f"Leaf certificate {validity}", cwe="CWE-298",
        )
    else:
        days_left = (cert.not_after - now).days
        if days_left <= 30:
            b.add(
                "TLS-CERT-EXPIRING-SOON", f"TLS certificate expires in {days_left} day(s)",
                Severity.MEDIUM if days_left <= 7 else Severity.LOW,
                f"the presented leaf certificate expires on {cert.not_after.isoformat()}.",
                "If it is not renewed in time, clients will reject connections to the site.",
                "Renew the certificate now and automate renewal.",
                evidence=f"Leaf certificate {validity}", cwe="CWE-298",
            )

    if not hostname_matches(cert, obs.host):
        names = ", ".join((*cert.san_dns, *cert.san_ips)) or f"(no subjectAltName; CN={cert.subject_cn})"
        b.add(
            "TLS-CERT-HOSTNAME-MISMATCH", "TLS certificate does not match the host name", Severity.HIGH,
            f"the certificate presented for '{obs.host}' is issued for: {names}.",
            "Clients cannot authenticate the server; browsers show an interstitial warning and API "
            "clients fail or have verification switched off.",
            "Issue a certificate whose subjectAltName covers this host name, or fix the virtual-host / "
            "SNI mapping if the wrong certificate is being served.",
            evidence=f"Certificate names: {names}", cwe="CWE-297", refs=(_REF_IDENTITY, _REF_OWASP),
        )

    if cert.self_signed:
        b.add(
            "TLS-CERT-SELF-SIGNED", "TLS certificate is self-signed", Severity.MEDIUM,
            "the presented leaf certificate is signed with its own key (issuer equals subject), so no "
            "certificate authority vouches for it.",
            "Clients cannot distinguish this server from an interceptor unless the certificate is "
            "pinned out of band. This is expected for some internal or development endpoints.",
            "Use a certificate issued by a CA that clients trust (public CA or a managed internal CA).",
            evidence=f"Issuer and subject are both '{cert.subject}'", cwe="CWE-295",
        )
    elif obs.verified is False and obs.verify_code not in (
        _VERIFY_EXPIRED, _VERIFY_NOT_YET, _VERIFY_SELF_SIGNED, *_VERIFY_HOSTNAME
    ):
        b.add(
            "TLS-CERT-CHAIN-UNTRUSTED", "TLS certificate chain could not be validated", Severity.MEDIUM,
            "certificate verification failed with OpenSSL verify code "
            f"{obs.verify_code}: {obs.verify_message or 'no message'}. Trust is evaluated against this "
            "machine's CA store; the chain may be incomplete (missing intermediate) or issued by a CA "
            "that is not in that store (e.g. a private CA).",
            "Clients using a comparable trust store reject the connection.",
            "Serve the complete chain (leaf plus intermediates) and use a CA trusted by the intended "
            "clients.",
            evidence=f"OpenSSL verification result: {obs.verify_message}", cwe="CWE-296",
            confidence=Confidence.MEDIUM,
        )

    if cert.signature_hash in ("md5", "sha1"):
        b.add(
            "TLS-CERT-WEAK-SIGNATURE", f"TLS certificate signed with {cert.signature_hash.upper()}",
            Severity.MEDIUM,
            f"the leaf certificate's signature algorithm is {cert.signature_algorithm}.",
            "Collision attacks against this hash function are practical; modern clients reject such "
            "certificates.",
            "Reissue the certificate with a SHA-256 (or stronger) signature.",
            evidence=f"Signature algorithm: {cert.signature_algorithm}", cwe="CWE-328", refs=(_REF_CABF, _REF_OWASP),
        )

    weak_key = (
        (cert.key_type == "RSA" and (cert.key_size or 0) < 2048)
        or (cert.key_type == "EC" and (cert.key_size or 0) < 224)
        or cert.key_type == "DSA"
    )
    if weak_key:
        b.add(
            "TLS-CERT-WEAK-KEY", f"TLS certificate uses a weak public key ({cert.key_type} {cert.key_size})",
            Severity.HIGH if cert.key_type == "RSA" and (cert.key_size or 0) < 1024 else Severity.MEDIUM,
            f"the leaf certificate's public key is {cert.key_type} with {cert.key_size} bits.",
            "Keys of this type or size no longer provide an adequate security margin against key recovery.",
            "Generate a new key (RSA >= 2048 bits or ECDSA P-256 or stronger) and reissue the certificate.",
            evidence=f"Public key: {cert.key_type} {cert.key_size} bit", cwe="CWE-326", refs=(_REF_CABF, _REF_OWASP),
        )

    lifetime = cert.not_after - cert.not_before
    publicly_trusted = obs.verified is True or (obs.verified is False and obs.verify_code in _VERIFY_HOSTNAME)
    if publicly_trusted and not cert.self_signed and lifetime.days > 398:
        b.add(
            "TLS-CERT-LONG-VALIDITY", f"TLS certificate validity period is {lifetime.days} days", Severity.INFO,
            f"the leaf certificate chains to a CA in this machine's trust store and is {validity} "
            "(more than 398 days). If that CA is a private root installed locally, this limit does not apply.",
            "Publicly trusted certificates with longer lifetimes are rejected by major browsers.",
            "Issue certificates with a validity of 398 days or less.",
            evidence=f"Leaf certificate {validity}", refs=(_REF_CABF,), confidence=Confidence.MEDIUM,
        )


def _protocols(b: _Builder) -> None:
    protocols = b.obs.protocols

    def status(version: str) -> str | None:
        result = protocols.get(version)
        return result.status if result else None

    for version, rule in (("TLSv1.0", "TLS-PROTOCOL-TLS10"), ("TLSv1.1", "TLS-PROTOCOL-TLS11")):
        if status(version) == SUPPORTED:
            label = version.replace("TLSv", "TLS ")
            b.add(
                rule, f"Deprecated protocol {label} is accepted", Severity.MEDIUM,
                f"the server completed a handshake restricted to {label}.",
                f"{label} is formally deprecated (RFC 8996) and relies on SHA-1/MD5 constructions; clients "
                "that can be downgraded to it get weaker protection.",
                f"Disable {label}; offer TLS 1.2 and TLS 1.3 only.",
                evidence=f"Handshake restricted to {label} succeeded", cwe="CWE-326", refs=(_REF_DEPRECATE, _REF_BCP),
            )
    if status("TLSv1.2") == NOT_SUPPORTED and status("TLSv1.3") == NOT_SUPPORTED:
        b.add(
            "TLS-NO-TLS12-OR-HIGHER", "Server supports neither TLS 1.2 nor TLS 1.3", Severity.HIGH,
            "handshakes restricted to TLS 1.2 and to TLS 1.3 were both rejected by the server.",
            "Only deprecated protocol versions are available; current browsers refuse to connect.",
            "Enable TLS 1.2 and TLS 1.3 and disable older versions.",
            evidence="TLS 1.2 and TLS 1.3 probes rejected", cwe="CWE-326", refs=(_REF_DEPRECATE, _REF_BCP),
        )
    elif status("TLSv1.3") == NOT_SUPPORTED and status("TLSv1.2") == SUPPORTED:
        b.add(
            "TLS-NO-TLS13", "TLS 1.3 is not supported", Severity.INFO,
            "a handshake restricted to TLS 1.3 was rejected while TLS 1.2 was accepted.",
            "Clients miss the improved handshake privacy, performance and the removal of legacy "
            "algorithms that TLS 1.3 provides. TLS 1.2 with strong cipher suites is still acceptable.",
            "Enable TLS 1.3 alongside TLS 1.2.",
            evidence="TLS 1.3 probe rejected, TLS 1.2 probe succeeded", refs=(_REF_BCP,),
        )


def _ciphers(b: _Builder) -> None:
    obs = b.obs
    negotiated: list[tuple[str, str | None]] = []
    if obs.cipher:
        negotiated.append((obs.cipher, obs.version))
    negotiated += [(r.cipher, v) for v, r in obs.protocols.items() if r.status == SUPPORTED and r.cipher]
    weak: dict[str, list[str]] = {}
    for cipher, version in negotiated:
        reasons = cipher_weaknesses(cipher, version)
        if reasons:
            weak.setdefault(f"{cipher} ({version})", [])
            weak[f"{cipher} ({version})"] = sorted(set(weak[f"{cipher} ({version})"]) | set(reasons))
    if not weak:
        return
    listing = "; ".join(f"{name}: {', '.join(reasons)}" for name, reasons in weak.items())
    b.add(
        "TLS-WEAK-CIPHER-NEGOTIATED", "Weak cipher suite negotiated", Severity.MEDIUM,
        f"the server selected the following cipher suite(s) in the probes: {listing}. Only suites actually "
        "negotiated are reported; the server's full cipher list was not enumerated.",
        "Connections using these suites have reduced confidentiality or integrity guarantees, and without "
        "forward secrecy recorded traffic can be decrypted if the server key is later compromised.",
        "Restrict the server to AEAD suites with ECDHE key exchange (TLS 1.2) and the TLS 1.3 suites.",
        evidence=f"Negotiated: {listing}", cwe="CWE-327", refs=(_REF_BCP, _REF_OWASP),
    )


def _plain_http(b: _Builder) -> None:
    plain = b.obs.plain_http
    if plain is None:
        return
    if plain.outcome in ("serves_content", "redirect_http"):
        b.add(
            "TLS-HTTP-NOT-REDIRECTED", "Plain HTTP is served without redirecting to HTTPS", Severity.MEDIUM,
            f"a GET to http://{b.obs.host}/ answered with status {plain.status}"
            + (f" and Location '{plain.location}'" if plain.location else "")
            + " instead of redirecting to the HTTPS site.",
            "Visitors who arrive over http:// (typed URL, old link) exchange data in clear text and can be "
            "intercepted or modified in transit.",
            "Redirect every plain-HTTP request to the https:// URL of the same host with a 301/308 and "
            "send Strict-Transport-Security on the HTTPS responses.",
            evidence=f"http://{b.obs.host}/ -> status {plain.status}", cwe="CWE-319", refs=(_REF_HSTS, _REF_OWASP),
        )
    elif plain.outcome == "redirect_other_host":
        b.add(
            "TLS-HTTP-REDIRECT-OTHER-HOST", "Plain HTTP redirects to a different host", Severity.INFO,
            f"a GET to http://{b.obs.host}/ redirected to '{plain.location}', which is a different host. "
            "HSTS for this host can only be established after an HTTPS response from this host itself.",
            "The first hop to another host is made before any HSTS policy for this host can apply.",
            "Redirect to https:// on the same host first, then to the final destination.",
            evidence=f"http://{b.obs.host}/ -> {plain.location}", refs=(_REF_HSTS,),
        )


def analyze_tls(target: str, observation: TlsObservation, now: datetime) -> list[Finding]:
    """Evaluate one recorded TLS observation. ``now`` must be timezone-aware (UTC)."""
    b = _Builder(target, observation)
    if observation.scheme == "http":
        b.add(
            "TLS-NOT-USED", "Target is served without transport encryption", Severity.MEDIUM,
            "the target URL uses http://, so no TLS handshake takes place and there is no transport "
            "encryption for this URL.",
            "Everything exchanged with the site, including credentials and session cookies, can be read "
            "and modified by anyone on the network path.",
            "Serve the site over HTTPS and redirect plain HTTP to it.",
            evidence="Target URL scheme is http", cwe="CWE-319",
        )
        return b.findings
    if observation.leaf is None and observation.version is None:
        b.add(
            "TLS-HANDSHAKE-FAILED", "No TLS handshake could be completed", Severity.INFO,
            f"no handshake with {observation.host}:{observation.port} succeeded: "
            f"{observation.handshake_error or 'unknown error'}. This may be caused by the server, the "
            "network path or the local OpenSSL build; TLS properties could not be assessed.",
            "The TLS configuration of this endpoint was not evaluated.",
            "Check that the port speaks TLS and is reachable from this machine, then re-run the scan.",
            evidence=f"Handshake error: {observation.handshake_error}", confidence=Confidence.MEDIUM,
        )
        return b.findings
    if observation.leaf is not None:
        _certificate(b, observation.leaf, now)
    _protocols(b)
    _ciphers(b)
    _plain_http(b)
    return b.findings
