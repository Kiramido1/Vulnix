"""X.509 certificate parsing and RFC 6125 host name matching. Pure: no network, no clock.

``parse_certificate`` turns DER bytes into a plain ``CertInfo``. ``hostname_matches`` implements the
matching rules of RFC 6125 / RFC 9525: subjectAltName entries decide, the subject CN is only consulted
when the certificate has no SAN at all, a wildcard is only honoured as the complete left-most label and
stands for exactly one label, and IP addresses only match iPAddress SAN entries.

Limits: only the presented leaf is parsed; revocation status and chain building are not evaluated here.
"""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

_TLS_FEATURE_STATUS_REQUEST = 5  # RFC 7633 "must-staple"


@dataclass(frozen=True)
class CertInfo:
    subject: str
    issuer: str
    subject_cn: str | None
    san_dns: tuple[str, ...]
    san_ips: tuple[str, ...]
    not_before: datetime  # timezone-aware UTC
    not_after: datetime  # timezone-aware UTC
    serial: str  # hex
    signature_hash: str | None  # "sha256", "sha1", "md5"; None for schemes without a separate hash (Ed25519)
    signature_algorithm: str
    key_type: str  # "RSA" | "EC" | "DSA" | "Ed25519" | "Ed448" | "unknown"
    key_size: int | None
    key_curve: str | None
    is_ca: bool
    self_signed: bool
    key_usage: tuple[str, ...]
    extended_key_usage: tuple[str, ...]
    has_sct: bool
    must_staple: bool
    fingerprint_sha256: str  # of the DER encoding (public data)

    def metadata(self) -> dict[str, object]:
        """JSON-friendly summary used as finding evidence."""
        key = self.key_type + (f" {self.key_size} bit" if self.key_size else "")
        if self.key_curve:
            key += f" ({self.key_curve})"
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "san_dns": list(self.san_dns),
            "san_ips": list(self.san_ips),
            "not_before": self.not_before.isoformat(),
            "not_after": self.not_after.isoformat(),
            "serial": self.serial,
            "signature_algorithm": self.signature_algorithm,
            "key": key,
            "is_ca": self.is_ca,
            "self_signed": self.self_signed,
            "fingerprint_sha256": self.fingerprint_sha256,
        }


def _extension(cert: x509.Certificate, oid: x509.ObjectIdentifier) -> object | None:
    try:
        return cert.extensions.get_extension_for_oid(oid).value
    except (x509.ExtensionNotFound, ValueError):
        return None


def _public_key(cert: x509.Certificate) -> tuple[str, int | None, str | None]:
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):  # unsupported key type
        return "unknown", None, None
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.curve.key_size, key.curve.name
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size, None
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", None, None
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", None, None
    return "unknown", None, None


def _self_signed(cert: x509.Certificate) -> bool:
    if cert.issuer != cert.subject:
        return False
    try:
        cert.verify_directly_issued_by(cert)
    except UnsupportedAlgorithm:
        return True  # cannot be verified here (e.g. MD5): issuer == subject is the only indication left
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def _key_usage(cert: x509.Certificate) -> tuple[str, ...]:
    ku = _extension(cert, ExtensionOID.KEY_USAGE)
    if not isinstance(ku, x509.KeyUsage):
        return ()
    names = ["digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
             "key_agreement", "key_cert_sign", "crl_sign"]
    return tuple(n for n in names if getattr(ku, n))


def parse_certificate(der: bytes) -> CertInfo:
    """Parse a DER certificate. Raises ``ValueError`` when the bytes are not a certificate."""
    try:
        cert = x509.load_der_x509_certificate(der)
    except (ValueError, TypeError) as exc:
        raise ValueError("not a parseable X.509 certificate") from exc

    san = _extension(cert, ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    san_dns: tuple[str, ...] = ()
    san_ips: tuple[str, ...] = ()
    if isinstance(san, x509.SubjectAlternativeName):
        san_dns = tuple(san.get_values_for_type(x509.DNSName))
        san_ips = tuple(str(ip) for ip in san.get_values_for_type(x509.IPAddress))

    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    bc = _extension(cert, ExtensionOID.BASIC_CONSTRAINTS)
    eku = _extension(cert, ExtensionOID.EXTENDED_KEY_USAGE)
    feature = _extension(cert, ExtensionOID.TLS_FEATURE)
    try:
        hash_alg = cert.signature_hash_algorithm
        sig_hash = hash_alg.name.lower() if hash_alg is not None else None
    except (UnsupportedAlgorithm, ValueError):  # hash unknown to the library
        sig_hash = None
    key_type, key_size, key_curve = _public_key(cert)

    return CertInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        subject_cn=str(cns[0].value) if cns else None,
        san_dns=san_dns,
        san_ips=san_ips,
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        serial=format(cert.serial_number, "x"),
        signature_hash=sig_hash,
        signature_algorithm=getattr(cert.signature_algorithm_oid, "_name", cert.signature_algorithm_oid.dotted_string),
        key_type=key_type,
        key_size=key_size,
        key_curve=key_curve,
        is_ca=bool(isinstance(bc, x509.BasicConstraints) and bc.ca),
        self_signed=_self_signed(cert),
        key_usage=_key_usage(cert),
        extended_key_usage=tuple(getattr(o, "_name", o.dotted_string) for o in eku)
        if isinstance(eku, x509.ExtendedKeyUsage) else (),
        has_sct=_extension(cert, ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS) is not None,
        must_staple=isinstance(feature, x509.TLSFeature)
        and any(f.value == _TLS_FEATURE_STATUS_REQUEST for f in feature),
        fingerprint_sha256=hashlib.sha256(der).hexdigest(),
    )


def _ascii_host(name: str) -> str:
    name = name.strip().rstrip(".").lower()
    try:
        return name.encode("idna").decode("ascii")
    except UnicodeError:
        return name


def _dns_match(pattern: str, host: str) -> bool:
    pattern = _ascii_host(pattern)
    if not pattern or not host:
        return False
    if "*" not in pattern:
        return pattern == host
    p_labels = pattern.split(".")
    h_labels = host.split(".")
    # Wildcard: only as the whole left-most label, never across a registry-style two-label name.
    if p_labels[0] != "*" or "*" in ".".join(p_labels[1:]) or len(p_labels) < 3:
        return False
    return len(h_labels) == len(p_labels) and bool(h_labels[0]) and h_labels[1:] == p_labels[1:]


def hostname_matches(cert: CertInfo, host: str) -> bool:
    """True when ``cert`` is valid for ``host`` (DNS name or IP literal) under RFC 6125 rules."""
    raw = host.strip().rstrip(".")
    try:
        ip = ipaddress.ip_address(raw.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        for entry in cert.san_ips:
            try:
                if ipaddress.ip_address(entry) == ip:
                    return True
            except ValueError:
                continue
        return False
    name = _ascii_host(raw)
    if cert.san_dns or cert.san_ips:
        candidates: tuple[str, ...] = cert.san_dns
    else:
        candidates = (cert.subject_cn,) if cert.subject_cn else ()
    return any(_dns_match(c, name) for c in candidates)
