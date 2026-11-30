from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from vulnix.models import Category, Component, EvidenceType, FindingStatus, Severity
from vulnix.scanners.tls.analyzer import (
    REMOTE_LIMITS_NOTE,
    PlainHttp,
    ProtocolResult,
    TlsObservation,
    analyze_tls,
    cipher_weaknesses,
)
from vulnix.scanners.tls.certificate import CertInfo, parse_certificate

NOW = datetime(2025, 3, 1, 12, 0, tzinfo=UTC)
TARGET = "https://example.com/"
CA_KEY = ec.generate_private_key(ec.SECP256R1())


def cert(*, cn="example.com", dns=("example.com",), not_before=datetime(2025, 1, 1, tzinfo=UTC),
         not_after=datetime(2025, 12, 1, tzinfo=UTC), key=None, self_signed=False) -> CertInfo:
    key = key or ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = name if self_signed else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    builder = (
        x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
        .serial_number(4660).not_valid_before(not_before).not_valid_after(not_after)
    )
    if dns:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(d) for d in dns]), critical=False)
    signed = builder.sign(key if self_signed else CA_KEY, hashes.SHA256())
    return parse_certificate(signed.public_bytes(serialization.Encoding.DER))


GOOD_PROTOCOLS = {
    "TLSv1.0": ProtocolResult("not_supported", detail="handshake rejected"),
    "TLSv1.1": ProtocolResult("not_supported", detail="handshake rejected"),
    "TLSv1.2": ProtocolResult("supported", cipher="ECDHE-ECDSA-AES256-GCM-SHA384"),
    "TLSv1.3": ProtocolResult("supported", cipher="TLS_AES_256_GCM_SHA384"),
}


def observe(leaf: CertInfo | None = None, **kw) -> TlsObservation:
    base: dict[str, object] = {
        "host": "example.com", "port": 443, "version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
        "alpn": "h2", "verified": True, "leaf": leaf or cert(), "chain_length": 2,
        "protocols": dict(GOOD_PROTOCOLS), "plain_http": PlainHttp("redirect_https", 301, "https://example.com/"),
    }
    base.update(kw)
    return TlsObservation(**base)


def rules(obs: TlsObservation, now: datetime = NOW):
    return {f.rule_id: f for f in analyze_tls(TARGET, obs, now)}


def test_healthy_endpoint_has_no_findings():
    assert rules(observe()) == {}


def test_finding_shape_and_evidence():
    f = rules(observe(cert(not_after=datetime(2025, 2, 1, tzinfo=UTC))))["TLS-CERT-EXPIRED"]
    assert f.severity is Severity.HIGH
    assert f.category is Category.TLS and f.component is Component.SERVER
    assert f.status is FindingStatus.CONFIRMED
    assert f.target == TARGET
    assert f.cwe_ids == ["CWE-298"]
    assert f.description.startswith("Observed in a remote TLS handshake from this machine")
    assert f.impact and f.remediation and f.references
    ev = f.evidence[0]
    assert ev.type is EvidenceType.TLS_HANDSHAKE
    assert ev.data["certificate"]["subject"] == "CN=example.com"
    assert ev.data["certificate"]["issuer"] == "CN=Test CA"
    assert ev.data["certificate"]["not_after"] == "2025-02-01T00:00:00+00:00"
    assert ev.data["certificate"]["serial"] == "1234"
    assert ev.data["certificate"]["key"] == "EC 256 bit (secp256r1)"
    assert len(ev.data["certificate"]["fingerprint_sha256"]) == 64
    assert ev.data["protocols"]["TLSv1.2"] == {
        "status": "supported", "cipher": "ECDHE-ECDSA-AES256-GCM-SHA384", "detail": "",
    }


def test_not_yet_valid():
    r = rules(observe(cert(not_before=datetime(2025, 3, 2, tzinfo=UTC))))
    assert r["TLS-CERT-NOT-YET-VALID"].severity is Severity.MEDIUM
    assert "TLS-CERT-EXPIRED" not in r and "TLS-CERT-EXPIRING-SOON" not in r


def test_expiring_soon_thresholds():
    low = rules(observe(cert(not_after=datetime(2025, 3, 21, tzinfo=UTC))))["TLS-CERT-EXPIRING-SOON"]
    assert low.severity is Severity.LOW
    medium = rules(observe(cert(not_after=datetime(2025, 3, 5, tzinfo=UTC))))["TLS-CERT-EXPIRING-SOON"]
    assert medium.severity is Severity.MEDIUM
    assert "TLS-CERT-EXPIRING-SOON" not in rules(observe(cert(not_after=datetime(2025, 4, 15, tzinfo=UTC))))


def test_hostname_mismatch_and_wildcard_cases():
    assert rules(observe(cert(dns=("other.test",))))["TLS-CERT-HOSTNAME-MISMATCH"].severity is Severity.HIGH
    assert "TLS-CERT-HOSTNAME-MISMATCH" in rules(observe(cert(dns=("*.example.com",))))  # apex not covered
    assert "TLS-CERT-HOSTNAME-MISMATCH" in rules(observe(cert(dns=("*.example.com",)), host="a.b.example.com"))
    assert "TLS-CERT-HOSTNAME-MISMATCH" not in rules(observe(cert(dns=("*.example.com",)), host="a.example.com"))
    assert "TLS-CERT-HOSTNAME-MISMATCH" not in rules(observe(cert(cn="example.com", dns=())))  # CN-only fallback
    assert "TLS-CERT-HOSTNAME-MISMATCH" in rules(observe(cert(cn="example.com", dns=("other.test",))))


def test_self_signed_is_not_also_reported_as_untrusted_chain():
    obs = observe(cert(self_signed=True), verified=False, verify_code=18, verify_message="self-signed certificate")
    r = rules(obs)
    assert r["TLS-CERT-SELF-SIGNED"].severity is Severity.MEDIUM
    assert "TLS-CERT-CHAIN-UNTRUSTED" not in r


def test_untrusted_chain_carries_openssl_message():
    obs = observe(verified=False, verify_code=20, verify_message="unable to get local issuer certificate")
    f = rules(obs)["TLS-CERT-CHAIN-UNTRUSTED"]
    assert f.severity is Severity.MEDIUM
    assert "unable to get local issuer certificate" in f.description
    assert "this machine's CA store" in f.description
    assert "TLS-CERT-SELF-SIGNED" not in rules(obs)


def test_verification_failure_due_to_expiry_or_hostname_is_not_chain_untrusted():
    expired = observe(cert(not_after=datetime(2025, 2, 1, tzinfo=UTC)), verified=False, verify_code=10,
                      verify_message="certificate has expired")
    assert "TLS-CERT-CHAIN-UNTRUSTED" not in rules(expired)
    mismatch = observe(cert(dns=("other.test",)), verified=False, verify_code=62, verify_message="Hostname mismatch")
    assert "TLS-CERT-CHAIN-UNTRUSTED" not in rules(mismatch)


def test_weak_signature():
    assert rules(observe(replace(cert(), signature_hash="sha1", signature_algorithm="sha1WithRSAEncryption")))[
        "TLS-CERT-WEAK-SIGNATURE"].severity is Severity.MEDIUM
    assert "TLS-CERT-WEAK-SIGNATURE" in rules(observe(replace(cert(), signature_hash="md5")))
    assert "TLS-CERT-WEAK-SIGNATURE" not in rules(observe(replace(cert(), signature_hash="sha384")))
    assert "TLS-CERT-WEAK-SIGNATURE" not in rules(observe(replace(cert(), signature_hash=None)))  # Ed25519


def test_weak_key():
    rsa1024 = cert(key=rsa.generate_private_key(public_exponent=65537, key_size=1024))
    assert rules(observe(rsa1024))["TLS-CERT-WEAK-KEY"].severity is Severity.MEDIUM
    assert "TLS-CERT-WEAK-KEY" in rules(observe(replace(cert(), key_type="EC", key_size=192, key_curve="secp192r1")))
    assert "TLS-CERT-WEAK-KEY" in rules(observe(replace(cert(), key_type="DSA", key_size=2048, key_curve=None)))
    assert "TLS-CERT-WEAK-KEY" not in rules(observe(replace(cert(), key_type="RSA", key_size=2048, key_curve=None)))
    assert "TLS-CERT-WEAK-KEY" not in rules(observe(replace(cert(), key_type="Ed25519", key_size=None, key_curve=None)))


def test_long_validity_only_for_trusted_leaf():
    long_lived = cert(not_before=datetime(2024, 6, 1, tzinfo=UTC), not_after=datetime(2026, 6, 1, tzinfo=UTC))
    assert rules(observe(long_lived))["TLS-CERT-LONG-VALIDITY"].severity is Severity.INFO
    untrusted = observe(long_lived, verified=False, verify_code=20, verify_message="unable to get local issuer")
    assert "TLS-CERT-LONG-VALIDITY" not in rules(untrusted)
    ok = cert(not_before=datetime(2025, 1, 1, tzinfo=UTC), not_after=datetime(2026, 2, 2, tzinfo=UTC))  # 397 days
    assert "TLS-CERT-LONG-VALIDITY" not in rules(observe(ok))


def test_legacy_protocols():
    protocols = dict(GOOD_PROTOCOLS)
    protocols["TLSv1.0"] = ProtocolResult("supported", cipher="ECDHE-RSA-AES128-SHA")
    protocols["TLSv1.1"] = ProtocolResult("supported", cipher="ECDHE-RSA-AES128-SHA")
    r = rules(observe(protocols=protocols))
    assert r["TLS-PROTOCOL-TLS10"].severity is Severity.MEDIUM
    assert r["TLS-PROTOCOL-TLS11"].severity is Severity.MEDIUM


def test_untestable_protocol_is_never_reported_as_supported_or_missing():
    protocols = {v: ProtocolResult("untestable", detail="local OpenSSL did not offer this version") for v in GOOD_PROTOCOLS}
    r = rules(observe(protocols=protocols))
    assert not {"TLS-PROTOCOL-TLS10", "TLS-PROTOCOL-TLS11", "TLS-NO-TLS13", "TLS-NO-TLS12-OR-HIGHER"} & set(r)


def test_no_tls13_and_no_tls12():
    protocols = dict(GOOD_PROTOCOLS)
    protocols["TLSv1.3"] = ProtocolResult("not_supported")
    r = rules(observe(protocols=protocols, version="TLSv1.2", cipher="ECDHE-ECDSA-AES256-GCM-SHA384"))
    assert r["TLS-NO-TLS13"].severity is Severity.INFO
    assert "TLS-NO-TLS12-OR-HIGHER" not in r
    protocols["TLSv1.2"] = ProtocolResult("not_supported")
    protocols["TLSv1.0"] = ProtocolResult("supported", cipher="ECDHE-RSA-AES128-SHA")
    r = rules(observe(protocols=protocols, version="TLSv1", cipher="ECDHE-RSA-AES128-SHA"))
    assert r["TLS-NO-TLS12-OR-HIGHER"].severity is Severity.HIGH
    assert "TLS-NO-TLS13" not in r


def test_cipher_weaknesses():
    assert cipher_weaknesses("TLS_AES_256_GCM_SHA384", "TLSv1.3") == []
    assert cipher_weaknesses("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2") == []
    assert cipher_weaknesses("ECDHE-RSA-CHACHA20-POLY1305", "TLSv1.2") == []
    assert cipher_weaknesses("ECDHE-RSA-AES128-SHA", "TLSv1.2") == []  # CBC is only flagged with TLS 1.0
    assert cipher_weaknesses("AES256-GCM-SHA384", "TLSv1.2") == ["no forward secrecy (static key exchange)"]
    assert cipher_weaknesses("ECDHE-RSA-AES128-SHA", "TLSv1") == ["CBC-mode cipher with TLS 1.0"]
    assert "RC4 stream cipher" in cipher_weaknesses("RC4-MD5", "TLSv1.2")
    assert "MD5 message authentication" in cipher_weaknesses("RC4-MD5", "TLSv1.2")
    assert "3DES (64-bit block cipher)" in cipher_weaknesses("DES-CBC3-SHA", "TLSv1.2")
    assert "single DES" in cipher_weaknesses("DES-CBC-SHA", "TLSv1.2")
    assert "NULL encryption" in cipher_weaknesses("ECDHE-RSA-NULL-SHA", "TLSv1.2")
    assert "export-grade cipher" in cipher_weaknesses("EXP-RC4-MD5", "TLSv1")


def test_weak_cipher_finding_only_from_negotiated_ciphers():
    protocols = dict(GOOD_PROTOCOLS)
    protocols["TLSv1.2"] = ProtocolResult("supported", cipher="AES128-SHA")
    f = rules(observe(protocols=protocols))["TLS-WEAK-CIPHER-NEGOTIATED"]
    assert "AES128-SHA (TLSv1.2)" in f.description
    assert "not enumerated" in f.description
    # the same cipher on a version that was NOT negotiated must not be reported
    protocols["TLSv1.2"] = ProtocolResult("not_supported", cipher="AES128-SHA")
    assert "TLS-WEAK-CIPHER-NEGOTIATED" not in rules(observe(protocols=protocols))


def test_plain_http_outcomes():
    assert rules(observe(plain_http=PlainHttp("serves_content", 200)))["TLS-HTTP-NOT-REDIRECTED"].severity is Severity.MEDIUM
    assert "TLS-HTTP-NOT-REDIRECTED" in rules(observe(plain_http=PlainHttp("redirect_http", 302, "/login")))
    other = rules(observe(plain_http=PlainHttp("redirect_other_host", 301, "https://www.other.test/")))
    assert other["TLS-HTTP-REDIRECT-OTHER-HOST"].severity is Severity.INFO
    assert "TLS-HTTP-NOT-REDIRECTED" not in other
    for outcome in ("redirect_https", "closed", "not_tested"):
        assert rules(observe(plain_http=PlainHttp(outcome))) == {}
    assert rules(observe(plain_http=None)) == {}


def test_http_target_reports_tls_not_used_only():
    r = {f.rule_id: f for f in analyze_tls("http://example.com/", TlsObservation(host="example.com", port=80, scheme="http"), NOW)}
    assert list(r) == ["TLS-NOT-USED"]
    assert r["TLS-NOT-USED"].severity is Severity.MEDIUM
    assert "no transport encryption" in r["TLS-NOT-USED"].description
    assert "TLS-NOT-USED" not in rules(observe())


def test_handshake_failed():
    obs = TlsObservation(host="example.com", port=443, handshake_error="SSLError: WRONG_VERSION_NUMBER")
    r = rules(obs)
    assert list(r) == ["TLS-HANDSHAKE-FAILED"]
    assert r["TLS-HANDSHAKE-FAILED"].severity is Severity.INFO
    assert "WRONG_VERSION_NUMBER" in r["TLS-HANDSHAKE-FAILED"].description
    assert "TLS-HANDSHAKE-FAILED" not in rules(observe())


def test_limits_note_lists_what_cannot_be_determined():
    for phrase in ("preference order", "private key storage", "OCSP stapling", "session", "SSLv2/SSLv3"):
        assert phrase in REMOTE_LIMITS_NOTE
