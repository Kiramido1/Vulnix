from __future__ import annotations

import ipaddress
from datetime import UTC, datetime

import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from vulnix.scanners.tls.certificate import hostname_matches, parse_certificate

NB = datetime(2025, 1, 1, tzinfo=UTC)
NA = datetime(2025, 4, 1, tzinfo=UTC)


def make_cert(*, cn="example.com", dns=("example.com",), ips=(), not_before=NB, not_after=NA, key=None,
              issuer_key=None, issuer_cn=None, hash_alg=None, ca=False) -> bytes:
    key = key or ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]) if issuer_cn else name
    builder = (
        x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
        .serial_number(0x1234ABCD).not_valid_before(not_before).not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    sans = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    cert = builder.sign(issuer_key or key, hash_alg or hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def test_parse_basic_fields():
    info = parse_certificate(make_cert(dns=("example.com", "www.example.com"), ips=("192.0.2.7",)))
    assert info.subject == "CN=example.com"
    assert info.issuer == "CN=example.com"
    assert info.subject_cn == "example.com"
    assert info.san_dns == ("example.com", "www.example.com")
    assert info.san_ips == ("192.0.2.7",)
    assert info.not_before == datetime(2025, 1, 1, tzinfo=UTC)
    assert info.not_after == datetime(2025, 4, 1, tzinfo=UTC)
    assert info.serial == "1234abcd"
    assert info.signature_hash == "sha256"
    assert (info.key_type, info.key_size, info.key_curve) == ("EC", 256, "secp256r1")
    assert info.is_ca is False
    assert info.self_signed is True
    assert info.has_sct is False and info.must_staple is False
    assert len(info.fingerprint_sha256) == 64


def test_ca_issued_certificate_is_not_self_signed():
    ca_key = ec.generate_private_key(ec.SECP256R1())
    info = parse_certificate(make_cert(issuer_key=ca_key, issuer_cn="Test CA"))
    assert info.self_signed is False
    assert info.issuer == "CN=Test CA"


def test_same_name_but_foreign_signature_is_not_self_signed():
    other = ec.generate_private_key(ec.SECP256R1())
    info = parse_certificate(make_cert(issuer_key=other))  # issuer == subject, signed by a different key
    assert info.self_signed is False


def test_rsa_1024_key_and_ca_flag():
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    info = parse_certificate(make_cert(key=key, ca=True))
    assert (info.key_type, info.key_size, info.key_curve) == ("RSA", 1024, None)
    assert info.is_ca is True


def test_sha1_signature_is_reported():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    try:
        der = make_cert(key=key, hash_alg=hashes.SHA1())
    except (UnsupportedAlgorithm, ValueError) as exc:
        pytest.skip(f"cryptography refuses to sign with SHA-1 here: {exc}")
    assert parse_certificate(der).signature_hash == "sha1"


@pytest.mark.parametrize("blob", [b"", b"not a certificate", b"\x30\x82\x01"])
def test_malformed_der_raises_value_error(blob):
    with pytest.raises(ValueError):
        parse_certificate(blob)


def test_truncated_certificate_raises_value_error():
    with pytest.raises(ValueError):
        parse_certificate(make_cert()[:120])


@pytest.mark.parametrize(
    ("dns", "host", "expected"),
    [
        (("example.com",), "example.com", True),
        (("example.com",), "EXAMPLE.com", True),
        (("example.com",), "example.com.", True),
        (("Example.COM",), "example.com", True),
        (("example.com",), "www.example.com", False),
        (("example.com",), "notexample.com", False),
        (("*.example.com",), "a.example.com", True),
        (("*.example.com",), "A.Example.Com.", True),
        (("*.example.com",), "a.b.example.com", False),
        (("*.example.com",), "example.com", False),
        (("*.example.com",), ".example.com", False),
        (("w*.example.com",), "www.example.com", False),
        (("www.*.com",), "www.example.com", False),
        (("*.com",), "example.com", False),
        (("*",), "example", False),
        (("other.test", "*.example.com"), "x.example.com", True),
    ],
)
def test_hostname_matching_dns(dns, host, expected):
    info = parse_certificate(make_cert(cn="unrelated.test", dns=dns))
    assert hostname_matches(info, host) is expected


def test_cn_is_ignored_when_san_exists():
    info = parse_certificate(make_cert(cn="example.com", dns=("other.test",)))
    assert hostname_matches(info, "example.com") is False


def test_cn_is_ignored_when_only_ip_san_exists():
    info = parse_certificate(make_cert(cn="example.com", dns=(), ips=("192.0.2.7",)))
    assert hostname_matches(info, "example.com") is False


def test_cn_only_certificate_falls_back_to_cn():
    info = parse_certificate(make_cert(cn="example.com", dns=()))
    assert info.san_dns == ()
    assert hostname_matches(info, "example.com") is True
    assert hostname_matches(info, "www.example.com") is False


def test_ip_san_exact_match_only():
    info = parse_certificate(make_cert(cn="192.0.2.8", dns=("192.0.2.9", "*.0.2.10"), ips=("192.0.2.7", "2001:db8::1")))
    assert hostname_matches(info, "192.0.2.7") is True
    assert hostname_matches(info, "2001:DB8:0:0:0:0:0:1") is True
    assert hostname_matches(info, "[2001:db8::1]") is True
    assert hostname_matches(info, "192.0.2.70") is False
    assert hostname_matches(info, "192.0.2.9") is False  # a dNSName that looks like an IP never matches an IP
    assert hostname_matches(info, "192.0.2.10") is False  # no wildcards for IP addresses
    assert hostname_matches(info, "192.0.2.8") is False  # CN is not consulted for IP addresses
