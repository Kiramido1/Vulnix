"""Real TLS probe against an in-process server on 127.0.0.1 (no external network)."""

from __future__ import annotations

import asyncio
import ipaddress
import ssl
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from vulnix.core.errors import ScopeError
from vulnix.core.scanner import ScanContext
from vulnix.scanners.tls.scanner import TlsScanner


def _write_cert(tmp_path: Path, *, cn: str, dns: tuple[str, ...] = (), ips: tuple[str, ...] = ()) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC)
    sans = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    return cert_file, key_file


async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        await asyncio.wait_for(reader.read(1024), timeout=0.5)
    except (TimeoutError, OSError):
        pass
    writer.close()


async def _serve(cert_file: Path, key_file: Path, *, legacy: bool = False) -> asyncio.Server:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    if legacy:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1
        context.set_ciphers("ALL:@SECLEVEL=0")
    else:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    return await asyncio.start_server(_handle, "127.0.0.1", 0, ssl=context)


def _refuse_http(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("plain HTTP port closed", request=request)


async def _scan(make_http, settings, port: int, **scope):
    http = make_http(_refuse_http, hosts=("127.0.0.1",), **scope)
    ctx = ScanContext(settings=settings, url=f"https://127.0.0.1:{port}/", http=http)
    try:
        findings = await TlsScanner().run(ctx)
    finally:
        await http.aclose()
    return {f.rule_id: f for f in findings}, ctx


async def test_self_signed_wrong_host_and_protocol_support(tmp_path, make_http, settings):
    server = await _serve(*_write_cert(tmp_path, cn="wrong.test", dns=("wrong.test",)))
    port = server.sockets[0].getsockname()[1]
    async with server:
        rules, ctx = await _scan(make_http, settings, port, allow_private=True)

    assert "TLS-CERT-SELF-SIGNED" in rules
    assert "TLS-CERT-HOSTNAME-MISMATCH" in rules
    assert "TLS-CERT-CHAIN-UNTRUSTED" not in rules
    assert "TLS-HANDSHAKE-FAILED" not in rules
    assert "TLS-NO-TLS13" not in rules and "TLS-NO-TLS12-OR-HIGHER" not in rules
    data = rules["TLS-CERT-SELF-SIGNED"].evidence[0].data
    assert data["protocols"]["TLSv1.2"]["status"] == "supported"
    assert data["protocols"]["TLSv1.3"]["status"] == "supported"
    assert data["protocols"]["TLSv1.0"]["status"] in ("not_supported", "untestable")
    assert "TLS-PROTOCOL-TLS10" not in rules and "TLS-PROTOCOL-TLS11" not in rules
    assert data["certificate"]["subject"] == "CN=wrong.test"
    assert data["certificate"]["san_dns"] == ["wrong.test"]
    assert data["verified_against_local_ca_store"] is False
    assert data["plain_http"]["outcome"] == "closed"
    assert any("Not determinable remotely" in note for note in ctx.inventory.notes)


async def test_matching_ip_san_has_no_hostname_finding(tmp_path, make_http, settings):
    server = await _serve(*_write_cert(tmp_path, cn="local", ips=("127.0.0.1",)))
    port = server.sockets[0].getsockname()[1]
    async with server:
        rules, _ = await _scan(make_http, settings, port, allow_private=True)
    assert "TLS-CERT-HOSTNAME-MISMATCH" not in rules
    assert "TLS-CERT-SELF-SIGNED" in rules


async def test_legacy_server_tls10_detected_when_locally_testable(tmp_path, make_http, settings):
    server = await _serve(*_write_cert(tmp_path, cn="local", ips=("127.0.0.1",)), legacy=True)
    port = server.sockets[0].getsockname()[1]
    async with server:
        rules, _ = await _scan(make_http, settings, port, allow_private=True)
    status = rules["TLS-CERT-SELF-SIGNED"].evidence[0].data["protocols"]["TLSv1.0"]["status"]
    if status == "untestable":
        pytest.skip("local OpenSSL build cannot offer TLS 1.0")
    assert status == "supported"
    assert "TLS-PROTOCOL-TLS10" in rules


async def test_non_tls_port_reports_handshake_failed(make_http, settings):
    async def plain(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        writer.close()

    server = await asyncio.start_server(plain, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        rules, _ = await _scan(make_http, settings, port, allow_private=True)
    assert list(rules) == ["TLS-HANDSHAKE-FAILED"]


async def test_private_target_refused_without_allow_private(tmp_path, make_http, settings):
    server = await _serve(*_write_cert(tmp_path, cn="local", ips=("127.0.0.1",)))
    port = server.sockets[0].getsockname()[1]
    async with server:
        with pytest.raises(ScopeError):
            await _scan(make_http, settings, port, allow_private=False)


async def test_out_of_scope_host_refused(make_http, settings):
    http = make_http(_refuse_http, hosts=("example.com",))
    ctx = ScanContext(settings=settings, url="https://other.test/", http=http)
    with pytest.raises(ScopeError):
        await TlsScanner().run(ctx)
    await http.aclose()
