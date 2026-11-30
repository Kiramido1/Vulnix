"""TLS probing with the standard library only (``ssl`` + sockets). No openssl subprocess.

``probe_tls`` is blocking and must be given an address that was already validated and pinned by
``SafeHttpClient.check_target``; it never resolves a name itself. It performs a handful of handshakes:
one verified against this machine's CA store, one unverified to read the presented certificate, and
one per protocol version (TLS 1.0 - 1.3) restricted to exactly that version.

Limits: SSLv2/SSLv3 cannot be offered by modern OpenSSL and are not probed. A version the local
OpenSSL build refuses to offer is reported as "untestable", never guessed. No cipher enumeration.
"""

from __future__ import annotations

import socket
import ssl
import warnings
from urllib.parse import urlsplit

import httpx

from vulnix.core.errors import VulnixError
from vulnix.core.net import SafeHttpClient, normalize_host
from vulnix.scanners.tls.analyzer import (
    NOT_SUPPORTED,
    SUPPORTED,
    UNTESTABLE,
    PlainHttp,
    ProtocolResult,
    TlsObservation,
)
from vulnix.scanners.tls.certificate import parse_certificate

_ALPN = ["h2", "http/1.1"]
_VERSIONS: list[tuple[str, ssl.TLSVersion, bool]] = [
    ("TLSv1.0", ssl.TLSVersion.TLSv1, True),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1, True),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2, False),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3, False),
]
# SSLError reasons raised before/without a server verdict: the local library had nothing to offer.
_LOCAL_REASONS = {
    "NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE", "NO_CIPHER_MATCH", "NO_SUITABLE_SIGNATURE_ALGORITHM",
    "NO_SUITABLE_KEY_SHARE", "LIBRARY_HAS_NO_CIPHERS", "UNSUPPORTED_SSL_VERSION", "CA_MD_TOO_WEAK",
    "EE_KEY_TOO_SMALL", "CA_KEY_TOO_SMALL", "DH_KEY_TOO_SMALL",
}


def _handshake(context: ssl.SSLContext, ip: str, port: int, host: str, timeout: float) -> ssl.SSLSocket:
    sock = socket.create_connection((ip, port), timeout=timeout)
    try:
        return context.wrap_socket(sock, server_hostname=host)
    except BaseException:
        sock.close()
        raise


def _unverified_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _error_text(exc: BaseException) -> str:
    reason = getattr(exc, "reason", None)
    return f"{type(exc).__name__}: {reason or exc}"


def _verified_handshake(obs: TlsObservation, ip: str, timeout: float) -> None:
    context = ssl.create_default_context()
    context.set_alpn_protocols(_ALPN)
    try:
        with _handshake(context, ip, obs.port, obs.host, timeout) as tls:
            obs.verified = True
            obs.version, obs.alpn = tls.version(), tls.selected_alpn_protocol()
            cipher = tls.cipher()
            obs.cipher = cipher[0] if cipher else None
    except ssl.SSLCertVerificationError as exc:
        obs.verified = False
        obs.verify_code, obs.verify_message = exc.verify_code, exc.verify_message
    except (ssl.SSLError, OSError):
        obs.verified = None  # not a certificate verdict; the unverified handshake reports the error


def _unverified_handshake(obs: TlsObservation, ip: str, timeout: float) -> None:
    context = _unverified_context()
    context.set_alpn_protocols(_ALPN)
    try:
        with _handshake(context, ip, obs.port, obs.host, timeout) as tls:
            der = tls.getpeercert(binary_form=True)
            if obs.version is None:
                obs.version, obs.alpn = tls.version(), tls.selected_alpn_protocol()
                cipher = tls.cipher()
                obs.cipher = cipher[0] if cipher else None
            get_chain = getattr(tls, "get_unverified_chain", None)  # Python 3.13+
            if callable(get_chain):
                try:
                    obs.chain_length = len(get_chain() or [])
                except (ssl.SSLError, ValueError):
                    obs.chain_length = None
    except (ssl.SSLError, OSError) as exc:
        obs.handshake_error = _error_text(exc)
        return
    if der:
        try:
            obs.leaf = parse_certificate(der)
        except ValueError as exc:
            obs.handshake_error = str(exc)


def _probe_version(
    version: ssl.TLSVersion, legacy: bool, ip: str, port: int, host: str, timeout: float
) -> ProtocolResult:
    try:
        context = _unverified_context()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # TLS 1.0/1.1 are requested on purpose
            context.minimum_version = version
            context.maximum_version = version
        if legacy:
            context.set_ciphers("ALL:@SECLEVEL=0")  # otherwise the local library will not offer TLS < 1.2
    except (ValueError, ssl.SSLError) as exc:
        return ProtocolResult(UNTESTABLE, detail=f"local OpenSSL cannot be configured for this version ({_error_text(exc)})")
    try:
        with _handshake(context, ip, port, host, timeout) as tls:
            cipher = tls.cipher()
            return ProtocolResult(SUPPORTED, cipher=cipher[0] if cipher else None, detail=tls.version() or "")
    except ssl.SSLError as exc:
        reason = exc.reason or ""
        if reason in _LOCAL_REASONS:
            return ProtocolResult(UNTESTABLE, detail=f"local OpenSSL did not offer this version ({reason})")
        if isinstance(exc, ssl.SSLEOFError | ssl.SSLZeroReturnError):
            return ProtocolResult(NOT_SUPPORTED, detail="server closed the connection during the handshake")
        return ProtocolResult(NOT_SUPPORTED, detail=f"handshake rejected ({reason or type(exc).__name__})")
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return ProtocolResult(NOT_SUPPORTED, detail="server reset the connection during the handshake")
    except OSError as exc:  # timeout, refused: says nothing about the protocol version
        return ProtocolResult(UNTESTABLE, detail=f"network error ({type(exc).__name__})")


def probe_tls(host: str, ip: str, port: int, timeout: float) -> TlsObservation:
    """Probe ``ip:port`` (already scope-checked) presenting ``host`` as SNI. Blocking; never raises."""
    obs = TlsObservation(host=host, port=port)
    _verified_handshake(obs, ip, timeout)
    _unverified_handshake(obs, ip, timeout)
    if obs.leaf is None and obs.version is None:
        return obs  # nothing answered TLS: per-version probing would only repeat the failure
    for label, version, legacy in _VERSIONS:
        obs.protocols[label] = _probe_version(version, legacy, ip, port, host, timeout)
    return obs


async def probe_plain_http(http: SafeHttpClient, host: str) -> PlainHttp:
    """GET http://<host>/ without following redirects and classify the answer."""
    try:
        resp = await http.get(f"http://{host}/")
    except VulnixError:
        return PlainHttp("not_tested")
    except (httpx.HTTPError, OSError):
        return PlainHttp("closed")
    if resp.status in (301, 302, 303, 307, 308):
        location = resp.headers.get("location", "")
        parts = urlsplit(location)
        if not parts.scheme and not parts.netloc:
            return PlainHttp("redirect_http", resp.status, location)  # relative: stays on plain HTTP
        same_host = normalize_host(parts.hostname or "") == normalize_host(host)
        if not same_host:
            return PlainHttp("redirect_other_host", resp.status, location)
        return PlainHttp("redirect_https" if parts.scheme == "https" else "redirect_http", resp.status, location)
    if resp.status < 400:
        return PlainHttp("serves_content", resp.status)
    return PlainHttp("closed", resp.status)
