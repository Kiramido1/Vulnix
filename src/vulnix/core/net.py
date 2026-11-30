"""Scope-enforcing HTTP client for live assessments.

Safety controls implemented here (and nowhere else, so they cannot be bypassed by a scanner):

* explicit host allowlist - every request and every redirect hop must be in scope
* private / loopback / link-local / reserved address blocking unless explicitly allowed
* DNS pinning - the name is resolved once, every address is validated, and the connection
  is made to the validated IP (Host header + SNI carry the name), closing the DNS-rebinding
  window between check and connect
* safe methods only (GET/HEAD/OPTIONS) unless active checks are opted in
* manual, bounded redirect handling; response size cap; per-host rate limit; timeouts
"""

from __future__ import annotations

import asyncio
import fnmatch
import ipaddress
import socket
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Self
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from vulnix.core.config import Settings
from vulnix.core.errors import NetworkDisabledError, ScopeError
from vulnix.utils.logging import audit, get_logger

log = get_logger("net")

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
Resolver = Callable[[str, int], Awaitable[list[str]]]


@dataclass
class HttpResponse:
    url: str
    method: str
    status: int
    headers: httpx.Headers
    body: bytes
    truncated: bool = False
    http_version: str = ""
    resolved_ip: str = ""
    elapsed: float = 0.0
    history: list[HttpResponse] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def header_values(self, name: str) -> list[str]:
        """All values of a header, one entry per header line (never comma-joined)."""
        return self.headers.get_list(name)


def is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def normalize_host(host: str) -> str:
    return host.strip().rstrip(".").lower()


def host_in_scope(host: str, allowed: list[str]) -> bool:
    host = normalize_host(host)
    for pattern in allowed:
        pattern = normalize_host(pattern)
        if pattern == host:
            return True
        if pattern.startswith("*.") and fnmatch.fnmatchcase(host, pattern):
            return True
    return False


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeError(f"cannot resolve host '{host}': {exc}") from exc
    return list(dict.fromkeys(info[4][0] for info in infos))


class _RateLimiter:
    def __init__(self, per_sec: float) -> None:
        self._interval = 1.0 / per_sec if per_sec > 0 else 0.0
        self._next: dict[str, float] = {}
        self._lock = asyncio.Lock()

    async def wait(self, host: str) -> None:
        if not self._interval:
            return
        async with self._lock:
            now = time.monotonic()
            at = max(now, self._next.get(host, now))
            self._next[host] = at + self._interval
        if at > now:
            await asyncio.sleep(at - now)


class SafeHttpClient:
    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
    ) -> None:
        self.settings = settings
        self._resolver = resolver or system_resolver
        self._limiter = _RateLimiter(settings.http.rate_limit_per_sec)
        self._sem = asyncio.Semaphore(max(1, settings.concurrency))
        self._client = httpx.AsyncClient(
            transport=transport,
            verify=settings.http.verify_tls,
            timeout=settings.http.timeout,
            follow_redirects=False,
            trust_env=False,  # never route assessment traffic through ambient proxies
            headers={"User-Agent": settings.http.user_agent},
        )
        self.request_count = 0

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    # -- scope ---------------------------------------------------------------------------------
    async def check_target(self, url: str) -> tuple[str, str, int, str]:
        """Validate ``url`` against scope. Returns (scheme, host, port, pinned_ip)."""
        if self.settings.no_network:
            raise NetworkDisabledError("network access is disabled (--no-network)")
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise ScopeError(f"unsupported URL scheme: {parts.scheme or '(none)'}")
        if parts.username or parts.password:
            raise ScopeError("URLs with embedded credentials are not accepted")
        host = normalize_host(parts.hostname or "")
        if not host:
            raise ScopeError(f"URL has no host: {url}")
        scope = self.settings.scope
        if not host_in_scope(host, scope.allowed_hosts):
            raise ScopeError(f"host '{host}' is not in the authorized scope (use --allow-host to add it)")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            ipaddress.ip_address(host)
            ips = [host]
        except ValueError:
            ips = await self._resolver(host, port)
        if not ips:
            raise ScopeError(f"host '{host}' did not resolve to any address")
        if not scope.allow_private:
            blocked = [ip for ip in ips if not is_public_ip(ip)]
            if blocked:  # a single non-public record fails the whole name (rebinding / split-horizon defence)
                raise ScopeError(
                    f"host '{host}' resolves to non-public address {blocked[0]}; "
                    "private-network targets require --allow-private"
                )
        return parts.scheme, host, port, ips[0]

    # -- requests ------------------------------------------------------------------------------
    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = False,
        content: bytes | None = None,
    ) -> HttpResponse:
        method = method.upper()
        if method not in SAFE_METHODS and not self.settings.scope.allow_active:
            raise ScopeError(f"HTTP method {method} is an active check and requires --allow-active")
        history: list[HttpResponse] = []
        current = url
        for _ in range(self.settings.http.max_redirects + 1):
            resp = await self._send(method, current, headers or {}, content)
            if not follow_redirects or resp.status not in (301, 302, 303, 307, 308):
                resp.history = history
                return resp
            location = resp.headers.get("location")
            if not location:
                resp.history = history
                return resp
            history.append(resp)
            nxt = urljoin(current, location)
            try:
                await self.check_target(nxt)
            except ScopeError as exc:
                # Out-of-scope redirect: report where it pointed, but never follow it.
                log.info("redirect not followed: %s", exc)
                resp.history = history[:-1]
                return resp
            if resp.status == 303:
                method, content = "GET", None
            current = nxt
        raise ScopeError(f"too many redirects (>{self.settings.http.max_redirects}) starting at {url}")

    async def get(self, url: str, **kw: object) -> HttpResponse:
        return await self.request("GET", url, **kw)  # type: ignore[arg-type]

    async def _send(self, method: str, url: str, headers: dict[str, str], content: bytes | None) -> HttpResponse:
        scheme, host, port, ip = await self.check_target(url)
        parts = urlsplit(url)
        ip_literal = f"[{ip}]" if ":" in ip else ip
        default_port = 443 if scheme == "https" else 80
        netloc_ip = ip_literal if port == default_port else f"{ip_literal}:{port}"
        pinned_url = urlunsplit((scheme, netloc_ip, parts.path or "/", parts.query, ""))
        host_header = host if port == default_port else f"{host}:{port}"
        send_headers = {**headers, "Host": host_header}
        extensions = {"sni_hostname": host} if scheme == "https" else {}
        await self._limiter.wait(host)
        async with self._sem:
            started = time.monotonic()
            req = self._client.build_request(method, pinned_url, headers=send_headers, content=content, extensions=extensions)
            raw = await self._client.send(req, stream=True)
            try:
                limit = self.settings.http.max_response_bytes
                chunks: list[bytes] = []
                size = 0
                truncated = False
                async for chunk in raw.aiter_bytes():
                    size += len(chunk)
                    if size > limit:
                        chunks.append(chunk[: len(chunk) - (size - limit)])
                        truncated = True
                        break
                    chunks.append(chunk)
            finally:
                await raw.aclose()
        self.request_count += 1
        audit("http_request", method=method, url=url, status=raw.status_code, ip=ip)
        return HttpResponse(
            url=url,
            method=method,
            status=raw.status_code,
            headers=raw.headers,
            body=b"".join(chunks),
            truncated=truncated,
            http_version=raw.http_version,
            resolved_ip=ip,
            elapsed=time.monotonic() - started,
        )
