"""HTTP client for the intelligence collectors.

Deliberately narrow: HTTPS only, a fixed allowlist of intelligence hosts, no proxy/env trust, bounded
retries with backoff, rate-limit handling, a streaming size cap and a response cache with conditional
requests stored in the ``http_cache`` table. Credential headers (``Authorization``, ``apiKey``) are sent
only to the host they were given for, are never part of the cache key and are never logged or stored.

Limits: only GET and JSON POST; only status 200 is cached; any other final status raises IntelError.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import random
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from vulnix import __version__
from vulnix.core.config import Settings
from vulnix.core.errors import IntelError, NetworkDisabledError, RateLimitedError
from vulnix.intelligence.store import IntelStore
from vulnix.utils.logging import audit

log = logging.getLogger("vulnix.intel.http")

ALLOWED_HOSTS = frozenset(
    {"services.nvd.nist.gov", "api.osv.dev", "api.github.com", "www.cisa.gov", "api.first.org", "gitlab.com",
     "cveawg.mitre.org"}
)
MAX_BYTES = 64 * 1024 * 1024
MAX_RETRIES = 4
MAX_REDIRECTS = 5
MAX_RATE_LIMIT_WAIT = 60.0
_SECRET_HEADERS = frozenset({"authorization", "apikey", "proxy-authorization", "cookie"})
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_RATE_HEADERS = frozenset({
    "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset", "x-ratelimit-used",
    "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset", "ratelimit-policy", "retry-after",
})


@dataclass
class IntelResponse:
    status: int
    body: bytes
    from_cache: bool = False
    not_modified: bool = False
    headers: dict[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        """Decode the body as JSON; a malformed or corrupted payload is an IntelError, never a crash."""
        try:
            return json.loads(self.body)
        except (ValueError, UnicodeDecodeError) as exc:
            origin = "cached response" if self.from_cache or self.not_modified else "response"
            raise IntelError(f"invalid JSON in {origin}") from exc


def check_url(url: str) -> str:
    """Return the host of ``url`` or raise IntelError when it is not an allowlisted HTTPS URL."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https":
        raise IntelError(f"intelligence requests must use https (got {parts.scheme or 'no scheme'}://{host})")
    if host not in ALLOWED_HOSTS or parts.port not in (None, 443) or parts.username or parts.password:
        raise IntelError(f"host not in the intelligence allowlist: {host or '(none)'}")
    return host


def cache_key(method: str, url: str, params: Mapping[str, Any] | None, body: bytes | None) -> str:
    """sha256 over method, URL, sorted params and body. Request headers (and so credentials) are excluded."""
    h = hashlib.sha256()
    h.update(method.upper().encode())
    h.update(b"\n" + url.encode())
    for name, value in sorted((params or {}).items()):
        h.update(f"\n{name}={value}".encode())
    h.update(b"\n\n" + (body or b""))
    return h.hexdigest()


class IntelHttpClient:
    def __init__(
        self,
        store: IntelStore,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.store = store
        self.settings = settings
        self.request_count = 0
        self._transport = transport
        self._sleep = sleep
        self._client: httpx.AsyncClient | None = None
        self.rate_limits: dict[str, dict[str, str]] = {}  # host -> last rate-limit headers seen
        self._min_interval: dict[str, float] = {}
        self._next_allowed: dict[str, float] = {}

    # ------------------------------------------------------------------ public API
    def set_min_interval(self, host: str, seconds: float) -> None:
        """Space requests to ``host`` at least ``seconds`` apart."""
        self._min_interval[host.lower()] = max(0.0, seconds)

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def get(
        self,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        ttl: timedelta | None = None,
        conditional: bool = False,
        max_bytes: int = MAX_BYTES,
        allow_status: tuple[int, ...] = (),
    ) -> IntelResponse:
        """GET ``url``. Statuses in ``allow_status`` (e.g. 404 = "no such record") are returned, not raised."""
        return await self._request("GET", url, params=params, headers=headers, body=None, ttl=ttl,
                                   conditional=conditional, max_bytes=max_bytes, allow_status=allow_status)

    async def post_json(self, url: str, payload: Any, *, ttl: timedelta | None = None) -> IntelResponse:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return await self._request("POST", url, params=None, headers={"Content-Type": "application/json"},
                                   body=body, ttl=ttl, conditional=False, max_bytes=MAX_BYTES)

    def forget(self, url: str, params: Mapping[str, Any] | None = None) -> None:
        """Invalidate the cached GET response for ``url`` (used when a cached body turns out to be corrupt)."""
        key = cache_key("GET", url, params, None)
        if self.store.cache_get(key) is not None:
            self.store.cache_put(key, url, 0, b"", ttl=timedelta(0))

    # ------------------------------------------------------------------ request pipeline
    async def _request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, Any] | None,
        headers: Mapping[str, str] | None,
        body: bytes | None,
        ttl: timedelta | None,
        conditional: bool,
        max_bytes: int,
        allow_status: tuple[int, ...] = (),
    ) -> IntelResponse:
        if self.settings.no_network:
            raise NetworkDisabledError(f"network disabled: not contacting {urlsplit(url).hostname}")
        check_url(url)
        key = cache_key(method, url, params, body)
        cached = self.store.cache_get(key) if (ttl is not None or conditional) else None
        if cached is not None and cached["status"] != 200:
            cached = None  # invalidated entry
        if cached is not None and ttl is not None and cached["fresh"]:
            return IntelResponse(200, bytes(cached["body"]), from_cache=True)

        send_headers = {"User-Agent": f"vulnix/{__version__}", "Accept": "application/json, text/csv, */*"}
        send_headers.update(headers or {})
        if conditional and cached is not None:
            if cached["etag"]:
                send_headers["If-None-Match"] = cached["etag"]
            if cached["last_modified"]:
                send_headers["If-Modified-Since"] = cached["last_modified"]

        status, resp_headers, data = await self._send_with_retries(method, url, params, send_headers, body, max_bytes)
        if status == 304 and cached is not None:
            self.store.cache_touch(key, ttl or timedelta(0))
            return IntelResponse(304, bytes(cached["body"]), not_modified=True, headers=resp_headers)
        if status in allow_status:
            return IntelResponse(status, data, headers=resp_headers)
        if status != 200:
            raise IntelError(f"{urlsplit(url).hostname}: unexpected HTTP status {status}")
        if ttl is not None or conditional:
            self.store.cache_put(key, url, 200, data, ttl=ttl or timedelta(0), etag=resp_headers.get("etag"),
                                 last_modified=resp_headers.get("last-modified"))
        return IntelResponse(200, data, headers=resp_headers)

    async def _send_with_retries(
        self, method: str, url: str, params: Mapping[str, Any] | None, headers: dict[str, str],
        body: bytes | None, max_bytes: int,
    ) -> tuple[int, dict[str, str], bytes]:
        host = urlsplit(url).hostname or ""
        attempt = 0
        while True:
            failure: str
            try:
                status, resp_headers, data = await self._send_following_redirects(
                    method, url, params, headers, body, max_bytes
                )
            except httpx.TransportError as exc:
                failure = f"{host}: network error ({type(exc).__name__})"
                wait = self._backoff(attempt)
            else:
                limited = self._rate_limit_wait(status, resp_headers)
                if limited is not None:
                    wait = limited if limited >= 0 else self._backoff(attempt)
                    if wait > MAX_RATE_LIMIT_WAIT or attempt >= MAX_RETRIES:
                        raise RateLimitedError(host, wait)
                    failure = f"{host}: rate limited"
                elif status >= 500:
                    failure = f"{host}: server error HTTP {status}"
                    wait = self._backoff(attempt)
                else:
                    return status, resp_headers, data
            if attempt >= MAX_RETRIES:
                raise IntelError(f"{failure} after {attempt + 1} attempts")
            attempt += 1
            log.debug("%s; retry %d in %.1fs", failure, attempt, wait)
            await self._sleep(wait)

    async def _send_following_redirects(
        self, method: str, url: str, params: Mapping[str, Any] | None, headers: dict[str, str],
        body: bytes | None, max_bytes: int,
    ) -> tuple[int, dict[str, str], bytes]:
        origin = urlsplit(url).hostname
        for _ in range(MAX_REDIRECTS + 1):
            status, resp_headers, data = await self._send_once(method, url, params, headers, body, max_bytes)
            if status not in _REDIRECTS:
                return status, resp_headers, data
            location = resp_headers.get("location")
            if not location:
                raise IntelError(f"{origin}: redirect without a Location header")
            url, params = urljoin(url, location), None
            target = check_url(url)  # redirects may only lead to allowlisted HTTPS hosts
            if target != origin:
                headers = {k: v for k, v in headers.items() if k.lower() not in _SECRET_HEADERS}
            if status == 303:
                method, body = "GET", None
        raise IntelError(f"{origin}: too many redirects")

    async def _send_once(
        self, method: str, url: str, params: Mapping[str, Any] | None, headers: dict[str, str],
        body: bytes | None, max_bytes: int,
    ) -> tuple[int, dict[str, str], bytes]:
        host = urlsplit(url).hostname or ""
        await self._throttle(host)
        client = self._ensure_client()
        self.request_count += 1
        log.debug("%s https://%s%s", method, host, urlsplit(url).path)  # no query, no headers
        request = client.build_request(method, url, params=dict(params) if params else None, headers=headers,
                                       content=body)
        response = await client.send(request, stream=True)
        try:
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > max_bytes:
                    raise IntelError(f"{host}: response larger than {max_bytes} bytes")
                chunks.append(chunk)
        finally:
            await response.aclose()
        audit("intel_request", method=method, host=host, path=urlsplit(url).path, status=response.status_code)
        limits = {k.lower(): v for k, v in response.headers.items()
                  if k.lower() in _RATE_HEADERS}
        if limits:
            self.rate_limits[host] = limits
        return response.status_code, {k.lower(): v for k, v in response.headers.items()}, b"".join(chunks)

    # ------------------------------------------------------------------ helpers
    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                transport=self._transport, timeout=self.settings.timeout, trust_env=False,
                follow_redirects=False, verify=True,
            )
        return self._client

    async def _throttle(self, host: str) -> None:
        interval = self._min_interval.get(host, 0.0)
        if interval <= 0:
            return
        now = time.monotonic()
        slot = max(now, self._next_allowed.get(host, 0.0))
        self._next_allowed[host] = slot + interval  # reserve before sleeping: safe under concurrency
        if slot > now:
            await self._sleep(slot - now)

    @staticmethod
    def _backoff(attempt: int) -> float:
        return min(30.0, 0.5 * 2**attempt) + random.uniform(0.0, 0.5)

    @staticmethod
    def _rate_limit_wait(status: int, headers: dict[str, str]) -> float | None:
        """Seconds to wait when the response is a rate-limit signal; -1 = limited without a hint; None = not."""
        retry_after = headers.get("retry-after")
        exhausted = headers.get("x-ratelimit-remaining") == "0"
        if status != 429 and not (status == 403 and (retry_after is not None or exhausted)):
            return None
        if retry_after is not None:
            try:
                return max(0.0, float(retry_after))
            except ValueError:
                try:
                    return max(0.0, parsedate_to_datetime(retry_after).timestamp() - time.time())
                except (TypeError, ValueError):
                    pass
        reset = headers.get("x-ratelimit-reset")
        if reset is not None:
            try:
                return max(0.0, float(reset) - time.time())
            except ValueError:
                pass
        return -1.0


__all__ = ["ALLOWED_HOSTS", "IntelHttpClient", "IntelResponse", "cache_key", "check_url"]
