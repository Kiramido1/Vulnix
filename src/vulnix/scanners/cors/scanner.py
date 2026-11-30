"""MODULE C - CORS scanner (live): baseline GET plus safe GET/OPTIONS probes with crafted Origin headers.

The probe origins are only header values; no request is ever sent to them.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

import httpx

from vulnix.core.errors import VulnixError
from vulnix.core.net import HttpResponse
from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.models import Finding
from vulnix.scanners.cookies.classify import CookieKind, classify
from vulnix.scanners.cookies.parser import parse_set_cookie
from vulnix.scanners.cors import analyzer as a

PROBE_ORIGIN = "https://vulnix-probe.example"
PREFLIGHT_HEADERS = {
    "Access-Control-Request-Method": "PUT",
    "Access-Control-Request-Headers": "X-Vulnix-Probe, Authorization",
}


def build_probe_requests(url: str) -> list[tuple[str, str, dict[str, str]]]:
    """(kind, method, request headers) for every probe against ``url``."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    netloc = parts.netloc.lower()
    requests: list[tuple[str, str, dict[str, str]]] = [
        (a.ARBITRARY, "GET", {"Origin": PROBE_ORIGIN}),
        (a.NULL, "GET", {"Origin": "null"}),
        (a.SAME_ORIGIN, "GET", {"Origin": f"{parts.scheme}://{netloc}"}),
    ]
    if parts.scheme == "https":
        requests.append((a.HTTP_DOWNGRADE, "GET", {"Origin": f"http://{host}"}))
    if not _is_ip(host) and "." in host:  # look-alike and subdomain origins are meaningless for IPs/bare names
        requests += [
            (a.PREFIX, "GET", {"Origin": f"https://{host}.vulnix-probe.example"}),
            (a.SUFFIX, "GET", {"Origin": f"https://vulnix-probe-{host}"}),
            (a.SUBDOMAIN, "GET", {"Origin": f"https://sub.{host}"}),
        ]
    requests.append((a.PREFLIGHT, "OPTIONS", {"Origin": PROBE_ORIGIN, **PREFLIGHT_HEADERS}))
    return requests


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _looks_sensitive(resp: HttpResponse) -> bool:
    if resp.status in (401, 403) or "www-authenticate" in resp.headers:
        return True
    cookies = (parse_set_cookie(line) for line in resp.header_values("set-cookie"))
    return any(c is not None and classify(c.name) is CookieKind.SESSION for c in cookies)


def to_probe(kind: str, resp: HttpResponse, request_headers: dict[str, str], *, sensitive: bool = False) -> a.Probe:
    h = resp.headers
    extra = {k: v for k, v in request_headers.items() if k != "Origin"}
    return a.Probe(
        kind=kind, origin=request_headers.get("Origin"), method=resp.method, status=resp.status,
        acao=tuple(resp.header_values("access-control-allow-origin")),
        acac=h.get("access-control-allow-credentials"), acam=h.get("access-control-allow-methods"),
        acah=h.get("access-control-allow-headers"), vary=h.get("vary"), acma=h.get("access-control-max-age"),
        sensitive=sensitive, request_headers=extra,
    )


@register
class CorsScanner(Scanner):
    name = "cors"
    title = "CORS policy"
    kind = ScanKind.LIVE

    async def run(self, ctx: ScanContext) -> list[Finding]:
        assert ctx.http is not None and ctx.url is not None
        baseline = await ctx.http.get(ctx.url, follow_redirects=True)
        url = baseline.url  # probe the URL that actually answered
        probes = [to_probe(a.BASELINE, baseline, {}, sensitive=_looks_sensitive(baseline))]
        for kind, method, headers in build_probe_requests(url):
            try:
                resp = await ctx.http.request(method, url, headers=headers)
            except (httpx.HTTPError, VulnixError) as exc:
                ctx.inventory.notes.append(f"cors: {kind} probe against {url} failed ({type(exc).__name__})")
                continue
            probes.append(to_probe(kind, resp, headers))
        if not any(p.has_cors for p in probes):
            ctx.inventory.notes.append(
                f"cors: {url} sent no Access-Control-* headers for any of {len(probes)} probes; CORS is not "
                "enabled on this URL (other paths, e.g. API endpoints, were not probed)"
            )
        return a.analyze_cors(url, probes)
