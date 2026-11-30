"""MODULE A - HTTP security headers scanner (live)."""

from __future__ import annotations

from urllib.parse import urlsplit

from vulnix.core.net import HttpResponse
from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.models import Finding
from vulnix.scanners.headers.analyzer import HeaderAnalyzer


def header_lines(resp: HttpResponse) -> list[tuple[str, str]]:
    """Header lines exactly as received (duplicates preserved, values redacted elsewhere when stored)."""
    return [(k.decode("latin-1"), v.decode("latin-1")) for k, v in resp.headers.raw]


@register
class HeadersScanner(Scanner):
    name = "headers"
    title = "HTTP security headers"
    kind = ScanKind.LIVE

    async def run(self, ctx: ScanContext) -> list[Finding]:
        assert ctx.http is not None and ctx.url is not None
        resp = await ctx.http.get(ctx.url, follow_redirects=True)
        ctype = resp.headers.get("content-type", "").lower()
        is_html = "html" in ctype or (not ctype and resp.body.lstrip()[:15].lower().startswith((b"<!doctype", b"<html")))
        analyzer = HeaderAnalyzer(
            resp.url, header_lines(resp), is_https=urlsplit(resp.url).scheme == "https", is_html=is_html
        )
        findings = analyzer.analyze()
        for f in findings:
            for e in f.evidence:
                e.data["status"] = resp.status
                e.data["redirect_chain"] = [h.url for h in resp.history]
        return findings
