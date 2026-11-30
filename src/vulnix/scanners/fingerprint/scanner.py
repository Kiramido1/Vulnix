"""Live technology fingerprint scanner: one GET (redirects followed), inventory entries only."""

from __future__ import annotations

from vulnix.core.net import HttpResponse
from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.models import Finding
from vulnix.scanners.cookies.parser import parse_set_cookie
from vulnix.scanners.fingerprint.analyzer import fingerprint


def _header_lines(resp: HttpResponse) -> list[tuple[str, str]]:
    return [(k.decode("latin-1"), v.decode("latin-1")) for k, v in resp.headers.raw]


def _cookie_names(resp: HttpResponse) -> list[str]:
    cookies = (parse_set_cookie(line) for line in resp.header_values("set-cookie"))
    return [c.name for c in cookies if c is not None]


@register
class FingerprintScanner(Scanner):
    name = "fingerprint"
    title = "Technology fingerprint"
    kind = ScanKind.LIVE
    stage = 0  # other live modules read the inventory

    async def run(self, ctx: ScanContext) -> list[Finding]:
        assert ctx.http is not None and ctx.url is not None
        final = await ctx.http.get(ctx.url, follow_redirects=True)
        found = 0
        for resp in [*final.history, final]:
            body = resp.text if resp is final else ""  # redirect bodies carry no application markup
            for tech in fingerprint(_header_lines(resp), body, _cookie_names(resp)):
                for evidence in tech.evidence:
                    evidence.detail = f"{evidence.detail} (from {resp.url})"
                ctx.inventory.add_tech(tech)
                found += 1
        if not found:
            ctx.inventory.notes.append(
                f"fingerprint: {final.url} announced no recognisable technology (headers, cookies and HTML markers "
                "only; nothing is inferred from behaviour)"
            )
        return []
