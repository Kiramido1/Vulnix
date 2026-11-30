"""MODULE B - cookie security scanner (live): one GET, every Set-Cookie in the redirect chain."""

from __future__ import annotations

from urllib.parse import urlsplit

from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.models import Finding
from vulnix.scanners.cookies.analyzer import analyze_cookies


@register
class CookiesScanner(Scanner):
    name = "cookies"
    title = "Cookie security"
    kind = ScanKind.LIVE

    async def run(self, ctx: ScanContext) -> list[Finding]:
        assert ctx.http is not None and ctx.url is not None
        final = await ctx.http.get(ctx.url, follow_redirects=True)
        chain = [*final.history, final]
        findings: list[Finding] = []
        seen: set[tuple[str, str, str]] = set()
        total = 0
        for resp in chain:
            lines = resp.header_values("set-cookie")
            total += len(lines)
            parts = urlsplit(resp.url)
            for finding in analyze_cookies(resp.url, lines, is_https=parts.scheme == "https"):
                cookie_name = str(finding.evidence[0].data["name"])
                key = (finding.rule_id, cookie_name, parts.netloc.lower())
                if key in seen:  # the same cookie re-sent on a later hop of the same host
                    continue
                seen.add(key)
                for evidence in finding.evidence:
                    evidence.data["status"] = resp.status
                    evidence.data["redirect_chain"] = [r.url for r in chain]
                findings.append(finding)
        if total == 0:
            ctx.inventory.notes.append(
                f"cookies: {final.url} set no cookies on the fetched response(s); cookies set after login, on "
                "other paths or by JavaScript were not assessed"
            )
        return findings
