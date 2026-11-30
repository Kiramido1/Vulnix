"""MODULE E (external part) - web server misconfiguration scanner (live).

Sends a bounded number of GET/HEAD/OPTIONS requests to the target host only and passes the recorded
responses to the pure analyzers. Active probes (a real TRACE request, open-redirect parameters) are
sent only when ``settings.scope.allow_active`` is set.
"""

from __future__ import annotations

import uuid
from urllib.parse import urlsplit

import httpx

from vulnix.core.errors import ScannerError, VulnixError
from vulnix.core.net import HttpResponse, SafeHttpClient
from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.models import Finding
from vulnix.scanners.webserver import behaviour
from vulnix.scanners.webserver.analyzer import (
    analyze_path,
    detect_default_page,
    detect_directory_listing,
    linked_directories,
)
from vulnix.scanners.webserver.checks import Baseline, checks_for

BUDGET_STANDARD = 52  # main + 2 calibration + error probe + OPTIONS + root + 3 directories + path list
BUDGET_QUICK = 20
MAX_CONSECUTIVE_ERRORS = 4


class _Fetcher:
    """Counts requests against the budget and turns transport errors into ``None``."""

    def __init__(self, http: SafeHttpClient, base: str, budget: int) -> None:
        self.http, self.base, self.budget = http, base, budget
        self.count = 0
        self.consecutive_errors = 0
        self.skipped = 0

    async def fetch(self, method: str, path: str, **kw: object) -> HttpResponse | None:
        url = path if path.startswith(("http://", "https://")) else self.base + path
        if self.count >= self.budget or self.consecutive_errors >= MAX_CONSECUTIVE_ERRORS:
            self.skipped += 1
            return None
        self.count += 1
        try:
            resp = await self.http.request(method, url, **kw)  # type: ignore[arg-type]
        except (httpx.HTTPError, VulnixError, OSError):
            self.consecutive_errors += 1
            return None
        self.consecutive_errors = 0
        return resp


@register
class WebServerScanner(Scanner):
    name = "webserver"
    title = "Web server misconfiguration"
    kind = ScanKind.LIVE

    async def run(self, ctx: ScanContext) -> list[Finding]:
        assert ctx.http is not None and ctx.url is not None
        scheme, host, _port, _ip = await ctx.http.check_target(ctx.url)  # raises ScopeError when out of scope
        quick = ctx.settings.profile == "quick"
        base = f"{scheme}://{urlsplit(ctx.url).netloc}"
        fetcher = _Fetcher(ctx.http, base, BUDGET_QUICK if quick else BUDGET_STANDARD)
        findings: list[Finding] = []

        main = await fetcher.fetch("GET", ctx.url, follow_redirects=True)
        if main is None:
            raise ScannerError(f"could not fetch {ctx.url}")
        findings += behaviour.analyze_redirects(main, ctx.url)
        proxy_findings, technologies = behaviour.analyze_proxy(main)
        findings += proxy_findings
        for tech in technologies:
            ctx.inventory.add_tech(tech)

        # (a) soft-404 calibration with two paths that cannot exist
        missing = [f"/vx-{uuid.uuid4().hex}", f"/vx-{uuid.uuid4().hex}/{uuid.uuid4().hex[:10]}.txt"]
        missing_resps = [r for p in missing if (r := await fetcher.fetch("GET", p)) is not None]
        baseline = Baseline.from_responses(missing_resps)
        if baseline.soft_404:
            ctx.inventory.notes.append(
                "Web server: the target answers 200 for non-existent paths (soft 404); exposed-path results "
                "rely on content validation only and HEAD-only checks were not evaluated."
            )

        # (f) error pages
        error_resps = [(r, "a non-existent path") for r in missing_resps[:1]]
        if (malformed := await fetcher.fetch("GET", "/%ff")) is not None:
            error_resps.append((malformed, "a malformed path ('/%ff')"))
        seen_rules: set[str] = set()
        for resp, trigger in error_resps:
            for finding in behaviour.analyze_error_page(resp, trigger):
                if finding.rule_id not in seen_rules:
                    seen_rules.add(finding.rule_id)
                    findings.append(finding)
        if missing_resps and (inconsistent := behaviour.analyze_server_consistency(main, missing_resps[0])):
            findings.append(inconsistent)

        # (e) methods
        if (options := await fetcher.fetch("OPTIONS", "/")) is not None:
            findings += behaviour.analyze_methods(options)

        # (c) directory listing and (d) default page
        pages = [main]
        welcome = [main]  # pages that can be a server's stock welcome page: the target URL and the site root
        if urlsplit(main.url).path not in ("", "/") and (root := await fetcher.fetch("GET", "/")) is not None:
            pages.append(root)
            welcome.append(root)
        for directory in linked_directories(main.text, main.url, limit=1 if quick else 3):
            if (resp := await fetcher.fetch("GET", directory)) is not None:
                pages.append(resp)
        for page in pages:
            if listing := detect_directory_listing(page):
                findings.append(listing)
        if default := next((f for page in welcome if (f := detect_default_page(page))), None):
            findings.append(default)

        # (b) sensitive paths
        for check in checks_for(host, quick=quick):
            resp = await fetcher.fetch(check.method, check.path)
            if resp is not None and (finding := analyze_path(check, resp, baseline)):
                findings.append(finding)

        if fetcher.consecutive_errors >= MAX_CONSECUTIVE_ERRORS:
            ctx.inventory.notes.append("Web server: the target stopped answering; remaining path checks were skipped.")
        elif fetcher.skipped:
            ctx.inventory.notes.append(
                f"Web server: request budget ({fetcher.budget}) reached; {fetcher.skipped} check(s) were skipped."
            )

        if ctx.settings.scope.allow_active:
            findings += await self._active(ctx.http, base)
        return findings

    async def _active(self, http: SafeHttpClient, base: str) -> list[Finding]:
        """Opt-in probes: one TRACE request and one GET per common redirect parameter."""
        findings: list[Finding] = []
        marker = f"vulnix-{uuid.uuid4().hex}"
        try:
            trace = await http.request("TRACE", base + "/", headers={"X-Vulnix-Trace": marker})
            if finding := behaviour.analyze_trace(trace, marker):
                findings.append(finding)
        except (httpx.HTTPError, VulnixError, OSError):
            pass
        for param in behaviour.OPEN_REDIRECT_PARAMS:
            try:
                resp = await http.get(f"{base}/?{param}=https://{behaviour.OPEN_REDIRECT_PROBE_HOST}/")
            except (httpx.HTTPError, VulnixError, OSError):
                continue
            if finding := behaviour.analyze_open_redirect(resp, param):
                findings.append(finding)
                break
        return findings
