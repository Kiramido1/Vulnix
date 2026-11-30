"""MODULE D - TLS scanner (live). Gathers a ``TlsObservation`` and hands it to the pure analyzer.

Safety: the target is validated and DNS-pinned by ``ctx.http.check_target`` before any socket is
opened, and every handshake connects to that pinned address with the host name as SNI.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.models import Finding
from vulnix.scanners.tls.analyzer import REMOTE_LIMITS_NOTE, UNTESTABLE, TlsObservation, analyze_tls
from vulnix.scanners.tls.probe import probe_plain_http, probe_tls


@register
class TlsScanner(Scanner):
    name = "tls"
    title = "TLS configuration"
    kind = ScanKind.LIVE

    async def run(self, ctx: ScanContext) -> list[Finding]:
        assert ctx.http is not None and ctx.url is not None
        scheme, host, port, ip = await ctx.http.check_target(ctx.url)  # raises ScopeError when out of scope
        if scheme != "https":
            return analyze_tls(ctx.url, TlsObservation(host=host, port=port, scheme="http"), datetime.now(UTC))

        timeout = min(ctx.settings.http.timeout, ctx.settings.timeout)
        observation = await asyncio.to_thread(probe_tls, host, ip, port, timeout)
        if observation.leaf is not None or observation.version is not None:
            observation.plain_http = await probe_plain_http(ctx.http, host)

        ctx.inventory.notes.append(REMOTE_LIMITS_NOTE)
        untestable = [f"{v} ({r.detail})" for v, r in observation.protocols.items() if r.status == UNTESTABLE]
        if untestable:
            ctx.inventory.notes.append(
                "TLS: these protocol versions could not be tested from this machine: " + "; ".join(untestable)
            )
        return analyze_tls(ctx.url, observation, datetime.now(UTC))
