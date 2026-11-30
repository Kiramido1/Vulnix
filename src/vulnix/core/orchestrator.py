"""Scan orchestration: run scanners in isolation, normalize, deduplicate, score and persist."""

from __future__ import annotations

import asyncio
import ipaddress
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from vulnix.core.errors import VulnixError
from vulnix.core.net import is_public_ip
from vulnix.core.scanner import ScanContext, Scanner, all_scanners
from vulnix.database.session import utcnow
from vulnix.models import Dependency, Finding, Severity, Technology
from vulnix.risk.scoring import score_finding
from vulnix.utils.logging import audit, get_logger

log = get_logger("orchestrator")


class ModuleResult(BaseModel):
    name: str
    title: str = ""
    status: str  # ok | skipped | failed
    duration: float = 0.0
    findings: int = 0
    reason: str | None = None  # why it was skipped / the failure message


class ScanReport(BaseModel):
    run_id: int | None = None
    command: str
    target: str
    profile: str
    status: str = "completed"  # completed | partial | failed
    started_at: datetime
    finished_at: datetime | None = None
    settings: dict[str, Any] = Field(default_factory=dict)
    modules: list[ModuleResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    technologies: list[Technology] = Field(default_factory=list)
    dependencies: list[Dependency] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    @property
    def summary(self) -> dict[str, Any]:
        counts = {s.value: 0 for s in reversed(list(Severity))}
        for f in self.findings:
            counts[f.severity.value] += 1
        return {
            "total": len(self.findings),
            "by_severity": counts,
            "by_category": _count(f.category.value for f in self.findings),
            "by_status": _count(f.status.value for f in self.findings),
            "known_exploited": sum(1 for f in self.findings if f.intel and f.intel.known_exploited),
            "public_exploit": sum(1 for f in self.findings if f.intel and f.intel.public_exploits),
            "modules_ok": sum(1 for m in self.modules if m.status == "ok"),
            "modules_failed": sum(1 for m in self.modules if m.status == "failed"),
            "modules_skipped": sum(1 for m in self.modules if m.status == "skipped"),
        }

    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), key=lambda s: s.rank, default=None)


def _count(values: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return dict(sorted(out.items()))


ProgressFn = Callable[[str, str, ModuleResult | None], None]  # (event, module_name, result)


def _internet_facing(ctx: ScanContext) -> bool | None:
    if not ctx.url:
        return None
    host = urlsplit(ctx.url).hostname or ""
    try:
        ipaddress.ip_address(host)
        return is_public_ip(host)
    except ValueError:
        return not ctx.settings.scope.allow_private


async def _run_one(scanner: Scanner, ctx: ScanContext, timeout: float) -> tuple[ModuleResult, list[Finding]]:
    started = time.monotonic()
    try:
        findings = await asyncio.wait_for(scanner.run(ctx), timeout=timeout)
        for f in findings:
            f.scanner = scanner.name
        res = ModuleResult(name=scanner.name, title=scanner.title, status="ok", findings=len(findings))
    except TimeoutError:
        findings = []
        res = ModuleResult(name=scanner.name, title=scanner.title, status="failed", reason=f"timed out after {timeout:.0f}s")
    except VulnixError as exc:
        findings = []
        res = ModuleResult(name=scanner.name, title=scanner.title, status="failed", reason=str(exc))
    except Exception as exc:  # isolation boundary: one broken module must not abort the assessment
        log.exception("scanner %s crashed", scanner.name)
        findings = []
        res = ModuleResult(name=scanner.name, title=scanner.title, status="failed", reason=f"{type(exc).__name__}: {exc}")
    res.duration = round(time.monotonic() - started, 3)
    return res, findings


async def run_scan(
    ctx: ScanContext,
    scanner_names: list[str],
    *,
    command: str,
    target: str,
    progress: ProgressFn | None = None,
    module_timeout: float = 600.0,
) -> ScanReport:
    """Run the named scanners against ``ctx`` and return a normalized report."""
    registry = all_scanners()
    report = ScanReport(
        command=command, target=target, profile=ctx.settings.profile, started_at=utcnow(),
        settings={
            "profile": ctx.settings.profile, "concurrency": ctx.settings.concurrency,
            "no_network": ctx.settings.no_network, "min_severity": ctx.settings.min_severity,
            "excludes": ctx.settings.excludes, "allow_private": ctx.settings.scope.allow_private,
            "allow_active": ctx.settings.scope.allow_active, "allowed_hosts": ctx.settings.scope.allowed_hosts,
            "modules_requested": scanner_names,
        },
    )
    audit("scan_start", command=command, target=target, modules=scanner_names)
    scanners: list[Scanner] = []
    for name in scanner_names:
        cls = registry.get(name)
        if cls is None:
            report.modules.append(ModuleResult(name=name, status="skipped", reason="module not available in this build"))
            continue
        scanner = cls()
        if not scanner.applicable(ctx):
            res = ModuleResult(name=name, title=scanner.title, status="skipped", reason=f"no {scanner.kind.value} target provided")
            report.modules.append(res)
            if progress:
                progress("done", name, res)
            continue
        scanners.append(scanner)

    collected: list[Finding] = []
    for stage in sorted({s.stage for s in scanners}):
        batch = [s for s in scanners if s.stage == stage]
        for s in batch:
            if progress:
                progress("start", s.name, None)

        async def _go(s: Scanner) -> tuple[ModuleResult, list[Finding]]:
            out = await _run_one(s, ctx, module_timeout)
            if progress:
                progress("done", s.name, out[0])
            return out

        for res, findings in await asyncio.gather(*(_go(s) for s in batch)):
            report.modules.append(res)
            collected.extend(findings)

    report.findings = finalize_findings(collected, ctx)
    report.technologies = ctx.inventory.technologies
    report.dependencies = ctx.inventory.dependencies
    report.notes = list(dict.fromkeys(ctx.inventory.notes))
    report.finished_at = utcnow()
    ran = [m for m in report.modules if m.status != "skipped"]
    if ran and all(m.status == "failed" for m in ran):
        report.status = "failed"
    elif any(m.status == "failed" for m in ran):
        report.status = "partial"
    audit("scan_end", command=command, target=target, status=report.status, findings=len(report.findings))
    return report


def finalize_findings(findings: list[Finding], ctx: ScanContext) -> list[Finding]:
    """Drop disabled rules, deduplicate, score, filter by severity, order and assign ids."""
    disabled = set(ctx.settings.disabled_rules)
    unique: dict[str, Finding] = {}
    for f in findings:
        if f.rule_id in disabled:
            continue
        key = f.fingerprint
        if key in unique:
            kept = unique[key]
            seen = {(e.file, e.line, e.description) for e in kept.evidence}
            kept.evidence.extend(e for e in f.evidence if (e.file, e.line, e.description) not in seen)
            kept.references = list(dict.fromkeys(kept.references + f.references))
            continue
        unique[key] = f
    internet = _internet_facing(ctx)
    for f in unique.values():
        f.risk = score_finding(f, internet_facing=internet, business_criticality=ctx.settings.business_criticality)
    floor = Severity(ctx.settings.min_severity.upper()).rank
    kept_list = [f for f in unique.values() if f.severity.rank >= floor]
    kept_list.sort(key=lambda f: (-(f.risk.score if f.risk else 0), -f.severity.rank, f.rule_id, f.target))
    for i, f in enumerate(kept_list, 1):
        f.finding_id = f"SEC-{i:05d}"
    return kept_list
