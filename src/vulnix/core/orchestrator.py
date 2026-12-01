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

from vulnix.attack.classifier import enrich
from vulnix.core.errors import VulnixError
from vulnix.core.net import is_public_ip
from vulnix.core.scanner import ScanContext, Scanner, all_scanners, load_error_for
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
            "by_class": _count(f.attack.finding_class.value for f in self.findings if f.attack),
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


async def run_modules(
    ctx: ScanContext, scanner_names: list[str], *, progress: ProgressFn | None = None, module_timeout: float = 600.0
) -> tuple[list[ModuleResult], list[Finding]]:
    """Run the named scanners in isolation and return their per-module results and raw findings.

    Nothing is deduplicated, scored or numbered here: callers that combine several runs (the AI
    workflow runs one per project component) finalize once at the end.
    """
    registry = all_scanners()
    modules: list[ModuleResult] = []
    scanners: list[Scanner] = []
    for name in scanner_names:
        cls = registry.get(name)
        if cls is None:
            crash = load_error_for(name)
            if crash:  # the engine exists but could not be loaded: that is a failure, never a silent skip
                modules.append(ModuleResult(name=name, status="failed", reason=f"module failed to load ({crash})"))
            else:
                modules.append(ModuleResult(name=name, status="skipped", reason="module not available in this build"))
            continue
        scanner = cls()
        if not scanner.applicable(ctx):
            res = ModuleResult(name=name, title=scanner.title, status="skipped", reason=f"no {scanner.kind.value} target provided")
            modules.append(res)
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
            modules.append(res)
            collected.extend(findings)
    return modules, collected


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
    report.modules, collected = await run_modules(ctx, scanner_names, progress=progress, module_timeout=module_timeout)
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


def _secret_rank(rule_id: str) -> int | None:
    """Which engine's report of a hardcoded secret to keep (lower wins); None = not a secret-style rule."""
    if rule_id.startswith("SECRET-GENERIC-") or rule_id == "SECRET-HIGH-ENTROPY":
        return 3
    if rule_id.startswith("SECRET-") and rule_id != "SECRET-ENV-FILE-TRACKED":
        return 0  # provider-specific format: the most precise description
    if rule_id.startswith("INFRA-") and ("SECRET" in rule_id):
        return 1
    if rule_id.endswith("HARDCODED-CREDENTIAL"):
        return 2
    return None


def _merge_duplicate_secret_reports(unique: dict[str, Finding]) -> None:
    """One hardcoded secret on one line is one finding, even when several engines recognise it."""
    by_location: dict[tuple[str, int], list[str]] = {}
    for key, f in unique.items():
        rank = _secret_rank(f.rule_id)
        if rank is None or not f.evidence or not f.evidence[0].file or not f.evidence[0].line:
            continue
        if "git-history" in f.tags:
            continue
        by_location.setdefault((f.evidence[0].file, f.evidence[0].line), []).append(key)
    for keys in by_location.values():
        if len(keys) < 2:
            continue
        keys.sort(key=lambda k: (_secret_rank(unique[k].rule_id), -unique[k].severity.rank))
        kept = unique[keys[0]]
        for other_key in keys[1:]:
            other = unique.pop(other_key)
            if other.severity.rank > kept.severity.rank:
                kept.severity = other.severity
            kept.tags = list(dict.fromkeys([*kept.tags, f"also-detected-by:{other.rule_id}"]))


# Secret formats issued by a provider (cloud keys, platform tokens) are reported wherever they are: a
# live key is just as leaked in a test file. These rules match by shape only and are routinely
# satisfied by sample values in tests and documentation.
_SHAPE_ONLY_SECRET_RULES = {"SECRET-JWT-TOKEN", "SECRET-PRIVATE-KEY", "SECRET-URL-BASIC-AUTH", "SECRET-DB-URL"}


def _is_test_material(f: Finding) -> bool:
    """True for a finding located in test, fixture, example or documentation files."""
    from vulnix.scanners.secrets.context import is_test_or_docs
    from vulnix.scanners.source_code.findings import is_test_path

    file = f.evidence[0].file if f.evidence else None
    if not file or not (is_test_or_docs(file) or is_test_path(file)):
        return False
    if f.rule_id.startswith("SECRET-"):
        detector = f.evidence[0].data.get("detector")
        return detector != "pattern" or f.rule_id in _SHAPE_ONLY_SECRET_RULES
    return True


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
    _merge_duplicate_secret_reports(unique)
    if not ctx.settings.include_tests:
        hidden = [key for key, f in unique.items() if _is_test_material(f)]
        for key in hidden:
            del unique[key]
        if hidden:
            ctx.inventory.notes.append(
                f"{len(hidden)} finding(s) in tests, fixtures, examples and documentation are not listed: that code "
                "does not run in production. Use --include-tests to list them."
            )
    internet = _internet_facing(ctx)
    for f in unique.values():
        enrich(f)  # attack / impact classification and source provenance
        f.risk = score_finding(f, internet_facing=internet, business_criticality=ctx.settings.business_criticality)
    floor = Severity(ctx.settings.min_severity.upper()).rank
    kept_list = [f for f in unique.values() if f.severity.rank >= floor]
    kept_list.sort(key=risk_order)
    # Provisional numbering by rank. A scan that is stored gets its final ids from
    # ScanRepository.assign_ids, which keeps the id a finding had in earlier scans of the project.
    for i, f in enumerate(kept_list, 1):
        f.finding_id = f"SEC-{i:05d}"
    return kept_list


def risk_order(f: Finding) -> tuple:
    """Sort key of a finding list: highest risk first, ties broken deterministically."""
    return (-(f.risk.score if f.risk else 0), -f.severity.rank, f.rule_id, f.target, f.fingerprint)
