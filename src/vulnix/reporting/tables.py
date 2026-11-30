"""Cross-cutting report tables: CVE intelligence, exploit availability, risk order, remediation, evidence
and technology inventory.

Pure functions over a ScanReport. They restate what scanners and the correlation engine recorded and
never add claims: an exploit row means a public exploit entry exists, not that the target is exploitable.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnix.core.orchestrator import ScanReport
from vulnix.models import Finding, FindingStatus, Technology
from vulnix.reporting.common import Link, anchor_for, cve_link, data_fields, edb_url, finding_refs

EXPLOIT_CAVEAT = (
    "Exploit availability does not prove that the target is exploitable: it only means public exploit code "
    "exists for the referenced CVE. Vulnix never downloads, runs or executes exploit code."
)
UNKNOWN_VERSION = "unknown (not evidenced)"


@dataclass(frozen=True)
class CveRow:
    cve: Link
    packages: str
    cvss: str
    epss: str
    kev: str
    exploit_count: int
    fixed: str
    refs: tuple[str, ...]


@dataclass(frozen=True)
class ExploitRow:
    cve: str
    edb_id: str
    title: str
    type: str
    platform: str
    verified: str
    url: str | None


@dataclass(frozen=True)
class RiskRow:
    ref: str
    anchor: str
    title: str
    priority: str
    score: str
    severity: str
    cvss: str
    rationale: tuple[str, ...]


@dataclass(frozen=True)
class RemediationRow:
    text: str
    max_score: str
    refs: tuple[str, ...]


@dataclass(frozen=True)
class EvidenceItem:
    type: str
    description: str
    location: str
    snippet: str
    redacted: bool
    data: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class EvidenceBlock:
    ref: str
    anchor: str
    title: str
    items: tuple[EvidenceItem, ...]


@dataclass(frozen=True)
class TechRow:
    name: str
    category: str
    version: str
    confidence: str
    root: str
    evidence: str


def _score(f: Finding) -> float:
    return f.risk.score if f.risk else 0.0


score_of = _score


def by_risk(findings: list[Finding]) -> list[Finding]:
    """Deterministic risk order: score desc, severity desc, then rule/target/id."""
    return sorted(findings, key=lambda f: (-_score(f), -f.severity.rank, f.rule_id, f.target, f.finding_id))


def package_label(f: Finding) -> str:
    if not f.package:
        return ""
    return f"{f.package}@{f.package_version}" if f.package_version else f"{f.package} (version unknown)"


def cvss_label(f: Finding) -> str:
    if f.intel is None or f.intel.cvss_score is None:
        return "not available"
    return f"{f.intel.cvss_score:.1f} ({f.intel.cvss_source or 'source unknown'})"


def epss_label(f: Finding) -> str:
    if f.intel is None or f.intel.epss_score is None:
        return "not available"
    text = f"{f.intel.epss_score:.3f}"
    p = f.intel.epss_percentile
    if p is not None:
        text += f" (percentile {p * 100 if p <= 1 else p:.1f}%)"
    return text


def location_label(file: str | None, line: int | None, end_line: int | None = None) -> str:
    if not file:
        return ""
    if line is None:
        return file
    return f"{file}:{line}-{end_line}" if end_line and end_line > line else f"{file}:{line}"


def cve_rows(report: ScanReport) -> list[CveRow]:
    """One row per CVE id; data from several findings naming the same CVE is merged."""
    refs = finding_refs(report.findings)
    groups: dict[str, list[Finding]] = {}
    for f in report.findings:
        for cve in f.cve_ids:
            groups.setdefault(cve.strip(), []).append(f)
    rows: list[CveRow] = []
    for cve in sorted(groups):
        fs = groups[cve]
        scored = [f for f in fs if f.intel and f.intel.cvss_score is not None]
        best = max(scored, key=lambda f: (f.intel.cvss_score if f.intel else 0.0) or 0.0) if scored else fs[0]
        with_epss = [f for f in fs if f.intel and f.intel.epss_score is not None]
        edb = {str(e.get("edb_id", "")) for f in fs if f.intel for e in f.intel.public_exploits}
        fixed = sorted({v for f in fs if f.intel for v in f.intel.fixed_versions})
        kev = any(f.intel and f.intel.known_exploited for f in fs)
        rows.append(CveRow(
            cve=cve_link(cve),
            packages=", ".join(sorted({package_label(f) for f in fs if f.package})) or "not a package finding",
            cvss=cvss_label(best),
            epss=epss_label(with_epss[0]) if with_epss else "not available",
            kev="Yes" if kev else "No",
            exploit_count=len(edb),
            fixed=", ".join(fixed) or "none recorded",
            refs=tuple(refs[id(f)] for f in fs),
        ))
    return rows


def exploit_rows(report: ScanReport) -> list[ExploitRow]:
    """One row per public exploit entry (deduplicated by CVE list + EDB id)."""
    seen: dict[tuple[str, str], ExploitRow] = {}
    for f in report.findings:
        if f.intel is None:
            continue
        cve = ", ".join(sorted(f.cve_ids)) or "no CVE"
        for e in f.intel.public_exploits:
            edb = str(e.get("edb_id", "")).strip()
            verified = e.get("verified")
            row = ExploitRow(
                cve=cve, edb_id=edb or "unknown", title=str(e.get("title") or ""), type=str(e.get("type") or ""),
                platform=str(e.get("platform") or ""),
                verified="Unknown" if verified is None else ("Yes" if verified else "No"),
                url=edb_url(edb),
            )
            seen.setdefault((cve, row.edb_id), row)
    return [seen[k] for k in sorted(seen, key=lambda k: (k[0], int(k[1]) if k[1].isdigit() else -1, k[1]))]


def risk_rows(report: ScanReport) -> list[RiskRow]:
    refs = finding_refs(report.findings)
    return [
        RiskRow(
            ref=refs[id(f)], anchor=anchor_for(refs[id(f)]), title=f.title,
            priority=f.risk.priority if f.risk else "not scored",
            score=f"{f.risk.score:.1f}" if f.risk else "not scored",
            severity=f.severity.value, cvss=cvss_label(f),
            rationale=tuple(f.risk.rationale) if f.risk else (),
        )
        for f in by_risk(report.findings)
    ]


def remediation_rows(report: ScanReport) -> list[RemediationRow]:
    """Distinct remediation texts, ordered by the highest risk score among the findings they fix."""
    refs = finding_refs(report.findings)
    groups: dict[str, list[Finding]] = {}
    for f in by_risk(report.findings):
        text = " ".join(f.remediation.split())
        if text and f.status is not FindingStatus.NOT_AFFECTED:
            groups.setdefault(text, []).append(f)
    ordered = sorted(groups.items(), key=lambda kv: (-max(_score(f) for f in kv[1]), kv[0]))
    return [
        RemediationRow(
            text=text,
            max_score=f"{max(_score(f) for f in fs):.1f}" if any(f.risk for f in fs) else "not scored",
            refs=tuple(sorted(refs[id(f)] for f in fs)),
        )
        for text, fs in ordered
    ]


def evidence_items(f: Finding) -> tuple[EvidenceItem, ...]:
    return tuple(
        EvidenceItem(
            type=e.type.value, description=e.description, location=location_label(e.file, e.line, e.end_line),
            snippet=e.snippet or "", redacted=e.redacted, data=tuple(data_fields(e.data)),
        )
        for e in f.evidence
    )


def evidence_blocks(report: ScanReport) -> list[EvidenceBlock]:
    refs = finding_refs(report.findings)
    return [
        EvidenceBlock(ref=refs[id(f)], anchor="evidence-" + anchor_for(refs[id(f)]), title=f.title, items=evidence_items(f))
        for f in report.findings
    ]


def tech_rows(technologies: list[Technology]) -> list[TechRow]:
    rows = []
    for t in sorted(technologies, key=lambda t: (t.category, t.name.lower(), t.root or "", t.version or "")):
        parts = [f"{e.source}: {e.detail}" + (f" ({e.file})" if e.file else "") for e in t.evidence[:3]]
        if len(t.evidence) > 3:
            parts.append(f"and {len(t.evidence) - 3} more")
        version = t.version or UNKNOWN_VERSION
        if t.version and t.version_source:
            version += f" (from {t.version_source})"
        rows.append(TechRow(
            name=t.name, category=t.category, version=version, confidence=t.confidence.value,
            root=t.root or ".", evidence="; ".join(parts) or "no evidence recorded",
        ))
    return rows
