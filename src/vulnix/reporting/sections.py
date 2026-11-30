"""Shared organisation of a ScanReport for the human-readable formats (HTML and Markdown).

Pure functions: executive summary (counts per severity and class, top risks, KEV and public-exploit
findings, most affected components, remediation priorities), the five finding-class groups, the eight
finding sections (each finding lands in exactly one), assessment scope and scan configuration.
Cross-cutting tables live in ``tables.py``; the labelled rows of a finding card in ``finding_view.py``.

Section precedence (deterministic, first match wins):
  1. by category: SECRET -> Secrets; DEPENDENCY -> Dependency Vulnerabilities; TLS -> TLS;
     HTTP_SECURITY/COOKIE_SECURITY/CORS -> HTTP Security; WEB_SERVER/SERVER_CONFIG/HOST -> Server
     Misconfigurations; INFRASTRUCTURE -> Infrastructure;
  2. otherwise (SOURCE_CODE) by component: Frontend -> Frontend; Dependency -> Dependency; Server/Host ->
     Server Misconfigurations; Infrastructure -> Infrastructure; Backend and Unknown -> Backend.

Limits: wording is derived from counts and module results only; nothing here judges exploitability.
"""

from __future__ import annotations

from dataclasses import dataclass

import vulnix
from vulnix.core.orchestrator import ScanReport
from vulnix.models import Category, Component, Finding, FindingStatus, Severity
from vulnix.reporting import finding_view, tables
from vulnix.reporting.common import (
    CLASS_GROUPS,
    CLASS_LABELS,
    STATUS_LABELS,
    Link,
    anchor_for,
    class_of,
    cve_link,
    cwe_link,
    finding_refs,
    http_url,
    iso_z,
    plural,
)

# (anchor, title) of all 17 report sections, in the mandatory order.
SECTION_TITLES: tuple[tuple[str, str], ...] = (
    ("executive-summary", "Executive Summary"),
    ("assessment-scope", "Assessment Scope"),
    ("scan-configuration", "Scan Configuration"),
    ("technology-inventory", "Technology Inventory"),
    ("frontend-findings", "Frontend Findings"),
    ("backend-findings", "Backend Findings"),
    ("dependency-vulnerabilities", "Dependency Vulnerabilities"),
    ("server-misconfigurations", "Server Misconfigurations"),
    ("http-security-findings", "HTTP Security Findings"),
    ("tls-findings", "TLS Findings"),
    ("secrets-findings", "Secrets Findings"),
    ("infrastructure-findings", "Infrastructure Findings"),
    ("cve-intelligence", "CVE Intelligence"),
    ("exploit-availability", "Exploit Availability"),
    ("risk-prioritization", "Risk Prioritization"),
    ("remediation-recommendations", "Remediation Recommendations"),
    ("technical-evidence", "Technical Evidence"),
)

# finding-section anchor -> scanner modules whose completion means "this area was assessed"
SECTION_MODULES: dict[str, tuple[str, ...]] = {
    "frontend-findings": ("code",),
    "backend-findings": ("code",),
    "dependency-vulnerabilities": ("dependencies",),
    "server-misconfigurations": ("webserver", "exposure", "server-config", "host"),
    "http-security-findings": ("headers", "cookies", "cors"),
    "tls-findings": ("tls",),
    "secrets-findings": ("secrets",),
    "infrastructure-findings": ("infra",),
}

_BY_CATEGORY: dict[Category, str] = {
    Category.SECRET: "secrets-findings",
    Category.DEPENDENCY: "dependency-vulnerabilities",
    Category.TLS: "tls-findings",
    Category.HTTP_SECURITY: "http-security-findings",
    Category.COOKIE_SECURITY: "http-security-findings",
    Category.CORS: "http-security-findings",
    Category.WEB_SERVER: "server-misconfigurations",
    Category.SERVER_CONFIG: "server-misconfigurations",
    Category.HOST: "server-misconfigurations",
    Category.INFRASTRUCTURE: "infrastructure-findings",
}
_BY_COMPONENT: dict[Component, str] = {
    Component.FRONTEND: "frontend-findings",
    Component.BACKEND: "backend-findings",
    Component.DEPENDENCY: "dependency-vulnerabilities",
    Component.SERVER: "server-misconfigurations",
    Component.HOST: "server-misconfigurations",
    Component.INFRASTRUCTURE: "infrastructure-findings",
    Component.UNKNOWN: "backend-findings",
}
BADGE_TAGS = ("KNOWN_EXPLOITED", "PUBLIC_EXPLOIT_AVAILABLE")
BADGE_LABELS = {"KNOWN_EXPLOITED": "Known exploited (CISA KEV)", "PUBLIC_EXPLOIT_AVAILABLE": "Public exploit available"}
TOP_RISKS = 5


def section_for(finding: Finding) -> str:
    """Anchor of the single finding section this finding belongs to (see module docstring)."""
    return _BY_CATEGORY.get(finding.category) or _BY_COMPONENT[finding.component]


@dataclass(frozen=True)
class FindingCard:
    finding: Finding
    ref: str
    anchor: str
    status_label: str
    location: str
    package: str
    cwe: tuple[Link, ...]
    cve: tuple[Link, ...]
    references: tuple[Link, ...]
    badges: tuple[tuple[str, str], ...]  # (tag, human label)
    tags: tuple[str, ...]
    class_label: str  # finding class in human words
    class_key: str  # FindingClass value, lower case with dashes (CSS hook only)
    groups: tuple[finding_view.Group, ...]  # every labelled row of the card, in display order
    evidence: tuple[tables.EvidenceItem, ...]
    risk: tuple[finding_view.Field, ...]
    provenance: tuple[finding_view.ProvenanceRow, ...]


@dataclass(frozen=True)
class FindingSection:
    anchor: str
    title: str
    cards: tuple[FindingCard, ...]
    state: str  # assessed | partial | not_assessed
    note: str  # shown always when state != assessed
    empty_message: str


@dataclass(frozen=True)
class TopRisk:
    ref: str
    anchor: str
    title: str
    severity: str
    priority: str
    score: str


@dataclass(frozen=True)
class RefItem:
    """A finding mentioned in a list: id, anchor of its card, title, severity and risk score."""

    ref: str
    anchor: str
    title: str
    severity: str
    score: str
    note: str = ""  # e.g. "Not affected", so a traceability record is never read as an open issue


@dataclass(frozen=True)
class ClassGroup:
    key: str
    title: str
    items: tuple[RefItem, ...]


@dataclass(frozen=True)
class ComponentRow:
    kind: str  # Package | File | Asset
    name: str
    components: str  # Frontend / Backend / ... of the findings counted
    count: int
    refs: tuple[str, ...]


@dataclass(frozen=True)
class Summary:
    total: int
    by_severity: tuple[tuple[str, int], ...]  # CRITICAL -> INFO
    by_status: tuple[tuple[str, int], ...]
    known_exploited: int
    public_exploit: int
    modules_ok: int
    modules_failed: int
    modules_skipped: int
    posture: str
    partial: bool
    partial_statement: str
    top_risks: tuple[TopRisk, ...]
    by_class: tuple[tuple[str, int], ...]  # the five class groups, in the mandatory order
    kev: tuple[RefItem, ...]
    exploits: tuple[RefItem, ...]
    components: tuple[ComponentRow, ...]
    priorities: tuple[tables.RemediationRow, ...]


@dataclass(frozen=True)
class NotAssessed:
    module: str
    status: str
    reason: str


@dataclass(frozen=True)
class Scope:
    target: str
    command: str
    status: str
    modules_requested: tuple[str, ...]
    modules_completed: tuple[str, ...]
    not_assessed: tuple[NotAssessed, ...]
    notes: tuple[str, ...]


@dataclass(frozen=True)
class ReportView:
    title: str
    generated_for: str
    run_id: str
    summary: Summary
    scope: Scope
    config: tuple[tuple[str, str], ...]
    technologies: tuple[tables.TechRow, ...]
    finding_sections: tuple[FindingSection, ...]
    classes: tuple[ClassGroup, ...]
    cves: tuple[tables.CveRow, ...]
    exploits: tuple[tables.ExploitRow, ...]
    exploit_caveat: str
    risks: tuple[tables.RiskRow, ...]
    remediations: tuple[tables.RemediationRow, ...]
    evidence: tuple[tables.EvidenceBlock, ...]

    def section(self, anchor: str) -> FindingSection:
        return next(s for s in self.finding_sections if s.anchor == anchor)


def build_card(f: Finding, ref: str) -> FindingCard:
    first = f.evidence[0] if f.evidence else None
    location = tables.location_label(first.file, first.line, first.end_line) if first else ""
    cls = class_of(f)
    return FindingCard(
        finding=f, ref=ref, anchor=anchor_for(ref), status_label=STATUS_LABELS[f.status],
        location=location,
        package=tables.package_label(f) + (f" [{f.ecosystem}]" if f.package and f.ecosystem else ""),
        cwe=tuple(cwe_link(c) for c in f.cwe_ids),
        cve=tuple(cve_link(c) for c in f.cve_ids),
        references=tuple(Link(r, http_url(r)) for r in f.references),
        badges=tuple((t, BADGE_LABELS[t]) for t in BADGE_TAGS if t in f.tags),
        tags=tuple(t for t in f.tags if t not in BADGE_TAGS),
        class_label=CLASS_LABELS[cls], class_key=cls.value.lower().replace("_", "-"),
        groups=finding_view.build_groups(f, ref, location),
        evidence=tables.evidence_items(f),
        risk=finding_view.risk_fields(f),
        provenance=finding_view.provenance_rows(f),
    )


def _section_state(report: ScanReport, anchor: str) -> tuple[str, str]:
    related = SECTION_MODULES[anchor]
    status = {m.name: m.status for m in report.modules}
    ok = [n for n in related if status.get(n) == "ok"]
    bad = [f"{n} ({status.get(n, 'not run')})" for n in related if status.get(n) != "ok"]
    if ok and not bad:
        return "assessed", ""
    if ok:
        return "partial", f"Only partly assessed: {', '.join(ok)} completed; did not complete: {', '.join(bad)}."
    return "not_assessed", f"Not assessed: the related module(s) did not complete: {', '.join(bad)}."


def finding_sections(report: ScanReport) -> list[FindingSection]:
    refs = finding_refs(report.findings)
    grouped: dict[str, list[FindingCard]] = {a: [] for a in SECTION_MODULES}
    for f in tables.by_risk(report.findings):
        grouped[section_for(f)].append(build_card(f, refs[id(f)]))
    titles = dict(SECTION_TITLES)
    out = []
    for anchor, cards in grouped.items():
        state, note = _section_state(report, anchor)
        empty = "No findings in this category." if state != "not_assessed" else note
        if state == "partial":
            empty = f"No findings in this category. {note}"
        out.append(FindingSection(anchor, titles[anchor], tuple(cards), state, note, empty))
    return out


def _posture(report: ScanReport) -> str:
    s = report.summary
    active = [f for f in report.findings if f.status is not FindingStatus.NOT_AFFECTED]
    if report.status == "failed" or (report.modules and s["modules_ok"] == 0):
        return "No module completed successfully, so no conclusion about the target's security posture can be drawn."
    if not active:
        return (
            f"No findings were reported by the {plural(s['modules_ok'], 'module')} that completed. This reflects only "
            "the checks that ran and is not evidence that the target is free of vulnerabilities."
        )
    top = max((f.severity for f in active), key=lambda sev: sev.rank)
    direct = sum(1 for f in active if f.status in (FindingStatus.CONFIRMED, FindingStatus.RUNTIME_EXPOSURE_CONFIRMED))
    text = (
        f"The scan reported {plural(len(active), 'finding')}; the highest severity is {top.value}. "
        f"{direct} of them {'is' if direct == 1 else 'are'} based on direct observation; the other "
        f"{len(active) - direct} {'is a pattern or advisory match' if len(active) - direct == 1 else 'are pattern or advisory matches'}"
        " that should be verified manually."
    )
    if s["known_exploited"]:
        text += f" {plural(s['known_exploited'], 'finding')} {_ref(s['known_exploited'])} a vulnerability listed in the CISA KEV catalogue."
    if s["public_exploit"]:
        text += (
            f" {plural(s['public_exploit'], 'finding')} {_ref(s['public_exploit'])} a CVE with public exploit code, which does not by"
            " itself show that this target is exploitable."
        )
    spare = len(report.findings) - len(active)
    if spare:
        text += f" {plural(spare, 'further finding')} {'is' if spare == 1 else 'are'} recorded as Not affected for traceability."
    return text


def _ref(n: int) -> str:
    return "references" if n == 1 else "reference"


def _partial_statement(report: ScanReport) -> str:
    failed = [m.name for m in report.modules if m.status == "failed"]
    skipped = [m.name for m in report.modules if m.status == "skipped"]
    if not failed and not skipped and report.status == "completed":
        return ""
    parts = ["This assessment is PARTIAL."] if failed or report.status != "completed" else []
    if failed:
        parts.append(f"{plural(len(failed), 'module')} failed ({', '.join(failed)}).")
    if skipped:
        parts.append(f"{plural(len(skipped), 'module')} {'was' if len(skipped) == 1 else 'were'} skipped ({', '.join(skipped)}).")
    parts.append("The areas those modules cover were not assessed; absence of findings there means nothing.")
    return " ".join(parts)


def _ref_item(f: Finding, ref: str) -> RefItem:
    return RefItem(
        ref=ref, anchor=anchor_for(ref), title=f.title, severity=f.severity.value,
        score=f"{f.risk.score:.1f}" if f.risk else "not scored",
        note=STATUS_LABELS[f.status] if f.status is FindingStatus.NOT_AFFECTED else "",
    )


def class_groups(report: ScanReport) -> list[ClassGroup]:
    """The five class groups in the mandatory order; every finding is in exactly one, in risk order."""
    refs = finding_refs(report.findings)
    ordered = tables.by_risk(report.findings)
    return [
        ClassGroup(cls.value.lower().replace("_", "-"), title,
                   tuple(_ref_item(f, refs[id(f)]) for f in ordered if class_of(f) is cls))
        for cls, title in CLASS_GROUPS
    ]


def affected_components(report: ScanReport, limit: int = TOP_RISKS) -> list[ComponentRow]:
    """Most affected package / file / asset by number of findings (Not affected records are not counted)."""
    refs = finding_refs(report.findings)
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in tables.by_risk(report.findings):
        if f.status is FindingStatus.NOT_AFFECTED:
            continue
        file = next((e.file for e in f.evidence if e.file), None)
        key = ("Package", f.package) if f.package else ("File", file) if file else ("Asset", f.target)
        groups.setdefault(key, []).append(f)
    top = sorted(groups.items(), key=lambda kv: (-len(kv[1]), -max(tables.score_of(f) for f in kv[1]), kv[0]))[:limit]
    return [
        ComponentRow(kind, name, ", ".join(sorted({f.component.value for f in fs})), len(fs),
                     tuple(sorted(refs[id(f)] for f in fs)))
        for (kind, name), fs in top
    ]


def build_summary(report: ScanReport) -> Summary:
    s = report.summary
    refs = finding_refs(report.findings)
    ranked = tables.by_risk(report.findings)
    active = [f for f in ranked if f.status is not FindingStatus.NOT_AFFECTED and f.risk]
    statement = _partial_statement(report)
    return Summary(
        total=s["total"],
        by_severity=tuple((sev.value, s["by_severity"][sev.value]) for sev in reversed(list(Severity))),
        by_status=tuple((STATUS_LABELS[st], s["by_status"].get(st.value, 0)) for st in FindingStatus),
        known_exploited=s["known_exploited"], public_exploit=s["public_exploit"],
        modules_ok=s["modules_ok"], modules_failed=s["modules_failed"], modules_skipped=s["modules_skipped"],
        posture=_posture(report), partial=bool(statement), partial_statement=statement,
        top_risks=tuple(
            TopRisk(refs[id(f)], anchor_for(refs[id(f)]), f.title, f.severity.value,
                    f.risk.priority if f.risk else "", f"{f.risk.score:.1f}" if f.risk else "")
            for f in active[:TOP_RISKS]
        ),
        by_class=tuple((g.title, len(g.items)) for g in class_groups(report)),
        kev=tuple(_ref_item(f, refs[id(f)]) for f in ranked if f.intel and f.intel.known_exploited),
        exploits=tuple(_ref_item(f, refs[id(f)]) for f in ranked if f.intel and f.intel.public_exploits),
        components=tuple(affected_components(report)),
        priorities=tuple(tables.remediation_rows(report)[:TOP_RISKS]),
    )


def build_scope(report: ScanReport) -> Scope:
    requested = report.settings.get("modules_requested") or [m.name for m in report.modules]
    return Scope(
        target=report.target, command=report.command, status=report.status,
        modules_requested=tuple(str(m) for m in requested),
        modules_completed=tuple(m.name for m in report.modules if m.status == "ok"),
        not_assessed=tuple(
            NotAssessed(m.name, m.status, m.reason or "no reason recorded") for m in report.modules if m.status != "ok"
        ),
        notes=tuple(report.notes),
    )


def _flag(value: object) -> str:
    return "not recorded" if value is None else ("yes" if value else "no") if isinstance(value, bool) else str(value)


def build_config(report: ScanReport) -> list[tuple[str, str]]:
    cfg = report.settings
    duration = "not finished"
    if report.finished_at is not None:
        duration = f"{max((report.finished_at - report.started_at).total_seconds(), 0.0):.1f} s"
    excludes = cfg.get("excludes")
    hosts = cfg.get("allowed_hosts")
    return [
        ("Profile", report.profile),
        ("Concurrency", _flag(cfg.get("concurrency"))),
        ("Excluded paths", ", ".join(map(str, excludes)) if excludes else "none" if excludes == [] else "not recorded"),
        ("Network disabled (--no-network)", _flag(cfg.get("no_network"))),
        ("Private targets allowed", _flag(cfg.get("allow_private"))),
        ("Active checks allowed", _flag(cfg.get("allow_active"))),
        ("Allowed hosts", ", ".join(map(str, hosts)) if hosts else "none" if hosts == [] else "not recorded"),
        ("Minimum severity", _flag(cfg.get("min_severity"))),
        ("Started (UTC)", iso_z(report.started_at) or ""),
        ("Finished (UTC)", iso_z(report.finished_at) or "not finished"),
        ("Duration", duration),
        ("Vulnix version", vulnix.__version__),
    ]


def build_view(report: ScanReport) -> ReportView:
    """Everything the HTML and Markdown renderers print, already grouped and ordered."""
    return ReportView(
        title="Vulnix Security Assessment Report",
        generated_for=report.target,
        run_id=str(report.run_id) if report.run_id is not None else "not persisted",
        summary=build_summary(report),
        scope=build_scope(report),
        config=tuple(build_config(report)),
        technologies=tuple(tables.tech_rows(report.technologies)),
        finding_sections=tuple(finding_sections(report)),
        classes=tuple(class_groups(report)),
        cves=tuple(tables.cve_rows(report)),
        exploits=tuple(tables.exploit_rows(report)),
        exploit_caveat=tables.EXPLOIT_CAVEAT,
        risks=tuple(tables.risk_rows(report)),
        remediations=tuple(tables.remediation_rows(report)),
        evidence=tuple(tables.evidence_blocks(report)),
    )
