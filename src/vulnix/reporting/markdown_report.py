"""Markdown technical report with the same 17 sections as the HTML report.

Untrusted text is escaped so it can neither inject HTML nor Markdown structure (links, headings,
table cells). Snippets go into fenced code blocks whose fence is longer than any backtick run inside.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

import vulnix
from vulnix.core.orchestrator import ScanReport
from vulnix.reporting.common import NOT_AVAILABLE, Link, iso_z
from vulnix.reporting.finding_view import Field
from vulnix.reporting.sections import (
    SECTION_TITLES,
    FindingCard,
    FindingSection,
    RefItem,
    ReportView,
    build_view,
)
from vulnix.reporting.tables import EvidenceItem

CARD_DATA_FIELDS = 8  # data fields shown per evidence item inside a finding; the rest is in Technical Evidence

_SPECIAL = re.compile(r"([\\`*_\[\]|#~])")


def md_inline(text: object) -> str:
    """Escape one line of untrusted text (newlines collapse to spaces)."""
    s = " ".join(str(text).split())
    s = _SPECIAL.sub(r"\\\1", s)
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"^([-+=])", r"\\\1", s)


def md_text(text: str) -> str:
    """Escape multi-line untrusted text, keeping paragraph and line breaks."""
    lines = [md_inline(line) for line in text.strip().splitlines()]
    return "\n".join(lines)


def md_cell(text: object) -> str:
    return md_inline(text) or " "


def fenced(text: str) -> str:
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text.strip(chr(10))}\n{fence}"


def table(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    out += ["| " + " | ".join(md_cell(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


def table_raw(headers: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    """Like ``table`` for cells that are already escaped (used when a cell holds a Markdown link)."""
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    out += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(out)


def md_link(link: Link) -> str:
    return f"[{md_inline(link.text)}](<{link.url}>)" if link.url else md_inline(link.text)


def _field(fl: Field) -> list[str]:
    """One labelled row; lists become sub-bullets, the note a sub-bullet in italics-free plain text."""
    if fl.kind in ("list", "small") and len(fl.values) > 1:
        out = [f"- **{md_inline(fl.label)}:**"] + [f"  - {md_link(v)}" for v in fl.values]
    else:
        out = [f"- **{md_inline(fl.label)}:** " + ", ".join(md_link(v) for v in fl.values)]
    if fl.note:
        out.append(f"  - Note: {md_inline(fl.note)}")
    return out


def _evidence_item(i: int, e: EvidenceItem, limit: int | None = None) -> list[str]:
    out = [f"{i}. **{e.type}**: {md_inline(e.description)}"
           + (f" (at {md_inline(e.location)})" if e.location else " (no file location recorded)"), ""]
    if e.snippet:
        out += [fenced(e.snippet), ""]
    if e.redacted:
        out += ["Sensitive values in this evidence were redacted by the scanner.", ""]
    if e.data:
        out += [table(["Data field", "Value"], e.data[:limit]), ""]
        if limit is not None and len(e.data) > limit:
            out += [f"{len(e.data) - limit} more data field(s) are listed under Technical Evidence.", ""]
    return out


def _card(c: FindingCard) -> list[str]:
    f = c.finding
    out = [f"### {md_inline(c.ref)} · {md_inline(f.title)}", ""]
    badges = [f"Severity: {f.severity.value}", f"Class: {c.class_label}", f"Status: {c.status_label}"]
    out += [" · ".join(f"**{b}**" for b in badges), ""]
    if c.badges or c.tags:
        out += ["- **Tags:** " + ", ".join([md_inline(t) for t, _ in c.badges] + [md_inline(t) for t in c.tags]), ""]
    for n, g in enumerate(c.groups):
        if n == 1:
            out += ["**Description**", "", md_text(f.description) or NOT_AVAILABLE, ""]
        out += [f"**{g.title}**", ""]
        for fl in g.fields:
            out += _field(fl)
        out.append("")
    out += ["**Technical evidence**", ""]
    if not c.evidence:
        out += ["not available (no evidence was recorded for this finding)", ""]
    for i, e in enumerate(c.evidence, 1):
        out += _evidence_item(i, e, CARD_DATA_FIELDS)
    out += ["**Remediation**", "", md_text(f.remediation) or NOT_AVAILABLE, ""]
    out += ["**Risk**", ""]
    for fl in c.risk:
        out += _field(fl)
    out += ["", "**References**", ""]
    out += [f"- {md_link(r)}" for r in c.references] or ["none recorded"]
    out += ["", "**Source attribution**", ""]
    if c.provenance:
        out.append(table_raw(["Source", "Contributed", "Reference"],
                             [(md_cell(p.source), md_cell(p.contributed), md_link(p.reference)) for p in c.provenance]))
    else:
        out.append("not available (no source attribution was recorded for this finding)")
    return out + [""]


def _finding_section(s: FindingSection) -> list[str]:
    out: list[str] = []
    if not s.cards:
        return [s.empty_message, ""]
    if s.note:
        out += [f"> {s.note}", ""]
    for c in s.cards:
        out += _card(c)
    return out


def _ref_line(i: RefItem) -> str:
    note = f", {i.note}" if i.note else ""
    return f"- {md_inline(i.ref)} {md_inline(i.title)} ({i.severity}, risk score {i.score}{note})"


def _summary(v: ReportView) -> list[str]:
    s = v.summary
    out = [md_text(s.posture), ""]
    if s.partial:
        out += [f"> **Warning:** {md_inline(s.partial_statement)}", ""]
    out += [table(["Severity", "Findings"], [*s.by_severity, ("Total", s.total)]), ""]
    out += [table(["Finding class", "Findings"], s.by_class), ""]
    out += [table(["Status", "Findings"], s.by_status), ""]
    out += [table(["Indicator", "Count"], [
        ("Findings referencing a known-exploited vulnerability (CISA KEV)", s.known_exploited),
        ("Findings referencing a CVE with public exploit code", s.public_exploit),
        ("Modules completed", s.modules_ok), ("Modules failed", s.modules_failed),
        ("Modules skipped", s.modules_skipped),
    ]), ""]
    out += ["**Findings by class**", ""]
    for g in v.classes:
        ids = ", ".join(md_inline(i.ref) + (f" ({i.note})" if i.note else "") for i in g.items) or "none"
        out.append(f"- **{g.title} ({len(g.items)}):** {ids}")
    out.append("")
    if s.top_risks:
        out += ["**Top risks by custom risk score**", "",
                table(["Finding", "Title", "Severity", "Priority", "Risk score"],
                      [(t.ref, t.title, t.severity, t.priority, t.score) for t in s.top_risks]), ""]
    else:
        out += ["**Top risks by custom risk score**", "", "No scored findings to rank.", ""]
    out += ["**Known exploited vulnerabilities (CISA KEV)**", ""]
    out += [_ref_line(i) for i in s.kev] or ["None: no finding references a vulnerability listed in the CISA KEV catalogue."]
    out += ["", "**Findings with public exploit references**", ""]
    out += [_ref_line(i) for i in s.exploits] or ["None: no finding references a vulnerability with a public exploit entry."]
    if s.exploits:
        out += ["", v.exploit_caveat]
    out += ["", "**Most affected components**", ""]
    if s.components:
        out += [table(["Package / file / asset", "Kind", "Component", "Findings", "Finding ids"],
                      [(r.name, r.kind, r.components, r.count, ", ".join(r.refs)) for r in s.components])]
    else:
        out += ["No findings, so no component is affected."]
    out += ["", "**Recommended remediation priorities**", ""]
    out += [f"{n}. {md_inline(r.text)} (highest risk score addressed: {r.max_score}; fixes {md_inline(', '.join(r.refs))})"
            for n, r in enumerate(s.priorities, 1)] or ["No remediation actions are recommended by this scan."]
    return out + [""]


def _scope(v: ReportView) -> list[str]:
    sc = v.scope
    out = [
        f"- **Target:** {md_inline(sc.target)}", f"- **Command:** {md_inline(sc.command)}",
        f"- **Scan status:** {md_inline(sc.status)}",
        f"- **Modules requested:** {md_inline(', '.join(sc.modules_requested)) or 'none'}",
        f"- **Modules completed:** {md_inline(', '.join(sc.modules_completed)) or 'none'}", "",
        "**Not assessed**", "",
    ]
    if sc.not_assessed:
        out += [table(["Module", "Status", "Reason"], [(n.module, n.status, n.reason) for n in sc.not_assessed]), ""]
    else:
        out += ["Every requested module completed.", ""]
    out += ["**Notes and limitations**", ""]
    out += [f"- {md_inline(n)}" for n in sc.notes] or ["No notes were recorded."]
    return out + [""]


def _evidence(v: ReportView) -> list[str]:
    out: list[str] = []
    for block in v.evidence:
        out += [f"### Evidence for {md_inline(block.ref)}", "", md_inline(block.title), ""]
        if not block.items:
            out += ["No evidence was recorded for this finding.", ""]
        for i, e in enumerate(block.items, 1):
            out += _evidence_item(i, e)
    return out or ["No findings, so there is no evidence to show.", ""]


def render_markdown(report: ScanReport) -> str:
    v = build_view(report)
    bodies: dict[str, list[str]] = {
        "executive-summary": _summary(v),
        "assessment-scope": _scope(v),
        "scan-configuration": [table(["Setting", "Value"], v.config), ""],
        "technology-inventory": [
            table(["Technology", "Category", "Version", "Confidence", "Root", "Evidence"],
                  [(t.name, t.category, t.version, t.confidence, t.root, t.evidence) for t in v.technologies]), "",
        ] if v.technologies else ["No technologies were identified by this scan.", ""],
        "cve-intelligence": [
            table(["CVE", "Package", "CVSS (source)", "EPSS", "KEV", "Public exploits", "Fixed versions", "Findings"],
                  [(c.cve.text, c.packages, c.cvss, c.epss, c.kev, c.exploit_count, c.fixed, ", ".join(c.refs))
                   for c in v.cves]), "",
        ] if v.cves else ["No finding in this report references a CVE.", ""],
        "exploit-availability": [v.exploit_caveat, ""] + ([
            table(["CVE", "EDB id", "Title", "Type", "Platform", "Verified", "URL"],
                  [(e.cve, e.edb_id, e.title, e.type, e.platform, e.verified, e.url or "not available")
                   for e in v.exploits]), "",
        ] if v.exploits else ["No public exploit entries were correlated with the findings in this report.", ""]),
        "risk-prioritization": [
            "The custom risk score orders remediation work. It never replaces the original severity, shown alongside.",
            "",
            table(["Finding", "Title", "Priority", "Risk score", "Original severity", "CVSS (source)", "Rationale"],
                  [(r.ref, r.title, r.priority, r.score, r.severity, r.cvss, "; ".join(r.rationale) or "none")
                   for r in v.risks]), "",
        ] if v.risks else ["No findings to prioritise.", ""],
        "remediation-recommendations": [
            line for i, r in enumerate(v.remediations, 1)
            for line in (f"{i}. {md_inline(r.text)}", f"   - Highest risk score addressed: {r.max_score}",
                         f"   - Fixes: {md_inline(', '.join(r.refs))}")
        ] + [""] if v.remediations else ["No remediation actions are recommended by this scan.", ""],
        "technical-evidence": _evidence(v),
    }
    for s in v.finding_sections:
        bodies[s.anchor] = _finding_section(s)
    out = [
        f"# {v.title}", "",
        f"- **Target:** {md_inline(v.generated_for)}", f"- **Run:** {md_inline(v.run_id)}",
        f"- **Generated from scan finished:** {iso_z(report.finished_at or report.started_at)}",
        f"- **Tool:** vulnix {vulnix.__version__}", "",
    ]
    for anchor, title in SECTION_TITLES:
        out += [f"## {title}", ""] + bodies[anchor]
    return "\n".join(out).rstrip("\n") + "\n"
