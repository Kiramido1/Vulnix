"""Shared result type and finding builder for the host analyzers."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from vulnix.models import (
    Category,
    Component,
    Confidence,
    Evidence,
    EvidenceType,
    Finding,
    FindingStatus,
    Severity,
    Technology,
)
from vulnix.utils.redact import redact_text

EVIDENCE_LINES = 20


@dataclass
class Analysis:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    technologies: list[Technology] = field(default_factory=list)

    def merge(self, other: Analysis) -> None:
        self.findings += other.findings
        self.notes += other.notes
        self.technologies += other.technologies


def snippet(lines: Iterable[str]) -> str:
    """Relevant output lines, redacted and limited to 20 lines."""
    kept = [line.rstrip() for line in lines if line.strip()][:EVIDENCE_LINES]
    return redact_text("\n".join(kept))


def host_finding(
    rule: str, title: str, severity: Severity, target: str, *, command: str, lines: Iterable[str],
    description: str, impact: str, remediation: str, cwe: str | None = None, refs: Iterable[str] = (),
    status: FindingStatus = FindingStatus.CONFIRMED, confidence: Confidence = Confidence.HIGH,
    data: dict[str, object] | None = None,
) -> Finding:
    return Finding(
        rule_id=rule, title=title, category=Category.HOST, component=Component.HOST, severity=severity,
        confidence=confidence, status=status, target=target, description=description, impact=impact,
        remediation=remediation, cwe_ids=[cwe] if cwe else [], references=list(refs),
        evidence=[
            Evidence(
                type=EvidenceType.COMMAND_OUTPUT, description=f"relevant output of host command '{command}'",
                snippet=snippet(lines), redacted=True, data={"command": command, **(data or {})},
            )
        ],
    )
