"""Shared helpers of the server configuration auditor: finding builder and header name tables.

Every finding produced here describes what a configuration *file* states. Nothing in this package
talks to a running server, so no finding claims observed runtime behaviour.
"""

from __future__ import annotations

from typing import Any, Protocol

from vulnix.models import (
    Category,
    Component,
    Confidence,
    Evidence,
    EvidenceType,
    Finding,
    FindingStatus,
    Severity,
)
from vulnix.utils.redact import redact_text

CONFIRMED = FindingStatus.CONFIRMED
POTENTIAL = FindingStatus.POTENTIAL

# Response headers whose silent loss weakens browser-side protection (lower-case).
SECURITY_HEADERS: tuple[str, ...] = (
    "strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options",
    "referrer-policy", "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
)

OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"


class Node(Protocol):
    """What the report needs from a parsed directive (NGINX ``Directive`` or Apache ``ApacheNode``)."""

    file: str
    line: int

    @property
    def text(self) -> str: ...


class Report:
    """Collects findings for one configuration tree; ``target`` is the analysed (main) file."""

    def __init__(self, target: str) -> None:
        self.target = target
        self.findings: list[Finding] = []

    def add(
        self, rule: str, title: str, severity: Severity, node: Node, description: str, *, impact: str,
        fix: str, status: FindingStatus = CONFIRMED, confidence: Confidence = Confidence.HIGH,
        cwe: tuple[str, ...] = (), refs: tuple[str, ...] = (), data: dict[str, Any] | None = None,
        missing: bool = False,
    ) -> None:
        """Add a finding located at ``node``. ``missing`` marks findings about an absent directive."""
        where = "enclosing block of the missing directive" if missing else "directive as written"
        self.findings.append(
            Finding(
                rule_id=rule, title=title, category=Category.SERVER_CONFIG, component=Component.SERVER,
                severity=severity, confidence=confidence, status=status, target=self.target,
                cwe_ids=list(cwe), description=description, impact=impact, remediation=fix,
                references=list(refs),
                evidence=[
                    Evidence(
                        type=EvidenceType.CONFIG, description=f"Configuration file: {where}",
                        file=node.file or self.target, line=node.line,
                        snippet=redact_text(node.text)[:300], redacted=True, data=data or {},
                    )
                ],
            )
        )


def missing_frame_csp_xcto(header_values: dict[str, list[str]]) -> list[str]:
    """Which of the three baseline headers are absent, given lower-case name -> configured values."""
    missing: list[str] = []
    if "x-content-type-options" not in header_values:
        missing.append("X-Content-Type-Options")
    csp = " ".join(header_values.get("content-security-policy", [])).lower()
    if "x-frame-options" not in header_values and "frame-ancestors" not in csp:
        missing.append("X-Frame-Options or CSP frame-ancestors")
    if "content-security-policy" not in header_values:
        missing.append("Content-Security-Policy")
    return missing
