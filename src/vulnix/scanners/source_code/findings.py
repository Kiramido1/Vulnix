"""Shared finding construction for both SAST engines: snippets, redaction, test-code downgrade,
inline suppression and minified-file detection."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any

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
from vulnix.scanners.source_code.rules import Rule
from vulnix.utils.redact import MASK, redact_text

SNIPPET_MAX = 200
_TEST_DIRS = {"tests", "test", "__tests__", "testing", "testdata", "spec", "specs", "e2e"}
_TEST_NAME = re.compile(
    r"(?:^test_.*\.py$|_test\.(?:py|go)$|^conftest\.py$|\.(?:spec|test)\.[cm]?[jt]sx?$|Tests?\.(?:java|php)$)"
)
_SUPPRESS = re.compile(r"vulnix:ignore(?:\[([^\]]*)\])?")


def is_test_path(rel_path: str) -> bool:
    path = PurePosixPath(rel_path)
    return bool(_TEST_NAME.search(path.name)) or any(p.lower() in _TEST_DIRS for p in path.parts[:-1])


def is_minified(text: str) -> bool:
    """Generated/minified sources: one very long line, or a very high average line length."""
    lines = text.splitlines()
    if not lines:
        return False
    longest = max(len(line) for line in lines)
    return longest > 2000 or (len(lines) < 50 and longest > 1000) or len(text) / len(lines) > 300


def snippet(line_text: str, mask: tuple[int, int] | None = None) -> str:
    """Trimmed, redacted code line. ``mask`` is a column span replaced by the redaction marker."""
    if mask is not None:
        line_text = f'{line_text[: mask[0]]}"{MASK}"{line_text[mask[1]:]}'
    out = redact_text(line_text.strip())
    return out if len(out) <= SNIPPET_MAX else out[: SNIPPET_MAX - 3] + "..."


def short(expr: str, limit: int = 120) -> str:
    out = redact_text(" ".join(expr.split()))
    return out if len(out) <= limit else out[: limit - 3] + "..."


def make_finding(
    rule: Rule, rel_path: str, line: int, lines: list[str], *, component: Component,
    confidence: Confidence = Confidence.MEDIUM, severity: Severity | None = None, detail: str = "",
    cwe: str | None = None, data: dict[str, Any] | None = None, mask: tuple[int, int] | None = None,
) -> Finding:
    line = max(1, min(line, max(len(lines), 1)))
    text = lines[line - 1] if lines else ""
    tags = ["sast"]
    sev = severity or rule.severity
    if is_test_path(rel_path):
        sev = Severity.INFO
        tags.append("test-code")
    return Finding(
        rule_id=rule.id, title=rule.title, category=Category.SOURCE_CODE, component=component,
        severity=sev, confidence=confidence, status=FindingStatus.POTENTIAL, target=rel_path,
        cwe_ids=[cwe or rule.cwe], description=f"{rule.description} {detail}".strip(), impact=rule.impact,
        remediation=rule.remediation, references=list(rule.references), tags=tags,
        evidence=[
            Evidence(
                type=EvidenceType.CODE, description=detail or rule.title, file=rel_path, line=line,
                snippet=snippet(text, mask), redacted=True, data=data or {},
            )
        ],
    )


def finalize(findings: list[Finding], lines: list[str]) -> list[Finding]:
    """Drop duplicates (same rule and line) and findings suppressed by ``vulnix:ignore`` comments."""
    out: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for f in sorted(findings, key=lambda f: (f.evidence[0].line or 0, f.rule_id)):
        line = f.evidence[0].line or 0
        if (f.rule_id, line) in seen or _suppressed(f.rule_id, line, lines):
            continue
        seen.add((f.rule_id, line))
        out.append(f)
    return out


def _suppressed(rule_id: str, line: int, lines: list[str]) -> bool:
    for idx in (line - 1, line - 2):
        if 0 <= idx < len(lines):
            m = _SUPPRESS.search(lines[idx])
            if m and (m.group(1) is None or rule_id in {r.strip() for r in m.group(1).split(",")}):
                return True
    return False
