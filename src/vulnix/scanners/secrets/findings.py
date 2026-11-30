"""Turns internal hits into Finding objects. The only place where evidence text is produced.

Redaction contract: the snippet is the source line with every detected value replaced by MASK;
evidence data carries public facts only (rule kind, key name, detector). Entropy, length and any
other figure computed from the value stay in memory and are never copied into a finding.
"""

from __future__ import annotations

from vulnix.models import Category, Evidence, EvidenceType, Finding, FindingStatus, Severity
from vulnix.scanners.secrets.hits import Hit
from vulnix.utils.redact import MASK, redact_text

MAX_SNIPPET = 240
_REFS = [
    "https://cwe.mitre.org/data/definitions/798.html",
    "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
]
_HISTORY_REF = (
    "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/"
    "removing-sensitive-data-from-a-repository"
)
_DETECTOR_TEXT = {
    "pattern": "The text matches the published format of this credential type.",
    "assignment": "A literal value is assigned to a name that denotes a credential.",
    "entropy": "A high-entropy string appears in a secret-like context; entropy alone does not prove a secret.",
}
_IMPACT = (
    "If the value is a live credential, anyone with read access to this code (repository members, CI logs, "
    "forks, backups, leaked archives) can use it with the privileges of its owner."
)
_REMEDIATION = (
    "Treat the value as compromised: rotate or revoke it at the issuer, then remove it from the code and load "
    "it at runtime from an environment variable or a secrets manager. If the file was ever committed, purge it "
    "from Git history after rotation."
)
_LOWER = {
    Severity.CRITICAL: Severity.HIGH, Severity.HIGH: Severity.MEDIUM, Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.INFO, Severity.INFO: Severity.INFO,
}


def lower_severity(severity: Severity) -> Severity:
    return _LOWER[severity]


def masked_snippet(line: str, line_start: int, spans: list[tuple[int, int]], focus: int, runs_on: bool) -> str:
    """``line`` with every span (absolute offsets) replaced by MASK, trimmed around ``focus``.

    ``runs_on`` marks a value that continues on following lines (PEM blocks): a MASK is appended.
    """
    local = sorted(
        (max(s - line_start, 0), min(e - line_start, len(line))) for s, e in spans if s - line_start < len(line)
    )
    out: list[str] = []
    pos = 0
    focus_at = 0
    for start, end in local:
        if end <= pos or start >= end:
            continue
        start = max(start, pos)
        out.append(line[pos:start])
        if start <= focus - line_start < end:
            focus_at = sum(len(p) for p in out)
        out.append(MASK)
        pos = end
    out.append(line[pos:])
    text = "".join(out).rstrip()
    if runs_on and not text.endswith(MASK):
        text += " " + MASK
    if len(text) > MAX_SNIPPET:
        begin = max(0, focus_at - MAX_SNIPPET // 2)
        text = ("..." if begin else "") + text[begin : begin + MAX_SNIPPET] + "..."
    return redact_text(text).strip()


def build_finding(hit: Hit, rel_path: str) -> Finding:
    """Finding for one hit. Nothing derived from ``hit.value`` is copied."""
    data: dict[str, object] = {"kind": hit.kind, "detector": hit.detector, **hit.data}
    if hit.key_name:
        data["key_name"] = hit.key_name
    if hit.other_lines:
        data["other_lines"] = list(hit.other_lines)
    description = (
        f"{hit.title} found in {rel_path} at line {hit.line}. {_DETECTOR_TEXT[hit.detector]} "
        "The value was not tested against any service, so it may be inactive, revoked or a non-production value."
    )
    if "documented-example" in hit.tags:
        description += " The value contains the EXAMPLE marker used in vendor documentation."
    if "test-or-docs" in hit.tags:
        description += " The file is test, fixture or documentation material, so the severity was lowered one level."
    return Finding(
        rule_id=hit.rule_id, title=hit.title, category=Category.SECRET, severity=hit.severity,
        confidence=hit.confidence, status=FindingStatus.POTENTIAL, target=rel_path, cwe_ids=list(hit.cwe),
        description=description, impact=_IMPACT, remediation=_REMEDIATION, references=list(_REFS),
        tags=list(hit.tags),
        evidence=[Evidence(
            type=EvidenceType.CODE, description=f"{hit.title} (value redacted)", file=rel_path, line=hit.line,
            snippet=hit.snippet, redacted=True, data=data,
        )],
    )


def to_history_finding(finding: Finding, commit: str, path: str) -> Finding:
    """Re-label a finding produced from a historical blob of ``path`` recorded by ``commit``."""
    finding.target = f"git:{commit[:12]}:{path}"
    finding.tags.append("git-history")
    finding.description += (
        f" The secret is present in the repository history (file version recorded by commit {commit}) even "
        "though it is not in the scanned working tree; every clone and fork still contains it."
    )
    finding.remediation = (
        "Rotate or revoke the credential first: removing it from history does not undo the exposure. Then purge "
        "the file version from Git history (history rewrite and force-push, expire old refs on the server) and "
        "have collaborators re-clone."
    )
    finding.references.append(_HISTORY_REF)
    ev = finding.evidence[0]
    ev.description += " in Git history"
    ev.data["commit"] = commit
    ev.data["path"] = path
    return finding
