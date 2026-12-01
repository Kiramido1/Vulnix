"""Shared helpers of the infrastructure auditor: finding builder, secret-name heuristics, port tables.

Limits: secret detection here is name-based only (a secret-looking key holding a literal value); the
secrets engine owns value-pattern detection.
"""

from __future__ import annotations

import re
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
from vulnix.utils.redact import MASK, redact_text

# Ports of services that should not be reachable from untrusted networks.
SENSITIVE_PORTS: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 1521: "Oracle", 2181: "ZooKeeper",
    2375: "Docker API", 2376: "Docker API", 2379: "etcd", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5672: "AMQP", 5900: "VNC", 5984: "CouchDB", 6379: "Redis", 9042: "Cassandra", 9092: "Kafka",
    9200: "Elasticsearch", 9300: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}
ADMIN_PORTS = {22, 23, 445, 2375, 2376, 3389, 5900}  # remote administration: HIGH when world-open

DANGEROUS_CAPS_HIGH = {"ALL", "SYS_ADMIN"}
DANGEROUS_CAPS = DANGEROUS_CAPS_HIGH | {
    "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "DAC_OVERRIDE", "NET_RAW", "SYS_RAWIO",
    "SYS_BOOT", "SYS_TIME", "BPF", "PERFMON", "SYS_CHROOT", "MKNOD",
}

_SECRET_NAME = re.compile(
    r"(?i)(pass(word|wd|phrase)|(?<![a-z])pass(?![a-z])|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential|"
    r"auth[_-]?key|encryption[_-]?key|signing[_-]?key)"
)
_NOT_SECRET_SUFFIX = re.compile(
    r"(?i)[_-]?(file|path|dir|name|length|len|expir\w*|ttl|timeout|algorithm|header|url|uri|endpoint|"
    r"enabled|required|policy|id|version|rotation|prefix|field|type)$"
)
_PLACEHOLDER = re.compile(
    r"(?i)^(|change[-_ ]?me|replace[-_ ]?me|todo|example|dummy|placeholder|none|null|x{3,}|\*+|"
    r"<.*>|your[-_ ].*|.*\{\{.*)$"
)
_REFERENCE = re.compile(r"\$\{|^\$[A-Za-z_]\w*$")  # ${VAR} anywhere, or the whole value is $VAR
_BOOLISH = {"true", "false", "yes", "no", "on", "off", "0", "1"}


def is_secret_name(name: str) -> bool:
    """True when a key name suggests it holds a credential (PASSWORD, API_KEY, ...)."""
    return bool(_SECRET_NAME.search(name)) and not _NOT_SECRET_SUFFIX.search(name)


def is_literal_secret(value: object) -> bool:
    """True for a literal string that is neither a variable reference nor an obvious placeholder."""
    if not isinstance(value, str):
        return isinstance(value, int | float) and not isinstance(value, bool) and value not in (0, 1)
    v = value.strip()
    if v.startswith(("/run/secrets/", "/var/run/secrets/")):
        return False  # the path of a mounted secret file, not the secret
    return not (_REFERENCE.search(v) or _PLACEHOLDER.match(v) or v.lower() in _BOOLISH)


def cap_name(value: object) -> str:
    name = str(value).upper()
    return name.removeprefix("CAP_")


def split_image(ref: str) -> tuple[str, str | None, str | None]:
    """Split an image reference into (name, tag, digest). ``host:5000/app`` has no tag."""
    name, _, digest = ref.partition("@")
    tag: str | None = None
    head, sep, tail = name.rpartition(":")
    if sep and "/" not in tail:
        name, tag = head, tail
    return name, tag, (digest or None)


def port_range(spec: object) -> tuple[int, int] | None:
    """Parse ``5432``, ``"5432"`` or ``"5000-5010"`` into an inclusive range; None when not numeric."""
    if isinstance(spec, bool):
        return None
    if isinstance(spec, int):
        return (spec, spec)
    if not isinstance(spec, str):
        return None
    lo, _, hi = spec.strip().partition("-")
    if not lo.isdigit() or (hi and not hi.isdigit()):
        return None
    return (int(lo), int(hi or lo))


def sensitive_in(lo: int, hi: int) -> list[int]:
    return [p for p in sorted(SENSITIVE_PORTS) if lo <= p <= hi]


def line_text(text: str, line: int) -> str:
    lines = text.splitlines()
    return lines[line - 1].strip() if 1 <= line <= len(lines) else ""


def secret_snippet(name: str) -> str:
    return f"{name}={MASK}"


def make_finding(
    rule: str, title: str, severity: Severity, rel: str, line: int, text: str, *,
    description: str, impact: str, remediation: str, cwe: tuple[str, ...] = (), refs: tuple[str, ...] = (),
    status: FindingStatus = FindingStatus.CONFIRMED, confidence: Confidence = Confidence.HIGH,
    snippet: str | None = None, redacted: bool = False, data: dict[str, Any] | None = None,
    evidence_type: EvidenceType = EvidenceType.CONFIG,
) -> Finding:
    """Build an infrastructure finding. The snippet defaults to the (redacted) source line."""
    if snippet is None:
        raw = line_text(text, line)[:200]
        snippet = redact_text(raw)
        redacted = redacted or snippet != raw
    return Finding(
        rule_id=rule, title=title, category=Category.INFRASTRUCTURE, component=Component.INFRASTRUCTURE,
        severity=severity, confidence=confidence, status=status, target=rel, cwe_ids=list(cwe),
        description=description, impact=impact, remediation=remediation, references=list(refs),
        evidence=[
            Evidence(type=evidence_type, description=title, file=rel, line=line, snippet=snippet,
                     redacted=redacted, data=data or {})
        ],
    )
