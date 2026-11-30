"""Unified finding schema shared by every scanner.

A scanner never invents its own output format: it returns ``Finding`` objects.
Raw evidence lives in ``Evidence`` records, separate from the normalized finding.
"""

from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)

    @classmethod
    def from_cvss(cls, score: float | None) -> "Severity":
        if score is None:
            return cls.INFO
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0:
            return cls.LOW
        return cls.INFO


_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


class Confidence(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class FindingStatus(StrEnum):
    """Classification of what the evidence actually establishes."""

    CONFIRMED = "CONFIRMED"  # directly observed (config value, HTTP behaviour, exact version in range)
    POTENTIAL = "POTENTIAL"  # pattern/heuristic match, or version not exactly known
    UNVERIFIED_ADVISORY = "UNVERIFIED_ADVISORY"  # advisory exists but affected-range data is incomplete
    RUNTIME_EXPOSURE_CONFIRMED = "RUNTIME_EXPOSURE_CONFIRMED"  # vulnerable component observed on a live target
    NOT_AFFECTED = "NOT_AFFECTED"  # patched / outside the affected range (kept for traceability)


class Category(StrEnum):
    HTTP_SECURITY = "HTTP_SECURITY"
    COOKIE_SECURITY = "COOKIE_SECURITY"
    CORS = "CORS"
    TLS = "TLS"
    WEB_SERVER = "WEB_SERVER"
    SERVER_CONFIG = "SERVER_CONFIG"
    DEPENDENCY = "DEPENDENCY"
    SOURCE_CODE = "SOURCE_CODE"
    SECRET = "SECRET"
    INFRASTRUCTURE = "INFRASTRUCTURE"
    HOST = "HOST"


class Component(StrEnum):
    FRONTEND = "Frontend"
    BACKEND = "Backend"
    DEPENDENCY = "Dependency"
    SERVER = "Server"
    INFRASTRUCTURE = "Infrastructure"
    HOST = "Host"
    UNKNOWN = "Unknown"


class EvidenceType(StrEnum):
    HTTP_RESPONSE = "HTTP_RESPONSE"
    HTTP_EXCHANGE = "HTTP_EXCHANGE"
    TLS_HANDSHAKE = "TLS_HANDSHAKE"
    FILE = "FILE"
    CODE = "CODE"
    CONFIG = "CONFIG"
    MANIFEST = "MANIFEST"
    COMMAND_OUTPUT = "COMMAND_OUTPUT"
    INTELLIGENCE = "INTELLIGENCE"


class Evidence(BaseModel):
    """Supporting evidence. ``data`` holds raw (already redacted) details."""

    type: EvidenceType
    description: str
    file: str | None = None
    line: int | None = None
    end_line: int | None = None
    snippet: str | None = None  # MUST already be redacted by the scanner
    redacted: bool = False
    data: dict[str, Any] = Field(default_factory=dict)


class Intel(BaseModel):
    """Vulnerability-intelligence enrichment attached by the correlation engine."""

    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_source: str | None = None
    original_severity: Severity | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    known_exploited: bool = False
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    public_exploits: list[dict[str, Any]] = Field(default_factory=list)  # {edb_id,title,type,platform,verified}
    affected_range: str | None = None
    fixed_versions: list[str] = Field(default_factory=list)
    advisory_ids: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)


class Risk(BaseModel):
    """Custom prioritisation score. Never replaces the original severity."""

    score: float  # 0-100
    priority: str  # P1..P4
    rationale: list[str] = Field(default_factory=list)
    factors: dict[str, float] = Field(default_factory=dict)


class Finding(BaseModel):
    finding_id: str = ""  # SEC-00001, assigned by the orchestrator
    rule_id: str  # stable machine id, e.g. "HDR-CSP-MISSING"
    title: str
    category: Category
    component: Component = Component.UNKNOWN
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    status: FindingStatus = FindingStatus.POTENTIAL
    target: str  # URL, file path, package coordinate, host
    scanner: str = ""  # filled by the orchestrator
    cve_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    package: str | None = None
    package_version: str | None = None
    ecosystem: str | None = None
    description: str = ""
    evidence: list[Evidence] = Field(default_factory=list)
    impact: str = ""
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)  # e.g. PUBLIC_EXPLOIT_AVAILABLE, KNOWN_EXPLOITED
    intel: Intel | None = None
    risk: Risk | None = None

    @property
    def fingerprint(self) -> str:
        """Stable identity used for deduplication across scanners and runs."""
        loc = ""
        if self.evidence:
            e = self.evidence[0]
            loc = f"{e.file or ''}:{e.line or ''}"
        raw = "|".join(
            [self.rule_id, self.target, loc, self.package or "", self.package_version or "", ",".join(sorted(self.cve_ids))]
        )
        return hashlib.sha256(raw.encode()).hexdigest()[:32]
