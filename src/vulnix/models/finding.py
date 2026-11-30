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
    def from_cvss(cls, score: float | None) -> Severity:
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
    cvss_version: str | None = None
    cna: str | None = None  # assigning CNA according to CVE.org
    rejected_cves: list[str] = Field(default_factory=list)  # aliases withdrawn by CVE.org / NVD
    original_severity: Severity | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    known_exploited: bool = False
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    kev_required_action: str | None = None
    kev_ransomware: str | None = None
    public_exploits: list[dict[str, Any]] = Field(default_factory=list)  # {edb_id,title,type,platform,verified}
    affected_range: str | None = None
    fixed_versions: list[str] = Field(default_factory=list)
    advisory_ids: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)


class FindingClass(StrEnum):
    """What kind of statement a finding makes. Kept apart from severity and from status."""

    CONFIRMED_VULNERABILITY = "CONFIRMED_VULNERABILITY"
    POTENTIAL_VULNERABILITY = "POTENTIAL_VULNERABILITY"
    CONFIGURATION_WEAKNESS = "CONFIGURATION_WEAKNESS"
    INFORMATIONAL = "INFORMATIONAL"
    INTELLIGENCE_ONLY = "INTELLIGENCE_ONLY"  # an advisory exists; applicability to this target is not established


class AttackProfile(BaseModel):
    """Attack-type and impact classification. Every mapping names its basis; nothing is guessed."""

    finding_class: FindingClass
    vulnerability_type: str | None = None  # e.g. "SQL Injection"
    attack_type: str | None = None  # e.g. "Database Injection"
    owasp: list[str] = Field(default_factory=list)  # OWASP Top 10 2021
    owasp_api: list[str] = Field(default_factory=list)  # OWASP API Security Top 10 2023
    capec: list[str] = Field(default_factory=list)
    mitre_attack: list[str] = Field(default_factory=list)
    attack_scenario: str = ""
    prerequisites: list[str] = Field(default_factory=list)
    potential_impact: list[str] = Field(default_factory=list)
    cia: dict[str, str] = Field(default_factory=dict)  # confidentiality/integrity/availability -> HIGH|LOW|NONE|UNKNOWN
    cia_basis: str | None = None  # where the CIA rating came from
    business_impact: str = ""
    exploit_available: bool = False  # public exploit metadata exists (not proof of exploitability here)
    known_exploited: bool = False  # exploitation in the wild confirmed by CISA KEV
    mapping_basis: list[str] = Field(default_factory=list)
    unmapped: list[str] = Field(default_factory=list)  # frameworks for which no verified mapping exists


class Risk(BaseModel):
    """Custom prioritisation score. Never replaces the original severity."""

    score: float  # 0-100
    priority: str  # P1..P4
    rationale: list[str] = Field(default_factory=list)
    factors: dict[str, float] = Field(default_factory=dict)
    unknowns: list[str] = Field(default_factory=list)  # inputs that were unavailable (never silently defaulted)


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
    attack: AttackProfile | None = None
    risk: Risk | None = None
    source_provenance: list[dict[str, str]] = Field(default_factory=list)  # {source, contributed, reference}

    @property
    def fingerprint(self) -> str:
        """Stable identity used for deduplication across scanners and runs."""
        loc = ""
        if self.evidence:
            e = self.evidence[0]
            loc = f"{e.file or ''}:{e.line or ''}"
        advisories = ",".join(sorted(self.intel.advisory_ids)) if self.intel and not self.cve_ids else ""
        raw = "|".join(
            [self.rule_id, self.target, loc, self.package or "", self.package_version or "",
             ",".join(sorted(self.cve_ids)), advisories]
        )
        return hashlib.sha256(raw.encode()).hexdigest()[:32]
