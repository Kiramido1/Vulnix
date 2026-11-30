"""Normalized intelligence records: the contract between collectors, the store and the correlator."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class CpeMatch(BaseModel):
    criteria: str  # full cpe:2.3 string
    vulnerable: bool = True
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None

    @property
    def fields(self) -> list[str]:
        return self.criteria.split(":")

    @property
    def part(self) -> str:
        return self.fields[2] if len(self.fields) > 2 else ""

    @property
    def vendor(self) -> str:
        return self.fields[3] if len(self.fields) > 3 else ""

    @property
    def product(self) -> str:
        return self.fields[4] if len(self.fields) > 4 else ""

    @property
    def version(self) -> str:
        return self.fields[5] if len(self.fields) > 5 else "*"


class CveRecord(BaseModel):
    """NVD view of a CVE. EPSS/KEV fields are filled when read back from the store."""

    cve_id: str
    description: str | None = None
    published: str | None = None
    last_modified: str | None = None
    vuln_status: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    cvss_source: str | None = None
    severity: str | None = None
    cwes: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    cpe_matches: list[CpeMatch] = Field(default_factory=list)
    # read-side enrichment
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    kev: bool = False
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    kev_name: str | None = None
    kev_required_action: str | None = None
    kev_vendor: str | None = None
    kev_product: str | None = None
    kev_ransomware: str | None = None
    has_nvd_data: bool = True
    # CVE.org (official record) reconciliation, filled when read back from the store
    state: str | None = None  # PUBLISHED | REJECTED as stated by CVE.org
    cna: str | None = None  # assigning CNA short name
    rejected: bool = False  # rejected by CVE.org or NVD: must not be reported as a vulnerability
    provenance: dict[str, str] = Field(default_factory=dict)  # field -> source that supplied it


class CveOrgRecord(BaseModel):
    """The original CVE Record published by the CNA through CVE Services (CVE JSON 5.x)."""

    cve_id: str
    state: str  # PUBLISHED | REJECTED
    data_version: str | None = None
    cna: str | None = None
    assigner_org_id: str | None = None
    date_reserved: str | None = None
    date_published: str | None = None
    date_updated: str | None = None
    date_rejected: str | None = None
    title: str | None = None
    description: str | None = None
    rejected_reason: str | None = None
    cwes: list[str] = Field(default_factory=list)
    problem_types: list[str] = Field(default_factory=list)  # free-text problem types without a CWE id
    references: list[str] = Field(default_factory=list)
    affected: list[dict[str, Any]] = Field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    cvss_provider: str | None = None  # CNA short name or ADP that stated the score
    adp: list[str] = Field(default_factory=list)

    @property
    def url(self) -> str:
        return f"https://www.cve.org/CVERecord?id={self.cve_id}"


class EpssRecord(BaseModel):
    cve_id: str
    score: float
    percentile: float
    date: str


class KevRecord(BaseModel):
    cve_id: str
    vendor: str | None = None
    product: str | None = None
    name: str | None = None
    date_added: str | None = None
    due_date: str | None = None
    required_action: str | None = None
    ransomware: str | None = None


class AffectedPackage(BaseModel):
    ecosystem: str  # OSV ecosystem name without suffix, e.g. "PyPI", "npm", "Maven"
    package: str  # as published by the source; the store normalizes it for lookup
    ranges: list[dict[str, Any]] = Field(default_factory=list)  # OSV: [{"type": "ECOSYSTEM", "events": [...]}]
    versions: list[str] = Field(default_factory=list)
    range_text: str | None = None  # GHSA REST: ">= 4.0, < 4.2.1"
    fixed: list[str] = Field(default_factory=list)


class AdvisoryRecord(BaseModel):
    advisory_id: str
    source: str  # "osv" | "ghsa"
    summary: str | None = None
    details: str | None = None
    severity: str | None = None  # LOW|MEDIUM|HIGH|CRITICAL when the source states it
    cvss_score: float | None = None
    cvss_vector: str | None = None
    published: str | None = None
    modified: str | None = None
    withdrawn: str | None = None
    aliases: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    cwes: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    affected: list[AffectedPackage] = Field(default_factory=list)


class ExploitRecord(BaseModel):
    edb_id: int
    title: str
    file_path: str | None = None
    date_published: str | None = None
    date_updated: str | None = None
    author: str | None = None
    type: str | None = None
    platform: str | None = None
    port: str | None = None
    verified: bool = False
    codes: str | None = None
    tags: str | None = None
    source_url: str | None = None
    application_url: str | None = None
    cve_ids: list[str] = Field(default_factory=list)

    @property
    def url(self) -> str:
        return f"https://www.exploit-db.com/exploits/{self.edb_id}"


class SyncResult(BaseModel):
    source: str
    status: str  # ok | partial | failed | not_modified | skipped
    added: int = 0
    updated: int = 0
    requests: int = 0
    retrieved: int = 0  # records received from the source in this run
    skipped: int = 0  # received but already current (or not applicable): nothing written
    invalid: int = 0  # received but rejected by the parser
    error: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
