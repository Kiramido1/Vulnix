"""SQLAlchemy models. Two groups: scan records and the local vulnerability-intelligence cache."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


# --------------------------------------------------------------------------- scan records
class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    identifier: Mapped[str] = mapped_column(String(1024), unique=True)  # absolute path or URL origin
    created_at: Mapped[datetime] = mapped_column(DateTime)
    assets: Mapped[list[Asset]] = relationship(back_populates="project", cascade="all, delete-orphan")
    runs: Mapped[list[ScanRun]] = relationship(back_populates="project", cascade="all, delete-orphan")


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("project_id", "type", "identifier"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(32))  # directory | url | host | config
    identifier: Mapped[str] = mapped_column(String(1024))
    project: Mapped[Project] = relationship(back_populates="assets")


class ScanProfile(Base):
    __tablename__ = "scan_profiles"
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    settings: Mapped[dict] = mapped_column(JSON)
    builtin: Mapped[bool] = mapped_column(Boolean, default=True)


class ScanRun(Base):
    __tablename__ = "scan_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    command: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(1024))
    profile: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))  # running | completed | partial | failed
    started_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    settings: Mapped[dict] = mapped_column(JSON, default=dict)
    modules: Mapped[list] = mapped_column(JSON, default=list)  # per-module status/timing/error
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    notes: Mapped[list] = mapped_column(JSON, default=list)
    project: Mapped[Project] = relationship(back_populates="runs")
    findings: Mapped[list[FindingRow]] = relationship(back_populates="run", cascade="all, delete-orphan")
    technologies: Mapped[list[TechnologyRow]] = relationship(cascade="all, delete-orphan")
    dependencies: Mapped[list[DependencyRow]] = relationship(cascade="all, delete-orphan")


class TechnologyRow(Base):
    __tablename__ = "technologies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_run_id: Mapped[int] = mapped_column(ForeignKey("scan_runs.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    category: Mapped[str] = mapped_column(String(32))
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence: Mapped[str] = mapped_column(String(8))
    root: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    data: Mapped[dict] = mapped_column(JSON, default=dict)  # full Technology model


class DependencyRow(Base):
    __tablename__ = "dependencies"
    __table_args__ = (Index("ix_dep_pkg", "ecosystem", "name"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_run_id: Mapped[int] = mapped_column(ForeignKey("scan_runs.id", ondelete="CASCADE"), index=True)
    ecosystem: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(255))
    version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    constraint: Mapped[str | None] = mapped_column(String(255), nullable=True)
    direct: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    dev: Mapped[bool] = mapped_column(Boolean, default=False)
    locked: Mapped[bool] = mapped_column(Boolean, default=False)
    source_file: Mapped[str] = mapped_column(String(1024))
    line: Mapped[int | None] = mapped_column(Integer, nullable=True)


class DependencyRelationship(Base):
    __tablename__ = "dependency_relationships"
    __table_args__ = (UniqueConstraint("parent_id", "child_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey("dependencies.id", ondelete="CASCADE"), index=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("dependencies.id", ondelete="CASCADE"), index=True)


class FindingRow(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("scan_run_id", "fingerprint"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_run_id: Mapped[int] = mapped_column(ForeignKey("scan_runs.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[str] = mapped_column(String(16))
    fingerprint: Mapped[str] = mapped_column(String(32), index=True)
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(String(512))
    category: Mapped[str] = mapped_column(String(32), index=True)
    component: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    confidence: Mapped[str] = mapped_column(String(8))
    status: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(String(1024))
    scanner: Mapped[str] = mapped_column(String(32))
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    data: Mapped[dict] = mapped_column(JSON)  # normalized Finding without evidence
    run: Mapped[ScanRun] = relationship(back_populates="findings")
    evidence: Mapped[list[EvidenceRow]] = relationship(
        back_populates="finding", cascade="all, delete-orphan", order_by="EvidenceRow.id"
    )


class EvidenceRow(Base):
    """Raw evidence, stored apart from the normalized finding."""

    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_pk: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(24))
    description: Mapped[str] = mapped_column(Text)
    file: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    redacted: Mapped[bool] = mapped_column(Boolean, default=False)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    finding: Mapped[FindingRow] = relationship(back_populates="evidence")


# --------------------------------------------------------------------------- intelligence cache
class Cve(Base):
    __tablename__ = "cves"
    cve_id: Mapped[str] = mapped_column(String(24), primary_key=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    published: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(32), nullable=True)
    vuln_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(160), nullable=True)
    cvss_version: Mapped[str | None] = mapped_column(String(8), nullable=True)
    cvss_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(10), nullable=True)
    cwes: Mapped[list] = mapped_column(JSON, default=list)
    references: Mapped[list] = mapped_column(JSON, default=list)
    nvd_synced_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # FIRST EPSS
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    epss_synced_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # CISA KEV
    kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    kev_date_added: Mapped[str | None] = mapped_column(String(10), nullable=True)
    kev_due_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    kev_name: Mapped[str | None] = mapped_column(String(512), nullable=True)
    kev_vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kev_product: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kev_required_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    kev_ransomware: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cpe_matches: Mapped[list[CveCpeMatch]] = relationship(cascade="all, delete-orphan")


class CveOrgRow(Base):
    """Official CVE Record from CVE.org, kept separate from NVD data (see IntelStore.reconcile)."""

    __tablename__ = "cve_org_records"
    cve_id: Mapped[str] = mapped_column(String(24), primary_key=True)
    state: Mapped[str] = mapped_column(String(16), index=True)
    date_updated: Mapped[str | None] = mapped_column(String(40), nullable=True)
    cna: Mapped[str | None] = mapped_column(String(128), nullable=True)
    data: Mapped[dict] = mapped_column(JSON)  # full CveOrgRecord
    fetched_at: Mapped[datetime] = mapped_column(DateTime)


class CveCpeMatch(Base):
    """One NVD cpeMatch entry (affected configuration with version bounds)."""

    __tablename__ = "cve_cpe_matches"
    __table_args__ = (Index("ix_cpe_product", "product", "vendor"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("cves.cve_id", ondelete="CASCADE"), index=True)
    criteria: Mapped[str] = mapped_column(String(512))
    part: Mapped[str] = mapped_column(String(1))
    vendor: Mapped[str] = mapped_column(String(128))
    product: Mapped[str] = mapped_column(String(128))
    version: Mapped[str] = mapped_column(String(64))  # CPE version field ("*" = any, bounded below)
    vulnerable: Mapped[bool] = mapped_column(Boolean, default=True)
    version_start_including: Mapped[str | None] = mapped_column(String(64), nullable=True)
    version_start_excluding: Mapped[str | None] = mapped_column(String(64), nullable=True)
    version_end_including: Mapped[str | None] = mapped_column(String(64), nullable=True)
    version_end_excluding: Mapped[str | None] = mapped_column(String(64), nullable=True)


class Advisory(Base):
    __tablename__ = "advisories"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    advisory_id: Mapped[str] = mapped_column(String(64), unique=True)  # GHSA-..., PYSEC-..., etc.
    source: Mapped[str] = mapped_column(String(16))  # osv | ghsa
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str | None] = mapped_column(String(10), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(160), nullable=True)
    published: Mapped[str | None] = mapped_column(String(40), nullable=True)
    modified: Mapped[str | None] = mapped_column(String(40), nullable=True)
    withdrawn: Mapped[str | None] = mapped_column(String(40), nullable=True)
    aliases: Mapped[list] = mapped_column(JSON, default=list)
    cve_ids: Mapped[list] = mapped_column(JSON, default=list)
    cwes: Mapped[list] = mapped_column(JSON, default=list)
    references: Mapped[list] = mapped_column(JSON, default=list)
    fetched_at: Mapped[datetime] = mapped_column(DateTime)
    affected: Mapped[list[AdvisoryAffected]] = relationship(back_populates="advisory", cascade="all, delete-orphan")


class AdvisoryAffected(Base):
    __tablename__ = "advisory_affected"
    __table_args__ = (Index("ix_affected_pkg", "ecosystem", "package"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    advisory_pk: Mapped[int] = mapped_column(ForeignKey("advisories.id", ondelete="CASCADE"), index=True)
    ecosystem: Mapped[str] = mapped_column(String(32))
    package: Mapped[str] = mapped_column(String(255))  # normalized with versions.normalize_name()
    ranges: Mapped[list] = mapped_column(JSON, default=list)  # OSV ranges [{type, events:[{introduced|fixed|last_affected|limit}]}]
    versions: Mapped[list] = mapped_column(JSON, default=list)  # explicit affected versions
    range_text: Mapped[str | None] = mapped_column(String(512), nullable=True)  # GHSA "vulnerable_version_range"
    fixed: Mapped[list] = mapped_column(JSON, default=list)
    advisory: Mapped[Advisory] = relationship(back_populates="affected")


class Exploit(Base):
    """Exploit-DB metadata only. Exploit code is never downloaded or executed."""

    __tablename__ = "exploits"
    edb_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(Text, index=True)
    file_path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    date_published: Mapped[str | None] = mapped_column(String(10), nullable=True)
    date_updated: Mapped[str | None] = mapped_column(String(10), nullable=True)
    author: Mapped[str | None] = mapped_column(String(255), nullable=True)
    type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    platform: Mapped[str | None] = mapped_column(String(64), nullable=True)
    port: Mapped[str | None] = mapped_column(String(16), nullable=True)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    codes: Mapped[str | None] = mapped_column(Text, nullable=True)  # original reference codes, verbatim
    tags: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    application_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    cves: Mapped[list[ExploitCve]] = relationship(cascade="all, delete-orphan")


class ExploitCve(Base):
    __tablename__ = "exploit_cves"
    __table_args__ = (UniqueConstraint("edb_id", "cve_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    edb_id: Mapped[int] = mapped_column(ForeignKey("exploits.edb_id", ondelete="CASCADE"), index=True)
    cve_id: Mapped[str] = mapped_column(String(24), index=True)


class IntelligenceSource(Base):
    __tablename__ = "intelligence_sources"
    name: Mapped[str] = mapped_column(String(32), primary_key=True)  # nvd|osv|ghsa|kev|epss|exploitdb
    url: Mapped[str] = mapped_column(String(512))
    status: Mapped[str] = mapped_column(String(16), default="never")  # never|ok|degraded|failed
    last_attempt: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_success: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    record_count: Mapped[int] = mapped_column(Integer, default=0)
    cursor: Mapped[dict] = mapped_column(JSON, default=dict)  # incremental-sync state
    rate_limit: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # last rate-limit headers seen


class SynchronizationHistory(Base):
    __tablename__ = "synchronization_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(ForeignKey("intelligence_sources.name", ondelete="CASCADE"), index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(16))  # ok | partial | failed | not_modified
    added: Mapped[int] = mapped_column(Integer, default=0)
    updated: Mapped[int] = mapped_column(Integer, default=0)
    requests: Mapped[int] = mapped_column(Integer, default=0)
    retrieved: Mapped[int] = mapped_column(Integer, default=0)
    skipped: Mapped[int] = mapped_column(Integer, default=0)
    invalid: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)


class HttpCache(Base):
    __tablename__ = "http_cache"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)  # sha256 of method+url+body
    url: Mapped[str] = mapped_column(Text)
    status: Mapped[int] = mapped_column(Integer)
    etag: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    body: Mapped[bytes] = mapped_column(LargeBinary)


class PackageLookup(Base):
    """Records that a package@version was checked against OSV, so results can be reused offline."""

    __tablename__ = "package_lookups"
    __table_args__ = (UniqueConstraint("ecosystem", "package", "version"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ecosystem: Mapped[str] = mapped_column(String(32))
    package: Mapped[str] = mapped_column(String(255))
    version: Mapped[str] = mapped_column(String(128))
    checked_at: Mapped[datetime] = mapped_column(DateTime)
    advisory_ids: Mapped[list] = mapped_column(JSON, default=list)


# --------------------------------------------------------------------------- AI workflow state
class AIWorkflowRow(Base):
    __tablename__ = "ai_workflows"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    root: Mapped[str] = mapped_column(String(1024), index=True)
    request: Mapped[str | None] = mapped_column(Text, nullable=True)
    state: Mapped[str] = mapped_column(String(24))
    ai_used: Mapped[bool] = mapped_column(Boolean, default=False)
    model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scan_run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime)
    updated_at: Mapped[datetime] = mapped_column(DateTime)
    events: Mapped[list[AIEventRow]] = relationship(cascade="all, delete-orphan", order_by="AIEventRow.id")


class AIEventRow(Base):
    """Audit trail: one row per AI request, decision, rejection, approval or executed operation."""

    __tablename__ = "ai_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workflow_id: Mapped[int] = mapped_column(ForeignKey("ai_workflows.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(DateTime)
    kind: Mapped[str] = mapped_column(String(32))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
