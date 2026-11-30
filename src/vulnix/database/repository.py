"""Persistence of scan runs (projects, assets, inventory, findings, evidence)."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from vulnix.core.config import PROFILES
from vulnix.core.orchestrator import ModuleResult, ScanReport
from vulnix.database import models as m
from vulnix.database.session import Database, utcnow
from vulnix.models import Dependency, Evidence, Finding, Technology


class ScanRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def ensure_profiles(self) -> None:
        with self.db.session() as s:
            for name, settings in PROFILES.items():
                if s.get(m.ScanProfile, name) is None:
                    s.add(m.ScanProfile(name=name, settings=settings, builtin=True))

    def save(self, report: ScanReport, *, project_identifier: str, project_name: str, asset_type: str) -> int:
        """Store a finished scan atomically; returns the scan run id."""
        self.ensure_profiles()
        with self.db.session() as s:
            project = s.scalar(select(m.Project).where(m.Project.identifier == project_identifier))
            if project is None:
                project = m.Project(name=project_name, identifier=project_identifier, created_at=utcnow())
                s.add(project)
                s.flush()
            asset = s.scalar(
                select(m.Asset).where(
                    m.Asset.project_id == project.id, m.Asset.type == asset_type, m.Asset.identifier == report.target
                )
            )
            if asset is None:
                s.add(m.Asset(project_id=project.id, type=asset_type, identifier=report.target))
            run = m.ScanRun(
                project_id=project.id, command=report.command, target=report.target, profile=report.profile,
                status=report.status, started_at=report.started_at, finished_at=report.finished_at,
                settings=report.settings, modules=[mod.model_dump() for mod in report.modules],
                summary=report.summary, notes=report.notes,
            )
            s.add(run)
            s.flush()
            for tech in report.technologies:
                s.add(m.TechnologyRow(
                    scan_run_id=run.id, name=tech.name, category=tech.category, version=tech.version,
                    confidence=tech.confidence.value, root=tech.root, data=tech.model_dump(mode="json"),
                ))
            dep_rows: dict[str, m.DependencyRow] = {}
            for dep in report.dependencies:
                row = m.DependencyRow(
                    scan_run_id=run.id, ecosystem=dep.ecosystem.value, name=dep.name, version=dep.version,
                    constraint=dep.constraint, direct=dep.direct, dev=dep.dev, locked=dep.locked,
                    source_file=dep.source_file, line=dep.line,
                )
                s.add(row)
                dep_rows.setdefault(f"{dep.source_file}|{dep.name}@{dep.version}", row)
            s.flush()
            seen_edges: set[tuple[int, int]] = set()
            for dep in report.dependencies:
                child = dep_rows.get(f"{dep.source_file}|{dep.name}@{dep.version}")
                for parent_coord in dep.parents:
                    parent = dep_rows.get(f"{dep.source_file}|{parent_coord}")
                    if parent is None or child is None or parent.id == child.id or (parent.id, child.id) in seen_edges:
                        continue
                    seen_edges.add((parent.id, child.id))
                    s.add(m.DependencyRelationship(parent_id=parent.id, child_id=child.id))
            for f in report.findings:
                row = m.FindingRow(
                    scan_run_id=run.id, finding_id=f.finding_id, fingerprint=f.fingerprint, rule_id=f.rule_id,
                    title=f.title[:512], category=f.category.value, component=f.component.value,
                    severity=f.severity.value, confidence=f.confidence.value, status=f.status.value,
                    target=f.target[:1024], scanner=f.scanner, risk_score=f.risk.score if f.risk else None,
                    data=f.model_dump(mode="json", exclude={"evidence"}),
                )
                row.evidence = [
                    m.EvidenceRow(
                        type=e.type.value, description=e.description, file=e.file, line=e.line, end_line=e.end_line,
                        snippet=e.snippet, redacted=e.redacted, data=e.data,
                    )
                    for e in f.evidence
                ]
                s.add(row)
            s.flush()
            return run.id

    def latest_run_id(self) -> int | None:
        with self.db.session() as s:
            return s.scalar(select(m.ScanRun.id).order_by(m.ScanRun.id.desc()).limit(1))

    def list_runs(self, limit: int = 20) -> list[dict]:
        with self.db.session() as s:
            q = select(m.ScanRun).order_by(m.ScanRun.id.desc()).limit(limit)
            return [
                {"id": r.id, "command": r.command, "target": r.target, "status": r.status,
                 "started_at": r.started_at, "total": (r.summary or {}).get("total", 0)}
                for r in s.scalars(q)
            ]

    def load(self, run_id: int) -> ScanReport | None:
        """Rebuild a full report (findings re-joined with their evidence) from the database."""
        with self.db.session() as s:
            run = s.scalar(
                select(m.ScanRun).where(m.ScanRun.id == run_id).options(
                    selectinload(m.ScanRun.findings).selectinload(m.FindingRow.evidence),
                    selectinload(m.ScanRun.technologies), selectinload(m.ScanRun.dependencies),
                )
            )
            if run is None:
                return None
            findings = []
            for row in sorted(run.findings, key=lambda r: r.finding_id):
                f = Finding.model_validate(row.data)
                f.evidence = [
                    Evidence(type=e.type, description=e.description, file=e.file, line=e.line, end_line=e.end_line,
                             snippet=e.snippet, redacted=e.redacted, data=e.data or {})
                    for e in row.evidence
                ]
                findings.append(f)
            return ScanReport(
                run_id=run.id, command=run.command, target=run.target, profile=run.profile, status=run.status,
                started_at=run.started_at, finished_at=run.finished_at, settings=run.settings or {},
                modules=[ModuleResult.model_validate(x) for x in run.modules or []],
                findings=findings,
                technologies=[Technology.model_validate(t.data) for t in run.technologies],
                dependencies=[
                    Dependency(name=d.name, ecosystem=d.ecosystem, version=d.version, constraint=d.constraint,
                               direct=d.direct, dev=d.dev, locked=d.locked, source_file=d.source_file, line=d.line)
                    for d in run.dependencies
                ],
                notes=list(run.notes or []),
            )
