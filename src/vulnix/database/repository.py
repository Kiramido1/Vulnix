"""Persistence of scan runs (projects, assets, inventory, findings, evidence)."""

from __future__ import annotations

from sqlalchemy import insert, select
from sqlalchemy.orm import selectinload

from vulnix.core.config import PROFILES
from vulnix.core.orchestrator import ModuleResult, ScanReport, risk_order
from vulnix.database import models as m
from vulnix.database.session import Database, utcnow
from vulnix.models import Dependency, Evidence, Finding, Technology


class ScanRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def ensure_profiles(self) -> None:
        with self.db.session() as s:
            have = set(s.scalars(select(m.ScanProfile.name)))
            missing = [{"name": n, "settings": v, "builtin": True} for n, v in PROFILES.items() if n not in have]
            if missing:
                s.execute(insert(m.ScanProfile).prefix_with("OR IGNORE"), missing)

    def assign_ids(self, findings: list[Finding], project_identifier: str) -> None:
        """Number findings so that an id means the same finding in every scan of a project.

        A finding seen in an earlier scan of the project (same fingerprint) keeps the id it had then,
        also when it was absent from scans in between. Findings that are new to the project are
        numbered after the highest id the project has used, in the order given. Ids of findings that
        were fixed are never handed to a different finding.
        """
        with self.db.session() as s:
            rows = s.execute(
                select(m.FindingRow.fingerprint, m.FindingRow.finding_id, m.FindingRow.scan_run_id)
                .join(m.ScanRun, m.FindingRow.scan_run_id == m.ScanRun.id)
                .join(m.Project, m.ScanRun.project_id == m.Project.id)
                .where(m.Project.identifier == project_identifier)
                .order_by(m.FindingRow.scan_run_id)
            ).all()
        known: dict[str, str] = {}
        taken: set[str] = set()
        for fingerprint, finding_id, _run in rows:
            # Scans stored before ids were stable may reuse one id for different findings: first use wins.
            if fingerprint not in known and finding_id not in taken:
                known[fingerprint] = finding_id
            taken.add(finding_id)
        highest = max((int(i.rsplit("-", 1)[-1]) for i in taken if i.rsplit("-", 1)[-1].isdigit()), default=0)
        for f in findings:
            if f.fingerprint in known:
                f.finding_id = known[f.fingerprint]
            else:
                highest += 1
                f.finding_id = f"SEC-{highest:05d}"

    def save(self, report: ScanReport, *, project_identifier: str, project_name: str, asset_type: str) -> int:
        """Store a finished scan atomically; returns the scan run id."""
        self.ensure_profiles()
        with self.db.session() as s:
            # OR IGNORE + re-select: two scans of the same project may be saving at the same moment.
            s.execute(insert(m.Project).prefix_with("OR IGNORE"),
                      [{"name": project_name, "identifier": project_identifier, "created_at": utcnow()}])
            project = s.scalar(select(m.Project).where(m.Project.identifier == project_identifier))
            s.execute(insert(m.Asset).prefix_with("OR IGNORE"),
                      [{"project_id": project.id, "type": asset_type, "identifier": report.target}])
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
            for row in run.findings:
                f = Finding.model_validate(row.data)
                f.evidence = [
                    Evidence(type=e.type, description=e.description, file=e.file, line=e.line, end_line=e.end_line,
                             snippet=e.snippet, redacted=e.redacted, data=e.data or {})
                    for e in row.evidence
                ]
                findings.append(f)
            findings.sort(key=risk_order)  # ids are stable per finding, so they no longer encode the rank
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
