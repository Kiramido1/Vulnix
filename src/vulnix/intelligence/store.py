"""Local intelligence store: the only code that reads/writes the intelligence tables."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from sqlalchemy import String, cast, delete, func, insert, or_, select
from sqlalchemy.orm import Session, selectinload

from vulnix.database import models as m
from vulnix.database.session import Database, utcnow
from vulnix.intelligence.records import (
    AdvisoryRecord,
    AffectedPackage,
    CpeMatch,
    CveOrgRecord,
    CveRecord,
    EpssRecord,
    ExploitRecord,
    KevRecord,
)

SOURCES: dict[str, str] = {
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "osv": "https://api.osv.dev/v1",
    "ghsa": "https://api.github.com/advisories",
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss": "https://api.first.org/data/v1/epss",
    "cveorg": "https://cveawg.mitre.org/api/cve/",
    "exploitdb": "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
}

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def normalize_name(ecosystem: str, name: str) -> str:
    """Canonical package key per ecosystem naming rules."""
    eco = ecosystem.split(":")[0]
    name = name.strip()
    if eco == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503
    if eco in ("npm", "Packagist", "NuGet", "crates.io", "RubyGems"):
        return name.lower()
    return name  # Maven (group:artifact) and Go module paths are case-sensitive


def is_cve_id(value: str) -> bool:
    return bool(_CVE_RE.match(value.upper()))


class IntelStore:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.ensure_sources()

    # ------------------------------------------------------------------ sources / sync history
    def ensure_sources(self) -> None:
        with self.db.session() as s:
            existing = set(s.scalars(select(m.IntelligenceSource.name)))
            missing = [{"name": n, "url": u, "status": "never", "consecutive_failures": 0, "record_count": 0, "cursor": {}}
                       for n, u in SOURCES.items() if n not in existing]
            if missing:  # OR IGNORE: another process may be seeding the same rows right now
                s.execute(insert(m.IntelligenceSource).prefix_with("OR IGNORE"), missing)

    def begin_sync(self, source: str) -> int:
        with self.db.session() as s:
            src = s.get(m.IntelligenceSource, source)
            src.last_attempt = utcnow()
            row = m.SynchronizationHistory(source=source, started_at=utcnow(), status="running")
            s.add(row)
            s.flush()
            return row.id

    def finish_sync(
        self,
        history_id: int,
        status: str,
        *,
        added: int = 0,
        updated: int = 0,
        requests: int = 0,
        error: str | None = None,
        details: dict[str, Any] | None = None,
        cursor: dict[str, Any] | None = None,
        retrieved: int = 0,
        skipped: int = 0,
        invalid: int = 0,
        rate_limit: dict[str, Any] | None = None,
    ) -> None:
        with self.db.session() as s:
            row = s.get(m.SynchronizationHistory, history_id)
            row.finished_at, row.status = utcnow(), status
            row.added, row.updated, row.requests = added, updated, requests
            row.error, row.details = error, details or {}
            row.retrieved, row.skipped, row.invalid = retrieved, skipped, invalid
            src = s.get(m.IntelligenceSource, row.source)
            if status in ("ok", "not_modified"):
                src.status, src.last_success, src.last_error, src.consecutive_failures = "ok", utcnow(), None, 0
            elif status == "partial":
                src.status, src.last_error = "degraded", error
            else:
                src.status, src.last_error = "failed", error
                src.consecutive_failures += 1
            if rate_limit:
                src.rate_limit = rate_limit
            if cursor is not None:
                src.cursor = {**(src.cursor or {}), **cursor}
            src.record_count = self._count(s, row.source)

    @staticmethod
    def _count(s: Session, source: str) -> int:
        if source == "nvd":
            return s.scalar(select(func.count()).select_from(m.Cve).where(m.Cve.nvd_synced_at.is_not(None))) or 0
        if source == "epss":
            return s.scalar(select(func.count()).select_from(m.Cve).where(m.Cve.epss_score.is_not(None))) or 0
        if source == "kev":
            return s.scalar(select(func.count()).select_from(m.Cve).where(m.Cve.kev.is_(True))) or 0
        if source == "exploitdb":
            return s.scalar(select(func.count()).select_from(m.Exploit)) or 0
        if source == "cveorg":
            return s.scalar(select(func.count()).select_from(m.CveOrgRow)) or 0
        return s.scalar(select(func.count()).select_from(m.Advisory).where(m.Advisory.source == source)) or 0

    def get_cursor(self, source: str) -> dict[str, Any]:
        with self.db.session() as s:
            return dict(s.get(m.IntelligenceSource, source).cursor or {})

    def source_status(self) -> list[dict[str, Any]]:
        """Health of every source plus the counters of its most recent run."""
        with self.db.session() as s:
            out = []
            for r in s.scalars(select(m.IntelligenceSource).order_by(m.IntelligenceSource.name)):
                last = s.scalar(
                    select(m.SynchronizationHistory).where(m.SynchronizationHistory.source == r.name)
                    .order_by(m.SynchronizationHistory.id.desc()).limit(1)
                )
                out.append({
                    "name": r.name, "url": r.url, "status": r.status, "last_attempt": r.last_attempt,
                    "last_success": r.last_success, "last_error": r.last_error,
                    "consecutive_failures": r.consecutive_failures, "record_count": r.record_count,
                    "cursor": dict(r.cursor or {}), "rate_limit": dict(r.rate_limit or {}) or None,
                    "last_run": None if last is None else {
                        "status": last.status, "started_at": last.started_at, "finished_at": last.finished_at,
                        "retrieved": last.retrieved, "added": last.added, "updated": last.updated,
                        "skipped": last.skipped, "invalid": last.invalid, "requests": last.requests,
                        "error": last.error,
                    },
                })
            return out

    def sync_history(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.db.session() as s:
            q = select(m.SynchronizationHistory).order_by(m.SynchronizationHistory.id.desc()).limit(limit)
            return [
                {"source": r.source, "started_at": r.started_at, "finished_at": r.finished_at, "status": r.status,
                 "retrieved": r.retrieved, "added": r.added, "updated": r.updated, "skipped": r.skipped,
                 "invalid": r.invalid, "requests": r.requests, "error": r.error}
                for r in s.scalars(q)
            ]

    # ------------------------------------------------------------------ writes
    def upsert_cves(self, records: list[CveRecord]) -> tuple[int, int]:
        """Insert/update NVD CVE data. EPSS and KEV columns are left untouched."""
        added = updated = 0
        with self.db.session() as s:
            for rec in {r.cve_id: r for r in records}.values():
                row = s.get(m.Cve, rec.cve_id)
                if row is None:
                    row = m.Cve(cve_id=rec.cve_id)
                    s.add(row)
                    added += 1
                elif row.nvd_synced_at is not None and row.last_modified == rec.last_modified:
                    continue  # unchanged upstream: no duplicate work
                else:
                    updated += 1
                row.description, row.published, row.last_modified = rec.description, rec.published, rec.last_modified
                row.vuln_status = rec.vuln_status
                row.cvss_score, row.cvss_vector = rec.cvss_score, rec.cvss_vector
                row.cvss_version, row.cvss_source, row.severity = rec.cvss_version, rec.cvss_source, rec.severity
                row.cwes, row.references = rec.cwes, rec.references
                row.nvd_synced_at = utcnow()
                row.cpe_matches = [
                    m.CveCpeMatch(
                        criteria=c.criteria, part=c.part, vendor=c.vendor, product=c.product, version=c.version,
                        vulnerable=c.vulnerable,
                        version_start_including=c.version_start_including,
                        version_start_excluding=c.version_start_excluding,
                        version_end_including=c.version_end_including,
                        version_end_excluding=c.version_end_excluding,
                    )
                    for c in rec.cpe_matches
                ]
        return added, updated

    def upsert_cveorg(self, records: list[CveOrgRecord]) -> tuple[int, int]:
        """Store official CVE.org records. NVD columns of the ``cves`` row are never touched."""
        added = updated = 0
        with self.db.session() as s:
            for rec in {r.cve_id: r for r in records}.values():
                if s.get(m.Cve, rec.cve_id) is None:
                    s.add(m.Cve(cve_id=rec.cve_id))  # anchor row so the CVE is known to lookups
                row = s.get(m.CveOrgRow, rec.cve_id)
                if row is None:
                    row = m.CveOrgRow(cve_id=rec.cve_id, state=rec.state, data={}, fetched_at=utcnow())
                    s.add(row)
                    added += 1
                elif row.date_updated == rec.date_updated and row.state == rec.state:
                    row.fetched_at = utcnow()
                    continue
                else:
                    updated += 1
                row.state, row.date_updated, row.cna = rec.state, rec.date_updated, rec.cna
                row.data, row.fetched_at = rec.model_dump(mode="json"), utcnow()
        return added, updated

    def get_cveorg(self, cve_ids: list[str]) -> dict[str, CveOrgRecord]:
        ids = sorted({c.upper() for c in cve_ids})
        if not ids:
            return {}
        with self.db.session() as s:
            rows = s.scalars(select(m.CveOrgRow).where(m.CveOrgRow.cve_id.in_(ids)))
            return {row.cve_id: CveOrgRecord.model_validate(row.data) for row in rows}

    def cves_missing_cveorg(self, cve_ids: list[str] | None = None, max_age: timedelta | None = None) -> list[str]:
        """CVE ids (default: every cached CVE) with no CVE.org record, or one older than ``max_age``."""
        with self.db.session() as s:
            ids = sorted({c.upper() for c in cve_ids}) if cve_ids is not None else sorted(s.scalars(select(m.Cve.cve_id)))
            q = select(m.CveOrgRow.cve_id)
            if max_age is not None:
                q = q.where(m.CveOrgRow.fetched_at > utcnow() - max_age)
            have = set(s.scalars(q))
        return [c for c in ids if c not in have]

    def upsert_epss(self, records: list[EpssRecord]) -> tuple[int, int]:
        added = updated = 0
        with self.db.session() as s:
            for rec in records:
                row = s.get(m.Cve, rec.cve_id)
                if row is None:
                    row = m.Cve(cve_id=rec.cve_id)
                    s.add(row)
                    added += 1
                else:
                    updated += 1
                row.epss_score, row.epss_percentile, row.epss_date = rec.score, rec.percentile, rec.date
                row.epss_synced_at = utcnow()
        return added, updated

    def apply_kev(self, records: list[KevRecord]) -> tuple[int, int]:
        """Replace the KEV flags with the given full catalog (entries removed upstream are cleared)."""
        added = updated = 0
        current = {r.cve_id: r for r in records}
        with self.db.session() as s:
            for row in s.scalars(select(m.Cve).where(m.Cve.kev.is_(True))):
                if row.cve_id not in current:
                    row.kev = False
                    row.kev_date_added = row.kev_due_date = row.kev_name = None
                    row.kev_vendor = row.kev_product = row.kev_required_action = row.kev_ransomware = None
            for rec in current.values():
                row = s.get(m.Cve, rec.cve_id)
                if row is None:
                    row = m.Cve(cve_id=rec.cve_id)
                    s.add(row)
                if not row.kev:
                    added += 1
                elif (row.kev_due_date, row.kev_name) != (rec.due_date, rec.name):
                    updated += 1
                row.kev = True
                row.kev_date_added, row.kev_due_date, row.kev_name = rec.date_added, rec.due_date, rec.name
                row.kev_vendor, row.kev_product = rec.vendor, rec.product
                row.kev_required_action, row.kev_ransomware = rec.required_action, rec.ransomware
        return added, updated

    def upsert_advisories(self, records: list[AdvisoryRecord]) -> tuple[int, int]:
        added = updated = 0
        with self.db.session() as s:
            for rec in {r.advisory_id: r for r in records}.values():
                row = s.scalar(select(m.Advisory).where(m.Advisory.advisory_id == rec.advisory_id))
                if row is None:
                    row = m.Advisory(advisory_id=rec.advisory_id, source=rec.source, fetched_at=utcnow())
                    s.add(row)
                    added += 1
                elif row.modified == rec.modified and row.modified is not None and row.source == rec.source:
                    row.fetched_at = utcnow()
                    continue
                elif row.source == "osv" and rec.source == "ghsa":
                    continue  # OSV carries structured ranges for the same GHSA id; keep the richer record
                else:
                    updated += 1
                row.source = rec.source
                row.summary, row.details, row.severity = rec.summary, rec.details, rec.severity
                row.cvss_score, row.cvss_vector = rec.cvss_score, rec.cvss_vector
                row.published, row.modified, row.withdrawn = rec.published, rec.modified, rec.withdrawn
                row.aliases, row.cwes, row.references = rec.aliases, rec.cwes, rec.references
                row.cve_ids = sorted({c.upper() for c in rec.cve_ids if is_cve_id(c)})
                row.fetched_at = utcnow()
                row.affected = [
                    m.AdvisoryAffected(
                        ecosystem=a.ecosystem.split(":")[0], package=normalize_name(a.ecosystem, a.package),
                        ranges=a.ranges, versions=a.versions, range_text=a.range_text, fixed=a.fixed,
                    )
                    for a in rec.affected
                ]
        return added, updated

    def replace_exploits(self, records: list[ExploitRecord]) -> tuple[int, int]:
        """Synchronize the exploit table with a full Exploit-DB metadata snapshot."""
        added = updated = 0
        incoming = {r.edb_id: r for r in records}
        with self.db.session() as s:
            existing = {row.edb_id: row for row in s.scalars(select(m.Exploit).options(selectinload(m.Exploit.cves)))}
            stale = set(existing) - set(incoming)
            if stale:
                s.execute(delete(m.Exploit).where(m.Exploit.edb_id.in_(stale)))
            for edb_id, rec in incoming.items():
                row = existing.get(edb_id)
                if row is None:
                    row = m.Exploit(edb_id=edb_id, title=rec.title)
                    s.add(row)
                    added += 1
                elif (row.date_updated, row.title, row.codes) == (rec.date_updated, rec.title, rec.codes):
                    continue
                else:
                    updated += 1
                row.title, row.file_path = rec.title, rec.file_path
                row.date_published, row.date_updated, row.author = rec.date_published, rec.date_updated, rec.author
                row.type, row.platform, row.port, row.verified = rec.type, rec.platform, rec.port, rec.verified
                row.codes, row.tags = rec.codes, rec.tags
                row.source_url, row.application_url = rec.source_url, rec.application_url
                row.cves = [m.ExploitCve(cve_id=c) for c in sorted(set(rec.cve_ids))]
        return added, updated

    def record_lookup(self, ecosystem: str, package: str, version: str, advisory_ids: list[str]) -> None:
        key = normalize_name(ecosystem, package)
        with self.db.session() as s:
            row = s.scalar(
                select(m.PackageLookup).where(
                    m.PackageLookup.ecosystem == ecosystem, m.PackageLookup.package == key, m.PackageLookup.version == version
                )
            )
            if row is None:
                row = m.PackageLookup(ecosystem=ecosystem, package=key, version=version)
                s.add(row)
            row.checked_at, row.advisory_ids = utcnow(), sorted(advisory_ids)

    # ------------------------------------------------------------------ reads
    def lookup_age(self, ecosystem: str, package: str, version: str) -> timedelta | None:
        """How long ago this exact package version was checked online (None = never)."""
        with self.db.session() as s:
            row = s.scalar(
                select(m.PackageLookup).where(
                    m.PackageLookup.ecosystem == ecosystem,
                    m.PackageLookup.package == normalize_name(ecosystem, package),
                    m.PackageLookup.version == version,
                )
            )
            return None if row is None else utcnow() - row.checked_at

    def advisory_modified(self, advisory_ids: list[str]) -> dict[str, str | None]:
        """advisory_id -> stored ``modified`` stamp, for incremental detail fetches."""
        if not advisory_ids:
            return {}
        with self.db.session() as s:
            q = select(m.Advisory.advisory_id, m.Advisory.modified).where(m.Advisory.advisory_id.in_(advisory_ids))
            return {a: mod for a, mod in s.execute(q)}

    def advisories_for_package(self, ecosystem: str, package: str) -> list[AdvisoryRecord]:
        """All non-withdrawn advisories that name this package. Range matching is the caller's job."""
        key = normalize_name(ecosystem, package)
        with self.db.session() as s:
            q = (
                select(m.Advisory)
                .join(m.AdvisoryAffected)
                .where(m.AdvisoryAffected.ecosystem == ecosystem.split(":")[0], m.AdvisoryAffected.package == key)
                .where(m.Advisory.withdrawn.is_(None))
                .options(selectinload(m.Advisory.affected))
                .distinct()
            )
            out = []
            for row in s.scalars(q):
                rec = self._advisory(row)
                rec.affected = [a for a in rec.affected if normalize_name(a.ecosystem, a.package) == key
                                and a.ecosystem == ecosystem.split(":")[0]]
                out.append(rec)
            return out

    def get_advisory(self, advisory_id: str) -> AdvisoryRecord | None:
        with self.db.session() as s:
            row = s.scalar(
                select(m.Advisory).where(m.Advisory.advisory_id == advisory_id).options(selectinload(m.Advisory.affected))
            )
            return self._advisory(row) if row else None

    def advisories_for_cve(self, cve_id: str) -> list[AdvisoryRecord]:
        with self.db.session() as s:
            q = select(m.Advisory).where(cast(m.Advisory.cve_ids, String).like(f'%"{cve_id.upper()}"%')).options(selectinload(m.Advisory.affected))
            return [r for r in (self._advisory(row) for row in s.scalars(q)) if cve_id.upper() in r.cve_ids]

    def get_cve(self, cve_id: str) -> CveRecord | None:
        return self.get_cves([cve_id]).get(cve_id.upper())

    def get_cves(self, cve_ids: list[str]) -> dict[str, CveRecord]:
        ids = sorted({c.upper() for c in cve_ids})
        if not ids:
            return {}
        with self.db.session() as s:
            q = select(m.Cve).where(m.Cve.cve_id.in_(ids)).options(selectinload(m.Cve.cpe_matches))
            return {rec.cve_id: rec for rec in self._cves(s, list(s.scalars(q)))}

    def cves_missing_nvd(self, cve_ids: list[str]) -> list[str]:
        ids = sorted({c.upper() for c in cve_ids})
        with self.db.session() as s:
            have = set(s.scalars(select(m.Cve.cve_id).where(m.Cve.cve_id.in_(ids), m.Cve.nvd_synced_at.is_not(None))))
        return [c for c in ids if c not in have]

    def cves_missing_epss(self, cve_ids: list[str], max_age: timedelta) -> list[str]:
        ids = sorted({c.upper() for c in cve_ids})
        cutoff = utcnow() - max_age
        with self.db.session() as s:
            fresh = set(s.scalars(select(m.Cve.cve_id).where(m.Cve.cve_id.in_(ids), m.Cve.epss_synced_at > cutoff)))
        return [c for c in ids if c not in fresh]

    def all_cve_ids(self) -> list[str]:
        """Every CVE id present in the cache, whatever source introduced it."""
        with self.db.session() as s:
            return list(s.scalars(select(m.Cve.cve_id).order_by(m.Cve.cve_id)))

    def cves_without_nvd(self) -> list[str]:
        """Cached CVE ids (from KEV/EPSS/advisories) that have no NVD data yet."""
        with self.db.session() as s:
            return list(s.scalars(select(m.Cve.cve_id).where(m.Cve.nvd_synced_at.is_(None)).order_by(m.Cve.cve_id)))

    def package_lookups(self) -> list[tuple[str, str, str]]:
        """(ecosystem, package, version) of every package version checked online so far."""
        with self.db.session() as s:
            q = select(m.PackageLookup.ecosystem, m.PackageLookup.package, m.PackageLookup.version).order_by(m.PackageLookup.id)
            return [(e, p, v) for e, p, v in s.execute(q)]

    def cves_for_product(self, product: str, vendor: str | None = None) -> list[CveRecord]:
        """CVEs whose NVD configuration names this CPE product (application part only)."""
        with self.db.session() as s:
            sub = select(m.CveCpeMatch.cve_id).where(m.CveCpeMatch.product == product.lower(), m.CveCpeMatch.part == "a")
            if vendor:
                sub = sub.where(m.CveCpeMatch.vendor == vendor.lower())
            q = select(m.Cve).where(m.Cve.cve_id.in_(sub.distinct())).options(selectinload(m.Cve.cpe_matches))
            return self._cves(s, list(s.scalars(q)))

    def exploits_for_cves(self, cve_ids: list[str]) -> dict[str, list[ExploitRecord]]:
        ids = sorted({c.upper() for c in cve_ids})
        out: dict[str, list[ExploitRecord]] = {}
        if not ids:
            return out
        with self.db.session() as s:
            q = (
                select(m.ExploitCve.cve_id, m.Exploit)
                .join(m.Exploit, m.Exploit.edb_id == m.ExploitCve.edb_id)
                .where(m.ExploitCve.cve_id.in_(ids))
                .options(selectinload(m.Exploit.cves))
            )
            for cve_id, row in s.execute(q):
                out.setdefault(cve_id, []).append(self._exploit(row))
        return out

    def search_exploits(self, term: str, limit: int = 50) -> list[ExploitRecord]:
        """Offline exploit search by title words, CVE id or EDB id."""
        term = term.strip()
        with self.db.session() as s:
            q = select(m.Exploit).options(selectinload(m.Exploit.cves))
            if is_cve_id(term):
                q = q.join(m.ExploitCve).where(m.ExploitCve.cve_id == term.upper())
            elif term.isdigit():
                q = q.where(m.Exploit.edb_id == int(term))
            else:
                for word in term.split():
                    q = q.where(m.Exploit.title.ilike(f"%{_like(word)}%", escape="\\"))
            q = q.order_by(m.Exploit.date_published.desc()).limit(limit)
            return [self._exploit(row) for row in s.scalars(q)]

    def search(self, term: str, limit: int = 50) -> dict[str, list[Any]]:
        """Offline keyword search across cached CVEs and advisories."""
        like = f"%{_like(term.strip())}%"
        with self.db.session() as s:
            cq = (
                select(m.Cve)
                .where(or_(m.Cve.description.ilike(like, escape="\\"), m.Cve.kev_product.ilike(like, escape="\\"),
                           m.Cve.cve_id.in_(select(m.CveCpeMatch.cve_id).where(m.CveCpeMatch.product == term.strip().lower()))))
                .options(selectinload(m.Cve.cpe_matches))
                .order_by(m.Cve.published.desc())
                .limit(limit)
            )
            aq = (
                select(m.Advisory)
                .where(or_(m.Advisory.summary.ilike(like, escape="\\"),
                           m.Advisory.id.in_(select(m.AdvisoryAffected.advisory_pk).where(
                               m.AdvisoryAffected.package.ilike(like, escape="\\")))))
                .options(selectinload(m.Advisory.affected))
                .order_by(m.Advisory.published.desc())
                .limit(limit)
            )
            return {"cves": self._cves(s, list(s.scalars(cq))), "advisories": [self._advisory(r) for r in s.scalars(aq)]}

    # ------------------------------------------------------------------ http cache
    def cache_get(self, key: str) -> dict[str, Any] | None:
        with self.db.session() as s:
            row = s.get(m.HttpCache, key)
            if row is None:
                return None
            return {"url": row.url, "status": row.status, "etag": row.etag, "last_modified": row.last_modified,
                    "fetched_at": row.fetched_at, "expires_at": row.expires_at, "body": row.body,
                    "fresh": row.expires_at > utcnow()}

    def cache_put(self, key: str, url: str, status: int, body: bytes, *, ttl: timedelta,
                  etag: str | None = None, last_modified: str | None = None) -> None:
        with self.db.session() as s:
            row = s.get(m.HttpCache, key)
            if row is None:
                row = m.HttpCache(key=key, url=url, status=status, body=body, fetched_at=utcnow(), expires_at=utcnow() + ttl)
                s.add(row)
            row.url, row.status, row.body = url, status, body
            row.etag, row.last_modified = etag, last_modified
            row.fetched_at, row.expires_at = utcnow(), utcnow() + ttl

    def cache_touch(self, key: str, ttl: timedelta) -> None:
        with self.db.session() as s:
            if row := s.get(m.HttpCache, key):
                row.expires_at = utcnow() + ttl

    def cache_purge(self, older_than: timedelta = timedelta(days=30)) -> int:
        """Drop cache entries that expired more than ``older_than`` ago."""
        with self.db.session() as s:
            res = s.execute(delete(m.HttpCache).where(m.HttpCache.expires_at < utcnow() - older_than))
            return res.rowcount or 0

    # ------------------------------------------------------------------ mapping
    def _cves(self, s: Session, rows: list[m.Cve]) -> list[CveRecord]:
        """Map rows to records and reconcile each with its CVE.org record when one is cached."""
        ids = [row.cve_id for row in rows]
        org = {}
        if ids:
            org = {r.cve_id: CveOrgRecord.model_validate(r.data)
                   for r in s.scalars(select(m.CveOrgRow).where(m.CveOrgRow.cve_id.in_(ids)))}
        return [reconcile(self._cve(row), org.get(row.cve_id)) for row in rows]

    @staticmethod
    def _cve(row: m.Cve) -> CveRecord:
        return CveRecord(
            cve_id=row.cve_id, description=row.description, published=row.published, last_modified=row.last_modified,
            vuln_status=row.vuln_status, cvss_score=row.cvss_score, cvss_vector=row.cvss_vector,
            cvss_version=row.cvss_version, cvss_source=row.cvss_source, severity=row.severity,
            cwes=list(row.cwes or []), references=list(row.references or []),
            cpe_matches=[
                CpeMatch(criteria=c.criteria, vulnerable=c.vulnerable,
                         version_start_including=c.version_start_including, version_start_excluding=c.version_start_excluding,
                         version_end_including=c.version_end_including, version_end_excluding=c.version_end_excluding)
                for c in row.cpe_matches
            ],
            epss_score=row.epss_score, epss_percentile=row.epss_percentile, epss_date=row.epss_date,
            kev=bool(row.kev), kev_date_added=row.kev_date_added, kev_due_date=row.kev_due_date,
            kev_name=row.kev_name, kev_required_action=row.kev_required_action,
            kev_vendor=row.kev_vendor, kev_product=row.kev_product, kev_ransomware=row.kev_ransomware,
            has_nvd_data=row.nvd_synced_at is not None,
        )

    @staticmethod
    def _advisory(row: m.Advisory) -> AdvisoryRecord:
        return AdvisoryRecord(
            advisory_id=row.advisory_id, source=row.source, summary=row.summary, details=row.details,
            severity=row.severity, cvss_score=row.cvss_score, cvss_vector=row.cvss_vector,
            published=row.published, modified=row.modified, withdrawn=row.withdrawn,
            aliases=list(row.aliases or []), cve_ids=list(row.cve_ids or []), cwes=list(row.cwes or []),
            references=list(row.references or []),
            affected=[
                AffectedPackage(ecosystem=a.ecosystem, package=a.package, ranges=list(a.ranges or []),
                                versions=list(a.versions or []), range_text=a.range_text, fixed=list(a.fixed or []))
                for a in row.affected
            ],
        )

    @staticmethod
    def _exploit(row: m.Exploit) -> ExploitRecord:
        return ExploitRecord(
            edb_id=row.edb_id, title=row.title, file_path=row.file_path, date_published=row.date_published,
            date_updated=row.date_updated, author=row.author, type=row.type, platform=row.platform, port=row.port,
            verified=bool(row.verified), codes=row.codes, tags=row.tags, source_url=row.source_url,
            application_url=row.application_url, cve_ids=[c.cve_id for c in row.cves],
        )


def reconcile(rec: CveRecord, org: CveOrgRecord | None) -> CveRecord:
    """Merge the NVD view of a CVE with the official CVE.org record without losing detail.

    Precedence: NVD keeps every field it supplies (its CVSS assessment, CPE configurations and
    analysed description are the more detailed data). CVE.org fills what NVD lacks and always
    supplies CNA attribution and record state. ``provenance`` names the source of each field.
    A record rejected by either source is flagged ``rejected``.
    """
    prov: dict[str, str] = {}
    if rec.has_nvd_data:
        for name in ("description", "cvss_score", "published"):
            if getattr(rec, name) is not None:
                prov[name] = "nvd"
        if rec.cwes:
            prov["cwes"] = "nvd"
    nvd_rejected = (rec.vuln_status or "").strip().lower() == "rejected"
    if org is not None:
        rec.state, rec.cna = org.state, org.cna
        prov["state"] = prov["cna"] = "cve.org"
        if not rec.description and org.description:
            rec.description, prov["description"] = org.description, "cve.org"
        if rec.cvss_score is None and org.cvss_score is not None:
            rec.cvss_score, rec.cvss_vector, rec.cvss_version = org.cvss_score, org.cvss_vector, org.cvss_version
            rec.cvss_source = f"{org.cvss_provider or 'CNA'} (via CVE.org)"
            prov["cvss_score"] = "cve.org"
        if not rec.published and org.date_published:
            rec.published, prov["published"] = org.date_published, "cve.org"
        extra = [c for c in org.cwes if c not in rec.cwes]
        if extra:
            prov["cwes"] = "nvd+cve.org" if rec.cwes else "cve.org"
            rec.cwes = rec.cwes + extra
        if org.references:
            seen = set(rec.references)
            rec.references = rec.references + [u for u in org.references if u not in seen]
    rec.rejected = nvd_rejected or (org is not None and org.state == "REJECTED")
    if rec.epss_score is not None:
        prov["epss"] = "epss"
    if rec.kev:
        prov["kev"] = "kev"
    rec.provenance = prov
    return rec


def _like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


__all__ = ["SOURCES", "IntelStore", "is_cve_id", "normalize_name", "reconcile"]
