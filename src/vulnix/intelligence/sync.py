"""Synchronization of the local intelligence store with the upstream sources.

``SyncManager`` decides *what* to fetch (incremental cursors, cache age, budgets) and records every run in
the store; the collectors do the fetching and parsing. A failing source never stops the others. Nothing
here mirrors a whole upstream database: NVD and EPSS are only refreshed for CVEs the cache already knows,
and OSV only for package versions that were looked up before.
"""

from __future__ import annotations

import os
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from vulnix.core.config import Settings
from vulnix.core.errors import RateLimitedError, VulnixError
from vulnix.database.session import utcnow
from vulnix.intelligence.collectors.cveorg import CveOrgCollector
from vulnix.intelligence.collectors.epss import EpssCollector, chunk_ids
from vulnix.intelligence.collectors.exploitdb import ExploitDbCollector
from vulnix.intelligence.collectors.ghsa import GhsaCollector
from vulnix.intelligence.collectors.kev import KevCollector
from vulnix.intelligence.collectors.nvd import NvdCollector
from vulnix.intelligence.collectors.osv import OsvCollector
from vulnix.intelligence.http import IntelHttpClient
from vulnix.intelligence.records import SyncResult
from vulnix.intelligence.store import IntelStore
from vulnix.utils.redact import redact_text

DEFAULT_ORDER = ("kev", "exploitdb", "epss", "osv", "nvd", "cveorg", "ghsa")
ALIASES = {"github": "ghsa", "gh": "ghsa", "github-advisories": "ghsa", "cve.org": "cveorg", "cve": "cveorg",
           "edb": "exploitdb", "exploit-db": "exploitdb", "cisa": "kev", "cisa-kev": "kev", "first": "epss"}
SOURCE_HOSTS = {"nvd": "services.nvd.nist.gov", "osv": "api.osv.dev", "ghsa": "api.github.com", "kev": "www.cisa.gov",
                "epss": "api.first.org", "exploitdb": "gitlab.com", "cveorg": "cveawg.mitre.org"}
CVEORG_RUN_CAP = 400  # official records fetched per `intel update` run (one request each)
CVEORG_CONCURRENCY = 8
NVD_FIRST_RUN_CAP = 50  # CVE lookups on the first NVD sync (one request each, 6 s apart without a key)
GHSA_MAX_PAGES = 5
GHSA_FIRST_RUN_DAYS = 7
_ISO = "%Y-%m-%dT%H:%M:%S"
_FRACTION = re.compile(r"\.(\d{6})\d+")


@dataclass
class _Run:
    """Mutable outcome of one source run; ``persisted`` turns a later failure into 'partial'."""

    status: str = "ok"
    added: int = 0
    updated: int = 0
    error: str | None = None
    persisted: bool = False
    retrieved: int = 0
    invalid: int = 0
    not_found: int = 0
    details: dict[str, Any] = field(default_factory=dict)
    cursor: dict[str, Any] | None = None

    def count(self, added_updated: tuple[int, int], retrieved: int | None = None) -> None:
        """Record a persisted batch. ``retrieved`` = records received from the source for that batch."""
        self.added += added_updated[0]
        self.updated += added_updated[1]
        self.retrieved += sum(added_updated) if retrieved is None else retrieved
        self.persisted = True

    @property
    def skipped(self) -> int:
        """Records received but not written because the stored copy was already current."""
        return max(0, self.retrieved - self.added - self.updated - self.invalid)

    def degrade(self, message: str) -> None:
        self.status, self.error = "partial", self.error or message


def _stamp_key(value: str | None) -> str | None:
    """OSV prints ``modified`` with micro- or nanosecond precision depending on the endpoint; compare at µs."""
    return _FRACTION.sub(r".\1", value) if value else value


def _safe_error(exc: BaseException) -> str:
    secrets = [v for k, v in os.environ.items() if v and len(v) >= 8 and ("KEY" in k or "TOKEN" in k)]
    text = str(exc) or type(exc).__name__
    return redact_text(f"{type(exc).__name__}: {text}" if not isinstance(exc, VulnixError) else text, secrets)[:500]


class SyncManager:
    def __init__(self, store: IntelStore, settings: Settings, *, client: IntelHttpClient | None = None) -> None:
        self.store = store
        self.settings = settings
        self._owns_client = client is None
        self.client = client or IntelHttpClient(store, settings)
        self.ttl = timedelta(hours=settings.intel.cache_ttl_hours)
        self.nvd = NvdCollector(self.client, settings)
        self.osv = OsvCollector(self.client, settings)
        self.ghsa = GhsaCollector(self.client, settings)
        self.kev = KevCollector(self.client)
        self.epss = EpssCollector(self.client)
        self.exploitdb = ExploitDbCollector(self.client)
        self.cveorg = CveOrgCollector(self.client)

    async def aclose(self) -> None:
        if self._owns_client:
            await self.client.aclose()

    # ------------------------------------------------------------------ public operations
    async def update(self, sources: list[str] | None = None, *, full: bool = False) -> list[SyncResult]:
        """Refresh the requested sources (default: all, in DEFAULT_ORDER). ``full`` ignores cursors/validators."""
        handlers: dict[str, Callable[[_Run, bool], Awaitable[None]]] = {
            "kev": self._sync_kev, "exploitdb": self._sync_exploitdb, "epss": self._sync_epss,
            "osv": self._sync_osv, "nvd": self._sync_nvd, "ghsa": self._sync_ghsa, "cveorg": self._sync_cveorg,
        }
        requested = [ALIASES.get(n.strip().lower(), n.strip().lower()) for n in sources] if sources else []
        names = list(dict.fromkeys(requested)) if requested else list(DEFAULT_ORDER)
        unknown = [n for n in names if n not in handlers]
        if unknown:
            raise VulnixError(f"unknown intelligence source: {', '.join(sorted(unknown))}")
        results: list[SyncResult] = []
        for name in names:
            handler = handlers[name]
            results.append(await self._run(name, lambda run, h=handler: h(run, full)))
        return results

    async def query_packages(self, packages: list[tuple[str, str, str]]) -> SyncResult:
        """Make sure advisories for these exact (ecosystem, name, version) triples are in the store."""
        if self.settings.no_network:
            return SyncResult(source="osv", status="skipped", details={"note": "network disabled"})
        stale: list[tuple[str, str, str]] = []
        for package in dict.fromkeys(packages):
            age = self.store.lookup_age(*package)
            if age is None or age >= self.ttl:
                stale.append(package)
        if not stale:
            return SyncResult(source="osv", status="ok", details={"queried": 0, "fresh": len(set(packages))})
        return await self._run("osv", lambda run: self._osv_refresh(run, stale, force=False))

    async def enrich_cves(
        self, cve_ids: list[str], *, nvd_budget: int | None = None, cveorg_budget: int | None = 60
    ) -> SyncResult:
        """EPSS for CVEs whose score is missing or stale; NVD and CVE.org records for CVEs that have none (budgeted)."""
        if self.settings.no_network:
            return SyncResult(source="enrich", status="skipped", details={"note": "network disabled"})
        parts: list[SyncResult] = []
        need_epss = self.store.cves_missing_epss(cve_ids, self.ttl)
        if need_epss:
            parts.append(await self._run("epss", lambda run: self._epss_fetch(run, need_epss)))
        need_nvd = self.store.cves_missing_nvd(cve_ids)
        over_budget = 0
        if nvd_budget is not None:
            need_nvd, over_budget = need_nvd[:max(0, nvd_budget)], max(0, len(need_nvd) - max(0, nvd_budget))
        if need_nvd:
            parts.append(await self._run("nvd", lambda run: self._nvd_fetch_ids(run, need_nvd)))
        need_org = self.store.cves_missing_cveorg(cve_ids)
        if cveorg_budget is not None:
            need_org = need_org[:max(0, cveorg_budget)]
        if need_org:
            parts.append(await self._run("cveorg", lambda run: self._cveorg_fetch(run, need_org)))
        result = SyncResult(source="enrich", status="ok", details={"nvd_over_budget": over_budget})
        errors = [f"{p.source}: {p.error}" for p in parts if p.error]
        for part in parts:
            result.added, result.updated = result.added + part.added, result.updated + part.updated
            result.requests += part.requests
            result.details[part.source] = part.status
        if errors:
            all_failed = all(p.status == "failed" for p in parts)
            result.status, result.error = ("failed" if all_failed else "partial"), "; ".join(errors)
        return result

    async def fetch_keyword(self, term: str, limit: int = 25) -> SyncResult:
        """NVD keyword search; the matching CVEs are stored."""
        if self.settings.no_network:
            return SyncResult(source="nvd", status="skipped", details={"note": "network disabled"})

        async def work(run: _Run) -> None:
            records = await self.nvd.fetch_keyword(term, limit)
            run.count(self.store.upsert_cves(records))
            run.details["matched"] = [r.cve_id for r in records]

        return await self._run("nvd", work)

    async def fetch_product(self, vendor: str | None, product: str, version: str) -> SyncResult:
        """NVD CVEs whose configurations match this product version (CPE virtualMatchString); stored."""
        if self.settings.no_network:
            return SyncResult(source="nvd", status="skipped", details={"note": "network disabled"})

        async def work(run: _Run) -> None:
            records = await self.nvd.fetch_product(vendor, product, version)
            run.count(self.store.upsert_cves(records), retrieved=len(records))
            run.details.update(product=f"{vendor or '*'}:{product}:{version}", matched=len(records))

        return await self._run("nvd", work)

    # ------------------------------------------------------------------ run bookkeeping
    async def _run(self, source: str, work: Callable[[_Run], Awaitable[None]]) -> SyncResult:
        if self.settings.no_network:
            return SyncResult(source=source, status="skipped", details={"note": "network disabled"})
        history_id = self.store.begin_sync(source)
        before = self.client.request_count
        run = _Run()
        try:
            await work(run)
        except Exception as exc:  # noqa: BLE001 - one source must never stop the others
            limited = isinstance(exc, RateLimitedError) and source == "ghsa"
            run.status = "partial" if (run.persisted or limited) else "failed"
            run.error = _safe_error(exc)
            run.cursor = run.cursor if run.status == "partial" else None
        requests = self.client.request_count - before
        if run.not_found:
            run.details["not_found"] = run.not_found
        rate_limit = self.client.rate_limits.get(SOURCE_HOSTS.get(source, ""))
        self.store.finish_sync(history_id, run.status, added=run.added, updated=run.updated, requests=requests,
                               error=run.error, details=run.details, cursor=run.cursor, retrieved=run.retrieved,
                               skipped=run.skipped, invalid=run.invalid, rate_limit=rate_limit)
        return SyncResult(source=source, status=run.status, added=run.added, updated=run.updated,
                          requests=requests, retrieved=run.retrieved, skipped=run.skipped, invalid=run.invalid,
                          error=run.error, details=run.details)

    # ------------------------------------------------------------------ per-source strategies
    async def _sync_kev(self, run: _Run, full: bool) -> None:
        not_modified, meta, records = await self.kev.fetch(conditional=not full)
        if not_modified:
            run.status = "not_modified"
            return
        run.count(self.store.apply_kev(records), retrieved=len(records))
        run.details["entries"] = len(records)
        run.cursor = {k: meta[k] for k in ("catalogVersion", "dateReleased") if k in meta}

    async def _sync_exploitdb(self, run: _Run, full: bool) -> None:
        not_modified, records, malformed, duplicates = await self.exploitdb.fetch(conditional=not full)
        if not_modified:
            run.status = "not_modified"
            return
        run.count(self.store.replace_exploits(records), retrieved=len(records) + malformed + duplicates)
        run.invalid += malformed
        run.details.update(entries=len(records), malformed_rows=malformed, duplicate_rows_merged=duplicates)

    async def _sync_epss(self, run: _Run, full: bool) -> None:
        ids = self.store.all_cve_ids()
        await self._epss_fetch(run, ids if full else self.store.cves_missing_epss(ids, self.ttl))

    async def _epss_fetch(self, run: _Run, cve_ids: list[str]) -> None:
        run.details["requested"] = len(cve_ids)
        for chunk in chunk_ids(cve_ids):
            records = await self.epss.fetch_chunk(chunk)
            run.count(self.store.upsert_epss(records), retrieved=len(records))
            run.not_found += len(chunk) - len({r.cve_id for r in records})  # CVEs EPSS has no score for

    async def _sync_osv(self, run: _Run, full: bool) -> None:
        await self._osv_refresh(run, self.store.package_lookups(), force=full)

    async def _osv_refresh(self, run: _Run, packages: list[tuple[str, str, str]], *, force: bool) -> None:
        run.details["queried"] = len(packages)
        if not packages:
            return
        found = await self.osv.query_batch(packages)
        upstream = {vuln_id: modified for vulns in found for vuln_id, modified in vulns}
        stored = self.store.advisory_modified(list(upstream))
        wanted = [i for i, mod in upstream.items()
                  if force or i not in stored or _stamp_key(stored[i]) != _stamp_key(mod)]
        errors: list[str] = []
        records = await self.osv.fetch_vulns(wanted, errors=errors)
        if records:
            run.count(self.store.upsert_advisories(records), retrieved=len(records))
        run.retrieved += len(upstream) - len(wanted)  # listed by OSV, stored copy already current
        run.details.update(advisories=len(upstream), fetched=len(records))
        missing = set(wanted) - {r.advisory_id for r in records}
        for package, vulns in zip(packages, found, strict=True):
            ids = [vuln_id for vuln_id, _ in vulns]
            if not missing.intersection(ids):  # incomplete packages are retried on the next lookup
                self.store.record_lookup(*package, ids)
                run.persisted = True
        if errors:
            run.degrade(redact_text(f"{len(errors)} advisory detail request(s) failed; first: {errors[0]}")[:500])

    async def _sync_nvd(self, run: _Run, full: bool) -> None:
        now = utcnow().replace(microsecond=0)
        since = self.store.get_cursor("nvd").get("last_modified_end")
        if full or not isinstance(since, str):
            missing = self.store.cves_without_nvd()
            if not full and len(missing) > NVD_FIRST_RUN_CAP:
                run.details["note"] = (f"first NVD sync capped at {NVD_FIRST_RUN_CAP} of {len(missing)} cached CVEs "
                                       "without NVD data; the rest are fetched on demand")
                missing = missing[:NVD_FIRST_RUN_CAP]
            await self._nvd_fetch_ids(run, missing)
            run.cursor = {"last_modified_end": now.strftime(_ISO)}
            return
        try:
            start = datetime.strptime(since, _ISO)
        except ValueError as exc:
            raise VulnixError("stored NVD cursor is not a timestamp; run with --full to reset it") from exc
        known = set(self.store.all_cve_ids())
        seen = 0
        async for page in self.nvd.fetch_modified(start, now):
            seen += len(page)
            keep = [r for r in page if r.cve_id in known]
            run.retrieved += len(page) - len(keep)  # modified upstream but not tracked locally: skipped
            if keep:
                run.count(self.store.upsert_cves(keep), retrieved=len(keep))
        run.details.update(modified_upstream=seen, window_start=since)
        run.cursor = {"last_modified_end": now.strftime(_ISO)}

    async def _nvd_fetch_ids(self, run: _Run, cve_ids: list[str]) -> None:
        run.details["requested"] = len(cve_ids)
        for cve_id in cve_ids:
            records = await self.nvd.fetch_cves([cve_id])
            run.count(self.store.upsert_cves(records), retrieved=len(records))
            run.not_found += 0 if records else 1

    async def _sync_ghsa(self, run: _Run, full: bool) -> None:
        since = self.store.get_cursor("ghsa").get("updated_since")
        if full or not isinstance(since, str):
            since = (utcnow() - timedelta(days=GHSA_FIRST_RUN_DAYS)).strftime(_ISO) + "Z"
        run.details["since"] = since
        pages = 0
        async for page in self.ghsa.fetch_updated(since, max_pages=GHSA_MAX_PAGES):
            pages += 1
            if not page:
                continue
            run.count(self.store.upsert_advisories(page), retrieved=len(page))
            stamps = [r.modified for r in page if r.modified]
            if stamps:  # pages arrive oldest-update first, so the newest stamp seen is a safe resume point
                run.cursor = {"updated_since": max(stamps)}
        if pages >= GHSA_MAX_PAGES:
            run.details["note"] = f"stopped after {GHSA_MAX_PAGES} pages; the next run resumes from the cursor"


    async def _sync_cveorg(self, run: _Run, full: bool) -> None:
        """Official CVE.org records for cached CVEs that have none yet (all cached CVEs with ``full``)."""
        ids = self.store.all_cve_ids() if full else self.store.cves_missing_cveorg()
        if len(ids) > CVEORG_RUN_CAP:
            run.details["note"] = (f"fetched {CVEORG_RUN_CAP} of {len(ids)} pending records this run; "
                                   "run again to continue")
            ids = ids[:CVEORG_RUN_CAP]
        await self._cveorg_fetch(run, ids)

    async def _cveorg_fetch(self, run: _Run, cve_ids: list[str]) -> None:
        import asyncio

        run.details["requested"] = len(cve_ids)
        gate = asyncio.Semaphore(CVEORG_CONCURRENCY)
        errors: list[str] = []

        async def one(cve_id: str):
            async with gate:
                try:
                    return cve_id, await self.cveorg.fetch(cve_id), None
                except VulnixError as exc:
                    return cve_id, None, exc

        for start in range(0, len(cve_ids), 50):  # persist in batches so a later failure keeps earlier work
            results = await asyncio.gather(*(one(c) for c in cve_ids[start:start + 50]))
            records = []
            for cve_id, record, exc in results:
                if exc is not None:
                    if "CVE record" in str(exc) or "record state" in str(exc) or "not a CVE record" in str(exc):
                        run.invalid += 1
                        run.retrieved += 1
                    else:
                        errors.append(f"{cve_id}: {_safe_error(exc)}")
                elif record is None:
                    run.not_found += 1  # reserved or nonexistent: CVE Services has no public record
                else:
                    records.append(record)
            if records:
                run.count(self.store.upsert_cveorg(records), retrieved=len(records))
        if errors:
            if not run.persisted:
                raise VulnixError(f"{len(errors)} request(s) failed; first: {errors[0]}")
            run.degrade(f"{len(errors)} request(s) failed; first: {errors[0]}"[:500])


__all__ = ["ALIASES", "DEFAULT_ORDER", "SyncManager"]
