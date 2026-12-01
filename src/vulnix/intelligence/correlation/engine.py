"""Correlation engine: detected components -> advisories -> CVE / EPSS / KEV / exploit intelligence.

Every result is traceable: a finding records which advisory matched, the affected range that was
evaluated, the reason the version matcher gave, and which sources contributed each datum.

Classification rules (deliberately conservative):

* exact version from a lockfile inside an affected range        -> CONFIRMED
* exact pin in a manifest (not proof of what is installed)      -> POTENTIAL
* only a declared range that admits affected versions            -> UNVERIFIED_ADVISORY
* range data that cannot be evaluated (GIT ranges, odd versions) -> UNVERIFIED_ADVISORY
* version outside every affected range                           -> no finding (counted in a note)

A public exploit or KEV entry is attached as a tag; it never changes the status.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vulnix.core.config import Settings
from vulnix.core.errors import VulnixError
from vulnix.intelligence import versions as V
from vulnix.intelligence.records import AdvisoryRecord, CveRecord, ExploitRecord
from vulnix.intelligence.store import IntelStore, normalize_name
from vulnix.models import (
    Category,
    Component,
    Confidence,
    Dependency,
    Evidence,
    EvidenceType,
    Finding,
    FindingStatus,
    Intel,
    Severity,
)
from vulnix.utils.logging import get_logger

log = get_logger("correlation")

# Without a key NVD allows 5 requests / 30 s, far too few to cover a project in one scan. Fetching "a few
# per scan" made the score of an unchanged finding move from one scan to the next as records trickled in,
# so a scan without a key fetches none: its CVSS comes from CVE.org (CNA / ADP) and the advisories, which
# are complete after a single scan. NVD records already in the cache (`vulnix intel update`) are still used.
NVD_BUDGET_WITHOUT_KEY = 0
NVD_BUDGET_WITH_KEY = 100


@dataclass
class _Hit:
    """One vulnerability (alias group) affecting one package version."""

    advisories: list[AdvisoryRecord] = field(default_factory=list)
    verdict: V.Verdict = V.Verdict.UNKNOWN
    range_text: str | None = None
    fixed: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def cve_ids(self) -> list[str]:
        return sorted({c for a in self.advisories for c in a.cve_ids})

    @property
    def advisory_ids(self) -> list[str]:
        return sorted({a.advisory_id for a in self.advisories})


@dataclass
class CorrelationStats:
    packages: int = 0
    packages_with_version: int = 0
    advisories_evaluated: int = 0
    not_affected: int = 0
    notes: list[str] = field(default_factory=list)


class Correlator:
    def __init__(self, store: IntelStore, settings: Settings, sync: object | None = None) -> None:
        self.store = store
        self.settings = settings
        self._sync = sync
        self.stats = CorrelationStats()

    # ------------------------------------------------------------------ intelligence refresh
    def _sync_manager(self):
        if self._sync is None:
            from vulnix.intelligence.sync import SyncManager

            self._sync = SyncManager(self.store, self.settings)
        return self._sync

    @property
    def _online(self) -> bool:
        return not self.settings.no_network and self.settings.intel.online_lookup

    async def _refresh_packages(self, deps: list[Dependency]) -> None:
        # Exact versions are queried by version; range-only declarations ask for the package's full advisory
        # list (version ""), which is then evaluated against the declared constraint locally.
        packages = sorted({(d.ecosystem.value, d.name, d.version or "") for d in deps})
        if not packages:
            return
        if not self._online:
            never = [p for p in packages if self.store.lookup_age(*p) is None]
            if never:
                self.stats.notes.append(
                    f"Offline: {len(never)} of {len(packages)} package versions have never been checked against OSV; "
                    "results use only the local cache. Run a scan with network access (or `vulnix intel update`) to refresh."
                )
            return
        try:
            result = await self._sync_manager().query_packages(packages)
            if result.status in ("failed", "partial"):
                self.stats.notes.append(f"OSV lookup {result.status}: {result.error}. Dependency results may be incomplete.")
        except VulnixError as exc:
            self.stats.notes.append(f"OSV lookup failed ({exc}); dependency results use only the local cache.")

    async def _enrich(self, cve_ids: list[str]) -> None:
        if not cve_ids or not self._online:
            return
        import os

        has_key = bool(os.environ.get(self.settings.intel.nvd_api_key_env))
        budget = NVD_BUDGET_WITH_KEY if has_key else NVD_BUDGET_WITHOUT_KEY
        missing = self.store.cves_missing_nvd(cve_ids)
        # Spend the limited NVD budget on what matters most: known-exploited CVEs first.
        cached = self.store.get_cves(missing)
        ordered = sorted(missing, key=lambda c: (not (cached.get(c) and cached[c].kev), c), reverse=False)
        try:
            # CVE.org has no anonymous rate limit worth budgeting for, so every record is fetched in this
            # scan: a cap here made the CVSS source (and so the score) of the same finding differ between
            # two scans of an unchanged project. Only NVD stays budgeted.
            result = await self._sync_manager().enrich_cves(ordered, nvd_budget=budget, cveorg_budget=None)
            if result.status in ("failed", "partial") and result.error:
                self.stats.notes.append(f"CVE enrichment {result.status}: {result.error}")
        except VulnixError as exc:
            self.stats.notes.append(f"CVE enrichment failed ({exc}); CVSS/EPSS shown only where cached.")
        if has_key and len(missing) > budget:
            self.stats.notes.append(
                f"NVD details fetched for {budget} of {len(missing)} uncached CVEs (rate limit). CVSS for the rest "
                "comes from CVE.org or the advisory; run `vulnix intel update --source nvd` to complete."
            )

    # ------------------------------------------------------------------ dependencies
    async def correlate_dependencies(self, deps: list[Dependency]) -> list[Finding]:
        """Match dependencies against advisory ranges and enrich the results."""
        locked_names = {(d.ecosystem, normalize_name(d.ecosystem.value, d.name)) for d in deps if d.version}
        # A bare constraint is only interesting when no resolved version of that package is known.
        relevant = [
            d for d in deps
            if d.version or (d.constraint and (d.ecosystem, normalize_name(d.ecosystem.value, d.name)) not in locked_names)
        ]
        self.stats.packages = len({(d.ecosystem, d.name, d.version or d.constraint) for d in relevant})
        self.stats.packages_with_version = len({(d.ecosystem, d.name, d.version) for d in relevant if d.version})
        await self._refresh_packages(relevant)

        grouped: dict[tuple[str, str, str | None, str | None], list[Dependency]] = {}
        for d in relevant:
            key = (d.ecosystem.value, normalize_name(d.ecosystem.value, d.name), d.version, None if d.version else d.constraint)
            grouped.setdefault(key, []).append(d)

        pending: list[tuple[list[Dependency], _Hit]] = []
        advisory_cache: dict[tuple[str, str], list[AdvisoryRecord]] = {}
        for (eco, name, version, constraint), group in grouped.items():
            if (eco, name) not in advisory_cache:
                advisory_cache[(eco, name)] = self.store.advisories_for_package(eco, name)
            for hit in self._evaluate(eco, version, constraint, advisory_cache[(eco, name)]):
                pending.append((group, hit))

        all_cves = sorted({c for _, hit in pending for c in hit.cve_ids})
        await self._enrich(all_cves)
        cves = self.store.get_cves(all_cves)
        exploits = self.store.exploits_for_cves(all_cves)
        findings = [self._dependency_finding(group, hit, cves, exploits) for group, hit in pending]
        if self.stats.not_affected:
            self.stats.notes.append(
                f"{self.stats.not_affected} advisories were evaluated and do not affect the resolved versions "
                "(patched / outside the affected range); they are not listed as findings."
            )
        return findings

    def _evaluate(self, eco: str, version: str | None, constraint: str | None, advisories: list[AdvisoryRecord]) -> list[_Hit]:
        """Evaluate every advisory for one package version; merge aliases of the same vulnerability."""
        hits: dict[str, _Hit] = {}
        alias_to_key: dict[str, str] = {}
        for adv in advisories:
            self.stats.advisories_evaluated += 1
            verdict, range_text, fixed, reason = self._match_advisory(eco, version, constraint, adv)
            if verdict is V.Verdict.NOT_AFFECTED:
                self.stats.not_affected += 1
                continue
            identities = [adv.advisory_id, *adv.aliases, *adv.cve_ids]
            key = next((alias_to_key[i] for i in identities if i in alias_to_key), adv.advisory_id)
            for i in identities:
                alias_to_key[i] = key
            hit = hits.setdefault(key, _Hit(verdict=verdict))
            hit.advisories.append(adv)
            if verdict is V.Verdict.AFFECTED:  # one definite match outweighs an alias with unusable range data
                hit.verdict = V.Verdict.AFFECTED
            hit.range_text = hit.range_text or range_text
            hit.fixed = sorted(set(hit.fixed) | set(fixed), key=lambda v: _safe_key(eco, v))
            hit.reasons.append(f"{adv.advisory_id}: {reason}")
        return list(hits.values())

    @staticmethod
    def _match_advisory(
        eco: str, version: str | None, constraint: str | None, adv: AdvisoryRecord
    ) -> tuple[V.Verdict, str | None, list[str], str]:
        verdicts: list[V.Match] = []
        for aff in adv.affected:
            if version is None:
                if constraint and (aff.ranges or aff.versions):
                    verdict = V.constraint_may_include_affected(eco, constraint, aff.ranges, aff.versions)
                    reason = (
                        f"declared constraint '{constraint}' is provably outside the affected range"
                        if verdict is V.Verdict.NOT_AFFECTED
                        else f"declared constraint '{constraint}' may resolve to an affected version; no resolved version is known"
                    )
                    verdicts.append(V.Match(verdict, V.describe_osv_ranges(aff.ranges) or None, list(aff.fixed), reason))
                else:
                    verdicts.append(V.Match(V.Verdict.UNKNOWN, aff.range_text, list(aff.fixed), "no resolved version is known"))
            elif aff.ranges or aff.versions:
                verdicts.append(V.match_osv(eco, version, aff.ranges, aff.versions))
            else:
                verdicts.append(V.match_range_text(eco, version, aff.range_text, aff.fixed[0] if aff.fixed else None))
        if not verdicts:
            return V.Verdict.UNKNOWN, None, [], "advisory lists the package without affected-version data"
        for wanted in (V.Verdict.AFFECTED, V.Verdict.UNKNOWN):
            for mt in verdicts:
                if mt.verdict is wanted:
                    fixed = sorted({f for x in verdicts for f in x.fixed}, key=lambda v: _safe_key(eco, v))
                    return mt.verdict, mt.range_text, fixed, mt.reason
        return V.Verdict.NOT_AFFECTED, verdicts[0].range_text, [], verdicts[0].reason

    def _dependency_finding(
        self, group: list[Dependency], hit: _Hit, cves: dict[str, CveRecord], exploits: dict[str, list[ExploitRecord]]
    ) -> Finding:
        dep = group[0]
        eco = dep.ecosystem.value
        locked = any(d.locked for d in group)
        if hit.verdict is V.Verdict.AFFECTED and locked:
            status, confidence = FindingStatus.CONFIRMED, Confidence.HIGH
            basis = f"Version {dep.version} is resolved in a lockfile and lies inside the advisory's affected range."
        elif hit.verdict is V.Verdict.AFFECTED:
            status, confidence = FindingStatus.POTENTIAL, Confidence.MEDIUM
            basis = (
                f"Version {dep.version} is pinned in a manifest and lies inside the affected range, but no lockfile "
                "confirms what is actually installed."
            )
        else:
            status, confidence = FindingStatus.UNVERIFIED_ADVISORY, Confidence.LOW
            basis = "An advisory exists for this package but it could not be established that this version is affected; verify manually."
        intel = build_intel(hit.cve_ids, hit.advisories, cves, exploits)
        intel.affected_range, intel.fixed_versions = hit.range_text, hit.fixed
        severity = intel.original_severity or Severity.MEDIUM
        primary = (hit.cve_ids or hit.advisory_ids)[0]
        summary = next((a.summary for a in hit.advisories if a.summary), None) or "known vulnerability"
        shown_version = dep.version or f"(declared {dep.constraint})"
        fix = V.nearest_fix(eco, dep.version, hit.fixed) if dep.version and hit.fixed else (hit.fixed[0] if hit.fixed else None)
        direct = next((d.direct for d in group if d.direct is not None), None)
        chain = next((d.parents for d in group if d.parents), [])
        remediation = (
            f"Upgrade {dep.name} to {fix} or later." if fix else "No fixed version is recorded in the advisory; consult the references."
        )
        if direct is False and chain:
            remediation += f" It is a transitive dependency (required by {', '.join(chain[:3])}); upgrade the parent or add an override."
        evidence = [
            Evidence(
                type=EvidenceType.MANIFEST, file=d.source_file, line=d.line,
                description=("lockfile-resolved" if d.locked else "declared") + f" dependency {d.name} {d.version or d.constraint}",
                data={"locked": d.locked, "direct": d.direct, "dev": d.dev, "constraint": d.constraint, "parents": d.parents[:10]},
            )
            for d in _unique_sources(group)
        ]
        evidence.append(
            Evidence(
                type=EvidenceType.INTELLIGENCE, description="advisory range evaluation",
                data={"advisories": hit.advisory_ids, "affected_range": hit.range_text, "fixed_versions": hit.fixed,
                      "verdict": hit.verdict.value, "reasons": hit.reasons[:6], "sources": intel.sources},
            )
        )
        tags = _tags(intel)
        if all(d.dev for d in group):
            tags.append("dev-dependency")
        cwes = sorted({c for a in hit.advisories for c in a.cwes} | {c for cid in hit.cve_ids if cid in cves for c in cves[cid].cwes})
        return Finding(
            rule_id="DEP-VULN", title=f"{dep.name} {shown_version}: {summary[:140]} ({primary})",
            category=Category.DEPENDENCY, component=Component.DEPENDENCY, severity=severity, confidence=confidence,
            status=status, target=f"{eco}:{dep.name}@{dep.version or dep.constraint}", cve_ids=hit.cve_ids, cwe_ids=cwes,
            package=dep.name, package_version=dep.version, ecosystem=eco,
            description=f"{summary}. {basis}" + (f" Affected range: {hit.range_text}." if hit.range_text else ""),
            impact=_impact(intel), remediation=remediation, evidence=evidence, tags=tags, intel=intel,
            references=_references(hit, cves),
        )

    # ------------------------------------------------------------------ products (server software)
    async def correlate_product(
        self, vendor: str | None, product: str, version: str, *, display_name: str, target: str,
        runtime: bool, evidence: Evidence, vendor_revision: bool = False,
    ) -> list[Finding]:
        """Match an observed product version against NVD CPE configurations."""
        if self._online:
            try:
                result = await self._sync_manager().fetch_product(vendor, product, version)
                if result.status == "failed":
                    self.stats.notes.append(
                        f"NVD product lookup for {display_name} failed ({result.error}); using cached data only."
                    )
            except VulnixError as exc:
                self.stats.notes.append(f"NVD product lookup for {display_name} failed ({exc}); using cached data only.")
        candidates = self.store.cves_for_product(product, vendor)
        matched: list[tuple[CveRecord, V.Match]] = []
        for cve in candidates:
            if cve.rejected:
                continue  # withdrawn CVE ids are never reported
            results = [
                V.match_cpe(version, c) for c in cve.cpe_matches
                if c.product == product and (vendor is None or c.vendor == vendor) and c.vulnerable
            ]
            best = next((r for r in results if r.verdict is V.Verdict.AFFECTED), None)
            if best:
                matched.append((cve, best))
        ids = [c.cve_id for c, _ in matched]
        await self._enrich(ids)
        cves = self.store.get_cves(ids)
        exploits = self.store.exploits_for_cves(ids)
        findings = []
        for cve, mt in matched:
            cve = cves.get(cve.cve_id, cve)
            intel = build_intel([cve.cve_id], [], cves, exploits)
            intel.affected_range, intel.fixed_versions = mt.range_text, mt.fixed
            if vendor_revision or not runtime:
                status, confidence = FindingStatus.POTENTIAL, Confidence.LOW if vendor_revision else Confidence.MEDIUM
                caveat = (
                    " The version carries a distribution package revision: the vendor may have backported the fix, "
                    "so confirm against the distribution's security tracker."
                    if vendor_revision else " The version was read from configuration, not from the running service."
                )
            else:
                status, confidence = FindingStatus.RUNTIME_EXPOSURE_CONFIRMED, Confidence.MEDIUM
                caveat = (
                    " The version was reported by the running service itself; banners can be altered and "
                    "distributions backport fixes without changing the upstream version, so confirm before acting."
                )
            findings.append(
                Finding(
                    rule_id="RUNTIME-CVE", title=f"{display_name} {version} is in the affected range of {cve.cve_id}",
                    category=Category.WEB_SERVER, component=Component.SERVER,
                    severity=intel.original_severity or Severity.MEDIUM, confidence=confidence, status=status,
                    target=target, cve_ids=[cve.cve_id], cwe_ids=cve.cwes, package=display_name, package_version=version,
                    description=(cve.description or "")[:600] + caveat, impact=_impact(intel),
                    remediation=(f"Upgrade {display_name} to {mt.fixed[0]} or later." if mt.fixed
                                 else f"Upgrade {display_name} to a version outside the affected range ({mt.range_text})."),
                    evidence=[evidence, Evidence(type=EvidenceType.INTELLIGENCE, description="NVD CPE configuration match",
                                                 data={"cpe_product": f"{vendor or '*'}:{product}", "affected_range": mt.range_text,
                                                       "reason": mt.reason, "sources": intel.sources})],
                    tags=_tags(intel), intel=intel,
                    references=[f"https://nvd.nist.gov/vuln/detail/{cve.cve_id}", *cve.references[:4]],
                )
            )
        return findings


# ---------------------------------------------------------------------- shared helpers
def build_intel(
    cve_ids: list[str], advisories: list[AdvisoryRecord], cves: dict[str, CveRecord], exploits: dict[str, list[ExploitRecord]]
) -> Intel:
    """Assemble the intelligence block, recording which source supplied each datum."""
    intel = Intel(advisory_ids=sorted({a.advisory_id for a in advisories}))
    sources: set[str] = {a.source for a in advisories}
    records = [cves[c] for c in cve_ids if c in cves and not cves[c].rejected]
    intel.rejected_cves = sorted(c for c in cve_ids if c in cves and cves[c].rejected)
    intel.cna = next((r.cna for r in records if r.cna), None)
    if any(r.state for r in records):
        sources.add("cve.org")
    scored = [r for r in records if r.cvss_score is not None and (r.has_nvd_data or r.provenance.get("cvss_score"))]
    if scored:
        top = max(scored, key=lambda r: r.cvss_score or 0)
        intel.cvss_score, intel.cvss_vector = top.cvss_score, top.cvss_vector
        intel.cvss_version = top.cvss_version
        if top.provenance.get("cvss_score") == "cve.org":
            intel.cvss_source = f"{top.cvss_source}, CVSS v{top.cvss_version or '?'}"
        else:
            intel.cvss_source = f"NVD ({top.cvss_source or 'nvd'}, CVSS v{top.cvss_version or '?'})"
            sources.add("nvd")
    else:
        adv_scored = [a for a in advisories if a.cvss_score is not None]
        if adv_scored:
            top_a = max(adv_scored, key=lambda a: a.cvss_score or 0)
            intel.cvss_score, intel.cvss_vector = top_a.cvss_score, top_a.cvss_vector
            intel.cvss_source = f"{top_a.source.upper()} advisory {top_a.advisory_id}"
    if intel.cvss_score is not None:
        intel.original_severity = Severity.from_cvss(intel.cvss_score)
    else:
        stated = [Severity(a.severity.upper()) for a in advisories if a.severity and a.severity.upper() in Severity.__members__]
        if stated:
            intel.original_severity = max(stated, key=lambda s: s.rank)
            intel.cvss_source = "advisory severity label (no CVSS score available)"
    epss = [r for r in records if r.epss_score is not None]
    if epss:
        top_e = max(epss, key=lambda r: r.epss_score or 0)
        intel.epss_score, intel.epss_percentile = top_e.epss_score, top_e.epss_percentile
        intel.epss_date = top_e.epss_date
        sources.add("epss")
    kev = [r for r in records if r.kev]
    if kev:
        intel.known_exploited = True
        intel.kev_date_added, intel.kev_due_date = kev[0].kev_date_added, kev[0].kev_due_date
        intel.kev_required_action, intel.kev_ransomware = kev[0].kev_required_action, kev[0].kev_ransomware
        sources.add("kev")
    for cid in cve_ids:
        for e in exploits.get(cid, []):
            intel.public_exploits.append(
                {"edb_id": e.edb_id, "title": e.title, "type": e.type, "platform": e.platform,
                 "verified": e.verified, "date": e.date_published, "cve": cid, "url": e.url}
            )
    if intel.public_exploits:
        sources.add("exploitdb")
    intel.sources = sorted(sources)
    return intel


def _tags(intel: Intel) -> list[str]:
    tags = []
    if intel.known_exploited:
        tags.append("KNOWN_EXPLOITED")
    if intel.public_exploits:
        tags.append("PUBLIC_EXPLOIT_AVAILABLE")
    return tags


def _impact(intel: Intel) -> str:
    parts = []
    if intel.known_exploited:
        parts.append("Listed in the CISA Known Exploited Vulnerabilities catalog: it has been exploited in the wild.")
    if intel.public_exploits:
        parts.append(
            f"{len(intel.public_exploits)} public exploit record(s) exist in Exploit-DB. "
            "This raises the likelihood of attack but does not prove this deployment is exploitable."
        )
    if intel.epss_score is not None:
        parts.append(f"EPSS estimates a {intel.epss_score:.1%} probability of exploitation activity in the next 30 days.")
    if not parts:
        parts.append("Impact depends on whether the vulnerable functionality is reachable in this application.")
    return " ".join(parts)


def _references(hit: _Hit, cves: dict[str, CveRecord]) -> list[str]:
    refs = [f"https://osv.dev/vulnerability/{a.advisory_id}" for a in hit.advisories if a.source == "osv"]
    refs += [f"https://github.com/advisories/{a.advisory_id}" for a in hit.advisories if a.advisory_id.startswith("GHSA-")]
    refs += [f"https://nvd.nist.gov/vuln/detail/{c}" for c in hit.cve_ids]
    for a in hit.advisories:
        refs += a.references[:4]
    return list(dict.fromkeys(r for r in refs if r.startswith(("http://", "https://"))))[:12]


def _unique_sources(group: list[Dependency]) -> list[Dependency]:
    seen: set[tuple[str, int | None]] = set()
    out = []
    for d in sorted(group, key=lambda d: (d.source_file.count("/"), not d.locked, d.source_file)):
        if (d.source_file, d.line) not in seen:
            seen.add((d.source_file, d.line))
            out.append(d)
    return out[:8]


def _safe_key(eco: str, version: str):
    try:
        return (0, V.version_key(eco, version))
    except (V.InvalidVersion, ValueError, TypeError):
        return (1, version)
