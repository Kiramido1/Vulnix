"""Correlation engine regression tests (offline: the store is seeded by hand, nothing is fetched)."""

from __future__ import annotations

import pytest

from vulnix.core.orchestrator import finalize_findings
from vulnix.core.scanner import ScanContext
from vulnix.intelligence.correlation.engine import Correlator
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
from vulnix.models import (
    Confidence,
    Dependency,
    Ecosystem,
    Evidence,
    EvidenceType,
    FindingClass,
    FindingStatus,
    Severity,
)


def adv(advisory_id, package, ranges, *, eco="PyPI", source="osv", cves=(), aliases=(), severity=None, cvss=None, summary="flaw", fixed=(), **kw):
    return AdvisoryRecord(
        advisory_id=advisory_id, source=source, summary=summary, modified="2026-01-01", cve_ids=list(cves), aliases=list(aliases) + list(cves),
        severity=severity, cvss_score=cvss, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if cvss else None,
        cwes=["CWE-89"], references=["https://example.org/advisory"],
        affected=[AffectedPackage(ecosystem=eco, package=package, ranges=ranges, fixed=list(fixed), **kw)],
    )


def osv_range(intro, fix):
    return [{"type": "ECOSYSTEM", "events": [{"introduced": intro}, {"fixed": fix}]}]


def locked(name="Django", version="3.2.0", eco=Ecosystem.PYPI, **kw):
    return Dependency(name=name, ecosystem=eco, version=version, locked=True, direct=True, source_file="poetry.lock", line=12, **kw)


@pytest.fixture
def offline(settings):
    settings.no_network = True
    return settings


@pytest.fixture
def seeded(store):
    store.upsert_advisories([
        adv("GHSA-aaaa-aaaa-aaaa", "django", osv_range("3.2", "3.2.13"), cves=["CVE-2022-0001"], cvss=9.8, summary="SQL injection", fixed=["3.2.13"]),
        adv("PYSEC-2022-1", "Django", osv_range("3.2", "3.2.13"), cves=["CVE-2022-0001"], summary="SQL injection (pysec)", fixed=["3.2.13"]),
        adv("GHSA-bbbb-bbbb-bbbb", "django", osv_range("4.0", "4.0.4"), cves=["CVE-2022-0002"], severity="HIGH", fixed=["4.0.4"]),
        adv("GHSA-cccc-cccc-cccc", "django", [{"type": "GIT", "events": [{"introduced": "abc"}, {"fixed": "def"}]}], severity="MEDIUM"),
    ])
    store.upsert_cves([CveRecord(cve_id="CVE-2022-0001", description="nvd text", cvss_score=9.1, cvss_version="3.1", cvss_source="nvd@nist.gov",
                                 cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", last_modified="x", cwes=["CWE-89"])])
    store.upsert_epss([EpssRecord(cve_id="CVE-2022-0001", score=0.42, percentile=0.97, date="2026-11-30")])
    store.apply_kev([KevRecord(cve_id="CVE-2022-0001", name="Django SQLi", date_added="2022-05-01", due_date="2022-05-22", required_action="Apply updates", ransomware="Unknown")])
    store.replace_exploits([ExploitRecord(edb_id=50001, title="Django 3.2 - SQLi", type="webapps", platform="python", verified=True, cve_ids=["CVE-2022-0001"])])
    store.upsert_cveorg([CveOrgRecord(cve_id="CVE-2022-0001", state="PUBLISHED", cna="djangoproject")])
    return store


async def run(store, settings, deps):
    correlator = Correlator(store, settings)
    return await correlator.correlate_dependencies(deps), correlator


async def test_lockfile_version_in_range_is_confirmed_with_full_traceable_intel(seeded, offline):
    findings, _ = await run(seeded, offline, [locked()])
    by_cve = {tuple(f.cve_ids): f for f in findings}
    f = by_cve[("CVE-2022-0001",)]
    assert f.status is FindingStatus.CONFIRMED and f.confidence is Confidence.HIGH and f.severity is Severity.CRITICAL
    assert (f.package, f.package_version, f.ecosystem, f.target) == ("Django", "3.2.0", "PyPI", "PyPI:Django@3.2.0")
    i = f.intel
    assert i.advisory_ids == ["GHSA-aaaa-aaaa-aaaa", "PYSEC-2022-1"]  # aliases merged into ONE finding
    assert i.cvss_score == 9.1 and i.cvss_source == "NVD (nvd@nist.gov, CVSS v3.1)"  # NVD preferred over the advisory's 9.8
    assert (i.epss_score, i.epss_percentile, i.epss_date) == (0.42, 0.97, "2026-11-30")
    assert i.known_exploited and i.kev_due_date == "2022-05-22" and i.kev_required_action == "Apply updates"
    assert [e["edb_id"] for e in i.public_exploits] == [50001] and i.cna == "djangoproject"
    assert i.affected_range == ">=3.2, <3.2.13" and i.fixed_versions == ["3.2.13"]
    assert i.sources == ["cve.org", "epss", "exploitdb", "kev", "nvd", "osv"]
    assert f.tags == ["KNOWN_EXPLOITED", "PUBLIC_EXPLOIT_AVAILABLE"] and "Upgrade Django to 3.2.13" in f.remediation
    manifest, intelligence = f.evidence[0], f.evidence[-1]
    assert (manifest.type, manifest.file, manifest.line) == (EvidenceType.MANIFEST, "poetry.lock", 12)
    assert intelligence.data["verdict"] == "affected" and "inside the affected range" in intelligence.data["reasons"][0]
    assert "does not prove this deployment is exploitable" in f.impact


async def test_out_of_range_advisories_produce_no_finding_and_are_counted(seeded, offline):
    findings, correlator = await run(seeded, offline, [locked()])
    assert ("CVE-2022-0002",) not in {tuple(f.cve_ids) for f in findings}  # 3.2.0 is not in [4.0, 4.0.4)
    assert correlator.stats.not_affected == 1 and any("do not affect the resolved versions" in n for n in correlator.stats.notes)
    patched, _ = await run(seeded, offline, [locked(version="3.2.13")])
    assert {f.status for f in patched} == {FindingStatus.UNVERIFIED_ADVISORY}  # only the unevaluable GIT-range advisory remains


async def test_unevaluable_range_is_reported_as_uncertain_not_definite(seeded, offline):
    findings, _ = await run(seeded, offline, [locked()])
    git_only = next(f for f in findings if f.intel.advisory_ids == ["GHSA-cccc-cccc-cccc"])
    assert git_only.status is FindingStatus.UNVERIFIED_ADVISORY and git_only.confidence is Confidence.LOW
    assert "could not be established" in git_only.description and git_only.severity is Severity.MEDIUM


async def test_manifest_pin_is_potential_and_declared_range_is_unverified(seeded, offline):
    pinned = Dependency(name="django", ecosystem=Ecosystem.PYPI, version="3.2.0", locked=False, source_file="requirements.txt", line=1)
    findings, _ = await run(seeded, offline, [pinned])
    main = next(f for f in findings if f.cve_ids == ["CVE-2022-0001"])
    assert main.status is FindingStatus.POTENTIAL and main.confidence is Confidence.MEDIUM and "no lockfile confirms" in main.description
    ranged = Dependency(name="django", ecosystem=Ecosystem.PYPI, constraint=">=3.2,<4", source_file="requirements.txt", line=1)
    findings, _ = await run(seeded, offline, [ranged])
    assert {f.status for f in findings} == {FindingStatus.UNVERIFIED_ADVISORY} and all(f.package_version is None for f in findings)
    assert ("CVE-2022-0002",) not in {tuple(f.cve_ids) for f in findings}  # >=3.2,<4 provably excludes [4.0, 4.0.4)
    safe = Dependency(name="django", ecosystem=Ecosystem.PYPI, constraint=">=5.0", source_file="requirements.txt", line=1)
    findings, _ = await run(seeded, offline, [safe])
    assert [f.intel.advisory_ids for f in findings] == [["GHSA-cccc-cccc-cccc"]]


async def test_declared_range_is_ignored_when_a_resolved_version_exists(seeded, offline):
    ranged = Dependency(name="Django", ecosystem=Ecosystem.PYPI, constraint=">=3.2", source_file="pyproject.toml", line=5)
    findings, _ = await run(seeded, offline, [ranged, locked(version="3.2.13")])
    assert all(f.package_version == "3.2.13" for f in findings)


@pytest.mark.parametrize("name", ["Django", "django", "DJANGO"])
async def test_pypi_name_normalization(seeded, offline, name):
    findings, _ = await run(seeded, offline, [locked(name=name)])
    assert any(f.cve_ids == ["CVE-2022-0001"] for f in findings)


async def test_ecosystems_are_never_confused(seeded, offline):
    findings, _ = await run(seeded, offline, [locked(name="django", eco=Ecosystem.NPM)])  # an npm package that happens to be called django
    assert findings == []
    seeded.upsert_advisories([adv("GHSA-dddd-dddd-dddd", "Foo.Bar", osv_range("0", "2.0"), eco="NuGet"),
                              adv("GHSA-eeee-eeee-eeee", "org.Example:Lib", osv_range("0", "2.0"), eco="Maven")])
    nuget, _ = await run(seeded, offline, [locked(name="foo.bar", version="1.0", eco=Ecosystem.NUGET)])
    assert len(nuget) == 1  # NuGet ids are case-insensitive
    maven, _ = await run(seeded, offline, [locked(name="org.example:lib", version="1.0", eco=Ecosystem.MAVEN)])
    assert maven == []  # Maven coordinates are case-sensitive: no guess


async def test_conflicting_sources_definite_match_wins_and_both_are_recorded(store, offline):
    store.upsert_advisories([
        adv("GHSA-ffff-ffff-ffff", "pkg", osv_range("1.0", "1.5"), eco="npm", cves=["CVE-2023-0001"]),
        adv("OSV-2023-1", "pkg", [{"type": "GIT", "events": [{"introduced": "0"}]}], eco="npm", cves=["CVE-2023-0001"]),
    ])
    findings, _ = await run(store, offline, [locked(name="pkg", version="1.2.0", eco=Ecosystem.NPM)])
    assert len(findings) == 1 and findings[0].status is FindingStatus.CONFIRMED
    reasons = findings[0].evidence[-1].data["reasons"]
    assert len(reasons) == 2 and reasons[0].startswith("GHSA-ffff-ffff-ffff:") and "cannot be evaluated" in reasons[1]


async def test_rejected_cve_is_excluded_from_scoring_and_flagged(seeded, offline):
    seeded.upsert_cveorg([CveOrgRecord(cve_id="CVE-2022-0001", state="REJECTED", date_updated="later", rejected_reason="withdrawn")])
    findings, _ = await run(seeded, offline, [locked()])
    f = next(f for f in findings if f.cve_ids == ["CVE-2022-0001"])
    assert f.intel.rejected_cves == ["CVE-2022-0001"] and not f.intel.known_exploited and f.intel.epss_score is None
    assert f.intel.cvss_score == 9.8 and "OSV advisory" in f.intel.cvss_source  # falls back to the advisory, says so


async def test_missing_intelligence_is_stated_not_defaulted(store, offline):
    store.upsert_advisories([adv("GHSA-gggg-gggg-gggg", "left-pad", osv_range("0", "1.3.0"), eco="npm", cves=["CVE-2099-0001"])])
    findings, correlator = await run(store, offline, [locked(name="left-pad", version="1.0.0", eco=Ecosystem.NPM)])
    f = findings[0]
    assert f.intel.cvss_score is None and f.intel.epss_score is None and f.intel.original_severity is None
    assert f.severity is Severity.MEDIUM and f.intel.sources == ["osv"]
    assert any("never been checked against OSV" in n for n in correlator.stats.notes)  # offline + never looked up
    ctx = ScanContext(settings=offline)
    final = finalize_findings(findings, ctx)[0]
    assert "CVSS score unavailable" in final.risk.unknowns[0] and "EPSS score unavailable" in final.risk.unknowns[1]
    assert final.attack.finding_class is FindingClass.CONFIRMED_VULNERABILITY and final.source_provenance[1]["source"] == "GitHub Advisory Database"


async def test_same_package_in_two_lockfiles_is_one_finding_with_both_locations(seeded, offline):
    other = Dependency(name="django", ecosystem=Ecosystem.PYPI, version="3.2.0", locked=True, source_file="svc/poetry.lock", line=40)
    findings, _ = await run(seeded, offline, [locked(), other])
    main = [f for f in findings if f.cve_ids == ["CVE-2022-0001"]]
    assert len(main) == 1 and sorted(e.file for e in main[0].evidence if e.file) == ["poetry.lock", "svc/poetry.lock"]
    final = finalize_findings(findings + findings, ScanContext(settings=offline))
    assert len(final) == len(findings)  # exact duplicates collapse on the fingerprint


async def test_transitive_dependency_remediation_names_the_parent(seeded, offline):
    dep = Dependency(name="django", ecosystem=Ecosystem.PYPI, version="3.2.0", locked=True, direct=False, parents=["cms@1.0"], source_file="poetry.lock")
    findings, _ = await run(seeded, offline, [dep])
    assert "transitive dependency (required by cms@1.0)" in next(f for f in findings if f.cve_ids).remediation


# ------------------------------------------------------------------ product / CPE correlation
@pytest.fixture
def nginx(store):
    store.upsert_cves([
        CveRecord(cve_id="CVE-2021-23017", description="resolver off-by-one", cvss_score=7.7, cvss_version="3.1", cvss_source="nvd@nist.gov", last_modified="x",
                  cpe_matches=[CpeMatch(criteria="cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", version_start_including="0.6.18", version_end_excluding="1.20.1")]),
        CveRecord(cve_id="CVE-2019-0000", description="other product", cvss_score=5.0, last_modified="x",
                  cpe_matches=[CpeMatch(criteria="cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*", version_end_excluding="99")]),
        # nginx is only affected below 1.0; the wide range belongs to a different product in the same CVE
        CveRecord(cve_id="CVE-2018-2222", description="multi-product", cvss_score=6.0, last_modified="x", cpe_matches=[
            CpeMatch(criteria="cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", version_end_excluding="1.0"),
            CpeMatch(criteria="cpe:2.3:a:openresty:openresty:*:*:*:*:*:*:*:*", version_end_excluding="99")]),
        CveRecord(cve_id="CVE-2020-1111", description="withdrawn", vuln_status="Rejected", last_modified="x",
                  cpe_matches=[CpeMatch(criteria="cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", version_end_excluding="99")]),
    ])
    return store


EV = Evidence(type=EvidenceType.HTTP_RESPONSE, description="Server header")


async def test_runtime_version_match_is_runtime_exposure_with_caveat(nginx, offline):
    c = Correlator(nginx, offline)
    findings = await c.correlate_product("f5", "nginx", "1.18.0", display_name="NGINX", target="https://x.example", runtime=True, evidence=EV)
    assert [f.cve_ids for f in findings] == [["CVE-2021-23017"]]  # other product and the rejected CVE are not reported
    f = findings[0]
    assert f.status is FindingStatus.RUNTIME_EXPOSURE_CONFIRMED and f.confidence is Confidence.MEDIUM
    assert "banners can be altered" in f.description and f.intel.affected_range and f.evidence[0] is EV
    assert await c.correlate_product("f5", "nginx", "1.20.1", display_name="NGINX", target="t", runtime=True, evidence=EV) == []
    any_vendor = await c.correlate_product(None, "nginx", "1.18.0", display_name="NGINX", target="t", runtime=True, evidence=EV)
    assert [f.cve_ids for f in any_vendor] == [["CVE-2021-23017"]]  # a sibling product's range in the same CVE is not used


async def test_distribution_package_version_is_only_potential(nginx, offline):
    c = Correlator(nginx, offline)
    findings = await c.correlate_product("f5", "nginx", "1.18.0", display_name="NGINX", target="t", runtime=True, evidence=EV, vendor_revision=True)
    assert findings[0].status is FindingStatus.POTENTIAL and findings[0].confidence is Confidence.LOW
    assert "may have backported the fix" in findings[0].description
