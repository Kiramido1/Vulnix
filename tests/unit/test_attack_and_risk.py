"""Attack classification engine and the risk scenarios required by the audit."""

from __future__ import annotations

from vulnix.attack import catalog
from vulnix.attack.classifier import classify, enrich, finding_class, parse_cvss_vector
from vulnix.models import (
    Category,
    Component,
    Confidence,
    Evidence,
    EvidenceType,
    Finding,
    FindingClass,
    FindingStatus,
    Intel,
    Severity,
)
from vulnix.risk.scoring import score_finding


def f(**kw) -> Finding:
    base = {"rule_id": "R", "title": "t", "category": Category.SOURCE_CODE, "component": Component.BACKEND, "severity": Severity.HIGH,
                "confidence": Confidence.HIGH, "status": FindingStatus.POTENTIAL, "target": "app.py",
                "evidence": [Evidence(type=EvidenceType.CODE, description="d", file="app.py", line=18)]}
    return Finding(**{**base, **kw})


def dep(status=FindingStatus.CONFIRMED, **intel) -> Finding:
    return f(rule_id="DEP-VULN", category=Category.DEPENDENCY, component=Component.DEPENDENCY, status=status, target="PyPI:django@3.2.0",
             package="django", package_version="3.2.0", cve_ids=["CVE-2022-28346"], cwe_ids=["CWE-89"],
             description="SQL Injection in Django. Version 3.2.0 is in range.", intel=Intel(**intel))


# ------------------------------------------------------------------ catalog integrity
def test_catalog_references_only_defined_ids():
    for number, weakness in catalog.WEAKNESSES.items():
        assert all(c in catalog.CAPEC for c in weakness.capec), number
        assert all(t in catalog.ATTACK for t in weakness.attack), number
        assert len(weakness.cia) == 3 and set(weakness.cia) <= {"HIGH", "LOW", "NONE", "UNKNOWN"}
        assert "{where}" in weakness.scenario or weakness.scenario
        assert "will" not in weakness.scenario.lower().split()  # scenarios are conditional, never certain
    for _, override in catalog.RULE_OVERRIDES:
        assert all(t in catalog.ATTACK for t in override.get("attack", ()))
        assert all(c in catalog.CAPEC for c in override.get("capec", ()))
    owasp_cwes = [n for _, (_, cwes) in catalog.OWASP_2021.items() for n in cwes]
    assert len(owasp_cwes) == len(set(owasp_cwes)), "a CWE may belong to one OWASP 2021 category only"


# ------------------------------------------------------------------ classification
def test_sql_injection_mapping_is_complete_and_conditional():
    p = classify(f(cwe_ids=["CWE-89"]))
    assert p.vulnerability_type == "SQL Injection" and p.attack_type == "Database Injection"
    assert p.owasp == ["A03:2021 Injection"] and p.capec == ["CAPEC-66: SQL Injection"]
    assert p.mitre_attack == ["T1190: Exploit Public-Facing Application"]
    assert p.finding_class is FindingClass.POTENTIAL_VULNERABILITY
    assert "app.py:18" in p.attack_scenario and "If attacker-controlled input" in p.attack_scenario
    assert "exploitability has not been demonstrated" in p.attack_scenario
    assert p.cia == {"confidentiality": "HIGH", "integrity": "HIGH", "availability": "LOW"} and "typical impact" in p.cia_basis
    assert "Unauthorized reading of database contents" in p.potential_impact and p.unmapped == []


def test_no_mapping_is_reported_not_invented():
    p = classify(f(cwe_ids=["CWE-99999"], category=Category.HTTP_SECURITY, status=FindingStatus.CONFIRMED, severity=Severity.MEDIUM, impact="x"))
    assert p.owasp == [] and p.capec == [] and p.mitre_attack == []
    assert len(p.unmapped) == 3 and all("no" in u.lower() for u in p.unmapped)
    assert p.vulnerability_type == "HTTP Security Header Weakness" and "no catalog entry for CWE-99999" in p.mapping_basis[0]
    assert set(p.cia.values()) == {"UNKNOWN"} and "could not be determined" in p.business_impact
    no_cwe = classify(f(cwe_ids=[], category=Category.TLS))
    assert "the finding carries no CWE" in no_cwe.mapping_basis[0]


def test_client_side_weakness_gets_no_attack_technique():
    p = classify(f(cwe_ids=["CWE-79"], component=Component.FRONTEND))
    assert p.mitre_attack == [] and any("ATT&CK" in u for u in p.unmapped)
    assert p.capec == ["CAPEC-63: Cross-Site Scripting (XSS)"] and p.owasp == ["A03:2021 Injection"]
    dom = classify(f(rule_id="SAST-JS-XSS", cwe_ids=["CWE-79"], component=Component.FRONTEND))
    assert dom.capec[0] == "CAPEC-588: DOM-Based XSS" and dom.vulnerability_type == "DOM-based Cross-Site Scripting"


def test_finding_classes_are_distinct():
    assert finding_class(f(category=Category.HTTP_SECURITY, status=FindingStatus.CONFIRMED, severity=Severity.MEDIUM)) is FindingClass.CONFIGURATION_WEAKNESS
    assert finding_class(f(category=Category.HTTP_SECURITY, status=FindingStatus.CONFIRMED, severity=Severity.INFO)) is FindingClass.INFORMATIONAL
    assert finding_class(dep()) is FindingClass.CONFIRMED_VULNERABILITY
    assert finding_class(dep(status=FindingStatus.POTENTIAL)) is FindingClass.POTENTIAL_VULNERABILITY
    assert finding_class(dep(status=FindingStatus.UNVERIFIED_ADVISORY)) is FindingClass.INTELLIGENCE_ONLY
    assert finding_class(f()) is FindingClass.POTENTIAL_VULNERABILITY
    assert finding_class(dep(status=FindingStatus.NOT_AFFECTED)) is FindingClass.INFORMATIONAL


def test_dependency_uses_published_cvss_vector_and_never_claims_reachability():
    p = classify(dep(cvss_score=9.8, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cvss_source="NVD (nvd@nist.gov, CVSS v3.1)"))
    assert p.vulnerability_type == "Vulnerable Dependency (SQL Injection)" and p.attack_type.startswith("Component Exploitation")
    assert p.cia == {"confidentiality": "HIGH", "integrity": "HIGH", "availability": "HIGH"} and "CVSS vector from NVD" in p.cia_basis
    assert "Reachable over the network (CVSS AV:N)" in p.prerequisites and "No privileges required (CVSS PR:N)" in p.prerequisites
    assert any("reachability not analysed" in x for x in p.prerequisites)
    assert "was not analysed" in p.attack_scenario and "remotely exploitable" not in p.attack_scenario
    assert p.owasp[0] == "A06:2021 Vulnerable and Outdated Components" and "A03:2021 Injection" in p.owasp
    assert "T1190: Exploit Public-Facing Application" in p.mitre_attack
    local = classify(dep(cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"))
    assert local.mitre_attack == []  # published vector says local: the public-facing technique is not claimed
    assert "Requires local access to the system (CVSS AV:L)" in local.prerequisites


def test_exploit_and_kev_flags_do_not_change_class_or_severity():
    plain = dep()
    with_exploit = dep(status=FindingStatus.UNVERIFIED_ADVISORY, public_exploits=[{"edb_id": 1, "verified": True, "url": "https://www.exploit-db.com/exploits/1"}])
    kev = dep(known_exploited=True)
    for item in (plain, with_exploit, kev):
        enrich(item)
        assert item.severity is Severity.HIGH
    assert with_exploit.attack.finding_class is FindingClass.INTELLIGENCE_ONLY and with_exploit.attack.exploit_available
    assert "does not establish that it works against this target" in with_exploit.attack.attack_scenario
    assert kev.attack.known_exploited and "not that this target is vulnerable" in kev.attack.attack_scenario
    assert "The installed version must actually fall in the affected range (not established)" in with_exploit.attack.prerequisites


def test_cvss_vector_parsing_v2_v3_v4():
    assert parse_cvss_vector("AV:N/AC:L/Au:N/C:P/I:P/A:C")["Au"] == "N"
    assert parse_cvss_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N")["VC"] == "H"
    assert parse_cvss_vector(None) == {} and parse_cvss_vector("garbage") == {}
    v4 = classify(dep(cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"))
    assert v4.cia == {"confidentiality": "HIGH", "integrity": "LOW", "availability": "NONE"}
    v2 = classify(dep(cvss_vector="AV:N/AC:L/Au:S/C:P/I:P/A:C"))
    assert v2.cia["availability"] == "HIGH" and "Requires authentication (CVSS Au:S)" in v2.prerequisites


def test_provenance_lists_every_contributing_source():
    item = dep(cvss_score=9.8, epss_score=0.4, epss_date="2026-11-30", known_exploited=True, advisory_ids=["GHSA-2gwj-7jmv-h26r", "PYSEC-2022-190"],
               cna="mitre", sources=["CVE.org", "epss", "kev", "NVD", "osv", "exploitdb"], public_exploits=[{"edb_id": 9}])
    item.scanner = "dependencies"
    sources = [p["source"] for p in enrich(item).source_provenance]
    assert sources == ["vulnix:dependencies", "GitHub Advisory Database", "OSV.dev", "NVD", "CVE.org (CNA: mitre)", "FIRST EPSS", "CISA KEV", "Exploit-DB"]
    assert all(p["reference"] for p in item.source_provenance)
    assert item.source_provenance[-1]["reference"] == "https://www.exploit-db.com/exploits/9"


def test_secret_and_container_rule_overrides():
    secret = classify(f(rule_id="SECRET-GITHUB-TOKEN", category=Category.SECRET, cwe_ids=["CWE-798"]))
    assert secret.mitre_attack == ["T1552.001: Unsecured Credentials: Credentials In Files", "T1078: Valid Accounts"]
    assert secret.owasp == ["A07:2021 Identification and Authentication Failures"] and "still be valid (not verified by vulnix)" in " ".join(secret.prerequisites)
    priv = classify(f(rule_id="INFRA-K8S-PRIVILEGED", category=Category.INFRASTRUCTURE, component=Component.INFRASTRUCTURE,
                      status=FindingStatus.CONFIRMED, cwe_ids=["CWE-250"]))
    assert priv.mitre_attack == ["T1611: Escape to Host"] and priv.finding_class is FindingClass.CONFIGURATION_WEAKNESS
    assert "must first gain code execution inside the workload" in " ".join(priv.prerequisites)


# ------------------------------------------------------------------ the six required risk scenarios
V = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_scenario_1_critical_cvss_low_epss_not_kev():
    r = score_finding(dep(cvss_score=9.8, cvss_vector=V, epss_score=0.001))
    assert r.factors == {"base": 98.0, "exploitation": 0.03, "exposure": 2.0, "evidence_multiplier": 1.0, "business_multiplier": 1.0}
    assert r.score == 60.8 and r.priority == "P2"  # severe, but nothing indicates active exploitation
    assert any("not counted a second time" in x for x in r.rationale) and r.unknowns == []


def test_scenario_2_high_cvss_high_epss_in_kev_outranks_scenario_1():
    r = score_finding(dep(cvss_score=7.5, cvss_vector=V, epss_score=0.94, known_exploited=True))
    assert r.factors["exploitation"] == 30.0 and r.score == 77.0 and r.priority == "P2"
    assert r.score > score_finding(dep(cvss_score=9.8, cvss_vector=V, epss_score=0.001)).score


def test_scenario_3_public_exploit_but_applicability_unconfirmed():
    confirmed = score_finding(dep(cvss_score=9.8, epss_score=0.01, public_exploits=[{"verified": True}]))
    unconfirmed = score_finding(dep(status=FindingStatus.UNVERIFIED_ADVISORY, cvss_score=9.8, epss_score=0.01, public_exploits=[{"verified": True}]).model_copy(update={"confidence": Confidence.LOW}))
    assert unconfirmed.factors["exploitation"] == 15.0 and unconfirmed.factors["evidence_multiplier"] == 0.39
    assert unconfirmed.score == 29.6 and unconfirmed.priority == "P4" and unconfirmed.score < confirmed.score / 2
    assert any("applicability to this target is unconfirmed" in x for x in unconfirmed.rationale)
    assert any("does not prove" in x for x in unconfirmed.rationale)


def test_scenario_4_vulnerable_package_without_public_exploit():
    r = score_finding(dep(cvss_score=7.5, epss_score=0.02))
    assert r.factors["exploitation"] == 0.6 and r.score == 47.6 and r.priority == "P3"


def test_scenario_5_informational_without_cve():
    r = score_finding(f(category=Category.HTTP_SECURITY, severity=Severity.INFO, status=FindingStatus.CONFIRMED), internet_facing=True)
    assert r.score == 10.0 and r.priority == "P4" and r.unknowns == []  # no CVE: missing CVSS/EPSS is expected, not an unknown


def test_scenario_6_uncertain_package_version_states_its_unknowns():
    item = dep(status=FindingStatus.UNVERIFIED_ADVISORY).model_copy(update={"package_version": None, "confidence": Confidence.LOW, "severity": Severity.HIGH})
    r = score_finding(item)
    assert r.unknowns == [
        "CVSS score unavailable for this CVE: base taken from the advisory/scanner severity label",
        "EPSS score unavailable: contributes 0 (unknown, not 'unlikely')",
        "Installed version unknown: only a declared range is available",
    ]
    assert r.score == 18.3 and r.priority == "P4"


def test_original_severity_and_cvss_survive_scoring():
    item = dep(cvss_score=9.8, known_exploited=True)
    item.risk = score_finding(item)
    assert item.severity is Severity.HIGH and item.intel.cvss_score == 9.8 and item.risk.score != 98
