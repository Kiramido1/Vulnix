"""SARIF 2.1.0 report: document shape, rules, levels, locations, fingerprints, invocations, properties."""

from __future__ import annotations

import json
import re

import pytest
from reporting_fixtures import (
    PLANTED_SECRET,
    empty_report,
    headers_only_report,
    hostile_report,
    mk,
    rich_report,
)

from vulnix.models import Category, Component, Evidence, EvidenceType, FindingStatus, Intel, Severity
from vulnix.reporting import render
from vulnix.reporting.sarif_report import (
    DEFAULT_SECURITY_SEVERITY,
    LEVELS,
    SARIF_SCHEMA,
    _relative_uri,
    owasp_codes,
    security_severity,
)


def run_of(report) -> dict:
    doc = json.loads(render(report, "sarif"))
    assert len(doc["runs"]) == 1
    return doc["runs"][0]


def by_id(run: dict) -> dict[str, dict]:
    return {r["properties"]["findingId"]: r for r in run["results"]}


def test_top_level_and_driver() -> None:
    doc = json.loads(render(rich_report(), "sarif"))
    assert list(doc) == ["$schema", "version", "runs"]
    assert doc["$schema"] == SARIF_SCHEMA == "https://json.schemastore.org/sarif-2.1.0.json"
    assert doc["version"] == "2.1.0"
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "vulnix" and driver["version"] == "0.1.0"
    assert "informationUri" not in driver  # no project URL is invented
    ids = [r["id"] for r in driver["rules"]]
    assert ids == sorted(set(ids)) and len(ids) == 14  # 15 findings, DEP-VULN twice, one of them NOT_AFFECTED
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"] and rule["fullDescription"]["text"] and rule["help"]["text"]
        assert re.fullmatch(r"[A-Za-z0-9]+", rule["name"])
        assert rule["defaultConfiguration"]["level"] in ("error", "warning", "note")


def test_every_result_points_at_its_rule() -> None:
    run = run_of(rich_report())
    rules = run["tool"]["driver"]["rules"]
    assert len(run["results"]) == 14
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["message"]["text"]


def test_not_affected_findings_are_omitted() -> None:
    results = by_id(run_of(rich_report()))
    assert sorted(results) == [f"SEC-{n:05d}" for n in range(1, 15)]
    assert all(r["properties"]["status"] != "NOT_AFFECTED" for r in results.values())
    only = rich_report()
    only.findings = [f for f in only.findings if f.status is FindingStatus.NOT_AFFECTED]
    run = run_of(only)
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []


def test_level_mapping() -> None:
    assert LEVELS == {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
                      Severity.LOW: "note", Severity.INFO: "note"}
    results = by_id(run_of(rich_report()))
    expected = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    seen = set()
    for result in results.values():
        assert result["level"] == expected[result["properties"]["severity"]]
        seen.add(result["properties"]["severity"])
    assert seen == set(expected)


def test_locations() -> None:
    results = by_id(run_of(rich_report()))

    def physical(ref: str) -> dict:
        (location,) = results[ref]["locations"]
        return location["physicalLocation"]

    code = physical("SEC-00002")
    assert code["artifactLocation"] == {"uri": "api/db.py", "uriBaseId": "%SRCROOT%"}
    assert code["region"] == {"startLine": 40, "endLine": 42}
    assert physical("SEC-00001")["region"] == {"startLine": 21, "endLine": 21}
    # evidence without a line: no region at all
    docker = physical("SEC-00013")
    assert docker["artifactLocation"]["uri"] == "Dockerfile" and "region" not in docker
    # './' prefix is normalised to a relative POSIX path
    assert physical("SEC-00014")["artifactLocation"]["uri"] == "scripts/run.sh"
    # URL targets: the URL itself, no uriBaseId, no region
    assert physical("SEC-00006") == {"artifactLocation": {"uri": "https://example.com/server-status"}}
    assert physical("SEC-00008") == {"artifactLocation": {"uri": "https://example.com/"}}
    # neither a relative file nor a URL (absolute host path, host:port): no location is invented
    assert "locations" not in results["SEC-00012"] and "locations" not in results["SEC-00005"]
    for result in results.values():
        for location in result.get("locations", []):
            uri = location["physicalLocation"]["artifactLocation"]["uri"]
            assert "\\" not in uri and not uri.startswith("/")
            if "region" in location["physicalLocation"]:
                assert location["physicalLocation"]["region"]["startLine"] >= 1


def test_dependency_without_file_evidence_uses_the_manifest() -> None:
    report = rich_report()
    lodash = report.findings[10]
    lodash.evidence = [Evidence(type=EvidenceType.INTELLIGENCE, description="advisory matched by name only")]
    physical = by_id(run_of(report))["SEC-00011"]["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "web/package.json" and physical["region"]["startLine"] == 7


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("src/app.py", "src/app.py"), ("./src/app.py", "src/app.py"), ("src\\win\\app.py", "src/win/app.py"),
        ("dir with space/a#b.py", "dir%20with%20space/a%23b.py"), ("/etc/passwd", None), ("C:\\x\\y.py", None),
        ("../outside.py", None), ("a/../../b", None), ("", None),
    ],
)
def test_relative_posix_uris(path: str, expected: str | None) -> None:
    assert _relative_uri(path) == expected


def test_partial_fingerprints() -> None:
    report = rich_report()
    results = by_id(run_of(report))
    for f in report.findings[:14]:
        assert results[f.finding_id]["partialFingerprints"] == {"vulnixFingerprint/v1": f.fingerprint}
    prints = [r["partialFingerprints"]["vulnixFingerprint/v1"] for r in results.values()]
    assert len(set(prints)) == len(prints) and all(re.fullmatch(r"[0-9a-f]{32}", p) for p in prints)


def test_invocation_reports_failed_modules() -> None:
    (invocation,) = run_of(rich_report())["invocations"]
    assert invocation["executionSuccessful"] is False
    assert invocation["startTimeUtc"] == "2026-11-30T10:00:00Z" and invocation["endTimeUtc"] == "2026-11-30T10:02:05Z"
    (note,) = invocation["toolExecutionNotifications"]  # the skipped module is not a failure
    assert note == {"level": "error", "message": {"text": "module 'exposure' failed: timed out after 600s"},
                    "descriptor": {"id": "exposure"}}
    (clean,) = run_of(headers_only_report())["invocations"]
    assert clean["executionSuccessful"] is True and clean["toolExecutionNotifications"] == []
    (unfinished,) = run_of(empty_report())["invocations"]
    assert "endTimeUtc" not in unfinished


def test_security_severity_is_cvss_else_documented_fallback() -> None:
    assert DEFAULT_SECURITY_SEVERITY == {Severity.CRITICAL: 9.5, Severity.HIGH: 8.0, Severity.MEDIUM: 5.5,
                                         Severity.LOW: 3.0, Severity.INFO: 0.0}
    for severity, value in DEFAULT_SECURITY_SEVERITY.items():
        assert Severity.from_cvss(value) is severity  # the fallback sits in the matching CVSS band
    run = run_of(rich_report())
    results = by_id(run)
    assert results["SEC-00001"]["properties"]["security-severity"] == "10.0"  # CVSS from intel
    assert results["SEC-00011"]["properties"]["security-severity"] == "7.2"  # CVSS wins over MEDIUM's 5.5
    assert results["SEC-00002"]["properties"]["security-severity"] == "9.5"  # CRITICAL, no CVSS
    assert results["SEC-00008"]["properties"]["security-severity"] == "5.5"
    assert results["SEC-00014"]["properties"]["security-severity"] == "0.0"
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["DEP-VULN"]["properties"]["security-severity"] == "10.0"
    assert rules["SAST-SQLI"]["properties"]["security-severity"] == "9.5"
    for rule in rules.values():
        assert re.fullmatch(r"\d{1,2}\.\d", rule["properties"]["security-severity"])
    out_of_range = mk(1, "R", "t", Category.SOURCE_CODE, Component.BACKEND, Severity.LOW, FindingStatus.POTENTIAL, "x",
                      1.0, "P4", intel=Intel(cvss_score=11.0))
    assert security_severity(out_of_range) == 10.0


def test_rule_tags() -> None:
    rules = {r["id"]: r for r in run_of(rich_report())["tool"]["driver"]["rules"]}
    assert rules["DEP-VULN"]["properties"]["tags"] == ["security", "DEPENDENCY", "CWE-502", "A06:2021", "A08:2021", "API8:2023"]
    assert rules["SAST-SQLI"]["properties"]["tags"] == ["security", "SOURCE_CODE", "CWE-89", "A03:2021"]
    assert rules["INF-DOCKER-ROOT"]["properties"]["tags"] == ["security", "INFRASTRUCTURE"]  # stored without a profile
    assert rules["DEP-VULN"]["helpUri"] == "https://logging.apache.org/log4j/2.x/security.html"
    assert "helpUri" not in rules["SAST-SQLI"]


def test_result_properties() -> None:
    results = by_id(run_of(rich_report()))
    p = results["SEC-00001"]["properties"]
    assert p["findingClass"] == "CONFIRMED_VULNERABILITY"
    assert (p["severity"], p["confidence"], p["status"], p["riskScore"]) == ("CRITICAL", "HIGH", "CONFIRMED", 98.0)
    assert p["cwe"] == ["CWE-502"] and p["cve"] == ["CVE-2021-44228"]
    assert p["owasp"] == ["A06:2021 Vulnerable and Outdated Components", "A08:2021 Software and Data Integrity Failures"]
    assert p["owaspApi"] == ["API8:2023 Security Misconfiguration"]
    assert p["mitreAttack"] == ["T1190: Exploit Public-Facing Application", "T1552.001: Credentials In Files"]
    assert p["capec"] == ["CAPEC-586: Object Injection"]
    assert p["package"] == "org.apache.logging.log4j:log4j-core@2.14.1"
    assert p["knownExploited"] is True and p["publicExploitReferences"] == 2
    assert results["SEC-00011"]["properties"]["findingClass"] == "INTELLIGENCE_ONLY"
    assert results["SEC-00014"]["properties"]["findingClass"] == "INFORMATIONAL"
    bare = results["SEC-00013"]["properties"]  # no stored attack profile: class derived, mappings empty
    assert bare["findingClass"] == "CONFIGURATION_WEAKNESS"
    assert (bare["owasp"], bare["mitreAttack"], bare["capec"], bare["vulnerabilityType"]) == ([], [], [], None)
    required = {"findingId", "findingClass", "severity", "confidence", "status", "riskScore", "cwe", "owasp",
                "mitreAttack", "capec", "security-severity"}
    for result in results.values():
        assert required <= set(result["properties"])


def test_owasp_codes_only_from_well_formed_entries() -> None:
    hostile = hostile_report().findings[0]
    assert owasp_codes(hostile) == []
    assert owasp_codes(rich_report().findings[0]) == ["A06:2021", "A08:2021", "API8:2023"]


def test_hostile_and_empty_reports_are_valid_json_without_secrets() -> None:
    text = render(hostile_report(), "sarif")
    run = json.loads(text)["runs"][0]
    assert PLANTED_SECRET not in text
    # a hostile file name is percent-encoded as a relative path; the javascript: target never becomes a URI
    uri = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert re.fullmatch(r"[A-Za-z0-9%/._~-]+", uri) and not uri.lower().startswith("javascript")
    assert run["tool"]["driver"]["rules"][0]["helpUri"] == "https://example.com/ok"  # the only http(s) reference
    empty = json.loads(render(empty_report(), "sarif"))["runs"][0]
    assert empty["results"] == [] and empty["tool"]["driver"]["rules"] == []
    assert PLANTED_SECRET not in render(rich_report(), "sarif")


def test_deterministic() -> None:
    assert render(rich_report(), "sarif") == render(rich_report(), "sarif")
