"""Shared grouping logic of the reporting engine (sections.py, tables.py, common.py)."""

from __future__ import annotations

import pytest
from reporting_fixtures import PLANTED_SECRET, empty_report, headers_only_report, mk, rich_report

from vulnix.core.errors import VulnixError
from vulnix.models import Category, Component, FindingStatus, Severity
from vulnix.reporting import render
from vulnix.reporting.common import cve_link, cwe_link, http_url, mask_sensitive
from vulnix.reporting.sections import SECTION_TITLES, build_view, section_for
from vulnix.reporting.tables import EXPLOIT_CAVEAT

C, K = Category, Component


@pytest.mark.parametrize(
    ("category", "component", "expected"),
    [
        (C.SOURCE_CODE, K.FRONTEND, "frontend-findings"),
        (C.SOURCE_CODE, K.BACKEND, "backend-findings"),
        (C.SOURCE_CODE, K.UNKNOWN, "backend-findings"),
        (C.SOURCE_CODE, K.INFRASTRUCTURE, "infrastructure-findings"),
        (C.SECRET, K.FRONTEND, "secrets-findings"),  # category wins over component
        (C.SECRET, K.BACKEND, "secrets-findings"),
        (C.DEPENDENCY, K.FRONTEND, "dependency-vulnerabilities"),
        (C.HTTP_SECURITY, K.FRONTEND, "http-security-findings"),
        (C.COOKIE_SECURITY, K.BACKEND, "http-security-findings"),
        (C.CORS, K.BACKEND, "http-security-findings"),
        (C.TLS, K.BACKEND, "tls-findings"),
        (C.WEB_SERVER, K.BACKEND, "server-misconfigurations"),
        (C.SERVER_CONFIG, K.SERVER, "server-misconfigurations"),
        (C.HOST, K.HOST, "server-misconfigurations"),
        (C.INFRASTRUCTURE, K.BACKEND, "infrastructure-findings"),
    ],
)
def test_section_precedence(category: Category, component: Component, expected: str) -> None:
    f = mk(1, "R", "t", category, component, Severity.LOW, FindingStatus.POTENTIAL, "x", 1.0, "P4")
    assert section_for(f) == expected


def test_every_category_component_pair_maps_to_one_known_section() -> None:
    anchors = {a for a, _ in SECTION_TITLES}
    for category in Category:
        for component in Component:
            f = mk(1, "R", "t", category, component, Severity.LOW, FindingStatus.POTENTIAL, "x", 1.0, "P4")
            assert section_for(f) in anchors


def test_seventeen_sections_in_required_order() -> None:
    assert [t for _, t in SECTION_TITLES] == [
        "Executive Summary", "Assessment Scope", "Scan Configuration", "Technology Inventory", "Frontend Findings",
        "Backend Findings", "Dependency Vulnerabilities", "Server Misconfigurations", "HTTP Security Findings",
        "TLS Findings", "Secrets Findings", "Infrastructure Findings", "CVE Intelligence", "Exploit Availability",
        "Risk Prioritization", "Remediation Recommendations", "Technical Evidence",
    ]


def test_each_finding_in_exactly_one_section() -> None:
    view = build_view(rich_report())
    placed = {s.anchor: [c.ref for c in s.cards] for s in view.finding_sections}
    assert placed == {
        "frontend-findings": ["SEC-00003"],
        "backend-findings": ["SEC-00002", "SEC-00014"],
        "dependency-vulnerabilities": ["SEC-00001", "SEC-00011", "SEC-00015"],
        "server-misconfigurations": ["SEC-00006", "SEC-00007", "SEC-00012"],
        "http-security-findings": ["SEC-00008", "SEC-00009", "SEC-00010"],
        "tls-findings": ["SEC-00005"],
        "secrets-findings": ["SEC-00004"],
        "infrastructure-findings": ["SEC-00013"],
    }


def test_summary_counts_and_partial_statement() -> None:
    s = build_view(rich_report()).summary
    assert s.total == 15
    assert s.by_severity == (("CRITICAL", 2), ("HIGH", 3), ("MEDIUM", 5), ("LOW", 4), ("INFO", 1))
    assert (s.known_exploited, s.public_exploit) == (1, 1)
    assert (s.modules_ok, s.modules_failed, s.modules_skipped) == (11, 1, 1)
    assert [t.ref for t in s.top_risks] == ["SEC-00001", "SEC-00002", "SEC-00003", "SEC-00004", "SEC-00005"]
    assert s.partial is True
    assert s.partial_statement.startswith("This assessment is PARTIAL. 1 module failed (exposure). 1 module was skipped (host).")
    assert "14 findings; the highest severity is CRITICAL" in s.posture
    assert "1 finding references a vulnerability listed in the CISA KEV catalogue" in s.posture
    assert "does not by itself show that this target is exploitable" in s.posture
    assert "1 further finding is recorded as Not affected" in s.posture


def test_posture_does_not_claim_safety_when_nothing_found() -> None:
    s = build_view(headers_only_report()).summary
    assert s.partial is False and s.partial_statement == ""
    assert s.posture.startswith("No findings were reported by the 1 module that completed.")
    assert "not evidence that the target is free of vulnerabilities" in s.posture


def test_posture_when_everything_failed() -> None:
    r = headers_only_report()
    r.status, r.modules[0].status, r.modules[0].reason = "failed", "failed", "boom"
    s = build_view(r).summary
    assert s.posture.startswith("No module completed successfully")
    assert s.partial_statement.startswith("This assessment is PARTIAL. 1 module failed (headers).")


def test_section_assessment_state_from_modules() -> None:
    view = build_view(rich_report())
    assert view.section("tls-findings").state == "assessed"
    server = view.section("server-misconfigurations")
    assert server.state == "partial"
    assert "exposure (failed)" in server.note and "host (skipped)" in server.note

    only_headers = build_view(headers_only_report())
    http = only_headers.section("http-security-findings")
    assert http.state == "partial"  # headers ran, cookies/cors were never requested
    assert http.empty_message == (
        "No findings in this category. Only partly assessed: headers completed; "
        "did not complete: cookies (not run), cors (not run)."
    )
    frontend = only_headers.section("frontend-findings")
    assert frontend.state == "not_assessed"
    assert frontend.empty_message == "Not assessed: the related module(s) did not complete: code (not run)."


def test_cve_table() -> None:
    rows = build_view(rich_report()).cves
    assert [r.cve.text for r in rows] == ["CVE-2021-23337", "CVE-2021-44228", "CVE-2024-27351"]
    log4j = rows[1]
    assert log4j.cve.url == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    assert log4j.packages == "org.apache.logging.log4j:log4j-core@2.14.1"
    assert log4j.cvss == "10.0 (NVD)"
    assert log4j.epss == "0.944 (percentile 100.0%)"
    assert (log4j.kev, log4j.exploit_count, log4j.fixed) == ("Yes", 2, "2.15.0, 2.17.1")
    assert rows[0].packages == "lodash (version unknown)"
    assert (rows[0].kev, rows[0].exploit_count, rows[0].epss) == ("No", 0, "not available")


def test_exploit_table_and_caveat() -> None:
    view = build_view(rich_report())
    assert [(e.cve, e.edb_id, e.verified, e.url) for e in view.exploits] == [
        ("CVE-2021-44228", "50590", "No", "https://www.exploit-db.com/exploits/50590"),
        ("CVE-2021-44228", "50592", "Yes", "https://www.exploit-db.com/exploits/50592"),
    ]
    assert view.exploit_caveat == EXPLOIT_CAVEAT
    assert "does not prove that the target is exploitable" in EXPLOIT_CAVEAT
    assert "never downloads, runs or executes exploit code" in EXPLOIT_CAVEAT


def test_risk_rows_keep_severity_next_to_custom_score() -> None:
    rows = build_view(rich_report()).risks
    assert [r.ref for r in rows][:3] == ["SEC-00001", "SEC-00002", "SEC-00003"]
    assert [r.ref for r in rows][-1] == "SEC-00015"
    assert (rows[0].priority, rows[0].score, rows[0].severity, rows[0].cvss) == ("P1", "98.0", "CRITICAL", "10.0 (NVD)")
    assert rows[0].rationale == ("Base 98/100 from scanner severity CRITICAL",)
    assert rows[1].cvss == "not available"


def test_remediation_deduplicated_and_ordered_by_max_risk() -> None:
    rows = build_view(rich_report()).remediations
    assert rows[0].text == "Upgrade log4j-core to 2.17.1 or later."
    shared = next(r for r in rows if r.text == "Set the recommended security headers.")
    assert shared.refs == ("SEC-00008", "SEC-00009") and shared.max_score == "45.0"
    assert [float(r.max_score) for r in rows] == sorted((float(r.max_score) for r in rows), reverse=True)
    assert len({r.text for r in rows}) == len(rows) == 13  # 15 findings - 1 duplicate text - 1 NOT_AFFECTED


def test_technology_inventory_marks_unknown_versions() -> None:
    rows = build_view(rich_report()).technologies
    assert [(t.name, t.version, t.root) for t in rows] == [
        ("Django", "4.2.11 (from lockfile)", "api"),
        ("NGINX", "unknown (not evidenced)", "."),
    ]
    assert rows[0].evidence == "lockfile: django==4.2.11 (api/requirements.txt)"


def test_scope_and_config() -> None:
    view = build_view(rich_report())
    assert [(n.module, n.status, n.reason) for n in view.scope.not_assessed] == [
        ("exposure", "failed", "timed out after 600s"), ("host", "skipped", "no host target provided"),
    ]
    assert view.scope.notes == ("web/yarn.lock: malformed, skipped", "Only unauthenticated pages were requested.")
    cfg = dict(view.config)
    assert cfg["Profile"] == "standard"
    assert cfg["Concurrency"] == "8"
    assert cfg["Excluded paths"] == ".git, node_modules"
    assert cfg["Network disabled (--no-network)"] == "no"
    assert cfg["Minimum severity"] == "INFO"
    assert cfg["Started (UTC)"] == "2026-11-30T10:00:00Z"
    assert cfg["Finished (UTC)"] == "2026-11-30T10:02:05Z"
    assert cfg["Duration"] == "125.0 s"
    assert cfg["Vulnix version"] == "0.1.0"
    assert dict(build_view(empty_report()).config)["Finished (UTC)"] == "not finished"


def test_evidence_masks_sensitive_data_keys() -> None:
    block = next(b for b in build_view(rich_report()).evidence if b.ref == "SEC-00004")
    data = dict(block.items[0].data)
    assert data["value"] == "[REDACTED]" and data["apiToken"] == "[REDACTED]"
    assert data["detector"] == "aws-access-key" and data["entropy_class"] == "high"
    assert PLANTED_SECRET not in repr(block)
    assert block.items[0].snippet == "[REDACTED]" and block.items[0].location == "api/settings.py:5"


def test_mask_sensitive_keys() -> None:
    masked = mask_sensitive({"value": "a", "Secret-Key": "b", "db_password": "c", "authToken": "d", "values": ["kept"],
                             "paired_secret_key": True, "items": [{"api_key": "e", "name": "n"}], "header": "X"})
    assert masked == {"value": "[REDACTED]", "Secret-Key": "[REDACTED]", "db_password": "[REDACTED]",
                      "authToken": "[REDACTED]", "values": ["kept"], "paired_secret_key": True,
                      "items": [{"api_key": "[REDACTED]", "name": "n"}], "header": "X"}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://example.com/a?b=1", "https://example.com/a?b=1"),
        ("http://example.com", "http://example.com"),
        ("javascript:alert(1)", None),
        (" JavaScript:alert(1)", None),
        ("data:text/html,<script>", None),
        ("//example.com/x", None),
        ("https://example.com/\"><script>", None),
        ("ftp://example.com", None),
        ("", None),
    ],
)
def test_http_url_allow_list(value: str, expected: str | None) -> None:
    assert http_url(value) == expected


def test_cve_and_cwe_links() -> None:
    assert cwe_link("CWE-79").url == "https://cwe.mitre.org/data/definitions/79.html"
    assert cwe_link("CWE-79/../x").url is None
    assert cve_link("CVE-2021-44228").url == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    assert cve_link("CVE-2021-44228/../../x").url is None


def test_unknown_format_raises_vulnix_error() -> None:
    with pytest.raises(VulnixError, match="unknown report format 'pdf'"):
        render(empty_report(), "pdf")
