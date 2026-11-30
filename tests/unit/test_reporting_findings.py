"""Per-finding content (the 24 required items), findings by class, executive summary, JSON integration keys,
and injection safety of every new field, in HTML and Markdown."""

from __future__ import annotations

import json
import re
from datetime import datetime

import pytest
from bs4 import BeautifulSoup
from reporting_fixtures import (
    NO_PROFILE_ID,
    XSS_ATTR,
    XSS_SCRIPT,
    XSS_URL,
    headers_only_report,
    mk,
    rich_report,
)

from vulnix.core.orchestrator import ModuleResult, ScanReport
from vulnix.models import (
    AttackProfile,
    Category,
    Component,
    Evidence,
    EvidenceType,
    Finding,
    FindingClass,
    FindingStatus,
    Intel,
    Risk,
    Severity,
    TechEvidence,
    Technology,
)
from vulnix.reporting import render
from vulnix.reporting.common import (
    CLASS_LABELS,
    advisory_link,
    attack_link,
    capec_link,
    class_of,
    split_advisories,
)
from vulnix.reporting.finding_view import EPSS_MEANING, build_groups, epss_text, kev_text, reproduction
from vulnix.reporting.sections import build_view

# label of every always-present row (items 1-21 of the finding contract; 22-24 are separate blocks)
REQUIRED_LABELS = [
    "Finding ID", "Title", "Severity", "Confidence", "Affected asset", "Affected component", "Vulnerability category",
    "Finding class", "CWE", "OWASP Top 10", "OWASP API Security Top 10", "MITRE ATT&CK", "CAPEC",
    "Related CVE / GHSA / OSV identifiers", "CVSS", "EPSS", "CISA KEV", "Public exploit availability",
    "Attack scenario", "Potential attack type", "Prerequisites", "Impact on confidentiality / integrity / availability",
    "Potential impact", "Business impact", "Mapping basis", "Not mapped",
]
BLOCK_HEADINGS = ["Description", "Technical evidence", "Remediation", "Risk", "References", "Source attribution"]
DEPENDENCY_LABELS = ["Ecosystem", "Package name", "Installed version", "Affected version range", "Fixed version(s)",
                     "Direct or transitive", "Dependency path"]
LIVE_LABELS = ["Affected URL", "Response headers / request-response evidence", "Reproduction conditions",
               "Limitations and confidence"]


def cards() -> dict[str, BeautifulSoup]:
    soup = BeautifulSoup(render(rich_report(), "html"), "html.parser")
    return {c["data-finding-id"]: c for c in soup.select("article.card")}


def rows(card) -> dict[str, str]:
    """label -> visible text of every labelled row in the card (evidence data tables excluded)."""
    out = {}
    for dl in card.select("dl.kv"):
        if dl.find_parent(class_="evidence-item"):
            continue
        for div in dl.find_all("div", recursive=False):
            out[div.dt.get_text(" ", strip=True)] = re.sub(r"\s+", " ", div.dd.get_text(" ", strip=True))
    return out


def md_cards() -> dict[str, str]:
    md = render(rich_report(), "markdown")
    body = md.split("## CVE Intelligence")[0]
    parts = re.split(r"(?m)^### (SEC-\d{5}) · ", body)
    return {parts[i]: re.split(r"(?m)^## ", parts[i + 1])[0] for i in range(1, len(parts), 2)}


# ---------------------------------------------------------------- A. every finding shows every item


def test_every_card_has_every_required_row_in_html() -> None:
    all_cards = cards()
    assert len(all_cards) == 15
    for ref, card in all_cards.items():
        present = rows(card)
        for label in REQUIRED_LABELS + ["Risk score", "Priority"]:
            assert present.get(label), f"{ref}: row '{label}' missing or empty"
        assert [h.get_text(strip=True) for h in card.find_all("h4") if h.get_text(strip=True) in BLOCK_HEADINGS] == BLOCK_HEADINGS
        assert present["Finding ID"] == ref


def test_every_card_has_every_required_row_in_markdown() -> None:
    all_cards = md_cards()
    assert len(all_cards) == 15
    for ref, text in all_cards.items():
        for label in REQUIRED_LABELS + ["Risk score", "Priority"]:
            escaped = label.replace("&", "&amp;")
            m = re.search(rf"(?m)^- \*\*{re.escape(escaped)}:\*\*(.*)$", text)
            assert m, f"{ref}: row '{label}' missing"
            assert m.group(1).strip() or re.search(rf"(?m)^- \*\*{re.escape(escaped)}:\*\*\n  - \S", text), f"{ref}: '{label}' empty"
        for heading in BLOCK_HEADINGS:
            assert f"\n**{heading}**\n\n" in text, f"{ref}: block '{heading}' missing"
            after = text.split(f"\n**{heading}**\n\n", 1)[1].lstrip("\n")
            assert after and not after.startswith("**"), f"{ref}: block '{heading}' empty"


def test_full_dependency_card_values() -> None:
    card = cards()["SEC-00001"]
    r = rows(card)
    assert r["Severity"] == "CRITICAL" and r["Confidence"] == "HIGH"
    assert r["Affected asset"] == "Maven:org.apache.logging.log4j:log4j-core@2.14.1"
    assert r["Affected component"] == "Dependency: org.apache.logging.log4j:log4j-core@2.14.1 [Maven]"
    assert r["Vulnerability category"] == "Vulnerable Dependency (Deserialization of Untrusted Data)"
    assert r["Finding class"] == "Confirmed vulnerability"
    assert r["CVSS"] == "10.0 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H; source: NVD)"
    assert r["EPSS"] == ("0.94358 (94.36% estimated probability of exploitation in the next 30 days); "
                         "percentile 99.96%; EPSS date: 2026-11-29")
    assert r["CISA KEV"] == (
        "Listed in the CISA Known Exploited Vulnerabilities catalogue; date added: 2021-12-10; due date: 2021-12-24; "
        "required action: Apply updates per vendor instructions.; known ransomware campaign use: Known")
    exploits = r["Public exploit availability"]
    assert "EDB-50592: Apache Log4j 2 - Remote Code Execution (RCE) (remote, java, verified by Exploit-DB)" in exploits
    assert "EDB-50590: Apache Log4j2 2.14.1 - Information Disclosure (remote, java, not verified)" in exploits
    assert "2 public exploit references." in exploits and "It does not prove that this target is exploitable." in exploits
    assert r["Attack scenario"].startswith("log4j-core 2.14.1 is affected by CVE-2021-44228.")
    assert r["Potential attack type"] == "Component Exploitation: Object Injection"
    assert r["Prerequisites"] == "Reachable over the network (CVSS AV:N) No privileges required (CVSS PR:N)"
    assert r["Impact on confidentiality / integrity / availability"] == (
        "Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH Basis: CVSS vector from NVD")
    assert r["Potential impact"] == "Remote code execution Full compromise of the application process"
    assert r["Business impact"] == "If exploited, this could lead to exposure of data the system holds."
    assert r["Mapping basis"] == "CWE-502 (Deserialization of Untrusted Data) OWASP Top 10 2021 CWE mapping"
    assert r["Not mapped"] == "none recorded"
    assert r["Risk score"] == "98.0 of 100 (custom prioritisation score; original severity CRITICAL)"
    assert r["Priority"] == "P1" and r["Rationale"] == "Base 98/100 from scanner severity CRITICAL"
    assert r["Not known"] == "Internet exposure of the affected service Whether the vulnerable code path is reachable"
    links = {a.get_text(strip=True): a["href"] for a in card.find_all("a")}
    assert links["CWE-502"] == "https://cwe.mitre.org/data/definitions/502.html"
    assert links["T1190: Exploit Public-Facing Application"] == "https://attack.mitre.org/techniques/T1190/"
    assert links["T1552.001: Credentials In Files"] == "https://attack.mitre.org/techniques/T1552/001/"
    assert links["CAPEC-586: Object Injection"] == "https://capec.mitre.org/data/definitions/586.html"
    assert links["CVE-2021-44228"] == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    assert links["GHSA-jfh8-c2jp-5v3q"] == "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"
    assert links["PYSEC-2021-9999"] == "https://osv.dev/vulnerability/PYSEC-2021-9999"
    assert links["CVE-2021-99999 (rejected: withdrawn by CVE.org / NVD)"] == "https://nvd.nist.gov/vuln/detail/CVE-2021-99999"
    assert links["EDB-50592: Apache Log4j 2 - Remote Code Execution (RCE) (remote, java, verified by Exploit-DB)"] == (
        "https://www.exploit-db.com/exploits/50592")
    # 22 evidence, 23 remediation, 24 references + source attribution
    evidence = card.select_one(".evidence-item").get_text(" ", strip=True)
    assert "MANIFEST declared in pom.xml Location: backend/pom.xml:21" in evidence and "constraint 2.14.1" in evidence
    assert "Upgrade log4j-core to 2.17.1 or later." in card.get_text(" ", strip=True)
    table = card.select_one("table")
    assert [th.get_text(strip=True) for th in table.select("thead th")] == ["Source", "Contributed", "Reference"]
    body = [[c.get_text(strip=True) for c in tr.find_all(["th", "td"])] for tr in table.select("tbody tr")]
    assert body[0] == ["vulnix:dependencies", "detection and evidence", "DEP-VULN"]
    assert body[1] == ["GitHub Advisory Database", "affected version range, fixed versions",
                       "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"]
    assert len(body) == 5 and len(table.select("tbody a")) == 4  # the rule id is text, the four URLs are links


def test_dependency_fields() -> None:
    all_cards = cards()
    direct = rows(all_cards["SEC-00001"])
    assert [direct[label] for label in DEPENDENCY_LABELS] == [
        "Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", ">=2.0-beta9,<2.15.0", "2.15.0 , 2.17.1", "direct",
        "direct dependency of the project (declared in backend/pom.xml)",
    ]
    transitive = rows(all_cards["SEC-00011"])
    assert transitive["Installed version"] == "unknown: declared range ^4.17.0"
    assert transitive["Affected version range"] == "not available"
    assert transitive["Direct or transitive"] == "transitive"
    assert transitive["Dependency path"] == "required by express@4.18.2 required by body-parser@1.20.1"
    assert transitive["Affected component"] == "Dependency: lodash (version unknown) [npm]"
    bare = rows(all_cards["SEC-00015"])  # manifest evidence without data: nothing is assumed
    assert bare["Direct or transitive"] == "not available" and bare["Dependency path"].startswith("not available")
    assert "Ecosystem" not in rows(all_cards["SEC-00002"])  # not a dependency finding
    md = md_cards()["SEC-00011"]
    assert "- **Installed version:** unknown: declared range ^4.17.0" in md
    assert "- **Dependency path:**\n  - required by express@4.18.2\n  - required by body-parser@1.20.1" in md


def test_live_web_fields() -> None:
    all_cards = cards()
    csp = rows(all_cards["SEC-00008"])
    assert csp["Affected URL"] == "https://example.com/"
    assert "header: Content-Security-Policy" in csp["Response headers / request-response evidence"]
    assert "status: 200" in csp["Response headers / request-response evidence"]
    assert csp["Reproduction conditions"] == (
        "GET https://example.com/ returned HTTP status 200; response header Content-Security-Policy: no value recorded; "
        "redirect chain: http://example.com/ -> https://example.com/; "
        "observation: Content-Security-Policy header absent from the response")
    assert csp["Limitations and confidence"].startswith("Confidence HIGH. Observed once, at scan time")
    cors = rows(all_cards["SEC-00010"])
    assert cors["Reproduction conditions"].startswith(
        "OPTIONS https://example.com/api returned HTTP status 204; request Origin: https://attacker.example; ")
    bare = rows(all_cards["SEC-00006"])  # live evidence without recorded request data
    assert bare["Response headers / request-response evidence"].startswith("not available")
    assert bare["Reproduction conditions"] == (
        "Request to https://example.com/server-status (HTTP method not recorded); observation: observed")
    tls = rows(all_cards["SEC-00005"])
    assert tls["Reproduction conditions"] == "TLS handshake with example.com:443; observation: TLSv1 handshake completed"
    for ref in ("SEC-00002", "SEC-00004", "SEC-00013"):
        assert not set(LIVE_LABELS) & set(rows(all_cards[ref]))
    md = md_cards()["SEC-00008"]
    assert "- **Affected URL:** https://example.com/" in md and "- **Reproduction conditions:** GET https://example.com/" in md


def test_missing_data_is_stated_never_omitted_or_invented() -> None:
    all_cards = cards()
    bare = rows(all_cards[NO_PROFILE_ID])  # stored without an attack profile and without intel
    assert bare["Finding class"] == "Configuration weakness (derived at report time)"
    for label in ("Vulnerability category", "CWE", "OWASP Top 10", "OWASP API Security Top 10", "MITRE ATT&CK", "CAPEC",
                  "CVSS", "EPSS", "Attack scenario", "Potential attack type", "Prerequisites", "Potential impact",
                  "Business impact", "Impact on confidentiality / integrity / availability", "Not mapped"):
        assert bare[label] == "not available", label
    assert bare["CISA KEV"] == "not applicable (the finding references no CVE)"
    assert bare["Public exploit availability"].startswith("not available")
    assert bare["Related CVE / GHSA / OSV identifiers"] == "none recorded"
    assert bare["Mapping basis"].startswith("No attack classification was stored with this finding")
    text = all_cards[NO_PROFILE_ID].get_text(" ", strip=True)
    assert "References none recorded" in text
    assert "Source attribution not available (no source attribution was recorded for this finding)" in text
    assert "Not known" not in bare  # shown only when the risk engine recorded unknowns

    mapped = rows(all_cards["SEC-00008"])  # profile present, frameworks without a verified mapping
    for label in ("OWASP Top 10", "OWASP API Security Top 10", "MITRE ATT&CK", "CAPEC"):
        assert mapped[label] == "no verified mapping", label
    assert "CAPEC: no verified attack-pattern mapping" in mapped["Not mapped"]

    intel_only = rows(all_cards["SEC-00011"])
    assert intel_only["CVSS"] == "7.2 (CVSS version: not available; vector: not available; source: GHSA)"
    assert intel_only["EPSS"] == "not available" and intel_only["CISA KEV"] == "not listed"
    assert intel_only["Public exploit availability"] == "none recorded"
    assert intel_only["Not known"] == "Installed version of lodash"

    md = md_cards()[NO_PROFILE_ID]
    assert "- **CAPEC:** not available" in md and "- **Finding class:** Configuration weakness (derived at report time)" in md
    assert "**References**\n\nnone recorded" in md


def test_finding_without_any_optional_data_still_renders() -> None:
    f = Finding(rule_id="OLD-RULE", title="Stored by an older version", category=Category.DEPENDENCY,
                severity=Severity.MEDIUM, target="npm:left-pad", cve_ids=["CVE-2020-0001"], package="left-pad")
    report = ScanReport(command="scan deps", target="/srv/app", profile="quick", started_at=datetime(2026, 11, 30, 10, 0, 0),
                        findings=[f])
    soup = BeautifulSoup(render(report, "html"), "html.parser")
    card = soup.select_one("article.card")
    r = rows(card)
    assert card["data-finding-id"] == "F-00001" and r["Finding ID"] == "F-00001"
    assert r["Installed version"] == "unknown: declared range not available"
    assert r["CISA KEV"] == "not available (no vulnerability intelligence is attached to this finding)"
    assert r["Risk score"] == "not scored" and r["Priority"] == "not scored"
    text = card.get_text(" ", strip=True)
    assert "Technical evidence not available (no evidence was recorded for this finding)" in text
    assert "Description not available" in text and "Remediation not available" in text
    md = render(report, "markdown")
    assert "### F-00001 · Stored by an older version" in md and "- **Risk score:** not scored" in md
    for fmt in ("json", "sarif"):
        assert json.loads(render(report, fmt))


def test_epss_wording_never_calls_it_severity_or_vulnerability_likelihood() -> None:
    assert EPSS_MEANING == "estimated probability of exploitation in the next 30 days"
    report = rich_report()
    assert EPSS_MEANING in epss_text(report.findings[0])
    for fmt in ("html", "markdown"):
        out = render(report, fmt).lower()
        assert EPSS_MEANING in out
        for wrong in ("epss severity", "likelihood of being vulnerable", "probability of being vulnerable",
                      "probability that the target is vulnerable"):
            assert wrong not in out
    percentile_as_percent = mk(1, "R", "t", Category.DEPENDENCY, Component.DEPENDENCY, Severity.LOW,
                               FindingStatus.CONFIRMED, "x", 1.0, "P4", intel=Intel(epss_score=0.5, epss_percentile=97.5))
    assert epss_text(percentile_as_percent) == (
        "0.50000 (50.00% estimated probability of exploitation in the next 30 days); percentile 97.50%; "
        "EPSS date: not available")


def test_kev_wording() -> None:
    listed = mk(1, "R", "t", Category.DEPENDENCY, Component.DEPENDENCY, Severity.LOW, FindingStatus.CONFIRMED, "x", 1.0,
                "P4", cve_ids=["CVE-2020-0001"], intel=Intel(known_exploited=True))
    assert kev_text(listed) == (
        "Listed in the CISA Known Exploited Vulnerabilities catalogue; date added: not available; due date: not available; "
        "required action: not available; known ransomware campaign use: not available")
    listed.intel = Intel()
    assert kev_text(listed) == "not listed"


def test_reproduction_never_shows_masked_keys() -> None:
    f = mk(1, "R", "t", Category.HTTP_SECURITY, Component.FRONTEND, Severity.LOW, FindingStatus.CONFIRMED,
           "https://example.com/", 1.0, "P4")
    e = Evidence(type=EvidenceType.HTTP_RESPONSE, description="seen",
                 data={"url": "https://example.com/a", "method": "HEAD", "status": 301, "request": {"token": "SECRET-1"},
                       "secret": "SECRET-2"})
    text = reproduction(f, e)
    assert text == "HEAD https://example.com/a returned HTTP status 301; observation: seen"
    assert "SECRET" not in repr(build_groups(f.model_copy(update={"evidence": [e]}), "X", ""))


@pytest.mark.parametrize(
    ("value", "url"),
    [
        ("T1190: Exploit Public-Facing Application", "https://attack.mitre.org/techniques/T1190/"),
        ("T1552.001", "https://attack.mitre.org/techniques/T1552/001/"),
        ("T1552.0011: x", None), ("T119: short", None), ("TA0001: tactic", None), ("x T1190", None),
        ('T1190"><img src=x>', None),
    ],
)
def test_attack_links(value: str, url: str | None) -> None:
    assert attack_link(value).url == url and attack_link(value).text == value


def test_capec_and_advisory_links() -> None:
    assert capec_link("CAPEC-66: SQL Injection").url == "https://capec.mitre.org/data/definitions/66.html"
    assert capec_link("CAPEC-66/../x").url is None and capec_link("66").url is None
    assert advisory_link("GHSA-jfh8-c2jp-5v3q").url == "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"
    assert advisory_link("GHSA-not-a-real-id").url is None
    assert advisory_link("PYSEC-2021-9999").url == "https://osv.dev/vulnerability/PYSEC-2021-9999"
    assert advisory_link("GO-2024-2611").url == "https://osv.dev/vulnerability/GO-2024-2611"
    assert advisory_link("CVE-2021-44228").url == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    for bad in ("javascript:alert(1)", "PYSEC-1/../../x", "https://evil.example/x", "a b", ""):
        assert advisory_link(bad).url is None, bad
    assert split_advisories(["GHSA-a", "PYSEC-1", "ghsa-b", "PYSEC-1", "CVE-1"]) == (["GHSA-a", "ghsa-b"], ["PYSEC-1", "CVE-1"])


# ---------------------------------------------------------------- B. findings by class


def test_findings_by_class_overview() -> None:
    view = build_view(rich_report())
    assert [(g.title, [i.ref for i in g.items]) for g in view.classes] == [
        ("Confirmed vulnerabilities", ["SEC-00001", "SEC-00004"]),
        ("Potential vulnerabilities", ["SEC-00002", "SEC-00003", "SEC-00015"]),
        ("Configuration weaknesses", ["SEC-00005", "SEC-00006", "SEC-00007", "SEC-00008", "SEC-00009", "SEC-00010",
                                      "SEC-00012", "SEC-00013"]),
        ("Informational findings", ["SEC-00014"]),
        ("Intelligence-only indicators", ["SEC-00011"]),
    ]
    assert [i.note for i in view.classes[1].items] == ["", "", "Not affected"]
    soup = BeautifulSoup(render(rich_report(), "html"), "html.parser")
    heading = soup.find(id="findings-by-class")
    assert heading.name == "h3" and heading.find_parent("section")["aria-labelledby"] == "executive-summary"
    groups = soup.select("dl.classes > div")
    assert groups[0].dt.get_text(strip=True) == "Confirmed vulnerabilities (2)"
    assert [a["href"] for a in groups[0].select("a")] == ["#finding-SEC-00001", "#finding-SEC-00004"]
    assert "SEC-00015 (Not affected)" in groups[1].dd.get_text(" ", strip=True)
    ids = {el["id"] for el in soup.find_all(id=True)}
    assert all(a["href"][1:] in ids for g in groups for a in g.select("a"))
    empty = BeautifulSoup(render(headers_only_report(), "html"), "html.parser")
    assert [d.dd.get_text(strip=True) for d in empty.select("dl.classes > div")] == ["none"] * 5


def test_class_badge_is_a_text_label_on_every_card() -> None:
    report = rich_report()
    expected = {f.finding_id: CLASS_LABELS[class_of(f)] for f in report.findings}
    assert set(expected.values()) == set(CLASS_LABELS.values())  # the fixture covers all five classes
    for ref, card in cards().items():
        badge = card.select_one(".chips .chip.cls")
        assert badge.get_text(strip=True) == f"Class: {expected[ref]}"
        assert card["data-finding-class"] == expected[ref]
    for ref, text in md_cards().items():
        assert f"**Class: {expected[ref]}**" in text.splitlines()[2]
    assert CLASS_LABELS == {
        FindingClass.CONFIRMED_VULNERABILITY: "Confirmed vulnerability",
        FindingClass.POTENTIAL_VULNERABILITY: "Potential vulnerability",
        FindingClass.CONFIGURATION_WEAKNESS: "Configuration weakness",
        FindingClass.INFORMATIONAL: "Informational observation",
        FindingClass.INTELLIGENCE_ONLY: "Intelligence-only indicator",
    }


# ---------------------------------------------------------------- C. executive summary


def test_executive_summary_model() -> None:
    s = build_view(rich_report()).summary
    assert s.total == 15
    assert s.by_class == (("Confirmed vulnerabilities", 2), ("Potential vulnerabilities", 3), ("Configuration weaknesses", 8),
                          ("Informational findings", 1), ("Intelligence-only indicators", 1))
    assert [(t.ref, t.severity, t.score) for t in s.top_risks] == [
        ("SEC-00001", "CRITICAL", "98.0"), ("SEC-00002", "CRITICAL", "80.0"), ("SEC-00003", "HIGH", "70.0"),
        ("SEC-00004", "HIGH", "68.0"), ("SEC-00005", "HIGH", "66.0"),
    ]
    assert [i.ref for i in s.kev] == ["SEC-00001"] and [i.ref for i in s.exploits] == ["SEC-00001"]
    assert [(c.kind, c.name, c.count, c.refs) for c in s.components] == [
        ("Asset", "https://example.com/", 2, ("SEC-00008", "SEC-00009")),
        ("Package", "org.apache.logging.log4j:log4j-core", 1, ("SEC-00001",)),
        ("File", "api/db.py", 1, ("SEC-00002",)),
        ("File", "web/src/app.js", 1, ("SEC-00003",)),
        ("File", "api/settings.py", 1, ("SEC-00004",)),
    ]
    assert s.components[0].components == "Backend, Frontend"
    assert [(p.text, p.max_score) for p in s.priorities] == [
        ("Upgrade log4j-core to 2.17.1 or later.", "98.0"), ("Use parameterised queries.", "80.0"),
        ("Fix SAST-DOM-XSS.", "70.0"), ("Rotate the credential and load it from a secret manager.", "68.0"),
        ("Fix TLS-PROTO-OLD.", "66.0"),
    ]
    assert len({p.text for p in s.priorities}) == 5


def test_most_affected_components_groups_by_package_then_file() -> None:
    report = rich_report()
    extra = mk(16, "SAST-X", "second issue in db.py", Category.SOURCE_CODE, Component.BACKEND, Severity.LOW,
               FindingStatus.POTENTIAL, "api/db.py", 10.0, "P4",
               evidence=[Evidence(type=EvidenceType.CODE, description="x", file="api/db.py", line=90)])
    third = extra.model_copy(update={"finding_id": "SEC-00017"})
    report.findings += [extra, third]
    top = build_view(report).summary.components[0]
    assert (top.kind, top.name, top.count) == ("File", "api/db.py", 3)
    names = [c.name for c in build_view(report).summary.components]
    assert "django" not in names  # the Not affected record is not counted as an affected component


def test_executive_summary_rendered_in_html_and_markdown() -> None:
    soup = BeautifulSoup(render(rich_report(), "html"), "html.parser")
    section = soup.select_one("section[aria-labelledby=executive-summary]")
    text = re.sub(r"\s+", " ", section.get_text(" ", strip=True))
    md = render(rich_report(), "markdown").split("## Assessment Scope")[0]
    for out in (text, re.sub(r"\s+", " ", md)):
        for expected in (
            "Findings by class", "Top risks", "Known exploited vulnerabilities (CISA KEV)",
            "Findings with public exploit references", "Most affected components", "Recommended remediation priorities",
            "This assessment is PARTIAL. 1 module failed (exposure). 1 module was skipped (host).",
            "SEC-00001 Vulnerable dependency log4j-core (CRITICAL, risk score 98.0)",
            "Exploit availability does not prove that the target is exploitable",
            "Upgrade log4j-core to 2.17.1 or later.", "org.apache.logging.log4j:log4j-core",
        ):
            assert expected in out, expected
    indicators = {tr.th.get_text(" ", strip=True): tr.td.get_text(strip=True) for tr in section.select("table")[0].select("tbody tr")}
    assert indicators["Total findings"] == "15"
    assert [indicators[f"{s} findings"] for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")] == ["2", "3", "5", "4", "1"]
    assert indicators["Class: Confirmed vulnerabilities"] == "2" and indicators["Class: Potential vulnerabilities"] == "3"
    assert "| Confirmed vulnerabilities | 2 |" in md and "| Potential vulnerabilities | 3 |" in md and "| Total | 15 |" in md


def test_executive_summary_says_none_explicitly() -> None:
    report = headers_only_report()
    text = re.sub(r"\s+", " ", BeautifulSoup(render(report, "html"), "html.parser")
                  .select_one("section[aria-labelledby=executive-summary]").get_text(" ", strip=True))
    md = render(report, "markdown")
    for out in (text, md):
        assert "None: no finding references a vulnerability listed in the CISA KEV catalogue." in out
        assert "None: no finding references a vulnerability with a public exploit entry." in out
        assert "No scored findings to rank." in out
        assert "No findings, so no component is affected." in out
        assert "No remediation actions are recommended by this scan." in out
        assert "PARTIAL" not in out


def test_skipped_and_failed_modules_are_named() -> None:
    report = headers_only_report()
    report.modules.append(ModuleResult(name="tls", status="skipped", reason="no url target provided"))
    statement = build_view(report).summary.partial_statement
    assert statement.startswith("1 module was skipped (tls).") and "PARTIAL" not in statement  # nothing failed
    report.modules.append(ModuleResult(name="cors", status="failed", reason="boom"))
    report.status = "partial"
    statement = build_view(report).summary.partial_statement
    assert statement.startswith("This assessment is PARTIAL. 1 module failed (cors). 1 module was skipped (tls).")
    for fmt in ("html", "markdown"):
        assert "1 module failed (cors). 1 module was skipped (tls)." in render(report, fmt)


# ---------------------------------------------------------------- D. JSON integration keys


def test_json_top_level_integration_keys() -> None:
    doc = json.loads(render(rich_report(), "json"))
    f = doc["findings"][0]
    assert f["finding_class"] == "CONFIRMED_VULNERABILITY"
    assert f["vulnerability_type"] == "Vulnerable Dependency (Deserialization of Untrusted Data)"
    assert f["cwe"] == ["CWE-502"] == f["cwe_ids"]
    assert f["owasp_categories"] == ["A06:2021 Vulnerable and Outdated Components",
                                     "A08:2021 Software and Data Integrity Failures", "API8:2023 Security Misconfiguration"]
    assert f["mitre_attack"] == ["T1190: Exploit Public-Facing Application", "T1552.001: Credentials In Files"]
    assert f["capec"] == ["CAPEC-586: Object Injection"]
    assert f["affected_asset"] == "Maven:org.apache.logging.log4j:log4j-core@2.14.1" == f["target"]
    assert f["affected_component"] == "org.apache.logging.log4j:log4j-core" and f["detected_version"] == "2.14.1"
    assert f["ghsa_ids"] == ["GHSA-jfh8-c2jp-5v3q"] and f["osv_ids"] == ["PYSEC-2021-9999"]
    assert f["exploit_available"] is True and f["known_exploited"] is True
    assert f["epss_score"] == 0.94358 and f["cvss_score"] == 10.0
    assert f["attack_scenario"].startswith("log4j-core 2.14.1 is affected")
    assert f["potential_impact"] == ["Remote code execution", "Full compromise of the application process"]
    assert f["prerequisites"] == ["Reachable over the network (CVSS AV:N)", "No privileges required (CVSS PR:N)"]
    assert f["business_impact"] == "If exploited, this could lead to exposure of data the system holds."
    assert len(f["source_provenance"]) == 5 and f["source_provenance"][0]["reference"] == "DEP-VULN"
    # the nested objects are still there, unchanged
    assert f["attack"]["finding_class"] == "CONFIRMED_VULNERABILITY" and f["attack"]["cia"]["integrity"] == "HIGH"
    assert f["intel"]["rejected_cves"] == ["CVE-2021-99999"] and f["intel"]["kev_ransomware"] == "Known"
    assert f["risk"]["unknowns"][0] == "Internet exposure of the affected service"
    keys = {"vulnerability_type", "cwe", "owasp_categories", "mitre_attack", "capec", "affected_asset",
            "affected_component", "detected_version", "ghsa_ids", "osv_ids", "exploit_available", "known_exploited",
            "epss_score", "cvss_score", "attack_scenario", "potential_impact", "prerequisites", "business_impact",
            "source_provenance", "finding_class"}
    for finding in doc["findings"]:
        assert keys <= set(finding), finding["finding_id"]


def test_json_keys_for_findings_without_profile_or_intel() -> None:
    doc = json.loads(render(rich_report(), "json"))
    bare = next(f for f in doc["findings"] if f["finding_id"] == NO_PROFILE_ID)
    assert bare["attack"] is None and bare["finding_class"] == "CONFIGURATION_WEAKNESS"
    assert (bare["vulnerability_type"], bare["attack_scenario"], bare["business_impact"]) == (None, None, None)
    assert (bare["owasp_categories"], bare["mitre_attack"], bare["capec"], bare["prerequisites"]) == ([], [], [], [])
    assert (bare["epss_score"], bare["cvss_score"], bare["detected_version"]) == (None, None, None)
    assert bare["exploit_available"] is False and bare["known_exploited"] is False
    assert bare["affected_component"] == "Infrastructure" and bare["ghsa_ids"] == [] and bare["osv_ids"] == []
    assert doc["summary"]["by_class"]["CONFIGURATION_WEAKNESS"] == 8  # includes the derived one
    loaded = Finding.model_validate(bare)  # derived keys do not break the round trip
    assert loaded.attack is None and loaded.finding_id == NO_PROFILE_ID


# ---------------------------------------------------------------- G. injection safety of every field


def xss_report(payload: str) -> ScanReport:
    intel = Intel(
        cvss_score=7.5, cvss_source=payload, cvss_vector=payload, cvss_version=payload, cna=payload,
        advisory_ids=[payload, f"GHSA-{payload}", f"PYSEC-{payload}"], rejected_cves=[payload], epss_score=0.1,
        epss_date=payload, known_exploited=True, kev_date_added=payload, kev_due_date=payload,
        kev_required_action=payload, kev_ransomware=payload, affected_range=payload, fixed_versions=[payload],
        public_exploits=[{"edb_id": payload, "title": payload, "type": payload, "platform": payload, "url": payload}],
        sources=[payload],
    )
    attack = AttackProfile(
        finding_class=FindingClass.POTENTIAL_VULNERABILITY, vulnerability_type=payload, attack_type=payload,
        owasp=[payload], owasp_api=[payload], capec=[payload], mitre_attack=[payload], attack_scenario=payload,
        prerequisites=[payload], potential_impact=[payload], cia={"confidentiality": payload}, cia_basis=payload,
        business_impact=payload, mapping_basis=[payload], unmapped=[payload],
    )
    finding = Finding(
        finding_id="SEC-00001", rule_id="R-1", title=payload, category=Category.DEPENDENCY, component=Component.DEPENDENCY,
        severity=Severity.HIGH, target=payload, description=payload, impact=payload, remediation=payload,
        references=[payload], cve_ids=[payload], cwe_ids=[payload], tags=[payload], package=payload,
        package_version=payload, ecosystem=payload, intel=intel, attack=attack,
        risk=Risk(score=50.0, priority="P2", rationale=[payload], unknowns=[payload]),
        source_provenance=[{"source": payload, "contributed": payload, "reference": payload}],
        evidence=[
            Evidence(type=EvidenceType.CODE, description=payload, file=payload, line=3, snippet=payload, data={payload: payload}),
            Evidence(type=EvidenceType.MANIFEST, description=payload, data={"constraint": payload, "parents": [payload]}),
            Evidence(type=EvidenceType.HTTP_RESPONSE, description=payload,
                     data={"url": payload, "method": payload, "header": payload, "values": [payload], "origin": payload,
                           "redirect_chain": [payload], "status": payload}),
        ],
    )
    return ScanReport(
        command="scan full", target=payload, profile="standard", started_at=datetime(2026, 11, 30, 10, 0, 0),
        findings=[finding], notes=[payload], modules=[ModuleResult(name="code", status="failed", reason=payload)],
        technologies=[Technology(name=payload, category=payload, version=payload,
                                 evidence=[TechEvidence(source=payload, detail=payload, file=payload)])],
    )


@pytest.mark.parametrize("payload", [XSS_SCRIPT, XSS_ATTR, XSS_URL])
def test_xss_payload_in_every_field_html(payload: str) -> None:
    html = render(xss_report(payload), "html")
    soup = BeautifulSoup(html, "html.parser")
    assert soup.find_all(["script", "img", "iframe", "object", "embed", "svg", "form", "link", "base"]) == []
    assert len(soup.find_all("meta")) == 6 and len(soup.find_all("style")) == 1
    for tag in soup.find_all(True):
        assert not [a for a in tag.attrs if a.lower().startswith("on")], tag
        for attr in ("href", "src", "action", "formaction", "srcset", "xlink:href"):
            value = str(tag.attrs.get(attr, "")).strip().lower()
            assert not value.startswith(("javascript:", "data:", "vbscript:")), tag
    hrefs = [a["href"] for a in soup.find_all("a")]
    assert all(h.startswith(("#", "http://", "https://")) for h in hrefs)
    assert not [h for h in hrefs if not h.startswith("#")], "no payload may ever become an external link"
    ids = {el["id"] for el in soup.find_all(id=True)}
    assert all(h[1:] in ids for h in hrefs)
    # the payload stays readable as text in the card
    assert soup.select_one("article.card").get_text().count(payload) >= 20


@pytest.mark.parametrize("payload", [XSS_SCRIPT, XSS_ATTR, XSS_URL])
def test_xss_payload_in_every_field_markdown(payload: str) -> None:
    md = render(xss_report(payload), "markdown")
    outside = re.sub(r"(?ms)^(`{3,})text\n.*?^\1\n", "", md)
    assert "<script" not in outside and "<img" not in outside
    assert re.findall(r"\]\(<?[^)]*\)", outside) == []  # no Markdown link at all: nothing here is an http(s) URL
    assert len(re.findall(r"(?m)^## ", outside)) == 17 and len(re.findall(r"(?m)^### ", outside)) == 2


def test_links_only_for_http_and_https() -> None:
    report = rich_report()
    report.findings[0].references = ["ftp://example.com/x", "file:///etc/passwd", "//example.com/x", "mailto:a@example.com",
                                     "HTTPS://Example.com/Upper", "http://example.com/plain"]
    report.findings[0].source_provenance = [{"source": "s", "contributed": "c", "reference": "data:text/html,x"}]
    soup = BeautifulSoup(render(report, "html"), "html.parser")
    card = soup.find(id="finding-SEC-00001")
    refs = [a["href"] for a in card.select("ul.refs a")]
    assert refs == ["HTTPS://Example.com/Upper", "http://example.com/plain"]
    assert card.select("table a") == []
    for a in soup.find_all("a"):
        assert a["href"].lower().startswith(("#", "http://", "https://"))
    md = render(report, "markdown")
    card_md = md.split("### SEC-00001 · ")[1].split("### SEC-")[0]
    assert "(<ftp://" not in card_md and "(<file:" not in card_md and "(<data:" not in card_md and "(<//" not in card_md
    assert "[http://example.com/plain](<http://example.com/plain>)" in card_md
