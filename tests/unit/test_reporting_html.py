"""HTML report: structure, escaping (XSS), secret handling, self-containment, accessibility basics."""

from __future__ import annotations

import itertools
import re

from bs4 import BeautifulSoup
from reporting_fixtures import (
    PLANTED_SECRET,
    XSS_SCRIPT,
    empty_report,
    headers_only_report,
    hostile_report,
    rich_report,
)

from vulnix.reporting import render
from vulnix.reporting.html_report import TEMPLATE_DIR, TEMPLATE_NAME, _environment

SECTIONS = [
    "Executive Summary", "Assessment Scope", "Scan Configuration", "Technology Inventory", "Frontend Findings",
    "Backend Findings", "Dependency Vulnerabilities", "Server Misconfigurations", "HTTP Security Findings",
    "TLS Findings", "Secrets Findings", "Infrastructure Findings", "CVE Intelligence", "Exploit Availability",
    "Risk Prioritization", "Remediation Recommendations", "Technical Evidence",
]


def soup_of(report) -> BeautifulSoup:
    return BeautifulSoup(render(report, "html"), "html.parser")


def h2_titles(soup: BeautifulSoup) -> list[str]:
    return [re.sub(r"\s*\(\d+\)$", "", h.get_text(" ", strip=True)) for h in soup.find_all("h2")]


def test_all_sections_present_in_order() -> None:
    for report in (rich_report(), empty_report(), hostile_report()):
        assert h2_titles(soup_of(report)) == SECTIONS


def test_table_of_contents_anchors_resolve() -> None:
    soup = soup_of(rich_report())
    hrefs = [a["href"] for a in soup.select("nav.toc a")]
    assert len(hrefs) == 17 and hrefs[0] == "#executive-summary" and hrefs[-1] == "#technical-evidence"
    ids = {el["id"] for el in soup.find_all(id=True)}
    for a in soup.find_all("a", href=re.compile(r"^#")):
        assert a["href"][1:] in ids, a["href"]


def test_each_finding_rendered_exactly_once_in_finding_sections() -> None:
    soup = soup_of(rich_report())
    cards = soup.select("section.findings article.card")
    assert sorted(c["id"] for c in cards) == [f"finding-SEC-{n:05d}" for n in range(1, 16)]
    assert [c["id"] for c in soup.select("#secrets-findings ~ article.card")] == ["finding-SEC-00004"]
    counts = {s.h2["id"]: len(s.select("article.card")) for s in soup.select("section.findings")}
    assert counts == {
        "frontend-findings": 1, "backend-findings": 2, "dependency-vulnerabilities": 3, "server-misconfigurations": 3,
        "http-security-findings": 3, "tls-findings": 1, "secrets-findings": 1, "infrastructure-findings": 1,
    }


def test_finding_card_content() -> None:
    card = soup_of(rich_report()).find(id="finding-SEC-00001")
    text = card.get_text(" ", strip=True)
    assert "SEC-00001 Vulnerable dependency log4j-core" in text
    chips = [c.get_text(strip=True) for c in card.select(".chip")]
    assert chips[:4] == ["CRITICAL", "Confidence: HIGH", "Status: Confirmed", "Class: Confirmed vulnerability"]
    assert "Known exploited (CISA KEV)" in chips and "Public exploit available" in chips and "direct" in chips
    assert card.select_one(".badge-kev") is not None and card.select_one(".badge-exploit") is not None
    links = {a.get_text(strip=True): a["href"] for a in card.find_all("a")}
    assert links["CVE-2021-44228"] == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    assert links["CWE-502"] == "https://cwe.mitre.org/data/definitions/502.html"
    assert "https://logging.apache.org/log4j/2.x/security.html" in links
    for expected in (
        "backend/pom.xml:21", "org.apache.logging.log4j:log4j-core@2.14.1 [Maven]", "Description of DEP-VULN.",
        "Impact of DEP-VULN.", "Upgrade log4j-core to 2.17.1 or later.",
        "10.0 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H; source: NVD)",
        "date added: 2021-12-10; due date: 2021-12-24", "Priority P1", "98.0 of 100", "Base 98/100 from scanner severity",
    ):
        assert expected in text, expected


def test_status_labels_are_human_wording() -> None:
    soup = soup_of(rich_report())
    label = {c["id"]: c.select_one(".chip.status").get_text(strip=True) for c in soup.select("article.card")}
    assert label["finding-SEC-00002"] == "Status: Potential"
    assert label["finding-SEC-00005"] == "Status: Runtime exposure confirmed"
    assert label["finding-SEC-00011"] == "Status: Unverified advisory"
    assert label["finding-SEC-00015"] == "Status: Not affected"


def test_partial_scan_warning_and_scope() -> None:
    soup = soup_of(rich_report())
    warning = soup.select_one("section[aria-labelledby=executive-summary] .warning").get_text(" ", strip=True)
    assert "This assessment is PARTIAL. 1 module failed (exposure). 1 module was skipped (host)." in warning
    scope = soup.select_one("section[aria-labelledby=assessment-scope]").get_text(" ", strip=True)
    assert "timed out after 600s" in scope and "no host target provided" in scope
    assert "web/yarn.lock: malformed, skipped" in scope
    assert soup_of(headers_only_report()).select_one("section[aria-labelledby=executive-summary] .warning") is None


def test_empty_sections_say_no_findings_or_not_assessed() -> None:
    soup = soup_of(headers_only_report())
    msg = {s.h2["id"]: s.select_one("p.empty").get_text(" ", strip=True) for s in soup.select("section.findings")}
    assert msg["http-security-findings"].startswith("No findings in this category.")
    assert msg["tls-findings"] == "Not assessed: the related module(s) did not complete: tls (not run)."
    assert msg["frontend-findings"].startswith("Not assessed")
    rich = soup_of(rich_report())
    assert rich.select_one("#server-misconfigurations").parent.select_one(".warning") is not None


def test_empty_report_renders_cleanly() -> None:
    soup = soup_of(empty_report())
    text = soup.get_text(" ", strip=True)
    assert "No technologies were identified by this scan." in text
    assert "No finding in this report references a CVE." in text
    assert "No findings, so there is no evidence to show." in text
    assert len(soup.select("section.findings p.empty")) == 8
    assert soup.select("article.card") == []


def test_cross_cutting_tables() -> None:
    soup = soup_of(rich_report())
    exploit = soup.select_one("section[aria-labelledby=exploit-availability]")
    assert "does not prove that the target is exploitable" in exploit.select_one(".warning").get_text()
    assert [a["href"] for a in exploit.select("tbody a")] == [
        "https://www.exploit-db.com/exploits/50590", "https://www.exploit-db.com/exploits/50592",
    ]
    risk_head = [th.get_text(strip=True) for th in soup.select("section[aria-labelledby=risk-prioritization] thead th")]
    assert "Original severity" in risk_head and "Risk score" in risk_head
    tech = soup.select_one("section[aria-labelledby=technology-inventory]").get_text(" ", strip=True)
    assert "unknown (not evidenced)" in tech


def test_xss_payloads_are_only_escaped() -> None:
    html = render(hostile_report(), "html")
    assert PLANTED_SECRET not in html
    assert XSS_SCRIPT not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img" not in html
    assert not re.search(r"<[^>]*\son\w+\s*=", html)
    soup = BeautifulSoup(html, "html.parser")
    assert soup.find_all("script") == []
    assert soup.find_all("img") == []
    for tag in soup.find_all(True):
        assert not [a for a in tag.attrs if a.lower().startswith("on")], tag
        for attr in ("href", "src", "action", "formaction"):
            value = str(tag.attrs.get(attr, "")).strip().lower()
            assert not value.startswith(("javascript:", "data:", "vbscript:")), tag
    hrefs = [a["href"] for a in soup.find_all("a")]
    assert "https://example.com/ok" in hrefs and "https://example.com/provenance" in hrefs
    assert "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q" in hrefs  # the one well-formed advisory id
    assert not [h for h in hrefs if "onerror" in h or "<" in h or '"' in h]
    assert not [h for h in hrefs if "attack.mitre.org" in h or "capec.mitre.org" in h or "osv.dev" in h]
    card_text = soup.find(id="finding-SEC-00001").get_text(" ", strip=True)
    for label in ("Attack scenario", "Prerequisites", "Source attribution", "Not known", "Dependency path",
                  "Reproduction conditions", "rejected: withdrawn"):
        assert label in card_text, label
    assert all(h.startswith(("#", "https://", "http://")) for h in hrefs)
    # the payload text itself is still visible to the reader, as text
    assert "<script>alert(1)</script>" in soup.find(id="finding-SEC-00001").get_text()
    assert "javascript:alert(1)" in soup.get_text()


def test_external_links_have_rel_noopener_noreferrer() -> None:
    soup = soup_of(rich_report())
    external = [a for a in soup.find_all("a") if not a["href"].startswith("#")]
    assert len(external) >= 5
    for a in external:
        assert a["rel"] == ["noopener", "noreferrer"]


def test_no_secret_values_and_redaction_kept() -> None:
    html = render(rich_report(), "html")
    assert PLANTED_SECRET not in html
    soup = BeautifulSoup(html, "html.parser")
    block = soup.find(id="evidence-finding-SEC-00004")
    assert block.select_one("pre").get_text() == "[REDACTED]"
    assert "aws-access-key" in block.get_text()


def test_no_external_resources_and_no_scripts() -> None:
    html = render(rich_report(), "html")
    soup = BeautifulSoup(html, "html.parser")
    assert soup.find_all(["script", "img", "iframe", "object", "embed", "link", "video", "audio", "form"]) == []
    for tag in soup.find_all(True):
        if tag.name != "a":
            assert "href" not in tag.attrs and "src" not in tag.attrs, tag
    css = "\n".join(s.get_text() for s in soup.find_all("style"))
    assert "@import" not in css and "url(" not in css and "http" not in css


def test_autoescape_is_on_for_the_report_template() -> None:
    env = _environment()
    assert env.autoescape(TEMPLATE_NAME) is True and env.autoescape(None) is True
    assert env.from_string("{{ x }}").render(x="<b>") == "&lt;b&gt;"


def test_template_never_marks_data_safe() -> None:
    template = (TEMPLATE_DIR / TEMPLATE_NAME).read_text(encoding="utf-8").split("#}", 1)[1]
    assert not re.search(r"\|\s*safe\b", template)
    assert "autoescape false" not in template and "<script" not in template


def test_accessibility_and_responsive_basics() -> None:
    html = render(rich_report(), "html")
    soup = BeautifulSoup(html, "html.parser")
    assert soup.html["lang"] == "en"
    assert soup.find("meta", attrs={"name": "viewport"}) is not None
    assert len(soup.find_all("h1")) == 1
    levels = [int(h.name[1]) for h in soup.find_all(re.compile(r"^h[1-6]$"))]
    assert levels[0] == 1
    assert all(b - a <= 1 for a, b in itertools.pairwise(levels)), "heading levels must not skip"
    for th in soup.find_all("th"):
        assert th.get("scope") in ("col", "row")
    for table in soup.find_all("table"):
        assert "table-wrap" in table.parent["class"]  # wide tables scroll inside their own container
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        chip = soup.select_one(f".chip.sev-{sev.lower()}")
        assert chip is not None and chip.get_text(strip=True) == sev  # colour is never the only signal
    assert "prefers-color-scheme: dark" in html and "@media print" in html
    assert "break-inside: avoid" in html and ".table-wrap { overflow-x: auto" in html


def test_deterministic() -> None:
    assert render(rich_report(), "html") == render(rich_report(), "html")
