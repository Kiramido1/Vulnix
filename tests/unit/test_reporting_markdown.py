"""Markdown report: section order, one heading per finding, escaping of tables / HTML / code fences."""

from __future__ import annotations

import re

from reporting_fixtures import PLANTED_SECRET, empty_report, headers_only_report, hostile_report, rich_report
from test_reporting_html import SECTIONS

from vulnix.reporting import render
from vulnix.reporting.markdown_report import fenced, md_cell, md_inline, md_text, table


def without_fences(md: str) -> str:
    return re.sub(r"(?ms)^(`{3,})text\n.*?^\1\n", "", md)


def test_sections_in_order() -> None:
    for report in (rich_report(), empty_report(), hostile_report()):
        md = without_fences(render(report, "markdown"))
        assert re.findall(r"(?m)^## (.+)$", md) == SECTIONS
        assert len(re.findall(r"(?m)^# ", md)) == 1


def test_each_finding_has_exactly_one_heading() -> None:
    md = render(rich_report(), "markdown")
    assert sorted(re.findall(r"(?m)^### (SEC-\d{5}) · ", md)) == [f"SEC-{n:05d}" for n in range(1, 16)]
    secrets = md.split("## Secrets Findings")[1].split("## Infrastructure Findings")[0]
    assert re.findall(r"(?m)^### (SEC-\d{5})", secrets) == ["SEC-00004"]
    assert "- **Status:** Confirmed" in secrets and "- **Location:** api/settings.py:5" in secrets


def test_finding_fields_and_tables() -> None:
    md = render(rich_report(), "markdown")
    assert ("- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-44228](<https://nvd.nist.gov/vuln/detail/CVE-2021-44228>), "
            "[GHSA-jfh8-c2jp-5v3q](<https://github.com/advisories/GHSA-jfh8-c2jp-5v3q>), "
            "[PYSEC-2021-9999](<https://osv.dev/vulnerability/PYSEC-2021-9999>), "
            "[CVE-2021-99999 (rejected: withdrawn by CVE.org / NVD)](<https://nvd.nist.gov/vuln/detail/CVE-2021-99999>)") in md
    assert "- **CWE:** [CWE-502](<https://cwe.mitre.org/data/definitions/502.html>)" in md
    assert "- **Tags:** KNOWN\\_EXPLOITED, PUBLIC\\_EXPLOIT\\_AVAILABLE, direct" in md
    assert "- **Risk score:** 98.0 of 100 (custom prioritisation score; original severity CRITICAL)" in md
    assert "- **Priority:** P1" in md
    assert "| CVE-2021-44228 | 50592 | Apache Log4j 2 - Remote Code Execution (RCE) | remote | java | Yes | https://www.exploit-db.com/exploits/50592 |" in md
    assert "| NGINX | server | unknown (not evidenced) | MEDIUM | . | http: Server header without version |" in md
    assert "Exploit availability does not prove that the target is exploitable" in md
    assert "> **Warning:** This assessment is PARTIAL. 1 module failed (exposure)." in md
    assert "| exposure | failed | timed out after 600s |" in md


def test_empty_and_not_assessed_sections() -> None:
    md = render(headers_only_report(), "markdown")
    tls = md.split("## TLS Findings")[1].split("## Secrets Findings")[0].strip()
    assert tls == "Not assessed: the related module(s) did not complete: tls (not run)."
    assert "No findings to prioritise." in md and "**Warning:**" not in md
    assert render(empty_report(), "markdown").endswith("No findings, so there is no evidence to show.\n")


def test_table_cell_escaping() -> None:
    assert md_cell("a|b\nc") == "a\\|b c"
    assert md_cell("") == " "
    assert table(["H"], [["x | y\r\nz"]]) == "| H |\n| --- |\n| x \\| y z |"
    r = rich_report()
    r.notes = ["pipe | and\nnewline"]
    r.modules[-1].reason = "bad | reason\nsecond line"
    md = render(r, "markdown")
    assert "| host | skipped | bad \\| reason second line |" in md
    for line in md.splitlines():
        if line.startswith(("| exposure", "| host")):
            assert len(re.findall(r"(?<!\\)\|", line)) == 4


def test_inline_escaping_blocks_html_and_markdown_injection() -> None:
    assert md_inline("<script>alert(1)</script>") == "&lt;script&gt;alert(1)&lt;/script&gt;"
    assert md_inline("[x](javascript:alert(1))") == "\\[x\\](javascript:alert(1))"
    assert md_inline("# heading") == "\\# heading"
    assert md_inline("a & b `c` *d*") == "a &amp; b \\`c\\` \\*d\\*"
    assert md_text("line one\n--- \n=== x") == "line one\n\\---\n\\=== x"


def test_code_fence_longer_than_any_backtick_run() -> None:
    assert fenced("plain") == "```text\nplain\n```"
    assert fenced("a ``` b") == "````text\na ``` b\n````"
    assert fenced("x `````` y").startswith("```````text\n")
    md = render(rich_report(), "markdown")
    assert "````text\nDEBUG=1 ``` nested\n````" in md
    assert "```text\n[REDACTED]\n```" in md


def test_hostile_content_cannot_inject_html_or_links() -> None:
    md = render(hostile_report(), "markdown")
    outside = without_fences(md)
    assert "<script" not in outside and "<img" not in outside
    assert not re.search(r"\]\(\s*<?\s*javascript:", outside, re.IGNORECASE)
    links = re.findall(r"\]\(<([^>]*)>\)", outside)
    assert links == ["https://github.com/advisories/GHSA-jfh8-c2jp-5v3q", "https://example.com/ok",
                     "https://example.com/provenance"]
    assert PLANTED_SECRET not in md
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in outside
    # the snippet stays verbatim, but inside a fence where Markdown does not interpret it
    assert "```text\n<script>alert(1)</script>" in md


def test_no_secret_values() -> None:
    md = render(rich_report(), "markdown")
    assert PLANTED_SECRET not in md
    assert "| value | \\[REDACTED\\] |" in md


def test_deterministic() -> None:
    assert render(rich_report(), "markdown") == render(rich_report(), "markdown")
    assert render(rich_report(), "md") == render(rich_report(), "markdown")
