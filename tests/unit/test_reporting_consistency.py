"""Cross-format consistency: the same scan tells the same story in JSON, HTML, Markdown and SARIF."""

from __future__ import annotations

import json
import re
from collections import Counter

import pytest
from bs4 import BeautifulSoup
from reporting_fixtures import PLANTED_SECRET, empty_report, hostile_report, rich_report

from vulnix.models import FindingClass
from vulnix.reporting import FORMATS, render
from vulnix.reporting.common import CLASS_LABELS

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
MD_CARD = re.compile(r"(?m)^### (SEC-\d{5}) · .*\n\n\*\*Severity: (\w+)\*\* · \*\*Class: ([^*]+)\*\* · \*\*Status: ([^*]+)\*\*$")


def json_view(report) -> dict[str, tuple[str, str]]:
    doc = json.loads(render(report, "json"))
    return {f["finding_id"]: (f["severity"], CLASS_LABELS[FindingClass(f["finding_class"])]) for f in doc["findings"]}


def html_view(report) -> dict[str, tuple[str, str]]:
    soup = BeautifulSoup(render(report, "html"), "html.parser")
    out = {}
    for card in soup.select("section.findings article.card"):
        ref = card.select_one("h3 .fid").get_text(strip=True)
        assert ref not in out, f"{ref} has more than one card"
        severity = card.select_one(".chips .chip.sev").get_text(strip=True)
        cls = card.select_one(".chips .chip.cls").get_text(strip=True).removeprefix("Class: ")
        assert card["id"] == f"finding-{ref}" and card["data-finding-id"] == ref and card["data-severity"] == severity
        out[ref] = (severity, cls)
    return out


def md_view(report) -> dict[str, tuple[str, str]]:
    md = render(report, "markdown")
    cards = MD_CARD.findall(md)
    assert len(cards) == len(re.findall(r"(?m)^### SEC-\d{5} · ", md)), "a finding heading without its badge line"
    assert len({c[0] for c in cards}) == len(cards), "a finding has more than one section"
    return {ref: (severity, cls) for ref, severity, cls, _ in cards}


def sarif_view(report) -> dict[str, tuple[str, str]]:
    results = json.loads(render(report, "sarif"))["runs"][0]["results"]
    ids = [r["properties"]["findingId"] for r in results]
    assert len(set(ids)) == len(ids)
    return {r["properties"]["findingId"]: (r["properties"]["severity"], CLASS_LABELS[FindingClass(r["properties"]["findingClass"])])
            for r in results}


def test_same_finding_ids_severities_and_classes_everywhere() -> None:
    report = rich_report()
    expected = json_view(report)
    assert sorted(expected) == [f"SEC-{n:05d}" for n in range(1, 16)]
    assert html_view(report) == expected
    assert md_view(report) == expected
    not_affected = {f.finding_id for f in report.findings if f.status.value == "NOT_AFFECTED"}
    assert not_affected == {"SEC-00015"}
    assert sarif_view(report) == {k: v for k, v in expected.items() if k not in not_affected}


def test_same_severity_counts_everywhere() -> None:
    report = rich_report()
    doc = json.loads(render(report, "json"))
    counts = doc["summary"]["by_severity"]
    actual = Counter(f["severity"] for f in doc["findings"])
    assert counts == {s: actual[s] for s in SEVERITIES}
    assert doc["summary"]["total"] == len(doc["findings"]) == sum(counts.values())

    soup = BeautifulSoup(render(report, "html"), "html.parser")
    tiles = {t.select_one(".l").get_text(strip=True): int(t.select_one(".n").get_text(strip=True)) for t in soup.select(".tiles .tile")}
    assert tiles == {"TOTAL FINDINGS": doc["summary"]["total"], **counts}
    assert dict(Counter(sev for sev, _ in html_view(report).values())) == {k: v for k, v in counts.items() if v}

    md = render(report, "markdown")
    table = dict(re.findall(r"(?m)^\| (CRITICAL|HIGH|MEDIUM|LOW|INFO|Total) \| (\d+) \|$", md.split("## Assessment Scope")[0]))
    assert {k: int(v) for k, v in table.items()} == {**counts, "Total": doc["summary"]["total"]}

    sarif_counts = Counter(sev for sev, _ in sarif_view(report).values())
    reported = Counter(f["severity"] for f in doc["findings"] if f["status"] != "NOT_AFFECTED")
    assert sarif_counts == reported


def test_same_class_counts_everywhere() -> None:
    report = rich_report()
    doc = json.loads(render(report, "json"))
    by_class = doc["summary"]["by_class"]
    assert by_class == {"CONFIRMED_VULNERABILITY": 2, "POTENTIAL_VULNERABILITY": 3, "CONFIGURATION_WEAKNESS": 8,
                        "INFORMATIONAL": 1, "INTELLIGENCE_ONLY": 1}
    assert sum(by_class.values()) == doc["summary"]["total"]  # also the finding stored without an attack profile
    soup = BeautifulSoup(render(report, "html"), "html.parser")
    html_groups = [dt.get_text(strip=True) for dt in soup.select("dl.classes dt")]
    assert html_groups == ["Confirmed vulnerabilities (2)", "Potential vulnerabilities (3)", "Configuration weaknesses (8)",
                           "Informational findings (1)", "Intelligence-only indicators (1)"]
    md = render(report, "markdown")
    assert re.findall(r"(?m)^- \*\*([A-Z][a-z -]+ \(\d+\)):\*\* SEC-", md) == html_groups


def test_each_finding_exactly_once_as_card_or_section() -> None:
    report = rich_report()
    html, md = render(report, "html"), render(report, "markdown")
    soup = BeautifulSoup(html, "html.parser")
    for f in report.findings:
        assert len(soup.select(f'article.card[data-finding-id="{f.finding_id}"]')) == 1
        assert len(soup.find_all(id=f"finding-{f.finding_id}")) == 1
        assert len(re.findall(rf"(?m)^### {f.finding_id} · ", md)) == 1
        assert len(re.findall(rf"(?m)^### Evidence for {f.finding_id}$", md)) == 1
    ids = [el["id"] for el in soup.find_all(id=True)]
    assert len(ids) == len(set(ids)), "duplicate element ids"


@pytest.mark.parametrize("fmt", FORMATS)
def test_rendering_twice_is_byte_identical(fmt: str) -> None:
    for build in (rich_report, hostile_report, empty_report):
        first, second = render(build(), fmt), render(build(), fmt)
        assert first.encode("utf-8") == second.encode("utf-8")
        report = build()
        assert render(report, fmt) == render(report, fmt) == first  # rendering does not mutate the report


@pytest.mark.parametrize("fmt", FORMATS)
def test_no_planted_secret_in_any_format(fmt: str) -> None:
    for build in (rich_report, hostile_report):
        assert PLANTED_SECRET not in render(build(), fmt)


def test_kev_and_exploit_story_matches() -> None:
    report = rich_report()
    doc = json.loads(render(report, "json"))
    kev = [f["finding_id"] for f in doc["findings"] if f["known_exploited"]]
    exploit = [f["finding_id"] for f in doc["findings"] if f["exploit_available"]]
    assert kev == exploit == ["SEC-00001"]
    sarif = {r["properties"]["findingId"]: r["properties"] for r in json.loads(render(report, "sarif"))["runs"][0]["results"]}
    assert [k for k, p in sarif.items() if p["knownExploited"]] == kev
    assert [k for k, p in sarif.items() if p["publicExploitReferences"]] == exploit
    soup = BeautifulSoup(render(report, "html"), "html.parser")
    assert [c["data-finding-id"] for c in soup.select("article.card") if c.select_one(".badge-kev")] == kev
    md = render(report, "markdown")
    summary = md.split("## Assessment Scope")[0]
    assert "**Known exploited vulnerabilities (CISA KEV)**\n\n- SEC-00001 Vulnerable dependency log4j-core" in summary
