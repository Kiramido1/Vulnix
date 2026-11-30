"""Parser tests against trimmed excerpts of real responses (tests/fixtures/intel) with hand-written expectations."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vulnix.core.errors import IntelError
from vulnix.intelligence.collectors import epss, exploitdb, ghsa, kev, nvd, osv


@pytest.fixture
def intel(fixtures: Path) -> Path:
    return fixtures / "intel"


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------------------------- NVD
def test_nvd_parse_real_record(intel: Path) -> None:
    total, records = nvd.parse_response(_json(intel / "nvd_cve.json"))
    assert total == 1
    (rec,) = records
    assert rec.cve_id == "CVE-2021-44228"
    assert rec.published == "2021-12-10T10:15:09.143"
    assert rec.last_modified == "2026-08-11T19:33:44.513"
    assert rec.vuln_status == "Analyzed"
    assert rec.description.startswith("Apache Log4j2 2.0-beta9 through 2.15.0")  # English, not the Spanish one
    assert (rec.cvss_score, rec.cvss_version, rec.cvss_source, rec.severity) == (10.0, "3.1", "nvd@nist.gov", "CRITICAL")
    assert rec.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert rec.cwes == ["CWE-20", "CWE-400", "CWE-502", "CWE-917"]
    assert len(rec.cpe_matches) == 9
    firmware, hardware, log4j = rec.cpe_matches[0], rec.cpe_matches[1], rec.cpe_matches[2]
    assert firmware.criteria == "cpe:2.3:o:siemens:6bk1602-0aa12-0tp0_firmware:*:*:*:*:*:*:*:*"
    assert (firmware.vulnerable, firmware.version_end_excluding) == (True, "2.7.0")
    assert hardware.vulnerable is False
    assert (log4j.vendor, log4j.product, log4j.part) == ("apache", "log4j", "a")
    assert (log4j.version_start_including, log4j.version_end_excluding) == ("2.0.1", "2.3.1")
    assert log4j.version_start_excluding is None and log4j.version_end_including is None
    assert rec.references == [
        "http://packetstormsecurity.com/files/165225/Apache-Log4j2-2.14.1-Remote-Code-Execution.html",
        "http://packetstormsecurity.com/files/165260/VMware-Security-Advisory-2021-0028.html",
        "http://packetstormsecurity.com/files/165261/Apache-Log4j2-2.14.1-Information-Disclosure.html",
    ]


def _metric(version: str, kind: str, source: str, score: float, severity: str | None = "HIGH") -> dict[str, Any]:
    data: dict[str, Any] = {"version": version, "vectorString": f"VEC-{version}-{source}", "baseScore": score}
    if severity:
        data["baseSeverity"] = severity
    return {"source": source, "type": kind, "cvssData": data}


def test_nvd_cvss_prefers_newest_version_over_primary() -> None:
    item = {"cve": {"id": "CVE-2025-0001", "metrics": {
        "cvssMetricV31": [_metric("3.1", "Primary", "nvd@nist.gov", 7.5)],
        "cvssMetricV40": [_metric("4.0", "Secondary", "cna@example.org", 8.7)],
        "cvssMetricV2": [_metric("2.0", "Primary", "nvd@nist.gov", 5.0, None)],
    }}}
    rec = nvd.parse_cve(item)
    assert (rec.cvss_version, rec.cvss_source, rec.cvss_score) == ("4.0", "cna@example.org", 8.7)


def test_nvd_cvss_prefers_primary_within_version_and_v31_over_v30() -> None:
    item = {"id": "CVE-2025-0002", "metrics": {
        "cvssMetricV30": [_metric("3.0", "Primary", "nvd@nist.gov", 9.8, "CRITICAL")],
        "cvssMetricV31": [_metric("3.1", "Secondary", "cna@example.org", 6.1, "MEDIUM"),
                          _metric("3.1", "Primary", "nvd@nist.gov", 7.5, "HIGH")],
    }}
    rec = nvd.parse_cve(item)  # bare cve object, no wrapper
    assert (rec.cvss_version, rec.cvss_source, rec.cvss_score, rec.severity) == ("3.1", "nvd@nist.gov", 7.5, "HIGH")


def test_nvd_v2_severity_sits_beside_cvss_data(intel: Path) -> None:
    cve = _json(intel / "nvd_cve.json")["vulnerabilities"][0]["cve"]
    del cve["metrics"]["cvssMetricV31"]
    rec = nvd.parse_cve(cve)
    assert (rec.cvss_version, rec.cvss_score, rec.severity) == ("2.0", 9.3, "HIGH")
    assert rec.cvss_vector == "AV:N/AC:M/Au:N/C:C/I:C/A:C"


def test_nvd_placeholder_cwes_excluded_and_missing_fields_tolerated() -> None:
    rec = nvd.parse_cve({"cve": {"id": "CVE-2024-12345", "weaknesses": [
        {"description": [{"lang": "en", "value": "NVD-CWE-noinfo"}, {"lang": "en", "value": "NVD-CWE-Other"}]},
        {"description": [{"lang": "en", "value": "CWE-79"}, {"lang": "en", "value": "CWE-79"}]},
    ], "descriptions": [{"lang": "es", "value": "solo español"}], "configurations": [{"nodes": [{"cpeMatch": [
        {"criteria": "not-a-cpe"}, "garbage"]}]}], "references": [{"source": "x"}, None]}})
    assert rec.cwes == ["CWE-79"]
    assert rec.description is None
    assert rec.cvss_score is None and rec.severity is None and rec.cvss_version is None
    assert rec.cpe_matches == [] and rec.references == []


@pytest.mark.parametrize("item", [{}, {"cve": {}}, {"cve": {"id": "GHSA-xxxx"}}, {"cve": {"id": 5}}, {"cve": "x"}])
def test_nvd_record_without_valid_id_is_rejected(item: dict[str, Any]) -> None:
    with pytest.raises(IntelError):
        nvd.parse_cve(item)


def test_nvd_response_skips_bad_items_and_rejects_wrong_shape() -> None:
    total, records = nvd.parse_response({"totalResults": 2, "vulnerabilities": [{"cve": {"id": "CVE-2024-0001"}}, {}]})
    assert total == 2 and [r.cve_id for r in records] == ["CVE-2024-0001"]
    for payload in ([], {"vulnerabilities": "no"}, {"message": "error"}):
        with pytest.raises(IntelError):
            nvd.parse_response(payload)


# ---------------------------------------------------------------------------------------------- OSV
def _osv(intel: Path, vuln_id: str) -> dict[str, Any]:
    return next(v for v in _json(intel / "osv_vulns.json")["vulns"] if v["id"] == vuln_id)


def test_osv_parse_ghsa_record(intel: Path) -> None:
    rec = osv.parse_vuln(_osv(intel, "GHSA-5hgc-2vfp-mqvc"))
    assert (rec.advisory_id, rec.source) == ("GHSA-5hgc-2vfp-mqvc", "osv")
    assert rec.summary == "Django vulnerable to denial-of-service attack via the urlize() and urlizetrunc() template filters"
    assert rec.aliases == ["BIT-django-2024-45230", "CVE-2024-45230", "PYSEC-2024-102"]
    assert rec.cve_ids == ["CVE-2024-45230"]
    assert rec.severity == "MEDIUM"  # database_specific.severity "MODERATE"
    assert rec.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"  # CVSS_V3 preferred over CVSS_V4
    assert rec.cvss_score == 5.3
    assert rec.cwes == ["CWE-120", "CWE-400"]
    assert (rec.published, rec.modified, rec.withdrawn) == ("2024-10-08T18:33:13Z", "2024-10-30T19:23:43.662562Z", None)
    assert len(rec.references) == 9 and rec.references[0] == "https://nvd.nist.gov/vuln/detail/CVE-2024-45230"
    assert [(a.ecosystem, a.package, a.fixed) for a in rec.affected] == [
        ("PyPI", "django", ["5.1.1"]), ("PyPI", "django", ["5.0.9"]), ("PyPI", "django", ["4.2.16"]),
    ]
    assert rec.affected[0].versions == ["5.1"]
    assert rec.affected[0].ranges == [{"type": "ECOSYSTEM", "events": [{"introduced": "5.1"}, {"fixed": "5.1.1"}]}]


def test_osv_parse_pysec_record_without_severity(intel: Path) -> None:
    rec = osv.parse_vuln(_osv(intel, "PYSEC-2024-102"))
    assert rec.summary is None and rec.severity is None and rec.cvss_vector is None and rec.cvss_score is None
    assert rec.cve_ids == ["CVE-2024-45230"] and rec.cwes == []
    (affected,) = rec.affected
    assert affected.fixed == ["5.1.1", "5.0.9", "4.2.16"]  # every 'fixed' event
    assert len(affected.versions) == 26


def test_osv_cvss_v4_only_keeps_vector_without_local_score(intel: Path) -> None:
    rec = osv.parse_vuln(_osv(intel, "GHSA-2mcm-79hx-8fxw"))
    assert rec.cvss_vector == "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:U"
    assert rec.cvss_score is None
    assert rec.severity == "LOW"


def test_osv_cve_id_as_primary_id_ecosystem_suffix_and_git_only_ranges() -> None:
    rec = osv.parse_vuln({
        "id": "CVE-2023-9999", "aliases": ["cve-2023-9999", "GHSA-aaaa-bbbb-cccc", "CVE-20239"],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "withdrawn": "2024-01-01T00:00:00Z",
        "affected": [
            {"package": {"name": "openssl", "ecosystem": "Debian:12"}, "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "3.0.1"}]}]},
            {"ranges": [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc123"}]}]},  # no package
            {"package": {"name": "", "ecosystem": "npm"}},
            "garbage",
        ],
    })
    assert rec.cve_ids == ["CVE-2023-9999"]
    assert rec.cvss_score == 9.8 and rec.severity == "CRITICAL"  # derived only because the source states none
    assert rec.withdrawn == "2024-01-01T00:00:00Z"
    assert [(a.ecosystem, a.package, a.fixed) for a in rec.affected] == [("Debian", "openssl", [])]


@pytest.mark.parametrize("payload", [{}, {"id": ""}, {"id": 7}, [], "x"])
def test_osv_record_without_id_is_rejected(payload: Any) -> None:
    with pytest.raises(IntelError):
        osv.parse_vuln(payload)


def test_osv_batch_fixture_and_mismatch(intel: Path) -> None:
    parsed = osv.parse_batch(_json(intel / "osv_batch.json"), 2)
    assert parsed[0] == ([("GHSA-2mcm-79hx-8fxw", "2026-09-10T03:50:33.805951Z"),
                          ("GHSA-33mw-q7rj-mjwj", "2026-09-10T03:50:59.357814Z"),
                          ("GHSA-3h9f-r86x-qvjx", "2026-09-10T03:51:10.140141Z")], None)
    assert osv.parse_batch({"results": [{}, {"vulns": [{"id": "X-1"}], "next_page_token": "t"}]}, 2) == [
        ([], None), ([("X-1", None)], "t")]
    for payload, expected in (({"results": [{}]}, 2), ({}, 1), ([], 0)):
        with pytest.raises(IntelError):
            osv.parse_batch(payload, expected)


# ---------------------------------------------------------------------------------------------- GHSA
def test_ghsa_parse_real_advisory(intel: Path) -> None:
    (rec,) = ghsa.parse_page(_json(intel / "ghsa.json"))
    assert (rec.advisory_id, rec.source) == ("GHSA-859w-52fx-hcm6", "ghsa")
    assert rec.cve_ids == ["CVE-2026-64855"] and rec.aliases == ["CVE-2026-64855"]
    assert rec.severity == "HIGH"
    assert (rec.cvss_score, rec.cvss_vector) == (8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N")
    assert rec.cwes == ["CWE-295", "CWE-347"]
    assert (rec.published, rec.modified, rec.withdrawn) == ("2026-11-24T22:41:44Z", "2026-11-24T22:41:47Z", None)
    assert len(rec.references) == 6
    (affected,) = rec.affected
    assert (affected.ecosystem, affected.package) == ("PyPI", "soapbar")
    assert (affected.range_text, affected.fixed, affected.ranges) == ("< 0.13.0", ["0.13.0"], [])
    assert rec.details.startswith("### Impact")


def test_ghsa_fixture_has_no_credits_block(intel: Path) -> None:
    assert "credits" not in (intel / "ghsa.json").read_text(encoding="utf-8")


def test_ghsa_ecosystem_mapping_fallback_cvss_and_unpatched() -> None:
    rec = ghsa.parse_advisory({
        "ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": None, "severity": "unknown",
        "cvss_severities": {"cvss_v3": {"vector_string": None, "score": 0.0}},
        "cvss": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "score": 6.1},
        "vulnerabilities": [
            {"package": {"ecosystem": "composer", "name": "acme/widget"}, "vulnerable_version_range": ">= 1.0, < 1.2",
             "first_patched_version": None},
            {"package": {"ecosystem": "rust", "name": "tokio"}, "vulnerable_version_range": "< 1.0.0",
             "first_patched_version": "1.0.0"},
            {"package": {"ecosystem": "actions", "name": "some/action"}, "vulnerable_version_range": "< 2"},
            {"package": None},
        ],
    })
    assert rec.severity is None and rec.cve_ids == []
    assert (rec.cvss_score, rec.cvss_vector) == (6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert [(a.ecosystem, a.package, a.range_text, a.fixed) for a in rec.affected] == [
        ("Packagist", "acme/widget", ">= 1.0, < 1.2", []), ("crates.io", "tokio", "< 1.0.0", ["1.0.0"])]


def test_ghsa_ecosystem_table() -> None:
    assert ghsa.ECOSYSTEMS == {"pip": "PyPI", "npm": "npm", "composer": "Packagist", "maven": "Maven", "go": "Go",
                               "rust": "crates.io", "rubygems": "RubyGems", "nuget": "NuGet"}


def test_ghsa_malformed_payloads() -> None:
    with pytest.raises(IntelError):
        ghsa.parse_advisory({"summary": "no id"})
    with pytest.raises(IntelError):
        ghsa.parse_page({"message": "API rate limit exceeded"})
    assert ghsa.parse_page([{"summary": "no id"}, 5]) == []


def test_ghsa_next_link() -> None:
    link = ('<https://api.github.com/advisories?per_page=1&after=abc%3D>; rel="next", '
            '<https://api.github.com/advisories?per_page=1&before=x>; rel="prev"')
    assert ghsa.next_link({"link": link}) == "https://api.github.com/advisories?per_page=1&after=abc%3D"
    assert ghsa.next_link({"link": '<https://api.github.com/advisories?before=x>; rel="prev"'}) is None
    assert ghsa.next_link({}) is None


# ---------------------------------------------------------------------------------------------- KEV
def test_kev_parse_catalog(intel: Path) -> None:
    meta, records = kev.parse_catalog((intel / "kev.json").read_bytes())
    assert meta == {"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.11.27",
                    "dateReleased": "2026-11-27T18:03:12.5733Z", "count": 3}
    assert [r.cve_id for r in records] == ["CVE-2026-120705", "CVE-2026-129243", "CVE-2021-44228"]
    log4j = records[2]
    assert (log4j.vendor, log4j.product) == ("Apache", "Log4j2")
    assert log4j.name == "Apache Log4j2 Remote Code Execution Vulnerability"
    assert (log4j.date_added, log4j.due_date, log4j.ransomware) == ("2021-12-10", "2021-12-24", "Known")
    assert log4j.required_action.startswith("For all affected software assets")
    assert records[0].ransomware == "Unknown"


def test_kev_malformed() -> None:
    for data in (b"", b"{not json", b"[]", b'{"vulnerabilities": {}}', b"\xff\xfe"):
        with pytest.raises(IntelError):
            kev.parse_catalog(data)
    meta, records = kev.parse_catalog(b'{"catalogVersion": "1", "vulnerabilities": [{"cveID": "nope"}, 3, {"cveID": "cve-2020-1234"}]}')
    assert meta == {"catalogVersion": "1"}
    assert [r.cve_id for r in records] == ["CVE-2020-1234"] and records[0].vendor is None


# ---------------------------------------------------------------------------------------------- EPSS
def test_epss_parse_strings_to_floats(intel: Path) -> None:
    records = epss.parse_response((intel / "epss.json").read_bytes())
    assert [(r.cve_id, r.score, r.percentile, r.date) for r in records] == [
        ("CVE-2022-22965", 0.89187, 0.99854, "2026-11-30"), ("CVE-2021-44228", 0.99999, 1.0, "2026-11-30")]


def test_epss_malformed_rows_skipped_and_bad_payload_rejected() -> None:
    records = epss.parse_response({"data": [
        {"cve": "CVE-2020-0001", "epss": "abc", "percentile": "0.5", "date": "2026-01-01"},
        {"cve": "CVE-2020-0002", "percentile": "0.5"},
        {"cve": "CVE-2020-0003", "epss": "1.7", "percentile": "0.5"},  # outside [0, 1]
        {"cve": "not-a-cve", "epss": "0.1", "percentile": "0.5"},
        {"cve": "CVE-2020-0004", "epss": "0.25", "percentile": "0.75", "date": "2026-01-01"},
        "garbage",
    ]})
    assert [(r.cve_id, r.score, r.percentile) for r in records] == [("CVE-2020-0004", 0.25, 0.75)]
    for data in (b"<html>", b"[]", b'{"status": "OK"}'):
        with pytest.raises(IntelError):
            epss.parse_response(data)


def test_epss_chunking_keeps_url_short() -> None:
    ids = [f"CVE-2024-{n:05d}" for n in range(250)]
    chunks = epss.chunk_ids(ids)
    assert [len(c) for c in chunks] == [100, 100, 50]
    assert [i for c in chunks for i in c] == ids
    long_ids = [f"CVE-2024-{n:020d}" for n in range(100)]  # 29 characters each
    long_chunks = epss.chunk_ids(long_ids)
    assert len(long_chunks) == 2
    for chunk in long_chunks:
        assert len(epss.URL + "?cve=" + "%2C".join(chunk)) < 2000
    assert epss.chunk_ids(["nope", "cve-2024-0001", "CVE-2024-0001"]) == [["CVE-2024-0001"]]
    assert epss.chunk_ids([]) == []


# ---------------------------------------------------------------------------------------------- Exploit-DB
def test_exploitdb_parse_real_rows(intel: Path) -> None:
    records, malformed = exploitdb.parse_csv_with_stats((intel / "exploitdb.csv").read_bytes())
    assert malformed == 0 and len(records) == 13
    by_id = {r.edb_id: r for r in records}
    first = by_id[16929]
    assert first.title == "AIX Calendar Manager Service Daemon (rpc.cmsd) Opcode 21 - Buffer Overflow (Metasploit)"
    assert (first.file_path, first.author, first.type, first.platform) == (
        "exploits/aix/dos/16929.rb", "Metasploit", "dos", "aix")
    assert (first.date_published, first.date_updated, first.verified, first.port) == ("2010-11-11", "2011-03-06", True, None)
    assert (first.codes, first.cve_ids, first.tags) == ("CVE-2009-3699;OSVDB-58726", ["CVE-2009-3699"],
                                                        "Metasploit Framework (MSF)")
    assert first.source_url == "http://aix.software.ibm.com/aix/efixes/security/cmsd_advisory.asc"
    assert first.url == "https://www.exploit-db.com/exploits/16929"
    unverified = by_id[33943]
    assert (unverified.verified, unverified.port, unverified.cve_ids, unverified.source_url) == (False, "8080", [], None)
    assert unverified.codes == "OSVDB-108610;OSVDB-108609"
    assert (by_id[699].date_updated, by_id[699].cve_ids) == (None, ["CVE-2004-1330"])
    assert by_id[25807].codes is None and by_id[25807].cve_ids == []


_HEADER = ("id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,"
           "aliases,screenshot_url,application_url,source_url\n")


def test_exploitdb_quoted_commas_broken_rows_and_cve_extraction() -> None:
    data = (
        _HEADER
        + '1,exploits/php/webapps/1.txt,"Acme CMS 1.0, 1.1 - \'id\' SQL Injection, ""blind""",2020-01-02,"Doe, J",webapps,'
          "php,80,2020-01-02,2020-01-03,1,cve-2020-1111;CVE-2020-1111;CVE-2020-22222;XCVE-2020-3333;CVE-20-1;"
          "CVE-2020-4444 OR 1=1,,,,,\n"
        + "2,exploits/x/2.txt,broken row with too few columns,2020-01-01\n"
        + 'abc,exploits/x/3.txt,"non-numeric id",2020-01-01,a,dos,linux,,2020-01-01,,1,,,,,,\n'
        + '4,exploits/x/4.txt,"",2020-01-01,a,dos,linux,,2020-01-01,,1,,,,,,\n'
        + "\n"
        + '5,exploits/x/5.txt,"=HYPERLINK(""http://evil"")",2020-01-01,a,dos,linux,,2020-01-01,,yes,,,,,,\n'
        + '1,exploits/x/dup.txt,"duplicate id",2020-01-01,a,dos,linux,,2020-01-01,,1,,,,,,\n'
    ).encode()
    records, malformed, duplicates = exploitdb.parse_csv_detailed(data)
    assert malformed == 3  # short row, non-numeric id, empty title
    assert duplicates == 1  # a repeated EDB id is merged into the first record, never stored twice
    assert [r.edb_id for r in records] == [1, 5]
    first = records[0]
    assert first.title == "Acme CMS 1.0, 1.1 - 'id' SQL Injection, \"blind\""
    assert first.author == "Doe, J"
    assert first.cve_ids == ["CVE-2020-1111", "CVE-2020-22222"]  # strict pattern, upper-cased, de-duplicated
    assert first.codes.startswith("cve-2020-1111;CVE-2020-1111;")  # kept verbatim
    assert records[1].title == '=HYPERLINK("http://evil")'  # untrusted text is stored as text, nothing more
    assert records[1].verified is False  # only the literal '1' means verified
    assert exploitdb.parse_csv(data) == records


def test_exploitdb_rejects_foreign_or_empty_csv() -> None:
    for data in (b"", b"name,value\n1,2\n", b"<html><body>Sign in</body></html>"):
        with pytest.raises(IntelError):
            exploitdb.parse_csv(data)
    assert exploitdb.parse_csv(_HEADER.encode()) == []
    assert exploitdb.parse_csv((_HEADER + "7,f,\xff\xfe title,,,,,,,,1,,,,,,\n").encode("latin-1"))[0].edb_id == 7


def test_exploitdb_duplicate_ids_are_merged_not_dropped_or_called_malformed():
    from vulnix.intelligence.collectors.exploitdb import parse_csv_detailed

    header = "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url\n"
    row = '48129,exploits/android/local/48129.rb,"Android Binder - UAF",2020-02-24,Metasploit,local,android,,2020-02-24,2020-02-24,1,CVE-2019-2215,{tag},,,,\n'
    data = (header + row.format(tag="Metasploit Framework (MSF)") + row.format(tag="Local") + "notanid,x,y\n").encode()
    records, malformed, duplicates = parse_csv_detailed(data)
    assert (len(records), malformed, duplicates) == (1, 1, 1)
    assert records[0].tags == "Metasploit Framework (MSF),Local" and records[0].cve_ids == ["CVE-2019-2215"]
