# Intelligence source audit

Date: 2026-11-30. Every "live" figure below was produced by a real request to the official public endpoint from
this machine. Evidence: `reports/audit/evidence/live_sources_run.txt` (10 live tests, all passed) and the commands
quoted. Mocked tests are listed separately and are **not** counted as evidence that an integration works.

## Verdict per source

| # | Source | Access method | Verdict | Live records retrieved | Stored | Incremental sync |
|---|---|---|---|---|---|---|
| 1 | Exploit-DB | `files_exploits.csv` from the public GitLab repository | **Fully integrated and verified** | 47 182 rows → 46 710 exploits (472 duplicate rows merged, 0 invalid) | 46 710 exploits, >10 000 distinct CVE links | conditional GET (ETag): second run `not_modified` |
| 2 | NVD | CVE API 2.0 (`cveId`, `lastModStartDate/EndDate`, `virtualMatchString`, `keywordSearch`) | **Fully integrated and verified** | on demand: 73 CVE records cached during the audit | 73 CVEs with CPE configurations | date-window sync verified live (6-hour window, no duplicate ids across pages) and mocked (120-day splitting, paging) |
| 3 | OSV.dev | `/v1/querybatch` + `/v1/vulns/{id}`, `/v1/query` | **Fully integrated and verified** | 185 advisories for the packages queried, 8 ecosystems | 185 advisories with structured ranges | `modified` stamp comparison: unchanged advisories are not re-fetched (0 requests on re-query) |
| 4 | GitHub Advisory Database | REST `/advisories` (`updated`, `cve_id`, Link pagination) | **Fully integrated and verified** (anonymous rate limit 60/h) | 50 reviewed advisories (7-day window) + lookups by CVE | 50 | `updated` cursor; resumes after the last stored advisory |
| 5 | CISA KEV | official JSON feed | **Fully integrated and verified** | 1 808 entries (catalog 2026.11.27) | 1 808 | conditional GET: `not_modified` on re-run; removals clear flags |
| 6 | FIRST EPSS | `/data/v1/epss?cve=…` (chunked) | **Fully integrated and verified** | 1 883 scores | 1 883 | scores older than the TTL are refreshed; CVEs without a score are reported as "not found" |
| 7 | CVE.org | CVE Services `GET /api/cve/{id}` | **Fully integrated and verified** | 478 official records (400 per update run + on demand) | 478 (all `PUBLISHED`) | records missing from the cache are fetched; `dateUpdated` change updates in place |

No source is "unavailable" or "not implemented". CVE.org did not exist in the project before this audit.

## What was checked for each source

| Requirement | Evidence |
|---|---|
| **Exploit-DB**: real records, EDB id, title, author, dates, platform, type, CVE references, duplicates, no exploit code | `test_exploitdb_live`: EDB 50592 (Log4Shell) has platform `java`, type `remote`, date `2021-12-14`; EDB 48129 is listed once per tag upstream and is stored once with merged tags; `exploit_cves` has >10 000 distinct CVEs; the HTTP cache contains no `/exploits/` URL (no exploit file was ever fetched) |
| **NVD**: connectivity, CVSS score+vector+version, CWE, multiple CPE configurations, dates, references, pagination, incremental, rate limit, rejected, no duplicates | `test_nvd_live` (CVE-2021-44228: CVSS 10.0 v3.1 with exact vector, CWE-502, the three log4j ranges incl. 2.13.0–2.15.0; 2.14.1 matched, 2.17.1 not), `test_nvd_incremental_window_live`, mocked `test_nvd_incremental_window_paginates_and_splits_at_120_days`, `test_rate_limit_*`, `test_nvd_rejected_record_is_flagged`, `test_resync_creates_no_duplicates_*` |
| **OSV**: query, batch, ecosystems, ranges, introduced/fixed, boundaries, aliases | `test_osv_live_eight_ecosystems_and_local_matcher_agrees`: for 16 package versions in npm, PyPI, Maven, Go, RubyGems, crates.io, NuGet and Packagist the local range evaluation reaches exactly OSV's own verdict, a known CVE is found for each vulnerable version and absent for each patched one; `test_single_query_endpoint_live` |
| **GitHub advisories**: retrieval, pagination, optional token, rate limit, ranges, GHSA/CVE normalization, no duplicates with OSV | `test_ghsa_live` (GHSA-jfh8-c2jp-5v3q found by CVE; rate-limit headers captured), mocked `test_ghsa_follows_link_header_pagination`, `test_api_keys_are_sent_but_never_cached_or_logged`, `test_ghsa_and_osv_records_for_the_same_advisory_do_not_duplicate` |
| **KEV**: download, structure, CVE ids, additions, updates, due dates, required action, ransomware flag | `test_kev_live` (CVE-2021-44228: added 2021-12-10, due 2021-12-24, vendor Apache, ransomware "Known"), mocked `test_kev_removal_and_exploit_removal_propagate` |
| **EPSS**: retrieval, 0–1 ranges, dates, missing scores, updates | `test_epss_live` (probability and percentile in [0,1]; a nonexistent CVE yields no score and is not invented) |
| **CVE.org**: access method, parsing, record versions, incomplete records, rejected/reserved, CNA attribution, reconciliation with NVD | `test_cveorg_live` (CNA `apache`; CVE-2024-3094 carries CNA `redhat` CVSS 10.0; legacy CVE-1999-0001 has a description and no CWE; a nonexistent id is "not found"), mocked `test_cveorg_update_rejection_and_unknown_ids`, `test_nvd_data_is_never_overwritten_by_cveorg` |
| **Cross-source**: one CVE through all seven | `test_cross_source_correlation_log4shell_live`: one `cves` row; NVD CVSS, EPSS > 0.9, KEV, CNA `apache`, Exploit-DB records and one stored advisory (GHSA via OSV and via GitHub not duplicated) |

## The twenty integration scenarios (mocked, deterministic)

`tests/integration/intelligence/test_sync_mocked.py`, 32 tests: 1 connectivity, 2 response validation, 3
authentication, 4 pagination (NVD, GHSA, OSV), 5 rate limits, 6 retry/backoff, 7 timeouts, 8 invalid JSON, 9 empty
responses, 10 partial responses, 11 duplicate detection, 12 incremental sync, 13 full sync, 14 persistence, 15
update and deletion, 16 identifier normalization, 17 cross-source correlation, 18 offline cache, 19 availability
reporting, 20 recovery after failure. Mutation check: 8 injected bugs, 6 caught immediately; the 2 that survived
(rate-limit wait cap, CVE.org record-state validation) each received a test and are now caught.

## Status reporting

`vulnix intel status` shows per source: connection status, last success, last attempt, records stored, and for
the last run retrieved / new / updated / skipped / invalid, last error and rate-limit state (verified live:
GitHub `55/60 left`, CVE.org `22152/25000 left`). `--json` gives the same machine-readably.

## Defects found and fixed in this area

1. CVE.org source did not exist → collector, table, reconciliation, CLI, tests added.
2. **472 Exploit-DB rows were silently discarded as "malformed".** They are legitimate: upstream repeats an exploit
   once per tag. They are now merged (tags combined) and counted as duplicates, not as invalid.
3. A dependency declared only by range (`requests>=2.0`) was never looked up in OSV → package-level query added.
4. `fetch_product` was called but did not exist; the resulting `AttributeError` was swallowed.
5. `vulnix intel cve` printed "KEV: no" and "no exploits" when those sources had never been synchronized → now
   "unknown — never synchronized".
6. No retrieved / skipped / invalid counters and no rate-limit state in the status → added (schema migration v2).
7. Intelligence requests were not written to the audit log → added.

## Limits

NVD without an API key is slow (5 requests / 30 s); GitHub anonymous access is 60 requests per hour. Vulnix keeps
no full mirror: the cache holds what scans and updates asked for. EPSS history is not stored.
