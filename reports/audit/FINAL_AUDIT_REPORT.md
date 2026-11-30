# Vulnix — final audit report

Date: 2026-11-30. Scope: the whole project. Method: execution, not inspection. Supporting reports are in this
directory; raw evidence is in `evidence/`.

## Bottom line

Vulnix is now a working, evidence-driven local scanner whose seven intelligence integrations, correlation engine,
twelve scanning engines and four report formats have each been executed and tested. It is **not production-ready
in the sense of a mature commercial scanner**: its static analysis is shallow by design, its accuracy has only
been measured on a small in-house corpus, and several components have never met real-world inputs. It is fit for
use as an assistive tool in authorized internal assessments, with findings verified by a person.

At the start of the audit the picture was very different: six of twelve engine builds had timed out leaving
untested code, the dependency scanner could not be imported, there were six sources rather than seven, and no
report renderer existed (`INITIAL_BASELINE.md`).

## The fourteen questions

**1. Are all seven intelligence sources actually integrated?** Yes. Exploit-DB, NVD, OSV.dev, GitHub Advisory
Database, CISA KEV, FIRST EPSS and CVE.org each have a collector, persistence, incremental synchronization, status
reporting and tests. CVE.org was added during the audit.

**2. Which were tested against their real public endpoints?** All seven, by `tests/integration/intelligence/
test_live_sources.py` (10 tests, passing on two separate runs) and by the CLI.

**3. How many records were retrieved from each?**

| Source | Retrieved live | Note |
|---|---|---|
| Exploit-DB | 47 182 rows → 46 710 exploits | 472 duplicate rows merged, 0 invalid |
| CISA KEV | 1 808 | full catalog |
| FIRST EPSS | 1 883 scores | for the CVEs in the cache |
| CVE.org | 478 records | 400 per update run plus on demand |
| OSV.dev | 185 advisories | for the package versions queried, 8 ecosystems |
| NVD | 73 CVE records | on demand; rate-limited without an API key |
| GitHub advisories | 50 | 7-day window, anonymous limit 60 requests/hour |

Vulnix deliberately keeps no full mirror of NVD, OSV or CVE.org.

**4. Are records correctly parsed and persisted?** Yes, verified field by field on real records (for
CVE-2021-44228: CVSS 10.0 with exact vector, CWE-502, the 2.13.0–2.15.0 CPE range, KEV dates, CNA `apache`,
EDB-50592, GHSA-jfh8-c2jp-5v3q) and by a cross-source test that reconciles one CVE through all seven sources into
a single row. One parsing defect was found and fixed: 472 legitimate Exploit-DB rows were being discarded.

**5. Is incremental synchronization working?** Yes. Conditional requests return `not_modified` from the real KEV
and GitLab servers; OSV re-queries make zero requests when nothing changed; NVD date windows were exercised live
and, for paging and 120-day splitting, in mocked tests; cursors resume after partial failures.

**6. Does the correlation engine correctly identify vulnerable and patched versions?** Yes on everything tested:
16 known vulnerable/patched package versions across 8 ecosystems, and identical verdicts to OSV's own server for
every advisory of those versions; 88 hand-derived range and boundary cases; 16 correlation regression tests.
Uncertain cases (range-only declarations, Git-commit ranges, distribution backports) are reported as uncertain.
Weak spot: no package-rename data.

**7. Which scanner modules are fully functional?** All twelve run from the CLI and pass their tests: discovery,
headers, cookies, CORS, TLS, web server, server configuration (NGINX/Apache), dependencies, source code, secrets,
infrastructure, host audit, plus runtime CVE correlation. "Functional" is qualified in question 13.

**8. Which vulnerability classes are supported?** See `docs/DETECTION_COVERAGE.md`: injection (SQL, command,
code, argument), XSS, path traversal, deserialization, SSRF, open redirect, weak cryptography and randomness,
TLS verification, hard-coded credentials and secrets, JWT misuse, upload, debug configuration, weak
authentication constructs, heuristic missing authorization; vulnerable dependencies in 8 ecosystems; HTTP
header, cookie, CORS and TLS weaknesses; exposed files and server misconfiguration; Docker, Compose, Kubernetes,
Terraform, NGINX, Apache, SSH and host configuration.

**9. What are the measured false-positive and false-negative results?** On the independent corpus of 171
labelled cases: 93 true positives, 1 false negative, 0 false positives, 77 true negatives (precision 1.000,
recall 0.989). On 5 004 generated safe source files: 0 findings above INFO. These figures describe clear
single-function examples written by the maintainers; real-world recall will be materially lower. No public
benchmark has been run. Details and every investigated case: `FALSE_POSITIVE_FALSE_NEGATIVE.md`.

**10. Does each finding include a meaningful attack classification and impact explanation?** Yes. Every finding
carries its class, vulnerability and attack type, OWASP / CAPEC / ATT&CK mappings or an explicit "no verified
mapping", a conditional scenario naming the affected location, prerequisites, CIA impact with its basis, business
impact and source provenance. Mappings are never forced, and exploit or KEV intelligence never changes a
finding's class or severity. CAPEC and ATT&CK data is a hand-maintained catalog (stated in `ATTACK_MAPPING.md`).

**11. Are HTML, JSON, Markdown and SARIF reports accurate?** They are consistent with each other and with the
database on a real 131-finding scan (same ids, severities and class counts; no secrets; no scripts or external
resources). SARIF is verified structurally, not against the official schema.

**12. What bugs were discovered and fixed?** Fifty-odd; the significant ones:

| # | Defect | Area |
|---|---|---|
| 1 | Dependency scanner could not be imported (missing module) | dependencies |
| 2 | Every XML manifest (pom.xml, csproj, packages.config) failed to parse on Python 3.13 | dependencies |
| 3 | Seventh source (CVE.org) absent | intelligence |
| 4 | 472 valid Exploit-DB rows discarded as malformed | intelligence |
| 5 | Range-only dependencies never looked up | correlation |
| 6 | A missing method hidden by an over-broad `except` | correlation |
| 7 | "KEV: no" / "no exploits" shown for never-synchronized sources | CLI |
| 8 | Concurrent first runs crashed (schema and row races) | database |
| 9 | A scanner that crashed on import was reported as "not available" | orchestration |
| 10 | Unredacted log line if redaction failed | logging |
| 11 | Entropy and decoded JWT algorithm stored in secret evidence; partial masking of URL passwords | secrets |
| 12 | Default-drop nftables firewall reported as inactive | host |
| 13 | Soft-404 pages reported as exposed configuration files | web server |
| 14 | Unquoted Compose port `22:22` missed (YAML reads it as an integer) | infrastructure |
| 15 | `events{}` corrupted the NGINX parse | server config |
| 16 | List-form process calls reported as HIGH command injection | static analysis |
| 17 | The same secret reported twice by two engines | orchestration |
| 18 | SARIF claimed success for a partial scan | reporting |
| 19 | Absent settings reported as CONFIRMED in several engines | infra, server config |
| 20 | Rejected CVEs still contributed scores | correlation |

**13. What limitations remain?** `docs/KNOWN_LIMITATIONS.md`. The most important: intraprocedural and
pattern-based static analysis; no reachability analysis for dependencies; secrets never validated; live scanning
is a bounded set of read-only requests with no crawling; NVD and GitHub rate limits without keys; no OS-package
CVE matching; the SSH runner, the Git pack reader and the web-server checks have not met real-world targets
beyond a local test server; the accuracy corpus is small; SARIF not schema-validated; single-core performance.

**14. What is the actual production-readiness status?**

| Area | Status |
|---|---|
| Intelligence integration and correlation | Solid: live-verified, mutation-checked, cross-validated against OSV |
| Dependency scanning | Good for the supported formats; exact with a lockfile, explicitly uncertain without |
| Configuration auditing (infra, NGINX/Apache, headers, cookies, CORS, TLS) | Good on tested patterns; broad rule sets with firing and safe cases |
| Secrets | Good recall on known formats with strict redaction; history scanning partial |
| Static source analysis | Assistive only: finds clear cases, misses cross-function flows |
| Live web and host audit | Functional and safe by default; validated mostly against local or recorded inputs |
| Reporting | Complete and consistent; large files for big scans |
| Reliability and security of the tool | Reviewed and tested; concurrency and failure handling fixed |

Overall: **beta**. Recommended before wider use: run a public benchmark, exercise the live and SSH modules
against real lab targets, validate SARIF against the schema, and add an NVD API key for practical online speed.

## Test evidence

| Suite | Result |
|---|---|
| `uv run pytest` | 2 334 passed, 11 skipped |
| `VULNIX_LIVE=1 uv run pytest -m live` | 10 passed |
| `scripts/measure_detection.py` | precision 1.000, recall 0.989 on 171 cases |
| `scripts/measure_performance.py 5000` | 21.2 s, 101 MB |
| Mutation checks | 21 injected bugs; 17 caught immediately, 4 after adding the missing tests |
