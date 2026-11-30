# Vulnix — initial baseline audit

Date: 2026-11-30. Auditor: project lead (Claude Code). Method: every status below comes from
running the code (unit tests, CLI commands, live calls to the public sources), not from reading
it. "Evidence" names the command or test that produced the result.

Statuses: **PASS** (executed and behaved correctly) · **PARTIAL** (works with stated gaps) ·
**FAIL** (executed and misbehaved) · **NOT IMPLEMENTED** · **NOT VERIFIED** (code exists, never
executed under test).

## How the project got here

The foundation was built and tested by the lead. The remaining engines were delegated to twelve
parallel build tasks. **Six of those tasks timed out and returned empty reports** (dependency
parsers, version matching, collectors, static analysis, secrets, infrastructure), three were still
running and three had not started when this audit began. A timed-out task leaves source files
behind but no evidence that they work. This baseline therefore treats "a file exists" as worth
nothing.

## Data flow as actually wired at baseline

```
sources ──> collectors/*.py ──> records.* ──> IntelStore (SQLite) ──> Correlator ──> Finding ──> report
   OK            OK (6 of 7)        OK              OK              written, never run   OK      NOT IMPLEMENTED
```

The chain was unbroken only as far as the store. The correlator had never been executed, the
dependency scanner could not be imported, and no report renderer existed.

## Feature status

| Component | Expected behaviour | Current implementation | Status | Evidence | Required fix |
|---|---|---|---|---|---|
| Package / environment | Installs reproducibly on Debian 13 | `pyproject.toml` + `uv.lock`, Python 3.13.11 | PASS | `uv sync`, `uv run vulnix --help` | — |
| CLI: `scan`, `intel`, `report` commands | All commands of the spec exist and run | Commands defined; many call modules that do not exist yet | PARTIAL | `vulnix scan --help` lists 14 commands; `scan headers` runs; `scan dependencies` fails at import | Finish the engines behind each command |
| Configuration, profiles | defaults < YAML < profile < flags | Implemented | PASS | `test_config_precedence_and_profiles`, `test_config_errors` | — |
| Logging / audit trail | Redacting log filter, audit line per contacted URL | Live-scan requests audited; **intelligence requests are not written to `audit.log`** (file was 0 bytes after three syncs) | PARTIAL | `ls -la $VULNIX_HOME` after `intel update` | Audit intelligence requests too |
| Secret redaction utility | No part of a secret emitted | Implemented | PASS | `test_redact_*` (7 cases) | — |
| Scope-enforcing HTTP client | Allowlist, private-IP block, DNS pinning, safe methods, bounded redirects, size cap | Implemented | PASS | 9 tests in `test_foundation.py`; live `scan headers https://example.com` | — |
| Orchestrator | Module isolation, dedupe, scoring, ordering, ids | Implemented | PASS | `test_orchestrator_*` | — |
| Database schema + migrations | Versioned, FK-enforced, backup before migrate | v1 schema; migration runner | PASS | `test_migrations_are_versioned_and_idempotent`, `test_corrupted_database_reports_clean_error` | Migration 1 uses `create_all`, so later migrations must be idempotent (handled in v2) |
| Scan persistence | Runs, findings, evidence stored and reloadable | Implemented | PASS | round-trip assertion in `test_orchestrator_isolates_failures_dedups_and_orders` | — |
| Risk scoring | Transparent, explains itself, keeps original severity | Implemented | PARTIAL | `test_risk_*` | Does not use attack prerequisites (privileges / user interaction); missing data is not surfaced as "unknown" |
| HTTP headers scanner | Evaluates values, not presence | Implemented | PASS | 19 tests; live run produced 9 findings | — |
| Cookies / CORS / fingerprint scanners | Modules B, C | Files being written by a running task | NOT VERIFIED | — | Verify after the task ends |
| TLS / web-server scanners | Modules D, E (external) | Files being written by a running task | NOT VERIFIED | — | Verify |
| NGINX / Apache config audit | Module E (files) | Parsers present, no scanner entry point, no tests | NOT VERIFIED | `ls scanners/server_config` | Finish + test |
| Dependency parsers | Module F | 13 parser modules, fixtures, **zero tests** | NOT VERIFIED | `ls tests/unit` | Write tests, fix what they find |
| Dependency hygiene rules | Confusion risk, unpinned, insecure source | Missing file | NOT IMPLEMENTED | `ImportError: cannot import name 'hygiene'` | Write `hygiene.py` |
| Dependency scanner | Parse → correlate → findings | Cannot be imported | FAIL | `python -c "import vulnix.scanners.dependencies.scanner"` | Depends on the two rows above |
| Static analysis (Module G) | AST + taint for Python, patterns for JS/TS/PHP/Java/Go | Only helper files (rules table, a taint helper); no analyzer, no scanner | NOT IMPLEMENTED | `ls scanners/source_code` | Build both engines |
| Secrets (Module H) | Patterns, entropy, context, git history, redaction | Analyzer modules present; no scanner, no git-history module, no tests | NOT VERIFIED | `ls scanners/secrets`, empty `tests/fixtures/secrets` | Finish + test, especially redaction |
| Infrastructure (Module I) | Docker, Compose, Kubernetes, Terraform (own HCL parser), env | Code present including scanner; **zero tests**, empty fixture dirs | NOT VERIFIED | `ls tests/fixtures/infra/*` | Write tests, fix what they find |
| Host audit (Module J) | Read-only local / SSH audit | Not started | NOT IMPLEMENTED | board status `pending` | Build |
| Discovery engine | Technology detection with evidence | Not started | NOT IMPLEMENTED | `ls discovery` (only `__init__`) | Build |
| Reporting (HTML/JSON/MD/SARIF) | Four renderers | Not started | NOT IMPLEMENTED | `ls reporting` | Build |
| Version matching library | Ecosystem-aware ordering and ranges | Complete-looking package; only ordering tests exist | PARTIAL | 179 ordering tests pass; no range / constraint / CPE tests | Add range, boundary, constraint and CPE tests |
| CVSS v3 calculator | Exact FIRST formula | Implemented | PASS | `test_cvss.py` | — |
| Collector parsers (NVD, OSV, GHSA, KEV, EPSS, Exploit-DB) | Parse real payload shapes | Implemented, tested against trimmed real responses | PASS | `test_collectors_parsers.py` | — |
| Collector network layer + sync manager | Cache, conditional requests, retry, rate limits, cursors | Implemented; **no integration tests at all** | NOT VERIFIED → see live results below | `ls tests/integration` (empty) | Write the integration suite |
| Correlation engine | Dependency/product → advisories → enriched finding | Written by the lead, never executed | NOT VERIFIED | — | Execute, test, audit |
| Runtime exposure scanner | Observed versions → NVD CPE | Written, never executed; calls `fetch_product`, which did not exist | FAIL | `grep fetch_product src/vulnix/intelligence/sync.py` (absent) | Implement `fetch_product` |
| Attack / impact classification | CWE → OWASP / CAPEC / ATT&CK, scenario, prerequisites | Nothing | NOT IMPLEMENTED | — | Build |
| "No external scanner" guard | No prohibited tool imported or executed | Regression test | PASS | `tests/regression/test_no_external_scanners.py` (4 tests) | — |

## Intelligence sources at baseline (live calls)

| Source | Status | Evidence |
|---|---|---|
| CISA KEV | PASS | `vulnix intel update --source kev` → 1 808 entries stored in 2 s; second run `not_modified` (conditional request) |
| Exploit-DB | PASS | 46 710 exploit records stored in 13 s; `vulnix intel exploits log4j` answers offline |
| FIRST EPSS | PASS | 1 805 scores for the cached CVEs in 19 requests |
| NVD | PARTIAL | On-demand `cveId` lookup works (`vulnix intel cve CVE-2021-44228`); incremental window sync not yet exercised |
| OSV.dev | NOT VERIFIED at baseline | No command exercised it because the dependency scanner could not be imported |
| GitHub Advisory Database | NOT VERIFIED at baseline | Never run |
| CVE.org | NOT IMPLEMENTED | The original design had six sources; there was no CVE.org collector |

## Defects found during the baseline

1. **Dependency scanner unusable** (`hygiene` module missing) — the central feature could not run.
2. **CVE.org source absent** — six sources, not seven.
3. **`fetch_product` called but never defined** — runtime CVE correlation would have silently fallen back to the cache (the failure was caught by an over-broad `except (VulnixError, AttributeError)`, which is exactly the kind of swallowed exception this audit is meant to find).
4. **"CISA KEV: no" shown when the catalog had never been synchronized** — `vulnix intel cve` printed a definite negative for an unknown. Same for "no exploits recorded". Unknown must be reported as unknown.
5. **Synchronization status lacks retrieved / skipped / invalid counts and rate-limit state.**
6. **Intelligence requests are not audit-logged.**
7. **No integration tests for any collector's network behaviour** (pagination, rate limits, retries, partial failure).
8. **Six engine builds produced code with no tests**; their correctness is unknown.
9. **Version matcher has no range or boundary tests** although it decides every dependency finding.
10. **Risk score ignores attack prerequisites and treats missing intelligence as zero** without saying so.

Fixes and their verification are recorded in the per-area audit reports and in
`FINAL_AUDIT_REPORT.md`.
