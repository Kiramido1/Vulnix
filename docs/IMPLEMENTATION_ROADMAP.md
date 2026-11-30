# Implementation roadmap

Status values: **done** = working code with passing tests · **partial** = works with the stated
limits · **planned** = not implemented.

This file is updated at the end of every phase; the "Status" column reflects the repository, not
intent.

| Phase | Scope | Status |
|---|---|---|
| 1 | Environment inspection, API verification, architecture, schema, threat model | done |
| 2 | Package, pinned environment (uv.lock), CLI, config + profiles, logging/audit, SQLite models, migrations, orchestration, finding normalization, risk scoring, scope-enforcing HTTP client | done |
| 3 | Discovery, dependency parsers, secrets, source-code rules, infrastructure auditor | done |
| 4 | Headers (done), cookies, CORS, TLS, fingerprinting, web-server checks, NGINX/Apache config audit, host audit | done |
| 5 | Collectors: NVD, OSV, GHSA, KEV, EPSS, Exploit-DB, CVE.org; cached HTTP client; sync manager | done |
| 6 | Version adapters, range evaluation, correlation engine, deduplication, attack classification | done |
| 7 | HTML / JSON / Markdown / SARIF reports, fixtures, regression and coverage tests | done |
| 8 | README, CLI and module docs, config examples, known limitations, example reports | done |

## Order of work and why

1. Foundation first, with one real engine (HTTP headers) driven end to end through CLI →
   orchestrator → database, so the scanner contract is proven before other engines depend on it.
2. Engines are independent packages behind that contract and are built in parallel.
3. Correlation is built last because it joins three things that must exist first: parsed
   dependencies, version adapters and the intelligence store.

## Acceptance checks (run before calling a phase done)

* `uv run pytest` green; analyzers covered by fixtures with both vulnerable and safe cases.
* Each engine run from the CLI against a fixture or a live target, output inspected.
* No import of, or subprocess call to, any third-party security scanner
  (`tests/regression/test_no_external_scanners.py`).
* Secrets never appear in reports (`tests/regression/test_no_secret_leak.py`).

## After the audit

See `reports/audit/FINAL_AUDIT_REPORT.md`. Next steps in priority order: run a public benchmark (OWASP Benchmark /
Juliet) and publish the numbers; exercise the live and SSH modules against lab targets; validate SARIF against the
official schema; inter-procedural taint for Python; package-rename data for correlation; parallel scanning.
