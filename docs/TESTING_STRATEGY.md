# Testing strategy

```bash
uv run pytest                                   # 2 334 tests, offline, about 40 s
VULNIX_LIVE=1 uv run pytest -m live             # 10 tests against the seven real intelligence sources
uv run python scripts/measure_detection.py      # precision / recall on the independent corpus
uv run python scripts/measure_performance.py    # time and memory on a 5 000-file synthetic repository
```

## Layers

| Layer | Location | Purpose |
|---|---|---|
| Unit | `tests/unit/` (49 files) | every analyzer as a pure function over text or parsed data; each rule has a firing case and a similar safe case with hand-written expected values (rule id, line, severity, status) |
| Integration, mocked | `tests/integration/intelligence/test_sync_mocked.py` | the twenty required intelligence scenarios against a fault-injecting network double: pagination, rate limits, retry/backoff, timeouts, invalid/empty/partial payloads, duplicates, incremental and full sync, deletions, cross-source reconciliation, offline cache, availability reporting, recovery |
| Integration, live | `tests/integration/intelligence/test_live_sources.py` | real retrieval from all seven sources; asserts on properties of real data and on cross-source agreement. Skipped unless `VULNIX_LIVE=1` |
| End to end | `tests/integration/test_cli_e2e.py` | real CLI commands, real database, a deliberately weak HTTP server on 127.0.0.1, concurrent scans, hostile input files, exit codes, all four report formats |
| TLS | `tests/integration/test_tls_local.py` | real handshakes against an in-process TLS server with generated certificates |
| Regression | `tests/regression/test_no_external_scanners.py` | no prohibited scanner is imported, depended on or executed; process spawning only in the host runner; never a shell |
| Corpus | `tests/corpus/independent/` + `scripts/measure_detection.py` | labelled vulnerable and safe cases written independently of the detectors' own fixtures |

## Principles

* **Execution evidence over existence.** A feature is called working only when a test or command exercised it.
  The audit baseline (`reports/audit/INITIAL_BASELINE.md`) records what was unverified at the start.
* **Mocks prove logic, not integrations.** The mocked intelligence suite is never cited as evidence that a live
  source works; the live suite is.
* **Tests must be able to fail.** Key suites were mutation-checked: a deliberate bug is injected and the suite is
  required to go red (`tdd` mutate-check). Mutations that survived exposed four untested behaviours (rate-limit
  wait cap, CVE.org record-state validation, inclusive `last_affected` bound in constraint evaluation, per-product
  CPE filtering), each of which then got a test. Results are in the audit reports.
* **Independent expectations.** Version-range, correlation, CLI and corpus expectations were written by a
  different author than the code under test. The matcher is additionally cross-checked against OSV's own
  server-side verdict for every package version in the live suite.
* **Safe by construction.** No test contacts anything but the seven intelligence hosts (live suite only) and
  127.0.0.1. No exploit is fetched or run. Secrets in fixtures are synthetic, and secret-detector tests assemble
  token-shaped values at run time so none sits in the repository.
* **Negative and hostile inputs are first-class.** Malformed manifests, XML with a DOCTYPE, truncated JSON,
  binary files, symlinks to `/etc/passwd`, empty projects, an HTTP server that answers 200 to everything.

## Known gaps in the tests

See KNOWN_LIMITATIONS.md: the SSH runner has never been exercised against a real SSH server, the pack-file reader
only against hand-built packs, SARIF output is checked structurally but not against the official JSON schema, and
the corpus is small.
