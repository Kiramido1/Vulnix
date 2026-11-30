# Performance and reliability audit

## Measurements

`uv run python scripts/measure_performance.py 5000` (evidence: `evidence/performance_5000.json`), offline scan of
a generated repository:

| Metric | Value |
|---|---|
| Files / size | 5 004 files, 6.0 MB |
| Dependencies parsed | 3 350 (3 000-package lockfile + manifests) |
| Wall time | 21.2 s |
| CPU time | 21.2 s (single core) |
| Peak resident memory | 101 MB |
| Per module | discovery 0.5 s, dependencies 3.1 s, code 7.4 s, secrets 8.9 s, infra 0.5 s, server-config 0.4 s |
| JSON report / database | 1.5 MB / 0.5 MB |

Other observed timings: full offline test suite (2 334 tests) about 40 s; live intelligence suite 80 s; a first
online scan of the fixture project 52 s, of which roughly 30 s is NVD's mandatory spacing (5 lookups, 6 s apart
without an API key); KEV sync 2 s; Exploit-DB sync 13 s for 46 710 records; 400 CVE.org records in 12 s; a
5 000-package lockfile parses in under 2 s (test); a 3 000-line source file is analysed in under 3 s (tests).

## Reliability findings

| Area | Finding | Status |
|---|---|---|
| Concurrent execution | **Four scans started together on a fresh installation: three crashed** (schema-creation race, then a unique-constraint race on the project row). Intermittent: one run in three passed before the fix | **Fixed**: inter-process migration lock, `INSERT OR IGNORE` seeding. `test_database_survives_reopen_and_concurrent_scans` passed 6 of 6 runs afterwards |
| Module isolation | An exception or timeout in one scanner is recorded and the scan continues as `partial` | Verified (`test_orchestrator_isolates_failures_dedups_and_orders`) |
| Module load failure | **A scanner whose import crashed was reported as "skipped: not available"**, which hid the crash | **Fixed**: reported as `failed` with the import error |
| Swallowed exceptions | Audited every `except Exception`. Two mattered: the over-broad handler that hid a missing method, and a log filter that passed the line through unredacted if redaction failed | **Fixed** (handler narrowed; log line withheld) |
| Network failure | Retries with exponential backoff and jitter; `Retry-After` honoured; a wait above 60 s fails at once instead of sleeping; one failing source never blocks another; health recovers after a later success | Verified (mocked suite) |
| Partial synchronization | First page persisted, run reported `partial`, cursor resumes after stored data; an incomplete OSV lookup is not recorded as complete | Verified |
| Corrupted or empty feeds | An empty KEV catalog or an unparseable Exploit-DB file is refused and existing data kept | Verified |
| Database | Foreign keys enforced, WAL, transactional sessions, backup before migrating an existing database (observed: `vulnix.db.pre-v2.bak` written during the real v1→v2 migration), corrupted file → clean error | Verified |
| Cache | Fresh cache hit avoids a request; stale entry refetched; conditional requests return `not_modified` (verified against the real KEV and GitLab servers); second OSV lookup of the same packages makes 0 requests | Verified |
| Timeouts | Per-request timeout, per-module timeout, connection refused → exit code 3 with a message | Verified |
| Hostile input | Malformed JSON/TOML/XML/YAML/HCL, syntax-error source, binary file, symlink to `/etc/passwd`, XML entity: no module fails, notes are recorded, nothing outside the tree is read | Verified |
| Resource cleanup | HTTP clients closed in `finally`; temporary data confined to the data directory | Reviewed |
| Duplicate processing | A config file merged through an include is not analysed twice; the same secret found by two engines is one finding | Verified |

## Not done

* No parallelism across CPU cores; large monorepos scale linearly. No incremental scanning between runs.
* Cancellation (Ctrl-C) relies on Python's default behaviour: the scan stops and nothing is written, because a
  run is saved in one transaction at the end. This was reasoned about, not tested.
* No soak test, no memory profile beyond peak RSS, no test on a repository above 5 000 files.
* Git-history scanning is bounded (200 commits, 20 s) rather than complete.
