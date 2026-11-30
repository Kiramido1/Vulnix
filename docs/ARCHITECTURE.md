# Vulnix architecture

Vulnix is a local-first security assessment CLI. Every detection engine is implemented in this
repository; external services are used only as **vulnerability intelligence** (data), never as
scanning engines. No third-party scanner is executed, wrapped or imported.

Environment verified at design time: Debian GNU/Linux 13 (trixie), x86_64, Python 3.13.11.

## Layout

```
src/vulnix/
  cli/            Typer commands (main.py: scan/report, intel.py: intel)
  core/           config, errors, net (scope-enforcing HTTP), scanner (interface+registry), orchestrator
  models/         Finding / Evidence / Intel / Risk, Technology / Dependency
  discovery/      technology and project discovery engine
  scanners/       one package per engine (see table)
  intelligence/   records, store, http (cached client), collectors/, versions/, correlation/, sync
  database/       SQLAlchemy models, migrations, scan repository
  attack/         attack-type and impact classification (CWE -> OWASP / CAPEC / ATT&CK, scenario, CIA)
  risk/           transparent prioritisation score
  reporting/      json / html / markdown / sarif renderers
  utils/          redaction, logging + audit trail
```

## Data flow

```
CLI ──> Settings (defaults < YAML < profile < flags)
     └> ScanContext { settings, root | url | host, SafeHttpClient, IntelStore, Inventory }
          └> orchestrator.run_scan(names)
               stage 0  discovery            → Inventory.technologies
               stage 1  independent scanners → Finding[]  (+ Inventory.dependencies)
               stage 2  scanners needing inventory (dependency correlation, runtime correlation)
               finalize: drop disabled rules → dedupe by fingerprint → merge duplicate secret reports
                         → attack classification + provenance → risk score
                         → severity floor → order → assign SEC-nnnnn
          └> ScanRepository.save()  (projects, assets, scan_runs, technologies, dependencies,
                                     dependency_relationships, findings, evidence)
          └> reporting.render(report, fmt)
```

A scanner that raises, times out or is not applicable never aborts the assessment: the
orchestrator records `ok | skipped | failed` per module and the run becomes `partial`.

## Scanner contract (`vulnix.core.scanner`)

```python
@register
class MyScanner(Scanner):
    name = "headers"            # module id used by the CLI
    title = "HTTP security headers"
    kind = ScanKind.LIVE        # SOURCE | LIVE | CONFIG | HOST
    stage = 1                   # 0 discovery, 1 regular, 2 needs inventory
    async def run(self, ctx: ScanContext) -> list[Finding]: ...
```

Rules every engine follows:

* **Pure analysis is separated from I/O.** Each engine has an analyzer that takes plain data
  (header lines, file text, parsed config) and returns findings; the `Scanner` subclass only
  gathers input. Analyzers are what the unit tests exercise.
* Files are reached only through `ctx.iter_files()` / `ctx.read_text()` (excludes, size limit,
  no symlink following, binary detection). HTTP only through `ctx.http` (`SafeHttpClient`).
* A finding states what the evidence establishes, no more: `FindingStatus.CONFIRMED` for a
  directly observed fact, `POTENTIAL` for pattern/heuristic matches. Static pattern matches
  never claim exploitability. Remote checks never claim to have inspected server configuration.
* Evidence is attached to every finding and is already redacted (`vulnix.utils.redact`).
  Nothing derived from a secret (prefix, suffix, length, hash) is ever stored or printed.
* `rule_id` is stable and prefixed per engine (`HDR-`, `CKY-`, `CORS-`, `TLS-`, `WEB-`, `SRV-`,
  `DEP-`, `SAST-`, `SEC-`… see module docs), so rules can be disabled in configuration.

| name | package | kind | engine |
|---|---|---|---|
| `discovery` | `vulnix.discovery` | source | technology / project discovery |
| `headers` | `scanners.headers` | live | Module A |
| `cookies` | `scanners.cookies` | live | Module B |
| `cors` | `scanners.cors` | live | Module C |
| `tls` | `scanners.tls` | live | Module D |
| `webserver`, `fingerprint` | `scanners.webserver`, `scanners.fingerprint` | live | Module E (external) |
| `server-config` | `scanners.server_config` | config | Module E (NGINX / Apache files) |
| `dependencies` | `scanners.dependencies` | source | Module F |
| `code` | `scanners.source_code` | source | Module G |
| `secrets` | `scanners.secrets` | source | Module H |
| `infra` | `scanners.infrastructure` | config | Module I |
| `host` | `scanners.host` | host | Module J |

## Unified finding (`vulnix.models.finding`)

`Finding` = identity (`finding_id`, `rule_id`, `fingerprint`), classification (`category`,
`component`, `severity`, `confidence`, `status`), subject (`target`, `package`, `ecosystem`,
`cve_ids`, `cwe_ids`), narrative (`description`, `impact`, `remediation`, `references`),
`evidence[]`, optional `intel` (CVSS, EPSS, KEV, exploit metadata, affected range, fixed versions)
and `risk` (score, priority, rationale, factors). The original severity is never overwritten by
the risk score. Tags `PUBLIC_EXPLOIT_AVAILABLE` and `KNOWN_EXPLOITED` are orthogonal to status.

Statuses: `CONFIRMED`, `POTENTIAL`, `UNVERIFIED_ADVISORY`, `RUNTIME_EXPOSURE_CONFIRMED`,
`NOT_AFFECTED`.

## Network safety (`vulnix.core.net.SafeHttpClient`)

All live-assessment traffic passes through one client that enforces: host allowlist (the URL on
the command line plus `--allow-host`), private/loopback/link-local blocking unless
`--allow-private`, **DNS pinning** (resolve once, validate every address, connect to the
validated IP with Host/SNI set to the name), GET/HEAD/OPTIONS only unless `--allow-active`,
manual bounded redirects re-validated per hop, response size cap, per-host rate limit, timeouts,
no ambient proxy use, and an audit-log line per request. See SECURITY_MODEL.md.

Intelligence collectors use a separate client (`vulnix.intelligence.http`) restricted to the
fixed set of intelligence hosts.

## Intelligence

```
collectors/{nvd,osv,ghsa,kev,epss,exploitdb,cveorg}.py   fetch + parse → records.*Record
store.IntelStore                                   upsert / query, sync history, HTTP cache
sync.SyncManager                                   update(sources), enrich_cves(), fetch_keyword()
versions/                                          per-ecosystem version ordering + range evaluation
correlation/engine.Correlator                      Dependency / product+version → Finding[]
```

Strategy (see INTELLIGENCE_INTEGRATIONS.md): KEV and Exploit-DB are small bulk files fetched with
conditional requests; OSV is queried per package in batches during scans and cached; NVD and EPSS
are fetched for the CVEs actually referenced, plus NVD incremental `lastModified` windows for CVEs
already cached. Nothing is downloaded wholesale that is not needed.

## Database

SQLite through SQLAlchemy 2. Tables: `projects`, `assets`, `scan_profiles`, `scan_runs`,
`technologies`, `dependencies`, `dependency_relationships`, `findings`, `evidence`, `cves`,
`cve_cpe_matches`, `advisories`, `advisory_affected`, `exploits`, `exploit_cves`,
`intelligence_sources`, `synchronization_history`, `http_cache`, `package_lookups`,
`schema_version`. Foreign keys are enforced (`PRAGMA foreign_keys=ON`), WAL journaling is used,
every write goes through a transactional session scope, migrations are an append-only versioned
list applied one transaction each, and a backup is taken (SQLite backup API) before any migration
of an existing database. Intelligence rows are upserted on natural keys, so re-synchronizing never
duplicates records.

## Risk score

`risk/scoring.py` – `score = (base·0.6 + exploitation + exposure) · evidence · business`, each
term recorded in `Risk.factors` with a rationale line. Shown alongside, never instead of, CVSS and
scanner severity.

## Exit codes

`0` clean (no finding at/above `--fail-on`, default HIGH) · `1` findings at/above the threshold ·
`2` usage or configuration error · `3` scan failed (every module failed) · `4` target out of scope
or authorization missing.

## Assumptions and limitations

* Static analysis is pattern/AST based with intraprocedural taint tracking for Python; it reports
  candidates for review, not proven exploitable flaws.
* A dependency listed in a manifest is evidence of declaration, not of deployment. Findings from
  declared-only versions are `POTENTIAL`; lockfile-resolved versions are `CONFIRMED` matches of
  the advisory range (still not proof of reachability).
* Remote TLS/HTTP checks establish only externally observable behaviour.
* OS-package vulnerability matching (distribution backports) is deliberately conservative: host
  audit reports pending security updates as stated by the package manager rather than guessing
  from upstream version numbers.
