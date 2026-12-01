# Known limitations

Stated plainly so that a clean Vulnix report is never mistaken for proof of security.

## Detection

* **Static analysis reports candidates.** Python taint tracking is intraprocedural and path-insensitive: a value
  returned by a project function is treated as untainted, a sanitizer in one branch clears taint for the code
  after it, class attributes are tracked only inside one method. JavaScript, TypeScript, PHP, Java and Go use a
  lexer with pattern rules and an assignment-based taint map; there is no control-flow or cross-file analysis.
  All such findings are `POTENTIAL`.
* **False negatives are certain** for flows that cross functions or files, for frameworks and sinks not in the
  rule set, and for languages not listed in DETECTION_COVERAGE.md.
* **Heuristic rules**: "missing authorization" only says no check was detected in the handler; authorization
  enforced in middleware or a gateway is invisible to it.
* **Secrets** are matched by format and context and are never validated against the issuing service, so a
  revoked or fake credential looks the same as a live one. Detection is single-line except PEM blocks.
  `.gitignore` handling is simplified. Git history: loose objects and pack index v2 are read; index v1,
  alternates, reftable and SHA-256 repositories are noted and skipped; pack reading was verified only against
  hand-built packs.
* **Dependencies**: a manifest declaration is not proof of what is installed or deployed. Gradle scripts are
  pattern-matched (no version catalogs), MSBuild is not evaluated, `-c` constraint files are not followed.
  Reachability of the vulnerable code is never analysed.
* **Live scanning** observes a bounded number of read-only requests against one host; it does not crawl,
  authenticate or submit forms. TLS: only ciphers actually negotiated are judged; SSLv2/SSLv3 cannot be probed
  with a modern OpenSSL; trust is evaluated against this machine's CA store.
* **Runtime CVE correlation** relies on version banners, which can be altered, and distributions backport
  fixes. Distribution-style versions are therefore reported only as `POTENTIAL` with low confidence.
* **Host audit**: no operating-system package CVE matching; services are identified by port number; several
  checks need root and otherwise become notes; the SSH runner has only been tested with a mocked transport.

## Intelligence

* Without `NVD_API_KEY`, NVD allows 5 requests per 30 s, too few to cover a project during a scan. A scan
  without a key therefore does not query NVD: CVSS comes from CVE.org (the CNA's or an ADP's score) or from
  the advisory, so two scans of an unchanged project report the same scores. NVD records already in the cache
  (`vulnix intel update --source nvd`) are used. With a key a scan fetches up to 100 uncached NVD records.
* Without `GITHUB_TOKEN`, GitHub advisories allow 60 requests per hour; the collector fetches at most five pages
  per run and reports `partial` when the limit is reached.
* No full mirror of NVD, OSV or CVE.org is kept. Offline scans are only as complete as the packages and CVEs that
  were looked up while online; the report states how many package versions were never checked.
* EPSS history is not stored (only the latest score and its date). CVSS v4 base scores are taken from the
  source; only v3.x scores are computed locally from a vector.
* CAPEC and ATT&CK mappings come from a hand-maintained catalog (see ATTACK_MAPPING.md).

## Engineering

* Scanning is single-process and CPU-bound: 5 000 files with 3 350 dependencies take about 21 s and 100 MB.
  Modules are isolated but not parallel across cores.
* HTML reports repeat evidence in the card and in the evidence section; 131 findings produce a 1.7 MB file.
* SARIF is validated structurally by tests, not against the official JSON schema.
* The first migration creates the schema from the current models, so later migrations are written to be
  idempotent. Migration tooling is a small in-house runner, not Alembic.
* Windows and macOS are untested; the migration lock uses `fcntl`.

## Accuracy claims

The measured precision and recall (reports/audit/FALSE_POSITIVE_FALSE_NEGATIVE.md) describe a corpus of 171
labelled cases written by the project's own maintainers. They show the detectors behave as designed on clear
examples; they do not predict accuracy on real code bases.

## Windows

- Vulnix runs on Windows 10 and 11 from PowerShell. The Windows code paths (data directory under
  `%LOCALAPPDATA%`, database lock, console output) are exercised by the `Windows (PowerShell)` CI job,
  which scans the sample project and writes every report format. The full test suite was written on
  Linux and is informational on Windows until its POSIX-only tests are marked.
- `vulnix scan server --local` audits a Linux host and is refused on Windows. `--ssh` works.
- Permission checks on project files (world-readable keys, writable configs) run on POSIX file
  systems only.
- The stored Groq key is protected by the user profile's access control, not by file mode bits.
- The interactive shell has in-session history through the Windows console; Tab completion and
  history across sessions require GNU readline.
