# Vulnix security model

Vulnix is a security tool that reads untrusted code, talks to untrusted servers and stores
vulnerability data. It must not become a vulnerability itself, and must not be usable to attack
systems its operator is not authorized to test.

## Trust boundaries

| # | Boundary | Untrusted input | Main risks |
|---|---|---|---|
| 1 | Scanned repository | file names, file contents, symlinks, manifests, lockfiles, YAML/HCL/XML | path escape, resource exhaustion, parser crashes, code execution through parsing |
| 2 | Live target | HTTP status/headers/bodies, redirects, TLS certificates, DNS answers | SSRF pivot into internal networks, DNS rebinding, memory exhaustion, report injection |
| 3 | Intelligence sources | JSON/CSV from NVD, OSV, GitHub, CISA, FIRST, Exploit-DB | poisoned or malformed records, oversized responses, report injection, exploit code |
| 4 | Audited host (local / SSH) | command output, configuration files | command injection, unintended modification of the host |
| 5 | Operator → tool | CLI arguments, config file, environment | scanning out-of-scope systems, credential leakage in output |
| 6 | Tool → report consumer | HTML/JSON/Markdown/SARIF | stored XSS in the HTML report, secrets in reports and logs |

## Controls

**Scope and authorization (5).** Live scans only contact hosts in the explicit allowlist: the host
of the URL given on the command line plus `--allow-host` entries. Private, loopback, link-local,
CGNAT and other non-global addresses are refused unless `--allow-private` is given. SSH audits
require `--i-am-authorized` and a host key already present in `known_hosts`
(`StrictHostKeyChecking=yes`, `BatchMode=yes`); Vulnix never accepts a new host key and never
prompts for or stores passwords. Every contacted URL and every scope decision is written to
`audit.log` in the data directory.

**SSRF and DNS rebinding (2).** `SafeHttpClient` resolves a name once, rejects the name if *any*
returned address is non-public, then connects to the validated IP literal with the `Host` header
and TLS SNI set to the name, so a second DNS answer cannot redirect the connection. Redirects are
followed manually, each hop is re-validated, out-of-scope hops are reported but not followed, and
the chain is bounded. Only `http`/`https` URLs without embedded credentials are accepted. Ambient
proxy environment variables are ignored.

**Safe-by-default probing (2).** Only GET, HEAD and OPTIONS are sent unless `--allow-active` is
given. Checks are read-only observations; there is no fuzzing, no authentication attempt, no
payload injection. Requests are rate-limited per host and bounded in concurrency.

**Resource limits (1, 2, 3).** Response bodies are capped while streaming; files above the size
limit and binary files are skipped; directory walks never follow symlinks and prune excluded
directories; every scanner has a timeout; archive files are not unpacked.

**Parsing untrusted data (1, 3).** YAML is loaded with `yaml.safe_load` only. XML (`pom.xml`,
`.csproj`) is parsed with DTDs and entity expansion rejected. Python source is parsed with `ast`
and never imported, executed or evaluated. No scanned file is ever executed, and no package
manager, build tool or project script is invoked. Malformed input produces a recorded parse note,
not a crash.

**Exploit metadata (3).** Only the Exploit-DB CSV index is downloaded. Exploit files are never
fetched, stored or executed. A public exploit is reported as "exploit metadata exists", never as
proof that the target is exploitable.

**Host audit (4).** Commands come from a fixed allowlist of read-only programs with constant
arguments; no operator- or target-supplied string is interpolated into a shell command. Nothing on
the audited host is modified.

**Secrets (5, 6).** Secret values are redacted before a finding is created. Reports, logs and the
database never contain a secret value or anything derived from it (no prefix, suffix, length or
hash). A logging filter redacts credential-shaped text as a second line of defence. API keys for
NVD/GitHub are read from environment variables at use time and are never written to disk or logs.

**Report integrity (6).** HTML reports are rendered with Jinja2 autoescaping on; every value that
originated in a scanned file, HTTP response or intelligence feed is treated as text. Reports embed
no remote resources and no script that evaluates data.

**Local data (5).** The database and audit log live in the user's data directory
(`$VULNIX_HOME` or `~/.local/share/vulnix`, or `%LOCALAPPDATA%\vulnix` on Windows). Findings can describe weaknesses in the operator's
systems, so that directory should be protected like any other security report.

## Out of scope / residual risk

* An operator who passes `--allow-private`, `--allow-host` or `--i-am-authorized` for systems they
  do not control. Vulnix makes the authorization decision explicit and logged; it cannot verify it.
* A malicious intelligence source can make Vulnix report false advisories; it cannot make Vulnix
  execute anything. Sources are fixed HTTPS hosts with certificate verification.
* Denial of service against the tool by a hostile repository (for example millions of tiny files)
  is bounded by timeouts and excludes rather than eliminated.
* Static analysis has false negatives. A clean report is not proof of absence of vulnerabilities.

## How each control is verified

| Control | Test |
|---|---|
| Host allowlist, private/link-local blocking, DNS pinning, safe methods, redirect re-validation, size cap | `tests/unit/test_foundation.py` (`test_http_*`, `test_is_public_ip`, `test_host_scope_matching`) |
| CLI refuses private targets and SSH without explicit authorization | `tests/integration/test_cli_e2e.py::test_private_target_is_refused_without_explicit_authorization`, `test_usage_errors_*` |
| Live scan sends only GET/HEAD/OPTIONS and logs every request | `test_live_scan_against_local_weak_server` (asserts on `audit.log`), `tests/unit/test_webserver.py` |
| TLS probe goes through the same scope check | `tests/integration/test_tls_local.py::test_private_target_refused_without_allow_private`, `test_out_of_scope_host_refused` |
| SSH target parsing cannot inject options; commands come from a fixed allowlist; no shell | `tests/unit/test_host_runner.py` (117 tests) |
| No secret in findings, reports, logs or the database | `test_no_secret_value_reaches_any_output_format`, `tests/unit/test_secrets_redaction.py`, reporting hostile-fixture tests |
| A log line is withheld if redaction itself fails | `test_log_line_is_withheld_when_redaction_fails` |
| XXE / DOCTYPE rejected, symlinks not followed, malformed input never crashes | `test_empty_and_hostile_projects_do_not_crash`, `test_deps_parsers.py` |
| HTML report cannot execute injected content | `tests/unit/test_reporting_html.py`, `test_reporting_findings.py` |
| Intelligence client only talks HTTPS to seven fixed hosts; redirects elsewhere refused | `test_hosts_outside_the_allowlist_and_plain_http_are_refused`, `test_redirect_to_foreign_host_is_refused` |
| Exploit files are never downloaded | `test_exploitdb_live` (asserts no `/exploits/` URL was ever fetched) |
| No third-party scanner is imported or executed; subprocess only in the host runner; never a shell | `tests/regression/test_no_external_scanners.py` |
| API keys never reach cache, history or logs | `test_api_keys_are_sent_but_never_cached_or_logged` |

Not automated: no exploitation, no remediation and no write to a target exist in the code base at all, so
there is nothing to switch off. The regression test above guards the only process-spawning module.
