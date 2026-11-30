# Detector test results

Suite run at the end of the audit: `uv run pytest` → **2 334 passed, 11 skipped** (10 live tests and 1
platform-dependent TLS case are skipped unless enabled). Live suite: `VULNIX_LIVE=1 uv run pytest -m live` →
**10 passed**.

For every rule, the tests contain a positive case (asserting rule id, location, severity and status), a
similar-looking negative case, boundary cases where a boundary exists, and evidence checks. "Bugs found" are
defects that the tests exposed in code written before the audit.

| Scanner | Tests | Rules covered | Verified against | Bugs found and fixed by testing |
|---|---|---|---|---|
| HTTP headers | 19 | 36 `HDR-*` | pure analyzer; real server (`example.com` during build; local weak server in e2e) | object-src logic simplified during build |
| Cookies | 67 | 13 `CKY-*` | RFC 6265 parser cases; local weak server | — |
| CORS | 25 | 12 `CORS-*` | hand-built probe sets and scanner over a mock transport; local reflecting server (CONFIRMED finding) | — |
| Fingerprint | 75 | inventory only | header/HTML samples; local server (`NGINX 1.18.0`, `PHP 7.4.3` extracted from banners) | — |
| TLS | 49 + 6 integration | 18 `TLS-*` | generated certificates; real handshakes against an in-process TLS server | — |
| Web server (external) | 88 | 20 `WEB-*` | mock transport; local weak server exposing `/.git/HEAD` and `/.env` | soft-404 pages that echo the path were reported as exposed config; advertised TRACE was CONFIRMED (now POTENTIAL); default-page check looked at the wrong page; `security.txt` "missing" reported on 401/403 |
| Server config | 126 | 23 NGINX + 30 Apache | own parsers; fixture configs; CLI run on the fixture project | `events{}` corrupted the parse; absolute include globs pulled in unrelated files; absent directives were CONFIRMED |
| Dependency parsers | 119 | 24 formats, 8 ecosystems | exact inventories from fixtures | **every XML format (pom.xml, csproj, packages.config) raised on Python 3.13**; git-URL versions garbled names; pnpm peer suffixes mis-read; PDM dev groups ignored; credentials leaked into parent labels |
| Dependency hygiene | 34 | 6 `DEP-*` | fixtures | (new module) |
| Version matching | 207 | — | hand-derived tables; OSV's own verdict (live) | none found |
| Correlation | 16 + live | `DEP-VULN`, `RUNTIME-CVE` | seeded store; live intelligence | range-only packages never looked up; rejected CVEs still scored |
| Static analysis, Python | 31 | 20 `SAST-PY-*` | fixtures; fixture project; independent corpus | `request.get_json()` not treated as a source; `@mock.patch` treated as a route; list-argv calls reported as CWE-78 HIGH (now a separate LOW argument-injection rule) |
| Static analysis, JS/TS/PHP/Java/Go | 180 | 20 / 18 / 17 / 16 kinds | fixtures; ~5 900 local source files without an exception; independent corpus | (new module) |
| Secrets | 164 | 36 `SECRET-*` | run-time-assembled tokens; hand-built Git objects and packs | entropy value and decoded JWT algorithm were stored in evidence (derived from the secret); XML key/value form missed; URL passwords containing `@` only partly masked |
| Infrastructure | 444 | 62 `INFRA-*` | insecure/hardened fixtures per format; own HCL parser | unquoted `22:22` read by YAML as an integer; final-stage `USER` ignored stage inheritance; absent settings CONFIRMED; `PASSENGER_*` matched as a password; a list-valued `kind` crashed the module; six more |
| Host audit | 180 | 35 `HOST-*` | recorded command outputs; a real read-only run on this machine (8 findings) | nftables rule with braces made a default-drop firewall look open; noisy rpm note; assumed defaults reported at HIGH confidence |
| Discovery | 153 | inventory only | project trees | — |
| Attack classification and risk | 17 | — | hand-computed scores for the six scenarios | (new module) |
| Reporting | 143 | — | rich and hostile fixtures; a real 131-finding scan | SARIF said `executionSuccessful: true` for a partial scan; rows silently dropped when data was missing |
| CLI end to end | 25 | — | real commands and database; local weak HTTP server | concurrent first runs crashed (schema race) |

## Categories requested by the audit brief

| Category | Implemented | Notes |
|---|---|---|
| SQL injection, command injection, path traversal, insecure deserialization, SSRF, XSS patterns | yes | all five languages except Go deserialization |
| Insecure cryptography, weak randomness, hard-coded credentials | yes | |
| Weak authentication logic | yes | constructs only (weak hashing of passwords, `==` comparison, disabled CSRF/cookie flags) |
| Authorization flaws | heuristic only | "no check detected in this handler", LOW confidence; real authorization bugs are out of reach of static patterns |
| Unsafe file handling, debug and dangerous framework configuration | yes | |
| Frontend and backend manifests, lockfiles, transitive dependencies, unresolved versions, unsupported ecosystems | yes | unsupported files are ignored without error; unresolved versions become range-only findings |
| Dependency aliases | partial | npm alias entries parsed; no rename database |
| Secrets (keys, tokens, passwords, private keys, database and cloud credentials, entropy) with redaction | yes | |
| Headers, cookies, CORS, TLS, certificates, HTTP methods, redirects, directory listing, exposed files, server disclosure | yes | |
| Dockerfile, Compose, Kubernetes, Terraform, NGINX, Apache, SSH server configuration, file permissions | yes | |

Not implemented and therefore not claimed: crawling or authenticated dynamic testing, container image scanning,
OS-package CVE matching, Ruby/C#/Rust/C source analysis, Helm/CloudFormation/Ansible.
