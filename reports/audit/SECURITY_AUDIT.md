# Security audit of the scanner itself

Model and controls: `docs/SECURITY_MODEL.md`. This report records what was checked and what was found.

| Requirement | Result | Evidence |
|---|---|---|
| Explicit scan scope | PASS | only the host of the URL on the command line plus `--allow-host` entries; out-of-scope host refused (`test_http_out_of_scope_host_rejected`) |
| Private / loopback / link-local restriction | PASS | `scan headers http://127.0.0.1:9/` and `http://169.254.169.254/…` exit 4 without `--allow-private`; 11 address classes tested |
| DNS rebinding and SSRF protection | PASS | name resolved once, every address validated, connection made to the validated IP with Host/SNI set (`test_http_pins_ip_and_sends_host_header`); one private record poisons the name |
| Redirect restrictions | PASS | each hop re-validated; out-of-scope hop reported, not followed; loops bounded |
| Safe request rates and methods | PASS | per-host rate limit; GET/HEAD/OPTIONS only unless `--allow-active`; the local live scan's audit log contains no TRACE; web-server module ≤ 52 requests |
| Read-only server auditing | PASS | fixed command allowlist, no shell, no write command; `/etc/shadow` never read; SSH requires `--i-am-authorized` and a known host key; option-injection targets rejected (117 tests) |
| Secret redaction | PASS after fixes | six fixture secrets absent from terminal output, JSON, HTML, Markdown, SARIF, `audit.log` and the SQLite file (`test_no_secret_value_reaches_any_output_format`); the `.env` served by the live test target is not copied into the report |
| No automatic exploitation, no PoC execution, no remediation | PASS | no such code exists; only the Exploit-DB metadata CSV is downloaded (live test asserts no exploit file URL was fetched) |
| No destructive or disruptive checks by default | PASS | active probes (real TRACE, open-redirect parameters) exist only behind `--allow-active` |
| No third-party scanner | PASS | `tests/regression/test_no_external_scanners.py`: 32 prohibited tools checked in dependencies, imports and argv literals; subprocess confined to `scanners/host/runner.py` |
| Untrusted input parsing | PASS | `yaml.safe_load` only; XML with DOCTYPE/ENTITY rejected; Python parsed with `ast`, never executed; no package manager invoked |
| Report injection | PASS | autoescaped HTML, no scripts, no external resources, links only for http(s); hostile-payload tests in every field including the new attack fields |
| Intelligence client | PASS | HTTPS only, seven allowlisted hosts, redirects elsewhere refused, API keys never cached or logged |

## Security defects found and fixed during the audit

1. **Value-derived data in secret evidence**: the secrets engine stored the entropy of the value and the JWT
   algorithm decoded from the token. Removed.
2. **Partial credential leak**: a URL password containing `@` or `:` was masked only up to the first `@`. Fixed.
3. **Credentials in dependency parent labels**: registry URLs with embedded credentials survived in one field.
   Fixed.
4. **Log redaction fail-open**: if the redaction function raised, the original message was logged. Now withheld.
5. **Intelligence requests missing from the audit trail**. Added.
6. **Over-broad redaction** (not a leak, but it damaged evidence): any key containing "auth" or "credential" was
   masked, so `rejectUnauthorized: false` became unreadable. Narrowed, with tests for both directions.

## Residual risk

* Authorization is declared by the operator (`--allow-private`, `--allow-host`, `--i-am-authorized`); Vulnix
  records the declaration and cannot verify it.
* A URL password containing an unencoded `/` is still only partly masked by the secrets engine (reported by its
  author; such URLs are malformed, but the gap exists).
* For OpenSSH private keys the engine records whether the key is encrypted, which is read from the key file
  header. It is one boolean, it drives the severity, and it is technically derived from the secret material.
* The SSH runner has not been exercised against a real server. Its argument construction is tested; its behaviour
  on real hosts is not.
* The data directory holds findings about the operator's systems and should be protected accordingly.
