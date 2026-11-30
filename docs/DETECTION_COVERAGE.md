# Detection coverage

What Vulnix detects, at what confidence, and what it does not. Rule ids are stable and can be disabled with
`disabled_rules` in the configuration. Every rule listed has at least one firing test and one similar-looking
safe case; measured accuracy on an independent corpus is in
`reports/audit/FALSE_POSITIVE_FALSE_NEGATIVE.md`.

## Engines

| Module | CLI | What it examines | Rules | Status of findings |
|---|---|---|---|---|
| Discovery | (all source scans) | manifests, lockfiles, config files, code signatures | none (inventory only) | versions only when evidenced |
| A. HTTP headers | `scan headers` | CSP (value analysis, policy intersection), HSTS, X-Content-Type-Options, framing, Referrer-Policy, Permissions-Policy, COOP/CORP/COEP, duplicates and conflicts, version banners | 36 `HDR-*` | CONFIRMED (observed) |
| B. Cookies | `scan cookies` | Secure, HttpOnly, SameSite, prefixes, domain scope, lifetime, value type; session vs ordinary cookies | 13 `CKY-*` | CONFIRMED |
| C. CORS | `scan cors` | actual behaviour for probe origins: reflection, null, wildcard, credentials, lookalike origins, preflight, Vary | 12 `CORS-*` | CONFIRMED |
| D. TLS | `scan tls` | certificate validity, hostname, chain, key and signature strength, protocol versions, negotiated cipher, HTTP→HTTPS | 18 `TLS-*` | CONFIRMED for what a remote handshake establishes |
| E. Web server (external) | `scan webserver` | exposed files (`.git`, `.env`, backups, diagnostics), directory listing, default pages, advertised methods, debug pages, redirects | 20 `WEB-*` | CONFIRMED when content-validated; "advertised" findings POTENTIAL |
| E. Server config (files) | `scan server --config` | NGINX and Apache configuration, own parsers with include resolution | 23 `SRV-NGINX-*`, 30 `SRV-APACHE-*` | CONFIRMED for stated directives, POTENTIAL for absent ones |
| F. Dependencies | `scan dependencies` | 24 manifest/lockfile formats in 8 ecosystems, correlated with seven intelligence sources | `DEP-VULN` + 6 hygiene `DEP-*` | by evidence strength (below) |
| G. Source code | `scan code` | Python (AST + intraprocedural taint), JavaScript/TypeScript, PHP, Java, Go (lexer + patterns + light taint) | 20 `SAST-PY-*`; 20 JS, 18 PHP, 17 Java, 16 Go kinds | always POTENTIAL |
| H. Secrets | `scan secrets` | provider formats, generic assignments, entropy with context, Git history (loose objects and v2 packs) | 36 `SECRET-*` | POTENTIAL (never validated against a service) |
| I. Infrastructure | `scan infra` | Dockerfile, Compose, Kubernetes, Terraform (own HCL parser), env files, permissions | 62 `INFRA-*` | CONFIRMED for stated values, POTENTIAL for absent ones |
| J. Host audit | `scan server --local` / `--ssh` | sshd, firewall, listening services, pending updates, permissions, Docker daemon, OS release | 35 `HOST-*` | CONFIRMED for values read; undetermined checks become notes |
| Runtime exposure | (live and host scans) | versions reported by the target → NVD CPE ranges | `RUNTIME-CVE` | RUNTIME_EXPOSURE_CONFIRMED, or POTENTIAL for distribution packages |

## Vulnerability classes in source code

| Class | Python | JS/TS | PHP | Java | Go |
|---|---|---|---|---|---|
| SQL injection | ✓ taint | ✓ | ✓ | ✓ | ✓ |
| OS command injection | ✓ taint | ✓ | ✓ | ✓ | ✓ |
| Argument injection (no shell) | ✓ | – | – | – | – |
| Path traversal | ✓ taint | ✓ | ✓ | ✓ | ✓ |
| Unsafe deserialization | ✓ | ✓ | ✓ | ✓ | – |
| Dynamic code execution | ✓ | ✓ | ✓ | ✓ | – |
| SSRF | ✓ taint | ✓ | ✓ | ✓ | ✓ |
| Cross-site scripting | ✓ (template/markup sinks) | ✓ (DOM sinks, React, Vue, Svelte, Angular) | ✓ | ✓ | ✓ |
| Open redirect | – | ✓ | ✓ | ✓ | ✓ |
| Weak cryptography / hashing | ✓ | ✓ | ✓ | ✓ | ✓ |
| Weak randomness for secrets | ✓ | ✓ | ✓ | ✓ | ✓ |
| TLS verification disabled | ✓ | ✓ | ✓ | ✓ | ✓ |
| Hard-coded credentials | ✓ | ✓ | ✓ | ✓ | ✓ |
| JWT misuse | ✓ | ✓ | – | – | ✓ |
| Insecure cookies set in code | – | ✓ | ✓ | ✓ | ✓ |
| Permissive CORS in code | – | ✓ | ✓ | ✓ | ✓ |
| Unsafe file upload | ✓ | ✓ | ✓ | – | – |
| Insecure temp files | ✓ | ✓ | ✓ | ✓ | ✓ |
| Error detail leaks | ✓ | ✓ | ✓ | ✓ | ✓ |
| Weak authentication constructs | ✓ | ✓ | ✓ | ✓ | ✓ |
| Missing authorization (heuristic, low confidence) | ✓ | ✓ (Express) | – | – | – |
| Debug / development configuration | ✓ | – | ✓ (display_errors) | – | – |

## Dependency ecosystems

npm (package.json, package-lock v1–v3, yarn.lock v1 and Berry, pnpm-lock v5/v6/v9), PyPI (requirements, pyproject
PEP 621/Poetry/PDM, poetry.lock, Pipfile.lock, uv.lock, pdm.lock), Packagist (composer.json/lock), Maven (pom.xml,
Gradle scripts, gradle.lockfile), Go (go.mod), crates.io (Cargo.toml/lock), RubyGems (Gemfile.lock), NuGet (csproj,
packages.config, packages.lock.json, Directory.Packages.props). Version ordering follows each ecosystem's rules
(SemVer, PEP 440, Maven ComparableVersion, Gem::Version, Composer, NuGet).

How a dependency finding is classified:

| Evidence | Status | Confidence |
|---|---|---|
| exact version resolved in a lockfile, inside the advisory range | CONFIRMED | HIGH |
| exact pin in a manifest, inside the range, no lockfile | POTENTIAL | MEDIUM |
| only a declared range that may admit affected versions | UNVERIFIED_ADVISORY | LOW |
| advisory range cannot be evaluated (Git-commit ranges, unparseable versions) | UNVERIFIED_ADVISORY | LOW |
| version provably outside every affected range | no finding (counted in a note) | – |

A dependency finding never states that the vulnerable code is reachable.

## Not covered

* Inter-procedural or cross-file data flow; framework-specific sanitizers beyond the listed ones; template
  languages (Jinja, Blade, JSP); Ruby, C#, Kotlin, Rust, C/C++ source code.
* Business-logic flaws, real authorization bugs (IDOR), race conditions, stored XSS confirmation: these need
  dynamic testing and context. The authorization rules are heuristics that say "no check detected here".
* Authenticated crawling, form submission, fuzzing, injection probing: the live scanner makes a bounded set of
  read-only requests and does not crawl.
* Full TLS cipher-suite enumeration, SSLv2/SSLv3 probing, OCSP stapling details.
* Operating-system package CVE matching (distribution backports make upstream version comparison unreliable; the
  host audit reports what the package manager itself says is pending).
* Container image contents, SBOM import, binary analysis, cloud account posture, Helm templates, Terraform
  modules/variables evaluation, Ansible, CloudFormation.
* Malware or backdoor detection in dependencies; licence compliance.
