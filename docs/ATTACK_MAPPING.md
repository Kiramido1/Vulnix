# Attack mapping and impact classification

Implementation: `src/vulnix/attack/catalog.py` (reference data) and `classifier.py` (engine). It runs for every
finding inside the orchestrator, before risk scoring. Tests: `tests/unit/test_attack_and_risk.py`.

## What every finding gets (`Finding.attack`)

| Field | Content |
|---|---|
| `finding_class` | what kind of statement the finding makes (below) |
| `vulnerability_type`, `attack_type` | e.g. "SQL Injection" / "Database Injection" |
| `owasp`, `owasp_api` | OWASP Top 10 2021; OWASP API Security Top 10 2023 (backend code and CORS only) |
| `capec`, `mitre_attack` | related attack patterns and adversary techniques |
| `attack_scenario` | conditional, evidence-anchored explanation naming the affected location |
| `prerequisites` | what an attacker would need |
| `potential_impact`, `cia`, `cia_basis` | impact list; confidentiality / integrity / availability rating and where it came from |
| `business_impact` | plain-language consequence derived from the CIA rating |
| `exploit_available`, `known_exploited` | intelligence flags, never conclusions about this target |
| `mapping_basis`, `unmapped` | how each mapping was derived, and which frameworks have no verified mapping |

`Finding.source_provenance` lists every source that contributed (scanner, OSV, GitHub advisories, NVD, CVE.org
with CNA, EPSS, KEV, Exploit-DB) with what it contributed and a reference link.

## Finding classes

| Class | Assigned when |
|---|---|
| Confirmed vulnerability | directly established: lockfile-resolved version inside an advisory's affected range, or a vulnerable version reported by the running service |
| Potential vulnerability | static/heuristic match, or a manifest pin not backed by a lockfile |
| Configuration weakness | an observed setting in headers, cookies, CORS, TLS, server, infrastructure or host configuration |
| Informational observation | severity INFO |
| Intelligence-only indicator | an advisory exists but it could not be established that this version is affected |

Class is independent of severity and of the exploit/KEV flags. A public proof of concept never changes a
finding's class or severity.

## Rules the engine follows

1. **Mappings come from the catalog only.** No entry → the framework is listed under `unmapped` ("no verified
   mapping"). Nothing is forced into ATT&CK or CAPEC. ATT&CK describes adversary behaviour, so most client-side
   weaknesses (for example cross-site scripting) deliberately have no technique.
2. **OWASP Top 10** categories are taken from the CWE lists OWASP published with the 2021 edition. Dependency
   findings always carry A06 (Vulnerable and Outdated Components) plus the category of the underlying CWE.
3. **CIA impact and prerequisites prefer published data.** When the CVE has a CVSS vector, the rating and the
   prerequisites (attack vector, complexity, privileges, user interaction) are read from it and the source is
   named. Otherwise the typical values for the weakness are used and labelled "typical … not measured for this
   target". With neither, the rating is UNKNOWN and the report says the impact could not be determined.
4. **`T1190 Exploit Public-Facing Application`** is offered only for server-side weaknesses, and for a
   dependency CVE it is withdrawn when the published vector says the attack is not network-based.
5. **Scenarios are conditional.** They say "if attacker-controlled input reaches …", name the file and line, and
   for static matches add that exploitability has not been demonstrated. For a vulnerable dependency the scenario
   says that whether the application calls the vulnerable code was not analysed.
6. **KEV and exploit references are worded as intelligence**: "confirms attacker interest, not that this target is
   vulnerable"; "does not establish that it works against this target".

## Catalog coverage

About 60 CWE entries plus aliases, covering: SQL / command / code / argument injection, XSS, path traversal,
deserialization, SSRF, XXE, CSRF, open redirect, authentication and authorization weaknesses, hard-coded
credentials and keys, cleartext storage and transmission, certificate validation, weak cryptography, hashing and
randomness, signature verification, file upload, information exposure, directory listing, exposed files, cookie
attributes, CORS, clickjacking, missing protection mechanisms, privilege and permission problems, insecure temp
files, debug code, brute force, session fixation, dependency confusion, missing integrity checks, untrusted
code inclusion, unmaintained components, resource exhaustion, ReDoS, prototype pollution, memory safety and
log/header injection. Rule-specific refinements exist for SSH, Docker/Kubernetes privilege, exposed `.git` and
`.env`, public storage buckets, DOM XSS and secrets.

Confidence in the reference data: OWASP mappings follow the official lists; CAPEC and ATT&CK entries were limited
to well-established relationships and recorded from the maintainers' knowledge rather than imported from the
MITRE data files, so an entry may lag upstream changes. `test_catalog_references_only_defined_ids` guarantees
internal consistency (every referenced id is defined, one OWASP category per CWE), not external correctness.
