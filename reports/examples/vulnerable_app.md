# Vulnix Security Assessment Report

- **Target:** /home/user/projects/shop
- **Run:** 2
- **Generated from scan finished:** 2026-11-30T19:39:07Z
- **Tool:** vulnix 0.1.0

## Executive Summary

The scan reported 131 findings; the highest severity is CRITICAL. 48 of them are based on direct observation; the other 83 are pattern or advisory matches that should be verified manually. 2 findings reference a CVE with public exploit code, which does not by itself show that this target is exploitable.

| Severity | Findings |
| --- | --- |
| CRITICAL | 13 |
| HIGH | 42 |
| MEDIUM | 48 |
| LOW | 22 |
| INFO | 6 |
| Total | 131 |

| Finding class | Findings |
| --- | --- |
| Confirmed vulnerabilities | 27 |
| Potential vulnerabilities | 56 |
| Configuration weaknesses | 34 |
| Informational findings | 6 |
| Intelligence-only indicators | 8 |

| Status | Findings |
| --- | --- |
| Confirmed | 48 |
| Potential | 75 |
| Unverified advisory | 8 |
| Runtime exposure confirmed | 0 |
| Not affected | 0 |

| Indicator | Count |
| --- | --- |
| Findings referencing a known-exploited vulnerability (CISA KEV) | 0 |
| Findings referencing a CVE with public exploit code | 2 |
| Modules completed | 6 |
| Modules failed | 0 |
| Modules skipped | 0 |

**Findings by class**

- **Confirmed vulnerabilities (27):** SEC-00001, SEC-00002, SEC-00003, SEC-00004, SEC-00005, SEC-00006, SEC-00008, SEC-00009, SEC-00018, SEC-00019, SEC-00024, SEC-00026, SEC-00027, SEC-00028, SEC-00034, SEC-00037, SEC-00038, SEC-00039, SEC-00040, SEC-00041, SEC-00042, SEC-00043, SEC-00044, SEC-00079, SEC-00092, SEC-00105, SEC-00107
- **Potential vulnerabilities (56):** SEC-00007, SEC-00010, SEC-00017, SEC-00020, SEC-00021, SEC-00022, SEC-00023, SEC-00025, SEC-00029, SEC-00030, SEC-00031, SEC-00032, SEC-00033, SEC-00035, SEC-00036, SEC-00049, SEC-00050, SEC-00051, SEC-00052, SEC-00053, SEC-00054, SEC-00055, SEC-00056, SEC-00057, SEC-00058, SEC-00059, SEC-00060, SEC-00061, SEC-00062, SEC-00063, SEC-00064, SEC-00065, SEC-00073, SEC-00074, SEC-00075, SEC-00076, SEC-00077, SEC-00078, SEC-00080, SEC-00081, SEC-00082, SEC-00083, SEC-00084, SEC-00085, SEC-00091, SEC-00093, SEC-00094, SEC-00096, SEC-00104, SEC-00119, SEC-00120, SEC-00121, SEC-00122, SEC-00123, SEC-00124, SEC-00125
- **Configuration weaknesses (34):** SEC-00011, SEC-00012, SEC-00013, SEC-00014, SEC-00015, SEC-00016, SEC-00045, SEC-00046, SEC-00047, SEC-00048, SEC-00066, SEC-00067, SEC-00068, SEC-00069, SEC-00070, SEC-00071, SEC-00072, SEC-00086, SEC-00087, SEC-00088, SEC-00089, SEC-00090, SEC-00097, SEC-00098, SEC-00099, SEC-00100, SEC-00101, SEC-00102, SEC-00103, SEC-00111, SEC-00112, SEC-00113, SEC-00114, SEC-00115
- **Informational findings (6):** SEC-00126, SEC-00127, SEC-00128, SEC-00129, SEC-00130, SEC-00131
- **Intelligence-only indicators (8):** SEC-00095, SEC-00106, SEC-00108, SEC-00109, SEC-00110, SEC-00116, SEC-00117, SEC-00118

**Top risks by custom risk score**

| Finding | Title | Severity | Priority | Risk score |
| --- | --- | --- | --- | --- |
| SEC-00001 | next 12.0.0: Authorization Bypass in Next.js Middleware (CVE-2025-29927) | CRITICAL | P2 | 79.2 |
| SEC-00002 | minimist 0.0.8: Prototype Pollution in minimist (CVE-2021-44906) | CRITICAL | P2 | 62.2 |
| SEC-00003 | lodash 4.17.15: lodash vulnerable to Code Injection via \`\_.template\` imports key names (CVE-2026-4800) | CRITICAL | P2 | 61.7 |
| SEC-00004 | next 12.0.0: Unexpected server crash in Next.js. (CVE-2021-43803) | HIGH | P2 | 61.2 |
| SEC-00005 | next 12.0.0: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used (GHSA-2464-fhr4-w9xw) | CRITICAL | P3 | 59.0 |

**Known exploited vulnerabilities (CISA KEV)**

None: no finding references a vulnerability listed in the CISA KEV catalogue.

**Findings with public exploit references**

- SEC-00001 next 12.0.0: Authorization Bypass in Next.js Middleware (CVE-2025-29927) (CRITICAL, risk score 79.2)
- SEC-00010 django 3.2.0: Django vulnerable to SQL injection via \_connector keyword argument in QuerySet and Q objects. (CVE-2025-64459) (CRITICAL, risk score 49.6)

Exploit availability does not prove that the target is exploitable: it only means public exploit code exists for the referenced CVE. Vulnix never downloads, runs or executes exploit code.

**Most affected components**

| Package / file / asset | Kind | Component | Findings | Finding ids |
| --- | --- | --- | --- | --- |
| django | Package | Dependency | 38 | SEC-00007, SEC-00010, SEC-00017, SEC-00020, SEC-00023, SEC-00025, SEC-00035, SEC-00036, SEC-00049, SEC-00050, SEC-00052, SEC-00053, SEC-00054, SEC-00055, SEC-00056, SEC-00057, SEC-00058, SEC-00059, SEC-00061, SEC-00062, SEC-00073, SEC-00074, SEC-00075, SEC-00076, SEC-00077, SEC-00078, SEC-00080, SEC-00082, SEC-00083, SEC-00084, SEC-00085, SEC-00091, SEC-00093, SEC-00096, SEC-00120, SEC-00121, SEC-00122, SEC-00123 |
| next | Package | Dependency | 19 | SEC-00001, SEC-00004, SEC-00005, SEC-00006, SEC-00008, SEC-00018, SEC-00026, SEC-00027, SEC-00028, SEC-00034, SEC-00037, SEC-00038, SEC-00039, SEC-00040, SEC-00041, SEC-00042, SEC-00079, SEC-00092, SEC-00105 |
| infra/k8s/deployment.yaml | File | Infrastructure | 10 | SEC-00013, SEC-00047, SEC-00069, SEC-00088, SEC-00089, SEC-00100, SEC-00111, SEC-00112, SEC-00113, SEC-00131 |
| infra/docker-compose.yml | File | Infrastructure | 9 | SEC-00011, SEC-00012, SEC-00045, SEC-00066, SEC-00067, SEC-00097, SEC-00127, SEC-00128, SEC-00129 |
| infra/nginx/nginx.conf | File | Server | 8 | SEC-00016, SEC-00070, SEC-00071, SEC-00072, SEC-00102, SEC-00103, SEC-00114, SEC-00115 |

**Recommended remediation priorities**

1. Upgrade next to 12.3.5 or later. (highest risk score addressed: 79.2; fixes SEC-00001)
2. Upgrade minimist to 0.2.4 or later. (highest risk score addressed: 62.2; fixes SEC-00002)
3. Upgrade lodash to 4.18.0 or later. (highest risk score addressed: 61.7; fixes SEC-00003)
4. Upgrade next to 12.0.5 or later. (highest risk score addressed: 61.2; fixes SEC-00004)
5. Upgrade next to 15.5.24 or later. (highest risk score addressed: 59.0; fixes SEC-00006)

## Assessment Scope

- **Target:** /home/user/projects/shop
- **Command:** all
- **Scan status:** completed
- **Modules requested:** discovery, dependencies, code, secrets, infra, server-config
- **Modules completed:** discovery, dependencies, code, secrets, infra, server-config

**Not assessed**

Every requested module completed.

**Notes and limitations**

- NVD details fetched for 5 of 55 uncached CVEs (rate limit; set NVD\_API\_KEY for a higher limit). CVSS for the rest comes from the advisory; run \`vulnix intel update --source nvd\` to complete.
- 5 advisories were evaluated and do not affect the resolved versions (patched / outside the affected range); they are not listed as findings.
- 5 dependencies are declared with a version range only. A declaration is not proof of what is installed or deployed; add a lockfile for exact matching.

## Scan Configuration

| Setting | Value |
| --- | --- |
| Profile | standard |
| Concurrency | 8 |
| Excluded paths | .git, node\_modules, .venv, venv, \_\_pycache\_\_, dist, build, .next, .nuxt, vendor, target, .tox, .mypy\_cache, .pytest\_cache, .ruff\_cache, coverage, .idea, .vscode |
| Network disabled (--no-network) | no |
| Private targets allowed | no |
| Active checks allowed | no |
| Allowed hosts | none |
| Minimum severity | INFO |
| Started (UTC) | 2026-11-30T19:38:28Z |
| Finished (UTC) | 2026-11-30T19:39:07Z |
| Duration | 39.3 s |
| Vulnix version | 0.1.0 |

## Technology Inventory

| Technology | Category | Version | Confidence | Root | Evidence |
| --- | --- | --- | --- | --- | --- |
| Django | backend | 3.2.0 (from requirements.txt) | HIGH | backend | manifest: dependency 'django' pinned to 3.2.0 (backend/requirements.txt) |
| Flask | backend | 0.12.2 (from requirements.txt) | HIGH | backend | manifest: dependency 'flask' pinned to 0.12.2 (backend/requirements.txt); code: imports flask (backend/app.py) |
| Next.js | frontend | 12.0.0 (from package-lock.json) | HIGH | frontend | manifest: dependency 'next', declared constraint ^12.0.0 (not a resolved version) (frontend/package.json); lockfile: 'next' resolved to 12.0.0 (frontend/package-lock.json) |
| React | frontend | 17.0.2 (from package-lock.json) | HIGH | frontend | manifest: dependency 'react', declared constraint ^17.0.2 (not a resolved version) (frontend/package.json); lockfile: 'react' resolved to 17.0.2 (frontend/package-lock.json); code: imports 'react' (frontend/src/Comment.jsx) |
| Docker | infrastructure | unknown (not evidenced) | HIGH | infra | config: Dockerfile with base image python:3.6 (image tag only) (infra/Dockerfile) |
| Docker Compose | infrastructure | unknown (not evidenced) | HIGH | infra | config: docker-compose.yml defines services (infra/docker-compose.yml) |
| Kubernetes | infrastructure | unknown (not evidenced) | HIGH | infra | config: manifest kind Deployment (infra/k8s/deployment.yaml) |
| Terraform | infrastructure | unknown (not evidenced) | HIGH | infra | config: main.tf contains Terraform blocks (infra/terraform/main.tf) |
| JavaScript | language | unknown (not evidenced) | HIGH | frontend | manifest: package.json present (frontend/package.json); code: 1 .jsx file |
| Node.js | language | unknown (not evidenced) | HIGH | frontend | manifest: package.json present (frontend/package.json) |
| Python | language | unknown (not evidenced) | HIGH | backend | manifest: requirements.txt present (backend/requirements.txt); code: 2 .py files |
| TypeScript | language | 4.5.2 (from package-lock.json) | HIGH | frontend | manifest: dependency 'typescript', declared constraint ^4.5.0 (not a resolved version) (frontend/package.json); lockfile: 'typescript' resolved to 4.5.2 (frontend/package-lock.json) |
| NGINX | server | unknown (not evidenced) | HIGH | . | config: NGINX main configuration file (infra/nginx/nginx.conf) |
| NGINX | server | unknown (not evidenced) | HIGH | infra | config: nginx.conf contains nginx blocks (infra/nginx/nginx.conf) |

## Frontend Findings

### SEC-00094 · HTML output built from unescaped dynamic data

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** sast

**Overview**

- **Finding ID:** SEC-00094
- **Title:** HTML output built from unescaped dynamic data
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** DOM-based Cross-Site Scripting
- **Affected asset:** frontend/src/Comment.jsx
- **Affected component:** Frontend
- **Location:** frontend/src/Comment.jsx:4
- **Rule:** SAST-JS-XSS (scanner category SOURCE\_CODE; module code)

**Description**

Dynamic data is written into HTML without the framework's escaping. React dangerouslySetInnerHTML renders a non-literal value as HTML.

**Classification and identifiers**

- **CWE:** [CWE-79](<https://cwe.mitre.org/data/definitions/79.html>)
- **OWASP Top 10:** A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** [CAPEC-588: DOM-Based XSS](<https://capec.mitre.org/data/definitions/588.html>), [CAPEC-63: Cross-Site Scripting (XSS)](<https://capec.mitre.org/data/definitions/63.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-79 (Cross-Site Scripting (XSS))
  - rule SAST-JS-XSS
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** If untrusted data reaches the HTML sink at frontend/src/Comment.jsx:4 without encoding, script supplied by an attacker could run in the browser of a user who views the page. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** Cross-Site Scripting
- **Prerequisites:**
  - A victim must load the affected page or follow a crafted link
  - The injected data must reach the sink unencoded
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: LOW; Availability: NONE
  - Note: Basis: typical impact of Cross-Site Scripting (XSS); not measured for this target
- **Potential impact:**
  - Script execution in a victim's browser session
  - Theft of session data readable by script
  - Actions performed as the victim
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data, limited unauthorized modification (rating basis: typical impact of Cross-Site Scripting (XSS); not measured for this target).
- **Impact stated by the scanner:** If attacker-controlled data reaches this output, script may run in the victim's browser.

**Technical evidence**

1. **CODE**: React dangerouslySetInnerHTML renders a non-literal value as HTML. (at frontend/src/Comment.jsx:4)

```text
return <div dangerouslySetInnerHTML={{ __html: html }} />;
```

Sensitive values in this evidence were redacted by the scanner.

**Remediation**

Use auto-escaping templates / textContent; sanitize HTML with a vetted sanitizer when needed.

**Risk**

- **Risk score:** 23.1 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://cheatsheetseries.owasp.org/cheatsheets/Cross\_Site\_Scripting\_Prevention\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>)
- [https://cwe.mitre.org/data/definitions/79.html](<https://cwe.mitre.org/data/definitions/79.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:code | detection and evidence | SAST-JS-XSS |

### SEC-00104 · HTML output built from unescaped dynamic data

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** sast

**Overview**

- **Finding ID:** SEC-00104
- **Title:** HTML output built from unescaped dynamic data
- **Severity:** MEDIUM
- **Confidence:** LOW
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** DOM-based Cross-Site Scripting
- **Affected asset:** frontend/src/Comment.jsx
- **Affected component:** Frontend
- **Location:** frontend/src/Comment.jsx:8
- **Rule:** SAST-JS-XSS (scanner category SOURCE\_CODE; module code)

**Description**

Dynamic data is written into HTML without the framework's escaping. A non-literal value is assigned to innerHTML/outerHTML.

**Classification and identifiers**

- **CWE:** [CWE-79](<https://cwe.mitre.org/data/definitions/79.html>)
- **OWASP Top 10:** A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** [CAPEC-588: DOM-Based XSS](<https://capec.mitre.org/data/definitions/588.html>), [CAPEC-63: Cross-Site Scripting (XSS)](<https://capec.mitre.org/data/definitions/63.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-79 (Cross-Site Scripting (XSS))
  - rule SAST-JS-XSS
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** If untrusted data reaches the HTML sink at frontend/src/Comment.jsx:8 without encoding, script supplied by an attacker could run in the browser of a user who views the page. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** Cross-Site Scripting
- **Prerequisites:**
  - A victim must load the affected page or follow a crafted link
  - The injected data must reach the sink unencoded
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: LOW; Availability: NONE
  - Note: Basis: typical impact of Cross-Site Scripting (XSS); not measured for this target
- **Potential impact:**
  - Script execution in a victim's browser session
  - Theft of session data readable by script
  - Actions performed as the victim
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data, limited unauthorized modification (rating basis: typical impact of Cross-Site Scripting (XSS); not measured for this target).
- **Impact stated by the scanner:** If attacker-controlled data reaches this output, script may run in the victim's browser.

**Technical evidence**

1. **CODE**: A non-literal value is assigned to innerHTML/outerHTML. (at frontend/src/Comment.jsx:8)

```text
document.getElementById("banner").innerHTML = message;
```

Sensitive values in this evidence were redacted by the scanner.

**Remediation**

Use auto-escaping templates / textContent; sanitize HTML with a vetted sanitizer when needed.

**Risk**

- **Risk score:** 17.7 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.55 evidence: confidence LOW, status POTENTIAL

**References**

- [https://cheatsheetseries.owasp.org/cheatsheets/Cross\_Site\_Scripting\_Prevention\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>)
- [https://cwe.mitre.org/data/definitions/79.html](<https://cwe.mitre.org/data/definitions/79.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:code | detection and evidence | SAST-JS-XSS |

## Backend Findings

### SEC-00029 · Operating system command built from dynamic data

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** sast

**Overview**

- **Finding ID:** SEC-00029
- **Title:** Operating system command built from dynamic data
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** OS Command Injection
- **Affected asset:** backend/app.py
- **Affected component:** Backend
- **Location:** backend/app.py:25
- **Rule:** SAST-PY-CMDI (scanner category SOURCE\_CODE; module code)

**Description**

A shell command or process argument list is built from non-constant data. Request data reaches a command run through the shell. Source: request.args (line 24).

**Classification and identifiers**

- **CWE:** [CWE-78](<https://cwe.mitre.org/data/definitions/78.html>)
- **OWASP Top 10:** A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>), [T1059: Command and Scripting Interpreter](<https://attack.mitre.org/techniques/T1059/>)
- **CAPEC:** [CAPEC-88: OS Command Injection](<https://capec.mitre.org/data/definitions/88.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-78 (OS Command Injection)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** If attacker-controlled input reaches the command executed at backend/app.py:25, additional operating-system commands could run with the privileges of the application process. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** OS Command Injection
- **Prerequisites:** The affected code must be reachable with attacker-controlled input
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of OS Command Injection; not measured for this target
- **Potential impact:**
  - Execution of arbitrary operating-system commands
  - Full compromise of the application host account
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of OS Command Injection; not measured for this target).
- **Impact stated by the scanner:** If attacker-controlled data reaches the command, arbitrary commands may run on the server.

**Technical evidence**

1. **CODE**: Request data reaches a command run through the shell. Source: request.args (line 24). (at backend/app.py:25)

```text
return subprocess.check_output("ping -c 1 " + host, shell=True)
```

| Data field | Value |
| --- | --- |
| flow | \["host"\] |
| sink | {"call": "subprocess.check\_output", "line": 25} |
| source | {"expr": "request.args", "line": 24} |

**Remediation**

Avoid the shell; pass a fixed argument list and validate or quote every dynamic argument.

**Risk**

- **Risk score:** 39.9 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.85 evidence: confidence HIGH, status POTENTIAL

**References**

- [https://cheatsheetseries.owasp.org/cheatsheets/OS\_Command\_Injection\_Defense\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html>)
- [https://cwe.mitre.org/data/definitions/78.html](<https://cwe.mitre.org/data/definitions/78.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:code | detection and evidence | SAST-PY-CMDI |

### SEC-00030 · Unsafe deserialization API

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** sast

**Overview**

- **Finding ID:** SEC-00030
- **Title:** Unsafe deserialization API
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Insecure Deserialization
- **Affected asset:** backend/app.py
- **Affected component:** Backend
- **Location:** backend/app.py:30
- **Rule:** SAST-PY-DESERIALIZATION (scanner category SOURCE\_CODE; module code)

**Description**

A deserializer that can instantiate arbitrary objects is used. Request data is deserialized with pickle.loads. Source: request.data (line 30).

**Classification and identifiers**

- **CWE:** [CWE-502](<https://cwe.mitre.org/data/definitions/502.html>)
- **OWASP Top 10:** A08:2021 Software and Data Integrity Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-586: Object Injection](<https://capec.mitre.org/data/definitions/586.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-502 (Insecure Deserialization)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** If attacker-controlled bytes reach the deserializer at backend/app.py:30, crafted objects could be instantiated; with a suitable gadget this can lead to code execution. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** Deserialization of Untrusted Data
- **Prerequisites:**
  - The affected code must be reachable with attacker-controlled input
  - Impact depends on the classes available to the deserializer
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Insecure Deserialization; not measured for this target
- **Potential impact:**
  - Remote code execution where a usable gadget chain exists
  - Tampering with application objects
  - Denial of service
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Insecure Deserialization; not measured for this target).
- **Impact stated by the scanner:** Deserializing untrusted data with this API may lead to code execution.

**Technical evidence**

1. **CODE**: Request data is deserialized with pickle.loads. Source: request.data (line 30). (at backend/app.py:30)

```text
return str(pickle.loads(request.data))
```

| Data field | Value |
| --- | --- |
| flow | \[\] |
| sink | {"call": "pickle.loads", "line": 30} |
| source | {"expr": "request.data", "line": 30} |

**Remediation**

Use a data-only format (JSON) or a safe loader; never deserialize untrusted input with this API.

**Risk**

- **Risk score:** 39.9 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.85 evidence: confidence HIGH, status POTENTIAL

**References**

- [https://cheatsheetseries.owasp.org/cheatsheets/Deserialization\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html>)
- [https://cwe.mitre.org/data/definitions/502.html](<https://cwe.mitre.org/data/definitions/502.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:code | detection and evidence | SAST-PY-DESERIALIZATION |

### SEC-00031 · Unsafe deserialization API

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** sast

**Overview**

- **Finding ID:** SEC-00031
- **Title:** Unsafe deserialization API
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Insecure Deserialization
- **Affected asset:** backend/app.py
- **Affected component:** Backend
- **Location:** backend/app.py:35
- **Rule:** SAST-PY-DESERIALIZATION (scanner category SOURCE\_CODE; module code)

**Description**

A deserializer that can instantiate arbitrary objects is used. Request data is deserialized with yaml.load. Source: request.data (line 35).

**Classification and identifiers**

- **CWE:** [CWE-502](<https://cwe.mitre.org/data/definitions/502.html>)
- **OWASP Top 10:** A08:2021 Software and Data Integrity Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-586: Object Injection](<https://capec.mitre.org/data/definitions/586.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-502 (Insecure Deserialization)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** If attacker-controlled bytes reach the deserializer at backend/app.py:35, crafted objects could be instantiated; with a suitable gadget this can lead to code execution. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** Deserialization of Untrusted Data
- **Prerequisites:**
  - The affected code must be reachable with attacker-controlled input
  - Impact depends on the classes available to the deserializer
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Insecure Deserialization; not measured for this target
- **Potential impact:**
  - Remote code execution where a usable gadget chain exists
  - Tampering with application objects
  - Denial of service
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Insecure Deserialization; not measured for this target).
- **Impact stated by the scanner:** Deserializing untrusted data with this API may lead to code execution.

**Technical evidence**

1. **CODE**: Request data is deserialized with yaml.load. Source: request.data (line 35). (at backend/app.py:35)

```text
return str(yaml.load(request.data))
```

| Data field | Value |
| --- | --- |
| flow | \[\] |
| sink | {"call": "yaml.load", "line": 35} |
| source | {"expr": "request.data", "line": 35} |

**Remediation**

Use a data-only format (JSON) or a safe loader; never deserialize untrusted input with this API.

**Risk**

- **Risk score:** 39.9 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.85 evidence: confidence HIGH, status POTENTIAL

**References**

- [https://cheatsheetseries.owasp.org/cheatsheets/Deserialization\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html>)
- [https://cwe.mitre.org/data/definitions/502.html](<https://cwe.mitre.org/data/definitions/502.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:code | detection and evidence | SAST-PY-DESERIALIZATION |

### SEC-00032 · SQL statement built from dynamic data

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** sast

**Overview**

- **Finding ID:** SEC-00032
- **Title:** SQL statement built from dynamic data
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** SQL Injection
- **Affected asset:** backend/app.py
- **Affected component:** Backend
- **Location:** backend/app.py:18
- **Rule:** SAST-PY-SQLI (scanner category SOURCE\_CODE; module code)

**Description**

A SQL statement is assembled with string formatting or concatenation instead of bound parameters. Request data reaches the SQL text without bound parameters. Source: request.args (line 15).

**Classification and identifiers**

- **CWE:** [CWE-89](<https://cwe.mitre.org/data/definitions/89.html>)
- **OWASP Top 10:** A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-66: SQL Injection](<https://capec.mitre.org/data/definitions/66.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-89 (SQL Injection)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** If attacker-controlled input reaches the query built at backend/app.py:18, it could change the SQL statement that the database executes. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** Database Injection
- **Prerequisites:**
  - The affected code must be reachable with attacker-controlled input
  - The database account's privileges bound what the injected statement can do
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: LOW
  - Note: Basis: typical impact of SQL Injection; not measured for this target
- **Potential impact:**
  - Unauthorized reading of database contents
  - Authentication bypass where the query guards a login
  - Modification or deletion of data
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, reduced service availability (rating basis: typical impact of SQL Injection; not measured for this target).
- **Impact stated by the scanner:** If attacker-controlled data reaches the statement, it can change the query (read or modify data).

**Technical evidence**

1. **CODE**: Request data reaches the SQL text without bound parameters. Source: request.args (line 15). (at backend/app.py:18)

```text
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
```

| Data field | Value |
| --- | --- |
| flow | \["name"\] |
| sink | {"call": "cur.execute", "line": 18} |
| source | {"expr": "request.args", "line": 15} |

**Remediation**

Use parameterized queries / prepared statements and pass values as bound parameters.

**Risk**

- **Risk score:** 39.9 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.85 evidence: confidence HIGH, status POTENTIAL

**References**

- [https://cheatsheetseries.owasp.org/cheatsheets/SQL\_Injection\_Prevention\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html>)
- [https://cwe.mitre.org/data/definitions/89.html](<https://cwe.mitre.org/data/definitions/89.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:code | detection and evidence | SAST-PY-SQLI |

### SEC-00064 · Hardcoded credential

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** sast, also-detected-by:SECRET-GENERIC-PASSWORD

**Overview**

- **Finding ID:** SEC-00064
- **Title:** Hardcoded credential
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Hard-coded Credentials
- **Affected asset:** backend/app.py
- **Affected component:** Backend
- **Location:** backend/app.py:10
- **Rule:** SAST-PY-HARDCODED-CREDENTIAL (scanner category SOURCE\_CODE; module code)

**Description**

A credential-like name is assigned a string literal in source code (value redacted). 'DB\_PASSWORD' is assigned a string literal.

**Classification and identifiers**

- **CWE:** [CWE-798](<https://cwe.mitre.org/data/definitions/798.html>)
- **OWASP Top 10:** A07:2021 Identification and Authentication Failures
- **OWASP API Security Top 10:** API2:2023 Broken Authentication
- **MITRE ATT&amp;CK:** [T1552.001: Unsecured Credentials: Credentials In Files](<https://attack.mitre.org/techniques/T1552/001/>), [T1078: Valid Accounts](<https://attack.mitre.org/techniques/T1078/>)
- **CAPEC:** [CAPEC-191: Read Sensitive Constants Within an Executable](<https://capec.mitre.org/data/definitions/191.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-798 (Hard-coded Credentials)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Anyone who can read backend/app.py:10 (repository access, a leaked build artefact, or history) obtains the credential and could authenticate to the service it protects. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** Credential Abuse
- **Prerequisites:**
  - Read access to the file or its history
  - The credential must still be valid (not verified by vulnix)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: LOW
  - Note: Basis: typical impact of Hard-coded Credentials; not measured for this target
- **Potential impact:**
  - Unauthorized access to the system the credential belongs to
  - Lateral movement using the credential's privileges
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, reduced service availability (rating basis: typical impact of Hard-coded Credentials; not measured for this target).
- **Impact stated by the scanner:** Anyone with access to the code or its history obtains the credential.

**Technical evidence**

1. **CODE**: 'DB\_PASSWORD' is assigned a string literal. (at backend/app.py:10)

```text
DB_PASSWORD = "[REDACTED]"
```

Sensitive values in this evidence were redacted by the scanner.

**Remediation**

Load the secret from the environment or a secret manager and rotate the exposed value.

**Risk**

- **Risk score:** 34.0 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://cheatsheetseries.owasp.org/cheatsheets/Secrets\_Management\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html>)
- [https://cwe.mitre.org/data/definitions/798.html](<https://cwe.mitre.org/data/definitions/798.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:code | detection and evidence | SAST-PY-HARDCODED-CREDENTIAL |

### SEC-00065 · File path derived from request data

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** sast

**Overview**

- **Finding ID:** SEC-00065
- **Title:** File path derived from request data
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Path Traversal
- **Affected asset:** backend/app.py
- **Affected component:** Backend
- **Location:** backend/app.py:40
- **Rule:** SAST-PY-PATH-TRAVERSAL (scanner category SOURCE\_CODE; module code)

**Description**

A filesystem path is derived from request-controlled data without a recognised sanitizer. Request data is used as a filesystem path. Source: request.args (line 40).

**Classification and identifiers**

- **CWE:** [CWE-22](<https://cwe.mitre.org/data/definitions/22.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-126: Path Traversal](<https://capec.mitre.org/data/definitions/126.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-22 (Path Traversal)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** If attacker-controlled input reaches the file path used at backend/app.py:40, sequences such as '../' could address files outside the intended directory. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** Directory Traversal
- **Prerequisites:**
  - The affected code must be reachable with attacker-controlled input
  - File-system permissions of the application account bound the reachable files
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: LOW; Availability: NONE
  - Note: Basis: typical impact of Path Traversal; not measured for this target
- **Potential impact:**
  - Disclosure of files readable by the application
  - Overwrite or deletion of files where the path is written to
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, limited unauthorized modification (rating basis: typical impact of Path Traversal; not measured for this target).
- **Impact stated by the scanner:** Sequences such as ../ may reach files outside the intended directory.

**Technical evidence**

1. **CODE**: Request data is used as a filesystem path. Source: request.args (line 40). (at backend/app.py:40)

```text
with open(os.path.join("/srv/data", request.args["path"])) as fh:
```

| Data field | Value |
| --- | --- |
| flow | \[\] |
| sink | {"call": "open", "line": 40} |
| source | {"expr": "request.args", "line": 40} |

**Remediation**

Resolve the path against a fixed base directory and reject results outside it; use basename/allow-lists for file names.

**Risk**

- **Risk score:** 34.0 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://owasp.org/www-community/attacks/Path\_Traversal](<https://owasp.org/www-community/attacks/Path_Traversal>)
- [https://cwe.mitre.org/data/definitions/22.html](<https://cwe.mitre.org/data/definitions/22.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:code | detection and evidence | SAST-PY-PATH-TRAVERSAL |

### SEC-00081 · Debug mode or permissive host setting enabled in code

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** sast

**Overview**

- **Finding ID:** SEC-00081
- **Title:** Debug mode or permissive host setting enabled in code
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Active Debug Code
- **Affected asset:** backend/app.py
- **Affected component:** Backend
- **Location:** backend/app.py:45
- **Rule:** SAST-PY-DEBUG (scanner category SOURCE\_CODE; module code)

**Description**

A debug feature or permissive setting is enabled in source code. The application is started with debug=True.

**Classification and identifiers**

- **CWE:** [CWE-489](<https://cwe.mitre.org/data/definitions/489.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** API8:2023 Security Misconfiguration
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-489 (Active Debug Code)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Debug functionality enabled at backend/app.py:45 exposes diagnostic detail and, in some frameworks, interactive consoles. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** Abuse of Debug Functionality
- **Prerequisites:** The debug-enabled build must be deployed and reachable
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: LOW; Availability: NONE
  - Note: Basis: typical impact of Active Debug Code; not measured for this target
- **Potential impact:**
  - Disclosure of source, settings and secrets through debug pages
  - Code execution where an interactive debugger is exposed
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, limited unauthorized modification (rating basis: typical impact of Active Debug Code; not measured for this target).
- **Impact stated by the scanner:** If deployed like this, detailed errors or an interactive debugger may be exposed.

**Technical evidence**

1. **CODE**: The application is started with debug=True. (at backend/app.py:45)

```text
app.run(host="0.0.0.0", debug=True)
```

**Remediation**

Drive debug settings from the environment and keep them off in production.

**Risk**

- **Risk score:** 27.2 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.85 evidence: confidence HIGH, status POTENTIAL

**References**

- [https://cwe.mitre.org/data/definitions/489.html](<https://cwe.mitre.org/data/definitions/489.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:code | detection and evidence | SAST-PY-DEBUG |

### SEC-00125 · No authorization check detected in this handler (heuristic)

**Severity: LOW** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** sast

**Overview**

- **Finding ID:** SEC-00125
- **Title:** No authorization check detected in this handler (heuristic)
- **Severity:** LOW
- **Confidence:** LOW
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Missing Authorization
- **Affected asset:** backend/app.py
- **Affected component:** Backend
- **Location:** backend/app.py:14
- **Rule:** SAST-PY-AUTHZ-MISSING (scanner category SOURCE\_CODE; module code)

**Description**

No authorization check detected in this handler: its route or name suggests a privileged operation but no auth decorator, dependency or middleware was recognised. This is a heuristic; authorization may be enforced elsewhere (global middleware, gateway). no authorization check detected in this handler (heuristic)

**Classification and identifiers**

- **CWE:** [CWE-862](<https://cwe.mitre.org/data/definitions/862.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** API5:2023 Broken Function Level Authorization
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-862 (Missing Authorization)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** No authorization check was detected for the function at backend/app.py:14; if none is applied elsewhere, any caller who can reach it could use it. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** Broken Access Control
- **Prerequisites:**
  - The function must be reachable
  - No authorization enforced by middleware not visible to the scanner
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: NONE
  - Note: Basis: typical impact of Missing Authorization; not measured for this target
- **Potential impact:**
  - Access to data or functions belonging to other users
  - Privilege escalation
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour (rating basis: typical impact of Missing Authorization; not measured for this target).
- **Impact stated by the scanner:** If no check exists elsewhere, the operation may be callable without authorization.

**Technical evidence**

1. **CODE**: no authorization check detected in this handler (heuristic) (at backend/app.py:14)

```text
def get_user():
```

**Remediation**

Confirm that authentication and authorization are enforced for this route.

**Risk**

- **Risk score:** 9.4 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.55 evidence: confidence LOW, status POTENTIAL

**References**

- [https://cheatsheetseries.owasp.org/cheatsheets/Authorization\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html>)
- [https://cwe.mitre.org/data/definitions/862.html](<https://cwe.mitre.org/data/definitions/862.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:code | detection and evidence | SAST-PY-AUTHZ-MISSING |

## Dependency Vulnerabilities

### SEC-00001 · next 12.0.0: Authorization Bypass in Next.js Middleware (CVE-2025-29927)

**Severity: CRITICAL** · **Class: Confirmed vulnerability** · **Status: Confirmed**

- **Tags:** PUBLIC\_EXPLOIT\_AVAILABLE

**Overview**

- **Finding ID:** SEC-00001
- **Title:** next 12.0.0: Authorization Bypass in Next.js Middleware (CVE-2025-29927)
- **Severity:** CRITICAL
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Missing Authorization)
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Authorization Bypass in Next.js Middleware. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=12.0.0, &lt;12.3.5.

**Classification and identifiers**

- **CWE:** [CWE-285](<https://cwe.mitre.org/data/definitions/285.html>), [CWE-863](<https://cwe.mitre.org/data/definitions/863.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2025-29927](<https://nvd.nist.gov/vuln/detail/CVE-2025-29927>), [GHSA-f82v-jwr5-mffw](<https://github.com/advisories/GHSA-f82v-jwr5-mffw>)
- **Mapping basis:**
  - CWE-285 (Missing Authorization)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 9.1 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.75266 (75.27% estimated probability of exploitation in the next 30 days); percentile 99.66%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** [EDB-52124: Next.js Middleware 15.2.2 - Authorization Bypass (webapps, multiple, not verified)](<https://www.exploit-db.com/exploits/52124>)
  - Note: 1 public exploit reference. A public exploit reference means exploit code or a write-up exists for the vulnerability. It does not prove that this target is exploitable.
- **Advisory severity:** CRITICAL
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, exploitdb, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2025-29927): Authorization Bypass in Next.js Middleware. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed. Public exploit code is referenced in Exploit-DB; that does not establish that it works against this target.
- **Potential attack type:** Component Exploitation: Broken Access Control
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:**
  - Access to data or functions belonging to other users
  - Privilege escalation
- **Business impact:** If exploited, this could lead to exposure of data the system holds, unauthorized modification of data or behaviour (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** 1 public exploit record(s) exist in Exploit-DB. This raises the likelihood of attack but does not prove this deployment is exploitable. EPSS estimates a 75.3% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=12.0.0, &lt;12.3.5
- **Fixed version(s):** 12.3.5, 13.5.9, 14.2.25, 15.2.3
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-f82v-jwr5-mffw"\] |
| affected\_range | &gt;=12.0.0, &lt;12.3.5 |
| fixed\_versions | \["12.3.5", "13.5.9", "14.2.25", "15.2.3"\] |
| reasons | \["GHSA-f82v-jwr5-mffw: version 12.0.0 is inside the affected range &gt;=12.0.0, &lt;12.3.5"\] |
| sources | \["cve.org", "epss", "exploitdb", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 12.3.5 or later.

**Risk**

- **Risk score:** 79.2 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P2
- **Rationale:**
  - Base 91/100 from CVSS 9.1 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+22.6 exploitation: EPSS 0.753 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-f82v-jwr5-mffw](<https://osv.dev/vulnerability/GHSA-f82v-jwr5-mffw>)
- [https://github.com/advisories/GHSA-f82v-jwr5-mffw](<https://github.com/advisories/GHSA-f82v-jwr5-mffw>)
- [https://nvd.nist.gov/vuln/detail/CVE-2025-29927](<https://nvd.nist.gov/vuln/detail/CVE-2025-29927>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw](<https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw>)
- [https://github.com/vercel/next.js/commit/52a078da3884efe6501613c7834a3d02a91676d2](<https://github.com/vercel/next.js/commit/52a078da3884efe6501613c7834a3d02a91676d2>)
- [https://github.com/vercel/next.js/commit/5fd3ae8f8542677c6294f32d18022731eab6fe48](<https://github.com/vercel/next.js/commit/5fd3ae8f8542677c6294f32d18022731eab6fe48>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-f82v-jwr5-mffw](<https://github.com/advisories/GHSA-f82v-jwr5-mffw>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2025-29927](<https://www.cve.org/CVERecord?id=CVE-2025-29927>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |
| Exploit-DB | public exploit metadata | [https://www.exploit-db.com/exploits/52124](<https://www.exploit-db.com/exploits/52124>) |

### SEC-00002 · minimist 0.0.8: Prototype Pollution in minimist (CVE-2021-44906)

**Severity: CRITICAL** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00002
- **Title:** minimist 0.0.8: Prototype Pollution in minimist (CVE-2021-44906)
- **Severity:** CRITICAL
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Prototype Pollution)
- **Affected asset:** npm:minimist@0.0.8
- **Affected component:** Dependency: minimist@0.0.8 \[npm\]
- **Location:** frontend/package-lock.json:18
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Prototype Pollution in minimist. Version 0.0.8 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &lt;0.2.4.

**Classification and identifiers**

- **CWE:** [CWE-1321](<https://cwe.mitre.org/data/definitions/1321.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-44906](<https://nvd.nist.gov/vuln/detail/CVE-2021-44906>), [GHSA-xvch-5gv4-984h](<https://github.com/advisories/GHSA-xvch-5gv4-984h>)
- **Mapping basis:**
  - CWE-1321 (Prototype Pollution)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 9.8 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.04581 (4.58% estimated probability of exploitation in the next 30 days); percentile 92.41%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** CRITICAL
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** minimist 0.0.8 is affected by a published vulnerability (CVE-2021-44906): Prototype Pollution in minimist. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Object Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:**
  - Tampering with application logic
  - Denial of service
  - Code execution in combination with a suitable gadget
- **Business impact:** If exploited, this could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 4.6% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** minimist
- **Installed version:** 0.0.8
- **Affected version range:** &lt;0.2.4
- **Fixed version(s):** 0.2.4, 1.2.6
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency minimist 0.0.8 (at frontend/package-lock.json:18)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **MANIFEST**: declared dependency minimist 0.0.8 (at frontend/package.json:7)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | false |
| parents | \[\] |

3. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-xvch-5gv4-984h"\] |
| affected\_range | &lt;0.2.4 |
| fixed\_versions | \["0.2.4", "1.2.6"\] |
| reasons | \["GHSA-xvch-5gv4-984h: version 0.0.8 is inside the affected range &lt;0.2.4"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade minimist to 0.2.4 or later.

**Risk**

- **Risk score:** 62.2 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P2
- **Rationale:**
  - Base 98/100 from CVSS 9.8 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+1.4 exploitation: EPSS 0.046 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-xvch-5gv4-984h](<https://osv.dev/vulnerability/GHSA-xvch-5gv4-984h>)
- [https://github.com/advisories/GHSA-xvch-5gv4-984h](<https://github.com/advisories/GHSA-xvch-5gv4-984h>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-44906](<https://nvd.nist.gov/vuln/detail/CVE-2021-44906>)
- [https://github.com/minimistjs/minimist/issues/11](<https://github.com/minimistjs/minimist/issues/11>)
- [https://github.com/substack/minimist/issues/164](<https://github.com/substack/minimist/issues/164>)
- [https://github.com/minimistjs/minimist/pull/24](<https://github.com/minimistjs/minimist/pull/24>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-xvch-5gv4-984h](<https://github.com/advisories/GHSA-xvch-5gv4-984h>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2021-44906](<https://nvd.nist.gov/vuln/detail/CVE-2021-44906>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-44906](<https://www.cve.org/CVERecord?id=CVE-2021-44906>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00003 · lodash 4.17.15: lodash vulnerable to Code Injection via \`\_.template\` imports key names (CVE-2026-4800)

**Severity: CRITICAL** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00003
- **Title:** lodash 4.17.15: lodash vulnerable to Code Injection via \`\_.template\` imports key names (CVE-2026-4800)
- **Severity:** CRITICAL
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Code Injection)
- **Affected asset:** npm:lodash@4.17.15
- **Affected component:** Dependency: lodash@4.17.15 \[npm\]
- **Location:** frontend/package-lock.json:13
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

lodash vulnerable to Code Injection via \`\_.template\` imports key names. Version 4.17.15 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=4.0.0, &lt;4.18.0.

**Classification and identifiers**

- **CWE:** [CWE-94](<https://cwe.mitre.org/data/definitions/94.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>), [T1059: Command and Scripting Interpreter](<https://attack.mitre.org/techniques/T1059/>)
- **CAPEC:** [CAPEC-242: Code Injection](<https://capec.mitre.org/data/definitions/242.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-4800](<https://nvd.nist.gov/vuln/detail/CVE-2026-4800>), [GHSA-r5fr-rjxr-66jc](<https://github.com/advisories/GHSA-r5fr-rjxr-66jc>)
- **Mapping basis:**
  - CWE-94 (Code Injection)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 9.8 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.03063 (3.06% estimated probability of exploitation in the next 30 days); percentile 88.37%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** CRITICAL
- **Assigning CNA:** openjs
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** lodash 4.17.15 is affected by a published vulnerability (CVE-2026-4800): lodash vulnerable to Code Injection via \`\_.template\` imports key names. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Code Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:** Execution of arbitrary code in the application process
- **Business impact:** If exploited, this could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 3.1% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** lodash
- **Installed version:** 4.17.15
- **Affected version range:** &gt;=4.0.0, &lt;4.18.0
- **Fixed version(s):** 4.18.0
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency lodash 4.17.15 (at frontend/package-lock.json:13)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-r5fr-rjxr-66jc"\] |
| affected\_range | &gt;=4.0.0, &lt;4.18.0 |
| fixed\_versions | \["4.18.0"\] |
| reasons | \["GHSA-r5fr-rjxr-66jc: version 4.17.15 is inside the affected range &gt;=4.0.0, &lt;4.18.0"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade lodash to 4.18.0 or later.

**Risk**

- **Risk score:** 61.7 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P2
- **Rationale:**
  - Base 98/100 from CVSS 9.8 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+0.9 exploitation: EPSS 0.031 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-r5fr-rjxr-66jc](<https://osv.dev/vulnerability/GHSA-r5fr-rjxr-66jc>)
- [https://github.com/advisories/GHSA-r5fr-rjxr-66jc](<https://github.com/advisories/GHSA-r5fr-rjxr-66jc>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-4800](<https://nvd.nist.gov/vuln/detail/CVE-2026-4800>)
- [https://github.com/lodash/lodash/security/advisories/GHSA-r5fr-rjxr-66jc](<https://github.com/lodash/lodash/security/advisories/GHSA-r5fr-rjxr-66jc>)
- [https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c](<https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c>)
- [https://cna.openjsf.org/security-advisories.html](<https://cna.openjsf.org/security-advisories.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-r5fr-rjxr-66jc](<https://github.com/advisories/GHSA-r5fr-rjxr-66jc>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2026-4800](<https://nvd.nist.gov/vuln/detail/CVE-2026-4800>) |
| CVE.org (CNA: openjs) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-4800](<https://www.cve.org/CVERecord?id=CVE-2026-4800>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00004 · next 12.0.0: Unexpected server crash in Next.js. (CVE-2021-43803)

**Severity: HIGH** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00004
- **Title:** next 12.0.0: Unexpected server crash in Next.js. (CVE-2021-43803)
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Improper Input Validation)
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Unexpected server crash in Next.js.. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=12.0.0, &lt;12.0.5.

**Classification and identifiers**

- **CWE:** [CWE-20](<https://cwe.mitre.org/data/definitions/20.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-43803](<https://nvd.nist.gov/vuln/detail/CVE-2021-43803>), [GHSA-25mp-g6fv-mqxx](<https://github.com/advisories/GHSA-25mp-g6fv-mqxx>)
- **Mapping basis:**
  - CWE-20 (Improper Input Validation)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: NVD (security-advisories@github.com, CVSS v3.1))
- **EPSS:** 0.47254 (47.25% estimated probability of exploitation in the next 30 days); percentile 99.12%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2021-43803): Unexpected server crash in Next.js. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Malformed Input Abuse
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from NVD (security-advisories@github.com, CVSS v3.1)
- **Potential impact:** Depends on how the unvalidated input is used
- **Business impact:** If exploited, this could lead to loss of service availability (rating basis: CVSS vector from NVD (security-advisories@github.com, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 47.3% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=12.0.0, &lt;12.0.5
- **Fixed version(s):** 11.1.3, 12.0.5
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-25mp-g6fv-mqxx"\] |
| affected\_range | &gt;=12.0.0, &lt;12.0.5 |
| fixed\_versions | \["11.1.3", "12.0.5"\] |
| reasons | \["GHSA-25mp-g6fv-mqxx: version 12.0.0 is inside the affected range &gt;=12.0.0, &lt;12.0.5"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 12.0.5 or later.

**Risk**

- **Risk score:** 61.2 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P2
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (NVD (security-advisories@github.com, CVSS v3.1))
  - \+14.2 exploitation: EPSS 0.473 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-25mp-g6fv-mqxx](<https://osv.dev/vulnerability/GHSA-25mp-g6fv-mqxx>)
- [https://github.com/advisories/GHSA-25mp-g6fv-mqxx](<https://github.com/advisories/GHSA-25mp-g6fv-mqxx>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-43803](<https://nvd.nist.gov/vuln/detail/CVE-2021-43803>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-25mp-g6fv-mqxx](<https://github.com/vercel/next.js/security/advisories/GHSA-25mp-g6fv-mqxx>)
- [https://github.com/vercel/next.js/pull/32080](<https://github.com/vercel/next.js/pull/32080>)
- [https://github.com/vercel/next.js/commit/6d98b4fb4315dec1badecf0e9bdc212a4272b264](<https://github.com/vercel/next.js/commit/6d98b4fb4315dec1badecf0e9bdc212a4272b264>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-25mp-g6fv-mqxx](<https://github.com/advisories/GHSA-25mp-g6fv-mqxx>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2021-43803](<https://nvd.nist.gov/vuln/detail/CVE-2021-43803>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-43803](<https://www.cve.org/CVERecord?id=CVE-2021-43803>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00005 · next 12.0.0: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used (GHSA-2464-fhr4-w9xw)

**Severity: CRITICAL** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00005
- **Title:** next 12.0.0: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used (GHSA-2464-fhr4-w9xw)
- **Severity:** CRITICAL
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=10.0.0, &lt;15.5.28.

**Classification and identifiers**

- **CWE:** [CWE-1395](<https://cwe.mitre.org/data/definitions/1395.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [GHSA-2464-fhr4-w9xw](<https://github.com/advisories/GHSA-2464-fhr4-w9xw>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-1395
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** CRITICAL
- **Intelligence sources:** osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (see advisory): Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:** The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: not recorded
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** Impact depends on whether the vulnerable functionality is reachable in this application.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=10.0.0, &lt;15.5.28
- **Fixed version(s):** 15.5.28, 16.4.1
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-2464-fhr4-w9xw"\] |
| affected\_range | &gt;=10.0.0, &lt;15.5.28 |
| fixed\_versions | \["15.5.28", "16.4.1"\] |
| reasons | \["GHSA-2464-fhr4-w9xw: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;15.5.28"\] |
| sources | \["osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 15.5.28 or later.

**Risk**

- **Risk score:** 59.0 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P3
- **Rationale:**
  - Base 95/100 from scanner severity CRITICAL (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-2464-fhr4-w9xw](<https://osv.dev/vulnerability/GHSA-2464-fhr4-w9xw>)
- [https://github.com/advisories/GHSA-2464-fhr4-w9xw](<https://github.com/advisories/GHSA-2464-fhr4-w9xw>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-2464-fhr4-w9xw](<https://github.com/vercel/next.js/security/advisories/GHSA-2464-fhr4-w9xw>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-96889](<https://nvd.nist.gov/vuln/detail/CVE-2026-96889>)
- [https://github.com/vercel/next.js/commit/5e3b687b5edb868b064bdc058d768a7021e7f6ad](<https://github.com/vercel/next.js/commit/5e3b687b5edb868b064bdc058d768a7021e7f6ad>)
- [https://github.com/vercel/next.js/commit/9571ec899f063df6533351bec390ccb2cc0af6a3](<https://github.com/vercel/next.js/commit/9571ec899f063df6533351bec390ccb2cc0af6a3>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-2464-fhr4-w9xw](<https://github.com/advisories/GHSA-2464-fhr4-w9xw>) |

### SEC-00006 · next 12.0.0: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when AVIF files are used (GHSA-2xp9-vwfh-vxw4)

**Severity: CRITICAL** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00006
- **Title:** next 12.0.0: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when AVIF files are used (GHSA-2xp9-vwfh-vxw4)
- **Severity:** CRITICAL
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js: Unauthenticated Remote Code Execution in Image Optimization API when AVIF files are used. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=10.0.0, &lt;15.5.24.

**Classification and identifiers**

- **CWE:** [CWE-1395](<https://cwe.mitre.org/data/definitions/1395.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [GHSA-2xp9-vwfh-vxw4](<https://github.com/advisories/GHSA-2xp9-vwfh-vxw4>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-1395
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** CRITICAL
- **Intelligence sources:** osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (see advisory): Next.js: Unauthenticated Remote Code Execution in Image Optimization API when AVIF files are used. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:** The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: not recorded
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** Impact depends on whether the vulnerable functionality is reachable in this application.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=10.0.0, &lt;15.5.24
- **Fixed version(s):** 15.5.24, 16.3.3
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-2xp9-vwfh-vxw4"\] |
| affected\_range | &gt;=10.0.0, &lt;15.5.24 |
| fixed\_versions | \["15.5.24", "16.3.3"\] |
| reasons | \["GHSA-2xp9-vwfh-vxw4: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;15.5.24"\] |
| sources | \["osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 15.5.24 or later.

**Risk**

- **Risk score:** 59.0 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P3
- **Rationale:**
  - Base 95/100 from scanner severity CRITICAL (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-2xp9-vwfh-vxw4](<https://osv.dev/vulnerability/GHSA-2xp9-vwfh-vxw4>)
- [https://github.com/advisories/GHSA-2xp9-vwfh-vxw4](<https://github.com/advisories/GHSA-2xp9-vwfh-vxw4>)
- [https://github.com/strukturag/libheif/security/advisories/GHSA-g89c-p67h-r497](<https://github.com/strukturag/libheif/security/advisories/GHSA-g89c-p67h-r497>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-2xp9-vwfh-vxw4](<https://github.com/vercel/next.js/security/advisories/GHSA-2xp9-vwfh-vxw4>)
- [https://github.com/vercel/next.js/pull/97875](<https://github.com/vercel/next.js/pull/97875>)
- [https://github.com/vercel/next.js/pull/97931](<https://github.com/vercel/next.js/pull/97931>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-2xp9-vwfh-vxw4](<https://github.com/advisories/GHSA-2xp9-vwfh-vxw4>) |

### SEC-00007 · django 3.2.0: SQL Injection in Django (CVE-2021-35042)

**Severity: CRITICAL** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00007
- **Title:** django 3.2.0: SQL Injection in Django (CVE-2021-35042)
- **Severity:** CRITICAL
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (SQL Injection)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

SQL Injection in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2a1, &lt;3.2.5.

**Classification and identifiers**

- **CWE:** [CWE-89](<https://cwe.mitre.org/data/definitions/89.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-66: SQL Injection](<https://capec.mitre.org/data/definitions/66.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-35042](<https://nvd.nist.gov/vuln/detail/CVE-2021-35042>), [GHSA-xpfp-f569-q3p2](<https://github.com/advisories/GHSA-xpfp-f569-q3p2>), [PYSEC-2021-109](<https://osv.dev/vulnerability/PYSEC-2021-109>)
- **Mapping basis:**
  - CWE-89 (SQL Injection)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 9.8 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.44369 (44.37% estimated probability of exploitation in the next 30 days); percentile 99.06%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** CRITICAL
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2021-35042): SQL Injection in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Database Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:**
  - Unauthorized reading of database contents
  - Authentication bypass where the query guards a login
  - Modification or deletion of data
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 44.4% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2a1, &lt;3.2.5
- **Fixed version(s):** 3.1.13, 3.2.5
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-xpfp-f569-q3p2", "PYSEC-2021-109"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.5 |
| fixed\_versions | \["3.1.13", "3.2.5"\] |
| reasons | \["GHSA-xpfp-f569-q3p2: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-109: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.5 or later.

**Risk**

- **Risk score:** 53.5 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P3
- **Rationale:**
  - Base 98/100 from CVSS 9.8 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+13.3 exploitation: EPSS 0.444 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-xpfp-f569-q3p2](<https://osv.dev/vulnerability/GHSA-xpfp-f569-q3p2>)
- [https://osv.dev/vulnerability/PYSEC-2021-109](<https://osv.dev/vulnerability/PYSEC-2021-109>)
- [https://github.com/advisories/GHSA-xpfp-f569-q3p2](<https://github.com/advisories/GHSA-xpfp-f569-q3p2>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-35042](<https://nvd.nist.gov/vuln/detail/CVE-2021-35042>)
- [https://github.com/django/django/commit/0bd57a879a0d54920bb9038a732645fb917040e9](<https://github.com/django/django/commit/0bd57a879a0d54920bb9038a732645fb917040e9>)
- [https://github.com/django/django/commit/a34a5f724c5d5adb2109374ba3989ebb7b11f81f](<https://github.com/django/django/commit/a34a5f724c5d5adb2109374ba3989ebb7b11f81f>)
- [https://github.com/django/django/commit/dae83a24519d6f284c74414e0b81d64d9b5a0db4](<https://github.com/django/django/commit/dae83a24519d6f284c74414e0b81d64d9b5a0db4>)
- [https://docs.djangoproject.com/en/3.2/releases/security/](<https://docs.djangoproject.com/en/3.2/releases/security/>)
- [https://www.openwall.com/lists/oss-security/2021/07/02/2](<https://www.openwall.com/lists/oss-security/2021/07/02/2>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)
- [https://www.djangoproject.com/weblog/2021/jul/01/security-releases/](<https://www.djangoproject.com/weblog/2021/jul/01/security-releases/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-xpfp-f569-q3p2](<https://github.com/advisories/GHSA-xpfp-f569-q3p2>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2021-109](<https://osv.dev/vulnerability/PYSEC-2021-109>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2021-35042](<https://nvd.nist.gov/vuln/detail/CVE-2021-35042>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-35042](<https://www.cve.org/CVERecord?id=CVE-2021-35042>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00008 · next 12.0.0: Next.js: Server-Side Request Forgery in rewrites via attacker-controlled destination hostname (CVE-2026-64645)

**Severity: HIGH** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00008
- **Title:** next 12.0.0: Next.js: Server-Side Request Forgery in rewrites via attacker-controlled destination hostname (CVE-2026-64645)
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Open Redirect)
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js: Server-Side Request Forgery in rewrites via attacker-controlled destination hostname. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=12.0.0, &lt;15.5.21.

**Classification and identifiers**

- **CWE:** [CWE-601](<https://cwe.mitre.org/data/definitions/601.html>), [CWE-918](<https://cwe.mitre.org/data/definitions/918.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A01:2021 Broken Access Control, A10:2021 Server-Side Request Forgery (SSRF)
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-664: Server Side Request Forgery](<https://capec.mitre.org/data/definitions/664.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-64645](<https://nvd.nist.gov/vuln/detail/CVE-2026-64645>), [GHSA-p9j2-gv94-2wf4](<https://github.com/advisories/GHSA-p9j2-gv94-2wf4>)
- **Mapping basis:**
  - CWE-601 (Open Redirect)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 8.3 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:L/SI:L/SA:N; source: GitHub\_M (via CVE.org), CVSS v4.0)
- **EPSS:** 0.00457 (0.46% estimated probability of exploitation in the next 30 days); percentile 31.65%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2026-64645): Next.js: Server-Side Request Forgery in rewrites via attacker-controlled destination hostname. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: URL Redirection to Untrusted Site
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: LOW; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v4.0
- **Potential impact:**
  - Phishing that abuses the trusted domain
  - Leak of tokens carried in redirect URLs
- **Business impact:** If exploited, this could lead to exposure of data the system holds, limited unauthorized modification (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 0.5% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=12.0.0, &lt;15.5.21
- **Fixed version(s):** 15.5.21, 16.2.11
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-p9j2-gv94-2wf4"\] |
| affected\_range | &gt;=12.0.0, &lt;15.5.21 |
| fixed\_versions | \["15.5.21", "16.2.11"\] |
| reasons | \["GHSA-p9j2-gv94-2wf4: version 12.0.0 is inside the affected range &gt;=12.0.0, &lt;15.5.21"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 15.5.21 or later.

**Risk**

- **Risk score:** 51.9 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 83/100 from CVSS 8.3 (GitHub\_M (via CVE.org), CVSS v4.0)
  - \+0.1 exploitation: EPSS 0.005 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:L/SI:L/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-p9j2-gv94-2wf4](<https://osv.dev/vulnerability/GHSA-p9j2-gv94-2wf4>)
- [https://github.com/advisories/GHSA-p9j2-gv94-2wf4](<https://github.com/advisories/GHSA-p9j2-gv94-2wf4>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-64645](<https://nvd.nist.gov/vuln/detail/CVE-2026-64645>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-p9j2-gv94-2wf4](<https://github.com/vercel/next.js/security/advisories/GHSA-p9j2-gv94-2wf4>)
- [https://github.com/vercel/next.js/commit/35f501357e9b0fe7c950b0d6aa8fcf5343f707e9](<https://github.com/vercel/next.js/commit/35f501357e9b0fe7c950b0d6aa8fcf5343f707e9>)
- [https://github.com/vercel/next.js/commit/d3033266c6dff23f7be71e19341fe3a8c6e2c599](<https://github.com/vercel/next.js/commit/d3033266c6dff23f7be71e19341fe3a8c6e2c599>)
- [https://github.com/vercel/next.js](<https://github.com/vercel/next.js>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-p9j2-gv94-2wf4](<https://github.com/advisories/GHSA-p9j2-gv94-2wf4>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-64645](<https://www.cve.org/CVERecord?id=CVE-2026-64645>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00009 · lodash 4.17.15: Command Injection in lodash (CVE-2021-23337)

**Severity: HIGH** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00009
- **Title:** lodash 4.17.15: Command Injection in lodash (CVE-2021-23337)
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Command Injection)
- **Affected asset:** npm:lodash@4.17.15
- **Affected component:** Dependency: lodash@4.17.15 \[npm\]
- **Location:** frontend/package-lock.json:13
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Command Injection in lodash. Version 4.17.15 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &lt;4.17.21.

**Classification and identifiers**

- **CWE:** [CWE-77](<https://cwe.mitre.org/data/definitions/77.html>), [CWE-94](<https://cwe.mitre.org/data/definitions/94.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>), [T1059: Command and Scripting Interpreter](<https://attack.mitre.org/techniques/T1059/>)
- **CAPEC:** [CAPEC-88: OS Command Injection](<https://capec.mitre.org/data/definitions/88.html>), [CAPEC-242: Code Injection](<https://capec.mitre.org/data/definitions/242.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-23337](<https://nvd.nist.gov/vuln/detail/CVE-2021-23337>), [GHSA-35jh-r3h4-6jhm](<https://github.com/advisories/GHSA-35jh-r3h4-6jhm>)
- **Mapping basis:**
  - CWE-77 (Command Injection)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 7.2 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.20608 (20.61% estimated probability of exploitation in the next 30 days); percentile 98.06%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** snyk
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** lodash 4.17.15 is affected by a published vulnerability (CVE-2021-23337): Command Injection in lodash. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Command Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - Requires a high-privileged account (CVSS PR:H)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:** Execution of unintended commands
- **Business impact:** If exploited, this could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 20.6% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** lodash
- **Installed version:** 4.17.15
- **Affected version range:** &lt;4.17.21
- **Fixed version(s):** 4.17.21
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency lodash 4.17.15 (at frontend/package-lock.json:13)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-35jh-r3h4-6jhm"\] |
| affected\_range | &lt;4.17.21 |
| fixed\_versions | \["4.17.21"\] |
| reasons | \["GHSA-35jh-r3h4-6jhm: version 4.17.15 is inside the affected range &lt;4.17.21"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade lodash to 4.17.21 or later.

**Risk**

- **Risk score:** 51.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 72/100 from CVSS 7.2 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+6.2 exploitation: EPSS 0.206 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm](<https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm>)
- [https://github.com/advisories/GHSA-35jh-r3h4-6jhm](<https://github.com/advisories/GHSA-35jh-r3h4-6jhm>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-23337](<https://nvd.nist.gov/vuln/detail/CVE-2021-23337>)
- [https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c](<https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c>)
- [https://www.oracle.com/security-alerts/cpuoct2021.html](<https://www.oracle.com/security-alerts/cpuoct2021.html>)
- [https://www.oracle.com/security-alerts/cpujul2022.html](<https://www.oracle.com/security-alerts/cpujul2022.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-35jh-r3h4-6jhm](<https://github.com/advisories/GHSA-35jh-r3h4-6jhm>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2021-23337](<https://nvd.nist.gov/vuln/detail/CVE-2021-23337>) |
| CVE.org (CNA: snyk) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-23337](<https://www.cve.org/CVERecord?id=CVE-2021-23337>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00010 · django 3.2.0: Django vulnerable to SQL injection via \_connector keyword argument in QuerySet and Q objects. (CVE-2025-64459)

**Severity: CRITICAL** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** PUBLIC\_EXPLOIT\_AVAILABLE

**Overview**

- **Finding ID:** SEC-00010
- **Title:** django 3.2.0: Django vulnerable to SQL injection via \_connector keyword argument in QuerySet and Q objects. (CVE-2025-64459)
- **Severity:** CRITICAL
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (SQL Injection)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django vulnerable to SQL injection via \_connector keyword argument in QuerySet and Q objects.. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;4.2.26.

**Classification and identifiers**

- **CWE:** [CWE-89](<https://cwe.mitre.org/data/definitions/89.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-66: SQL Injection](<https://capec.mitre.org/data/definitions/66.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2025-64459](<https://nvd.nist.gov/vuln/detail/CVE-2025-64459>), [GHSA-frmv-pr5f-9mcr](<https://github.com/advisories/GHSA-frmv-pr5f-9mcr>)
- **Mapping basis:**
  - CWE-89 (SQL Injection)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 9.1 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N; source: CISA-ADP (via CVE.org), CVSS v3.1)
- **EPSS:** 0.19496 (19.50% estimated probability of exploitation in the next 30 days); percentile 97.94%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** [EDB-52456: Django 5.1.13 - '\_connector' SQL Injection (SQLi) (webapps, multiple, not verified)](<https://www.exploit-db.com/exploits/52456>)
  - Note: 1 public exploit reference. A public exploit reference means exploit code or a write-up exists for the vulnerability. It does not prove that this target is exploitable.
- **Advisory severity:** CRITICAL
- **Assigning CNA:** DSF
- **Intelligence sources:** cve.org, epss, exploitdb, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2025-64459): Django vulnerable to SQL injection via \_connector keyword argument in QuerySet and Q objects. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed. Public exploit code is referenced in Exploit-DB; that does not establish that it works against this target.
- **Potential attack type:** Component Exploitation: Database Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: NONE
  - Note: Basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1
- **Potential impact:**
  - Unauthorized reading of database contents
  - Authentication bypass where the query guards a login
  - Modification or deletion of data
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour (rating basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** 1 public exploit record(s) exist in Exploit-DB. This raises the likelihood of attack but does not prove this deployment is exploitable. EPSS estimates a 19.5% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;4.2.26
- **Fixed version(s):** 4.2.26, 5.1.14, 5.2.8
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-frmv-pr5f-9mcr"\] |
| affected\_range | &lt;4.2.26 |
| fixed\_versions | \["4.2.26", "5.1.14", "5.2.8"\] |
| reasons | \["GHSA-frmv-pr5f-9mcr: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "exploitdb", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 4.2.26 or later.

**Risk**

- **Risk score:** 49.6 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P3
- **Rationale:**
  - Base 91/100 from CVSS 9.1 (CISA-ADP (via CVE.org), CVSS v3.1)
  - \+12 exploitation: public exploit metadata exists in Exploit-DB (availability of an exploit does not prove this target is exploitable)
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-frmv-pr5f-9mcr](<https://osv.dev/vulnerability/GHSA-frmv-pr5f-9mcr>)
- [https://github.com/advisories/GHSA-frmv-pr5f-9mcr](<https://github.com/advisories/GHSA-frmv-pr5f-9mcr>)
- [https://nvd.nist.gov/vuln/detail/CVE-2025-64459](<https://nvd.nist.gov/vuln/detail/CVE-2025-64459>)
- [https://github.com/django/django/commit/06dd38324ac3d60d83d9f3adabf0dcdf423d2a85](<https://github.com/django/django/commit/06dd38324ac3d60d83d9f3adabf0dcdf423d2a85>)
- [https://github.com/django/django/commit/59ae82e67053d281ff4562a24bbba21299f0a7d4](<https://github.com/django/django/commit/59ae82e67053d281ff4562a24bbba21299f0a7d4>)
- [https://github.com/django/django/commit/6703f364d767e949c5b0e4016433ef75063b4f9b](<https://github.com/django/django/commit/6703f364d767e949c5b0e4016433ef75063b4f9b>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-frmv-pr5f-9mcr](<https://github.com/advisories/GHSA-frmv-pr5f-9mcr>) |
| CVE.org (CNA: DSF) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2025-64459](<https://www.cve.org/CVERecord?id=CVE-2025-64459>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |
| Exploit-DB | public exploit metadata | [https://www.exploit-db.com/exploits/52456](<https://www.exploit-db.com/exploits/52456>) |

### SEC-00017 · django 3.2.0: Django \`Trunc()\` and \`Extract()\` database functions vulnerable to SQL Injection (CVE-2022-34265)

**Severity: CRITICAL** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00017
- **Title:** django 3.2.0: Django \`Trunc()\` and \`Extract()\` database functions vulnerable to SQL Injection (CVE-2022-34265)
- **Severity:** CRITICAL
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (SQL Injection)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django \`Trunc()\` and \`Extract()\` database functions vulnerable to SQL Injection. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2a1, &lt;3.2.14.

**Classification and identifiers**

- **CWE:** [CWE-89](<https://cwe.mitre.org/data/definitions/89.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-66: SQL Injection](<https://capec.mitre.org/data/definitions/66.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2022-34265](<https://nvd.nist.gov/vuln/detail/CVE-2022-34265>), [GHSA-p64x-8rxx-wf6q](<https://github.com/advisories/GHSA-p64x-8rxx-wf6q>), [PYSEC-2022-213](<https://osv.dev/vulnerability/PYSEC-2022-213>)
- **Mapping basis:**
  - CWE-89 (SQL Injection)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 9.8 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; source: OSV advisory GHSA-p64x-8rxx-wf6q)
- **EPSS:** 0.21328 (21.33% estimated probability of exploitation in the next 30 days); percentile 98.13%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** CRITICAL
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2022-34265): Django \`Trunc()\` and \`Extract()\` database functions vulnerable to SQL Injection. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Database Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from OSV advisory GHSA-p64x-8rxx-wf6q
- **Potential impact:**
  - Unauthorized reading of database contents
  - Authentication bypass where the query guards a login
  - Modification or deletion of data
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from OSV advisory GHSA-p64x-8rxx-wf6q).
- **Impact stated by the scanner:** EPSS estimates a 21.3% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2a1, &lt;3.2.14
- **Fixed version(s):** 3.2.14, 4.0.6
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-p64x-8rxx-wf6q", "PYSEC-2022-213"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.14 |
| fixed\_versions | \["3.2.14", "4.0.6"\] |
| reasons | \["GHSA-p64x-8rxx-wf6q: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-213: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.14 or later.

**Risk**

- **Risk score:** 48.6 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P3
- **Rationale:**
  - Base 98/100 from CVSS 9.8 (OSV advisory GHSA-p64x-8rxx-wf6q)
  - \+6.4 exploitation: EPSS 0.213 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-p64x-8rxx-wf6q](<https://osv.dev/vulnerability/GHSA-p64x-8rxx-wf6q>)
- [https://osv.dev/vulnerability/PYSEC-2022-213](<https://osv.dev/vulnerability/PYSEC-2022-213>)
- [https://github.com/advisories/GHSA-p64x-8rxx-wf6q](<https://github.com/advisories/GHSA-p64x-8rxx-wf6q>)
- [https://nvd.nist.gov/vuln/detail/CVE-2022-34265](<https://nvd.nist.gov/vuln/detail/CVE-2022-34265>)
- [https://github.com/django/django/commit/0dc9c016fadb71a067e5a42be30164e3f96c0492](<https://github.com/django/django/commit/0dc9c016fadb71a067e5a42be30164e3f96c0492>)
- [https://github.com/django/django/commit/5e2f4ddf2940704a26a4ac782b851989668d74db](<https://github.com/django/django/commit/5e2f4ddf2940704a26a4ac782b851989668d74db>)
- [https://github.com/django/django/commit/877c800f255ccaa7abde1fb944de45d1616f5cc9](<https://github.com/django/django/commit/877c800f255ccaa7abde1fb944de45d1616f5cc9>)
- [https://www.djangoproject.com/weblog/2022/jul/04/security-releases/](<https://www.djangoproject.com/weblog/2022/jul/04/security-releases/>)
- [https://docs.djangoproject.com/en/4.0/releases/security/](<https://docs.djangoproject.com/en/4.0/releases/security/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-p64x-8rxx-wf6q](<https://github.com/advisories/GHSA-p64x-8rxx-wf6q>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2022-213](<https://osv.dev/vulnerability/PYSEC-2022-213>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2022-34265](<https://www.cve.org/CVERecord?id=CVE-2022-34265>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00018 · next 12.0.0: Next.js authorization bypass vulnerability (CVE-2024-51479)

**Severity: HIGH** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00018
- **Title:** next 12.0.0: Next.js authorization bypass vulnerability (CVE-2024-51479)
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Missing Authorization)
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js authorization bypass vulnerability. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=9.5.5, &lt;14.2.15.

**Classification and identifiers**

- **CWE:** [CWE-285](<https://cwe.mitre.org/data/definitions/285.html>), [CWE-863](<https://cwe.mitre.org/data/definitions/863.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2024-51479](<https://nvd.nist.gov/vuln/detail/CVE-2024-51479>), [GHSA-7gfc-8cq8-jh5f](<https://github.com/advisories/GHSA-7gfc-8cq8-jh5f>)
- **Mapping basis:**
  - CWE-285 (Missing Authorization)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.04165 (4.17% estimated probability of exploitation in the next 30 days); percentile 91.67%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2024-51479): Next.js authorization bypass vulnerability. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Broken Access Control
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:**
  - Access to data or functions belonging to other users
  - Privilege escalation
- **Business impact:** If exploited, this could lead to exposure of data the system holds (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 4.2% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=9.5.5, &lt;14.2.15
- **Fixed version(s):** 14.2.15
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-7gfc-8cq8-jh5f"\] |
| affected\_range | &gt;=9.5.5, &lt;14.2.15 |
| fixed\_versions | \["14.2.15"\] |
| reasons | \["GHSA-7gfc-8cq8-jh5f: version 12.0.0 is inside the affected range &gt;=9.5.5, &lt;14.2.15"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 14.2.15 or later.

**Risk**

- **Risk score:** 48.2 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+1.2 exploitation: EPSS 0.042 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-7gfc-8cq8-jh5f](<https://osv.dev/vulnerability/GHSA-7gfc-8cq8-jh5f>)
- [https://github.com/advisories/GHSA-7gfc-8cq8-jh5f](<https://github.com/advisories/GHSA-7gfc-8cq8-jh5f>)
- [https://nvd.nist.gov/vuln/detail/CVE-2024-51479](<https://nvd.nist.gov/vuln/detail/CVE-2024-51479>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-7gfc-8cq8-jh5f](<https://github.com/vercel/next.js/security/advisories/GHSA-7gfc-8cq8-jh5f>)
- [https://github.com/vercel/next.js/commit/1c8234eb20bc8afd396b89999a00f06b61d72d7b](<https://github.com/vercel/next.js/commit/1c8234eb20bc8afd396b89999a00f06b61d72d7b>)
- [https://github.com/vercel/next.js](<https://github.com/vercel/next.js>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-7gfc-8cq8-jh5f](<https://github.com/advisories/GHSA-7gfc-8cq8-jh5f>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2024-51479](<https://www.cve.org/CVERecord?id=CVE-2024-51479>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00019 · lodash 4.17.15: Prototype Pollution in lodash (CVE-2020-8203)

**Severity: HIGH** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00019
- **Title:** lodash 4.17.15: Prototype Pollution in lodash (CVE-2020-8203)
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Prototype Pollution)
- **Affected asset:** npm:lodash@4.17.15
- **Affected component:** Dependency: lodash@4.17.15 \[npm\]
- **Location:** frontend/package-lock.json:13
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Prototype Pollution in lodash. Version 4.17.15 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=3.7.0, &lt;4.17.19.

**Classification and identifiers**

- **CWE:** [CWE-1321](<https://cwe.mitre.org/data/definitions/1321.html>), [CWE-770](<https://cwe.mitre.org/data/definitions/770.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2020-8203](<https://nvd.nist.gov/vuln/detail/CVE-2020-8203>), [GHSA-p6mc-m468-83gw](<https://github.com/advisories/GHSA-p6mc-m468-83gw>)
- **Mapping basis:**
  - CWE-1321 (Prototype Pollution)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 7.4 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.05213 (5.21% estimated probability of exploitation in the next 30 days); percentile 93.28%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** hackerone
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** lodash 4.17.15 is affected by a published vulnerability (CVE-2020-8203): Prototype Pollution in lodash. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Object Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:**
  - Tampering with application logic
  - Denial of service
  - Code execution in combination with a suitable gadget
- **Business impact:** If exploited, this could lead to unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 5.2% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** lodash
- **Installed version:** 4.17.15
- **Affected version range:** &gt;=3.7.0, &lt;4.17.19
- **Fixed version(s):** 4.17.19
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency lodash 4.17.15 (at frontend/package-lock.json:13)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-p6mc-m468-83gw"\] |
| affected\_range | &gt;=3.7.0, &lt;4.17.19 |
| fixed\_versions | \["4.17.19"\] |
| reasons | \["GHSA-p6mc-m468-83gw: version 4.17.15 is inside the affected range &gt;=3.7.0, &lt;4.17.19"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade lodash to 4.17.19 or later.

**Risk**

- **Risk score:** 48.0 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 74/100 from CVSS 7.4 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+1.6 exploitation: EPSS 0.052 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw](<https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw>)
- [https://github.com/advisories/GHSA-p6mc-m468-83gw](<https://github.com/advisories/GHSA-p6mc-m468-83gw>)
- [https://nvd.nist.gov/vuln/detail/CVE-2020-8203](<https://nvd.nist.gov/vuln/detail/CVE-2020-8203>)
- [https://github.com/lodash/lodash/issues/4744](<https://github.com/lodash/lodash/issues/4744>)
- [https://github.com/lodash/lodash/issues/4874](<https://github.com/lodash/lodash/issues/4874>)
- [https://github.com/github/advisory-database/pull/2884](<https://github.com/github/advisory-database/pull/2884>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-p6mc-m468-83gw](<https://github.com/advisories/GHSA-p6mc-m468-83gw>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2020-8203](<https://nvd.nist.gov/vuln/detail/CVE-2020-8203>) |
| CVE.org (CNA: hackerone) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2020-8203](<https://www.cve.org/CVERecord?id=CVE-2020-8203>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00020 · django 3.2.0: SQL Injection in Django (CVE-2022-28346)

**Severity: CRITICAL** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00020
- **Title:** django 3.2.0: SQL Injection in Django (CVE-2022-28346)
- **Severity:** CRITICAL
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (SQL Injection)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

SQL Injection in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.13.

**Classification and identifiers**

- **CWE:** [CWE-89](<https://cwe.mitre.org/data/definitions/89.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-66: SQL Injection](<https://capec.mitre.org/data/definitions/66.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2022-28346](<https://nvd.nist.gov/vuln/detail/CVE-2022-28346>), [GHSA-2gwj-7jmv-h26r](<https://github.com/advisories/GHSA-2gwj-7jmv-h26r>), [PYSEC-2022-190](<https://osv.dev/vulnerability/PYSEC-2022-190>)
- **Mapping basis:**
  - CWE-89 (SQL Injection)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 9.8 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; source: OSV advisory GHSA-2gwj-7jmv-h26r)
- **EPSS:** 0.14807 (14.81% estimated probability of exploitation in the next 30 days); percentile 97.34%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** CRITICAL
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2022-28346): SQL Injection in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Database Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from OSV advisory GHSA-2gwj-7jmv-h26r
- **Potential impact:**
  - Unauthorized reading of database contents
  - Authentication bypass where the query guards a login
  - Modification or deletion of data
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from OSV advisory GHSA-2gwj-7jmv-h26r).
- **Impact stated by the scanner:** EPSS estimates a 14.8% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.13
- **Fixed version(s):** 2.2.28, 3.2.13, 4.0.4
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-2gwj-7jmv-h26r", "PYSEC-2022-190"\] |
| affected\_range | &gt;=3.2, &lt;3.2.13 |
| fixed\_versions | \["2.2.28", "3.2.13", "4.0.4"\] |
| reasons | \["GHSA-2gwj-7jmv-h26r: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-190: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.13 or later.

**Risk**

- **Risk score:** 47.1 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P3
- **Rationale:**
  - Base 98/100 from CVSS 9.8 (OSV advisory GHSA-2gwj-7jmv-h26r)
  - \+4.4 exploitation: EPSS 0.148 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-2gwj-7jmv-h26r](<https://osv.dev/vulnerability/GHSA-2gwj-7jmv-h26r>)
- [https://osv.dev/vulnerability/PYSEC-2022-190](<https://osv.dev/vulnerability/PYSEC-2022-190>)
- [https://github.com/advisories/GHSA-2gwj-7jmv-h26r](<https://github.com/advisories/GHSA-2gwj-7jmv-h26r>)
- [https://nvd.nist.gov/vuln/detail/CVE-2022-28346](<https://nvd.nist.gov/vuln/detail/CVE-2022-28346>)
- [https://github.com/django/django/commit/2044dac5c6968441be6f534c4139bcf48c5c7e48](<https://github.com/django/django/commit/2044dac5c6968441be6f534c4139bcf48c5c7e48>)
- [https://github.com/django/django/commit/2c09e68ec911919360d5f8502cefc312f9e03c5d](<https://github.com/django/django/commit/2c09e68ec911919360d5f8502cefc312f9e03c5d>)
- [https://github.com/django/django/commit/800828887a0509ad1162d6d407e94d8de7eafc60](<https://github.com/django/django/commit/800828887a0509ad1162d6d407e94d8de7eafc60>)
- [http://www.openwall.com/lists/oss-security/2022/04/11/1](<http://www.openwall.com/lists/oss-security/2022/04/11/1>)
- [https://docs.djangoproject.com/en/4.0/releases/security/](<https://docs.djangoproject.com/en/4.0/releases/security/>)
- [https://www.djangoproject.com/weblog/2022/apr/11/security-releases/](<https://www.djangoproject.com/weblog/2022/apr/11/security-releases/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-2gwj-7jmv-h26r](<https://github.com/advisories/GHSA-2gwj-7jmv-h26r>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2022-190](<https://osv.dev/vulnerability/PYSEC-2022-190>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2022-28346](<https://www.cve.org/CVERecord?id=CVE-2022-28346>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00021 · pyyaml 5.3: Improper Input Validation in PyYAML (CVE-2020-14343)

**Severity: CRITICAL** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00021
- **Title:** pyyaml 5.3: Improper Input Validation in PyYAML (CVE-2020-14343)
- **Severity:** CRITICAL
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Improper Input Validation)
- **Affected asset:** PyPI:pyyaml@5.3
- **Affected component:** Dependency: pyyaml@5.3 \[PyPI\]
- **Location:** backend/requirements.txt:3
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Improper Input Validation in PyYAML. Version 5.3 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;5.4.

**Classification and identifiers**

- **CWE:** [CWE-20](<https://cwe.mitre.org/data/definitions/20.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2020-14343](<https://nvd.nist.gov/vuln/detail/CVE-2020-14343>), [GHSA-8q59-q68h-6hv4](<https://github.com/advisories/GHSA-8q59-q68h-6hv4>), [PYSEC-2021-142](<https://osv.dev/vulnerability/PYSEC-2021-142>)
- **Mapping basis:**
  - CWE-20 (Improper Input Validation)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 9.8 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.06240 (6.24% estimated probability of exploitation in the next 30 days); percentile 94.34%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** CRITICAL
- **Assigning CNA:** redhat
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** pyyaml 5.3 is affected by a published vulnerability (CVE-2020-14343): Improper Input Validation in PyYAML. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Malformed Input Abuse
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:** Depends on how the unvalidated input is used
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 6.2% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** pyyaml
- **Installed version:** 5.3
- **Affected version range:** &lt;5.4
- **Fixed version(s):** 5.4
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency pyyaml 5.3 (at backend/requirements.txt:3)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"\] |
| affected\_range | &lt;5.4 |
| fixed\_versions | \["5.4"\] |
| reasons | \["GHSA-8q59-q68h-6hv4: version 5.3 is explicitly listed as affected", "PYSEC-2021-142: version 5.3 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade pyyaml to 5.4 or later.

**Risk**

- **Risk score:** 45.3 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P3
- **Rationale:**
  - Base 98/100 from CVSS 9.8 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+1.9 exploitation: EPSS 0.062 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4](<https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4>)
- [https://osv.dev/vulnerability/PYSEC-2021-142](<https://osv.dev/vulnerability/PYSEC-2021-142>)
- [https://github.com/advisories/GHSA-8q59-q68h-6hv4](<https://github.com/advisories/GHSA-8q59-q68h-6hv4>)
- [https://nvd.nist.gov/vuln/detail/CVE-2020-14343](<https://nvd.nist.gov/vuln/detail/CVE-2020-14343>)
- [https://github.com/SeldonIO/seldon-core/issues/2252](<https://github.com/SeldonIO/seldon-core/issues/2252>)
- [https://github.com/yaml/pyyaml/issues/420](<https://github.com/yaml/pyyaml/issues/420>)
- [https://github.com/yaml/pyyaml/issues/420\#issuecomment-663673966](<https://github.com/yaml/pyyaml/issues/420#issuecomment-663673966>)
- [https://bugzilla.redhat.com/show\_bug.cgi?id=1860466](<https://bugzilla.redhat.com/show_bug.cgi?id=1860466>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-8q59-q68h-6hv4](<https://github.com/advisories/GHSA-8q59-q68h-6hv4>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2021-142](<https://osv.dev/vulnerability/PYSEC-2021-142>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2020-14343](<https://nvd.nist.gov/vuln/detail/CVE-2020-14343>) |
| CVE.org (CNA: redhat) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2020-14343](<https://www.cve.org/CVERecord?id=CVE-2020-14343>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00022 · pyyaml 5.3: Improper Input Validation in PyYAML (CVE-2020-1747)

**Severity: CRITICAL** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00022
- **Title:** pyyaml 5.3: Improper Input Validation in PyYAML (CVE-2020-1747)
- **Severity:** CRITICAL
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Improper Input Validation)
- **Affected asset:** PyPI:pyyaml@5.3
- **Affected component:** Dependency: pyyaml@5.3 \[PyPI\]
- **Location:** backend/requirements.txt:3
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Improper Input Validation in PyYAML. Version 5.3 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=5.1b7, &lt;5.3.1.

**Classification and identifiers**

- **CWE:** [CWE-20](<https://cwe.mitre.org/data/definitions/20.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2020-1747](<https://nvd.nist.gov/vuln/detail/CVE-2020-1747>), [GHSA-6757-jp84-gxfx](<https://github.com/advisories/GHSA-6757-jp84-gxfx>), [PYSEC-2020-96](<https://osv.dev/vulnerability/PYSEC-2020-96>)
- **Mapping basis:**
  - CWE-20 (Improper Input Validation)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 9.8 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.04690 (4.69% estimated probability of exploitation in the next 30 days); percentile 92.57%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** CRITICAL
- **Assigning CNA:** redhat
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** pyyaml 5.3 is affected by a published vulnerability (CVE-2020-1747): Improper Input Validation in PyYAML. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Malformed Input Abuse
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:** Depends on how the unvalidated input is used
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 4.7% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** pyyaml
- **Installed version:** 5.3
- **Affected version range:** &gt;=5.1b7, &lt;5.3.1
- **Fixed version(s):** 5.3.1
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency pyyaml 5.3 (at backend/requirements.txt:3)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-6757-jp84-gxfx", "PYSEC-2020-96"\] |
| affected\_range | &gt;=5.1b7, &lt;5.3.1 |
| fixed\_versions | \["5.3.1"\] |
| reasons | \["GHSA-6757-jp84-gxfx: version 5.3 is explicitly listed as affected", "PYSEC-2020-96: version 5.3 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade pyyaml to 5.3.1 or later.

**Risk**

- **Risk score:** 44.9 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P3
- **Rationale:**
  - Base 98/100 from CVSS 9.8 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+1.4 exploitation: EPSS 0.047 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-6757-jp84-gxfx](<https://osv.dev/vulnerability/GHSA-6757-jp84-gxfx>)
- [https://osv.dev/vulnerability/PYSEC-2020-96](<https://osv.dev/vulnerability/PYSEC-2020-96>)
- [https://github.com/advisories/GHSA-6757-jp84-gxfx](<https://github.com/advisories/GHSA-6757-jp84-gxfx>)
- [https://nvd.nist.gov/vuln/detail/CVE-2020-1747](<https://nvd.nist.gov/vuln/detail/CVE-2020-1747>)
- [https://github.com/github/advisory-database/pull/4942](<https://github.com/github/advisory-database/pull/4942>)
- [https://github.com/yaml/pyyaml/pull/386](<https://github.com/yaml/pyyaml/pull/386>)
- [https://github.com/yaml/pyyaml/commit/0cedb2a0697b2bc49e4f3841b8d4590b6b15657e](<https://github.com/yaml/pyyaml/commit/0cedb2a0697b2bc49e4f3841b8d4590b6b15657e>)
- [https://bugzilla.redhat.com/show\_bug.cgi?id=CVE-2020-1747](<https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2020-1747>)
- [https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/WORRFHPQVAFKKXXWLSSW6XKUYLWM6CSH/](<https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/WORRFHPQVAFKKXXWLSSW6XKUYLWM6CSH/>)
- [https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/ZBJA3SGNJKCAYPSHOHWY3KBCWNM5NYK2/](<https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/ZBJA3SGNJKCAYPSHOHWY3KBCWNM5NYK2/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-6757-jp84-gxfx](<https://github.com/advisories/GHSA-6757-jp84-gxfx>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2020-96](<https://osv.dev/vulnerability/PYSEC-2020-96>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2020-1747](<https://nvd.nist.gov/vuln/detail/CVE-2020-1747>) |
| CVE.org (CNA: redhat) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2020-1747](<https://www.cve.org/CVERecord?id=CVE-2020-1747>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00023 · django 3.2.0: SQL Injection in Django (CVE-2022-28347)

**Severity: CRITICAL** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00023
- **Title:** django 3.2.0: SQL Injection in Django (CVE-2022-28347)
- **Severity:** CRITICAL
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (SQL Injection)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

SQL Injection in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.13.

**Classification and identifiers**

- **CWE:** [CWE-89](<https://cwe.mitre.org/data/definitions/89.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-66: SQL Injection](<https://capec.mitre.org/data/definitions/66.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2022-28347](<https://nvd.nist.gov/vuln/detail/CVE-2022-28347>), [GHSA-w24h-v9qh-8gxj](<https://github.com/advisories/GHSA-w24h-v9qh-8gxj>), [PYSEC-2022-191](<https://osv.dev/vulnerability/PYSEC-2022-191>)
- **Mapping basis:**
  - CWE-89 (SQL Injection)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 9.8 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; source: OSV advisory GHSA-w24h-v9qh-8gxj)
- **EPSS:** 0.02594 (2.59% estimated probability of exploitation in the next 30 days); percentile 86.07%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** CRITICAL
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2022-28347): SQL Injection in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Database Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from OSV advisory GHSA-w24h-v9qh-8gxj
- **Potential impact:**
  - Unauthorized reading of database contents
  - Authentication bypass where the query guards a login
  - Modification or deletion of data
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from OSV advisory GHSA-w24h-v9qh-8gxj).
- **Impact stated by the scanner:** EPSS estimates a 2.6% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.13
- **Fixed version(s):** 2.2.28, 3.2.13, 4.0.4
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-w24h-v9qh-8gxj", "PYSEC-2022-191"\] |
| affected\_range | &gt;=3.2, &lt;3.2.13 |
| fixed\_versions | \["2.2.28", "3.2.13", "4.0.4"\] |
| reasons | \["GHSA-w24h-v9qh-8gxj: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-191: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.13 or later.

**Risk**

- **Risk score:** 44.5 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P3
- **Rationale:**
  - Base 98/100 from CVSS 9.8 (OSV advisory GHSA-w24h-v9qh-8gxj)
  - \+0.8 exploitation: EPSS 0.026 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-w24h-v9qh-8gxj](<https://osv.dev/vulnerability/GHSA-w24h-v9qh-8gxj>)
- [https://osv.dev/vulnerability/PYSEC-2022-191](<https://osv.dev/vulnerability/PYSEC-2022-191>)
- [https://github.com/advisories/GHSA-w24h-v9qh-8gxj](<https://github.com/advisories/GHSA-w24h-v9qh-8gxj>)
- [https://nvd.nist.gov/vuln/detail/CVE-2022-28347](<https://nvd.nist.gov/vuln/detail/CVE-2022-28347>)
- [https://github.com/django/django/commit/00b0fc50e1738c7174c495464a5ef069408a4402](<https://github.com/django/django/commit/00b0fc50e1738c7174c495464a5ef069408a4402>)
- [https://github.com/django/django/commit/29a6c98b4c13af82064f993f0acc6e8fafa4d3f5](<https://github.com/django/django/commit/29a6c98b4c13af82064f993f0acc6e8fafa4d3f5>)
- [https://github.com/django/django/commit/6723a26e59b0b5429a0c5873941e01a2e1bdbb81](<https://github.com/django/django/commit/6723a26e59b0b5429a0c5873941e01a2e1bdbb81>)
- [http://www.openwall.com/lists/oss-security/2022/04/11/1](<http://www.openwall.com/lists/oss-security/2022/04/11/1>)
- [https://docs.djangoproject.com/en/4.0/releases/security/](<https://docs.djangoproject.com/en/4.0/releases/security/>)
- [https://www.djangoproject.com/weblog/2022/apr/11/security-releases/](<https://www.djangoproject.com/weblog/2022/apr/11/security-releases/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-w24h-v9qh-8gxj](<https://github.com/advisories/GHSA-w24h-v9qh-8gxj>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2022-191](<https://osv.dev/vulnerability/PYSEC-2022-191>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2022-28347](<https://www.cve.org/CVERecord?id=CVE-2022-28347>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00024 · lodash 4.17.15: Lodash has Prototype Pollution Vulnerability in \`\_.unset\`, \`\_.omit\`, and \`\_.pullAt\` functions (CVE-2025-13465)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00024
- **Title:** lodash 4.17.15: Lodash has Prototype Pollution Vulnerability in \`\_.unset\`, \`\_.omit\`, and \`\_.pullAt\` functions (CVE-2025-13465)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Prototype Pollution)
- **Affected asset:** npm:lodash@4.17.15
- **Affected component:** Dependency: lodash@4.17.15 \[npm\]
- **Location:** frontend/package-lock.json:13
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Lodash has Prototype Pollution Vulnerability in \`\_.unset\`, \`\_.omit\`, and \`\_.pullAt\` functions. Version 4.17.15 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=4.0.0, &lt;4.17.23.

**Classification and identifiers**

- **CWE:** [CWE-1321](<https://cwe.mitre.org/data/definitions/1321.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2025-13465](<https://nvd.nist.gov/vuln/detail/CVE-2025-13465>), [GHSA-xxjr-mmjv-4gpg](<https://github.com/advisories/GHSA-xxjr-mmjv-4gpg>)
- **Mapping basis:**
  - CWE-1321 (Prototype Pollution)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 6.9 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:L/SC:H/SI:H/SA:H/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X; source: NVD (ce714d77-add3-4f53-aff5-83d477b104bb, CVSS v4.0))
- **EPSS:** 0.03453 (3.45% estimated probability of exploitation in the next 30 days); percentile 89.79%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** openjs
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** lodash 4.17.15 is affected by a published vulnerability (CVE-2025-13465): Lodash has Prototype Pollution Vulnerability in \`\_.unset\`, \`\_.omit\`, and \`\_.pullAt\` functions. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Object Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: LOW; Availability: LOW
  - Note: Basis: CVSS vector from NVD (ce714d77-add3-4f53-aff5-83d477b104bb, CVSS v4.0)
- **Potential impact:**
  - Tampering with application logic
  - Denial of service
  - Code execution in combination with a suitable gadget
- **Business impact:** If exploited, this could lead to limited unauthorized modification, reduced service availability (rating basis: CVSS vector from NVD (ce714d77-add3-4f53-aff5-83d477b104bb, CVSS v4.0)).
- **Impact stated by the scanner:** EPSS estimates a 3.5% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** lodash
- **Installed version:** 4.17.15
- **Affected version range:** &gt;=4.0.0, &lt;4.17.23
- **Fixed version(s):** 4.17.23
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency lodash 4.17.15 (at frontend/package-lock.json:13)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-xxjr-mmjv-4gpg"\] |
| affected\_range | &gt;=4.0.0, &lt;4.17.23 |
| fixed\_versions | \["4.17.23"\] |
| reasons | \["GHSA-xxjr-mmjv-4gpg: version 4.17.15 is inside the affected range &gt;=4.0.0, &lt;4.17.23"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade lodash to 4.17.23 or later.

**Risk**

- **Risk score:** 44.4 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 69/100 from CVSS 6.9 (NVD (ce714d77-add3-4f53-aff5-83d477b104bb, CVSS v4.0))
  - \+1.0 exploitation: EPSS 0.035 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:L/SC:H/SI:H/SA:H/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-xxjr-mmjv-4gpg](<https://osv.dev/vulnerability/GHSA-xxjr-mmjv-4gpg>)
- [https://github.com/advisories/GHSA-xxjr-mmjv-4gpg](<https://github.com/advisories/GHSA-xxjr-mmjv-4gpg>)
- [https://nvd.nist.gov/vuln/detail/CVE-2025-13465](<https://nvd.nist.gov/vuln/detail/CVE-2025-13465>)
- [https://github.com/lodash/lodash/security/advisories/GHSA-xxjr-mmjv-4gpg](<https://github.com/lodash/lodash/security/advisories/GHSA-xxjr-mmjv-4gpg>)
- [https://github.com/lodash/lodash/commit/edadd452146f7e4bad4ea684e955708931d84d81](<https://github.com/lodash/lodash/commit/edadd452146f7e4bad4ea684e955708931d84d81>)
- [https://access.redhat.com/errata/RHSA-2026:41941](<https://access.redhat.com/errata/RHSA-2026:41941>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-xxjr-mmjv-4gpg](<https://github.com/advisories/GHSA-xxjr-mmjv-4gpg>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2025-13465](<https://nvd.nist.gov/vuln/detail/CVE-2025-13465>) |
| CVE.org (CNA: openjs) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2025-13465](<https://www.cve.org/CVERecord?id=CVE-2025-13465>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00025 · django 3.2.0: Django bypasses validation when using one form field to upload multiple files (CVE-2023-31047)

**Severity: CRITICAL** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00025
- **Title:** django 3.2.0: Django bypasses validation when using one form field to upload multiple files (CVE-2023-31047)
- **Severity:** CRITICAL
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Improper Input Validation)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django bypasses validation when using one form field to upload multiple files. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2a1, &lt;3.2.19.

**Classification and identifiers**

- **CWE:** [CWE-20](<https://cwe.mitre.org/data/definitions/20.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2023-31047](<https://nvd.nist.gov/vuln/detail/CVE-2023-31047>), [GHSA-r3xc-prgr-mg9p](<https://github.com/advisories/GHSA-r3xc-prgr-mg9p>), [PYSEC-2023-61](<https://osv.dev/vulnerability/PYSEC-2023-61>)
- **Mapping basis:**
  - CWE-20 (Improper Input Validation)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 9.8 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; source: CISA-ADP (via CVE.org), CVSS v3.1)
- **EPSS:** 0.01474 (1.47% estimated probability of exploitation in the next 30 days); percentile 74.12%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** CRITICAL
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2023-31047): Django bypasses validation when using one form field to upload multiple files. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Malformed Input Abuse
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1
- **Potential impact:** Depends on how the unvalidated input is used
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 1.5% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2a1, &lt;3.2.19
- **Fixed version(s):** 3.2.19, 4.1.9, 4.2.1
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-r3xc-prgr-mg9p", "PYSEC-2023-61"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.19 |
| fixed\_versions | \["3.2.19", "4.1.9", "4.2.1"\] |
| reasons | \["GHSA-r3xc-prgr-mg9p: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-61: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.19 or later.

**Risk**

- **Risk score:** 44.2 of 100 (custom prioritisation score; original severity CRITICAL)
- **Priority:** P3
- **Rationale:**
  - Base 98/100 from CVSS 9.8 (CISA-ADP (via CVE.org), CVSS v3.1)
  - \+0.4 exploitation: EPSS 0.015 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-r3xc-prgr-mg9p](<https://osv.dev/vulnerability/GHSA-r3xc-prgr-mg9p>)
- [https://osv.dev/vulnerability/PYSEC-2023-61](<https://osv.dev/vulnerability/PYSEC-2023-61>)
- [https://github.com/advisories/GHSA-r3xc-prgr-mg9p](<https://github.com/advisories/GHSA-r3xc-prgr-mg9p>)
- [https://nvd.nist.gov/vuln/detail/CVE-2023-31047](<https://nvd.nist.gov/vuln/detail/CVE-2023-31047>)
- [https://github.com/django/django/commit/21b1b1fc03e5f9e9f8c977ee6e35618dd3b353dd](<https://github.com/django/django/commit/21b1b1fc03e5f9e9f8c977ee6e35618dd3b353dd>)
- [https://github.com/django/django/commit/e7c3a2ccc3a562328600be05068ed9149e12ce64](<https://github.com/django/django/commit/e7c3a2ccc3a562328600be05068ed9149e12ce64>)
- [https://github.com/django/django/commit/eed53d0011622e70b936e203005f0e6f4ac48965](<https://github.com/django/django/commit/eed53d0011622e70b936e203005f0e6f4ac48965>)
- [https://www.djangoproject.com/weblog/2023/may/03/security-releases/](<https://www.djangoproject.com/weblog/2023/may/03/security-releases/>)
- [https://docs.djangoproject.com/en/4.2/releases/security/](<https://docs.djangoproject.com/en/4.2/releases/security/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)
- [https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/A45VKTUVQ2BN6D5ZLZGCM774R6QGFOHW/](<https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/A45VKTUVQ2BN6D5ZLZGCM774R6QGFOHW/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-r3xc-prgr-mg9p](<https://github.com/advisories/GHSA-r3xc-prgr-mg9p>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2023-61](<https://osv.dev/vulnerability/PYSEC-2023-61>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2023-31047](<https://www.cve.org/CVERecord?id=CVE-2023-31047>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00026 · next 12.0.0: Next.js: Unbounded next/image disk cache growth can exhaust storage (CVE-2026-27980)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00026
- **Title:** next 12.0.0: Next.js: Unbounded next/image disk cache growth can exhaust storage (CVE-2026-27980)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js: Unbounded next/image disk cache growth can exhaust storage. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=10.0.0, &lt;15.5.14.

**Classification and identifiers**

- **CWE:** [CWE-400](<https://cwe.mitre.org/data/definitions/400.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-27980](<https://nvd.nist.gov/vuln/detail/CVE-2026-27980>), [GHSA-3x4c-7xq6-9pq8](<https://github.com/advisories/GHSA-3x4c-7xq6-9pq8>)
- **Mapping basis:**
  - CWE-400 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 6.9 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N; source: GitHub\_M (via CVE.org), CVSS v4.0)
- **EPSS:** 0.00985 (0.98% estimated probability of exploitation in the next 30 days); percentile 61.23%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2026-27980): Next.js: Unbounded next/image disk cache growth can exhaust storage. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: LOW
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v4.0
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If exploited, this could lead to reduced service availability (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 1.0% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=10.0.0, &lt;15.5.14
- **Fixed version(s):** 15.5.14, 16.1.7
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-3x4c-7xq6-9pq8"\] |
| affected\_range | &gt;=10.0.0, &lt;15.5.14 |
| fixed\_versions | \["15.5.14", "16.1.7"\] |
| reasons | \["GHSA-3x4c-7xq6-9pq8: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;15.5.14"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 15.5.14 or later.

**Risk**

- **Risk score:** 43.7 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 69/100 from CVSS 6.9 (GitHub\_M (via CVE.org), CVSS v4.0)
  - \+0.3 exploitation: EPSS 0.010 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-3x4c-7xq6-9pq8](<https://osv.dev/vulnerability/GHSA-3x4c-7xq6-9pq8>)
- [https://github.com/advisories/GHSA-3x4c-7xq6-9pq8](<https://github.com/advisories/GHSA-3x4c-7xq6-9pq8>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-27980](<https://nvd.nist.gov/vuln/detail/CVE-2026-27980>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-3x4c-7xq6-9pq8](<https://github.com/vercel/next.js/security/advisories/GHSA-3x4c-7xq6-9pq8>)
- [https://github.com/vercel/next.js/commit/39eb8e0ac498b48855a0430fbf4c22276a73b4bd](<https://github.com/vercel/next.js/commit/39eb8e0ac498b48855a0430fbf4c22276a73b4bd>)
- [https://github.com/vercel/next.js](<https://github.com/vercel/next.js>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-3x4c-7xq6-9pq8](<https://github.com/advisories/GHSA-3x4c-7xq6-9pq8>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-27980](<https://www.cve.org/CVERecord?id=CVE-2026-27980>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00027 · next 12.0.0: Next.js Improper Middleware Redirect Handling Leads to SSRF (CVE-2025-57822)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00027
- **Title:** next 12.0.0: Next.js Improper Middleware Redirect Handling Leads to SSRF (CVE-2025-57822)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Server-Side Request Forgery (SSRF))
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js Improper Middleware Redirect Handling Leads to SSRF. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=0.9.9, &lt;14.2.32.

**Classification and identifiers**

- **CWE:** [CWE-918](<https://cwe.mitre.org/data/definitions/918.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A10:2021 Server-Side Request Forgery (SSRF)
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-664: Server Side Request Forgery](<https://capec.mitre.org/data/definitions/664.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2025-57822](<https://nvd.nist.gov/vuln/detail/CVE-2025-57822>), [GHSA-4342-x723-ch2f](<https://github.com/advisories/GHSA-4342-x723-ch2f>)
- **Mapping basis:**
  - CWE-918 (Server-Side Request Forgery (SSRF))
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 6.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.02359 (2.36% estimated probability of exploitation in the next 30 days); percentile 84.51%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2025-57822): Next.js Improper Middleware Redirect Handling Leads to SSRF. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Server-Side Request Forgery
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: LOW; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:**
  - Access to internal-only services
  - Disclosure of cloud instance credentials via metadata endpoints
  - Internal network scanning
- **Business impact:** If exploited, this could lead to exposure of data the system holds, limited unauthorized modification (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 2.4% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=0.9.9, &lt;14.2.32
- **Fixed version(s):** 14.2.32, 15.4.7
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-4342-x723-ch2f"\] |
| affected\_range | &gt;=0.9.9, &lt;14.2.32 |
| fixed\_versions | \["14.2.32", "15.4.7"\] |
| reasons | \["GHSA-4342-x723-ch2f: version 12.0.0 is inside the affected range &gt;=0.9.9, &lt;14.2.32"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 14.2.32 or later.

**Risk**

- **Risk score:** 41.7 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 65/100 from CVSS 6.5 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+0.7 exploitation: EPSS 0.024 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-4342-x723-ch2f](<https://osv.dev/vulnerability/GHSA-4342-x723-ch2f>)
- [https://github.com/advisories/GHSA-4342-x723-ch2f](<https://github.com/advisories/GHSA-4342-x723-ch2f>)
- [https://nvd.nist.gov/vuln/detail/CVE-2025-57822](<https://nvd.nist.gov/vuln/detail/CVE-2025-57822>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-4342-x723-ch2f](<https://github.com/vercel/next.js/security/advisories/GHSA-4342-x723-ch2f>)
- [https://github.com/vercel/next.js/commit/9c9aaed5bb9338ef31b0517ccf0ab4414f2093d8](<https://github.com/vercel/next.js/commit/9c9aaed5bb9338ef31b0517ccf0ab4414f2093d8>)
- [https://github.com/vercel/next.js](<https://github.com/vercel/next.js>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-4342-x723-ch2f](<https://github.com/advisories/GHSA-4342-x723-ch2f>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2025-57822](<https://www.cve.org/CVERecord?id=CVE-2025-57822>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00028 · next 12.0.0: Next.js: HTTP request smuggling in rewrites (CVE-2026-29057)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00028
- **Title:** next 12.0.0: Next.js: HTTP request smuggling in rewrites (CVE-2026-29057)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js: HTTP request smuggling in rewrites. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=9.5.0, &lt;15.5.13.

**Classification and identifiers**

- **CWE:** [CWE-444](<https://cwe.mitre.org/data/definitions/444.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A04:2021 Insecure Design
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-29057](<https://nvd.nist.gov/vuln/detail/CVE-2026-29057>), [GHSA-ggv3-7p47-pfv8](<https://github.com/advisories/GHSA-ggv3-7p47-pfv8>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-444
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 6.3 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N; source: GitHub\_M (via CVE.org), CVSS v4.0)
- **EPSS:** 0.00615 (0.61% estimated probability of exploitation in the next 30 days); percentile 43.79%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2026-29057): Next.js: HTTP request smuggling in rewrites. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: LOW; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v4.0
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If exploited, this could lead to limited exposure of data, limited unauthorized modification (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 0.6% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=9.5.0, &lt;15.5.13
- **Fixed version(s):** 15.5.13, 16.1.7
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-ggv3-7p47-pfv8"\] |
| affected\_range | &gt;=9.5.0, &lt;15.5.13 |
| fixed\_versions | \["15.5.13", "16.1.7"\] |
| reasons | \["GHSA-ggv3-7p47-pfv8: version 12.0.0 is inside the affected range &gt;=9.5.0, &lt;15.5.13"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 15.5.13 or later.

**Risk**

- **Risk score:** 40.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 63/100 from CVSS 6.3 (GitHub\_M (via CVE.org), CVSS v4.0)
  - \+0.2 exploitation: EPSS 0.006 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-ggv3-7p47-pfv8](<https://osv.dev/vulnerability/GHSA-ggv3-7p47-pfv8>)
- [https://github.com/advisories/GHSA-ggv3-7p47-pfv8](<https://github.com/advisories/GHSA-ggv3-7p47-pfv8>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-29057](<https://nvd.nist.gov/vuln/detail/CVE-2026-29057>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-ggv3-7p47-pfv8](<https://github.com/vercel/next.js/security/advisories/GHSA-ggv3-7p47-pfv8>)
- [https://github.com/vercel/next.js/commit/dc98c04f376c6a1df76ec3e0a2d07edf4abdabd6](<https://github.com/vercel/next.js/commit/dc98c04f376c6a1df76ec3e0a2d07edf4abdabd6>)
- [https://github.com/vercel/next.js](<https://github.com/vercel/next.js>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-ggv3-7p47-pfv8](<https://github.com/advisories/GHSA-ggv3-7p47-pfv8>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-29057](<https://www.cve.org/CVERecord?id=CVE-2026-29057>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00034 · next 12.0.0: Next.js: Cross-client response injection and disclosure in self-hosted Next.js applications forwarding fetched responses (CVE-2026-119348)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00034
- **Title:** next 12.0.0: Next.js: Cross-client response injection and disclosure in self-hosted Next.js applications forwarding fetched responses (CVE-2026-119348)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js: Cross-client response injection and disclosure in self-hosted Next.js applications forwarding fetched responses. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &lt;15.5.29.

**Classification and identifiers**

- **CWE:** [CWE-444](<https://cwe.mitre.org/data/definitions/444.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A04:2021 Insecure Design
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-119348](<https://nvd.nist.gov/vuln/detail/CVE-2026-119348>), [GHSA-pc58-hwjq-p385](<https://github.com/advisories/GHSA-pc58-hwjq-p385>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-444
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 6.3 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N; source: GitHub\_M (via CVE.org), CVSS v4.0)
- **EPSS:** 0.00488 (0.49% estimated probability of exploitation in the next 30 days); percentile 34.78%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2026-119348): Next.js: Cross-client response injection and disclosure in self-hosted Next.js applications forwarding fetched responses. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: LOW; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v4.0
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If exploited, this could lead to limited exposure of data, limited unauthorized modification (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 0.5% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &lt;15.5.29
- **Fixed version(s):** 15.5.29, 16.4.5
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-pc58-hwjq-p385"\] |
| affected\_range | &lt;15.5.29 |
| fixed\_versions | \["15.5.29", "16.4.5"\] |
| reasons | \["GHSA-pc58-hwjq-p385: version 12.0.0 is inside the affected range &lt;15.5.29"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 15.5.29 or later.

**Risk**

- **Risk score:** 39.9 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 63/100 from CVSS 6.3 (GitHub\_M (via CVE.org), CVSS v4.0)
  - \+0.1 exploitation: EPSS 0.005 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-pc58-hwjq-p385](<https://osv.dev/vulnerability/GHSA-pc58-hwjq-p385>)
- [https://github.com/advisories/GHSA-pc58-hwjq-p385](<https://github.com/advisories/GHSA-pc58-hwjq-p385>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-119348](<https://nvd.nist.gov/vuln/detail/CVE-2026-119348>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-pc58-hwjq-p385](<https://github.com/vercel/next.js/security/advisories/GHSA-pc58-hwjq-p385>)
- [https://github.com/vercel/next.js/commit/2842833be3a5a1e5fef0c5fb8c96df74742eef2a](<https://github.com/vercel/next.js/commit/2842833be3a5a1e5fef0c5fb8c96df74742eef2a>)
- [https://github.com/vercel/next.js/commit/848ec29a3fbe68c02edb022efe19b04356997c32](<https://github.com/vercel/next.js/commit/848ec29a3fbe68c02edb022efe19b04356997c32>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-pc58-hwjq-p385](<https://github.com/advisories/GHSA-pc58-hwjq-p385>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-119348](<https://www.cve.org/CVERecord?id=CVE-2026-119348>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00035 · django 3.2.0: Django vulnerable to Reflected File Download attack (CVE-2022-36359)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00035
- **Title:** django 3.2.0: Django vulnerable to Reflected File Download attack (CVE-2022-36359)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Inclusion of Functionality from Untrusted Source)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django vulnerable to Reflected File Download attack. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;3.2.15.

**Classification and identifiers**

- **CWE:** [CWE-494](<https://cwe.mitre.org/data/definitions/494.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A08:2021 Software and Data Integrity Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1195.001: Supply Chain Compromise: Compromise Software Dependencies and Development Tools](<https://attack.mitre.org/techniques/T1195/001/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2022-36359](<https://nvd.nist.gov/vuln/detail/CVE-2022-36359>), [GHSA-8x94-hmjh-97hq](<https://github.com/advisories/GHSA-8x94-hmjh-97hq>), [PYSEC-2022-245](<https://osv.dev/vulnerability/PYSEC-2022-245>)
- **Mapping basis:**
  - CWE-494 (Inclusion of Functionality from Untrusted Source)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 8.8 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H; source: OSV advisory GHSA-8x94-hmjh-97hq)
- **EPSS:** 0.00789 (0.79% estimated probability of exploitation in the next 30 days); percentile 52.83%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2022-36359): Django vulnerable to Reflected File Download attack. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Supply Chain Compromise
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - Requires a user to take an action (CVSS UI:R)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from OSV advisory GHSA-8x94-hmjh-97hq
- **Potential impact:** Execution of attacker-supplied code if the source or transport is compromised
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from OSV advisory GHSA-8x94-hmjh-97hq).
- **Impact stated by the scanner:** EPSS estimates a 0.8% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;3.2.15
- **Fixed version(s):** 3.2.15, 4.0.7
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-8x94-hmjh-97hq", "PYSEC-2022-245"\] |
| affected\_range | &lt;3.2.15 |
| fixed\_versions | \["3.2.15", "4.0.7"\] |
| reasons | \["GHSA-8x94-hmjh-97hq: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-245: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.15 or later.

**Risk**

- **Risk score:** 39.8 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 88/100 from CVSS 8.8 (OSV advisory GHSA-8x94-hmjh-97hq)
  - \+0.2 exploitation: EPSS 0.008 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-8x94-hmjh-97hq](<https://osv.dev/vulnerability/GHSA-8x94-hmjh-97hq>)
- [https://osv.dev/vulnerability/PYSEC-2022-245](<https://osv.dev/vulnerability/PYSEC-2022-245>)
- [https://github.com/advisories/GHSA-8x94-hmjh-97hq](<https://github.com/advisories/GHSA-8x94-hmjh-97hq>)
- [https://nvd.nist.gov/vuln/detail/CVE-2022-36359](<https://nvd.nist.gov/vuln/detail/CVE-2022-36359>)
- [https://github.com/django/django/commit/b3e4494d759202a3b6bf247fd34455bf13be5b80](<https://github.com/django/django/commit/b3e4494d759202a3b6bf247fd34455bf13be5b80>)
- [https://github.com/django/django/commit/b7d9529cbe0af4adabb6ea5d01ed8dcce3668fb3](<https://github.com/django/django/commit/b7d9529cbe0af4adabb6ea5d01ed8dcce3668fb3>)
- [https://github.com/django/django/commit/bd062445cffd3f6cc6dcd20d13e2abed818fa173](<https://github.com/django/django/commit/bd062445cffd3f6cc6dcd20d13e2abed818fa173>)
- [https://docs.djangoproject.com/en/4.0/releases/security/](<https://docs.djangoproject.com/en/4.0/releases/security/>)
- [https://www.djangoproject.com/weblog/2022/aug/03/security-releases/](<https://www.djangoproject.com/weblog/2022/aug/03/security-releases/>)
- [https://groups.google.com/g/django-announce/c/8cz--gvaJr4](<https://groups.google.com/g/django-announce/c/8cz--gvaJr4>)
- [http://www.openwall.com/lists/oss-security/2022/08/03/1](<http://www.openwall.com/lists/oss-security/2022/08/03/1>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-8x94-hmjh-97hq](<https://github.com/advisories/GHSA-8x94-hmjh-97hq>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2022-245](<https://osv.dev/vulnerability/PYSEC-2022-245>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2022-36359](<https://www.cve.org/CVERecord?id=CVE-2022-36359>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00036 · django 3.2.0: Django GeoDjango spatial lookups allow file writes and outbound requests through GDAL raster parsing (CVE-2026-15307)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00036
- **Title:** django 3.2.0: Django GeoDjango spatial lookups allow file writes and outbound requests through GDAL raster parsing (CVE-2026-15307)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Path Traversal)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django GeoDjango spatial lookups allow file writes and outbound requests through GDAL raster parsing. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;5.2.17.

**Classification and identifiers**

- **CWE:** [CWE-73](<https://cwe.mitre.org/data/definitions/73.html>), [CWE-918](<https://cwe.mitre.org/data/definitions/918.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A04:2021 Insecure Design, A10:2021 Server-Side Request Forgery (SSRF)
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-126: Path Traversal](<https://capec.mitre.org/data/definitions/126.html>), [CAPEC-664: Server Side Request Forgery](<https://capec.mitre.org/data/definitions/664.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-15307](<https://nvd.nist.gov/vuln/detail/CVE-2026-15307>), [GHSA-wvqv-fj8w-qmhm](<https://github.com/advisories/GHSA-wvqv-fj8w-qmhm>), [PYSEC-2026-4035](<https://osv.dev/vulnerability/PYSEC-2026-4035>)
- **Mapping basis:**
  - CWE-73 (Path Traversal)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 8.7 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N; source: DSF (via CVE.org), CVSS v4.0)
- **EPSS:** 0.01167 (1.17% estimated probability of exploitation in the next 30 days); percentile 67.21%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** DSF
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2026-15307): Django GeoDjango spatial lookups allow file writes and outbound requests through GDAL raster parsing. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Directory Traversal
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - Requires a low-privileged account (CVSS PR:L)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: CVSS vector from DSF (via CVE.org), CVSS v4.0
- **Potential impact:**
  - Disclosure of files readable by the application
  - Overwrite or deletion of files where the path is written to
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: CVSS vector from DSF (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 1.2% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;5.2.17
- **Fixed version(s):** 5.2.17, 6.0.8
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-wvqv-fj8w-qmhm", "PYSEC-2026-4035"\] |
| affected\_range | &lt;5.2.17 |
| fixed\_versions | \["5.2.17", "6.0.8"\] |
| reasons | \["GHSA-wvqv-fj8w-qmhm: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2026-4035: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 5.2.17 or later.

**Risk**

- **Risk score:** 39.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 87/100 from CVSS 8.7 (DSF (via CVE.org), CVSS v4.0)
  - \+0.4 exploitation: EPSS 0.012 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-wvqv-fj8w-qmhm](<https://osv.dev/vulnerability/GHSA-wvqv-fj8w-qmhm>)
- [https://osv.dev/vulnerability/PYSEC-2026-4035](<https://osv.dev/vulnerability/PYSEC-2026-4035>)
- [https://github.com/advisories/GHSA-wvqv-fj8w-qmhm](<https://github.com/advisories/GHSA-wvqv-fj8w-qmhm>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-15307](<https://nvd.nist.gov/vuln/detail/CVE-2026-15307>)
- [https://github.com/django/django/commit/115ffd0463a765ab1cc93de18e94b5459b8a300e](<https://github.com/django/django/commit/115ffd0463a765ab1cc93de18e94b5459b8a300e>)
- [https://github.com/django/django/commit/208f80cb682868b584ed0a78f23e4ba6304212aa](<https://github.com/django/django/commit/208f80cb682868b584ed0a78f23e4ba6304212aa>)
- [https://github.com/django/django/commit/39b3e2d0c743a338def6c473086ebc06865e86b6](<https://github.com/django/django/commit/39b3e2d0c743a338def6c473086ebc06865e86b6>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-wvqv-fj8w-qmhm](<https://github.com/advisories/GHSA-wvqv-fj8w-qmhm>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2026-4035](<https://osv.dev/vulnerability/PYSEC-2026-4035>) |
| CVE.org (CNA: DSF) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-15307](<https://www.cve.org/CVERecord?id=CVE-2026-15307>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00037 · next 12.0.0: Next.js Affected by Cache Key Confusion for Image Optimization API Routes (CVE-2025-57752)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00037
- **Title:** next 12.0.0: Next.js Affected by Cache Key Confusion for Image Optimization API Routes (CVE-2025-57752)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js Affected by Cache Key Confusion for Image Optimization API Routes. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=0.9.9, &lt;14.2.31.

**Classification and identifiers**

- **CWE:** [CWE-524](<https://cwe.mitre.org/data/definitions/524.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2025-57752](<https://nvd.nist.gov/vuln/detail/CVE-2025-57752>), [GHSA-g5qg-72qw-gw5v](<https://github.com/advisories/GHSA-g5qg-72qw-gw5v>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-524
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 6.2 (CVSS version: 3.1; vector: CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.00333 (0.33% estimated probability of exploitation in the next 30 days); percentile 18.97%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2025-57752): Next.js Affected by Cache Key Confusion for Image Optimization API Routes. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Requires local access to the system (CVSS AV:L)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If exploited, this could lead to exposure of data the system holds (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 0.3% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=0.9.9, &lt;14.2.31
- **Fixed version(s):** 14.2.31, 15.4.5
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-g5qg-72qw-gw5v"\] |
| affected\_range | &gt;=0.9.9, &lt;14.2.31 |
| fixed\_versions | \["14.2.31", "15.4.5"\] |
| reasons | \["GHSA-g5qg-72qw-gw5v: version 12.0.0 is inside the affected range &gt;=0.9.9, &lt;14.2.31"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 14.2.31 or later.

**Risk**

- **Risk score:** 39.3 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 62/100 from CVSS 6.2 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+0.1 exploitation: EPSS 0.003 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-g5qg-72qw-gw5v](<https://osv.dev/vulnerability/GHSA-g5qg-72qw-gw5v>)
- [https://github.com/advisories/GHSA-g5qg-72qw-gw5v](<https://github.com/advisories/GHSA-g5qg-72qw-gw5v>)
- [https://nvd.nist.gov/vuln/detail/CVE-2025-57752](<https://nvd.nist.gov/vuln/detail/CVE-2025-57752>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-g5qg-72qw-gw5v](<https://github.com/vercel/next.js/security/advisories/GHSA-g5qg-72qw-gw5v>)
- [https://github.com/vercel/next.js/pull/82114](<https://github.com/vercel/next.js/pull/82114>)
- [https://github.com/vercel/next.js/commit/6b12c60c61ee80cb0443ccd20de82ca9b4422ddd](<https://github.com/vercel/next.js/commit/6b12c60c61ee80cb0443ccd20de82ca9b4422ddd>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-g5qg-72qw-gw5v](<https://github.com/advisories/GHSA-g5qg-72qw-gw5v>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2025-57752](<https://www.cve.org/CVERecord?id=CVE-2025-57752>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00038 · next 12.0.0: Denial of Service Vulnerability in next.js (CVE-2022-21721)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00038
- **Title:** next 12.0.0: Denial of Service Vulnerability in next.js (CVE-2022-21721)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Improper Input Validation)
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Denial of Service Vulnerability in next.js. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=12.0.0, &lt;12.0.9.

**Classification and identifiers**

- **CWE:** [CWE-20](<https://cwe.mitre.org/data/definitions/20.html>), [CWE-400](<https://cwe.mitre.org/data/definitions/400.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2022-21721](<https://nvd.nist.gov/vuln/detail/CVE-2022-21721>), [GHSA-wr66-vrwm-5g5x](<https://github.com/advisories/GHSA-wr66-vrwm-5g5x>)
- **Mapping basis:**
  - CWE-20 (Improper Input Validation)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 5.9 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.02062 (2.06% estimated probability of exploitation in the next 30 days); percentile 82.03%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2022-21721): Denial of Service Vulnerability in next.js. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Malformed Input Abuse
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:** Depends on how the unvalidated input is used
- **Business impact:** If exploited, this could lead to loss of service availability (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 2.1% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=12.0.0, &lt;12.0.9
- **Fixed version(s):** 12.0.9
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-wr66-vrwm-5g5x"\] |
| affected\_range | &gt;=12.0.0, &lt;12.0.9 |
| fixed\_versions | \["12.0.9"\] |
| reasons | \["GHSA-wr66-vrwm-5g5x: version 12.0.0 is inside the affected range &gt;=12.0.0, &lt;12.0.9"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 12.0.9 or later.

**Risk**

- **Risk score:** 38.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 59/100 from CVSS 5.9 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+0.6 exploitation: EPSS 0.021 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-wr66-vrwm-5g5x](<https://osv.dev/vulnerability/GHSA-wr66-vrwm-5g5x>)
- [https://github.com/advisories/GHSA-wr66-vrwm-5g5x](<https://github.com/advisories/GHSA-wr66-vrwm-5g5x>)
- [https://nvd.nist.gov/vuln/detail/CVE-2022-21721](<https://nvd.nist.gov/vuln/detail/CVE-2022-21721>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-wr66-vrwm-5g5x](<https://github.com/vercel/next.js/security/advisories/GHSA-wr66-vrwm-5g5x>)
- [https://github.com/vercel/next.js/pull/33503](<https://github.com/vercel/next.js/pull/33503>)
- [https://github.com/vercel/next.js](<https://github.com/vercel/next.js>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-wr66-vrwm-5g5x](<https://github.com/advisories/GHSA-wr66-vrwm-5g5x>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2022-21721](<https://www.cve.org/CVERecord?id=CVE-2022-21721>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00039 · next 12.0.0: Improper CSP in Image Optimization API for Next.js versions between 10.0.0 and 12.1.0 (CVE-2022-23646)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00039
- **Title:** next 12.0.0: Improper CSP in Image Optimization API for Next.js versions between 10.0.0 and 12.1.0 (CVE-2022-23646)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Improper CSP in Image Optimization API for Next.js versions between 10.0.0 and 12.1.0. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=10.0.0, &lt;12.1.0.

**Classification and identifiers**

- **CWE:** [CWE-451](<https://cwe.mitre.org/data/definitions/451.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A04:2021 Insecure Design
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2022-23646](<https://nvd.nist.gov/vuln/detail/CVE-2022-23646>), [GHSA-fmvm-x8mv-47mj](<https://github.com/advisories/GHSA-fmvm-x8mv-47mj>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-451
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 5.9 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.01780 (1.78% estimated probability of exploitation in the next 30 days); percentile 78.78%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2022-23646): Improper CSP in Image Optimization API for Next.js versions between 10.0.0 and 12.1.0. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: HIGH; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If exploited, this could lead to unauthorized modification of data or behaviour (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 1.8% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=10.0.0, &lt;12.1.0
- **Fixed version(s):** 12.1.0
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-fmvm-x8mv-47mj"\] |
| affected\_range | &gt;=10.0.0, &lt;12.1.0 |
| fixed\_versions | \["12.1.0"\] |
| reasons | \["GHSA-fmvm-x8mv-47mj: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;12.1.0"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 12.1.0 or later.

**Risk**

- **Risk score:** 37.9 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 59/100 from CVSS 5.9 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+0.5 exploitation: EPSS 0.018 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-fmvm-x8mv-47mj](<https://osv.dev/vulnerability/GHSA-fmvm-x8mv-47mj>)
- [https://github.com/advisories/GHSA-fmvm-x8mv-47mj](<https://github.com/advisories/GHSA-fmvm-x8mv-47mj>)
- [https://nvd.nist.gov/vuln/detail/CVE-2022-23646](<https://nvd.nist.gov/vuln/detail/CVE-2022-23646>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-fmvm-x8mv-47mj](<https://github.com/vercel/next.js/security/advisories/GHSA-fmvm-x8mv-47mj>)
- [https://github.com/vercel/next.js/pull/34075](<https://github.com/vercel/next.js/pull/34075>)
- [https://github.com/vercel/next.js](<https://github.com/vercel/next.js>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-fmvm-x8mv-47mj](<https://github.com/advisories/GHSA-fmvm-x8mv-47mj>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2022-23646](<https://www.cve.org/CVERecord?id=CVE-2022-23646>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00040 · next 12.0.0: Denial of Service condition in Next.js image optimization (CVE-2024-47831)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00040
- **Title:** next 12.0.0: Denial of Service condition in Next.js image optimization (CVE-2024-47831)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Denial of Service condition in Next.js image optimization. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=10.0.0, &lt;14.2.7.

**Classification and identifiers**

- **CWE:** [CWE-674](<https://cwe.mitre.org/data/definitions/674.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2024-47831](<https://nvd.nist.gov/vuln/detail/CVE-2024-47831>), [GHSA-g77x-44xx-532m](<https://github.com/advisories/GHSA-g77x-44xx-532m>)
- **Mapping basis:**
  - CWE-674 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 5.9 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.01104 (1.10% estimated probability of exploitation in the next 30 days); percentile 65.42%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2024-47831): Denial of Service condition in Next.js image optimization. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If exploited, this could lead to loss of service availability (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 1.1% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=10.0.0, &lt;14.2.7
- **Fixed version(s):** 14.2.7
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-g77x-44xx-532m"\] |
| affected\_range | &gt;=10.0.0, &lt;14.2.7 |
| fixed\_versions | \["14.2.7"\] |
| reasons | \["GHSA-g77x-44xx-532m: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;14.2.7"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 14.2.7 or later.

**Risk**

- **Risk score:** 37.7 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 59/100 from CVSS 5.9 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+0.3 exploitation: EPSS 0.011 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-g77x-44xx-532m](<https://osv.dev/vulnerability/GHSA-g77x-44xx-532m>)
- [https://github.com/advisories/GHSA-g77x-44xx-532m](<https://github.com/advisories/GHSA-g77x-44xx-532m>)
- [https://nvd.nist.gov/vuln/detail/CVE-2024-47831](<https://nvd.nist.gov/vuln/detail/CVE-2024-47831>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-g77x-44xx-532m](<https://github.com/vercel/next.js/security/advisories/GHSA-g77x-44xx-532m>)
- [https://github.com/vercel/next.js/commit/d11cbc9ff0b1aaefabcba9afe1e562e0b1fde65a](<https://github.com/vercel/next.js/commit/d11cbc9ff0b1aaefabcba9afe1e562e0b1fde65a>)
- [https://github.com/vercel/next.js](<https://github.com/vercel/next.js>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-g77x-44xx-532m](<https://github.com/advisories/GHSA-g77x-44xx-532m>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2024-47831](<https://www.cve.org/CVERecord?id=CVE-2024-47831>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00041 · next 12.0.0: Next.js has a Denial of Service in the Image Optimization API (CVE-2026-44577)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00041
- **Title:** next 12.0.0: Next.js has a Denial of Service in the Image Optimization API (CVE-2026-44577)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Missing Resource Limits)
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js has a Denial of Service in the Image Optimization API. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=10.0.0, &lt;15.5.16.

**Classification and identifiers**

- **CWE:** [CWE-770](<https://cwe.mitre.org/data/definitions/770.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-44577](<https://nvd.nist.gov/vuln/detail/CVE-2026-44577>), [GHSA-h64f-5h5j-jqjh](<https://github.com/advisories/GHSA-h64f-5h5j-jqjh>)
- **Mapping basis:**
  - CWE-770 (Missing Resource Limits)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 5.9 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.00943 (0.94% estimated probability of exploitation in the next 30 days); percentile 59.56%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2026-44577): Next.js has a Denial of Service in the Image Optimization API. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:** Degraded availability of co-located workloads
- **Business impact:** If exploited, this could lead to loss of service availability (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 0.9% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=10.0.0, &lt;15.5.16
- **Fixed version(s):** 15.5.16, 16.2.5
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-h64f-5h5j-jqjh"\] |
| affected\_range | &gt;=10.0.0, &lt;15.5.16 |
| fixed\_versions | \["15.5.16", "16.2.5"\] |
| reasons | \["GHSA-h64f-5h5j-jqjh: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;15.5.16"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 15.5.16 or later.

**Risk**

- **Risk score:** 37.7 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 59/100 from CVSS 5.9 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+0.3 exploitation: EPSS 0.009 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-h64f-5h5j-jqjh](<https://osv.dev/vulnerability/GHSA-h64f-5h5j-jqjh>)
- [https://github.com/advisories/GHSA-h64f-5h5j-jqjh](<https://github.com/advisories/GHSA-h64f-5h5j-jqjh>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-44577](<https://nvd.nist.gov/vuln/detail/CVE-2026-44577>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-h64f-5h5j-jqjh](<https://github.com/vercel/next.js/security/advisories/GHSA-h64f-5h5j-jqjh>)
- [https://github.com/vercel/next.js](<https://github.com/vercel/next.js>)
- [https://github.com/vercel/next.js/releases/tag/v15.5.16](<https://github.com/vercel/next.js/releases/tag/v15.5.16>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-h64f-5h5j-jqjh](<https://github.com/advisories/GHSA-h64f-5h5j-jqjh>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-44577](<https://www.cve.org/CVERecord?id=CVE-2026-44577>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00042 · next 12.0.0: Next.js self-hosted applications vulnerable to DoS via Image Optimizer remotePatterns configuration (CVE-2025-59471)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00042
- **Title:** next 12.0.0: Next.js self-hosted applications vulnerable to DoS via Image Optimizer remotePatterns configuration (CVE-2025-59471)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js self-hosted applications vulnerable to DoS via Image Optimizer remotePatterns configuration. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=10.0.0, &lt;15.5.10.

**Classification and identifiers**

- **CWE:** [CWE-400](<https://cwe.mitre.org/data/definitions/400.html>), [CWE-770](<https://cwe.mitre.org/data/definitions/770.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2025-59471](<https://nvd.nist.gov/vuln/detail/CVE-2025-59471>), [GHSA-9g9p-9gw9-jx7f](<https://github.com/advisories/GHSA-9g9p-9gw9-jx7f>)
- **Mapping basis:**
  - CWE-400 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 5.9 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H; source: hackerone (via CVE.org), CVSS v3.1)
- **EPSS:** 0.00574 (0.57% estimated probability of exploitation in the next 30 days); percentile 41.36%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** hackerone
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2025-59471): Next.js self-hosted applications vulnerable to DoS via Image Optimizer remotePatterns configuration. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from hackerone (via CVE.org), CVSS v3.1
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If exploited, this could lead to loss of service availability (rating basis: CVSS vector from hackerone (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 0.6% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=10.0.0, &lt;15.5.10
- **Fixed version(s):** 15.5.10, 16.1.5
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-9g9p-9gw9-jx7f"\] |
| affected\_range | &gt;=10.0.0, &lt;15.5.10 |
| fixed\_versions | \["15.5.10", "16.1.5"\] |
| reasons | \["GHSA-9g9p-9gw9-jx7f: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;15.5.10"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 15.5.10 or later.

**Risk**

- **Risk score:** 37.6 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 59/100 from CVSS 5.9 (hackerone (via CVE.org), CVSS v3.1)
  - \+0.2 exploitation: EPSS 0.006 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-9g9p-9gw9-jx7f](<https://osv.dev/vulnerability/GHSA-9g9p-9gw9-jx7f>)
- [https://github.com/advisories/GHSA-9g9p-9gw9-jx7f](<https://github.com/advisories/GHSA-9g9p-9gw9-jx7f>)
- [https://nvd.nist.gov/vuln/detail/CVE-2025-59471](<https://nvd.nist.gov/vuln/detail/CVE-2025-59471>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-9g9p-9gw9-jx7f](<https://github.com/vercel/next.js/security/advisories/GHSA-9g9p-9gw9-jx7f>)
- [https://github.com/vercel/next.js/commit/500ec83743639addceaede95e95913398975156c](<https://github.com/vercel/next.js/commit/500ec83743639addceaede95e95913398975156c>)
- [https://github.com/vercel/next.js/commit/e5b834d208fe0edf64aa26b5d76dcf6a176500ec](<https://github.com/vercel/next.js/commit/e5b834d208fe0edf64aa26b5d76dcf6a176500ec>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-9g9p-9gw9-jx7f](<https://github.com/advisories/GHSA-9g9p-9gw9-jx7f>) |
| CVE.org (CNA: hackerone) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2025-59471](<https://www.cve.org/CVERecord?id=CVE-2025-59471>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00043 · minimist 0.0.8: Prototype Pollution in minimist (CVE-2020-7598)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00043
- **Title:** minimist 0.0.8: Prototype Pollution in minimist (CVE-2020-7598)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Prototype Pollution)
- **Affected asset:** npm:minimist@0.0.8
- **Affected component:** Dependency: minimist@0.0.8 \[npm\]
- **Location:** frontend/package-lock.json:18
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Prototype Pollution in minimist. Version 0.0.8 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &lt;0.2.1.

**Classification and identifiers**

- **CWE:** [CWE-1321](<https://cwe.mitre.org/data/definitions/1321.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2020-7598](<https://nvd.nist.gov/vuln/detail/CVE-2020-7598>), [GHSA-vh95-rmgr-6w4m](<https://github.com/advisories/GHSA-vh95-rmgr-6w4m>)
- **Mapping basis:**
  - CWE-1321 (Prototype Pollution)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 5.6 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.01931 (1.93% estimated probability of exploitation in the next 30 days); percentile 80.67%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** snyk
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** minimist 0.0.8 is affected by a published vulnerability (CVE-2020-7598): Prototype Pollution in minimist. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Object Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: LOW; Availability: LOW
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:**
  - Tampering with application logic
  - Denial of service
  - Code execution in combination with a suitable gadget
- **Business impact:** If exploited, this could lead to limited exposure of data, limited unauthorized modification, reduced service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 1.9% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** minimist
- **Installed version:** 0.0.8
- **Affected version range:** &lt;0.2.1
- **Fixed version(s):** 0.2.1, 1.2.3
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency minimist 0.0.8 (at frontend/package-lock.json:18)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **MANIFEST**: declared dependency minimist 0.0.8 (at frontend/package.json:7)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | false |
| parents | \[\] |

3. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-vh95-rmgr-6w4m"\] |
| affected\_range | &lt;0.2.1 |
| fixed\_versions | \["0.2.1", "1.2.3"\] |
| reasons | \["GHSA-vh95-rmgr-6w4m: version 0.0.8 is inside the affected range &lt;0.2.1"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade minimist to 0.2.1 or later.

**Risk**

- **Risk score:** 36.2 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 56/100 from CVSS 5.6 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+0.6 exploitation: EPSS 0.019 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-vh95-rmgr-6w4m](<https://osv.dev/vulnerability/GHSA-vh95-rmgr-6w4m>)
- [https://github.com/advisories/GHSA-vh95-rmgr-6w4m](<https://github.com/advisories/GHSA-vh95-rmgr-6w4m>)
- [https://nvd.nist.gov/vuln/detail/CVE-2020-7598](<https://nvd.nist.gov/vuln/detail/CVE-2020-7598>)
- [https://github.com/minimistjs/minimist/commit/10bd4cdf49d9686d48214be9d579a9cdfda37c68](<https://github.com/minimistjs/minimist/commit/10bd4cdf49d9686d48214be9d579a9cdfda37c68>)
- [https://github.com/minimistjs/minimist/commit/38a4d1caead72ef99e824bb420a2528eec03d9ab](<https://github.com/minimistjs/minimist/commit/38a4d1caead72ef99e824bb420a2528eec03d9ab>)
- [https://github.com/minimistjs/minimist/commit/4cf1354839cb972e38496d35e12f806eea92c11f\#diff-a1e0ee62c91705696ddb71aa30ad4f95](<https://github.com/minimistjs/minimist/commit/4cf1354839cb972e38496d35e12f806eea92c11f#diff-a1e0ee62c91705696ddb71aa30ad4f95>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-vh95-rmgr-6w4m](<https://github.com/advisories/GHSA-vh95-rmgr-6w4m>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2020-7598](<https://nvd.nist.gov/vuln/detail/CVE-2020-7598>) |
| CVE.org (CNA: snyk) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2020-7598](<https://www.cve.org/CVERecord?id=CVE-2020-7598>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00044 · lodash 4.17.15: Regular Expression Denial of Service (ReDoS) in lodash (CVE-2020-28500)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00044
- **Title:** lodash 4.17.15: Regular Expression Denial of Service (ReDoS) in lodash (CVE-2020-28500)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Inefficient Regular Expression (ReDoS))
- **Affected asset:** npm:lodash@4.17.15
- **Affected component:** Dependency: lodash@4.17.15 \[npm\]
- **Location:** frontend/package-lock.json:13
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Regular Expression Denial of Service (ReDoS) in lodash. Version 4.17.15 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=4.0.0, &lt;4.17.21.

**Classification and identifiers**

- **CWE:** [CWE-1333](<https://cwe.mitre.org/data/definitions/1333.html>), [CWE-400](<https://cwe.mitre.org/data/definitions/400.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** [CAPEC-492: Regular Expression Exponential Blowup](<https://capec.mitre.org/data/definitions/492.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2020-28500](<https://nvd.nist.gov/vuln/detail/CVE-2020-28500>), [GHSA-29mw-wpgm-hmr9](<https://github.com/advisories/GHSA-29mw-wpgm-hmr9>)
- **Mapping basis:**
  - CWE-1333 (Inefficient Regular Expression (ReDoS))
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 5.3 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.07424 (7.42% estimated probability of exploitation in the next 30 days); percentile 95.21%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** snyk
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** lodash 4.17.15 is affected by a published vulnerability (CVE-2020-28500): Regular Expression Denial of Service (ReDoS) in lodash. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: LOW
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If exploited, this could lead to reduced service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 7.4% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** lodash
- **Installed version:** 4.17.15
- **Affected version range:** &gt;=4.0.0, &lt;4.17.21
- **Fixed version(s):** 4.17.21
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency lodash 4.17.15 (at frontend/package-lock.json:13)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-29mw-wpgm-hmr9"\] |
| affected\_range | &gt;=4.0.0, &lt;4.17.21 |
| fixed\_versions | \["4.17.21"\] |
| reasons | \["GHSA-29mw-wpgm-hmr9: version 4.17.15 is inside the affected range &gt;=4.0.0, &lt;4.17.21"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade lodash to 4.17.21 or later.

**Risk**

- **Risk score:** 36.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P3
- **Rationale:**
  - Base 53/100 from CVSS 5.3 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+2.2 exploitation: EPSS 0.074 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-29mw-wpgm-hmr9](<https://osv.dev/vulnerability/GHSA-29mw-wpgm-hmr9>)
- [https://github.com/advisories/GHSA-29mw-wpgm-hmr9](<https://github.com/advisories/GHSA-29mw-wpgm-hmr9>)
- [https://nvd.nist.gov/vuln/detail/CVE-2020-28500](<https://nvd.nist.gov/vuln/detail/CVE-2020-28500>)
- [https://github.com/github/advisory-database/pull/6139](<https://github.com/github/advisory-database/pull/6139>)
- [https://github.com/lodash/lodash/pull/5065](<https://github.com/lodash/lodash/pull/5065>)
- [https://github.com/lodash/lodash/pull/5065/commits/02906b8191d3c100c193fe6f7b27d1c40f200bb7](<https://github.com/lodash/lodash/pull/5065/commits/02906b8191d3c100c193fe6f7b27d1c40f200bb7>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-29mw-wpgm-hmr9](<https://github.com/advisories/GHSA-29mw-wpgm-hmr9>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2020-28500](<https://nvd.nist.gov/vuln/detail/CVE-2020-28500>) |
| CVE.org (CNA: snyk) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2020-28500](<https://www.cve.org/CVERecord?id=CVE-2020-28500>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00049 · django 3.2.0: Django Access Control Bypass possibly leading to SSRF, RFI, and LFI attacks (CVE-2021-33571)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00049
- **Title:** django 3.2.0: Django Access Control Bypass possibly leading to SSRF, RFI, and LFI attacks (CVE-2021-33571)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Server-Side Request Forgery (SSRF))
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django Access Control Bypass possibly leading to SSRF, RFI, and LFI attacks. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2a1, &lt;3.2.4.

**Classification and identifiers**

- **CWE:** [CWE-918](<https://cwe.mitre.org/data/definitions/918.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A10:2021 Server-Side Request Forgery (SSRF)
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-664: Server Side Request Forgery](<https://capec.mitre.org/data/definitions/664.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-33571](<https://nvd.nist.gov/vuln/detail/CVE-2021-33571>), [GHSA-p99v-5w3c-jqq9](<https://github.com/advisories/GHSA-p99v-5w3c-jqq9>), [PYSEC-2021-99](<https://osv.dev/vulnerability/PYSEC-2021-99>)
- **Mapping basis:**
  - CWE-918 (Server-Side Request Forgery (SSRF))
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.05260 (5.26% estimated probability of exploitation in the next 30 days); percentile 93.33%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2021-33571): Django Access Control Bypass possibly leading to SSRF, RFI, and LFI attacks. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Server-Side Request Forgery
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: HIGH; Availability: NONE
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:**
  - Access to internal-only services
  - Disclosure of cloud instance credentials via metadata endpoints
  - Internal network scanning
- **Business impact:** If the weakness is real and reachable, it could lead to unauthorized modification of data or behaviour (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 5.3% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2a1, &lt;3.2.4
- **Fixed version(s):** 2.2.24, 3.1.12, 3.2.4
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-p99v-5w3c-jqq9", "PYSEC-2021-99"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.4 |
| fixed\_versions | \["2.2.24", "3.1.12", "3.2.4"\] |
| reasons | \["GHSA-p99v-5w3c-jqq9: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-99: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.4 or later.

**Risk**

- **Risk score:** 35.1 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+1.6 exploitation: EPSS 0.053 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-p99v-5w3c-jqq9](<https://osv.dev/vulnerability/GHSA-p99v-5w3c-jqq9>)
- [https://osv.dev/vulnerability/PYSEC-2021-99](<https://osv.dev/vulnerability/PYSEC-2021-99>)
- [https://github.com/advisories/GHSA-p99v-5w3c-jqq9](<https://github.com/advisories/GHSA-p99v-5w3c-jqq9>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-33571](<https://nvd.nist.gov/vuln/detail/CVE-2021-33571>)
- [https://github.com/django/django/commit/203d4ab9ebcd72fc4d6eb7398e66ed9e474e118e](<https://github.com/django/django/commit/203d4ab9ebcd72fc4d6eb7398e66ed9e474e118e>)
- [https://github.com/django/django/commit/9f75e2e562fa0c0482f3dde6fc7399a9070b4a3d](<https://github.com/django/django/commit/9f75e2e562fa0c0482f3dde6fc7399a9070b4a3d>)
- [https://github.com/django/django/commit/f27c38ab5d90f68c9dd60cabef248a570c0be8fc](<https://github.com/django/django/commit/f27c38ab5d90f68c9dd60cabef248a570c0be8fc>)
- [https://groups.google.com/g/django-announce/c/sPyjSKMi8Eo](<https://groups.google.com/g/django-announce/c/sPyjSKMi8Eo>)
- [https://docs.djangoproject.com/en/3.2/releases/security/](<https://docs.djangoproject.com/en/3.2/releases/security/>)
- [https://www.djangoproject.com/weblog/2021/jun/02/security-releases/](<https://www.djangoproject.com/weblog/2021/jun/02/security-releases/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-p99v-5w3c-jqq9](<https://github.com/advisories/GHSA-p99v-5w3c-jqq9>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2021-99](<https://osv.dev/vulnerability/PYSEC-2021-99>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2021-33571](<https://nvd.nist.gov/vuln/detail/CVE-2021-33571>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-33571](<https://www.cve.org/CVERecord?id=CVE-2021-33571>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00050 · django 3.2.0: Path Traversal in Django (CVE-2021-31542)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00050
- **Title:** django 3.2.0: Path Traversal in Django (CVE-2021-31542)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Path Traversal)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Path Traversal in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.1.

**Classification and identifiers**

- **CWE:** [CWE-22](<https://cwe.mitre.org/data/definitions/22.html>), [CWE-434](<https://cwe.mitre.org/data/definitions/434.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A01:2021 Broken Access Control, A04:2021 Insecure Design
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>), [T1505.003: Server Software Component: Web Shell](<https://attack.mitre.org/techniques/T1505/003/>)
- **CAPEC:** [CAPEC-126: Path Traversal](<https://capec.mitre.org/data/definitions/126.html>), [CAPEC-650: Upload a Web Shell to a Web Server](<https://capec.mitre.org/data/definitions/650.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-31542](<https://nvd.nist.gov/vuln/detail/CVE-2021-31542>), [GHSA-rxjp-mfm9-w4wr](<https://github.com/advisories/GHSA-rxjp-mfm9-w4wr>), [PYSEC-2021-7](<https://osv.dev/vulnerability/PYSEC-2021-7>)
- **Mapping basis:**
  - CWE-22 (Path Traversal)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.04733 (4.73% estimated probability of exploitation in the next 30 days); percentile 92.64%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2021-31542): Path Traversal in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Directory Traversal
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:**
  - Disclosure of files readable by the application
  - Overwrite or deletion of files where the path is written to
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 4.7% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.1
- **Fixed version(s):** 2.2.21, 3.1.9, 3.2.1
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-rxjp-mfm9-w4wr", "PYSEC-2021-7"\] |
| affected\_range | &gt;=3.2, &lt;3.2.1 |
| fixed\_versions | \["2.2.21", "3.1.9", "3.2.1"\] |
| reasons | \["GHSA-rxjp-mfm9-w4wr: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-7: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.1 or later.

**Risk**

- **Risk score:** 35.0 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+1.4 exploitation: EPSS 0.047 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-rxjp-mfm9-w4wr](<https://osv.dev/vulnerability/GHSA-rxjp-mfm9-w4wr>)
- [https://osv.dev/vulnerability/PYSEC-2021-7](<https://osv.dev/vulnerability/PYSEC-2021-7>)
- [https://github.com/advisories/GHSA-rxjp-mfm9-w4wr](<https://github.com/advisories/GHSA-rxjp-mfm9-w4wr>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-31542](<https://nvd.nist.gov/vuln/detail/CVE-2021-31542>)
- [https://github.com/django/django/commit/04ac1624bdc2fa737188401757cf95ced122d26d](<https://github.com/django/django/commit/04ac1624bdc2fa737188401757cf95ced122d26d>)
- [https://github.com/django/django/commit/25d84d64122c15050a0ee739e859f22ddab5ac48](<https://github.com/django/django/commit/25d84d64122c15050a0ee739e859f22ddab5ac48>)
- [https://github.com/django/django/commit/c98f446c188596d4ba6de71d1b77b4a6c5c2a007](<https://github.com/django/django/commit/c98f446c188596d4ba6de71d1b77b4a6c5c2a007>)
- [https://www.djangoproject.com/weblog/2021/may/04/security-releases/](<https://www.djangoproject.com/weblog/2021/may/04/security-releases/>)
- [https://docs.djangoproject.com/en/3.2/releases/security/](<https://docs.djangoproject.com/en/3.2/releases/security/>)
- [http://www.openwall.com/lists/oss-security/2021/05/04/3](<http://www.openwall.com/lists/oss-security/2021/05/04/3>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-rxjp-mfm9-w4wr](<https://github.com/advisories/GHSA-rxjp-mfm9-w4wr>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2021-7](<https://osv.dev/vulnerability/PYSEC-2021-7>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2021-31542](<https://nvd.nist.gov/vuln/detail/CVE-2021-31542>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-31542](<https://www.cve.org/CVERecord?id=CVE-2021-31542>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00051 · flask 0.12.2: Flask is vulnerable to Denial of Service via incorrect encoding of JSON data (CVE-2018-1000656)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00051
- **Title:** flask 0.12.2: Flask is vulnerable to Denial of Service via incorrect encoding of JSON data (CVE-2018-1000656)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Improper Input Validation)
- **Affected asset:** PyPI:flask@0.12.2
- **Affected component:** Dependency: flask@0.12.2 \[PyPI\]
- **Location:** backend/requirements.txt:2
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Flask is vulnerable to Denial of Service via incorrect encoding of JSON data. Version 0.12.2 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;0.12.3.

**Classification and identifiers**

- **CWE:** [CWE-20](<https://cwe.mitre.org/data/definitions/20.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2018-1000656](<https://nvd.nist.gov/vuln/detail/CVE-2018-1000656>), [GHSA-562c-5r94-xh97](<https://github.com/advisories/GHSA-562c-5r94-xh97>), [PYSEC-2018-66](<https://osv.dev/vulnerability/PYSEC-2018-66>)
- **Mapping basis:**
  - CWE-20 (Improper Input Validation)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.0; vector: CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: NVD (nvd@nist.gov, CVSS v3.0))
- **EPSS:** 0.03855 (3.85% estimated probability of exploitation in the next 30 days); percentile 90.94%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** flask 0.12.2 is affected by a published vulnerability (CVE-2018-1000656): Flask is vulnerable to Denial of Service via incorrect encoding of JSON data. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Malformed Input Abuse
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.0)
- **Potential impact:** Depends on how the unvalidated input is used
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.0)).
- **Impact stated by the scanner:** EPSS estimates a 3.9% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** flask
- **Installed version:** 0.12.2
- **Affected version range:** &lt;0.12.3
- **Fixed version(s):** 0.12.3
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency flask 0.12.2 (at backend/requirements.txt:2)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-562c-5r94-xh97", "PYSEC-2018-66"\] |
| affected\_range | &lt;0.12.3 |
| fixed\_versions | \["0.12.3"\] |
| reasons | \["GHSA-562c-5r94-xh97: version 0.12.2 is explicitly listed as affected", "PYSEC-2018-66: version 0.12.2 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade flask to 0.12.3 or later.

**Risk**

- **Risk score:** 34.8 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.0))
  - \+1.2 exploitation: EPSS 0.039 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-562c-5r94-xh97](<https://osv.dev/vulnerability/GHSA-562c-5r94-xh97>)
- [https://osv.dev/vulnerability/PYSEC-2018-66](<https://osv.dev/vulnerability/PYSEC-2018-66>)
- [https://github.com/advisories/GHSA-562c-5r94-xh97](<https://github.com/advisories/GHSA-562c-5r94-xh97>)
- [https://nvd.nist.gov/vuln/detail/CVE-2018-1000656](<https://nvd.nist.gov/vuln/detail/CVE-2018-1000656>)
- [https://github.com/pallets/flask/pull/2691](<https://github.com/pallets/flask/pull/2691>)
- [https://github.com/pallets/flask/commit/b178e89e4456e777b1a7ac6d7199052d0dfdbbbe](<https://github.com/pallets/flask/commit/b178e89e4456e777b1a7ac6d7199052d0dfdbbbe>)
- [https://github.com/pallets/flask/releases/tag/0.12.3](<https://github.com/pallets/flask/releases/tag/0.12.3>)
- [https://security.netapp.com/advisory/ntap-20190221-0001/](<https://security.netapp.com/advisory/ntap-20190221-0001/>)
- [https://lists.debian.org/debian-lts-announce/2019/08/msg00025.html](<https://lists.debian.org/debian-lts-announce/2019/08/msg00025.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-562c-5r94-xh97](<https://github.com/advisories/GHSA-562c-5r94-xh97>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2018-66](<https://osv.dev/vulnerability/PYSEC-2018-66>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2018-1000656](<https://nvd.nist.gov/vuln/detail/CVE-2018-1000656>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2018-1000656](<https://www.cve.org/CVERecord?id=CVE-2018-1000656>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00052 · django 3.2.0: Django has regular expression denial of service vulnerability in EmailValidator/URLValidator (CVE-2023-36053)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00052
- **Title:** django 3.2.0: Django has regular expression denial of service vulnerability in EmailValidator/URLValidator (CVE-2023-36053)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Inefficient Regular Expression (ReDoS))
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django has regular expression denial of service vulnerability in EmailValidator/URLValidator. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2a1, &lt;3.2.20.

**Classification and identifiers**

- **CWE:** [CWE-1333](<https://cwe.mitre.org/data/definitions/1333.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** [CAPEC-492: Regular Expression Exponential Blowup](<https://capec.mitre.org/data/definitions/492.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2023-36053](<https://nvd.nist.gov/vuln/detail/CVE-2023-36053>), [GHSA-jh3w-4vvf-mjgr](<https://github.com/advisories/GHSA-jh3w-4vvf-mjgr>), [PYSEC-2023-100](<https://osv.dev/vulnerability/PYSEC-2023-100>)
- **Mapping basis:**
  - CWE-1333 (Inefficient Regular Expression (ReDoS))
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: CISA-ADP (via CVE.org), CVSS v3.1)
- **EPSS:** 0.03318 (3.32% estimated probability of exploitation in the next 30 days); percentile 89.36%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2023-36053): Django has regular expression denial of service vulnerability in EmailValidator/URLValidator. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 3.3% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2a1, &lt;3.2.20
- **Fixed version(s):** 3.2.20, 4.1.10, 4.2.3
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-jh3w-4vvf-mjgr", "PYSEC-2023-100"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.20 |
| fixed\_versions | \["3.2.20", "4.1.10", "4.2.3"\] |
| reasons | \["GHSA-jh3w-4vvf-mjgr: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-100: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.20 or later.

**Risk**

- **Risk score:** 34.7 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1)
  - \+1.0 exploitation: EPSS 0.033 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-jh3w-4vvf-mjgr](<https://osv.dev/vulnerability/GHSA-jh3w-4vvf-mjgr>)
- [https://osv.dev/vulnerability/PYSEC-2023-100](<https://osv.dev/vulnerability/PYSEC-2023-100>)
- [https://github.com/advisories/GHSA-jh3w-4vvf-mjgr](<https://github.com/advisories/GHSA-jh3w-4vvf-mjgr>)
- [https://nvd.nist.gov/vuln/detail/CVE-2023-36053](<https://nvd.nist.gov/vuln/detail/CVE-2023-36053>)
- [https://github.com/django/django/commit/454f2fb93437f98917283336201b4048293f7582](<https://github.com/django/django/commit/454f2fb93437f98917283336201b4048293f7582>)
- [https://github.com/django/django/commit/ad0410ec4f458aa39803e5f6b9a3736527062dcd](<https://github.com/django/django/commit/ad0410ec4f458aa39803e5f6b9a3736527062dcd>)
- [https://github.com/django/django/commit/b7c5feb35a31799de6e582ad6a5a91a9de74e0f9](<https://github.com/django/django/commit/b7c5feb35a31799de6e582ad6a5a91a9de74e0f9>)
- [https://www.djangoproject.com/weblog/2023/jul/03/security-releases/](<https://www.djangoproject.com/weblog/2023/jul/03/security-releases/>)
- [https://docs.djangoproject.com/en/4.2/releases/security/](<https://docs.djangoproject.com/en/4.2/releases/security/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-jh3w-4vvf-mjgr](<https://github.com/advisories/GHSA-jh3w-4vvf-mjgr>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2023-100](<https://osv.dev/vulnerability/PYSEC-2023-100>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2023-36053](<https://www.cve.org/CVERecord?id=CVE-2023-36053>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00053 · django 3.2.0: Django denial-of-service vulnerability in internationalized URLs (CVE-2022-41323)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00053
- **Title:** django 3.2.0: Django denial-of-service vulnerability in internationalized URLs (CVE-2022-41323)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Inefficient Regular Expression (ReDoS))
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django denial-of-service vulnerability in internationalized URLs. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.16.

**Classification and identifiers**

- **CWE:** [CWE-1333](<https://cwe.mitre.org/data/definitions/1333.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** [CAPEC-492: Regular Expression Exponential Blowup](<https://capec.mitre.org/data/definitions/492.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2022-41323](<https://nvd.nist.gov/vuln/detail/CVE-2022-41323>), [GHSA-qrw5-5h28-6cmg](<https://github.com/advisories/GHSA-qrw5-5h28-6cmg>), [PYSEC-2022-304](<https://osv.dev/vulnerability/PYSEC-2022-304>)
- **Mapping basis:**
  - CWE-1333 (Inefficient Regular Expression (ReDoS))
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: CISA-ADP (via CVE.org), CVSS v3.1)
- **EPSS:** 0.03454 (3.45% estimated probability of exploitation in the next 30 days); percentile 89.81%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2022-41323): Django denial-of-service vulnerability in internationalized URLs. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 3.5% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.16
- **Fixed version(s):** 3.2.16, 4.0.8, 4.1.2
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-qrw5-5h28-6cmg", "PYSEC-2022-304"\] |
| affected\_range | &gt;=3.2, &lt;3.2.16 |
| fixed\_versions | \["3.2.16", "4.0.8", "4.1.2"\] |
| reasons | \["GHSA-qrw5-5h28-6cmg: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-304: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.16 or later.

**Risk**

- **Risk score:** 34.7 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1)
  - \+1.0 exploitation: EPSS 0.035 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-qrw5-5h28-6cmg](<https://osv.dev/vulnerability/GHSA-qrw5-5h28-6cmg>)
- [https://osv.dev/vulnerability/PYSEC-2022-304](<https://osv.dev/vulnerability/PYSEC-2022-304>)
- [https://github.com/advisories/GHSA-qrw5-5h28-6cmg](<https://github.com/advisories/GHSA-qrw5-5h28-6cmg>)
- [https://nvd.nist.gov/vuln/detail/CVE-2022-41323](<https://nvd.nist.gov/vuln/detail/CVE-2022-41323>)
- [https://github.com/django/django/commit/23f0093125ac2e553da6c1b2f9988eb6a3dd2ea1](<https://github.com/django/django/commit/23f0093125ac2e553da6c1b2f9988eb6a3dd2ea1>)
- [https://github.com/django/django/commit/5b6b257fa7ec37ff27965358800c67e2dd11c924](<https://github.com/django/django/commit/5b6b257fa7ec37ff27965358800c67e2dd11c924>)
- [https://github.com/django/django/commit/9d656ea51d9ea7105c0c0785783ac29d426a7d25](<https://github.com/django/django/commit/9d656ea51d9ea7105c0c0785783ac29d426a7d25>)
- [https://docs.djangoproject.com/en/4.0/releases/security/](<https://docs.djangoproject.com/en/4.0/releases/security/>)
- [https://www.djangoproject.com/weblog/2022/oct/04/security-releases/](<https://www.djangoproject.com/weblog/2022/oct/04/security-releases/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-qrw5-5h28-6cmg](<https://github.com/advisories/GHSA-qrw5-5h28-6cmg>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2022-304](<https://osv.dev/vulnerability/PYSEC-2022-304>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2022-41323](<https://www.cve.org/CVERecord?id=CVE-2022-41323>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00054 · django 3.2.0: Resource exhaustion in Django (CVE-2023-24580)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00054
- **Title:** django 3.2.0: Resource exhaustion in Django (CVE-2023-24580)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Resource exhaustion in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2a1, &lt;3.2.18.

**Classification and identifiers**

- **CWE:** [CWE-400](<https://cwe.mitre.org/data/definitions/400.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2023-24580](<https://nvd.nist.gov/vuln/detail/CVE-2023-24580>), [GHSA-2hrw-hx67-34x6](<https://github.com/advisories/GHSA-2hrw-hx67-34x6>), [PYSEC-2023-13](<https://osv.dev/vulnerability/PYSEC-2023-13>)
- **Mapping basis:**
  - CWE-400 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: CISA-ADP (via CVE.org), CVSS v3.1)
- **EPSS:** 0.03102 (3.10% estimated probability of exploitation in the next 30 days); percentile 88.52%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2023-24580): Resource exhaustion in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 3.1% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2a1, &lt;3.2.18
- **Fixed version(s):** 3.2.18, 4.0.10, 4.1.7
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-2hrw-hx67-34x6", "PYSEC-2023-13"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.18 |
| fixed\_versions | \["3.2.18", "4.0.10", "4.1.7"\] |
| reasons | \["GHSA-2hrw-hx67-34x6: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-13: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.18 or later.

**Risk**

- **Risk score:** 34.6 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1)
  - \+0.9 exploitation: EPSS 0.031 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-2hrw-hx67-34x6](<https://osv.dev/vulnerability/GHSA-2hrw-hx67-34x6>)
- [https://osv.dev/vulnerability/PYSEC-2023-13](<https://osv.dev/vulnerability/PYSEC-2023-13>)
- [https://github.com/advisories/GHSA-2hrw-hx67-34x6](<https://github.com/advisories/GHSA-2hrw-hx67-34x6>)
- [https://nvd.nist.gov/vuln/detail/CVE-2023-24580](<https://nvd.nist.gov/vuln/detail/CVE-2023-24580>)
- [https://github.com/django/django/commit/628b33a854a9c68ec8a0c51f382f304a0044ec92](<https://github.com/django/django/commit/628b33a854a9c68ec8a0c51f382f304a0044ec92>)
- [https://github.com/django/django/commit/83f1ea83e4553e211c1c5a0dfc197b66d4e50432](<https://github.com/django/django/commit/83f1ea83e4553e211c1c5a0dfc197b66d4e50432>)
- [https://github.com/django/django/commit/a665ed5179f5bbd3db95ce67286d0192eff041d8](<https://github.com/django/django/commit/a665ed5179f5bbd3db95ce67286d0192eff041d8>)
- [https://docs.djangoproject.com/en/4.1/releases/security/](<https://docs.djangoproject.com/en/4.1/releases/security/>)
- [https://www.djangoproject.com/weblog/2023/feb/14/security-releases/](<https://www.djangoproject.com/weblog/2023/feb/14/security-releases/>)
- [http://www.openwall.com/lists/oss-security/2023/02/14/1](<http://www.openwall.com/lists/oss-security/2023/02/14/1>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-2hrw-hx67-34x6](<https://github.com/advisories/GHSA-2hrw-hx67-34x6>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2023-13](<https://osv.dev/vulnerability/PYSEC-2023-13>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2023-24580](<https://www.cve.org/CVERecord?id=CVE-2023-24580>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00055 · django 3.2.0: Infinite Loop in Django (CVE-2022-23833)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00055
- **Title:** django 3.2.0: Infinite Loop in Django (CVE-2022-23833)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Infinite Loop in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.12.

**Classification and identifiers**

- **CWE:** [CWE-835](<https://cwe.mitre.org/data/definitions/835.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2022-23833](<https://nvd.nist.gov/vuln/detail/CVE-2022-23833>), [GHSA-6cw3-g6wv-c2xv](<https://github.com/advisories/GHSA-6cw3-g6wv-c2xv>), [PYSEC-2022-20](<https://osv.dev/vulnerability/PYSEC-2022-20>)
- **Mapping basis:**
  - CWE-835 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: OSV advisory GHSA-6cw3-g6wv-c2xv)
- **EPSS:** 0.02877 (2.88% estimated probability of exploitation in the next 30 days); percentile 87.59%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2022-23833): Infinite Loop in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from OSV advisory GHSA-6cw3-g6wv-c2xv
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from OSV advisory GHSA-6cw3-g6wv-c2xv).
- **Impact stated by the scanner:** EPSS estimates a 2.9% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.12
- **Fixed version(s):** 2.2.27, 3.2.12, 4.0.2
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-6cw3-g6wv-c2xv", "PYSEC-2022-20"\] |
| affected\_range | &gt;=3.2, &lt;3.2.12 |
| fixed\_versions | \["2.2.27", "3.2.12", "4.0.2"\] |
| reasons | \["GHSA-6cw3-g6wv-c2xv: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-20: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.12 or later.

**Risk**

- **Risk score:** 34.6 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (OSV advisory GHSA-6cw3-g6wv-c2xv)
  - \+0.9 exploitation: EPSS 0.029 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-6cw3-g6wv-c2xv](<https://osv.dev/vulnerability/GHSA-6cw3-g6wv-c2xv>)
- [https://osv.dev/vulnerability/PYSEC-2022-20](<https://osv.dev/vulnerability/PYSEC-2022-20>)
- [https://github.com/advisories/GHSA-6cw3-g6wv-c2xv](<https://github.com/advisories/GHSA-6cw3-g6wv-c2xv>)
- [https://nvd.nist.gov/vuln/detail/CVE-2022-23833](<https://nvd.nist.gov/vuln/detail/CVE-2022-23833>)
- [https://github.com/django/django/commit/c477b761804984c932704554ad35f78a2e230c6a](<https://github.com/django/django/commit/c477b761804984c932704554ad35f78a2e230c6a>)
- [https://github.com/django/django/commit/d16133568ef9c9b42cb7a08bdf9ff3feec2e5468](<https://github.com/django/django/commit/d16133568ef9c9b42cb7a08bdf9ff3feec2e5468>)
- [https://github.com/django/django/commit/f9c7d48fdd6f198a6494a9202f90242f176e4fc9](<https://github.com/django/django/commit/f9c7d48fdd6f198a6494a9202f90242f176e4fc9>)
- [https://docs.djangoproject.com/en/4.0/releases/security/](<https://docs.djangoproject.com/en/4.0/releases/security/>)
- [https://www.djangoproject.com/weblog/2022/feb/01/security-releases/](<https://www.djangoproject.com/weblog/2022/feb/01/security-releases/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-6cw3-g6wv-c2xv](<https://github.com/advisories/GHSA-6cw3-g6wv-c2xv>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2022-20](<https://osv.dev/vulnerability/PYSEC-2022-20>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2022-23833](<https://www.cve.org/CVERecord?id=CVE-2022-23833>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00056 · django 3.2.0: Denial-of-service in Django (CVE-2021-45115)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00056
- **Title:** django 3.2.0: Denial-of-service in Django (CVE-2021-45115)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Denial-of-service in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2a1, &lt;3.2.11.

**Classification and identifiers**

- **CWE:** [CWE-400](<https://cwe.mitre.org/data/definitions/400.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-45115](<https://nvd.nist.gov/vuln/detail/CVE-2021-45115>), [GHSA-53qw-q765-4fww](<https://github.com/advisories/GHSA-53qw-q765-4fww>), [PYSEC-2022-1](<https://osv.dev/vulnerability/PYSEC-2022-1>)
- **Mapping basis:**
  - CWE-400 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.02186 (2.19% estimated probability of exploitation in the next 30 days); percentile 83.14%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2021-45115): Denial-of-service in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 2.2% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2a1, &lt;3.2.11
- **Fixed version(s):** 2.2.26, 3.2.11, 4.0.1
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-53qw-q765-4fww", "PYSEC-2022-1"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.11 |
| fixed\_versions | \["2.2.26", "3.2.11", "4.0.1"\] |
| reasons | \["GHSA-53qw-q765-4fww: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-1: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.11 or later.

**Risk**

- **Risk score:** 34.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+0.7 exploitation: EPSS 0.022 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-53qw-q765-4fww](<https://osv.dev/vulnerability/GHSA-53qw-q765-4fww>)
- [https://osv.dev/vulnerability/PYSEC-2022-1](<https://osv.dev/vulnerability/PYSEC-2022-1>)
- [https://github.com/advisories/GHSA-53qw-q765-4fww](<https://github.com/advisories/GHSA-53qw-q765-4fww>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-45115](<https://nvd.nist.gov/vuln/detail/CVE-2021-45115>)
- [https://github.com/django/django/commit/2135637fdd5ce994de110affef9e67dffdf77277](<https://github.com/django/django/commit/2135637fdd5ce994de110affef9e67dffdf77277>)
- [https://github.com/django/django/commit/a8b32fe13bcaed1c0b772fdc53de84abc224fb20](<https://github.com/django/django/commit/a8b32fe13bcaed1c0b772fdc53de84abc224fb20>)
- [https://github.com/django/django/commit/df79ef03ac867c93caaa6be56bc69e66abfeef8f](<https://github.com/django/django/commit/df79ef03ac867c93caaa6be56bc69e66abfeef8f>)
- [https://docs.djangoproject.com/en/4.0/releases/security/](<https://docs.djangoproject.com/en/4.0/releases/security/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)
- [https://www.djangoproject.com/weblog/2022/jan/04/security-releases/](<https://www.djangoproject.com/weblog/2022/jan/04/security-releases/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-53qw-q765-4fww](<https://github.com/advisories/GHSA-53qw-q765-4fww>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2022-1](<https://osv.dev/vulnerability/PYSEC-2022-1>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2021-45115](<https://nvd.nist.gov/vuln/detail/CVE-2021-45115>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-45115](<https://www.cve.org/CVERecord?id=CVE-2021-45115>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00057 · django 3.2.0: Information disclosure in Django (CVE-2021-45116)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00057
- **Title:** django 3.2.0: Information disclosure in Django (CVE-2021-45116)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Improper Input Validation)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Information disclosure in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.11.

**Classification and identifiers**

- **CWE:** [CWE-20](<https://cwe.mitre.org/data/definitions/20.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-45116](<https://nvd.nist.gov/vuln/detail/CVE-2021-45116>), [GHSA-8c5j-9r9f-c6w8](<https://github.com/advisories/GHSA-8c5j-9r9f-c6w8>), [PYSEC-2022-2](<https://osv.dev/vulnerability/PYSEC-2022-2>)
- **Mapping basis:**
  - CWE-20 (Improper Input Validation)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.01978 (1.98% estimated probability of exploitation in the next 30 days); percentile 81.19%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2021-45116): Information disclosure in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Malformed Input Abuse
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:** Depends on how the unvalidated input is used
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 2.0% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.11
- **Fixed version(s):** 2.2.26, 3.2.11, 4.0.1
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-8c5j-9r9f-c6w8", "PYSEC-2022-2"\] |
| affected\_range | &gt;=3.2, &lt;3.2.11 |
| fixed\_versions | \["2.2.26", "3.2.11", "4.0.1"\] |
| reasons | \["GHSA-8c5j-9r9f-c6w8: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-2: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.11 or later.

**Risk**

- **Risk score:** 34.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+0.6 exploitation: EPSS 0.020 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-8c5j-9r9f-c6w8](<https://osv.dev/vulnerability/GHSA-8c5j-9r9f-c6w8>)
- [https://osv.dev/vulnerability/PYSEC-2022-2](<https://osv.dev/vulnerability/PYSEC-2022-2>)
- [https://github.com/advisories/GHSA-8c5j-9r9f-c6w8](<https://github.com/advisories/GHSA-8c5j-9r9f-c6w8>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-45116](<https://nvd.nist.gov/vuln/detail/CVE-2021-45116>)
- [https://github.com/django/django/commit/2a8ec7f546d6d5806e221ec948c5146b55bd7489](<https://github.com/django/django/commit/2a8ec7f546d6d5806e221ec948c5146b55bd7489>)
- [https://github.com/django/django/commit/c7fe895bca06daf12cc1670b56eaf72a1ef27a16](<https://github.com/django/django/commit/c7fe895bca06daf12cc1670b56eaf72a1ef27a16>)
- [https://github.com/django/django/commit/c9f648ccfac5ab90fb2829a66da4f77e68c7f93a](<https://github.com/django/django/commit/c9f648ccfac5ab90fb2829a66da4f77e68c7f93a>)
- [https://docs.djangoproject.com/en/4.0/releases/security/](<https://docs.djangoproject.com/en/4.0/releases/security/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)
- [https://www.djangoproject.com/weblog/2022/jan/04/security-releases/](<https://www.djangoproject.com/weblog/2022/jan/04/security-releases/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-8c5j-9r9f-c6w8](<https://github.com/advisories/GHSA-8c5j-9r9f-c6w8>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2022-2](<https://osv.dev/vulnerability/PYSEC-2022-2>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2021-45116](<https://nvd.nist.gov/vuln/detail/CVE-2021-45116>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-45116](<https://www.cve.org/CVERecord?id=CVE-2021-45116>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00058 · django 3.2.0: Django potential denial of service vulnerability in UsernameField on Windows (CVE-2023-46695)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00058
- **Title:** django 3.2.0: Django potential denial of service vulnerability in UsernameField on Windows (CVE-2023-46695)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django potential denial of service vulnerability in UsernameField on Windows. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2a1, &lt;3.2.23.

**Classification and identifiers**

- **CWE:** [CWE-400](<https://cwe.mitre.org/data/definitions/400.html>), [CWE-770](<https://cwe.mitre.org/data/definitions/770.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2023-46695](<https://nvd.nist.gov/vuln/detail/CVE-2023-46695>), [GHSA-qmf9-6jqf-j8fq](<https://github.com/advisories/GHSA-qmf9-6jqf-j8fq>), [PYSEC-2023-222](<https://osv.dev/vulnerability/PYSEC-2023-222>)
- **Mapping basis:**
  - CWE-400 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: OSV advisory GHSA-qmf9-6jqf-j8fq)
- **EPSS:** 0.01873 (1.87% estimated probability of exploitation in the next 30 days); percentile 79.96%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2023-46695): Django potential denial of service vulnerability in UsernameField on Windows. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from OSV advisory GHSA-qmf9-6jqf-j8fq
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from OSV advisory GHSA-qmf9-6jqf-j8fq).
- **Impact stated by the scanner:** EPSS estimates a 1.9% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2a1, &lt;3.2.23
- **Fixed version(s):** 3.2.23, 4.1.13, 4.2.7
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-qmf9-6jqf-j8fq", "PYSEC-2023-222"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.23 |
| fixed\_versions | \["3.2.23", "4.1.13", "4.2.7"\] |
| reasons | \["GHSA-qmf9-6jqf-j8fq: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-222: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.23 or later.

**Risk**

- **Risk score:** 34.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (OSV advisory GHSA-qmf9-6jqf-j8fq)
  - \+0.6 exploitation: EPSS 0.019 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-qmf9-6jqf-j8fq](<https://osv.dev/vulnerability/GHSA-qmf9-6jqf-j8fq>)
- [https://osv.dev/vulnerability/PYSEC-2023-222](<https://osv.dev/vulnerability/PYSEC-2023-222>)
- [https://github.com/advisories/GHSA-qmf9-6jqf-j8fq](<https://github.com/advisories/GHSA-qmf9-6jqf-j8fq>)
- [https://nvd.nist.gov/vuln/detail/CVE-2023-46695](<https://nvd.nist.gov/vuln/detail/CVE-2023-46695>)
- [https://github.com/django/django/commit/048a9ebb6ea468426cb4e57c71572cbbd975517f](<https://github.com/django/django/commit/048a9ebb6ea468426cb4e57c71572cbbd975517f>)
- [https://github.com/django/django/commit/4965bfdde2e5a5c883685019e57d123a3368a75e](<https://github.com/django/django/commit/4965bfdde2e5a5c883685019e57d123a3368a75e>)
- [https://github.com/django/django/commit/f9a7fb8466a7ba4857eaf930099b5258f3eafb2b](<https://github.com/django/django/commit/f9a7fb8466a7ba4857eaf930099b5258f3eafb2b>)
- [https://docs.djangoproject.com/en/4.2/releases/security/](<https://docs.djangoproject.com/en/4.2/releases/security/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)
- [https://www.djangoproject.com/weblog/2023/nov/01/security-releases/](<https://www.djangoproject.com/weblog/2023/nov/01/security-releases/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-qmf9-6jqf-j8fq](<https://github.com/advisories/GHSA-qmf9-6jqf-j8fq>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2023-222](<https://osv.dev/vulnerability/PYSEC-2023-222>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2023-46695](<https://www.cve.org/CVERecord?id=CVE-2023-46695>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00059 · django 3.2.0: Django denial-of-service attack in the intcomma template filter (CVE-2024-24680)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00059
- **Title:** django 3.2.0: Django denial-of-service attack in the intcomma template filter (CVE-2024-24680)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Missing Resource Limits)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django denial-of-service attack in the intcomma template filter. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.24.

**Classification and identifiers**

- **CWE:** [CWE-770](<https://cwe.mitre.org/data/definitions/770.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2024-24680](<https://nvd.nist.gov/vuln/detail/CVE-2024-24680>), [GHSA-xxj9-f6rv-m3x4](<https://github.com/advisories/GHSA-xxj9-f6rv-m3x4>), [PYSEC-2024-28](<https://osv.dev/vulnerability/PYSEC-2024-28>)
- **Mapping basis:**
  - CWE-770 (Missing Resource Limits)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: CISA-ADP (via CVE.org), CVSS v3.1)
- **EPSS:** 0.02004 (2.00% estimated probability of exploitation in the next 30 days); percentile 81.48%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2024-24680): Django denial-of-service attack in the intcomma template filter. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1
- **Potential impact:** Degraded availability of co-located workloads
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 2.0% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.24
- **Fixed version(s):** 3.2.24, 4.2.10, 5.0.2
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-xxj9-f6rv-m3x4", "PYSEC-2024-28"\] |
| affected\_range | &gt;=3.2, &lt;3.2.24 |
| fixed\_versions | \["3.2.24", "4.2.10", "5.0.2"\] |
| reasons | \["GHSA-xxj9-f6rv-m3x4: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2024-28: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.24 or later.

**Risk**

- **Risk score:** 34.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1)
  - \+0.6 exploitation: EPSS 0.020 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-xxj9-f6rv-m3x4](<https://osv.dev/vulnerability/GHSA-xxj9-f6rv-m3x4>)
- [https://osv.dev/vulnerability/PYSEC-2024-28](<https://osv.dev/vulnerability/PYSEC-2024-28>)
- [https://github.com/advisories/GHSA-xxj9-f6rv-m3x4](<https://github.com/advisories/GHSA-xxj9-f6rv-m3x4>)
- [https://nvd.nist.gov/vuln/detail/CVE-2024-24680](<https://nvd.nist.gov/vuln/detail/CVE-2024-24680>)
- [https://github.com/django/django/commit/16a8fe18a3b81250f4fa57e3f93f0599dc4895bc](<https://github.com/django/django/commit/16a8fe18a3b81250f4fa57e3f93f0599dc4895bc>)
- [https://github.com/django/django/commit/55519d6cf8998fe4c8f5c8abffc2b10a7c3d14e9](<https://github.com/django/django/commit/55519d6cf8998fe4c8f5c8abffc2b10a7c3d14e9>)
- [https://github.com/django/django/commit/572ea07e84b38ea8de0551f4b4eda685d91d09d2](<https://github.com/django/django/commit/572ea07e84b38ea8de0551f4b4eda685d91d09d2>)
- [https://groups.google.com/forum/\#%21forum/django-announce](<https://groups.google.com/forum/#%21forum/django-announce>)
- [https://docs.djangoproject.com/en/5.0/releases/security/](<https://docs.djangoproject.com/en/5.0/releases/security/>)
- [https://www.djangoproject.com/weblog/2024/feb/06/security-releases/](<https://www.djangoproject.com/weblog/2024/feb/06/security-releases/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-xxj9-f6rv-m3x4](<https://github.com/advisories/GHSA-xxj9-f6rv-m3x4>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2024-28](<https://osv.dev/vulnerability/PYSEC-2024-28>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2024-24680](<https://www.cve.org/CVERecord?id=CVE-2024-24680>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00060 · flask 0.12.2: Pallets Project Flask is vulnerable to Denial of Service via Unexpected memory usage (CVE-2019-1010083)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00060
- **Title:** flask 0.12.2: Pallets Project Flask is vulnerable to Denial of Service via Unexpected memory usage (CVE-2019-1010083)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** PyPI:flask@0.12.2
- **Affected component:** Dependency: flask@0.12.2 \[PyPI\]
- **Location:** backend/requirements.txt:2
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Pallets Project Flask is vulnerable to Denial of Service via Unexpected memory usage. Version 0.12.2 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;1.0.

**Classification and identifiers**

- **CWE:** [CWE-400](<https://cwe.mitre.org/data/definitions/400.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2019-1010083](<https://nvd.nist.gov/vuln/detail/CVE-2019-1010083>), [GHSA-5wv5-4vpf-pj6m](<https://github.com/advisories/GHSA-5wv5-4vpf-pj6m>), [PYSEC-2019-179](<https://osv.dev/vulnerability/PYSEC-2019-179>)
- **Mapping basis:**
  - CWE-400 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.0; vector: CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: NVD (nvd@nist.gov, CVSS v3.0))
- **EPSS:** 0.01832 (1.83% estimated probability of exploitation in the next 30 days); percentile 79.46%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** dwf
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** flask 0.12.2 is affected by a published vulnerability (CVE-2019-1010083): Pallets Project Flask is vulnerable to Denial of Service via Unexpected memory usage. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.0)
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.0)).
- **Impact stated by the scanner:** EPSS estimates a 1.8% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** flask
- **Installed version:** 0.12.2
- **Affected version range:** &lt;1.0
- **Fixed version(s):** 1.0
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency flask 0.12.2 (at backend/requirements.txt:2)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-5wv5-4vpf-pj6m", "PYSEC-2019-179"\] |
| affected\_range | &lt;1.0 |
| fixed\_versions | \["1.0"\] |
| reasons | \["GHSA-5wv5-4vpf-pj6m: version 0.12.2 is explicitly listed as affected", "PYSEC-2019-179: version 0.12.2 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade flask to 1.0 or later.

**Risk**

- **Risk score:** 34.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.0))
  - \+0.5 exploitation: EPSS 0.018 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-5wv5-4vpf-pj6m](<https://osv.dev/vulnerability/GHSA-5wv5-4vpf-pj6m>)
- [https://osv.dev/vulnerability/PYSEC-2019-179](<https://osv.dev/vulnerability/PYSEC-2019-179>)
- [https://github.com/advisories/GHSA-5wv5-4vpf-pj6m](<https://github.com/advisories/GHSA-5wv5-4vpf-pj6m>)
- [https://nvd.nist.gov/vuln/detail/CVE-2019-1010083](<https://nvd.nist.gov/vuln/detail/CVE-2019-1010083>)
- [https://github.com/pallets/flask](<https://github.com/pallets/flask>)
- [https://github.com/pypa/advisory-database/tree/main/vulns/flask/PYSEC-2019-179.yaml](<https://github.com/pypa/advisory-database/tree/main/vulns/flask/PYSEC-2019-179.yaml>)
- [https://www.palletsprojects.com/blog/flask-1-0-released/](<https://www.palletsprojects.com/blog/flask-1-0-released/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-5wv5-4vpf-pj6m](<https://github.com/advisories/GHSA-5wv5-4vpf-pj6m>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2019-179](<https://osv.dev/vulnerability/PYSEC-2019-179>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2019-1010083](<https://nvd.nist.gov/vuln/detail/CVE-2019-1010083>) |
| CVE.org (CNA: dwf) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2019-1010083](<https://www.cve.org/CVERecord?id=CVE-2019-1010083>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00061 · django 3.2.0: Django contains Uncontrolled Resource Consumption via cached header (CVE-2023-23969)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00061
- **Title:** django 3.2.0: Django contains Uncontrolled Resource Consumption via cached header (CVE-2023-23969)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django contains Uncontrolled Resource Consumption via cached header. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2a1, &lt;3.2.17.

**Classification and identifiers**

- **CWE:** [CWE-400](<https://cwe.mitre.org/data/definitions/400.html>), [CWE-770](<https://cwe.mitre.org/data/definitions/770.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2023-23969](<https://nvd.nist.gov/vuln/detail/CVE-2023-23969>), [GHSA-q2jf-h9jm-m7p4](<https://github.com/advisories/GHSA-q2jf-h9jm-m7p4>), [PYSEC-2023-12](<https://osv.dev/vulnerability/PYSEC-2023-12>)
- **Mapping basis:**
  - CWE-400 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: CISA-ADP (via CVE.org), CVSS v3.1)
- **EPSS:** 0.01514 (1.51% estimated probability of exploitation in the next 30 days); percentile 74.84%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2023-23969): Django contains Uncontrolled Resource Consumption via cached header. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 1.5% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2a1, &lt;3.2.17
- **Fixed version(s):** 3.2.17, 4.0.9, 4.1.6
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-q2jf-h9jm-m7p4", "PYSEC-2023-12"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.17 |
| fixed\_versions | \["3.2.17", "4.0.9", "4.1.6"\] |
| reasons | \["GHSA-q2jf-h9jm-m7p4: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-12: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.17 or later.

**Risk**

- **Risk score:** 34.3 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1)
  - \+0.5 exploitation: EPSS 0.015 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-q2jf-h9jm-m7p4](<https://osv.dev/vulnerability/GHSA-q2jf-h9jm-m7p4>)
- [https://osv.dev/vulnerability/PYSEC-2023-12](<https://osv.dev/vulnerability/PYSEC-2023-12>)
- [https://github.com/advisories/GHSA-q2jf-h9jm-m7p4](<https://github.com/advisories/GHSA-q2jf-h9jm-m7p4>)
- [https://nvd.nist.gov/vuln/detail/CVE-2023-23969](<https://nvd.nist.gov/vuln/detail/CVE-2023-23969>)
- [https://github.com/django/django/commit/4452642f193533e288a52c02efb5bbc766a68f95](<https://github.com/django/django/commit/4452642f193533e288a52c02efb5bbc766a68f95>)
- [https://github.com/django/django/commit/9d7bd5a56b1ce0576e8e07a8001373576d277942](<https://github.com/django/django/commit/9d7bd5a56b1ce0576e8e07a8001373576d277942>)
- [https://github.com/django/django/commit/c7e0151fdf33e1b11d488b6f67b94fdf3a30614a](<https://github.com/django/django/commit/c7e0151fdf33e1b11d488b6f67b94fdf3a30614a>)
- [https://docs.djangoproject.com/en/4.1/releases/security/](<https://docs.djangoproject.com/en/4.1/releases/security/>)
- [https://www.djangoproject.com/weblog/2023/feb/01/security-releases/](<https://www.djangoproject.com/weblog/2023/feb/01/security-releases/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-q2jf-h9jm-m7p4](<https://github.com/advisories/GHSA-q2jf-h9jm-m7p4>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2023-12](<https://osv.dev/vulnerability/PYSEC-2023-12>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2023-23969](<https://www.cve.org/CVERecord?id=CVE-2023-23969>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00062 · django 3.2.0: Django has a denial-of-service vulnerability in HttpResponseRedirect and HttpResponsePermanentRedirect on Windows (CVE-2025-64458)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00062
- **Title:** django 3.2.0: Django has a denial-of-service vulnerability in HttpResponseRedirect and HttpResponsePermanentRedirect on Windows (CVE-2025-64458)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django has a denial-of-service vulnerability in HttpResponseRedirect and HttpResponsePermanentRedirect on Windows. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;4.2.26.

**Classification and identifiers**

- **CWE:** [CWE-407](<https://cwe.mitre.org/data/definitions/407.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2025-64458](<https://nvd.nist.gov/vuln/detail/CVE-2025-64458>), [GHSA-qw25-v68c-qjf3](<https://github.com/advisories/GHSA-qw25-v68c-qjf3>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-407
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H; source: CISA-ADP (via CVE.org), CVSS v3.1)
- **EPSS:** 0.01125 (1.12% estimated probability of exploitation in the next 30 days); percentile 66.03%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** DSF
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2025-64458): Django has a denial-of-service vulnerability in HttpResponseRedirect and HttpResponsePermanentRedirect on Windows. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 1.1% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;4.2.26
- **Fixed version(s):** 4.2.26, 5.1.14, 5.2.8
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-qw25-v68c-qjf3"\] |
| affected\_range | &lt;4.2.26 |
| fixed\_versions | \["4.2.26", "5.1.14", "5.2.8"\] |
| reasons | \["GHSA-qw25-v68c-qjf3: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 4.2.26 or later.

**Risk**

- **Risk score:** 34.2 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1)
  - \+0.3 exploitation: EPSS 0.011 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-qw25-v68c-qjf3](<https://osv.dev/vulnerability/GHSA-qw25-v68c-qjf3>)
- [https://github.com/advisories/GHSA-qw25-v68c-qjf3](<https://github.com/advisories/GHSA-qw25-v68c-qjf3>)
- [https://nvd.nist.gov/vuln/detail/CVE-2025-64458](<https://nvd.nist.gov/vuln/detail/CVE-2025-64458>)
- [https://github.com/django/django/commit/3790593781d26168e7306b5b2f8ea0309de16242](<https://github.com/django/django/commit/3790593781d26168e7306b5b2f8ea0309de16242>)
- [https://github.com/django/django/commit/4f5d904b63751dea9ffc3b0e046404a7fa5881ac](<https://github.com/django/django/commit/4f5d904b63751dea9ffc3b0e046404a7fa5881ac>)
- [https://github.com/django/django/commit/6e13348436fccf8f22982921d6a3a3e65c956a9f](<https://github.com/django/django/commit/6e13348436fccf8f22982921d6a3a3e65c956a9f>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-qw25-v68c-qjf3](<https://github.com/advisories/GHSA-qw25-v68c-qjf3>) |
| CVE.org (CNA: DSF) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2025-64458](<https://www.cve.org/CVERecord?id=CVE-2025-64458>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00063 · flask 0.12.2: Flask vulnerable to possible disclosure of permanent session cookie due to missing Vary: Cookie header (CVE-2023-30861)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00063
- **Title:** flask 0.12.2: Flask vulnerable to possible disclosure of permanent session cookie due to missing Vary: Cookie header (CVE-2023-30861)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** PyPI:flask@0.12.2
- **Affected component:** Dependency: flask@0.12.2 \[PyPI\]
- **Location:** backend/requirements.txt:2
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Flask vulnerable to possible disclosure of permanent session cookie due to missing Vary: Cookie header. Version 0.12.2 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;2.2.5.

**Classification and identifiers**

- **CWE:** [CWE-539](<https://cwe.mitre.org/data/definitions/539.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A04:2021 Insecure Design
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2023-30861](<https://nvd.nist.gov/vuln/detail/CVE-2023-30861>), [GHSA-m2qf-hxjv-5gpq](<https://github.com/advisories/GHSA-m2qf-hxjv-5gpq>), [PYSEC-2023-62](<https://osv.dev/vulnerability/PYSEC-2023-62>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-539
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.01308 (1.31% estimated probability of exploitation in the next 30 days); percentile 70.72%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** flask 0.12.2 is affected by a published vulnerability (CVE-2023-30861): Flask vulnerable to possible disclosure of permanent session cookie due to missing Vary: Cookie header. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 1.3% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** flask
- **Installed version:** 0.12.2
- **Affected version range:** &lt;2.2.5
- **Fixed version(s):** 2.2.5, 2.3.2
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency flask 0.12.2 (at backend/requirements.txt:2)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-m2qf-hxjv-5gpq", "PYSEC-2023-62"\] |
| affected\_range | &lt;2.2.5 |
| fixed\_versions | \["2.2.5", "2.3.2"\] |
| reasons | \["GHSA-m2qf-hxjv-5gpq: version 0.12.2 is explicitly listed as affected", "PYSEC-2023-62: version 0.12.2 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade flask to 2.2.5 or later.

**Risk**

- **Risk score:** 34.2 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+0.4 exploitation: EPSS 0.013 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-m2qf-hxjv-5gpq](<https://osv.dev/vulnerability/GHSA-m2qf-hxjv-5gpq>)
- [https://osv.dev/vulnerability/PYSEC-2023-62](<https://osv.dev/vulnerability/PYSEC-2023-62>)
- [https://github.com/advisories/GHSA-m2qf-hxjv-5gpq](<https://github.com/advisories/GHSA-m2qf-hxjv-5gpq>)
- [https://nvd.nist.gov/vuln/detail/CVE-2023-30861](<https://nvd.nist.gov/vuln/detail/CVE-2023-30861>)
- [https://github.com/pallets/flask/security/advisories/GHSA-m2qf-hxjv-5gpq](<https://github.com/pallets/flask/security/advisories/GHSA-m2qf-hxjv-5gpq>)
- [https://github.com/pallets/flask/commit/70f906c51ce49c485f1d355703e9cc3386b1cc2b](<https://github.com/pallets/flask/commit/70f906c51ce49c485f1d355703e9cc3386b1cc2b>)
- [https://github.com/pallets/flask/commit/afd63b16170b7c047f5758eb910c416511e9c965](<https://github.com/pallets/flask/commit/afd63b16170b7c047f5758eb910c416511e9c965>)
- [https://github.com/pallets/flask/releases/tag/2.3.2](<https://github.com/pallets/flask/releases/tag/2.3.2>)
- [https://github.com/pallets/flask/releases/tag/2.2.5](<https://github.com/pallets/flask/releases/tag/2.2.5>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-m2qf-hxjv-5gpq](<https://github.com/advisories/GHSA-m2qf-hxjv-5gpq>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2023-62](<https://osv.dev/vulnerability/PYSEC-2023-62>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2023-30861](<https://www.cve.org/CVERecord?id=CVE-2023-30861>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00073 · django 3.2.0: Potential bypass of an upstream access control based on URL paths in Django (CVE-2021-44420)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00073
- **Title:** django 3.2.0: Potential bypass of an upstream access control based on URL paths in Django (CVE-2021-44420)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Improper Authentication)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Potential bypass of an upstream access control based on URL paths in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2a1, &lt;3.2.10.

**Classification and identifiers**

- **CWE:** [CWE-287](<https://cwe.mitre.org/data/definitions/287.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A07:2021 Identification and Authentication Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1078: Valid Accounts](<https://attack.mitre.org/techniques/T1078/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-44420](<https://nvd.nist.gov/vuln/detail/CVE-2021-44420>), [GHSA-v6rh-hp5x-86rv](<https://github.com/advisories/GHSA-v6rh-hp5x-86rv>), [PYSEC-2021-439](<https://osv.dev/vulnerability/PYSEC-2021-439>)
- **Mapping basis:**
  - CWE-287 (Improper Authentication)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 7.3 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.02088 (2.09% estimated probability of exploitation in the next 30 days); percentile 82.29%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2021-44420): Potential bypass of an upstream access control based on URL paths in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Authentication Bypass
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: LOW; Availability: LOW
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:** Unauthorized account or function access
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data, limited unauthorized modification, reduced service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 2.1% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2a1, &lt;3.2.10
- **Fixed version(s):** 2.2.25, 3.1.14, 3.2.10
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-v6rh-hp5x-86rv", "PYSEC-2021-439"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.10 |
| fixed\_versions | \["2.2.25", "3.1.14", "3.2.10"\] |
| reasons | \["GHSA-v6rh-hp5x-86rv: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-439: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.10 or later.

**Risk**

- **Risk score:** 33.5 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 73/100 from CVSS 7.3 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+0.6 exploitation: EPSS 0.021 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-v6rh-hp5x-86rv](<https://osv.dev/vulnerability/GHSA-v6rh-hp5x-86rv>)
- [https://osv.dev/vulnerability/PYSEC-2021-439](<https://osv.dev/vulnerability/PYSEC-2021-439>)
- [https://github.com/advisories/GHSA-v6rh-hp5x-86rv](<https://github.com/advisories/GHSA-v6rh-hp5x-86rv>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-44420](<https://nvd.nist.gov/vuln/detail/CVE-2021-44420>)
- [https://github.com/django/django/commit/d4dcd5b9dd9e462fec8220e33e3e6c822b7e88a6](<https://github.com/django/django/commit/d4dcd5b9dd9e462fec8220e33e3e6c822b7e88a6>)
- [https://docs.djangoproject.com/en/3.2/releases/security](<https://docs.djangoproject.com/en/3.2/releases/security>)
- [https://docs.djangoproject.com/en/3.2/releases/security/](<https://docs.djangoproject.com/en/3.2/releases/security/>)
- [https://www.openwall.com/lists/oss-security/2021/12/07/1](<https://www.openwall.com/lists/oss-security/2021/12/07/1>)
- [https://www.djangoproject.com/weblog/2021/dec/07/security-releases/](<https://www.djangoproject.com/weblog/2021/dec/07/security-releases/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-v6rh-hp5x-86rv](<https://github.com/advisories/GHSA-v6rh-hp5x-86rv>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2021-439](<https://osv.dev/vulnerability/PYSEC-2021-439>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2021-44420](<https://nvd.nist.gov/vuln/detail/CVE-2021-44420>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-44420](<https://www.cve.org/CVERecord?id=CVE-2021-44420>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00074 · django 3.2.0: Django is subject to SQL injection through its column aliases (CVE-2025-57833)

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00074
- **Title:** django 3.2.0: Django is subject to SQL injection through its column aliases (CVE-2025-57833)
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (SQL Injection)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django is subject to SQL injection through its column aliases. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;4.2.24.

**Classification and identifiers**

- **CWE:** [CWE-89](<https://cwe.mitre.org/data/definitions/89.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-66: SQL Injection](<https://capec.mitre.org/data/definitions/66.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2025-57833](<https://nvd.nist.gov/vuln/detail/CVE-2025-57833>), [GHSA-6w2r-r2m5-xq5w](<https://github.com/advisories/GHSA-6w2r-r2m5-xq5w>)
- **Mapping basis:**
  - CWE-89 (SQL Injection)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 7.1 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:L/A:N; source: mitre (via CVE.org), CVSS v3.1)
- **EPSS:** 0.00836 (0.84% estimated probability of exploitation in the next 30 days); percentile 55.04%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2025-57833): Django is subject to SQL injection through its column aliases. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Database Injection
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - Requires a low-privileged account (CVSS PR:L)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: LOW; Availability: NONE
  - Note: Basis: CVSS vector from mitre (via CVE.org), CVSS v3.1
- **Potential impact:**
  - Unauthorized reading of database contents
  - Authentication bypass where the query guards a login
  - Modification or deletion of data
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, limited unauthorized modification (rating basis: CVSS vector from mitre (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 0.8% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;4.2.24
- **Fixed version(s):** 4.2.24, 5.1.12, 5.2.6
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-6w2r-r2m5-xq5w"\] |
| affected\_range | &lt;4.2.24 |
| fixed\_versions | \["4.2.24", "5.1.12", "5.2.6"\] |
| reasons | \["GHSA-6w2r-r2m5-xq5w: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 4.2.24 or later.

**Risk**

- **Risk score:** 32.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 71/100 from CVSS 7.1 (mitre (via CVE.org), CVSS v3.1)
  - \+0.3 exploitation: EPSS 0.008 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:L/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-6w2r-r2m5-xq5w](<https://osv.dev/vulnerability/GHSA-6w2r-r2m5-xq5w>)
- [https://github.com/advisories/GHSA-6w2r-r2m5-xq5w](<https://github.com/advisories/GHSA-6w2r-r2m5-xq5w>)
- [https://nvd.nist.gov/vuln/detail/CVE-2025-57833](<https://nvd.nist.gov/vuln/detail/CVE-2025-57833>)
- [https://github.com/django/django/commit/102965ea93072fe3c39a30be437c683ec1106ef5](<https://github.com/django/django/commit/102965ea93072fe3c39a30be437c683ec1106ef5>)
- [https://github.com/django/django/commit/31334e6965ad136a5e369993b01721499c5d1a92](<https://github.com/django/django/commit/31334e6965ad136a5e369993b01721499c5d1a92>)
- [https://github.com/django/django/commit/4c044fcc866ec226f612c475950b690b0139d243](<https://github.com/django/django/commit/4c044fcc866ec226f612c475950b690b0139d243>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-6w2r-r2m5-xq5w](<https://github.com/advisories/GHSA-6w2r-r2m5-xq5w>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2025-57833](<https://www.cve.org/CVERecord?id=CVE-2025-57833>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00075 · django 3.2.0: Django GeoDjango vulnerable to denial of service through deeply nested geometry collections (CVE-2026-15830)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00075
- **Title:** django 3.2.0: Django GeoDjango vulnerable to denial of service through deeply nested geometry collections (CVE-2026-15830)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django GeoDjango vulnerable to denial of service through deeply nested geometry collections. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;5.2.17.

**Classification and identifiers**

- **CWE:** [CWE-674](<https://cwe.mitre.org/data/definitions/674.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-15830](<https://nvd.nist.gov/vuln/detail/CVE-2026-15830>), [GHSA-q238-5cxm-5c9h](<https://github.com/advisories/GHSA-q238-5cxm-5c9h>), [PYSEC-2026-3717](<https://osv.dev/vulnerability/PYSEC-2026-3717>)
- **Mapping basis:**
  - CWE-674 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 6.9 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N; source: DSF (via CVE.org), CVSS v4.0)
- **EPSS:** 0.01113 (1.11% estimated probability of exploitation in the next 30 days); percentile 65.68%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** DSF
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2026-15830): Django GeoDjango vulnerable to denial of service through deeply nested geometry collections. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: LOW
  - Note: Basis: CVSS vector from DSF (via CVE.org), CVSS v4.0
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to reduced service availability (rating basis: CVSS vector from DSF (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 1.1% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;5.2.17
- **Fixed version(s):** 5.2.17, 6.0.8, 6.1.1
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-q238-5cxm-5c9h", "PYSEC-2026-3717"\] |
| affected\_range | &lt;5.2.17 |
| fixed\_versions | \["5.2.17", "6.0.8", "6.1.1"\] |
| reasons | \["GHSA-q238-5cxm-5c9h: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2026-3717: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 5.2.17 or later.

**Risk**

- **Risk score:** 31.6 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 69/100 from CVSS 6.9 (DSF (via CVE.org), CVSS v4.0)
  - \+0.3 exploitation: EPSS 0.011 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-q238-5cxm-5c9h](<https://osv.dev/vulnerability/GHSA-q238-5cxm-5c9h>)
- [https://osv.dev/vulnerability/PYSEC-2026-3717](<https://osv.dev/vulnerability/PYSEC-2026-3717>)
- [https://github.com/advisories/GHSA-q238-5cxm-5c9h](<https://github.com/advisories/GHSA-q238-5cxm-5c9h>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-15830](<https://nvd.nist.gov/vuln/detail/CVE-2026-15830>)
- [https://github.com/django/django/commit/1eafa1a80f1363283f89208ba4499ed54e35f085](<https://github.com/django/django/commit/1eafa1a80f1363283f89208ba4499ed54e35f085>)
- [https://github.com/django/django/commit/4353dfb56f8ba3a6fccc4bdd7f2ef2fbee3aa638](<https://github.com/django/django/commit/4353dfb56f8ba3a6fccc4bdd7f2ef2fbee3aa638>)
- [https://github.com/django/django/commit/62ef9d40cf4ea75f16518436b44b8ab2515340df](<https://github.com/django/django/commit/62ef9d40cf4ea75f16518436b44b8ab2515340df>)
- [https://www.djangoproject.com/weblog/2026/aug/04/security-releases/](<https://www.djangoproject.com/weblog/2026/aug/04/security-releases/>)
- [https://docs.djangoproject.com/en/dev/releases/security/](<https://docs.djangoproject.com/en/dev/releases/security/>)
- [https://github.com/django/django/commit/6af5da31775417c610dbf9c3f1b5b8333d42daf6](<https://github.com/django/django/commit/6af5da31775417c610dbf9c3f1b5b8333d42daf6>)
- [https://github.com/django/django/commit/9e4a3f186b6b07b483bfd9195ea06734663fcd06](<https://github.com/django/django/commit/9e4a3f186b6b07b483bfd9195ea06734663fcd06>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-q238-5cxm-5c9h](<https://github.com/advisories/GHSA-q238-5cxm-5c9h>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2026-3717](<https://osv.dev/vulnerability/PYSEC-2026-3717>) |
| CVE.org (CNA: DSF) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-15830](<https://www.cve.org/CVERecord?id=CVE-2026-15830>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00076 · django 3.2.0: Django: GDALRaster may over-read heap memory when constructed from bytes (CVE-2026-53877)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00076
- **Title:** django 3.2.0: Django: GDALRaster may over-read heap memory when constructed from bytes (CVE-2026-53877)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django: GDALRaster may over-read heap memory when constructed from bytes. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;5.2.16.

**Classification and identifiers**

- **CWE:** [CWE-805](<https://cwe.mitre.org/data/definitions/805.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-53877](<https://nvd.nist.gov/vuln/detail/CVE-2026-53877>), [GHSA-crhf-3pfg-w68w](<https://github.com/advisories/GHSA-crhf-3pfg-w68w>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-805
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 6.3 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:L/SC:N/SI:N/SA:N; source: DSF (via CVE.org), CVSS v4.0)
- **EPSS:** 0.00527 (0.53% estimated probability of exploitation in the next 30 days); percentile 38.03%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** DSF
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2026-53877): Django: GDALRaster may over-read heap memory when constructed from bytes. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: LOW
  - Note: Basis: CVSS vector from DSF (via CVE.org), CVSS v4.0
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data, reduced service availability (rating basis: CVSS vector from DSF (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 0.5% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;5.2.16
- **Fixed version(s):** 5.2.16, 6.0.7
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-crhf-3pfg-w68w"\] |
| affected\_range | &lt;5.2.16 |
| fixed\_versions | \["5.2.16", "6.0.7"\] |
| reasons | \["GHSA-crhf-3pfg-w68w: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 5.2.16 or later.

**Risk**

- **Risk score:** 28.9 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 63/100 from CVSS 6.3 (DSF (via CVE.org), CVSS v4.0)
  - \+0.2 exploitation: EPSS 0.005 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:L/SC:N/SI:N/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-crhf-3pfg-w68w](<https://osv.dev/vulnerability/GHSA-crhf-3pfg-w68w>)
- [https://github.com/advisories/GHSA-crhf-3pfg-w68w](<https://github.com/advisories/GHSA-crhf-3pfg-w68w>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-53877](<https://nvd.nist.gov/vuln/detail/CVE-2026-53877>)
- [https://github.com/django/django/commit/38dfbd27d7d4f4e6eaa087d7a90f2613fbf55b3a](<https://github.com/django/django/commit/38dfbd27d7d4f4e6eaa087d7a90f2613fbf55b3a>)
- [https://github.com/django/django/commit/6c66eb8cec52b303af85c2c6e4dd00aa37654dbc](<https://github.com/django/django/commit/6c66eb8cec52b303af85c2c6e4dd00aa37654dbc>)
- [https://github.com/django/django/commit/6ca2bbe2efce21010eff48f1f36a3f621d698ed8](<https://github.com/django/django/commit/6ca2bbe2efce21010eff48f1f36a3f621d698ed8>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-crhf-3pfg-w68w](<https://github.com/advisories/GHSA-crhf-3pfg-w68w>) |
| CVE.org (CNA: DSF) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-53877](<https://www.cve.org/CVERecord?id=CVE-2026-53877>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00077 · django 3.2.0: Cross-site Scripting in Django (CVE-2022-22818)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00077
- **Title:** django 3.2.0: Cross-site Scripting in Django (CVE-2022-22818)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Cross-Site Scripting (XSS))
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Cross-site Scripting in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.12.

**Classification and identifiers**

- **CWE:** [CWE-79](<https://cwe.mitre.org/data/definitions/79.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** [CAPEC-63: Cross-Site Scripting (XSS)](<https://capec.mitre.org/data/definitions/63.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2022-22818](<https://nvd.nist.gov/vuln/detail/CVE-2022-22818>), [GHSA-95rw-fx8r-36v6](<https://github.com/advisories/GHSA-95rw-fx8r-36v6>), [PYSEC-2022-19](<https://osv.dev/vulnerability/PYSEC-2022-19>)
- **Mapping basis:**
  - CWE-79 (Cross-Site Scripting (XSS))
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 6.1 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N; source: OSV advisory GHSA-95rw-fx8r-36v6)
- **EPSS:** 0.02762 (2.76% estimated probability of exploitation in the next 30 days); percentile 87.04%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2022-22818): Cross-site Scripting in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Cross-Site Scripting
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - Requires a user to take an action (CVSS UI:R)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: LOW; Availability: NONE
  - Note: Basis: CVSS vector from OSV advisory GHSA-95rw-fx8r-36v6
- **Potential impact:**
  - Script execution in a victim's browser session
  - Theft of session data readable by script
  - Actions performed as the victim
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data, limited unauthorized modification (rating basis: CVSS vector from OSV advisory GHSA-95rw-fx8r-36v6).
- **Impact stated by the scanner:** EPSS estimates a 2.8% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.12
- **Fixed version(s):** 2.2.27, 3.2.12, 4.0.2
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-95rw-fx8r-36v6", "PYSEC-2022-19"\] |
| affected\_range | &gt;=3.2, &lt;3.2.12 |
| fixed\_versions | \["2.2.27", "3.2.12", "4.0.2"\] |
| reasons | \["GHSA-95rw-fx8r-36v6: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-19: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.12 or later.

**Risk**

- **Risk score:** 28.5 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 61/100 from CVSS 6.1 (OSV advisory GHSA-95rw-fx8r-36v6)
  - \+0.8 exploitation: EPSS 0.028 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-95rw-fx8r-36v6](<https://osv.dev/vulnerability/GHSA-95rw-fx8r-36v6>)
- [https://osv.dev/vulnerability/PYSEC-2022-19](<https://osv.dev/vulnerability/PYSEC-2022-19>)
- [https://github.com/advisories/GHSA-95rw-fx8r-36v6](<https://github.com/advisories/GHSA-95rw-fx8r-36v6>)
- [https://nvd.nist.gov/vuln/detail/CVE-2022-22818](<https://nvd.nist.gov/vuln/detail/CVE-2022-22818>)
- [https://github.com/django/django/commit/01422046065d2b51f8f613409cad2c81b39487e5](<https://github.com/django/django/commit/01422046065d2b51f8f613409cad2c81b39487e5>)
- [https://github.com/django/django/commit/1a1e8278c46418bde24c86a65443b0674bae65e2](<https://github.com/django/django/commit/1a1e8278c46418bde24c86a65443b0674bae65e2>)
- [https://github.com/django/django/commit/c27a7eb9f40b64990398978152e62b6ff839c2e6](<https://github.com/django/django/commit/c27a7eb9f40b64990398978152e62b6ff839c2e6>)
- [https://docs.djangoproject.com/en/4.0/releases/security/](<https://docs.djangoproject.com/en/4.0/releases/security/>)
- [https://www.djangoproject.com/weblog/2022/feb/01/security-releases/](<https://www.djangoproject.com/weblog/2022/feb/01/security-releases/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-95rw-fx8r-36v6](<https://github.com/advisories/GHSA-95rw-fx8r-36v6>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2022-19](<https://osv.dev/vulnerability/PYSEC-2022-19>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2022-22818](<https://www.cve.org/CVERecord?id=CVE-2022-22818>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00078 · django 3.2.0: Header injection possible in Django (CVE-2021-32052)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00078
- **Title:** django 3.2.0: Header injection possible in Django (CVE-2021-32052)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Cross-Site Scripting (XSS))
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Header injection possible in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.2.

**Classification and identifiers**

- **CWE:** [CWE-79](<https://cwe.mitre.org/data/definitions/79.html>), [CWE-88](<https://cwe.mitre.org/data/definitions/88.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** [CAPEC-63: Cross-Site Scripting (XSS)](<https://capec.mitre.org/data/definitions/63.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-32052](<https://nvd.nist.gov/vuln/detail/CVE-2021-32052>), [GHSA-qm57-vhq3-3fwf](<https://github.com/advisories/GHSA-qm57-vhq3-3fwf>), [PYSEC-2021-8](<https://osv.dev/vulnerability/PYSEC-2021-8>)
- **Mapping basis:**
  - CWE-79 (Cross-Site Scripting (XSS))
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 6.1 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.02715 (2.71% estimated probability of exploitation in the next 30 days); percentile 86.77%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2021-32052): Header injection possible in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Cross-Site Scripting
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - Requires a user to take an action (CVSS UI:R)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: LOW; Availability: NONE
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:**
  - Script execution in a victim's browser session
  - Theft of session data readable by script
  - Actions performed as the victim
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data, limited unauthorized modification (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 2.7% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.2
- **Fixed version(s):** 2.2.22, 3.1.10, 3.2.2
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-qm57-vhq3-3fwf", "PYSEC-2021-8"\] |
| affected\_range | &gt;=3.2, &lt;3.2.2 |
| fixed\_versions | \["2.2.22", "3.1.10", "3.2.2"\] |
| reasons | \["GHSA-qm57-vhq3-3fwf: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-8: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.2 or later.

**Risk**

- **Risk score:** 28.5 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 61/100 from CVSS 6.1 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+0.8 exploitation: EPSS 0.027 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-qm57-vhq3-3fwf](<https://osv.dev/vulnerability/GHSA-qm57-vhq3-3fwf>)
- [https://osv.dev/vulnerability/PYSEC-2021-8](<https://osv.dev/vulnerability/PYSEC-2021-8>)
- [https://github.com/advisories/GHSA-qm57-vhq3-3fwf](<https://github.com/advisories/GHSA-qm57-vhq3-3fwf>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-32052](<https://nvd.nist.gov/vuln/detail/CVE-2021-32052>)
- [https://github.com/django/django/commit/e1e81aa1c4427411e3c68facdd761229ffea6f6f](<https://github.com/django/django/commit/e1e81aa1c4427411e3c68facdd761229ffea6f6f>)
- [https://bugzilla.redhat.com/show\_bug.cgi?id=1944801](<https://bugzilla.redhat.com/show_bug.cgi?id=1944801>)
- [https://docs.djangoproject.com/en/3.2/releases/security](<https://docs.djangoproject.com/en/3.2/releases/security>)
- [https://docs.djangoproject.com/en/3.2/releases/security/](<https://docs.djangoproject.com/en/3.2/releases/security/>)
- [http://www.openwall.com/lists/oss-security/2021/05/06/1](<http://www.openwall.com/lists/oss-security/2021/05/06/1>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)
- [https://www.djangoproject.com/weblog/2021/may/06/security-releases/](<https://www.djangoproject.com/weblog/2021/may/06/security-releases/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-qm57-vhq3-3fwf](<https://github.com/advisories/GHSA-qm57-vhq3-3fwf>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2021-8](<https://osv.dev/vulnerability/PYSEC-2021-8>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2021-32052](<https://nvd.nist.gov/vuln/detail/CVE-2021-32052>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-32052](<https://www.cve.org/CVERecord?id=CVE-2021-32052>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00079 · next 12.0.0: Next.js Content Injection Vulnerability for Image Optimization (CVE-2025-55173)

**Severity: MEDIUM** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00079
- **Title:** next 12.0.0: Next.js Content Injection Vulnerability for Image Optimization (CVE-2025-55173)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency (Improper Input Validation)
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js Content Injection Vulnerability for Image Optimization. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=0.9.9, &lt;14.2.31.

**Classification and identifiers**

- **CWE:** [CWE-20](<https://cwe.mitre.org/data/definitions/20.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2025-55173](<https://nvd.nist.gov/vuln/detail/CVE-2025-55173>), [GHSA-xv57-4mr9-wg8v](<https://github.com/advisories/GHSA-xv57-4mr9-wg8v>)
- **Mapping basis:**
  - CWE-20 (Improper Input Validation)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 4.3 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.00777 (0.78% estimated probability of exploitation in the next 30 days); percentile 52.35%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2025-55173): Next.js Content Injection Vulnerability for Image Optimization. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Malformed Input Abuse
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - Requires a user to take an action (CVSS UI:R)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: LOW; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:** Depends on how the unvalidated input is used
- **Business impact:** If exploited, this could lead to limited unauthorized modification (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 0.8% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=0.9.9, &lt;14.2.31
- **Fixed version(s):** 14.2.31, 15.4.5
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-xv57-4mr9-wg8v"\] |
| affected\_range | &gt;=0.9.9, &lt;14.2.31 |
| fixed\_versions | \["14.2.31", "15.4.5"\] |
| reasons | \["GHSA-xv57-4mr9-wg8v: version 12.0.0 is inside the affected range &gt;=0.9.9, &lt;14.2.31"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 14.2.31 or later.

**Risk**

- **Risk score:** 28.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 43/100 from CVSS 4.3 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+0.2 exploitation: EPSS 0.008 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-xv57-4mr9-wg8v](<https://osv.dev/vulnerability/GHSA-xv57-4mr9-wg8v>)
- [https://github.com/advisories/GHSA-xv57-4mr9-wg8v](<https://github.com/advisories/GHSA-xv57-4mr9-wg8v>)
- [https://nvd.nist.gov/vuln/detail/CVE-2025-55173](<https://nvd.nist.gov/vuln/detail/CVE-2025-55173>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-xv57-4mr9-wg8v](<https://github.com/vercel/next.js/security/advisories/GHSA-xv57-4mr9-wg8v>)
- [https://github.com/vercel/next.js/commit/6b12c60c61ee80cb0443ccd20de82ca9b4422ddd](<https://github.com/vercel/next.js/commit/6b12c60c61ee80cb0443ccd20de82ca9b4422ddd>)
- [https://github.com/vercel/next.js](<https://github.com/vercel/next.js>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-xv57-4mr9-wg8v](<https://github.com/advisories/GHSA-xv57-4mr9-wg8v>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2025-55173](<https://www.cve.org/CVERecord?id=CVE-2025-55173>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00080 · django 3.2.0: Django Denial-of-service in django.utils.text.Truncator (CVE-2023-43665)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00080
- **Title:** django 3.2.0: Django Denial-of-service in django.utils.text.Truncator (CVE-2023-43665)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django Denial-of-service in django.utils.text.Truncator. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2a1, &lt;3.2.22.

**Classification and identifiers**

- **CWE:** [CWE-1284](<https://cwe.mitre.org/data/definitions/1284.html>), [CWE-400](<https://cwe.mitre.org/data/definitions/400.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2023-43665](<https://nvd.nist.gov/vuln/detail/CVE-2023-43665>), [GHSA-h8gc-pgj2-vjm3](<https://github.com/advisories/GHSA-h8gc-pgj2-vjm3>), [PYSEC-2023-226](<https://osv.dev/vulnerability/PYSEC-2023-226>)
- **Mapping basis:**
  - CWE-400 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 5.9 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H; source: OSV advisory GHSA-h8gc-pgj2-vjm3)
- **EPSS:** 0.01525 (1.52% estimated probability of exploitation in the next 30 days); percentile 75.02%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2023-43665): Django Denial-of-service in django.utils.text.Truncator. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from OSV advisory GHSA-h8gc-pgj2-vjm3
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from OSV advisory GHSA-h8gc-pgj2-vjm3).
- **Impact stated by the scanner:** EPSS estimates a 1.5% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2a1, &lt;3.2.22
- **Fixed version(s):** 3.2.22, 4.1.12, 4.2.6
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-h8gc-pgj2-vjm3", "PYSEC-2023-226"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.22 |
| fixed\_versions | \["3.2.22", "4.1.12", "4.2.6"\] |
| reasons | \["GHSA-h8gc-pgj2-vjm3: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-226: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.22 or later.

**Risk**

- **Risk score:** 27.4 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 59/100 from CVSS 5.9 (OSV advisory GHSA-h8gc-pgj2-vjm3)
  - \+0.5 exploitation: EPSS 0.015 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-h8gc-pgj2-vjm3](<https://osv.dev/vulnerability/GHSA-h8gc-pgj2-vjm3>)
- [https://osv.dev/vulnerability/PYSEC-2023-226](<https://osv.dev/vulnerability/PYSEC-2023-226>)
- [https://github.com/advisories/GHSA-h8gc-pgj2-vjm3](<https://github.com/advisories/GHSA-h8gc-pgj2-vjm3>)
- [https://nvd.nist.gov/vuln/detail/CVE-2023-43665](<https://nvd.nist.gov/vuln/detail/CVE-2023-43665>)
- [https://github.com/django/django/commit/be9c27c4d18c2e6a5be8af4e53c0797440794473](<https://github.com/django/django/commit/be9c27c4d18c2e6a5be8af4e53c0797440794473>)
- [https://github.com/django/django/commit/c7b7024742250414e426ad49fb80db943e7ba4e8](<https://github.com/django/django/commit/c7b7024742250414e426ad49fb80db943e7ba4e8>)
- [https://github.com/django/django/commit/ccdade1a0262537868d7ca64374de3d957ca50c5](<https://github.com/django/django/commit/ccdade1a0262537868d7ca64374de3d957ca50c5>)
- [https://www.djangoproject.com/weblog/2023/oct/04/security-releases/](<https://www.djangoproject.com/weblog/2023/oct/04/security-releases/>)
- [https://docs.djangoproject.com/en/4.2/releases/security/](<https://docs.djangoproject.com/en/4.2/releases/security/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-h8gc-pgj2-vjm3](<https://github.com/advisories/GHSA-h8gc-pgj2-vjm3>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2023-226](<https://osv.dev/vulnerability/PYSEC-2023-226>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2023-43665](<https://www.cve.org/CVERecord?id=CVE-2023-43665>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00082 · django 3.2.0: Directory-traversal in Django (CVE-2021-45452)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00082
- **Title:** django 3.2.0: Directory-traversal in Django (CVE-2021-45452)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Path Traversal)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Directory-traversal in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.11.

**Classification and identifiers**

- **CWE:** [CWE-22](<https://cwe.mitre.org/data/definitions/22.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-126: Path Traversal](<https://capec.mitre.org/data/definitions/126.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-45452](<https://nvd.nist.gov/vuln/detail/CVE-2021-45452>), [GHSA-jrh2-hc4r-7jwx](<https://github.com/advisories/GHSA-jrh2-hc4r-7jwx>), [PYSEC-2022-3](<https://osv.dev/vulnerability/PYSEC-2022-3>)
- **Mapping basis:**
  - CWE-22 (Path Traversal)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 5.3 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N; source: OSV advisory GHSA-jrh2-hc4r-7jwx)
- **EPSS:** 0.02588 (2.59% estimated probability of exploitation in the next 30 days); percentile 86.03%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2021-45452): Directory-traversal in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Directory Traversal
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from OSV advisory GHSA-jrh2-hc4r-7jwx
- **Potential impact:**
  - Disclosure of files readable by the application
  - Overwrite or deletion of files where the path is written to
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data (rating basis: CVSS vector from OSV advisory GHSA-jrh2-hc4r-7jwx).
- **Impact stated by the scanner:** EPSS estimates a 2.6% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.11
- **Fixed version(s):** 2.2.26, 3.2.11, 4.0.1
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-jrh2-hc4r-7jwx", "PYSEC-2022-3"\] |
| affected\_range | &gt;=3.2, &lt;3.2.11 |
| fixed\_versions | \["2.2.26", "3.2.11", "4.0.1"\] |
| reasons | \["GHSA-jrh2-hc4r-7jwx: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-3: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.11 or later.

**Risk**

- **Risk score:** 25.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 53/100 from CVSS 5.3 (OSV advisory GHSA-jrh2-hc4r-7jwx)
  - \+0.8 exploitation: EPSS 0.026 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-jrh2-hc4r-7jwx](<https://osv.dev/vulnerability/GHSA-jrh2-hc4r-7jwx>)
- [https://osv.dev/vulnerability/PYSEC-2022-3](<https://osv.dev/vulnerability/PYSEC-2022-3>)
- [https://github.com/advisories/GHSA-jrh2-hc4r-7jwx](<https://github.com/advisories/GHSA-jrh2-hc4r-7jwx>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-45452](<https://nvd.nist.gov/vuln/detail/CVE-2021-45452>)
- [https://github.com/django/django/commit/4cb35b384ceef52123fc66411a73c36a706825e1](<https://github.com/django/django/commit/4cb35b384ceef52123fc66411a73c36a706825e1>)
- [https://github.com/django/django/commit/8d2f7cff76200cbd2337b2cf1707e383eb1fb54b](<https://github.com/django/django/commit/8d2f7cff76200cbd2337b2cf1707e383eb1fb54b>)
- [https://github.com/django/django/commit/e1592e0f26302e79856cc7f2218ae848ae19b0f6](<https://github.com/django/django/commit/e1592e0f26302e79856cc7f2218ae848ae19b0f6>)
- [https://docs.djangoproject.com/en/4.0/releases/security/](<https://docs.djangoproject.com/en/4.0/releases/security/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)
- [https://www.djangoproject.com/weblog/2022/jan/04/security-releases/](<https://www.djangoproject.com/weblog/2022/jan/04/security-releases/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-jrh2-hc4r-7jwx](<https://github.com/advisories/GHSA-jrh2-hc4r-7jwx>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2022-3](<https://osv.dev/vulnerability/PYSEC-2022-3>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-45452](<https://www.cve.org/CVERecord?id=CVE-2021-45452>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00083 · django 3.2.0: Regular expression denial-of-service in Django (CVE-2024-27351)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00083
- **Title:** django 3.2.0: Regular expression denial-of-service in Django (CVE-2024-27351)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Inefficient Regular Expression (ReDoS))
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Regular expression denial-of-service in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.25.

**Classification and identifiers**

- **CWE:** [CWE-1333](<https://cwe.mitre.org/data/definitions/1333.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** [CAPEC-492: Regular Expression Exponential Blowup](<https://capec.mitre.org/data/definitions/492.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2024-27351](<https://nvd.nist.gov/vuln/detail/CVE-2024-27351>), [GHSA-vm8q-m57g-pff3](<https://github.com/advisories/GHSA-vm8q-m57g-pff3>), [PYSEC-2024-47](<https://osv.dev/vulnerability/PYSEC-2024-47>)
- **Mapping basis:**
  - CWE-1333 (Inefficient Regular Expression (ReDoS))
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 5.3 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:H; source: CISA-ADP (via CVE.org), CVSS v3.1)
- **EPSS:** 0.02353 (2.35% estimated probability of exploitation in the next 30 days); percentile 84.46%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2024-27351): Regular expression denial-of-service in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - Requires a user to take an action (CVSS UI:R)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: HIGH
  - Note: Basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to loss of service availability (rating basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 2.4% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.25
- **Fixed version(s):** 3.2.25, 4.2.11, 5.0.3
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-vm8q-m57g-pff3", "PYSEC-2024-47"\] |
| affected\_range | &gt;=3.2, &lt;3.2.25 |
| fixed\_versions | \["3.2.25", "4.2.11", "5.0.3"\] |
| reasons | \["GHSA-vm8q-m57g-pff3: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2024-47: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.25 or later.

**Risk**

- **Risk score:** 24.9 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 53/100 from CVSS 5.3 (CISA-ADP (via CVE.org), CVSS v3.1)
  - \+0.7 exploitation: EPSS 0.024 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:H); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-vm8q-m57g-pff3](<https://osv.dev/vulnerability/GHSA-vm8q-m57g-pff3>)
- [https://osv.dev/vulnerability/PYSEC-2024-47](<https://osv.dev/vulnerability/PYSEC-2024-47>)
- [https://github.com/advisories/GHSA-vm8q-m57g-pff3](<https://github.com/advisories/GHSA-vm8q-m57g-pff3>)
- [https://nvd.nist.gov/vuln/detail/CVE-2024-27351](<https://nvd.nist.gov/vuln/detail/CVE-2024-27351>)
- [https://github.com/django/django/commit/072963e4c4d0b3a7a8c5412bc0c7d27d1a9c3521](<https://github.com/django/django/commit/072963e4c4d0b3a7a8c5412bc0c7d27d1a9c3521>)
- [https://github.com/django/django/commit/3394fc6132436eca89e997083bae9985fb7e761e](<https://github.com/django/django/commit/3394fc6132436eca89e997083bae9985fb7e761e>)
- [https://github.com/django/django/commit/3c9a2771cc80821e041b16eb36c1c37af5349d4a](<https://github.com/django/django/commit/3c9a2771cc80821e041b16eb36c1c37af5349d4a>)
- [https://groups.google.com/forum/\#%21forum/django-announce](<https://groups.google.com/forum/#%21forum/django-announce>)
- [https://docs.djangoproject.com/en/5.0/releases/security/](<https://docs.djangoproject.com/en/5.0/releases/security/>)
- [https://www.djangoproject.com/weblog/2024/mar/04/security-releases/](<https://www.djangoproject.com/weblog/2024/mar/04/security-releases/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-vm8q-m57g-pff3](<https://github.com/advisories/GHSA-vm8q-m57g-pff3>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2024-47](<https://osv.dev/vulnerability/PYSEC-2024-47>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2024-27351](<https://www.cve.org/CVERecord?id=CVE-2024-27351>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00084 · django 3.2.0: Django Denial of service vulnerability in django.utils.encoding.uri\_to\_iri (CVE-2023-41164)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00084
- **Title:** django 3.2.0: Django Denial of service vulnerability in django.utils.encoding.uri\_to\_iri (CVE-2023-41164)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Uncontrolled Resource Consumption)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django Denial of service vulnerability in django.utils.encoding.uri\_to\_iri. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.21.

**Classification and identifiers**

- **CWE:** [CWE-1284](<https://cwe.mitre.org/data/definitions/1284.html>), [CWE-400](<https://cwe.mitre.org/data/definitions/400.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1499: Endpoint Denial of Service](<https://attack.mitre.org/techniques/T1499/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2023-41164](<https://nvd.nist.gov/vuln/detail/CVE-2023-41164>), [GHSA-7h4p-27mh-hmrw](<https://github.com/advisories/GHSA-7h4p-27mh-hmrw>), [PYSEC-2023-225](<https://osv.dev/vulnerability/PYSEC-2023-225>)
- **Mapping basis:**
  - CWE-400 (Uncontrolled Resource Consumption)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 5.3 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L; source: OSV advisory GHSA-7h4p-27mh-hmrw)
- **EPSS:** 0.01584 (1.58% estimated probability of exploitation in the next 30 days); percentile 75.96%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2023-41164): Django Denial of service vulnerability in django.utils.encoding.uri\_to\_iri. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Denial of Service
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: LOW
  - Note: Basis: CVSS vector from OSV advisory GHSA-7h4p-27mh-hmrw
- **Potential impact:** Degraded or unavailable service
- **Business impact:** If the weakness is real and reachable, it could lead to reduced service availability (rating basis: CVSS vector from OSV advisory GHSA-7h4p-27mh-hmrw).
- **Impact stated by the scanner:** EPSS estimates a 1.6% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.21
- **Fixed version(s):** 3.2.21, 4.1.11, 4.2.5
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-7h4p-27mh-hmrw", "PYSEC-2023-225"\] |
| affected\_range | &gt;=3.2, &lt;3.2.21 |
| fixed\_versions | \["3.2.21", "4.1.11", "4.2.5"\] |
| reasons | \["GHSA-7h4p-27mh-hmrw: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-225: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.21 or later.

**Risk**

- **Risk score:** 24.8 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 53/100 from CVSS 5.3 (OSV advisory GHSA-7h4p-27mh-hmrw)
  - \+0.5 exploitation: EPSS 0.016 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-7h4p-27mh-hmrw](<https://osv.dev/vulnerability/GHSA-7h4p-27mh-hmrw>)
- [https://osv.dev/vulnerability/PYSEC-2023-225](<https://osv.dev/vulnerability/PYSEC-2023-225>)
- [https://github.com/advisories/GHSA-7h4p-27mh-hmrw](<https://github.com/advisories/GHSA-7h4p-27mh-hmrw>)
- [https://nvd.nist.gov/vuln/detail/CVE-2023-41164](<https://nvd.nist.gov/vuln/detail/CVE-2023-41164>)
- [https://github.com/django/django/commit/6f030b1149bd8fa4ba90452e77cb3edc095ce54e](<https://github.com/django/django/commit/6f030b1149bd8fa4ba90452e77cb3edc095ce54e>)
- [https://github.com/django/django/commit/9c51b4dcfa0cefcb48231f4d71cafa80821f87b9](<https://github.com/django/django/commit/9c51b4dcfa0cefcb48231f4d71cafa80821f87b9>)
- [https://github.com/django/django/commit/ba00bc5ec6a7eff5e08be438f7b5b0e9574e8ff0](<https://github.com/django/django/commit/ba00bc5ec6a7eff5e08be438f7b5b0e9574e8ff0>)
- [https://www.djangoproject.com/weblog/2023/sep/04/security-releases/](<https://www.djangoproject.com/weblog/2023/sep/04/security-releases/>)
- [https://docs.djangoproject.com/en/4.2/releases/security/](<https://docs.djangoproject.com/en/4.2/releases/security/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-7h4p-27mh-hmrw](<https://github.com/advisories/GHSA-7h4p-27mh-hmrw>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2023-225](<https://osv.dev/vulnerability/PYSEC-2023-225>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2023-41164](<https://www.cve.org/CVERecord?id=CVE-2023-41164>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00085 · django 3.2.0: Django allows enumeration of user e-mail addresses (CVE-2024-45231)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00085
- **Title:** django 3.2.0: Django allows enumeration of user e-mail addresses (CVE-2024-45231)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django allows enumeration of user e-mail addresses. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;4.2.16.

**Classification and identifiers**

- **CWE:** [CWE-203](<https://cwe.mitre.org/data/definitions/203.html>), [CWE-204](<https://cwe.mitre.org/data/definitions/204.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2024-45231](<https://nvd.nist.gov/vuln/detail/CVE-2024-45231>), [GHSA-rrqc-c2jx-6jgv](<https://github.com/advisories/GHSA-rrqc-c2jx-6jgv>), [PYSEC-2026-1297](<https://osv.dev/vulnerability/PYSEC-2026-1297>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-203, CWE-204
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 5.3 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N; source: CISA-ADP (via CVE.org), CVSS v3.1)
- **EPSS:** 0.01093 (1.09% estimated probability of exploitation in the next 30 days); percentile 65.10%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2024-45231): Django allows enumeration of user e-mail addresses. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data (rating basis: CVSS vector from CISA-ADP (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 1.1% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;4.2.16
- **Fixed version(s):** 4.2.16, 5.0.9, 5.1.1
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-rrqc-c2jx-6jgv", "PYSEC-2026-1297"\] |
| affected\_range | &lt;4.2.16 |
| fixed\_versions | \["4.2.16", "5.0.9", "5.1.1"\] |
| reasons | \["GHSA-rrqc-c2jx-6jgv: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2026-1297: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 4.2.16 or later.

**Risk**

- **Risk score:** 24.7 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 53/100 from CVSS 5.3 (CISA-ADP (via CVE.org), CVSS v3.1)
  - \+0.3 exploitation: EPSS 0.011 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-rrqc-c2jx-6jgv](<https://osv.dev/vulnerability/GHSA-rrqc-c2jx-6jgv>)
- [https://osv.dev/vulnerability/PYSEC-2026-1297](<https://osv.dev/vulnerability/PYSEC-2026-1297>)
- [https://github.com/advisories/GHSA-rrqc-c2jx-6jgv](<https://github.com/advisories/GHSA-rrqc-c2jx-6jgv>)
- [https://nvd.nist.gov/vuln/detail/CVE-2024-45231](<https://nvd.nist.gov/vuln/detail/CVE-2024-45231>)
- [https://github.com/django/django/commit/3c733c78d6f8e50296d6e248968b6516c92a53ca](<https://github.com/django/django/commit/3c733c78d6f8e50296d6e248968b6516c92a53ca>)
- [https://github.com/django/django/commit/96d84047715ea1715b4bd1594e46122b8a77b9e2](<https://github.com/django/django/commit/96d84047715ea1715b4bd1594e46122b8a77b9e2>)
- [https://github.com/django/django/commit/bf4888d317ba4506d091eeac6e8b4f1fcc731199](<https://github.com/django/django/commit/bf4888d317ba4506d091eeac6e8b4f1fcc731199>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-rrqc-c2jx-6jgv](<https://github.com/advisories/GHSA-rrqc-c2jx-6jgv>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2026-1297](<https://osv.dev/vulnerability/PYSEC-2026-1297>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2024-45231](<https://www.cve.org/CVERecord?id=CVE-2024-45231>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00091 · django 3.2.0: Django: DomainNameValidator permits newline characters that may enable HTTP header injection (CVE-2026-53878)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00091
- **Title:** django 3.2.0: Django: DomainNameValidator permits newline characters that may enable HTTP header injection (CVE-2026-53878)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django: DomainNameValidator permits newline characters that may enable HTTP header injection. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;5.2.16.

**Classification and identifiers**

- **CWE:** [CWE-144](<https://cwe.mitre.org/data/definitions/144.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-53878](<https://nvd.nist.gov/vuln/detail/CVE-2026-53878>), [GHSA-8qcx-xf44-272x](<https://github.com/advisories/GHSA-8qcx-xf44-272x>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-144
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 5.3 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N; source: DSF (via CVE.org), CVSS v4.0)
- **EPSS:** 0.00327 (0.33% estimated probability of exploitation in the next 30 days); percentile 18.23%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** DSF
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2026-53878): Django: DomainNameValidator permits newline characters that may enable HTTP header injection. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - Requires passive user interaction (CVSS UI:P)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from DSF (via CVE.org), CVSS v4.0
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** No direct impact on confidentiality, integrity or availability by itself; it weakens a defence that limits other flaws.
- **Impact stated by the scanner:** EPSS estimates a 0.3% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;5.2.16
- **Fixed version(s):** 5.2.16, 6.0.7
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-8qcx-xf44-272x"\] |
| affected\_range | &lt;5.2.16 |
| fixed\_versions | \["5.2.16", "6.0.7"\] |
| reasons | \["GHSA-8qcx-xf44-272x: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 5.2.16 or later.

**Risk**

- **Risk score:** 24.5 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 53/100 from CVSS 5.3 (DSF (via CVE.org), CVSS v4.0)
  - \+0.1 exploitation: EPSS 0.003 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-8qcx-xf44-272x](<https://osv.dev/vulnerability/GHSA-8qcx-xf44-272x>)
- [https://github.com/advisories/GHSA-8qcx-xf44-272x](<https://github.com/advisories/GHSA-8qcx-xf44-272x>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-53878](<https://nvd.nist.gov/vuln/detail/CVE-2026-53878>)
- [https://github.com/django/django/commit/3a720d0d8bf2529253b98968f10ca73daf6d693c](<https://github.com/django/django/commit/3a720d0d8bf2529253b98968f10ca73daf6d693c>)
- [https://github.com/django/django/commit/a5de13f1491f1dbf2bb0ad9b91570524ebbc8acd](<https://github.com/django/django/commit/a5de13f1491f1dbf2bb0ad9b91570524ebbc8acd>)
- [https://github.com/django/django/commit/d5d60ed0323cddaa0ce0237a26a3d49ac21ee05e](<https://github.com/django/django/commit/d5d60ed0323cddaa0ce0237a26a3d49ac21ee05e>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-8qcx-xf44-272x](<https://github.com/advisories/GHSA-8qcx-xf44-272x>) |
| CVE.org (CNA: DSF) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-53878](<https://www.cve.org/CVERecord?id=CVE-2026-53878>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00092 · next 12.0.0: Next.js Race Condition to Cache Poisoning (CVE-2025-32421)

**Severity: LOW** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00092
- **Title:** next 12.0.0: Next.js Race Condition to Cache Poisoning (CVE-2025-32421)
- **Severity:** LOW
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js Race Condition to Cache Poisoning. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=0.9.9, &lt;14.2.24.

**Classification and identifiers**

- **CWE:** [CWE-362](<https://cwe.mitre.org/data/definitions/362.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2025-32421](<https://nvd.nist.gov/vuln/detail/CVE-2025-32421>), [GHSA-qpjv-v59x-3qc4](<https://github.com/advisories/GHSA-qpjv-v59x-3qc4>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-362
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 3.7 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.00396 (0.40% estimated probability of exploitation in the next 30 days); percentile 25.44%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** LOW
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2025-32421): Next.js Race Condition to Cache Poisoning. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If exploited, this could lead to limited exposure of data (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 0.4% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=0.9.9, &lt;14.2.24
- **Fixed version(s):** 14.2.24, 15.1.6
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-qpjv-v59x-3qc4"\] |
| affected\_range | &gt;=0.9.9, &lt;14.2.24 |
| fixed\_versions | \["14.2.24", "15.1.6"\] |
| reasons | \["GHSA-qpjv-v59x-3qc4: version 12.0.0 is inside the affected range &gt;=0.9.9, &lt;14.2.24"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 14.2.24 or later.

**Risk**

- **Risk score:** 24.3 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 37/100 from CVSS 3.7 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+0.1 exploitation: EPSS 0.004 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://osv.dev/vulnerability/GHSA-qpjv-v59x-3qc4](<https://osv.dev/vulnerability/GHSA-qpjv-v59x-3qc4>)
- [https://github.com/advisories/GHSA-qpjv-v59x-3qc4](<https://github.com/advisories/GHSA-qpjv-v59x-3qc4>)
- [https://nvd.nist.gov/vuln/detail/CVE-2025-32421](<https://nvd.nist.gov/vuln/detail/CVE-2025-32421>)
- [https://github.com/vercel/next.js/security/advisories/GHSA-qpjv-v59x-3qc4](<https://github.com/vercel/next.js/security/advisories/GHSA-qpjv-v59x-3qc4>)
- [https://github.com/vercel/next.js](<https://github.com/vercel/next.js>)
- [https://vercel.com/changelog/cve-2025-32421](<https://vercel.com/changelog/cve-2025-32421>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-qpjv-v59x-3qc4](<https://github.com/advisories/GHSA-qpjv-v59x-3qc4>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2025-32421](<https://www.cve.org/CVERecord?id=CVE-2025-32421>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00093 · django 3.2.0: Path Traversal in Django (CVE-2021-33203)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00093
- **Title:** django 3.2.0: Path Traversal in Django (CVE-2021-33203)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Path Traversal)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Path Traversal in Django. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &gt;=3.2, &lt;3.2.4.

**Classification and identifiers**

- **CWE:** [CWE-22](<https://cwe.mitre.org/data/definitions/22.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-126: Path Traversal](<https://capec.mitre.org/data/definitions/126.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2021-33203](<https://nvd.nist.gov/vuln/detail/CVE-2021-33203>), [GHSA-68w8-qjq3-2gfm](<https://github.com/advisories/GHSA-68w8-qjq3-2gfm>), [PYSEC-2021-98](<https://osv.dev/vulnerability/PYSEC-2021-98>)
- **Mapping basis:**
  - CWE-22 (Path Traversal)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 4.9 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.02492 (2.49% estimated probability of exploitation in the next 30 days); percentile 85.40%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2021-33203): Path Traversal in Django. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Directory Traversal
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - Requires a high-privileged account (CVSS PR:H)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:**
  - Disclosure of files readable by the application
  - Overwrite or deletion of files where the path is written to
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 2.5% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &gt;=3.2, &lt;3.2.4
- **Fixed version(s):** 2.2.24, 3.1.12, 3.2.4
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-68w8-qjq3-2gfm", "PYSEC-2021-98"\] |
| affected\_range | &gt;=3.2, &lt;3.2.4 |
| fixed\_versions | \["2.2.24", "3.1.12", "3.2.4"\] |
| reasons | \["GHSA-68w8-qjq3-2gfm: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-98: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 3.2.4 or later.

**Risk**

- **Risk score:** 23.2 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 49/100 from CVSS 4.9 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+0.7 exploitation: EPSS 0.025 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-68w8-qjq3-2gfm](<https://osv.dev/vulnerability/GHSA-68w8-qjq3-2gfm>)
- [https://osv.dev/vulnerability/PYSEC-2021-98](<https://osv.dev/vulnerability/PYSEC-2021-98>)
- [https://github.com/advisories/GHSA-68w8-qjq3-2gfm](<https://github.com/advisories/GHSA-68w8-qjq3-2gfm>)
- [https://nvd.nist.gov/vuln/detail/CVE-2021-33203](<https://nvd.nist.gov/vuln/detail/CVE-2021-33203>)
- [https://github.com/django/django/commit/053cc9534d174dc89daba36724ed2dcb36755b90](<https://github.com/django/django/commit/053cc9534d174dc89daba36724ed2dcb36755b90>)
- [https://github.com/django/django/commit/20c67a0693c4ede2b09af02574823485e82e4c8f](<https://github.com/django/django/commit/20c67a0693c4ede2b09af02574823485e82e4c8f>)
- [https://github.com/django/django/commit/dfaba12cda060b8b292ae1d271b44bf810b1c5b9](<https://github.com/django/django/commit/dfaba12cda060b8b292ae1d271b44bf810b1c5b9>)
- [https://docs.djangoproject.com/en/3.2/releases/security/](<https://docs.djangoproject.com/en/3.2/releases/security/>)
- [https://www.djangoproject.com/weblog/2021/jun/02/security-releases/](<https://www.djangoproject.com/weblog/2021/jun/02/security-releases/>)
- [https://groups.google.com/forum/\#!forum/django-announce](<https://groups.google.com/forum/#!forum/django-announce>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-68w8-qjq3-2gfm](<https://github.com/advisories/GHSA-68w8-qjq3-2gfm>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2021-98](<https://osv.dev/vulnerability/PYSEC-2021-98>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2021-33203](<https://nvd.nist.gov/vuln/detail/CVE-2021-33203>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2021-33203](<https://www.cve.org/CVERecord?id=CVE-2021-33203>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00095 · requests (declared &gt;=2.0): Insufficiently Protected Credentials in Requests (CVE-2018-18074)

**Severity: HIGH** · **Class: Intelligence-only indicator** · **Status: Unverified advisory**

**Overview**

- **Finding ID:** SEC-00095
- **Title:** requests (declared &gt;=2.0): Insufficiently Protected Credentials in Requests (CVE-2018-18074)
- **Severity:** HIGH
- **Confidence:** LOW
- **Status:** Unverified advisory
- **Finding class:** Intelligence-only indicator
- **Vulnerability category:** Vulnerable Dependency (Cleartext Storage of Sensitive Information)
- **Affected asset:** PyPI:requests@&gt;=2.0
- **Affected component:** Dependency: requests (version unknown) \[PyPI\]
- **Location:** backend/requirements.txt:4
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Insufficiently Protected Credentials in Requests. An advisory exists for this package but it could not be established that this version is affected; verify manually. Affected range: &lt;2.20.0.

**Classification and identifiers**

- **CWE:** [CWE-522](<https://cwe.mitre.org/data/definitions/522.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A04:2021 Insecure Design
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1552.001: Unsecured Credentials: Credentials In Files](<https://attack.mitre.org/techniques/T1552/001/>)
- **CAPEC:** [CAPEC-37: Retrieve Embedded Sensitive Data](<https://capec.mitre.org/data/definitions/37.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2018-18074](<https://nvd.nist.gov/vuln/detail/CVE-2018-18074>), [GHSA-x84v-xcm2-53pg](<https://github.com/advisories/GHSA-x84v-xcm2-53pg>), [PYSEC-2018-28](<https://osv.dev/vulnerability/PYSEC-2018-28>)
- **Mapping basis:**
  - CWE-522 (Cleartext Storage of Sensitive Information)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 7.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.06925 (6.93% estimated probability of exploitation in the next 30 days); percentile 94.87%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** HIGH
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** requests is affected by a published vulnerability (CVE-2018-18074): Insufficiently Protected Credentials in Requests. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Credential Abuse
- **Prerequisites:**
  - The installed version must actually fall in the affected range (not established)
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:** Disclosure of credentials or sensitive data
- **Business impact:** If this component turns out to be affected, the advisory describes a flaw that could lead to exposure of data the system holds (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 6.9% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** requests
- **Installed version:** unknown: declared range &gt;=2.0
- **Affected version range:** &lt;2.20.0
- **Fixed version(s):** 2.20.0, c45d7c49ea75133e52ab22a8e9e13173938e36ff
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-x84v-xcm2-53pg", "PYSEC-2018-28"\] |
| affected\_range | &lt;2.20.0 |
| fixed\_versions | \["2.20.0", "c45d7c49ea75133e52ab22a8e9e13173938e36ff"\] |
| reasons | \["GHSA-x84v-xcm2-53pg: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2018-28: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

**Remediation**

Upgrade requests to 2.20.0 or later.

**Risk**

- **Risk score:** 19.1 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P4
- **Rationale:**
  - Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+2.1 exploitation: EPSS 0.069 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY
- **Not known:** Installed version unknown: only a declared range is available

**References**

- [https://osv.dev/vulnerability/GHSA-x84v-xcm2-53pg](<https://osv.dev/vulnerability/GHSA-x84v-xcm2-53pg>)
- [https://osv.dev/vulnerability/PYSEC-2018-28](<https://osv.dev/vulnerability/PYSEC-2018-28>)
- [https://github.com/advisories/GHSA-x84v-xcm2-53pg](<https://github.com/advisories/GHSA-x84v-xcm2-53pg>)
- [https://nvd.nist.gov/vuln/detail/CVE-2018-18074](<https://nvd.nist.gov/vuln/detail/CVE-2018-18074>)
- [https://github.com/requests/requests/issues/4716](<https://github.com/requests/requests/issues/4716>)
- [https://github.com/requests/requests/pull/4718](<https://github.com/requests/requests/pull/4718>)
- [https://github.com/requests/requests/commit/c45d7c49ea75133e52ab22a8e9e13173938e36ff](<https://github.com/requests/requests/commit/c45d7c49ea75133e52ab22a8e9e13173938e36ff>)
- [https://bugs.debian.org/910766](<https://bugs.debian.org/910766>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-x84v-xcm2-53pg](<https://github.com/advisories/GHSA-x84v-xcm2-53pg>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2018-28](<https://osv.dev/vulnerability/PYSEC-2018-28>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2018-18074](<https://nvd.nist.gov/vuln/detail/CVE-2018-18074>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2018-18074](<https://www.cve.org/CVERecord?id=CVE-2018-18074>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00096 · django 3.2.0: Django Improper Output Neutralization for Logs vulnerability (CVE-2025-48432)

**Severity: MEDIUM** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00096
- **Title:** django 3.2.0: Django Improper Output Neutralization for Logs vulnerability (CVE-2025-48432)
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Log Injection)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django Improper Output Neutralization for Logs vulnerability. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;4.2.22.

**Classification and identifiers**

- **CWE:** [CWE-117](<https://cwe.mitre.org/data/definitions/117.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A09:2021 Security Logging and Monitoring Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2025-48432](<https://nvd.nist.gov/vuln/detail/CVE-2025-48432>), [GHSA-7xr5-9hcq-chf9](<https://github.com/advisories/GHSA-7xr5-9hcq-chf9>)
- **Mapping basis:**
  - CWE-117 (Log Injection)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 4.0 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:L/A:N; source: mitre (via CVE.org), CVSS v3.1)
- **EPSS:** 0.01098 (1.10% estimated probability of exploitation in the next 30 days); percentile 65.25%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2025-48432): Django Improper Output Neutralization for Logs vulnerability. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Log Forging
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: LOW; Availability: NONE
  - Note: Basis: CVSS vector from mitre (via CVE.org), CVSS v3.1
- **Potential impact:** Misleading audit trails
- **Business impact:** If the weakness is real and reachable, it could lead to limited unauthorized modification (rating basis: CVSS vector from mitre (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 1.1% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;4.2.22
- **Fixed version(s):** 4.2.22, 5.1.10, 5.2.2
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-7xr5-9hcq-chf9"\] |
| affected\_range | &lt;4.2.22 |
| fixed\_versions | \["4.2.22", "5.1.10", "5.2.2"\] |
| reasons | \["GHSA-7xr5-9hcq-chf9: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 4.2.22 or later.

**Risk**

- **Risk score:** 19.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 40/100 from CVSS 4.0 (mitre (via CVE.org), CVSS v3.1)
  - \+0.3 exploitation: EPSS 0.011 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:L/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-7xr5-9hcq-chf9](<https://osv.dev/vulnerability/GHSA-7xr5-9hcq-chf9>)
- [https://github.com/advisories/GHSA-7xr5-9hcq-chf9](<https://github.com/advisories/GHSA-7xr5-9hcq-chf9>)
- [https://nvd.nist.gov/vuln/detail/CVE-2025-48432](<https://nvd.nist.gov/vuln/detail/CVE-2025-48432>)
- [https://docs.djangoproject.com/en/dev/releases/security](<https://docs.djangoproject.com/en/dev/releases/security>)
- [https://github.com/django/django](<https://github.com/django/django>)
- [https://github.com/pypa/advisory-database/tree/main/vulns/django/PYSEC-2025-47.yaml](<https://github.com/pypa/advisory-database/tree/main/vulns/django/PYSEC-2025-47.yaml>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-7xr5-9hcq-chf9](<https://github.com/advisories/GHSA-7xr5-9hcq-chf9>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2025-48432](<https://www.cve.org/CVERecord?id=CVE-2025-48432>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00105 · next 12.0.0: Next.js missing cache-control header may lead to CDN caching empty reply (CVE-2023-46298)

**Severity: LOW** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00105
- **Title:** next 12.0.0: Next.js missing cache-control header may lead to CDN caching empty reply (CVE-2023-46298)
- **Severity:** LOW
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** npm:next@12.0.0
- **Affected component:** Dependency: next@12.0.0 \[npm\]
- **Location:** frontend/package-lock.json:23
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Next.js missing cache-control header may lead to CDN caching empty reply. Version 12.0.0 is resolved in a lockfile and lies inside the advisory's affected range. Affected range: &gt;=0.9.9, &lt;13.4.20-canary.13.

**Classification and identifiers**

- **CWE:** not available
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2023-46298](<https://nvd.nist.gov/vuln/detail/CVE-2023-46298>), [GHSA-c59h-r6p8-q9wc](<https://github.com/advisories/GHSA-c59h-r6p8-q9wc>)
- **Mapping basis:**
  - category only: the finding carries no CWE
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** 0.01775 (1.77% estimated probability of exploitation in the next 30 days); percentile 78.71%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** LOW
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** next 12.0.0 is affected by a published vulnerability (CVE-2023-46298): Next.js missing cache-control header may lead to CDN caching empty reply. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:** The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: not recorded
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** EPSS estimates a 1.8% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** npm
- **Package name:** next
- **Installed version:** 12.0.0
- **Affected version range:** &gt;=0.9.9, &lt;13.4.20-canary.13
- **Fixed version(s):** 13.4.20-canary.13
- **Direct or transitive:** direct
- **Dependency path:** direct dependency of the project (declared in frontend/package-lock.json)
- **Version resolved from a lockfile:** yes

**Technical evidence**

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-c59h-r6p8-q9wc"\] |
| affected\_range | &gt;=0.9.9, &lt;13.4.20-canary.13 |
| fixed\_versions | \["13.4.20-canary.13"\] |
| reasons | \["GHSA-c59h-r6p8-q9wc: version 12.0.0 is inside the affected range &gt;=0.9.9, &lt;13.4.20-canary.13"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade next to 13.4.20-canary.13 or later.

**Risk**

- **Risk score:** 17.5 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+0.5 exploitation: EPSS 0.018 probability of exploitation in 30 days
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED
- **Not known:** CVSS score unavailable for this CVE: base taken from the advisory/scanner severity label

**References**

- [https://osv.dev/vulnerability/GHSA-c59h-r6p8-q9wc](<https://osv.dev/vulnerability/GHSA-c59h-r6p8-q9wc>)
- [https://github.com/advisories/GHSA-c59h-r6p8-q9wc](<https://github.com/advisories/GHSA-c59h-r6p8-q9wc>)
- [https://nvd.nist.gov/vuln/detail/CVE-2023-46298](<https://nvd.nist.gov/vuln/detail/CVE-2023-46298>)
- [https://github.com/vercel/next.js/issues/45301](<https://github.com/vercel/next.js/issues/45301>)
- [https://github.com/vercel/next.js/pull/54732](<https://github.com/vercel/next.js/pull/54732>)
- [https://github.com/vercel/next.js/commit/20d05958ff853e9c9e42139ffec294336881c648](<https://github.com/vercel/next.js/commit/20d05958ff853e9c9e42139ffec294336881c648>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-c59h-r6p8-q9wc](<https://github.com/advisories/GHSA-c59h-r6p8-q9wc>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2023-46298](<https://www.cve.org/CVERecord?id=CVE-2023-46298>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00106 · requests (declared &gt;=2.0): Python Requests Session Fixation (CVE-2015-2296)

**Severity: MEDIUM** · **Class: Intelligence-only indicator** · **Status: Unverified advisory**

**Overview**

- **Finding ID:** SEC-00106
- **Title:** requests (declared &gt;=2.0): Python Requests Session Fixation (CVE-2015-2296)
- **Severity:** MEDIUM
- **Confidence:** LOW
- **Status:** Unverified advisory
- **Finding class:** Intelligence-only indicator
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** PyPI:requests@&gt;=2.0
- **Affected component:** Dependency: requests (version unknown) \[PyPI\]
- **Location:** backend/requirements.txt:4
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Python Requests Session Fixation. An advisory exists for this package but it could not be established that this version is affected; verify manually. Affected range: &gt;=2.1.0, &lt;2.6.0.

**Classification and identifiers**

- **CWE:** not available
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2015-2296](<https://nvd.nist.gov/vuln/detail/CVE-2015-2296>), [GHSA-pg2w-x9wp-vw92](<https://github.com/advisories/GHSA-pg2w-x9wp-vw92>), [PYSEC-2015-17](<https://osv.dev/vulnerability/PYSEC-2015-17>)
- **Mapping basis:**
  - category only: the finding carries no CWE
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 6.8 (CVSS version: 2.0; vector: AV:N/AC:M/Au:N/C:P/I:P/A:P; source: NVD (nvd@nist.gov, CVSS v2.0))
- **EPSS:** 0.03156 (3.16% estimated probability of exploitation in the next 30 days); percentile 88.74%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** requests is affected by a published vulnerability (CVE-2015-2296): Python Requests Session Fixation. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - The installed version must actually fall in the affected range (not established)
  - Reachable over the network (CVSS AV:N)
  - No authentication required (CVSS Au:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: LOW; Availability: LOW
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v2.0)
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If this component turns out to be affected, the advisory describes a flaw that could lead to limited exposure of data, limited unauthorized modification, reduced service availability (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v2.0)).
- **Impact stated by the scanner:** EPSS estimates a 3.2% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** requests
- **Installed version:** unknown: declared range &gt;=2.0
- **Affected version range:** &gt;=2.1.0, &lt;2.6.0
- **Fixed version(s):** 2.6.0, 3bd8afbff29e50b38f889b2f688785a669b9aafc
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-pg2w-x9wp-vw92", "PYSEC-2015-17"\] |
| affected\_range | &gt;=2.1.0, &lt;2.6.0 |
| fixed\_versions | \["2.6.0", "3bd8afbff29e50b38f889b2f688785a669b9aafc"\] |
| reasons | \["GHSA-pg2w-x9wp-vw92: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2015-17: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

**Remediation**

Upgrade requests to 2.6.0 or later.

**Risk**

- **Risk score:** 17.1 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 68/100 from CVSS 6.8 (NVD (nvd@nist.gov, CVSS v2.0))
  - \+0.9 exploitation: EPSS 0.032 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (AV:N/AC:M/Au:N/C:P/I:P/A:P); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY
- **Not known:** Installed version unknown: only a declared range is available

**References**

- [https://osv.dev/vulnerability/GHSA-pg2w-x9wp-vw92](<https://osv.dev/vulnerability/GHSA-pg2w-x9wp-vw92>)
- [https://osv.dev/vulnerability/PYSEC-2015-17](<https://osv.dev/vulnerability/PYSEC-2015-17>)
- [https://github.com/advisories/GHSA-pg2w-x9wp-vw92](<https://github.com/advisories/GHSA-pg2w-x9wp-vw92>)
- [https://nvd.nist.gov/vuln/detail/CVE-2015-2296](<https://nvd.nist.gov/vuln/detail/CVE-2015-2296>)
- [https://github.com/kennethreitz/requests/commit/3bd8afbff29e50b38f889b2f688785a669b9aafc](<https://github.com/kennethreitz/requests/commit/3bd8afbff29e50b38f889b2f688785a669b9aafc>)
- [https://github.com/psf/requests/commit/3bd8afbff29e50b38f889b2f688785a669b9aafc](<https://github.com/psf/requests/commit/3bd8afbff29e50b38f889b2f688785a669b9aafc>)
- [https://github.com/psf/requests](<https://github.com/psf/requests>)
- [http://www.openwall.com/lists/oss-security/2015/03/15/1](<http://www.openwall.com/lists/oss-security/2015/03/15/1>)
- [http://www.ubuntu.com/usn/USN-2531-1](<http://www.ubuntu.com/usn/USN-2531-1>)
- [http://www.openwall.com/lists/oss-security/2015/03/14/4](<http://www.openwall.com/lists/oss-security/2015/03/14/4>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-pg2w-x9wp-vw92](<https://github.com/advisories/GHSA-pg2w-x9wp-vw92>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2015-17](<https://osv.dev/vulnerability/PYSEC-2015-17>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2015-2296](<https://nvd.nist.gov/vuln/detail/CVE-2015-2296>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2015-2296](<https://www.cve.org/CVERecord?id=CVE-2015-2296>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00107 · Dependencies without a pinned version

**Severity: LOW** · **Class: Confirmed vulnerability** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00107
- **Title:** Dependencies without a pinned version
- **Severity:** LOW
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Confirmed vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** backend/requirements.txt
- **Affected component:** Dependency
- **Location:** backend/requirements.txt:4
- **Rule:** DEP-UNPINNED (scanner category DEPENDENCY; module dependencies)

**Description**

1 dependencies in backend/requirements.txt are not pinned with '==': requests.

**Classification and identifiers**

- **CWE:** not available
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - category only: the finding carries no CWE
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The installed version depends on when the install runs. A compromised or vulnerable new release is pulled in automatically, and the version in use cannot be matched against advisories.
- **Potential attack type:** Component Exploitation
- **Prerequisites:** not available
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: not recorded
- **Potential impact:** The installed version depends on when the install runs. A compromised or vulnerable new release is pulled in automatically, and the version in use cannot be matched against advisories.
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** The installed version depends on when the install runs. A compromised or vulnerable new release is pulled in automatically, and the version in use cannot be matched against advisories.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** not available
- **Installed version:** unknown: declared range not available
- **Affected version range:** not available
- **Fixed version(s):** not available
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** not available

**Technical evidence**

1. **MANIFEST**: unpinned dependency declarations (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraints | {"requests": "&gt;=2.0"} |
| count | 1 |
| packages | \["requests"\] |
| truncated | false |

**Remediation**

Pin exact versions (\`name==1.2.3\`, ideally with \`--hash\`) or keep ranges in the manifest and commit a lockfile that records the resolved versions.

**Risk**

- **Risk score:** 17.0 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-03-Dependency-Chain-Abuse](<https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-03-Dependency-Chain-Abuse>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-UNPINNED |

### SEC-00108 · requests (declared &gt;=2.0): Unintended leak of Proxy-Authorization header in requests (CVE-2023-32681)

**Severity: MEDIUM** · **Class: Intelligence-only indicator** · **Status: Unverified advisory**

**Overview**

- **Finding ID:** SEC-00108
- **Title:** requests (declared &gt;=2.0): Unintended leak of Proxy-Authorization header in requests (CVE-2023-32681)
- **Severity:** MEDIUM
- **Confidence:** LOW
- **Status:** Unverified advisory
- **Finding class:** Intelligence-only indicator
- **Vulnerability category:** Vulnerable Dependency (Information Exposure)
- **Affected asset:** PyPI:requests@&gt;=2.0
- **Affected component:** Dependency: requests (version unknown) \[PyPI\]
- **Location:** backend/requirements.txt:4
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Unintended leak of Proxy-Authorization header in requests. An advisory exists for this package but it could not be established that this version is affected; verify manually. Affected range: &gt;=2.3.0, &lt;2.31.0.

**Classification and identifiers**

- **CWE:** [CWE-200](<https://cwe.mitre.org/data/definitions/200.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1592.002: Gather Victim Host Information: Software](<https://attack.mitre.org/techniques/T1592/002/>)
- **CAPEC:** [CAPEC-118: Collect and Analyze Information](<https://capec.mitre.org/data/definitions/118.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2023-32681](<https://nvd.nist.gov/vuln/detail/CVE-2023-32681>), [GHSA-j8r2-6x86-q33q](<https://github.com/advisories/GHSA-j8r2-6x86-q33q>), [PYSEC-2023-74](<https://osv.dev/vulnerability/PYSEC-2023-74>)
- **Mapping basis:**
  - CWE-200 (Information Exposure)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 6.1 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.02570 (2.57% estimated probability of exploitation in the next 30 days); percentile 85.92%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** requests is affected by a published vulnerability (CVE-2023-32681): Unintended leak of Proxy-Authorization header in requests. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Information Disclosure
- **Prerequisites:**
  - The installed version must actually fall in the affected range (not established)
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - Requires a user to take an action (CVSS UI:R)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:** Disclosure of technical details useful for targeting
- **Business impact:** If this component turns out to be affected, the advisory describes a flaw that could lead to exposure of data the system holds (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 2.6% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** requests
- **Installed version:** unknown: declared range &gt;=2.0
- **Affected version range:** &gt;=2.3.0, &lt;2.31.0
- **Fixed version(s):** 2.31.0, 74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-j8r2-6x86-q33q", "PYSEC-2023-74"\] |
| affected\_range | &gt;=2.3.0, &lt;2.31.0 |
| fixed\_versions | \["2.31.0", "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"\] |
| reasons | \["GHSA-j8r2-6x86-q33q: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2023-74: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

**Remediation**

Upgrade requests to 2.31.0 or later.

**Risk**

- **Risk score:** 15.4 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 61/100 from CVSS 6.1 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+0.8 exploitation: EPSS 0.026 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY
- **Not known:** Installed version unknown: only a declared range is available

**References**

- [https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q](<https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q>)
- [https://osv.dev/vulnerability/PYSEC-2023-74](<https://osv.dev/vulnerability/PYSEC-2023-74>)
- [https://github.com/advisories/GHSA-j8r2-6x86-q33q](<https://github.com/advisories/GHSA-j8r2-6x86-q33q>)
- [https://nvd.nist.gov/vuln/detail/CVE-2023-32681](<https://nvd.nist.gov/vuln/detail/CVE-2023-32681>)
- [https://github.com/psf/requests/security/advisories/GHSA-j8r2-6x86-q33q](<https://github.com/psf/requests/security/advisories/GHSA-j8r2-6x86-q33q>)
- [https://github.com/psf/requests/commit/74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5](<https://github.com/psf/requests/commit/74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5>)
- [https://github.com/psf/requests](<https://github.com/psf/requests>)
- [https://github.com/psf/requests/releases/tag/v2.31.0](<https://github.com/psf/requests/releases/tag/v2.31.0>)
- [https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/AW7HNFGYP44RT3DUDQXG2QT3OEV2PJ7Y/](<https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/AW7HNFGYP44RT3DUDQXG2QT3OEV2PJ7Y/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-j8r2-6x86-q33q](<https://github.com/advisories/GHSA-j8r2-6x86-q33q>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2023-74](<https://osv.dev/vulnerability/PYSEC-2023-74>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2023-32681](<https://nvd.nist.gov/vuln/detail/CVE-2023-32681>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2023-32681](<https://www.cve.org/CVERecord?id=CVE-2023-32681>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00109 · requests (declared &gt;=2.0): Requests \`Session\` object does not verify requests after making first request with verify=False (CVE-2024-35195)

**Severity: MEDIUM** · **Class: Intelligence-only indicator** · **Status: Unverified advisory**

**Overview**

- **Finding ID:** SEC-00109
- **Title:** requests (declared &gt;=2.0): Requests \`Session\` object does not verify requests after making first request with verify=False (CVE-2024-35195)
- **Severity:** MEDIUM
- **Confidence:** LOW
- **Status:** Unverified advisory
- **Finding class:** Intelligence-only indicator
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** PyPI:requests@&gt;=2.0
- **Affected component:** Dependency: requests (version unknown) \[PyPI\]
- **Location:** backend/requirements.txt:4
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Requests \`Session\` object does not verify requests after making first request with verify=False. An advisory exists for this package but it could not be established that this version is affected; verify manually. Affected range: &lt;2.32.0.

**Classification and identifiers**

- **CWE:** [CWE-670](<https://cwe.mitre.org/data/definitions/670.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2024-35195](<https://nvd.nist.gov/vuln/detail/CVE-2024-35195>), [GHSA-9wx4-h78v-vm56](<https://github.com/advisories/GHSA-9wx4-h78v-vm56>), [PYSEC-2026-1873](<https://osv.dev/vulnerability/PYSEC-2026-1873>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-670
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 5.6 (CVSS version: 3.1; vector: CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.00379 (0.38% estimated probability of exploitation in the next 30 days); percentile 23.81%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** requests is affected by a published vulnerability (CVE-2024-35195): Requests \`Session\` object does not verify requests after making first request with verify=False. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - The installed version must actually fall in the affected range (not established)
  - Requires local access to the system (CVSS AV:L)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - Requires a high-privileged account (CVSS PR:H)
  - Requires a user to take an action (CVSS UI:R)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If this component turns out to be affected, the advisory describes a flaw that could lead to exposure of data the system holds, unauthorized modification of data or behaviour (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 0.4% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** requests
- **Installed version:** unknown: declared range &gt;=2.0
- **Affected version range:** &lt;2.32.0
- **Fixed version(s):** 2.32.0
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-9wx4-h78v-vm56", "PYSEC-2026-1873"\] |
| affected\_range | &lt;2.32.0 |
| fixed\_versions | \["2.32.0"\] |
| reasons | \["GHSA-9wx4-h78v-vm56: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2026-1873: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | unknown |

**Remediation**

Upgrade requests to 2.32.0 or later.

**Risk**

- **Risk score:** 13.9 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 56/100 from CVSS 5.6 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+0.1 exploitation: EPSS 0.004 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY
- **Not known:** Installed version unknown: only a declared range is available

**References**

- [https://osv.dev/vulnerability/GHSA-9wx4-h78v-vm56](<https://osv.dev/vulnerability/GHSA-9wx4-h78v-vm56>)
- [https://osv.dev/vulnerability/PYSEC-2026-1873](<https://osv.dev/vulnerability/PYSEC-2026-1873>)
- [https://github.com/advisories/GHSA-9wx4-h78v-vm56](<https://github.com/advisories/GHSA-9wx4-h78v-vm56>)
- [https://nvd.nist.gov/vuln/detail/CVE-2024-35195](<https://nvd.nist.gov/vuln/detail/CVE-2024-35195>)
- [https://github.com/psf/requests/security/advisories/GHSA-9wx4-h78v-vm56](<https://github.com/psf/requests/security/advisories/GHSA-9wx4-h78v-vm56>)
- [https://github.com/psf/requests/pull/6655](<https://github.com/psf/requests/pull/6655>)
- [https://github.com/psf/requests/commit/a58d7f2ffb4d00b46dca2d70a3932a0b37e22fac](<https://github.com/psf/requests/commit/a58d7f2ffb4d00b46dca2d70a3932a0b37e22fac>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-9wx4-h78v-vm56](<https://github.com/advisories/GHSA-9wx4-h78v-vm56>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2026-1873](<https://osv.dev/vulnerability/PYSEC-2026-1873>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2024-35195](<https://www.cve.org/CVERecord?id=CVE-2024-35195>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00110 · requests (declared &gt;=2.0): Requests has Insecure Temp File Reuse in its extract\_zipped\_paths() utility function (CVE-2026-25645)

**Severity: MEDIUM** · **Class: Intelligence-only indicator** · **Status: Unverified advisory**

**Overview**

- **Finding ID:** SEC-00110
- **Title:** requests (declared &gt;=2.0): Requests has Insecure Temp File Reuse in its extract\_zipped\_paths() utility function (CVE-2026-25645)
- **Severity:** MEDIUM
- **Confidence:** LOW
- **Status:** Unverified advisory
- **Finding class:** Intelligence-only indicator
- **Vulnerability category:** Vulnerable Dependency (Insecure Temporary File)
- **Affected asset:** PyPI:requests@&gt;=2.0
- **Affected component:** Dependency: requests (version unknown) \[PyPI\]
- **Location:** backend/requirements.txt:4
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Requests has Insecure Temp File Reuse in its extract\_zipped\_paths() utility function. An advisory exists for this package but it could not be established that this version is affected; verify manually. Affected range: &lt;2.33.0.

**Classification and identifiers**

- **CWE:** [CWE-377](<https://cwe.mitre.org/data/definitions/377.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-25645](<https://nvd.nist.gov/vuln/detail/CVE-2026-25645>), [GHSA-gc5v-m9x4-r6x2](<https://github.com/advisories/GHSA-gc5v-m9x4-r6x2>), [PYSEC-2026-2275](<https://osv.dev/vulnerability/PYSEC-2026-2275>)
- **Mapping basis:**
  - CWE-377 (Insecure Temporary File)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 5.5 (CVSS version: 3.1; vector: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N; source: NVD (nvd@nist.gov, CVSS v3.1))
- **EPSS:** 0.00223 (0.22% estimated probability of exploitation in the next 30 days); percentile 7.55%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** requests is affected by a published vulnerability (CVE-2026-25645): Requests has Insecure Temp File Reuse in its extract\_zipped\_paths() utility function. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Local File Tampering
- **Prerequisites:**
  - The installed version must actually fall in the affected range (not established)
  - Requires local access to the system (CVSS AV:L)
  - Low attack complexity (CVSS AC:L)
  - Requires a low-privileged account (CVSS PR:L)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: HIGH; Availability: NONE
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)
- **Potential impact:** Disclosure or corruption of data written to the file
- **Business impact:** If this component turns out to be affected, the advisory describes a flaw that could lead to unauthorized modification of data or behaviour (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v3.1)).
- **Impact stated by the scanner:** EPSS estimates a 0.2% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** requests
- **Installed version:** unknown: declared range &gt;=2.0
- **Affected version range:** &lt;2.33.0
- **Fixed version(s):** 2.33.0
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-gc5v-m9x4-r6x2", "PYSEC-2026-2275"\] |
| affected\_range | &lt;2.33.0 |
| fixed\_versions | \["2.33.0"\] |
| reasons | \["GHSA-gc5v-m9x4-r6x2: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2026-2275: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

**Remediation**

Upgrade requests to 2.33.0 or later.

**Risk**

- **Risk score:** 13.7 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 55/100 from CVSS 5.5 (NVD (nvd@nist.gov, CVSS v3.1))
  - \+0.1 exploitation: EPSS 0.002 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY
- **Not known:** Installed version unknown: only a declared range is available

**References**

- [https://osv.dev/vulnerability/GHSA-gc5v-m9x4-r6x2](<https://osv.dev/vulnerability/GHSA-gc5v-m9x4-r6x2>)
- [https://osv.dev/vulnerability/PYSEC-2026-2275](<https://osv.dev/vulnerability/PYSEC-2026-2275>)
- [https://github.com/advisories/GHSA-gc5v-m9x4-r6x2](<https://github.com/advisories/GHSA-gc5v-m9x4-r6x2>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-25645](<https://nvd.nist.gov/vuln/detail/CVE-2026-25645>)
- [https://github.com/psf/requests/security/advisories/GHSA-gc5v-m9x4-r6x2](<https://github.com/psf/requests/security/advisories/GHSA-gc5v-m9x4-r6x2>)
- [https://github.com/psf/requests/commit/66d21cb07bd6255b1280291c4fafb71803cdb3b7](<https://github.com/psf/requests/commit/66d21cb07bd6255b1280291c4fafb71803cdb3b7>)
- [https://github.com/psf/requests](<https://github.com/psf/requests>)
- [https://github.com/psf/requests/releases/tag/v2.33.0](<https://github.com/psf/requests/releases/tag/v2.33.0>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-gc5v-m9x4-r6x2](<https://github.com/advisories/GHSA-gc5v-m9x4-r6x2>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2026-2275](<https://osv.dev/vulnerability/PYSEC-2026-2275>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2026-25645](<https://nvd.nist.gov/vuln/detail/CVE-2026-25645>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-25645](<https://www.cve.org/CVERecord?id=CVE-2026-25645>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00116 · requests (declared &gt;=2.0): Requests vulnerable to .netrc credentials leak via malicious URLs (CVE-2024-47081)

**Severity: MEDIUM** · **Class: Intelligence-only indicator** · **Status: Unverified advisory**

**Overview**

- **Finding ID:** SEC-00116
- **Title:** requests (declared &gt;=2.0): Requests vulnerable to .netrc credentials leak via malicious URLs (CVE-2024-47081)
- **Severity:** MEDIUM
- **Confidence:** LOW
- **Status:** Unverified advisory
- **Finding class:** Intelligence-only indicator
- **Vulnerability category:** Vulnerable Dependency (Cleartext Storage of Sensitive Information)
- **Affected asset:** PyPI:requests@&gt;=2.0
- **Affected component:** Dependency: requests (version unknown) \[PyPI\]
- **Location:** backend/requirements.txt:4
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Requests vulnerable to .netrc credentials leak via malicious URLs. An advisory exists for this package but it could not be established that this version is affected; verify manually. Affected range: &lt;2.32.4.

**Classification and identifiers**

- **CWE:** [CWE-522](<https://cwe.mitre.org/data/definitions/522.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A04:2021 Insecure Design
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1552.001: Unsecured Credentials: Credentials In Files](<https://attack.mitre.org/techniques/T1552/001/>)
- **CAPEC:** [CAPEC-37: Retrieve Embedded Sensitive Data](<https://capec.mitre.org/data/definitions/37.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2024-47081](<https://nvd.nist.gov/vuln/detail/CVE-2024-47081>), [GHSA-9hjg-9r4m-mvj7](<https://github.com/advisories/GHSA-9hjg-9r4m-mvj7>), [PYSEC-2026-1872](<https://osv.dev/vulnerability/PYSEC-2026-1872>)
- **Mapping basis:**
  - CWE-522 (Cleartext Storage of Sensitive Information)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 5.3 (CVSS version: 3.1; vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N; source: GitHub\_M (via CVE.org), CVSS v3.1)
- **EPSS:** 0.01311 (1.31% estimated probability of exploitation in the next 30 days); percentile 70.79%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** requests is affected by a published vulnerability (CVE-2024-47081): Requests vulnerable to .netrc credentials leak via malicious URLs. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Credential Abuse
- **Prerequisites:**
  - The installed version must actually fall in the affected range (not established)
  - Reachable over the network (CVSS AV:N)
  - High attack complexity: conditions beyond the attacker's control must hold (CVSS AC:H)
  - No privileges required (CVSS PR:N)
  - Requires a user to take an action (CVSS UI:R)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1
- **Potential impact:** Disclosure of credentials or sensitive data
- **Business impact:** If this component turns out to be affected, the advisory describes a flaw that could lead to exposure of data the system holds (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v3.1).
- **Impact stated by the scanner:** EPSS estimates a 1.3% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** requests
- **Installed version:** unknown: declared range &gt;=2.0
- **Affected version range:** &lt;2.32.4
- **Fixed version(s):** 2.32.4
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-9hjg-9r4m-mvj7", "PYSEC-2026-1872"\] |
| affected\_range | &lt;2.32.4 |
| fixed\_versions | \["2.32.4"\] |
| reasons | \["GHSA-9hjg-9r4m-mvj7: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2026-1872: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | unknown |

**Remediation**

Upgrade requests to 2.32.4 or later.

**Risk**

- **Risk score:** 13.3 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 53/100 from CVSS 5.3 (GitHub\_M (via CVE.org), CVSS v3.1)
  - \+0.4 exploitation: EPSS 0.013 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY
- **Not known:** Installed version unknown: only a declared range is available

**References**

- [https://osv.dev/vulnerability/GHSA-9hjg-9r4m-mvj7](<https://osv.dev/vulnerability/GHSA-9hjg-9r4m-mvj7>)
- [https://osv.dev/vulnerability/PYSEC-2026-1872](<https://osv.dev/vulnerability/PYSEC-2026-1872>)
- [https://github.com/advisories/GHSA-9hjg-9r4m-mvj7](<https://github.com/advisories/GHSA-9hjg-9r4m-mvj7>)
- [https://nvd.nist.gov/vuln/detail/CVE-2024-47081](<https://nvd.nist.gov/vuln/detail/CVE-2024-47081>)
- [https://github.com/psf/requests/security/advisories/GHSA-9hjg-9r4m-mvj7](<https://github.com/psf/requests/security/advisories/GHSA-9hjg-9r4m-mvj7>)
- [https://github.com/psf/requests/pull/6965](<https://github.com/psf/requests/pull/6965>)
- [https://github.com/psf/requests/commit/96ba401c1296ab1dda74a2365ef36d88f7d144ef](<https://github.com/psf/requests/commit/96ba401c1296ab1dda74a2365ef36d88f7d144ef>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-9hjg-9r4m-mvj7](<https://github.com/advisories/GHSA-9hjg-9r4m-mvj7>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2026-1872](<https://osv.dev/vulnerability/PYSEC-2026-1872>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2024-47081](<https://www.cve.org/CVERecord?id=CVE-2024-47081>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00117 · requests (declared &gt;=2.0): Exposure of Sensitive Information to an Unauthorized Actor in Requests (CVE-2014-1830)

**Severity: MEDIUM** · **Class: Intelligence-only indicator** · **Status: Unverified advisory**

**Overview**

- **Finding ID:** SEC-00117
- **Title:** requests (declared &gt;=2.0): Exposure of Sensitive Information to an Unauthorized Actor in Requests (CVE-2014-1830)
- **Severity:** MEDIUM
- **Confidence:** LOW
- **Status:** Unverified advisory
- **Finding class:** Intelligence-only indicator
- **Vulnerability category:** Vulnerable Dependency (Information Exposure)
- **Affected asset:** PyPI:requests@&gt;=2.0
- **Affected component:** Dependency: requests (version unknown) \[PyPI\]
- **Location:** backend/requirements.txt:4
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Exposure of Sensitive Information to an Unauthorized Actor in Requests. An advisory exists for this package but it could not be established that this version is affected; verify manually. Affected range: &lt;2.3.0.

**Classification and identifiers**

- **CWE:** [CWE-200](<https://cwe.mitre.org/data/definitions/200.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1592.002: Gather Victim Host Information: Software](<https://attack.mitre.org/techniques/T1592/002/>)
- **CAPEC:** [CAPEC-118: Collect and Analyze Information](<https://capec.mitre.org/data/definitions/118.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2014-1830](<https://nvd.nist.gov/vuln/detail/CVE-2014-1830>), [GHSA-652x-xj99-gmcc](<https://github.com/advisories/GHSA-652x-xj99-gmcc>), [PYSEC-2014-14](<https://osv.dev/vulnerability/PYSEC-2014-14>)
- **Mapping basis:**
  - CWE-200 (Information Exposure)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 5.0 (CVSS version: 2.0; vector: AV:N/AC:L/Au:N/C:P/I:N/A:N; source: NVD (nvd@nist.gov, CVSS v2.0))
- **EPSS:** 0.02036 (2.04% estimated probability of exploitation in the next 30 days); percentile 81.78%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** requests is affected by a published vulnerability (CVE-2014-1830): Exposure of Sensitive Information to an Unauthorized Actor in Requests. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Information Disclosure
- **Prerequisites:**
  - The installed version must actually fall in the affected range (not established)
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No authentication required (CVSS Au:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v2.0)
- **Potential impact:** Disclosure of technical details useful for targeting
- **Business impact:** If this component turns out to be affected, the advisory describes a flaw that could lead to limited exposure of data (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v2.0)).
- **Impact stated by the scanner:** EPSS estimates a 2.0% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** requests
- **Installed version:** unknown: declared range &gt;=2.0
- **Affected version range:** &lt;2.3.0
- **Fixed version(s):** 2.3.0
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-652x-xj99-gmcc", "PYSEC-2014-14"\] |
| affected\_range | &lt;2.3.0 |
| fixed\_versions | \["2.3.0"\] |
| reasons | \["GHSA-652x-xj99-gmcc: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2014-14: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

**Remediation**

Upgrade requests to 2.3.0 or later.

**Risk**

- **Risk score:** 12.7 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from CVSS 5.0 (NVD (nvd@nist.gov, CVSS v2.0))
  - \+0.6 exploitation: EPSS 0.020 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (AV:N/AC:L/Au:N/C:P/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY
- **Not known:** Installed version unknown: only a declared range is available

**References**

- [https://osv.dev/vulnerability/GHSA-652x-xj99-gmcc](<https://osv.dev/vulnerability/GHSA-652x-xj99-gmcc>)
- [https://osv.dev/vulnerability/PYSEC-2014-14](<https://osv.dev/vulnerability/PYSEC-2014-14>)
- [https://github.com/advisories/GHSA-652x-xj99-gmcc](<https://github.com/advisories/GHSA-652x-xj99-gmcc>)
- [https://nvd.nist.gov/vuln/detail/CVE-2014-1830](<https://nvd.nist.gov/vuln/detail/CVE-2014-1830>)
- [https://github.com/kennethreitz/requests/issues/1885](<https://github.com/kennethreitz/requests/issues/1885>)
- [https://github.com/psf/requests/issues/1885](<https://github.com/psf/requests/issues/1885>)
- [https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=733108](<https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=733108>)
- [http://www.debian.org/security/2015/dsa-3146](<http://www.debian.org/security/2015/dsa-3146>)
- [http://www.mandriva.com/security/advisories?name=MDVSA-2015:133](<http://www.mandriva.com/security/advisories?name=MDVSA-2015:133>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-652x-xj99-gmcc](<https://github.com/advisories/GHSA-652x-xj99-gmcc>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2014-14](<https://osv.dev/vulnerability/PYSEC-2014-14>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2014-1830](<https://nvd.nist.gov/vuln/detail/CVE-2014-1830>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2014-1830](<https://www.cve.org/CVERecord?id=CVE-2014-1830>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00118 · requests (declared &gt;=2.0): Exposure of Sensitive Information to an Unauthorized Actor in Requests (CVE-2014-1829)

**Severity: MEDIUM** · **Class: Intelligence-only indicator** · **Status: Unverified advisory**

**Overview**

- **Finding ID:** SEC-00118
- **Title:** requests (declared &gt;=2.0): Exposure of Sensitive Information to an Unauthorized Actor in Requests (CVE-2014-1829)
- **Severity:** MEDIUM
- **Confidence:** LOW
- **Status:** Unverified advisory
- **Finding class:** Intelligence-only indicator
- **Vulnerability category:** Vulnerable Dependency (Information Exposure)
- **Affected asset:** PyPI:requests@&gt;=2.0
- **Affected component:** Dependency: requests (version unknown) \[PyPI\]
- **Location:** backend/requirements.txt:4
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Exposure of Sensitive Information to an Unauthorized Actor in Requests. An advisory exists for this package but it could not be established that this version is affected; verify manually. Affected range: &lt;2.3.0.

**Classification and identifiers**

- **CWE:** [CWE-200](<https://cwe.mitre.org/data/definitions/200.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1592.002: Gather Victim Host Information: Software](<https://attack.mitre.org/techniques/T1592/002/>)
- **CAPEC:** [CAPEC-118: Collect and Analyze Information](<https://capec.mitre.org/data/definitions/118.html>)
- **Related CVE / GHSA / OSV identifiers:** [CVE-2014-1829](<https://nvd.nist.gov/vuln/detail/CVE-2014-1829>), [GHSA-cfj3-7x9c-4p3h](<https://github.com/advisories/GHSA-cfj3-7x9c-4p3h>), [PYSEC-2014-13](<https://osv.dev/vulnerability/PYSEC-2014-13>)
- **Mapping basis:**
  - CWE-200 (Information Exposure)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** 5.0 (CVSS version: 2.0; vector: AV:N/AC:L/Au:N/C:P/I:N/A:N; source: NVD (nvd@nist.gov, CVSS v2.0))
- **EPSS:** 0.02200 (2.20% estimated probability of exploitation in the next 30 days); percentile 83.25%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** MEDIUM
- **Assigning CNA:** mitre
- **Intelligence sources:** cve.org, epss, nvd, osv

**Attack and impact**

- **Attack scenario:** requests is affected by a published vulnerability (CVE-2014-1829): Exposure of Sensitive Information to an Unauthorized Actor in Requests. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Information Disclosure
- **Prerequisites:**
  - The installed version must actually fall in the affected range (not established)
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No authentication required (CVSS Au:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from NVD (nvd@nist.gov, CVSS v2.0)
- **Potential impact:** Disclosure of technical details useful for targeting
- **Business impact:** If this component turns out to be affected, the advisory describes a flaw that could lead to limited exposure of data (rating basis: CVSS vector from NVD (nvd@nist.gov, CVSS v2.0)).
- **Impact stated by the scanner:** EPSS estimates a 2.2% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** requests
- **Installed version:** unknown: declared range &gt;=2.0
- **Affected version range:** &lt;2.3.0
- **Fixed version(s):** 2.3.0
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-cfj3-7x9c-4p3h", "PYSEC-2014-13"\] |
| affected\_range | &lt;2.3.0 |
| fixed\_versions | \["2.3.0"\] |
| reasons | \["GHSA-cfj3-7x9c-4p3h: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2014-13: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

**Remediation**

Upgrade requests to 2.3.0 or later.

**Risk**

- **Risk score:** 12.7 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from CVSS 5.0 (NVD (nvd@nist.gov, CVSS v2.0))
  - \+0.7 exploitation: EPSS 0.022 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (AV:N/AC:L/Au:N/C:P/I:N/A:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY
- **Not known:** Installed version unknown: only a declared range is available

**References**

- [https://osv.dev/vulnerability/GHSA-cfj3-7x9c-4p3h](<https://osv.dev/vulnerability/GHSA-cfj3-7x9c-4p3h>)
- [https://osv.dev/vulnerability/PYSEC-2014-13](<https://osv.dev/vulnerability/PYSEC-2014-13>)
- [https://github.com/advisories/GHSA-cfj3-7x9c-4p3h](<https://github.com/advisories/GHSA-cfj3-7x9c-4p3h>)
- [https://nvd.nist.gov/vuln/detail/CVE-2014-1829](<https://nvd.nist.gov/vuln/detail/CVE-2014-1829>)
- [https://github.com/kennethreitz/requests/issues/1885](<https://github.com/kennethreitz/requests/issues/1885>)
- [https://github.com/psf/requests/issues/1885](<https://github.com/psf/requests/issues/1885>)
- [https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=733108](<https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=733108>)
- [http://www.ubuntu.com/usn/USN-2382-1](<http://www.ubuntu.com/usn/USN-2382-1>)
- [http://www.debian.org/security/2015/dsa-3146](<http://www.debian.org/security/2015/dsa-3146>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-cfj3-7x9c-4p3h](<https://github.com/advisories/GHSA-cfj3-7x9c-4p3h>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2014-13](<https://osv.dev/vulnerability/PYSEC-2014-13>) |
| NVD | CVSS, CWE, CPE configurations | [https://nvd.nist.gov/vuln/detail/CVE-2014-1829](<https://nvd.nist.gov/vuln/detail/CVE-2014-1829>) |
| CVE.org (CNA: mitre) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2014-1829](<https://www.cve.org/CVERecord?id=CVE-2014-1829>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00120 · django 3.2.0: Django: cache middleware may expose private responses when unrelated request cookies are present (CVE-2026-48588)

**Severity: LOW** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00120
- **Title:** django 3.2.0: Django: cache middleware may expose private responses when unrelated request cookies are present (CVE-2026-48588)
- **Severity:** LOW
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django: cache middleware may expose private responses when unrelated request cookies are present. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;5.2.16.

**Classification and identifiers**

- **CWE:** [CWE-524](<https://cwe.mitre.org/data/definitions/524.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-48588](<https://nvd.nist.gov/vuln/detail/CVE-2026-48588>), [GHSA-3h9f-r86x-qvjx](<https://github.com/advisories/GHSA-3h9f-r86x-qvjx>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-524
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 2.3 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N; source: DSF (via CVE.org), CVSS v4.0)
- **EPSS:** 0.00429 (0.43% estimated probability of exploitation in the next 30 days); percentile 28.85%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** LOW
- **Assigning CNA:** DSF
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2026-48588): Django: cache middleware may expose private responses when unrelated request cookies are present. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - Requires passive user interaction (CVSS UI:P)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from DSF (via CVE.org), CVSS v4.0
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data (rating basis: CVSS vector from DSF (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 0.4% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;5.2.16
- **Fixed version(s):** 5.2.16, 6.0.7
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-3h9f-r86x-qvjx"\] |
| affected\_range | &lt;5.2.16 |
| fixed\_versions | \["5.2.16", "6.0.7"\] |
| reasons | \["GHSA-3h9f-r86x-qvjx: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 5.2.16 or later.

**Risk**

- **Risk score:** 11.5 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 23/100 from CVSS 2.3 (DSF (via CVE.org), CVSS v4.0)
  - \+0.1 exploitation: EPSS 0.004 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-3h9f-r86x-qvjx](<https://osv.dev/vulnerability/GHSA-3h9f-r86x-qvjx>)
- [https://github.com/advisories/GHSA-3h9f-r86x-qvjx](<https://github.com/advisories/GHSA-3h9f-r86x-qvjx>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-48588](<https://nvd.nist.gov/vuln/detail/CVE-2026-48588>)
- [https://github.com/django/django/commit/64f9a2b2283fde3ec69fb0dfe441cf0f6f411ba3](<https://github.com/django/django/commit/64f9a2b2283fde3ec69fb0dfe441cf0f6f411ba3>)
- [https://github.com/django/django/commit/6e365f8d01f2ba0bbd90968d76a42600fb8bc4b1](<https://github.com/django/django/commit/6e365f8d01f2ba0bbd90968d76a42600fb8bc4b1>)
- [https://github.com/django/django/commit/721685aa7799cc9327bd202cd1f70bd012ca95a7](<https://github.com/django/django/commit/721685aa7799cc9327bd202cd1f70bd012ca95a7>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-3h9f-r86x-qvjx](<https://github.com/advisories/GHSA-3h9f-r86x-qvjx>) |
| CVE.org (CNA: DSF) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-48588](<https://www.cve.org/CVERecord?id=CVE-2026-48588>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00121 · django 3.2.0: Django: UpdateCacheMiddleware may disclose cached responses due to case-sensitive Cache-Control handling (CVE-2026-8404)

**Severity: LOW** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00121
- **Title:** django 3.2.0: Django: UpdateCacheMiddleware may disclose cached responses due to case-sensitive Cache-Control handling (CVE-2026-8404)
- **Severity:** LOW
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django: UpdateCacheMiddleware may disclose cached responses due to case-sensitive Cache-Control handling. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;5.2.15.

**Classification and identifiers**

- **CWE:** [CWE-178](<https://cwe.mitre.org/data/definitions/178.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-8404](<https://nvd.nist.gov/vuln/detail/CVE-2026-8404>), [GHSA-8cjm-8mp7-r2xf](<https://github.com/advisories/GHSA-8cjm-8mp7-r2xf>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-178
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 2.3 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N; source: DSF (via CVE.org), CVSS v4.0)
- **EPSS:** 0.00429 (0.43% estimated probability of exploitation in the next 30 days); percentile 28.85%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** LOW
- **Assigning CNA:** DSF
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2026-8404): Django: UpdateCacheMiddleware may disclose cached responses due to case-sensitive Cache-Control handling. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - Requires passive user interaction (CVSS UI:P)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from DSF (via CVE.org), CVSS v4.0
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data (rating basis: CVSS vector from DSF (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 0.4% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;5.2.15
- **Fixed version(s):** 5.2.15, 6.0.6
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-8cjm-8mp7-r2xf"\] |
| affected\_range | &lt;5.2.15 |
| fixed\_versions | \["5.2.15", "6.0.6"\] |
| reasons | \["GHSA-8cjm-8mp7-r2xf: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 5.2.15 or later.

**Risk**

- **Risk score:** 11.5 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 23/100 from CVSS 2.3 (DSF (via CVE.org), CVSS v4.0)
  - \+0.1 exploitation: EPSS 0.004 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-8cjm-8mp7-r2xf](<https://osv.dev/vulnerability/GHSA-8cjm-8mp7-r2xf>)
- [https://github.com/advisories/GHSA-8cjm-8mp7-r2xf](<https://github.com/advisories/GHSA-8cjm-8mp7-r2xf>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-8404](<https://nvd.nist.gov/vuln/detail/CVE-2026-8404>)
- [https://github.com/django/django/commit/366d9ae6e8d1469c04e9ebdc1bcd098fc14a3b1e](<https://github.com/django/django/commit/366d9ae6e8d1469c04e9ebdc1bcd098fc14a3b1e>)
- [https://github.com/django/django/commit/b4330259ffbe1a031ed14daab1f35697460f10f2](<https://github.com/django/django/commit/b4330259ffbe1a031ed14daab1f35697460f10f2>)
- [https://github.com/django/django/commit/d618d7ae4fec727d5b582bd24f803c28d17bf7cd](<https://github.com/django/django/commit/d618d7ae4fec727d5b582bd24f803c28d17bf7cd>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-8cjm-8mp7-r2xf](<https://github.com/advisories/GHSA-8cjm-8mp7-r2xf>) |
| CVE.org (CNA: DSF) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-8404](<https://www.cve.org/CVERecord?id=CVE-2026-8404>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00122 · django 3.2.0: Django: has\_vary\_header may expose cached responses when Vary values contain whitespace (CVE-2026-48587)

**Severity: LOW** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00122
- **Title:** django 3.2.0: Django: has\_vary\_header may expose cached responses when Vary values contain whitespace (CVE-2026-48587)
- **Severity:** LOW
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django: has\_vary\_header may expose cached responses when Vary values contain whitespace. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;5.2.15.

**Classification and identifiers**

- **CWE:** [CWE-1023](<https://cwe.mitre.org/data/definitions/1023.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-48587](<https://nvd.nist.gov/vuln/detail/CVE-2026-48587>), [GHSA-923m-gv2p-w5qp](<https://github.com/advisories/GHSA-923m-gv2p-w5qp>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-1023
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 2.3 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N; source: DSF (via CVE.org), CVSS v4.0)
- **EPSS:** 0.00429 (0.43% estimated probability of exploitation in the next 30 days); percentile 28.85%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** LOW
- **Assigning CNA:** DSF
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2026-48587): Django: has\_vary\_header may expose cached responses when Vary values contain whitespace. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - Requires passive user interaction (CVSS UI:P)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from DSF (via CVE.org), CVSS v4.0
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data (rating basis: CVSS vector from DSF (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 0.4% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;5.2.15
- **Fixed version(s):** 5.2.15, 6.0.6
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-923m-gv2p-w5qp"\] |
| affected\_range | &lt;5.2.15 |
| fixed\_versions | \["5.2.15", "6.0.6"\] |
| reasons | \["GHSA-923m-gv2p-w5qp: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 5.2.15 or later.

**Risk**

- **Risk score:** 11.5 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 23/100 from CVSS 2.3 (DSF (via CVE.org), CVSS v4.0)
  - \+0.1 exploitation: EPSS 0.004 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-923m-gv2p-w5qp](<https://osv.dev/vulnerability/GHSA-923m-gv2p-w5qp>)
- [https://github.com/advisories/GHSA-923m-gv2p-w5qp](<https://github.com/advisories/GHSA-923m-gv2p-w5qp>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-48587](<https://nvd.nist.gov/vuln/detail/CVE-2026-48587>)
- [https://github.com/django/django/commit/1721035a72624aad7b38dd19b14013efd94b24b8](<https://github.com/django/django/commit/1721035a72624aad7b38dd19b14013efd94b24b8>)
- [https://github.com/django/django/commit/42aa0b3364d312e7c6472258d8b0e9c0277fbf22](<https://github.com/django/django/commit/42aa0b3364d312e7c6472258d8b0e9c0277fbf22>)
- [https://github.com/django/django/commit/9b62b0af71a14c657d19d95371630ba839e83d9a](<https://github.com/django/django/commit/9b62b0af71a14c657d19d95371630ba839e83d9a>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-923m-gv2p-w5qp](<https://github.com/advisories/GHSA-923m-gv2p-w5qp>) |
| CVE.org (CNA: DSF) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-48587](<https://www.cve.org/CVERecord?id=CVE-2026-48587>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00123 · django 3.2.0: Django: signed cookies are vulnerable to salt namespace collisions (CVE-2026-6873)

**Severity: LOW** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00123
- **Title:** django 3.2.0: Django: signed cookies are vulnerable to salt namespace collisions (CVE-2026-6873)
- **Severity:** LOW
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency (Improper Verification of Cryptographic Signature)
- **Affected asset:** PyPI:django@3.2.0
- **Affected component:** Dependency: django@3.2.0 \[PyPI\]
- **Location:** backend/requirements.txt:1
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Django: signed cookies are vulnerable to salt namespace collisions. Version 3.2.0 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;5.2.15.

**Classification and identifiers**

- **CWE:** [CWE-347](<https://cwe.mitre.org/data/definitions/347.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components, A02:2021 Cryptographic Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1078: Valid Accounts](<https://attack.mitre.org/techniques/T1078/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-6873](<https://nvd.nist.gov/vuln/detail/CVE-2026-6873>), [GHSA-h7pc-vwp9-298g](<https://github.com/advisories/GHSA-h7pc-vwp9-298g>)
- **Mapping basis:**
  - CWE-347 (Improper Verification of Cryptographic Signature)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** 2.3 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N; source: DSF (via CVE.org), CVSS v4.0)
- **EPSS:** 0.00281 (0.28% estimated probability of exploitation in the next 30 days); percentile 13.20%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** LOW
- **Assigning CNA:** DSF
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** django 3.2.0 is affected by a published vulnerability (CVE-2026-6873): Django: signed cookies are vulnerable to salt namespace collisions. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation: Token Forgery
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - Requires a low-privileged account (CVSS PR:L)
  - No user interaction required (CVSS UI:N)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from DSF (via CVE.org), CVSS v4.0
- **Potential impact:**
  - Impersonation of other users
  - Privilege escalation through forged claims
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data (rating basis: CVSS vector from DSF (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 0.3% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** django
- **Installed version:** 3.2.0
- **Affected version range:** &lt;5.2.15
- **Fixed version(s):** 5.2.15, 6.0.6
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-h7pc-vwp9-298g"\] |
| affected\_range | &lt;5.2.15 |
| fixed\_versions | \["5.2.15", "6.0.6"\] |
| reasons | \["GHSA-h7pc-vwp9-298g: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade django to 5.2.15 or later.

**Risk**

- **Risk score:** 11.5 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 23/100 from CVSS 2.3 (DSF (via CVE.org), CVSS v4.0)
  - \+0.1 exploitation: EPSS 0.003 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-h7pc-vwp9-298g](<https://osv.dev/vulnerability/GHSA-h7pc-vwp9-298g>)
- [https://github.com/advisories/GHSA-h7pc-vwp9-298g](<https://github.com/advisories/GHSA-h7pc-vwp9-298g>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-6873](<https://nvd.nist.gov/vuln/detail/CVE-2026-6873>)
- [https://github.com/django/django/commit/594360cbf58be7f56eb6da96d58644297c99ef85](<https://github.com/django/django/commit/594360cbf58be7f56eb6da96d58644297c99ef85>)
- [https://github.com/django/django/commit/70d36515b9cc71700105a14b275583070d48b689](<https://github.com/django/django/commit/70d36515b9cc71700105a14b275583070d48b689>)
- [https://github.com/django/django/commit/c807d9c398022d23cb27518fa6ecaf343efb30cf](<https://github.com/django/django/commit/c807d9c398022d23cb27518fa6ecaf343efb30cf>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-h7pc-vwp9-298g](<https://github.com/advisories/GHSA-h7pc-vwp9-298g>) |
| CVE.org (CNA: DSF) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-6873](<https://www.cve.org/CVERecord?id=CVE-2026-6873>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

### SEC-00124 · flask 0.12.2: Flask session does not add \`Vary: Cookie\` header when accessed in some ways (CVE-2026-27205)

**Severity: LOW** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00124
- **Title:** flask 0.12.2: Flask session does not add \`Vary: Cookie\` header when accessed in some ways (CVE-2026-27205)
- **Severity:** LOW
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Vulnerable Dependency
- **Affected asset:** PyPI:flask@0.12.2
- **Affected component:** Dependency: flask@0.12.2 \[PyPI\]
- **Location:** backend/requirements.txt:2
- **Rule:** DEP-VULN (scanner category DEPENDENCY; module dependencies)

**Description**

Flask session does not add \`Vary: Cookie\` header when accessed in some ways. Version 0.12.2 is pinned in a manifest and lies inside the affected range, but no lockfile confirms what is actually installed. Affected range: &lt;3.1.3.

**Classification and identifiers**

- **CWE:** [CWE-524](<https://cwe.mitre.org/data/definitions/524.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** [CVE-2026-27205](<https://nvd.nist.gov/vuln/detail/CVE-2026-27205>), [GHSA-68rp-wp8r-4726](<https://github.com/advisories/GHSA-68rp-wp8r-4726>), [PYSEC-2026-2151](<https://osv.dev/vulnerability/PYSEC-2026-2151>)
- **Mapping basis:**
  - category only: no catalog entry for CWE-524
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** 2.3 (CVSS version: 4.0; vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N; source: GitHub\_M (via CVE.org), CVSS v4.0)
- **EPSS:** 0.00517 (0.52% estimated probability of exploitation in the next 30 days); percentile 37.26%; EPSS date: 2026-11-30
- **CISA KEV:** not listed
- **Public exploit availability:** none recorded
- **Advisory severity:** LOW
- **Assigning CNA:** GitHub\_M
- **Intelligence sources:** cve.org, epss, osv

**Attack and impact**

- **Attack scenario:** flask 0.12.2 is affected by a published vulnerability (CVE-2026-27205): Flask session does not add \`Vary: Cookie\` header when accessed in some ways. An attacker would need to reach application functionality that exercises the vulnerable code in this component. Whether this application calls the vulnerable code path was not analysed.
- **Potential attack type:** Component Exploitation
- **Prerequisites:**
  - Reachable over the network (CVSS AV:N)
  - Low attack complexity (CVSS AC:L)
  - No privileges required (CVSS PR:N)
  - Requires passive user interaction (CVSS UI:P)
  - The application must use the vulnerable functionality of the component (reachability not analysed)
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v4.0
- **Potential impact:** Depends on the vulnerability; see the advisory
- **Business impact:** If the weakness is real and reachable, it could lead to limited exposure of data (rating basis: CVSS vector from GitHub\_M (via CVE.org), CVSS v4.0).
- **Impact stated by the scanner:** EPSS estimates a 0.5% probability of exploitation activity in the next 30 days.

**Dependency details**

- **Ecosystem:** PyPI
- **Package name:** flask
- **Installed version:** 0.12.2
- **Affected version range:** &lt;3.1.3
- **Fixed version(s):** 3.1.3
- **Direct or transitive:** not available
- **Dependency path:** not available (the manifest evidence records no parent packages)
- **Version resolved from a lockfile:** no (declared only)

**Technical evidence**

1. **MANIFEST**: declared dependency flask 0.12.2 (at backend/requirements.txt:2)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-68rp-wp8r-4726", "PYSEC-2026-2151"\] |
| affected\_range | &lt;3.1.3 |
| fixed\_versions | \["3.1.3"\] |
| reasons | \["GHSA-68rp-wp8r-4726: version 0.12.2 is explicitly listed as affected", "PYSEC-2026-2151: version 0.12.2 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

**Remediation**

Upgrade flask to 3.1.3 or later.

**Risk**

- **Risk score:** 11.5 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 23/100 from CVSS 2.3 (GitHub\_M (via CVE.org), CVSS v4.0)
  - \+0.2 exploitation: EPSS 0.005 probability of exploitation in 30 days
  - Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N); they are not counted a second time
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://osv.dev/vulnerability/GHSA-68rp-wp8r-4726](<https://osv.dev/vulnerability/GHSA-68rp-wp8r-4726>)
- [https://osv.dev/vulnerability/PYSEC-2026-2151](<https://osv.dev/vulnerability/PYSEC-2026-2151>)
- [https://github.com/advisories/GHSA-68rp-wp8r-4726](<https://github.com/advisories/GHSA-68rp-wp8r-4726>)
- [https://nvd.nist.gov/vuln/detail/CVE-2026-27205](<https://nvd.nist.gov/vuln/detail/CVE-2026-27205>)
- [https://github.com/pallets/flask/security/advisories/GHSA-68rp-wp8r-4726](<https://github.com/pallets/flask/security/advisories/GHSA-68rp-wp8r-4726>)
- [https://github.com/pallets/flask/commit/089cb86dd22bff589a4eafb7ab8e42dc357623b4](<https://github.com/pallets/flask/commit/089cb86dd22bff589a4eafb7ab8e42dc357623b4>)
- [https://github.com/pallets/flask](<https://github.com/pallets/flask>)
- [https://github.com/pallets/flask/releases/tag/3.1.3](<https://github.com/pallets/flask/releases/tag/3.1.3>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:dependencies | detection and evidence | DEP-VULN |
| GitHub Advisory Database | affected version range, fixed versions | [https://github.com/advisories/GHSA-68rp-wp8r-4726](<https://github.com/advisories/GHSA-68rp-wp8r-4726>) |
| OSV.dev | affected version range, fixed versions | [https://osv.dev/vulnerability/PYSEC-2026-2151](<https://osv.dev/vulnerability/PYSEC-2026-2151>) |
| CVE.org (CNA: GitHub\_M) | official record, CNA attribution | [https://www.cve.org/CVERecord?id=CVE-2026-27205](<https://www.cve.org/CVERecord?id=CVE-2026-27205>) |
| FIRST EPSS | exploitation probability (2026-11-30) | [https://www.first.org/epss/](<https://www.first.org/epss/>) |

## Server Misconfigurations

> Only partly assessed: server-config completed; did not complete: webserver (not run), exposure (not run), host (not run).

### SEC-00016 · Off-by-slash alias allows path traversal out of the aliased directory

**Severity: HIGH** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00016
- **Title:** Off-by-slash alias allows path traversal out of the aliased directory
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Path Traversal
- **Affected asset:** infra/nginx/nginx.conf
- **Affected component:** Server
- **Location:** infra/nginx/nginx.conf:13
- **Rule:** SRV-NGINX-ALIAS-TRAVERSAL (scanner category SERVER\_CONFIG; module server-config)

**Description**

The configuration file states 'location /static' (no trailing slash) with 'alias /var/www/shop/static/' (trailing slash). A request for '/static../' maps to the parent of the aliased directory.

**Classification and identifiers**

- **CWE:** [CWE-22](<https://cwe.mitre.org/data/definitions/22.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1190: Exploit Public-Facing Application](<https://attack.mitre.org/techniques/T1190/>)
- **CAPEC:** [CAPEC-126: Path Traversal](<https://capec.mitre.org/data/definitions/126.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-22 (Path Traversal)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** If attacker-controlled input reaches the file path used at infra/nginx/nginx.conf:13, sequences such as '../' could address files outside the intended directory.
- **Potential attack type:** Directory Traversal
- **Prerequisites:**
  - The affected code must be reachable with attacker-controlled input
  - File-system permissions of the application account bound the reachable files
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: LOW; Availability: NONE
  - Note: Basis: typical impact of Path Traversal; not measured for this target
- **Potential impact:**
  - Disclosure of files readable by the application
  - Overwrite or deletion of files where the path is written to
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, limited unauthorized modification (rating basis: typical impact of Path Traversal; not measured for this target).
- **Impact stated by the scanner:** Files one directory above the alias target (source code, configuration, backups) can be requested through this location.

**Technical evidence**

1. **CONFIG**: Configuration file: directive as written (at infra/nginx/nginx.conf:13)

```text
alias /var/www/shop/static/;
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| alias | /var/www/shop/static/ |
| location | /static |

**Remediation**

Use matching slashes: 'location /static/' with 'alias /var/www/shop/static/'.

**Risk**

- **Risk score:** 49.0 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://nginx.org/en/docs/http/ngx\_http\_core\_module.html\#alias](<https://nginx.org/en/docs/http/ngx_http_core_module.html#alias>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:server-config | detection and evidence | SRV-NGINX-ALIAS-TRAVERSAL |

### SEC-00070 · Directory listing is enabled (autoindex on)

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00070
- **Title:** Directory listing is enabled (autoindex on)
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Directory Listing
- **Affected asset:** infra/nginx/nginx.conf
- **Affected component:** Server
- **Location:** infra/nginx/nginx.conf:10
- **Rule:** SRV-NGINX-AUTOINDEX (scanner category SERVER\_CONFIG; module server-config)

**Description**

The configuration file states 'autoindex on'.

**Classification and identifiers**

- **CWE:** [CWE-548](<https://cwe.mitre.org/data/definitions/548.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1083: File and Directory Discovery](<https://attack.mitre.org/techniques/T1083/>)
- **CAPEC:** [CAPEC-127: Directory Indexing](<https://capec.mitre.org/data/definitions/127.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-548 (Directory Listing)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The directory index at infra/nginx/nginx.conf:10 lets anyone enumerate and download the files it contains.
- **Potential attack type:** Information Disclosure
- **Prerequisites:** Network access to the server
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: typical impact of Directory Listing; not measured for this target
- **Potential impact:**
  - Discovery of files not meant to be linked
  - Download of backups or configuration left in the directory
- **Business impact:** Under the stated conditions this configuration could contribute to limited exposure of data (rating basis: typical impact of Directory Listing; not measured for this target).
- **Impact stated by the scanner:** Visitors can browse directory contents and find files that were never meant to be linked (backups, exports, configuration).

**Technical evidence**

1. **CONFIG**: Configuration file: directive as written (at infra/nginx/nginx.conf:10)

```text
autoindex on;
```

Sensitive values in this evidence were redacted by the scanner.

**Remediation**

Remove the directive or set 'autoindex off;'.

**Risk**

- **Risk score:** 34.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://nginx.org/en/docs/http/ngx\_http\_autoindex\_module.html](<https://nginx.org/en/docs/http/ngx_http_autoindex_module.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:server-config | detection and evidence | SRV-NGINX-AUTOINDEX |

### SEC-00071 · NGINX worker processes run as root

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00071
- **Title:** NGINX worker processes run as root
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Execution with Unnecessary Privileges
- **Affected asset:** infra/nginx/nginx.conf
- **Affected component:** Server
- **Location:** infra/nginx/nginx.conf:1
- **Rule:** SRV-NGINX-RUN-AS-ROOT (scanner category SERVER\_CONFIG; module server-config)

**Description**

The configuration file states 'user root'.

**Classification and identifiers**

- **CWE:** [CWE-250](<https://cwe.mitre.org/data/definitions/250.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1611: Escape to Host](<https://attack.mitre.org/techniques/T1611/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-250 (Execution with Unnecessary Privileges)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The workload defined at infra/nginx/nginx.conf:1 runs with more privilege than it needs, so compromising it gives an attacker that privilege.
- **Potential attack type:** Privilege Escalation
- **Prerequisites:** The attacker must first gain code execution inside the workload
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Execution with Unnecessary Privileges; not measured for this target
- **Potential impact:** Container escape or host compromise following an application compromise
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Execution with Unnecessary Privileges; not measured for this target).
- **Impact stated by the scanner:** Any flaw in request handling runs with full system privileges.

**Technical evidence**

1. **CONFIG**: Configuration file: directive as written (at infra/nginx/nginx.conf:1)

```text
user root;
```

Sensitive values in this evidence were redacted by the scanner.

**Remediation**

Run workers as an unprivileged account, for example 'user www-data;'.

**Risk**

- **Risk score:** 34.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://nginx.org/en/docs/ngx\_core\_module.html\#user](<https://nginx.org/en/docs/ngx_core_module.html#user>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:server-config | detection and evidence | SRV-NGINX-RUN-AS-ROOT |

### SEC-00072 · NGINX enables obsolete TLS protocols: TLSv1, TLSv1.1

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00072
- **Title:** NGINX enables obsolete TLS protocols: TLSv1, TLSv1.1
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Inadequate Encryption Strength
- **Affected asset:** infra/nginx/nginx.conf
- **Affected component:** Server
- **Location:** infra/nginx/nginx.conf:8
- **Rule:** SRV-NGINX-WEAK-TLS-PROTOCOLS (scanner category SERVER\_CONFIG; module server-config)

**Description**

The configuration file states 'ssl\_protocols TLSv1 TLSv1.1 TLSv1.2', which enables TLSv1, TLSv1.1.

**Classification and identifiers**

- **CWE:** [CWE-326](<https://cwe.mitre.org/data/definitions/326.html>), [CWE-327](<https://cwe.mitre.org/data/definitions/327.html>)
- **OWASP Top 10:** A02:2021 Cryptographic Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** [CAPEC-97: Cryptanalysis](<https://capec.mitre.org/data/definitions/97.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-326 (Inadequate Encryption Strength)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The protection at infra/nginx/nginx.conf:8 relies on parameters that are below current strength recommendations.
- **Potential attack type:** Cryptographic Weakness
- **Prerequisites:** Requires captured traffic or data and sufficient computation
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: LOW; Availability: NONE
  - Note: Basis: typical impact of Inadequate Encryption Strength; not measured for this target
- **Potential impact:** Reduced cost of recovering protected data or keys
- **Business impact:** Under the stated conditions this configuration could contribute to limited exposure of data, limited unauthorized modification (rating basis: typical impact of Inadequate Encryption Strength; not measured for this target).
- **Impact stated by the scanner:** Obsolete protocol versions have known cryptographic weaknesses (POODLE, BEAST) and are deprecated by RFC 8996.

**Technical evidence**

1. **CONFIG**: Configuration file: directive as written (at infra/nginx/nginx.conf:8)

```text
ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| protocols | \["TLSv1", "TLSv1.1", "TLSv1.2"\] |
| weak | \["TLSv1", "TLSv1.1"\] |

**Remediation**

Set 'ssl\_protocols TLSv1.2 TLSv1.3;'.

**Risk**

- **Risk score:** 34.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://nginx.org/en/docs/http/ngx\_http\_ssl\_module.html\#ssl\_protocols](<https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols>)
- [https://www.rfc-editor.org/rfc/rfc8996](<https://www.rfc-editor.org/rfc/rfc8996>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:server-config | detection and evidence | SRV-NGINX-WEAK-TLS-PROTOCOLS |

### SEC-00102 · TLS server does not send Strict-Transport-Security

**Severity: LOW** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00102
- **Title:** TLS server does not send Strict-Transport-Security
- **Severity:** LOW
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Cleartext Transmission
- **Affected asset:** infra/nginx/nginx.conf
- **Affected component:** Server
- **Location:** infra/nginx/nginx.conf:5
- **Rule:** SRV-NGINX-NO-HSTS (scanner category SERVER\_CONFIG; module server-config)

**Description**

The configuration file states a TLS server with no 'add\_header Strict-Transport-Security' in force at server level (add\_header is not inherited once a level defines its own add\_header).

**Classification and identifiers**

- **CWE:** [CWE-319](<https://cwe.mitre.org/data/definitions/319.html>)
- **OWASP Top 10:** A02:2021 Cryptographic Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1040: Network Sniffing](<https://attack.mitre.org/techniques/T1040/>), [T1557: Adversary-in-the-Middle](<https://attack.mitre.org/techniques/T1557/>)
- **CAPEC:** [CAPEC-157: Sniffing Attacks](<https://capec.mitre.org/data/definitions/157.html>), [CAPEC-94: Adversary in the Middle (AiTM)](<https://capec.mitre.org/data/definitions/94.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-319 (Cleartext Transmission)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Data sent without transport encryption could be read or altered by anyone positioned on the network path.
- **Potential attack type:** Network Interception
- **Prerequisites:** A position on the network path between client and server
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: LOW; Availability: NONE
  - Note: Basis: typical impact of Cleartext Transmission; not measured for this target
- **Potential impact:**
  - Disclosure of transmitted data including credentials and session tokens
  - Tampering with responses
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, limited unauthorized modification (rating basis: typical impact of Cleartext Transmission; not measured for this target).
- **Impact stated by the scanner:** Without HSTS a browser can be downgraded to plain HTTP by an attacker in the network path.

**Technical evidence**

1. **CONFIG**: Configuration file: enclosing block of the missing directive (at infra/nginx/nginx.conf:5)

```text
server { ... }
```

Sensitive values in this evidence were redacted by the scanner.

**Remediation**

Add 'add\_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;' in the TLS server block.

**Risk**

- **Risk score:** 19.0 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://nginx.org/en/docs/http/ngx\_http\_headers\_module.html\#add\_header](<https://nginx.org/en/docs/http/ngx_http_headers_module.html#add_header>)
- [https://www.rfc-editor.org/rfc/rfc6797](<https://www.rfc-editor.org/rfc/rfc6797>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:server-config | detection and evidence | SRV-NGINX-NO-HSTS |

### SEC-00103 · NGINX version disclosure is enabled (server\_tokens)

**Severity: LOW** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00103
- **Title:** NGINX version disclosure is enabled (server\_tokens)
- **Severity:** LOW
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Information Exposure
- **Affected asset:** infra/nginx/nginx.conf
- **Affected component:** Server
- **Location:** infra/nginx/nginx.conf:4
- **Rule:** SRV-NGINX-SERVER-TOKENS (scanner category SERVER\_CONFIG; module server-config)

**Description**

The configuration file states 'server\_tokens on'.

**Classification and identifiers**

- **CWE:** [CWE-200](<https://cwe.mitre.org/data/definitions/200.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1592.002: Gather Victim Host Information: Software](<https://attack.mitre.org/techniques/T1592/002/>)
- **CAPEC:** [CAPEC-118: Collect and Analyze Information](<https://capec.mitre.org/data/definitions/118.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-200 (Information Exposure)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Information exposed at infra/nginx/nginx.conf:4 helps an attacker understand the system and choose further attacks.
- **Potential attack type:** Information Disclosure
- **Prerequisites:** not available
- **Impact on confidentiality / integrity / availability:** Confidentiality: LOW; Integrity: NONE; Availability: NONE
  - Note: Basis: typical impact of Information Exposure; not measured for this target
- **Potential impact:** Disclosure of technical details useful for targeting
- **Business impact:** Under the stated conditions this configuration could contribute to limited exposure of data (rating basis: typical impact of Information Exposure; not measured for this target).
- **Impact stated by the scanner:** The exact nginx version in the Server header and error pages helps an attacker pick known exploits.

**Technical evidence**

1. **CONFIG**: Configuration file: directive as written (at infra/nginx/nginx.conf:4)

```text
server_tokens on;
```

Sensitive values in this evidence were redacted by the scanner.

**Remediation**

Set 'server\_tokens off;' in the http block.

**Risk**

- **Risk score:** 19.0 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://nginx.org/en/docs/http/ngx\_http\_core\_module.html\#server\_tokens](<https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:server-config | detection and evidence | SRV-NGINX-SERVER-TOKENS |

### SEC-00114 · No rule blocks dot-files under the served root

**Severity: LOW** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00114
- **Title:** No rule blocks dot-files under the served root
- **Severity:** LOW
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Exposed Sensitive File
- **Affected asset:** infra/nginx/nginx.conf
- **Affected component:** Server
- **Location:** infra/nginx/nginx.conf:9
- **Rule:** SRV-NGINX-HIDDEN-FILES-SERVED (scanner category SERVER\_CONFIG; module server-config)

**Description**

The configuration file states 'root /var/www/shop' and the server has no 'location \~ /\\.' block that denies access. Whether hidden files exist there is not known.

**Classification and identifiers**

- **CWE:** [CWE-538](<https://cwe.mitre.org/data/definitions/538.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-538 (Exposed Sensitive File)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The file served at infra/nginx/nginx.conf:9 is retrievable by anyone who requests its URL.
- **Potential attack type:** Information Disclosure
- **Prerequisites:** Network access to the server
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: typical impact of Exposed Sensitive File; not measured for this target
- **Potential impact:** Disclosure of source code, configuration or credentials contained in the file
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds (rating basis: typical impact of Exposed Sensitive File; not measured for this target).
- **Impact stated by the scanner:** Files such as .git, .env or .htpasswd would be served if present in the root.

**Technical evidence**

1. **CONFIG**: Configuration file: enclosing block of the missing directive (at infra/nginx/nginx.conf:9)

```text
root /var/www/shop;
```

Sensitive values in this evidence were redacted by the scanner.

**Remediation**

Add 'location \~ /\\.(?!well-known) { deny all; }' to the server.

**Risk**

- **Risk score:** 13.7 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://nginx.org/en/docs/http/ngx\_http\_core\_module.html\#location](<https://nginx.org/en/docs/http/ngx_http_core_module.html#location>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:server-config | detection and evidence | SRV-NGINX-HIDDEN-FILES-SERVED |

### SEC-00115 · NGINX configuration sets no baseline security headers

**Severity: LOW** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00115
- **Title:** NGINX configuration sets no baseline security headers
- **Severity:** LOW
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Missing Protection Mechanism
- **Affected asset:** infra/nginx/nginx.conf
- **Affected component:** Server
- **Location:** infra/nginx/nginx.conf:5
- **Rule:** SRV-NGINX-MISSING-SECURITY-HEADERS (scanner category SERVER\_CONFIG; module server-config)

**Description**

The configuration file states no add\_header for: X-Content-Type-Options, X-Frame-Options or CSP frame-ancestors, Content-Security-Policy. An application behind the server may still send them.

**Classification and identifiers**

- **CWE:** [CWE-693](<https://cwe.mitre.org/data/definitions/693.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-693 (Missing Protection Mechanism)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** A browser or platform defence that would limit the effect of other flaws is absent at infra/nginx/nginx.conf:5.
- **Potential attack type:** Defence-in-Depth Gap
- **Prerequisites:** Not exploitable alone: requires a separate vulnerability
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: NONE
  - Note: Basis: typical impact of Missing Protection Mechanism; not measured for this target
- **Potential impact:** Higher impact of another vulnerability if one is present
- **Business impact:** No direct impact on confidentiality, integrity or availability by itself; it weakens a defence that limits other flaws.
- **Impact stated by the scanner:** Missing headers leave MIME sniffing, clickjacking or script injection defences to the application alone.

**Technical evidence**

1. **CONFIG**: Configuration file: enclosing block of the missing directive (at infra/nginx/nginx.conf:5)

```text
server { ... }
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| missing | \["X-Content-Type-Options", "X-Frame-Options or CSP frame-ancestors", "Content-Security-Policy"\] |

**Remediation**

Add the headers with 'add\_header ... always;' at server level and repeat them in every block that defines its own add\_header.

**Risk**

- **Risk score:** 13.7 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://nginx.org/en/docs/http/ngx\_http\_headers\_module.html\#add\_header](<https://nginx.org/en/docs/http/ngx_http_headers_module.html#add_header>)
- [https://owasp.org/www-project-secure-headers/](<https://owasp.org/www-project-secure-headers/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:server-config | detection and evidence | SRV-NGINX-MISSING-SECURITY-HEADERS |

## HTTP Security Findings

Not assessed: the related module(s) did not complete: headers (not run), cookies (not run), cors (not run).

## TLS Findings

Not assessed: the related module(s) did not complete: tls (not run).

## Secrets Findings

### SEC-00033 · Database or broker URL with embedded password

**Severity: HIGH** · **Class: Potential vulnerability** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00033
- **Title:** Database or broker URL with embedded password
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Hard-coded Credentials
- **Affected asset:** backend/.env
- **Affected component:** Unknown
- **Location:** backend/.env:1
- **Rule:** SECRET-DB-URL (scanner category SECRET; module secrets)

**Description**

Database or broker URL with embedded password found in backend/.env at line 1. The text matches the published format of this credential type. The value was not tested against any service, so it may be inactive, revoked or a non-production value.

**Classification and identifiers**

- **CWE:** [CWE-798](<https://cwe.mitre.org/data/definitions/798.html>)
- **OWASP Top 10:** A07:2021 Identification and Authentication Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1552.001: Unsecured Credentials: Credentials In Files](<https://attack.mitre.org/techniques/T1552/001/>), [T1078: Valid Accounts](<https://attack.mitre.org/techniques/T1078/>)
- **CAPEC:** [CAPEC-191: Read Sensitive Constants Within an Executable](<https://capec.mitre.org/data/definitions/191.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-798 (Hard-coded Credentials)
  - rule SECRET-DB-URL
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Anyone who can read backend/.env:1 (repository access, a leaked build artefact, or history) obtains the credential and could authenticate to the service it protects. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** Credential Abuse
- **Prerequisites:**
  - Read access to the file or its history
  - The credential must still be valid (not verified by vulnix)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: LOW
  - Note: Basis: typical impact of Hard-coded Credentials; not measured for this target
- **Potential impact:**
  - Unauthorized access to the system the credential belongs to
  - Lateral movement using the credential's privileges
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds, unauthorized modification of data or behaviour, reduced service availability (rating basis: typical impact of Hard-coded Credentials; not measured for this target).
- **Impact stated by the scanner:** If the value is a live credential, anyone with read access to this code (repository members, CI logs, forks, backups, leaked archives) can use it with the privileges of its owner.

**Technical evidence**

1. **CODE**: Database or broker URL with embedded password (value redacted) (at backend/.env:1)

```text
DATABASE_URL=postgres://shop:[REDACTED]@db.internal:5432/shop
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| detector | pattern |
| kind | database-url-password |

**Remediation**

Treat the value as compromised: rotate or revoke it at the issuer, then remove it from the code and load it at runtime from an environment variable or a secrets manager. If the file was ever committed, purge it from Git history after rotation.

**Risk**

- **Risk score:** 39.9 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.85 evidence: confidence HIGH, status POTENTIAL

**References**

- [https://cwe.mitre.org/data/definitions/798.html](<https://cwe.mitre.org/data/definitions/798.html>)
- [https://cheatsheetseries.owasp.org/cheatsheets/Secrets\_Management\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:secrets | detection and evidence | SECRET-DB-URL |

### SEC-00119 · Environment file with secrets is not ignored by Git

**Severity: LOW** · **Class: Potential vulnerability** · **Status: Potential**

- **Tags:** env-file

**Overview**

- **Finding ID:** SEC-00119
- **Title:** Environment file with secrets is not ignored by Git
- **Severity:** LOW
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Potential vulnerability
- **Vulnerability category:** Exposed Sensitive File
- **Affected asset:** backend/.env
- **Affected component:** Unknown
- **Location:** backend/.env
- **Rule:** SECRET-ENV-FILE-TRACKED (scanner category SECRET; module secrets)

**Description**

backend/.env holds 1 secret-like variable(s) and the scanned directory has no .gitignore, so the file can be committed (or already is). Whether it is in the Git index was not checked.

**Classification and identifiers**

- **CWE:** [CWE-538](<https://cwe.mitre.org/data/definitions/538.html>), [CWE-312](<https://cwe.mitre.org/data/definitions/312.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control, A04:2021 Insecure Design
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1552.001: Unsecured Credentials: Credentials In Files](<https://attack.mitre.org/techniques/T1552/001/>), [T1078: Valid Accounts](<https://attack.mitre.org/techniques/T1078/>)
- **CAPEC:** [CAPEC-37: Retrieve Embedded Sensitive Data](<https://capec.mitre.org/data/definitions/37.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-538 (Exposed Sensitive File)
  - rule SECRET-ENV-FILE-TRACKED
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The file served at backend/.env is retrievable by anyone who requests its URL. This is a static or heuristic match: exploitability has not been demonstrated.
- **Potential attack type:** Information Disclosure
- **Prerequisites:** Network access to the server
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: typical impact of Exposed Sensitive File; not measured for this target
- **Potential impact:** Disclosure of source code, configuration or credentials contained in the file
- **Business impact:** If the weakness is real and reachable, it could lead to exposure of data the system holds (rating basis: typical impact of Exposed Sensitive File; not measured for this target).
- **Impact stated by the scanner:** A committed environment file exposes every credential in it to anyone who can read the repository.

**Technical evidence**

1. **FILE**: Environment file not covered by .gitignore (values not included) (at backend/.env)

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| gitignore\_present | false |
| variable\_count | 1 |
| variables | \["database-url-password"\] |

**Remediation**

Add the file to .gitignore, keep a .env.example with empty values in the repository instead, and if the file was ever committed rotate its credentials and purge it from Git history.

**Risk**

- **Risk score:** 12.3 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+2 exposure: found in source/manifests only; deployment and reachability not verified
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://cwe.mitre.org/data/definitions/538.html](<https://cwe.mitre.org/data/definitions/538.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:secrets | detection and evidence | SECRET-ENV-FILE-TRACKED |

## Infrastructure Findings

### SEC-00011 · Service 'web': mounts the container runtime socket

**Severity: HIGH** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00011
- **Title:** Service 'web': mounts the container runtime socket
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Docker Socket Mounted into Container
- **Affected asset:** infra/docker-compose.yml
- **Affected component:** Infrastructure
- **Location:** infra/docker-compose.yml:7
- **Rule:** INFRA-COMPOSE-DOCKER-SOCKET (scanner category INFRASTRUCTURE; module infra)

**Description**

/var/run/docker.sock is mounted into the container (read-only does not restrict API calls).

**Classification and identifiers**

- **CWE:** [CWE-250](<https://cwe.mitre.org/data/definitions/250.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1611: Escape to Host](<https://attack.mitre.org/techniques/T1611/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-250 (Execution with Unnecessary Privileges)
  - rule INFRA-COMPOSE-DOCKER-SOCKET
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The workload defined at infra/docker-compose.yml:7 runs with more privilege than it needs, so compromising it gives an attacker that privilege.
- **Potential attack type:** Privilege Escalation
- **Prerequisites:** The attacker must first gain code execution inside the workload
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Execution with Unnecessary Privileges; not measured for this target
- **Potential impact:** Container escape or host compromise following an application compromise
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Execution with Unnecessary Privileges; not measured for this target).
- **Impact stated by the scanner:** Access to the socket is equivalent to root on the host.

**Technical evidence**

1. **CONFIG**: Service 'web': mounts the container runtime socket (at infra/docker-compose.yml:7)

```text
- /var/run/docker.sock:/var/run/docker.sock
```

| Data field | Value |
| --- | --- |
| service | web |

**Remediation**

Do not mount the runtime socket; use a restricted socket proxy if API access is needed.

**Risk**

- **Risk score:** 49.0 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://docs.docker.com/reference/compose-file/services/](<https://docs.docker.com/reference/compose-file/services/>)
- [https://cheatsheetseries.owasp.org/cheatsheets/Docker\_Security\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-COMPOSE-DOCKER-SOCKET |

### SEC-00012 · Service 'web': runs privileged

**Severity: HIGH** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00012
- **Title:** Service 'web': runs privileged
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Privileged Container
- **Affected asset:** infra/docker-compose.yml
- **Affected component:** Infrastructure
- **Location:** infra/docker-compose.yml:4
- **Rule:** INFRA-COMPOSE-PRIVILEGED (scanner category INFRASTRUCTURE; module infra)

**Description**

privileged: true gives the container every capability and access to host devices.

**Classification and identifiers**

- **CWE:** [CWE-250](<https://cwe.mitre.org/data/definitions/250.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1611: Escape to Host](<https://attack.mitre.org/techniques/T1611/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-250 (Execution with Unnecessary Privileges)
  - rule INFRA-COMPOSE-PRIVILEGED
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The workload defined at infra/docker-compose.yml:4 runs with more privilege than it needs, so compromising it gives an attacker that privilege.
- **Potential attack type:** Privilege Escalation
- **Prerequisites:** The attacker must first gain code execution inside the workload
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Execution with Unnecessary Privileges; not measured for this target
- **Potential impact:** Container escape or host compromise following an application compromise
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Execution with Unnecessary Privileges; not measured for this target).
- **Impact stated by the scanner:** A process in the container can take over the host.

**Technical evidence**

1. **CONFIG**: Service 'web': runs privileged (at infra/docker-compose.yml:4)

```text
privileged: true
```

| Data field | Value |
| --- | --- |
| service | web |

**Remediation**

Remove privileged and grant only the specific capabilities or devices needed.

**Risk**

- **Risk score:** 49.0 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://docs.docker.com/reference/compose-file/services/](<https://docs.docker.com/reference/compose-file/services/>)
- [https://cheatsheetseries.owasp.org/cheatsheets/Docker\_Security\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-COMPOSE-PRIVILEGED |

### SEC-00013 · Deployment/shop: container 'web' is privileged

**Severity: HIGH** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00013
- **Title:** Deployment/shop: container 'web' is privileged
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Privileged Container
- **Affected asset:** infra/k8s/deployment.yaml
- **Affected component:** Infrastructure
- **Location:** infra/k8s/deployment.yaml:18
- **Rule:** INFRA-K8S-PRIVILEGED (scanner category INFRASTRUCTURE; module infra)

**Description**

privileged: true gives the container all capabilities and access to node devices.

**Classification and identifiers**

- **CWE:** [CWE-250](<https://cwe.mitre.org/data/definitions/250.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1611: Escape to Host](<https://attack.mitre.org/techniques/T1611/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-250 (Execution with Unnecessary Privileges)
  - rule INFRA-K8S-PRIVILEGED
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The workload defined at infra/k8s/deployment.yaml:18 runs with more privilege than it needs, so compromising it gives an attacker that privilege.
- **Potential attack type:** Privilege Escalation
- **Prerequisites:** The attacker must first gain code execution inside the workload
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Execution with Unnecessary Privileges; not measured for this target
- **Potential impact:** Container escape or host compromise following an application compromise
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Execution with Unnecessary Privileges; not measured for this target).
- **Impact stated by the scanner:** A process in the container can take over the node.

**Technical evidence**

1. **CONFIG**: Deployment/shop: container 'web' is privileged (at infra/k8s/deployment.yaml:18)

```text
privileged: true
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

**Remediation**

Remove privileged and grant only the specific capabilities needed.

**Risk**

- **Risk score:** 49.0 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://kubernetes.io/docs/concepts/security/pod-security-standards/](<https://kubernetes.io/docs/concepts/security/pod-security-standards/>)
- [https://kubernetes.io/docs/tasks/configure-pod-container/security-context/](<https://kubernetes.io/docs/tasks/configure-pod-container/security-context/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-K8S-PRIVILEGED |

### SEC-00014 · aws\_db\_instance.main: database is publicly accessible

**Severity: HIGH** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00014
- **Title:** aws\_db\_instance.main: database is publicly accessible
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Improper Access Control
- **Affected asset:** infra/terraform/main.tf
- **Affected component:** Infrastructure
- **Location:** infra/terraform/main.tf:14
- **Rule:** INFRA-TF-RDS-PUBLIC (scanner category INFRASTRUCTURE; module infra)

**Description**

publicly\_accessible = true gives the instance a public address (reachability still depends on its security groups).

**Classification and identifiers**

- **CWE:** [CWE-284](<https://cwe.mitre.org/data/definitions/284.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-284 (Improper Access Control)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Access to the resource defined at infra/terraform/main.tf:14 is not restricted to the parties that need it.
- **Potential attack type:** Unauthorized Access
- **Prerequisites:** Network reachability of the resource
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: LOW; Availability: LOW
  - Note: Basis: typical impact of Improper Access Control; not measured for this target
- **Potential impact:** Unauthorized access to the exposed resource
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, limited unauthorized modification, reduced service availability (rating basis: typical impact of Improper Access Control; not measured for this target).
- **Impact stated by the scanner:** The database endpoint is exposed to the internet.

**Technical evidence**

1. **CONFIG**: aws\_db\_instance.main: database is publicly accessible (at infra/terraform/main.tf:14)

```text
publicly_accessible = true
```

**Remediation**

Set publicly\_accessible = false and reach the database through private networking.

**Risk**

- **Risk score:** 49.0 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER\_VPC.WorkingWithRDSInstanceinaVPC.html](<https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-TF-RDS-PUBLIC |

### SEC-00015 · aws\_security\_group.web: ingress from the internet to SSH port 22

**Severity: HIGH** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00015
- **Title:** aws\_security\_group.web: ingress from the internet to SSH port 22
- **Severity:** HIGH
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Improper Access Control
- **Affected asset:** infra/terraform/main.tf
- **Affected component:** Infrastructure
- **Location:** infra/terraform/main.tf:8
- **Rule:** INFRA-TF-SG-OPEN-INGRESS (scanner category INFRASTRUCTURE; module infra)

**Description**

The rule allows SSH port 22 from 0.0.0.0/0 or ::/0.

**Classification and identifiers**

- **CWE:** [CWE-284](<https://cwe.mitre.org/data/definitions/284.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-284 (Improper Access Control)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Access to the resource defined at infra/terraform/main.tf:8 is not restricted to the parties that need it.
- **Potential attack type:** Unauthorized Access
- **Prerequisites:** Network reachability of the resource
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: LOW; Availability: LOW
  - Note: Basis: typical impact of Improper Access Control; not measured for this target
- **Potential impact:** Unauthorized access to the exposed resource
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, limited unauthorized modification, reduced service availability (rating basis: typical impact of Improper Access Control; not measured for this target).
- **Impact stated by the scanner:** The service is exposed to internet-wide scanning and brute-force attempts.

**Technical evidence**

1. **CONFIG**: aws\_security\_group.web: ingress from the internet to SSH port 22 (at infra/terraform/main.tf:8)

```text
cidr_blocks = ["0.0.0.0/0"]
```

**Remediation**

Restrict the source to known CIDR ranges or a security group; use a bastion/SSM/VPN for admin access and keep data stores private.

**Risk**

- **Risk score:** 49.0 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html](<https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-TF-SG-OPEN-INGRESS |

### SEC-00045 · Service 'web': secret-like variable DB\_PASSWORD has a literal value

**Severity: HIGH** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00045
- **Title:** Service 'web': secret-like variable DB\_PASSWORD has a literal value
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Hard-coded Credentials
- **Affected asset:** infra/docker-compose.yml
- **Affected component:** Infrastructure
- **Location:** infra/docker-compose.yml:9
- **Rule:** INFRA-COMPOSE-PLAINTEXT-SECRET (scanner category INFRASTRUCTURE; module infra)

**Description**

environment sets DB\_PASSWORD to a literal value inside the Compose file.

**Classification and identifiers**

- **CWE:** [CWE-798](<https://cwe.mitre.org/data/definitions/798.html>)
- **OWASP Top 10:** A07:2021 Identification and Authentication Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1552.001: Unsecured Credentials: Credentials In Files](<https://attack.mitre.org/techniques/T1552/001/>), [T1078: Valid Accounts](<https://attack.mitre.org/techniques/T1078/>)
- **CAPEC:** [CAPEC-191: Read Sensitive Constants Within an Executable](<https://capec.mitre.org/data/definitions/191.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-798 (Hard-coded Credentials)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Anyone who can read infra/docker-compose.yml:9 (repository access, a leaked build artefact, or history) obtains the credential and could authenticate to the service it protects.
- **Potential attack type:** Credential Abuse
- **Prerequisites:**
  - Read access to the file or its history
  - The credential must still be valid (not verified by vulnix)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: LOW
  - Note: Basis: typical impact of Hard-coded Credentials; not measured for this target
- **Potential impact:**
  - Unauthorized access to the system the credential belongs to
  - Lateral movement using the credential's privileges
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, reduced service availability (rating basis: typical impact of Hard-coded Credentials; not measured for this target).
- **Impact stated by the scanner:** Anyone with access to the file or repository history can read the credential.

**Technical evidence**

1. **CONFIG**: Service 'web': secret-like variable DB\_PASSWORD has a literal value (at infra/docker-compose.yml:9)

```text
DB_PASSWORD=[REDACTED]
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| service | web |

**Remediation**

Reference a variable (${NAME}) from an untracked env file or use Compose secrets; rotate the exposed value.

**Risk**

- **Risk score:** 35.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://docs.docker.com/reference/compose-file/services/](<https://docs.docker.com/reference/compose-file/services/>)
- [https://cheatsheetseries.owasp.org/cheatsheets/Docker\_Security\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-COMPOSE-PLAINTEXT-SECRET |

### SEC-00046 · Secret-like ENV 'API\_SECRET' has a literal value

**Severity: HIGH** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00046
- **Title:** Secret-like ENV 'API\_SECRET' has a literal value
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Hard-coded Credentials
- **Affected asset:** infra/Dockerfile
- **Affected component:** Infrastructure
- **Location:** infra/Dockerfile:2
- **Rule:** INFRA-DOCKER-SECRET-ENV (scanner category INFRASTRUCTURE; module infra)

**Description**

ENV API\_SECRET is set to a literal value. ENV and ARG values are stored in the image metadata and history.

**Classification and identifiers**

- **CWE:** [CWE-798](<https://cwe.mitre.org/data/definitions/798.html>)
- **OWASP Top 10:** A07:2021 Identification and Authentication Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1552.001: Unsecured Credentials: Credentials In Files](<https://attack.mitre.org/techniques/T1552/001/>), [T1078: Valid Accounts](<https://attack.mitre.org/techniques/T1078/>)
- **CAPEC:** [CAPEC-191: Read Sensitive Constants Within an Executable](<https://capec.mitre.org/data/definitions/191.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-798 (Hard-coded Credentials)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Anyone who can read infra/Dockerfile:2 (repository access, a leaked build artefact, or history) obtains the credential and could authenticate to the service it protects.
- **Potential attack type:** Credential Abuse
- **Prerequisites:**
  - Read access to the file or its history
  - The credential must still be valid (not verified by vulnix)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: LOW
  - Note: Basis: typical impact of Hard-coded Credentials; not measured for this target
- **Potential impact:**
  - Unauthorized access to the system the credential belongs to
  - Lateral movement using the credential's privileges
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, reduced service availability (rating basis: typical impact of Hard-coded Credentials; not measured for this target).
- **Impact stated by the scanner:** Anyone who can pull the image can read the value.

**Technical evidence**

1. **CONFIG**: Secret-like ENV 'API\_SECRET' has a literal value (at infra/Dockerfile:2)

```text
ENV API_SECRET=[REDACTED]
```

Sensitive values in this evidence were redacted by the scanner.

**Remediation**

Pass secrets at build time with RUN --mount=type=secret and at run time through the orchestrator's secret store; rotate the exposed value.

**Risk**

- **Risk score:** 35.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://docs.docker.com/build/building/secrets/](<https://docs.docker.com/build/building/secrets/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-DOCKER-SECRET-ENV |

### SEC-00047 · Deployment/shop: container 'web' sets secret-like variable JWT\_SECRET to a literal

**Severity: HIGH** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00047
- **Title:** Deployment/shop: container 'web' sets secret-like variable JWT\_SECRET to a literal
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Hard-coded Credentials
- **Affected asset:** infra/k8s/deployment.yaml
- **Affected component:** Infrastructure
- **Location:** infra/k8s/deployment.yaml:21
- **Rule:** INFRA-K8S-SECRET-IN-ENV (scanner category INFRASTRUCTURE; module infra)

**Description**

env JWT\_SECRET carries a literal value in the manifest.

**Classification and identifiers**

- **CWE:** [CWE-798](<https://cwe.mitre.org/data/definitions/798.html>)
- **OWASP Top 10:** A07:2021 Identification and Authentication Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1552.001: Unsecured Credentials: Credentials In Files](<https://attack.mitre.org/techniques/T1552/001/>), [T1078: Valid Accounts](<https://attack.mitre.org/techniques/T1078/>)
- **CAPEC:** [CAPEC-191: Read Sensitive Constants Within an Executable](<https://capec.mitre.org/data/definitions/191.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-798 (Hard-coded Credentials)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Anyone who can read infra/k8s/deployment.yaml:21 (repository access, a leaked build artefact, or history) obtains the credential and could authenticate to the service it protects.
- **Potential attack type:** Credential Abuse
- **Prerequisites:**
  - Read access to the file or its history
  - The credential must still be valid (not verified by vulnix)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: LOW
  - Note: Basis: typical impact of Hard-coded Credentials; not measured for this target
- **Potential impact:**
  - Unauthorized access to the system the credential belongs to
  - Lateral movement using the credential's privileges
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, reduced service availability (rating basis: typical impact of Hard-coded Credentials; not measured for this target).
- **Impact stated by the scanner:** Anyone who can read the manifest or the pod spec can read the credential.

**Technical evidence**

1. **CONFIG**: Deployment/shop: container 'web' sets secret-like variable JWT\_SECRET to a literal (at infra/k8s/deployment.yaml:21)

```text
JWT_SECRET=[REDACTED]
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

**Remediation**

Store the value in a Secret (or external secret manager) and use valueFrom.secretKeyRef; rotate the exposed value.

**Risk**

- **Risk score:** 35.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://kubernetes.io/docs/concepts/configuration/secret/](<https://kubernetes.io/docs/concepts/configuration/secret/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-K8S-SECRET-IN-ENV |

### SEC-00048 · resource aws\_db\_instance.main: attribute 'password' holds a literal secret-like value

**Severity: HIGH** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00048
- **Title:** resource aws\_db\_instance.main: attribute 'password' holds a literal secret-like value
- **Severity:** HIGH
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Hard-coded Credentials
- **Affected asset:** infra/terraform/main.tf
- **Affected component:** Infrastructure
- **Location:** infra/terraform/main.tf:15
- **Rule:** INFRA-TF-HARDCODED-SECRET (scanner category INFRASTRUCTURE; module infra)

**Description**

The attribute password is assigned a string literal in the Terraform source.

**Classification and identifiers**

- **CWE:** [CWE-798](<https://cwe.mitre.org/data/definitions/798.html>)
- **OWASP Top 10:** A07:2021 Identification and Authentication Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1552.001: Unsecured Credentials: Credentials In Files](<https://attack.mitre.org/techniques/T1552/001/>), [T1078: Valid Accounts](<https://attack.mitre.org/techniques/T1078/>)
- **CAPEC:** [CAPEC-191: Read Sensitive Constants Within an Executable](<https://capec.mitre.org/data/definitions/191.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-798 (Hard-coded Credentials)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Anyone who can read infra/terraform/main.tf:15 (repository access, a leaked build artefact, or history) obtains the credential and could authenticate to the service it protects.
- **Potential attack type:** Credential Abuse
- **Prerequisites:**
  - Read access to the file or its history
  - The credential must still be valid (not verified by vulnix)
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: LOW
  - Note: Basis: typical impact of Hard-coded Credentials; not measured for this target
- **Potential impact:**
  - Unauthorized access to the system the credential belongs to
  - Lateral movement using the credential's privileges
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, reduced service availability (rating basis: typical impact of Hard-coded Credentials; not measured for this target).
- **Impact stated by the scanner:** The credential is readable by anyone with access to the repository and the state.

**Technical evidence**

1. **CONFIG**: resource aws\_db\_instance.main: attribute 'password' holds a literal secret-like value (at infra/terraform/main.tf:15)

```text
password=[REDACTED]
```

Sensitive values in this evidence were redacted by the scanner.

**Remediation**

Read the value from a sensitive variable, a secret manager data source or the environment, and rotate the exposed value.

**Risk**

- **Risk score:** 35.4 of 100 (custom prioritisation score; original severity HIGH)
- **Priority:** P3
- **Rationale:**
  - Base 75/100 from scanner severity HIGH (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://developer.hashicorp.com/terraform/language/manage-sensitive-data](<https://developer.hashicorp.com/terraform/language/manage-sensitive-data>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-TF-HARDCODED-SECRET |

### SEC-00066 · Service 'web': shares the host network namespace

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00066
- **Title:** Service 'web': shares the host network namespace
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Infrastructure Misconfiguration
- **Affected asset:** infra/docker-compose.yml
- **Affected component:** Infrastructure
- **Location:** infra/docker-compose.yml:5
- **Rule:** INFRA-COMPOSE-HOST-NETWORK (scanner category INFRASTRUCTURE; module infra)

**Description**

network\_mode: host removes the network namespace isolation between container and host.

**Classification and identifiers**

- **CWE:** [CWE-668](<https://cwe.mitre.org/data/definitions/668.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - category only: no catalog entry for CWE-668
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The container can observe or interfere with host-level resources.
- **Potential attack type:** Abuse of Misconfiguration
- **Prerequisites:** not available
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: not recorded
- **Potential impact:** The container can observe or interfere with host-level resources.
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** The container can observe or interfere with host-level resources.

**Technical evidence**

1. **CONFIG**: Service 'web': shares the host network namespace (at infra/docker-compose.yml:5)

```text
network_mode: host
```

| Data field | Value |
| --- | --- |
| service | web |

**Remediation**

Remove network\_mode: host and use a user-defined network / default namespaces.

**Risk**

- **Risk score:** 34.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://docs.docker.com/reference/compose-file/services/](<https://docs.docker.com/reference/compose-file/services/>)
- [https://cheatsheetseries.owasp.org/cheatsheets/Docker\_Security\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-COMPOSE-HOST-NETWORK |

### SEC-00067 · Service 'db': publishes PostgreSQL port 5432 on all interfaces

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00067
- **Title:** Service 'db': publishes PostgreSQL port 5432 on all interfaces
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Infrastructure Misconfiguration
- **Affected asset:** infra/docker-compose.yml
- **Affected component:** Infrastructure
- **Location:** infra/docker-compose.yml:13
- **Rule:** INFRA-COMPOSE-PORT-ALL-INTERFACES (scanner category INFRASTRUCTURE; module infra)

**Description**

Container port 5432 (PostgreSQL) is published without a host IP, so Docker binds it on every interface and inserts firewall rules that bypass ufw/firewalld.

**Classification and identifiers**

- **CWE:** [CWE-668](<https://cwe.mitre.org/data/definitions/668.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - category only: no catalog entry for CWE-668
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The service is reachable from any network the host is attached to.
- **Potential attack type:** Abuse of Misconfiguration
- **Prerequisites:** not available
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: not recorded
- **Potential impact:** The service is reachable from any network the host is attached to.
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** The service is reachable from any network the host is attached to.

**Technical evidence**

1. **CONFIG**: Service 'db': publishes PostgreSQL port 5432 on all interfaces (at infra/docker-compose.yml:13)

```text
- "5432:5432"
```

| Data field | Value |
| --- | --- |
| service | db |

**Remediation**

Bind to loopback ('127.0.0.1:PORT:PORT') or drop the mapping and use an internal network.

**Risk**

- **Risk score:** 34.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://docs.docker.com/reference/compose-file/services/](<https://docs.docker.com/reference/compose-file/services/>)
- [https://cheatsheetseries.owasp.org/cheatsheets/Docker\_Security\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-COMPOSE-PORT-ALL-INTERFACES |

### SEC-00068 · End-of-life base image python:3.6

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00068
- **Title:** End-of-life base image python:3.6
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Unmaintained Third-Party Component
- **Affected asset:** infra/Dockerfile
- **Affected component:** Infrastructure
- **Location:** infra/Dockerfile:1
- **Rule:** INFRA-DOCKER-EOL-BASE (scanner category INFRASTRUCTURE; module infra)

**Description**

The base image python:3.6 belongs to a release line that no longer receives security updates (per the scanner's built-in table, reviewed 2026-11).

**Classification and identifiers**

- **CWE:** [CWE-1104](<https://cwe.mitre.org/data/definitions/1104.html>)
- **OWASP Top 10:** A06:2021 Vulnerable and Outdated Components
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-1104 (Unmaintained Third-Party Component)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The component at infra/Dockerfile:1 no longer receives security fixes, so newly found flaws stay unpatched.
- **Potential attack type:** Component Exploitation
- **Prerequisites:** not available
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: typical impact of Unmaintained Third-Party Component; not measured for this target
- **Potential impact:** Exposure to vulnerabilities that will not be fixed upstream
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** Vulnerabilities in the base system stay unpatched.

**Technical evidence**

1. **CONFIG**: End-of-life base image python:3.6 (at infra/Dockerfile:1)

```text
FROM python:3.6
```

**Remediation**

Move to a supported release of the base image and rebuild.

**Risk**

- **Risk score:** 34.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://docs.docker.com/reference/dockerfile/\#from](<https://docs.docker.com/reference/dockerfile/#from>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-DOCKER-EOL-BASE |

### SEC-00069 · Deployment/shop: shares the host network namespace

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00069
- **Title:** Deployment/shop: shares the host network namespace
- **Severity:** MEDIUM
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Infrastructure Misconfiguration
- **Affected asset:** infra/k8s/deployment.yaml
- **Affected component:** Infrastructure
- **Location:** infra/k8s/deployment.yaml:13
- **Rule:** INFRA-K8S-HOST-NETWORK (scanner category INFRASTRUCTURE; module infra)

**Description**

hostNetwork: true removes the network namespace isolation between the pod and the node.

**Classification and identifiers**

- **CWE:** [CWE-668](<https://cwe.mitre.org/data/definitions/668.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - category only: no catalog entry for CWE-668
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The pod can observe or interfere with node-level resources.
- **Potential attack type:** Abuse of Misconfiguration
- **Prerequisites:** not available
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: not recorded
- **Potential impact:** The pod can observe or interfere with node-level resources.
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** The pod can observe or interfere with node-level resources.

**Technical evidence**

1. **CONFIG**: Deployment/shop: shares the host network namespace (at infra/k8s/deployment.yaml:13)

```text
hostNetwork: true
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

**Remediation**

Remove hostNetwork unless the workload is a node-level agent that needs it.

**Risk**

- **Risk score:** 34.0 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://kubernetes.io/docs/concepts/security/pod-security-standards/](<https://kubernetes.io/docs/concepts/security/pod-security-standards/>)
- [https://kubernetes.io/docs/tasks/configure-pod-container/security-context/](<https://kubernetes.io/docs/tasks/configure-pod-container/security-context/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-K8S-HOST-NETWORK |

### SEC-00086 · Downloaded script piped straight into a shell

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00086
- **Title:** Downloaded script piped straight into a shell
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Inclusion of Functionality from Untrusted Source
- **Affected asset:** infra/Dockerfile
- **Affected component:** Infrastructure
- **Location:** infra/Dockerfile:4
- **Rule:** INFRA-DOCKER-CURL-PIPE-SH (scanner category INFRASTRUCTURE; module infra)

**Description**

A RUN step pipes the output of curl/wget into a shell without verifying it.

**Classification and identifiers**

- **CWE:** [CWE-494](<https://cwe.mitre.org/data/definitions/494.html>)
- **OWASP Top 10:** A08:2021 Software and Data Integrity Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1195.001: Supply Chain Compromise: Compromise Software Dependencies and Development Tools](<https://attack.mitre.org/techniques/T1195/001/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-494 (Inclusion of Functionality from Untrusted Source)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Code fetched at infra/Dockerfile:4 from a source outside the project's control is executed without verification.
- **Potential attack type:** Supply Chain Compromise
- **Prerequisites:** Compromise of the remote source or of the connection to it
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Inclusion of Functionality from Untrusted Source; not measured for this target
- **Potential impact:** Execution of attacker-supplied code if the source or transport is compromised
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Inclusion of Functionality from Untrusted Source; not measured for this target).
- **Impact stated by the scanner:** Whoever controls the URL or the connection controls what runs in the build.

**Technical evidence**

1. **CONFIG**: Downloaded script piped straight into a shell (at infra/Dockerfile:4)

```text
RUN curl -sSL http://example.com/install.sh | sh
```

**Remediation**

Download to a file, verify a pinned checksum or signature, then execute it.

**Risk**

- **Risk score:** 24.6 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://docs.docker.com/build/building/best-practices/](<https://docs.docker.com/build/building/best-practices/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-DOCKER-CURL-PIPE-SH |

### SEC-00087 · Final image stage does not set a non-root USER

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00087
- **Title:** Final image stage does not set a non-root USER
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Execution with Unnecessary Privileges
- **Affected asset:** infra/Dockerfile
- **Affected component:** Infrastructure
- **Location:** infra/Dockerfile:1
- **Rule:** INFRA-DOCKER-ROOT-USER (scanner category INFRASTRUCTURE; module infra)

**Description**

The final build stage has no USER instruction, so the container runs as the base image's default user, which is root for most images.

**Classification and identifiers**

- **CWE:** [CWE-250](<https://cwe.mitre.org/data/definitions/250.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1611: Escape to Host](<https://attack.mitre.org/techniques/T1611/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-250 (Execution with Unnecessary Privileges)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The workload defined at infra/Dockerfile:1 runs with more privilege than it needs, so compromising it gives an attacker that privilege.
- **Potential attack type:** Privilege Escalation
- **Prerequisites:** The attacker must first gain code execution inside the workload
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Execution with Unnecessary Privileges; not measured for this target
- **Potential impact:** Container escape or host compromise following an application compromise
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Execution with Unnecessary Privileges; not measured for this target).
- **Impact stated by the scanner:** A compromise of the application yields root inside the container.

**Technical evidence**

1. **CONFIG**: Final image stage does not set a non-root USER (at infra/Dockerfile:1)

```text
FROM python:3.6
```

**Remediation**

Create an unprivileged user and add 'USER &lt;name&gt;' before CMD/ENTRYPOINT.

**Risk**

- **Risk score:** 24.6 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://docs.docker.com/reference/dockerfile/\#user](<https://docs.docker.com/reference/dockerfile/#user>)
- [https://www.cisecurity.org/benchmark/docker](<https://www.cisecurity.org/benchmark/docker>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-DOCKER-ROOT-USER |

### SEC-00088 · Deployment/shop: container 'web' allows privilege escalation

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00088
- **Title:** Deployment/shop: container 'web' allows privilege escalation
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Execution with Unnecessary Privileges
- **Affected asset:** infra/k8s/deployment.yaml
- **Affected component:** Infrastructure
- **Location:** infra/k8s/deployment.yaml:15
- **Rule:** INFRA-K8S-ALLOW-PRIV-ESCALATION (scanner category INFRASTRUCTURE; module infra)

**Description**

allowPrivilegeEscalation is not set to false, so setuid binaries can gain more privileges.

**Classification and identifiers**

- **CWE:** [CWE-250](<https://cwe.mitre.org/data/definitions/250.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1611: Escape to Host](<https://attack.mitre.org/techniques/T1611/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-250 (Execution with Unnecessary Privileges)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The workload defined at infra/k8s/deployment.yaml:15 runs with more privilege than it needs, so compromising it gives an attacker that privilege.
- **Potential attack type:** Privilege Escalation
- **Prerequisites:** The attacker must first gain code execution inside the workload
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Execution with Unnecessary Privileges; not measured for this target
- **Potential impact:** Container escape or host compromise following an application compromise
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Execution with Unnecessary Privileges; not measured for this target).
- **Impact stated by the scanner:** A compromised process can raise its privileges inside the container.

**Technical evidence**

1. **CONFIG**: Deployment/shop: container 'web' allows privilege escalation (at infra/k8s/deployment.yaml:15)

```text
- name: web
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

**Remediation**

Set securityContext.allowPrivilegeEscalation: false.

**Risk**

- **Risk score:** 24.6 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://kubernetes.io/docs/concepts/security/pod-security-standards/](<https://kubernetes.io/docs/concepts/security/pod-security-standards/>)
- [https://kubernetes.io/docs/tasks/configure-pod-container/security-context/](<https://kubernetes.io/docs/tasks/configure-pod-container/security-context/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-K8S-ALLOW-PRIV-ESCALATION |

### SEC-00089 · Deployment/shop: container 'web' may run as root

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00089
- **Title:** Deployment/shop: container 'web' may run as root
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Execution with Unnecessary Privileges
- **Affected asset:** infra/k8s/deployment.yaml
- **Affected component:** Infrastructure
- **Location:** infra/k8s/deployment.yaml:15
- **Rule:** INFRA-K8S-RUN-AS-ROOT (scanner category INFRASTRUCTURE; module infra)

**Description**

Neither runAsNonRoot: true nor a non-zero runAsUser is set at pod or container level, so the image's user applies (root for most images).

**Classification and identifiers**

- **CWE:** [CWE-250](<https://cwe.mitre.org/data/definitions/250.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1611: Escape to Host](<https://attack.mitre.org/techniques/T1611/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-250 (Execution with Unnecessary Privileges)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The workload defined at infra/k8s/deployment.yaml:15 runs with more privilege than it needs, so compromising it gives an attacker that privilege.
- **Potential attack type:** Privilege Escalation
- **Prerequisites:** The attacker must first gain code execution inside the workload
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Execution with Unnecessary Privileges; not measured for this target
- **Potential impact:** Container escape or host compromise following an application compromise
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Execution with Unnecessary Privileges; not measured for this target).
- **Impact stated by the scanner:** A compromise of the application yields root inside the container.

**Technical evidence**

1. **CONFIG**: Deployment/shop: container 'web' may run as root (at infra/k8s/deployment.yaml:15)

```text
- name: web
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

**Remediation**

Set runAsNonRoot: true and a non-zero runAsUser.

**Risk**

- **Risk score:** 24.6 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://kubernetes.io/docs/concepts/security/pod-security-standards/](<https://kubernetes.io/docs/concepts/security/pod-security-standards/>)
- [https://kubernetes.io/docs/tasks/configure-pod-container/security-context/](<https://kubernetes.io/docs/tasks/configure-pod-container/security-context/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-K8S-RUN-AS-ROOT |

### SEC-00090 · aws\_db\_instance.main: storage encryption is not set

**Severity: MEDIUM** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00090
- **Title:** aws\_db\_instance.main: storage encryption is not set
- **Severity:** MEDIUM
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Cleartext Transmission
- **Affected asset:** infra/terraform/main.tf
- **Affected component:** Infrastructure
- **Location:** infra/terraform/main.tf:12
- **Rule:** INFRA-TF-UNENCRYPTED-STORAGE (scanner category INFRASTRUCTURE; module infra)

**Description**

storage\_encrypted is omitted (provider default: false; an account-level default-encryption setting is not visible here).

**Classification and identifiers**

- **CWE:** [CWE-311](<https://cwe.mitre.org/data/definitions/311.html>)
- **OWASP Top 10:** A04:2021 Insecure Design
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1040: Network Sniffing](<https://attack.mitre.org/techniques/T1040/>), [T1557: Adversary-in-the-Middle](<https://attack.mitre.org/techniques/T1557/>)
- **CAPEC:** [CAPEC-157: Sniffing Attacks](<https://capec.mitre.org/data/definitions/157.html>), [CAPEC-94: Adversary in the Middle (AiTM)](<https://capec.mitre.org/data/definitions/94.html>)
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-311 (Cleartext Transmission)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** none recorded

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Data sent without transport encryption could be read or altered by anyone positioned on the network path.
- **Potential attack type:** Network Interception
- **Prerequisites:** A position on the network path between client and server
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: LOW; Availability: NONE
  - Note: Basis: typical impact of Cleartext Transmission; not measured for this target
- **Potential impact:**
  - Disclosure of transmitted data including credentials and session tokens
  - Tampering with responses
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, limited unauthorized modification (rating basis: typical impact of Cleartext Transmission; not measured for this target).
- **Impact stated by the scanner:** Data at rest, snapshots and backups are stored unencrypted.

**Technical evidence**

1. **CONFIG**: aws\_db\_instance.main: storage encryption is not set (at infra/terraform/main.tf:12)

```text
resource "aws_db_instance" "main" {
```

**Remediation**

Set storage\_encrypted = true (with a KMS key where required).

**Risk**

- **Risk score:** 24.6 of 100 (custom prioritisation score; original severity MEDIUM)
- **Priority:** P4
- **Rationale:**
  - Base 50/100 from scanner severity MEDIUM (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html](<https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-TF-UNENCRYPTED-STORAGE |

### SEC-00097 · Service 'db': image postgres is not pinned to a version

**Severity: LOW** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00097
- **Title:** Service 'db': image postgres is not pinned to a version
- **Severity:** LOW
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Infrastructure Misconfiguration
- **Affected asset:** infra/docker-compose.yml
- **Affected component:** Infrastructure
- **Location:** infra/docker-compose.yml:11
- **Rule:** INFRA-COMPOSE-LATEST-TAG (scanner category INFRASTRUCTURE; module infra)

**Description**

The image has no tag or uses the mutable ':latest' tag.

**Classification and identifiers**

- **CWE:** [CWE-1357](<https://cwe.mitre.org/data/definitions/1357.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** category only: no catalog entry for CWE-1357
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Deployments are not reproducible and may pull an unreviewed image.
- **Potential attack type:** Abuse of Misconfiguration
- **Prerequisites:** not available
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: not recorded
- **Potential impact:** Deployments are not reproducible and may pull an unreviewed image.
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** Deployments are not reproducible and may pull an unreviewed image.

**Technical evidence**

1. **CONFIG**: Service 'db': image postgres is not pinned to a version (at infra/docker-compose.yml:11)

```text
image: postgres:latest
```

| Data field | Value |
| --- | --- |
| service | db |

**Remediation**

Pin a specific version tag (ideally with a digest).

**Risk**

- **Risk score:** 19.0 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://docs.docker.com/reference/compose-file/services/](<https://docs.docker.com/reference/compose-file/services/>)
- [https://cheatsheetseries.owasp.org/cheatsheets/Docker\_Security\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-COMPOSE-LATEST-TAG |

### SEC-00098 · COPY copies the whole build context and no .dockerignore exists

**Severity: LOW** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00098
- **Title:** COPY copies the whole build context and no .dockerignore exists
- **Severity:** LOW
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Exposed Sensitive File
- **Affected asset:** infra/Dockerfile
- **Affected component:** Infrastructure
- **Location:** infra/Dockerfile:3
- **Rule:** INFRA-DOCKER-COPY-ALL (scanner category INFRASTRUCTURE; module infra)

**Description**

The entire build context is copied into the image and there is no .dockerignore to keep out .git, .env files, keys or local artefacts.

**Classification and identifiers**

- **CWE:** [CWE-538](<https://cwe.mitre.org/data/definitions/538.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-538 (Exposed Sensitive File)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The file served at infra/Dockerfile:3 is retrievable by anyone who requests its URL.
- **Potential attack type:** Information Disclosure
- **Prerequisites:** Network access to the server
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: NONE; Availability: NONE
  - Note: Basis: typical impact of Exposed Sensitive File; not measured for this target
- **Potential impact:** Disclosure of source code, configuration or credentials contained in the file
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds (rating basis: typical impact of Exposed Sensitive File; not measured for this target).
- **Impact stated by the scanner:** Secrets and repository history present in the context can end up in the image.

**Technical evidence**

1. **CONFIG**: COPY copies the whole build context and no .dockerignore exists (at infra/Dockerfile:3)

```text
COPY . /app
```

**Remediation**

Add a .dockerignore, or copy only the paths the image needs.

**Risk**

- **Risk score:** 19.0 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://docs.docker.com/build/concepts/context/\#dockerignore-files](<https://docs.docker.com/build/concepts/context/#dockerignore-files>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-DOCKER-COPY-ALL |

### SEC-00099 · EXPOSE declares SSH port 22

**Severity: LOW** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00099
- **Title:** EXPOSE declares SSH port 22
- **Severity:** LOW
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Infrastructure Misconfiguration
- **Affected asset:** infra/Dockerfile
- **Affected component:** Infrastructure
- **Location:** infra/Dockerfile:5
- **Rule:** INFRA-DOCKER-EXPOSED-SENSITIVE-PORT (scanner category INFRASTRUCTURE; module infra)

**Description**

The image declares port 22 (SSH), an administration or data-store port.

**Classification and identifiers**

- **CWE:** [CWE-668](<https://cwe.mitre.org/data/definitions/668.html>)
- **OWASP Top 10:** A01:2021 Broken Access Control
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - category only: no catalog entry for CWE-668
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:**
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** With -P or a careless port mapping the service becomes reachable from outside.
- **Potential attack type:** Abuse of Misconfiguration
- **Prerequisites:** not available
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: not recorded
- **Potential impact:** With -P or a careless port mapping the service becomes reachable from outside.
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** With -P or a careless port mapping the service becomes reachable from outside.

**Technical evidence**

1. **CONFIG**: EXPOSE declares SSH port 22 (at infra/Dockerfile:5)

```text
EXPOSE 22 8000
```

**Remediation**

Do not run remote-administration services in application images; keep data-store ports on an internal network.

**Risk**

- **Risk score:** 19.0 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://docs.docker.com/build/building/best-practices/](<https://docs.docker.com/build/building/best-practices/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-DOCKER-EXPOSED-SENSITIVE-PORT |

### SEC-00100 · Deployment/shop: container 'web' image shop is not pinned to a version

**Severity: LOW** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00100
- **Title:** Deployment/shop: container 'web' image shop is not pinned to a version
- **Severity:** LOW
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Infrastructure Misconfiguration
- **Affected asset:** infra/k8s/deployment.yaml
- **Affected component:** Infrastructure
- **Location:** infra/k8s/deployment.yaml:16
- **Rule:** INFRA-K8S-LATEST-TAG (scanner category INFRASTRUCTURE; module infra)

**Description**

The image has no tag or uses the mutable ':latest' tag.

**Classification and identifiers**

- **CWE:** [CWE-1357](<https://cwe.mitre.org/data/definitions/1357.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** category only: no catalog entry for CWE-1357
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Rollouts are not reproducible and may pull an unreviewed image.
- **Potential attack type:** Abuse of Misconfiguration
- **Prerequisites:** not available
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: not recorded
- **Potential impact:** Rollouts are not reproducible and may pull an unreviewed image.
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** Rollouts are not reproducible and may pull an unreviewed image.

**Technical evidence**

1. **CONFIG**: Deployment/shop: container 'web' image shop is not pinned to a version (at infra/k8s/deployment.yaml:16)

```text
image: shop:latest
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

**Remediation**

Pin a specific version tag (ideally with a digest).

**Risk**

- **Risk score:** 19.0 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://kubernetes.io/docs/concepts/containers/images/](<https://kubernetes.io/docs/concepts/containers/images/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-K8S-LATEST-TAG |

### SEC-00101 · .env is readable by other users (mode 0664)

**Severity: LOW** · **Class: Configuration weakness** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00101
- **Title:** .env is readable by other users (mode 0664)
- **Severity:** LOW
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Configuration weakness
- **Vulnerability category:** Incorrect Permission Assignment
- **Affected asset:** backend/.env
- **Affected component:** Infrastructure
- **Location:** backend/.env:1
- **Rule:** INFRA-PERM-KEY-READABLE (scanner category INFRASTRUCTURE; module infra)

**Description**

The file holds credentials or key material and has mode 0664.

**Classification and identifiers**

- **CWE:** [CWE-732](<https://cwe.mitre.org/data/definitions/732.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-732 (Incorrect Permission Assignment)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Permissions on backend/.env:1 allow access by users who should not have it.
- **Potential attack type:** Unauthorized File Access
- **Prerequisites:** Local access to the system
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: NONE
  - Note: Basis: typical impact of Incorrect Permission Assignment; not measured for this target
- **Potential impact:** Disclosure or modification of the resource by other local users
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour (rating basis: typical impact of Incorrect Permission Assignment; not measured for this target).
- **Impact stated by the scanner:** Other local accounts can read the credentials.

**Technical evidence**

1. **FILE**: .env is readable by other users (mode 0664) (at backend/.env:1)

```text
mode 0664
```

| Data field | Value |
| --- | --- |
| mode | 0664 |

**Remediation**

Restrict it to the owner: chmod 600.

**Risk**

- **Risk score:** 19.0 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://cwe.mitre.org/data/definitions/732.html](<https://cwe.mitre.org/data/definitions/732.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-PERM-KEY-READABLE |

### SEC-00111 · Deployment/shop: container 'web' does not drop all capabilities

**Severity: LOW** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00111
- **Title:** Deployment/shop: container 'web' does not drop all capabilities
- **Severity:** LOW
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Execution with Unnecessary Privileges
- **Affected asset:** infra/k8s/deployment.yaml
- **Affected component:** Infrastructure
- **Location:** infra/k8s/deployment.yaml:15
- **Rule:** INFRA-K8S-CAPABILITIES (scanner category INFRASTRUCTURE; module infra)

**Description**

capabilities.drop does not contain ALL, so the runtime's default capability set stays.

**Classification and identifiers**

- **CWE:** [CWE-250](<https://cwe.mitre.org/data/definitions/250.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1611: Escape to Host](<https://attack.mitre.org/techniques/T1611/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-250 (Execution with Unnecessary Privileges)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The workload defined at infra/k8s/deployment.yaml:15 runs with more privilege than it needs, so compromising it gives an attacker that privilege.
- **Potential attack type:** Privilege Escalation
- **Prerequisites:** The attacker must first gain code execution inside the workload
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Execution with Unnecessary Privileges; not measured for this target
- **Potential impact:** Container escape or host compromise following an application compromise
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Execution with Unnecessary Privileges; not measured for this target).
- **Impact stated by the scanner:** Default capabilities such as NET\_RAW widen what a compromised container can do.

**Technical evidence**

1. **CONFIG**: Deployment/shop: container 'web' does not drop all capabilities (at infra/k8s/deployment.yaml:15)

```text
- name: web
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

**Remediation**

Set capabilities.drop: \[ALL\].

**Risk**

- **Risk score:** 13.7 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://kubernetes.io/docs/concepts/security/pod-security-standards/](<https://kubernetes.io/docs/concepts/security/pod-security-standards/>)
- [https://kubernetes.io/docs/tasks/configure-pod-container/security-context/](<https://kubernetes.io/docs/tasks/configure-pod-container/security-context/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-K8S-CAPABILITIES |

### SEC-00112 · Deployment/shop: container 'web' has no memory limit

**Severity: LOW** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00112
- **Title:** Deployment/shop: container 'web' has no memory limit
- **Severity:** LOW
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Missing Resource Limits
- **Affected asset:** infra/k8s/deployment.yaml
- **Affected component:** Infrastructure
- **Location:** infra/k8s/deployment.yaml:15
- **Rule:** INFRA-K8S-NO-RESOURCE-LIMITS (scanner category INFRASTRUCTURE; module infra)

**Description**

resources.limits.memory and limits.cpu not set.

**Classification and identifiers**

- **CWE:** [CWE-770](<https://cwe.mitre.org/data/definitions/770.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-770 (Missing Resource Limits)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** No resource limit is defined at infra/k8s/deployment.yaml:15, so one workload could exhaust shared capacity.
- **Potential attack type:** Denial of Service
- **Prerequisites:** A workload must misbehave or be driven to consume resources
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: LOW
  - Note: Basis: typical impact of Missing Resource Limits; not measured for this target
- **Potential impact:** Degraded availability of co-located workloads
- **Business impact:** Under the stated conditions this configuration could contribute to reduced service availability (rating basis: typical impact of Missing Resource Limits; not measured for this target).
- **Impact stated by the scanner:** The container can exhaust node memory and evict other workloads.

**Technical evidence**

1. **CONFIG**: Deployment/shop: container 'web' has no memory limit (at infra/k8s/deployment.yaml:15)

```text
- name: web
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

**Remediation**

Set resources.limits (memory at least) and matching requests.

**Risk**

- **Risk score:** 13.7 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/](<https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-K8S-NO-RESOURCE-LIMITS |

### SEC-00113 · Deployment/shop: container 'web' has a writable root filesystem

**Severity: LOW** · **Class: Configuration weakness** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00113
- **Title:** Deployment/shop: container 'web' has a writable root filesystem
- **Severity:** LOW
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Configuration weakness
- **Vulnerability category:** Incorrect Permission Assignment
- **Affected asset:** infra/k8s/deployment.yaml
- **Affected component:** Infrastructure
- **Location:** infra/k8s/deployment.yaml:15
- **Rule:** INFRA-K8S-READONLY-ROOTFS (scanner category INFRASTRUCTURE; module infra)

**Description**

readOnlyRootFilesystem is not true.

**Classification and identifiers**

- **CWE:** [CWE-732](<https://cwe.mitre.org/data/definitions/732.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-732 (Incorrect Permission Assignment)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Permissions on infra/k8s/deployment.yaml:15 allow access by users who should not have it.
- **Potential attack type:** Unauthorized File Access
- **Prerequisites:** Local access to the system
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: NONE
  - Note: Basis: typical impact of Incorrect Permission Assignment; not measured for this target
- **Potential impact:** Disclosure or modification of the resource by other local users
- **Business impact:** Under the stated conditions this configuration could contribute to exposure of data the system holds, unauthorized modification of data or behaviour (rating basis: typical impact of Incorrect Permission Assignment; not measured for this target).
- **Impact stated by the scanner:** An attacker can modify binaries or drop tools inside the container.

**Technical evidence**

1. **CONFIG**: Deployment/shop: container 'web' has a writable root filesystem (at infra/k8s/deployment.yaml:15)

```text
- name: web
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

**Remediation**

Set readOnlyRootFilesystem: true and mount emptyDir volumes for writable paths.

**Risk**

- **Risk score:** 13.7 of 100 (custom prioritisation score; original severity LOW)
- **Priority:** P4
- **Rationale:**
  - Base 25/100 from scanner severity LOW (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://kubernetes.io/docs/concepts/security/pod-security-standards/](<https://kubernetes.io/docs/concepts/security/pod-security-standards/>)
- [https://kubernetes.io/docs/tasks/configure-pod-container/security-context/](<https://kubernetes.io/docs/tasks/configure-pod-container/security-context/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-K8S-READONLY-ROOTFS |

### SEC-00126 · Base image python:3.6 is not pinned by digest

**Severity: INFO** · **Class: Informational observation** · **Status: Confirmed**

**Overview**

- **Finding ID:** SEC-00126
- **Title:** Base image python:3.6 is not pinned by digest
- **Severity:** INFO
- **Confidence:** HIGH
- **Status:** Confirmed
- **Finding class:** Informational observation
- **Vulnerability category:** Inclusion of Functionality from Untrusted Source
- **Affected asset:** infra/Dockerfile
- **Affected component:** Infrastructure
- **Location:** infra/Dockerfile:1
- **Rule:** INFRA-DOCKER-UNPINNED-DIGEST (scanner category INFRASTRUCTURE; module infra)

**Description**

The tag can be re-pointed by the registry owner; only a digest is immutable.

**Classification and identifiers**

- **CWE:** [CWE-494](<https://cwe.mitre.org/data/definitions/494.html>)
- **OWASP Top 10:** A08:2021 Software and Data Integrity Failures
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1195.001: Supply Chain Compromise: Compromise Software Dependencies and Development Tools](<https://attack.mitre.org/techniques/T1195/001/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:**
  - CWE-494 (Inclusion of Functionality from Untrusted Source)
  - OWASP Top 10 2021 CWE mapping
- **Not mapped:** CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** Code fetched at infra/Dockerfile:1 from a source outside the project's control is executed without verification.
- **Potential attack type:** Supply Chain Compromise
- **Prerequisites:** Compromise of the remote source or of the connection to it
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Inclusion of Functionality from Untrusted Source; not measured for this target
- **Potential impact:** Execution of attacker-supplied code if the source or transport is compromised
- **Business impact:** On its own this is informational; in combination with other flaws it could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Inclusion of Functionality from Untrusted Source; not measured for this target).
- **Impact stated by the scanner:** A re-tagged or compromised upstream image is pulled without notice.

**Technical evidence**

1. **CONFIG**: Base image python:3.6 is not pinned by digest (at infra/Dockerfile:1)

```text
FROM python:3.6
```

**Remediation**

Append the image digest: FROM name:tag@sha256:&lt;digest&gt;.

**Risk**

- **Risk score:** 7.0 of 100 (custom prioritisation score; original severity INFO)
- **Priority:** P4
- **Rationale:**
  - Base 5/100 from scanner severity INFO (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x1.00 evidence: confidence HIGH, status CONFIRMED

**References**

- [https://docs.docker.com/reference/dockerfile/\#from](<https://docs.docker.com/reference/dockerfile/#from>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-DOCKER-UNPINNED-DIGEST |

### SEC-00127 · Service 'db': does not set no-new-privileges

**Severity: INFO** · **Class: Informational observation** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00127
- **Title:** Service 'db': does not set no-new-privileges
- **Severity:** INFO
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Informational observation
- **Vulnerability category:** Execution with Unnecessary Privileges
- **Affected asset:** infra/docker-compose.yml
- **Affected component:** Infrastructure
- **Location:** infra/docker-compose.yml:10
- **Rule:** INFRA-COMPOSE-NO-NEW-PRIVILEGES (scanner category INFRASTRUCTURE; module infra)

**Description**

security\_opt lacks no-new-privileges:true, so setuid binaries can raise privileges.

**Classification and identifiers**

- **CWE:** [CWE-250](<https://cwe.mitre.org/data/definitions/250.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1611: Escape to Host](<https://attack.mitre.org/techniques/T1611/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-250 (Execution with Unnecessary Privileges)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The workload defined at infra/docker-compose.yml:10 runs with more privilege than it needs, so compromising it gives an attacker that privilege.
- **Potential attack type:** Privilege Escalation
- **Prerequisites:** The attacker must first gain code execution inside the workload
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Execution with Unnecessary Privileges; not measured for this target
- **Potential impact:** Container escape or host compromise following an application compromise
- **Business impact:** On its own this is informational; in combination with other flaws it could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Execution with Unnecessary Privileges; not measured for this target).
- **Impact stated by the scanner:** A compromised process can gain privileges through setuid/setgid binaries.

**Technical evidence**

1. **CONFIG**: Service 'db': does not set no-new-privileges (at infra/docker-compose.yml:10)

```text
db:
```

| Data field | Value |
| --- | --- |
| service | db |

**Remediation**

Add 'security\_opt: \["no-new-privileges:true"\]'.

**Risk**

- **Risk score:** 5.1 of 100 (custom prioritisation score; original severity INFO)
- **Priority:** P4
- **Rationale:**
  - Base 5/100 from scanner severity INFO (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://docs.docker.com/reference/compose-file/services/](<https://docs.docker.com/reference/compose-file/services/>)
- [https://cheatsheetseries.owasp.org/cheatsheets/Docker\_Security\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-COMPOSE-NO-NEW-PRIVILEGES |

### SEC-00128 · Service 'web': has no resource limits

**Severity: INFO** · **Class: Informational observation** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00128
- **Title:** Service 'web': has no resource limits
- **Severity:** INFO
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Informational observation
- **Vulnerability category:** Missing Resource Limits
- **Affected asset:** infra/docker-compose.yml
- **Affected component:** Infrastructure
- **Location:** infra/docker-compose.yml:2
- **Rule:** INFRA-COMPOSE-NO-RESOURCE-LIMITS (scanner category INFRASTRUCTURE; module infra)

**Description**

No deploy.resources.limits, mem\_limit or cpus is set.

**Classification and identifiers**

- **CWE:** [CWE-770](<https://cwe.mitre.org/data/definitions/770.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-770 (Missing Resource Limits)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** No resource limit is defined at infra/docker-compose.yml:2, so one workload could exhaust shared capacity.
- **Potential attack type:** Denial of Service
- **Prerequisites:** A workload must misbehave or be driven to consume resources
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: LOW
  - Note: Basis: typical impact of Missing Resource Limits; not measured for this target
- **Potential impact:** Degraded availability of co-located workloads
- **Business impact:** On its own this is informational; in combination with other flaws it could contribute to reduced service availability (rating basis: typical impact of Missing Resource Limits; not measured for this target).
- **Impact stated by the scanner:** A runaway or attacked service can starve other workloads.

**Technical evidence**

1. **CONFIG**: Service 'web': has no resource limits (at infra/docker-compose.yml:2)

```text
web:
```

| Data field | Value |
| --- | --- |
| service | web |

**Remediation**

Set memory and CPU limits so one container cannot exhaust the host.

**Risk**

- **Risk score:** 5.1 of 100 (custom prioritisation score; original severity INFO)
- **Priority:** P4
- **Rationale:**
  - Base 5/100 from scanner severity INFO (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://docs.docker.com/reference/compose-file/services/](<https://docs.docker.com/reference/compose-file/services/>)
- [https://cheatsheetseries.owasp.org/cheatsheets/Docker\_Security\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-COMPOSE-NO-RESOURCE-LIMITS |

### SEC-00129 · Service 'db': has no resource limits

**Severity: INFO** · **Class: Informational observation** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00129
- **Title:** Service 'db': has no resource limits
- **Severity:** INFO
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Informational observation
- **Vulnerability category:** Missing Resource Limits
- **Affected asset:** infra/docker-compose.yml
- **Affected component:** Infrastructure
- **Location:** infra/docker-compose.yml:10
- **Rule:** INFRA-COMPOSE-NO-RESOURCE-LIMITS (scanner category INFRASTRUCTURE; module infra)

**Description**

No deploy.resources.limits, mem\_limit or cpus is set.

**Classification and identifiers**

- **CWE:** [CWE-770](<https://cwe.mitre.org/data/definitions/770.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-770 (Missing Resource Limits)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** No resource limit is defined at infra/docker-compose.yml:10, so one workload could exhaust shared capacity.
- **Potential attack type:** Denial of Service
- **Prerequisites:** A workload must misbehave or be driven to consume resources
- **Impact on confidentiality / integrity / availability:** Confidentiality: NONE; Integrity: NONE; Availability: LOW
  - Note: Basis: typical impact of Missing Resource Limits; not measured for this target
- **Potential impact:** Degraded availability of co-located workloads
- **Business impact:** On its own this is informational; in combination with other flaws it could contribute to reduced service availability (rating basis: typical impact of Missing Resource Limits; not measured for this target).
- **Impact stated by the scanner:** A runaway or attacked service can starve other workloads.

**Technical evidence**

1. **CONFIG**: Service 'db': has no resource limits (at infra/docker-compose.yml:10)

```text
db:
```

| Data field | Value |
| --- | --- |
| service | db |

**Remediation**

Set memory and CPU limits so one container cannot exhaust the host.

**Risk**

- **Risk score:** 5.1 of 100 (custom prioritisation score; original severity INFO)
- **Priority:** P4
- **Rationale:**
  - Base 5/100 from scanner severity INFO (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://docs.docker.com/reference/compose-file/services/](<https://docs.docker.com/reference/compose-file/services/>)
- [https://cheatsheetseries.owasp.org/cheatsheets/Docker\_Security\_Cheat\_Sheet.html](<https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-COMPOSE-NO-RESOURCE-LIMITS |

### SEC-00130 · Image defines no HEALTHCHECK

**Severity: INFO** · **Class: Informational observation** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00130
- **Title:** Image defines no HEALTHCHECK
- **Severity:** INFO
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Informational observation
- **Vulnerability category:** Infrastructure Misconfiguration
- **Affected asset:** infra/Dockerfile
- **Affected component:** Infrastructure
- **Location:** infra/Dockerfile:1
- **Rule:** INFRA-DOCKER-NO-HEALTHCHECK (scanner category INFRASTRUCTURE; module infra)

**Description**

The final stage has no HEALTHCHECK, so Docker cannot tell a hung container from a healthy one (orchestrators with their own probes do not need it).

**Classification and identifiers**

- **CWE:** not available
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** no verified mapping
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** category only: the finding carries no CWE
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping
  - MITRE ATT&amp;CK: no verified technique mapping (ATT&amp;CK describes adversary behaviour, not every software weakness)

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** A hung or broken container keeps receiving traffic and is not restarted.
- **Potential attack type:** Abuse of Misconfiguration
- **Prerequisites:** not available
- **Impact on confidentiality / integrity / availability:** Confidentiality: UNKNOWN; Integrity: UNKNOWN; Availability: UNKNOWN
  - Note: Basis: not recorded
- **Potential impact:** A hung or broken container keeps receiving traffic and is not restarted.
- **Business impact:** The impact on confidentiality, integrity and availability could not be determined from the available evidence.
- **Impact stated by the scanner:** A hung or broken container keeps receiving traffic and is not restarted.

**Technical evidence**

1. **CONFIG**: Image defines no HEALTHCHECK (at infra/Dockerfile:1)

```text
FROM python:3.6
```

**Remediation**

Add a HEALTHCHECK or rely on orchestrator liveness/readiness probes.

**Risk**

- **Risk score:** 5.1 of 100 (custom prioritisation score; original severity INFO)
- **Priority:** P4
- **Rationale:**
  - Base 5/100 from scanner severity INFO (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://docs.docker.com/reference/dockerfile/\#healthcheck](<https://docs.docker.com/reference/dockerfile/#healthcheck>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-DOCKER-NO-HEALTHCHECK |

### SEC-00131 · Deployment/shop: service account token is auto-mounted

**Severity: INFO** · **Class: Informational observation** · **Status: Potential**

**Overview**

- **Finding ID:** SEC-00131
- **Title:** Deployment/shop: service account token is auto-mounted
- **Severity:** INFO
- **Confidence:** MEDIUM
- **Status:** Potential
- **Finding class:** Informational observation
- **Vulnerability category:** Execution with Unnecessary Privileges
- **Affected asset:** infra/k8s/deployment.yaml
- **Affected component:** Infrastructure
- **Location:** infra/k8s/deployment.yaml:13
- **Rule:** INFRA-K8S-DEFAULT-SA-TOKEN (scanner category INFRASTRUCTURE; module infra)

**Description**

The pod spec does not set automountServiceAccountToken: false (the ServiceAccount object may still disable it).

**Classification and identifiers**

- **CWE:** [CWE-250](<https://cwe.mitre.org/data/definitions/250.html>)
- **OWASP Top 10:** no verified mapping
- **OWASP API Security Top 10:** no verified mapping
- **MITRE ATT&amp;CK:** [T1611: Escape to Host](<https://attack.mitre.org/techniques/T1611/>)
- **CAPEC:** no verified mapping
- **Related CVE / GHSA / OSV identifiers:** none recorded
- **Mapping basis:** CWE-250 (Execution with Unnecessary Privileges)
- **Not mapped:**
  - OWASP Top 10: no category lists this weakness
  - CAPEC: no verified attack-pattern mapping

**Vulnerability intelligence**

- **CVSS:** not available
- **EPSS:** not available
- **CISA KEV:** not applicable (the finding references no CVE)
- **Public exploit availability:** not available (no vulnerability intelligence is attached to this finding)

**Attack and impact**

- **Attack scenario:** The workload defined at infra/k8s/deployment.yaml:13 runs with more privilege than it needs, so compromising it gives an attacker that privilege.
- **Potential attack type:** Privilege Escalation
- **Prerequisites:** The attacker must first gain code execution inside the workload
- **Impact on confidentiality / integrity / availability:** Confidentiality: HIGH; Integrity: HIGH; Availability: HIGH
  - Note: Basis: typical impact of Execution with Unnecessary Privileges; not measured for this target
- **Potential impact:** Container escape or host compromise following an application compromise
- **Business impact:** On its own this is informational; in combination with other flaws it could contribute to exposure of data the system holds, unauthorized modification of data or behaviour, loss of service availability (rating basis: typical impact of Execution with Unnecessary Privileges; not measured for this target).
- **Impact stated by the scanner:** A compromised container obtains API credentials of its service account.

**Technical evidence**

1. **CONFIG**: Deployment/shop: service account token is auto-mounted (at infra/k8s/deployment.yaml:13)

```text
hostNetwork: true
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

**Remediation**

Set automountServiceAccountToken: false for pods that do not call the API server.

**Risk**

- **Risk score:** 5.1 of 100 (custom prioritisation score; original severity INFO)
- **Priority:** P4
- **Rationale:**
  - Base 5/100 from scanner severity INFO (no CVSS score)
  - \+4 exposure: deployment/configuration weakness (reachability not verified)
  - x0.72 evidence: confidence MEDIUM, status POTENTIAL

**References**

- [https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/](<https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/>)

**Source attribution**

| Source | Contributed | Reference |
| --- | --- | --- |
| vulnix:infra | detection and evidence | INFRA-K8S-DEFAULT-SA-TOKEN |

## CVE Intelligence

| CVE | Package | CVSS (source) | EPSS | KEV | Public exploits | Fixed versions | Findings |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CVE-2014-1829 | requests (version unknown) | 5.0 (NVD (nvd@nist.gov, CVSS v2.0)) | 0.022 (percentile 83.3%) | No | 0 | 2.3.0 | SEC-00118 |
| CVE-2014-1830 | requests (version unknown) | 5.0 (NVD (nvd@nist.gov, CVSS v2.0)) | 0.020 (percentile 81.8%) | No | 0 | 2.3.0 | SEC-00117 |
| CVE-2015-2296 | requests (version unknown) | 6.8 (NVD (nvd@nist.gov, CVSS v2.0)) | 0.032 (percentile 88.7%) | No | 0 | 2.6.0, 3bd8afbff29e50b38f889b2f688785a669b9aafc | SEC-00106 |
| CVE-2018-1000656 | flask@0.12.2 | 7.5 (NVD (nvd@nist.gov, CVSS v3.0)) | 0.039 (percentile 90.9%) | No | 0 | 0.12.3 | SEC-00051 |
| CVE-2018-18074 | requests (version unknown) | 7.5 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.069 (percentile 94.9%) | No | 0 | 2.20.0, c45d7c49ea75133e52ab22a8e9e13173938e36ff | SEC-00095 |
| CVE-2019-1010083 | flask@0.12.2 | 7.5 (NVD (nvd@nist.gov, CVSS v3.0)) | 0.018 (percentile 79.5%) | No | 0 | 1.0 | SEC-00060 |
| CVE-2020-14343 | pyyaml@5.3 | 9.8 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.062 (percentile 94.3%) | No | 0 | 5.4 | SEC-00021 |
| CVE-2020-1747 | pyyaml@5.3 | 9.8 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.047 (percentile 92.6%) | No | 0 | 5.3.1 | SEC-00022 |
| CVE-2020-28500 | lodash@4.17.15 | 5.3 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.074 (percentile 95.2%) | No | 0 | 4.17.21 | SEC-00044 |
| CVE-2020-7598 | minimist@0.0.8 | 5.6 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.019 (percentile 80.7%) | No | 0 | 0.2.1, 1.2.3 | SEC-00043 |
| CVE-2020-8203 | lodash@4.17.15 | 7.4 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.052 (percentile 93.3%) | No | 0 | 4.17.19 | SEC-00019 |
| CVE-2021-23337 | lodash@4.17.15 | 7.2 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.206 (percentile 98.1%) | No | 0 | 4.17.21 | SEC-00009 |
| CVE-2021-31542 | django@3.2.0 | 7.5 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.047 (percentile 92.6%) | No | 0 | 2.2.21, 3.1.9, 3.2.1 | SEC-00050 |
| CVE-2021-32052 | django@3.2.0 | 6.1 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.027 (percentile 86.8%) | No | 0 | 2.2.22, 3.1.10, 3.2.2 | SEC-00078 |
| CVE-2021-33203 | django@3.2.0 | 4.9 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.025 (percentile 85.4%) | No | 0 | 2.2.24, 3.1.12, 3.2.4 | SEC-00093 |
| CVE-2021-33571 | django@3.2.0 | 7.5 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.053 (percentile 93.3%) | No | 0 | 2.2.24, 3.1.12, 3.2.4 | SEC-00049 |
| CVE-2021-35042 | django@3.2.0 | 9.8 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.444 (percentile 99.1%) | No | 0 | 3.1.13, 3.2.5 | SEC-00007 |
| CVE-2021-43803 | next@12.0.0 | 7.5 (NVD (security-advisories@github.com, CVSS v3.1)) | 0.473 (percentile 99.1%) | No | 0 | 11.1.3, 12.0.5 | SEC-00004 |
| CVE-2021-44420 | django@3.2.0 | 7.3 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.021 (percentile 82.3%) | No | 0 | 2.2.25, 3.1.14, 3.2.10 | SEC-00073 |
| CVE-2021-44906 | minimist@0.0.8 | 9.8 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.046 (percentile 92.4%) | No | 0 | 0.2.4, 1.2.6 | SEC-00002 |
| CVE-2021-45115 | django@3.2.0 | 7.5 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.022 (percentile 83.1%) | No | 0 | 2.2.26, 3.2.11, 4.0.1 | SEC-00056 |
| CVE-2021-45116 | django@3.2.0 | 7.5 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.020 (percentile 81.2%) | No | 0 | 2.2.26, 3.2.11, 4.0.1 | SEC-00057 |
| CVE-2021-45452 | django@3.2.0 | 5.3 (OSV advisory GHSA-jrh2-hc4r-7jwx) | 0.026 (percentile 86.0%) | No | 0 | 2.2.26, 3.2.11, 4.0.1 | SEC-00082 |
| CVE-2022-21721 | next@12.0.0 | 5.9 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.021 (percentile 82.0%) | No | 0 | 12.0.9 | SEC-00038 |
| CVE-2022-22818 | django@3.2.0 | 6.1 (OSV advisory GHSA-95rw-fx8r-36v6) | 0.028 (percentile 87.0%) | No | 0 | 2.2.27, 3.2.12, 4.0.2 | SEC-00077 |
| CVE-2022-23646 | next@12.0.0 | 5.9 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.018 (percentile 78.8%) | No | 0 | 12.1.0 | SEC-00039 |
| CVE-2022-23833 | django@3.2.0 | 7.5 (OSV advisory GHSA-6cw3-g6wv-c2xv) | 0.029 (percentile 87.6%) | No | 0 | 2.2.27, 3.2.12, 4.0.2 | SEC-00055 |
| CVE-2022-28346 | django@3.2.0 | 9.8 (OSV advisory GHSA-2gwj-7jmv-h26r) | 0.148 (percentile 97.3%) | No | 0 | 2.2.28, 3.2.13, 4.0.4 | SEC-00020 |
| CVE-2022-28347 | django@3.2.0 | 9.8 (OSV advisory GHSA-w24h-v9qh-8gxj) | 0.026 (percentile 86.1%) | No | 0 | 2.2.28, 3.2.13, 4.0.4 | SEC-00023 |
| CVE-2022-34265 | django@3.2.0 | 9.8 (OSV advisory GHSA-p64x-8rxx-wf6q) | 0.213 (percentile 98.1%) | No | 0 | 3.2.14, 4.0.6 | SEC-00017 |
| CVE-2022-36359 | django@3.2.0 | 8.8 (OSV advisory GHSA-8x94-hmjh-97hq) | 0.008 (percentile 52.8%) | No | 0 | 3.2.15, 4.0.7 | SEC-00035 |
| CVE-2022-41323 | django@3.2.0 | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | 0.035 (percentile 89.8%) | No | 0 | 3.2.16, 4.0.8, 4.1.2 | SEC-00053 |
| CVE-2023-23969 | django@3.2.0 | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | 0.015 (percentile 74.8%) | No | 0 | 3.2.17, 4.0.9, 4.1.6 | SEC-00061 |
| CVE-2023-24580 | django@3.2.0 | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | 0.031 (percentile 88.5%) | No | 0 | 3.2.18, 4.0.10, 4.1.7 | SEC-00054 |
| CVE-2023-30861 | flask@0.12.2 | 7.5 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.013 (percentile 70.7%) | No | 0 | 2.2.5, 2.3.2 | SEC-00063 |
| CVE-2023-31047 | django@3.2.0 | 9.8 (CISA-ADP (via CVE.org), CVSS v3.1) | 0.015 (percentile 74.1%) | No | 0 | 3.2.19, 4.1.9, 4.2.1 | SEC-00025 |
| CVE-2023-32681 | requests (version unknown) | 6.1 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.026 (percentile 85.9%) | No | 0 | 2.31.0, 74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5 | SEC-00108 |
| CVE-2023-36053 | django@3.2.0 | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | 0.033 (percentile 89.4%) | No | 0 | 3.2.20, 4.1.10, 4.2.3 | SEC-00052 |
| CVE-2023-41164 | django@3.2.0 | 5.3 (OSV advisory GHSA-7h4p-27mh-hmrw) | 0.016 (percentile 76.0%) | No | 0 | 3.2.21, 4.1.11, 4.2.5 | SEC-00084 |
| CVE-2023-43665 | django@3.2.0 | 5.9 (OSV advisory GHSA-h8gc-pgj2-vjm3) | 0.015 (percentile 75.0%) | No | 0 | 3.2.22, 4.1.12, 4.2.6 | SEC-00080 |
| CVE-2023-46298 | next@12.0.0 | not available | 0.018 (percentile 78.7%) | No | 0 | 13.4.20-canary.13 | SEC-00105 |
| CVE-2023-46695 | django@3.2.0 | 7.5 (OSV advisory GHSA-qmf9-6jqf-j8fq) | 0.019 (percentile 80.0%) | No | 0 | 3.2.23, 4.1.13, 4.2.7 | SEC-00058 |
| CVE-2024-24680 | django@3.2.0 | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | 0.020 (percentile 81.5%) | No | 0 | 3.2.24, 4.2.10, 5.0.2 | SEC-00059 |
| CVE-2024-27351 | django@3.2.0 | 5.3 (CISA-ADP (via CVE.org), CVSS v3.1) | 0.024 (percentile 84.5%) | No | 0 | 3.2.25, 4.2.11, 5.0.3 | SEC-00083 |
| CVE-2024-35195 | requests (version unknown) | 5.6 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.004 (percentile 23.8%) | No | 0 | 2.32.0 | SEC-00109 |
| CVE-2024-45231 | django@3.2.0 | 5.3 (CISA-ADP (via CVE.org), CVSS v3.1) | 0.011 (percentile 65.1%) | No | 0 | 4.2.16, 5.0.9, 5.1.1 | SEC-00085 |
| CVE-2024-47081 | requests (version unknown) | 5.3 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.013 (percentile 70.8%) | No | 0 | 2.32.4 | SEC-00116 |
| CVE-2024-47831 | next@12.0.0 | 5.9 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.011 (percentile 65.4%) | No | 0 | 14.2.7 | SEC-00040 |
| CVE-2024-51479 | next@12.0.0 | 7.5 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.042 (percentile 91.7%) | No | 0 | 14.2.15 | SEC-00018 |
| CVE-2025-13465 | lodash@4.17.15 | 6.9 (NVD (ce714d77-add3-4f53-aff5-83d477b104bb, CVSS v4.0)) | 0.035 (percentile 89.8%) | No | 0 | 4.17.23 | SEC-00024 |
| CVE-2025-29927 | next@12.0.0 | 9.1 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.753 (percentile 99.7%) | No | 1 | 12.3.5, 13.5.9, 14.2.25, 15.2.3 | SEC-00001 |
| CVE-2025-32421 | next@12.0.0 | 3.7 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.004 (percentile 25.4%) | No | 0 | 14.2.24, 15.1.6 | SEC-00092 |
| CVE-2025-48432 | django@3.2.0 | 4.0 (mitre (via CVE.org), CVSS v3.1) | 0.011 (percentile 65.3%) | No | 0 | 4.2.22, 5.1.10, 5.2.2 | SEC-00096 |
| CVE-2025-55173 | next@12.0.0 | 4.3 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.008 (percentile 52.3%) | No | 0 | 14.2.31, 15.4.5 | SEC-00079 |
| CVE-2025-57752 | next@12.0.0 | 6.2 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.003 (percentile 19.0%) | No | 0 | 14.2.31, 15.4.5 | SEC-00037 |
| CVE-2025-57822 | next@12.0.0 | 6.5 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.024 (percentile 84.5%) | No | 0 | 14.2.32, 15.4.7 | SEC-00027 |
| CVE-2025-57833 | django@3.2.0 | 7.1 (mitre (via CVE.org), CVSS v3.1) | 0.008 (percentile 55.0%) | No | 0 | 4.2.24, 5.1.12, 5.2.6 | SEC-00074 |
| CVE-2025-59471 | next@12.0.0 | 5.9 (hackerone (via CVE.org), CVSS v3.1) | 0.006 (percentile 41.4%) | No | 0 | 15.5.10, 16.1.5 | SEC-00042 |
| CVE-2025-64458 | django@3.2.0 | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | 0.011 (percentile 66.0%) | No | 0 | 4.2.26, 5.1.14, 5.2.8 | SEC-00062 |
| CVE-2025-64459 | django@3.2.0 | 9.1 (CISA-ADP (via CVE.org), CVSS v3.1) | 0.195 (percentile 97.9%) | No | 1 | 4.2.26, 5.1.14, 5.2.8 | SEC-00010 |
| CVE-2026-119348 | next@12.0.0 | 6.3 (GitHub\_M (via CVE.org), CVSS v4.0) | 0.005 (percentile 34.8%) | No | 0 | 15.5.29, 16.4.5 | SEC-00034 |
| CVE-2026-15307 | django@3.2.0 | 8.7 (DSF (via CVE.org), CVSS v4.0) | 0.012 (percentile 67.2%) | No | 0 | 5.2.17, 6.0.8 | SEC-00036 |
| CVE-2026-15830 | django@3.2.0 | 6.9 (DSF (via CVE.org), CVSS v4.0) | 0.011 (percentile 65.7%) | No | 0 | 5.2.17, 6.0.8, 6.1.1 | SEC-00075 |
| CVE-2026-25645 | requests (version unknown) | 5.5 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.002 (percentile 7.6%) | No | 0 | 2.33.0 | SEC-00110 |
| CVE-2026-27205 | flask@0.12.2 | 2.3 (GitHub\_M (via CVE.org), CVSS v4.0) | 0.005 (percentile 37.3%) | No | 0 | 3.1.3 | SEC-00124 |
| CVE-2026-27980 | next@12.0.0 | 6.9 (GitHub\_M (via CVE.org), CVSS v4.0) | 0.010 (percentile 61.2%) | No | 0 | 15.5.14, 16.1.7 | SEC-00026 |
| CVE-2026-29057 | next@12.0.0 | 6.3 (GitHub\_M (via CVE.org), CVSS v4.0) | 0.006 (percentile 43.8%) | No | 0 | 15.5.13, 16.1.7 | SEC-00028 |
| CVE-2026-44577 | next@12.0.0 | 5.9 (GitHub\_M (via CVE.org), CVSS v3.1) | 0.009 (percentile 59.6%) | No | 0 | 15.5.16, 16.2.5 | SEC-00041 |
| CVE-2026-4800 | lodash@4.17.15 | 9.8 (NVD (nvd@nist.gov, CVSS v3.1)) | 0.031 (percentile 88.4%) | No | 0 | 4.18.0 | SEC-00003 |
| CVE-2026-48587 | django@3.2.0 | 2.3 (DSF (via CVE.org), CVSS v4.0) | 0.004 (percentile 28.8%) | No | 0 | 5.2.15, 6.0.6 | SEC-00122 |
| CVE-2026-48588 | django@3.2.0 | 2.3 (DSF (via CVE.org), CVSS v4.0) | 0.004 (percentile 28.8%) | No | 0 | 5.2.16, 6.0.7 | SEC-00120 |
| CVE-2026-53877 | django@3.2.0 | 6.3 (DSF (via CVE.org), CVSS v4.0) | 0.005 (percentile 38.0%) | No | 0 | 5.2.16, 6.0.7 | SEC-00076 |
| CVE-2026-53878 | django@3.2.0 | 5.3 (DSF (via CVE.org), CVSS v4.0) | 0.003 (percentile 18.2%) | No | 0 | 5.2.16, 6.0.7 | SEC-00091 |
| CVE-2026-64645 | next@12.0.0 | 8.3 (GitHub\_M (via CVE.org), CVSS v4.0) | 0.005 (percentile 31.6%) | No | 0 | 15.5.21, 16.2.11 | SEC-00008 |
| CVE-2026-6873 | django@3.2.0 | 2.3 (DSF (via CVE.org), CVSS v4.0) | 0.003 (percentile 13.2%) | No | 0 | 5.2.15, 6.0.6 | SEC-00123 |
| CVE-2026-8404 | django@3.2.0 | 2.3 (DSF (via CVE.org), CVSS v4.0) | 0.004 (percentile 28.8%) | No | 0 | 5.2.15, 6.0.6 | SEC-00121 |

## Exploit Availability

Exploit availability does not prove that the target is exploitable: it only means public exploit code exists for the referenced CVE. Vulnix never downloads, runs or executes exploit code.

| CVE | EDB id | Title | Type | Platform | Verified | URL |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2025-29927 | 52124 | Next.js Middleware 15.2.2 - Authorization Bypass | webapps | multiple | No | https://www.exploit-db.com/exploits/52124 |
| CVE-2025-64459 | 52456 | Django 5.1.13 - '\_connector' SQL Injection (SQLi) | webapps | multiple | No | https://www.exploit-db.com/exploits/52456 |

## Risk Prioritization

The custom risk score orders remediation work. It never replaces the original severity, shown alongside.

| Finding | Title | Priority | Risk score | Original severity | CVSS (source) | Rationale |
| --- | --- | --- | --- | --- | --- | --- |
| SEC-00001 | next 12.0.0: Authorization Bypass in Next.js Middleware (CVE-2025-29927) | P2 | 79.2 | CRITICAL | 9.1 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 91/100 from CVSS 9.1 (GitHub\_M (via CVE.org), CVSS v3.1); +22.6 exploitation: EPSS 0.753 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00002 | minimist 0.0.8: Prototype Pollution in minimist (CVE-2021-44906) | P2 | 62.2 | CRITICAL | 9.8 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 98/100 from CVSS 9.8 (NVD (nvd@nist.gov, CVSS v3.1)); +1.4 exploitation: EPSS 0.046 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00003 | lodash 4.17.15: lodash vulnerable to Code Injection via \`\_.template\` imports key names (CVE-2026-4800) | P2 | 61.7 | CRITICAL | 9.8 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 98/100 from CVSS 9.8 (NVD (nvd@nist.gov, CVSS v3.1)); +0.9 exploitation: EPSS 0.031 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00004 | next 12.0.0: Unexpected server crash in Next.js. (CVE-2021-43803) | P2 | 61.2 | HIGH | 7.5 (NVD (security-advisories@github.com, CVSS v3.1)) | Base 75/100 from CVSS 7.5 (NVD (security-advisories@github.com, CVSS v3.1)); +14.2 exploitation: EPSS 0.473 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00005 | next 12.0.0: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used (GHSA-2464-fhr4-w9xw) | P3 | 59.0 | CRITICAL | not available | Base 95/100 from scanner severity CRITICAL (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00006 | next 12.0.0: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when AVIF files are used (GHSA-2xp9-vwfh-vxw4) | P3 | 59.0 | CRITICAL | not available | Base 95/100 from scanner severity CRITICAL (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00007 | django 3.2.0: SQL Injection in Django (CVE-2021-35042) | P3 | 53.5 | CRITICAL | 9.8 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 98/100 from CVSS 9.8 (NVD (nvd@nist.gov, CVSS v3.1)); +13.3 exploitation: EPSS 0.444 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00008 | next 12.0.0: Next.js: Server-Side Request Forgery in rewrites via attacker-controlled destination hostname (CVE-2026-64645) | P3 | 51.9 | HIGH | 8.3 (GitHub\_M (via CVE.org), CVSS v4.0) | Base 83/100 from CVSS 8.3 (GitHub\_M (via CVE.org), CVSS v4.0); +0.1 exploitation: EPSS 0.005 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:L/SI:L/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00009 | lodash 4.17.15: Command Injection in lodash (CVE-2021-23337) | P3 | 51.4 | HIGH | 7.2 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 72/100 from CVSS 7.2 (NVD (nvd@nist.gov, CVSS v3.1)); +6.2 exploitation: EPSS 0.206 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00010 | django 3.2.0: Django vulnerable to SQL injection via \_connector keyword argument in QuerySet and Q objects. (CVE-2025-64459) | P3 | 49.6 | CRITICAL | 9.1 (CISA-ADP (via CVE.org), CVSS v3.1) | Base 91/100 from CVSS 9.1 (CISA-ADP (via CVE.org), CVSS v3.1); +12 exploitation: public exploit metadata exists in Exploit-DB (availability of an exploit does not prove this target is exploitable); Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00011 | Service 'web': mounts the container runtime socket | P3 | 49.0 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00012 | Service 'web': runs privileged | P3 | 49.0 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00013 | Deployment/shop: container 'web' is privileged | P3 | 49.0 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00014 | aws\_db\_instance.main: database is publicly accessible | P3 | 49.0 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00015 | aws\_security\_group.web: ingress from the internet to SSH port 22 | P3 | 49.0 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00016 | Off-by-slash alias allows path traversal out of the aliased directory | P3 | 49.0 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00017 | django 3.2.0: Django \`Trunc()\` and \`Extract()\` database functions vulnerable to SQL Injection (CVE-2022-34265) | P3 | 48.6 | CRITICAL | 9.8 (OSV advisory GHSA-p64x-8rxx-wf6q) | Base 98/100 from CVSS 9.8 (OSV advisory GHSA-p64x-8rxx-wf6q); +6.4 exploitation: EPSS 0.213 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00018 | next 12.0.0: Next.js authorization bypass vulnerability (CVE-2024-51479) | P3 | 48.2 | HIGH | 7.5 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 75/100 from CVSS 7.5 (GitHub\_M (via CVE.org), CVSS v3.1); +1.2 exploitation: EPSS 0.042 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00019 | lodash 4.17.15: Prototype Pollution in lodash (CVE-2020-8203) | P3 | 48.0 | HIGH | 7.4 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 74/100 from CVSS 7.4 (NVD (nvd@nist.gov, CVSS v3.1)); +1.6 exploitation: EPSS 0.052 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00020 | django 3.2.0: SQL Injection in Django (CVE-2022-28346) | P3 | 47.1 | CRITICAL | 9.8 (OSV advisory GHSA-2gwj-7jmv-h26r) | Base 98/100 from CVSS 9.8 (OSV advisory GHSA-2gwj-7jmv-h26r); +4.4 exploitation: EPSS 0.148 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00021 | pyyaml 5.3: Improper Input Validation in PyYAML (CVE-2020-14343) | P3 | 45.3 | CRITICAL | 9.8 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 98/100 from CVSS 9.8 (NVD (nvd@nist.gov, CVSS v3.1)); +1.9 exploitation: EPSS 0.062 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00022 | pyyaml 5.3: Improper Input Validation in PyYAML (CVE-2020-1747) | P3 | 44.9 | CRITICAL | 9.8 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 98/100 from CVSS 9.8 (NVD (nvd@nist.gov, CVSS v3.1)); +1.4 exploitation: EPSS 0.047 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00023 | django 3.2.0: SQL Injection in Django (CVE-2022-28347) | P3 | 44.5 | CRITICAL | 9.8 (OSV advisory GHSA-w24h-v9qh-8gxj) | Base 98/100 from CVSS 9.8 (OSV advisory GHSA-w24h-v9qh-8gxj); +0.8 exploitation: EPSS 0.026 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00024 | lodash 4.17.15: Lodash has Prototype Pollution Vulnerability in \`\_.unset\`, \`\_.omit\`, and \`\_.pullAt\` functions (CVE-2025-13465) | P3 | 44.4 | MEDIUM | 6.9 (NVD (ce714d77-add3-4f53-aff5-83d477b104bb, CVSS v4.0)) | Base 69/100 from CVSS 6.9 (NVD (ce714d77-add3-4f53-aff5-83d477b104bb, CVSS v4.0)); +1.0 exploitation: EPSS 0.035 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:L/SC:H/SI:H/SA:H/E:P/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00025 | django 3.2.0: Django bypasses validation when using one form field to upload multiple files (CVE-2023-31047) | P3 | 44.2 | CRITICAL | 9.8 (CISA-ADP (via CVE.org), CVSS v3.1) | Base 98/100 from CVSS 9.8 (CISA-ADP (via CVE.org), CVSS v3.1); +0.4 exploitation: EPSS 0.015 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00026 | next 12.0.0: Next.js: Unbounded next/image disk cache growth can exhaust storage (CVE-2026-27980) | P3 | 43.7 | MEDIUM | 6.9 (GitHub\_M (via CVE.org), CVSS v4.0) | Base 69/100 from CVSS 6.9 (GitHub\_M (via CVE.org), CVSS v4.0); +0.3 exploitation: EPSS 0.010 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00027 | next 12.0.0: Next.js Improper Middleware Redirect Handling Leads to SSRF (CVE-2025-57822) | P3 | 41.7 | MEDIUM | 6.5 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 65/100 from CVSS 6.5 (GitHub\_M (via CVE.org), CVSS v3.1); +0.7 exploitation: EPSS 0.024 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00028 | next 12.0.0: Next.js: HTTP request smuggling in rewrites (CVE-2026-29057) | P3 | 40.0 | MEDIUM | 6.3 (GitHub\_M (via CVE.org), CVSS v4.0) | Base 63/100 from CVSS 6.3 (GitHub\_M (via CVE.org), CVSS v4.0); +0.2 exploitation: EPSS 0.006 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00029 | Operating system command built from dynamic data | P3 | 39.9 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.85 evidence: confidence HIGH, status POTENTIAL |
| SEC-00030 | Unsafe deserialization API | P3 | 39.9 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.85 evidence: confidence HIGH, status POTENTIAL |
| SEC-00031 | Unsafe deserialization API | P3 | 39.9 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.85 evidence: confidence HIGH, status POTENTIAL |
| SEC-00032 | SQL statement built from dynamic data | P3 | 39.9 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.85 evidence: confidence HIGH, status POTENTIAL |
| SEC-00033 | Database or broker URL with embedded password | P3 | 39.9 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.85 evidence: confidence HIGH, status POTENTIAL |
| SEC-00034 | next 12.0.0: Next.js: Cross-client response injection and disclosure in self-hosted Next.js applications forwarding fetched responses (CVE-2026-119348) | P3 | 39.9 | MEDIUM | 6.3 (GitHub\_M (via CVE.org), CVSS v4.0) | Base 63/100 from CVSS 6.3 (GitHub\_M (via CVE.org), CVSS v4.0); +0.1 exploitation: EPSS 0.005 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00035 | django 3.2.0: Django vulnerable to Reflected File Download attack (CVE-2022-36359) | P3 | 39.8 | HIGH | 8.8 (OSV advisory GHSA-8x94-hmjh-97hq) | Base 88/100 from CVSS 8.8 (OSV advisory GHSA-8x94-hmjh-97hq); +0.2 exploitation: EPSS 0.008 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00036 | django 3.2.0: Django GeoDjango spatial lookups allow file writes and outbound requests through GDAL raster parsing (CVE-2026-15307) | P3 | 39.4 | HIGH | 8.7 (DSF (via CVE.org), CVSS v4.0) | Base 87/100 from CVSS 8.7 (DSF (via CVE.org), CVSS v4.0); +0.4 exploitation: EPSS 0.012 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00037 | next 12.0.0: Next.js Affected by Cache Key Confusion for Image Optimization API Routes (CVE-2025-57752) | P3 | 39.3 | MEDIUM | 6.2 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 62/100 from CVSS 6.2 (GitHub\_M (via CVE.org), CVSS v3.1); +0.1 exploitation: EPSS 0.003 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00038 | next 12.0.0: Denial of Service Vulnerability in next.js (CVE-2022-21721) | P3 | 38.0 | MEDIUM | 5.9 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 59/100 from CVSS 5.9 (GitHub\_M (via CVE.org), CVSS v3.1); +0.6 exploitation: EPSS 0.021 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00039 | next 12.0.0: Improper CSP in Image Optimization API for Next.js versions between 10.0.0 and 12.1.0 (CVE-2022-23646) | P3 | 37.9 | MEDIUM | 5.9 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 59/100 from CVSS 5.9 (GitHub\_M (via CVE.org), CVSS v3.1); +0.5 exploitation: EPSS 0.018 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00040 | next 12.0.0: Denial of Service condition in Next.js image optimization (CVE-2024-47831) | P3 | 37.7 | MEDIUM | 5.9 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 59/100 from CVSS 5.9 (GitHub\_M (via CVE.org), CVSS v3.1); +0.3 exploitation: EPSS 0.011 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00041 | next 12.0.0: Next.js has a Denial of Service in the Image Optimization API (CVE-2026-44577) | P3 | 37.7 | MEDIUM | 5.9 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 59/100 from CVSS 5.9 (GitHub\_M (via CVE.org), CVSS v3.1); +0.3 exploitation: EPSS 0.009 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00042 | next 12.0.0: Next.js self-hosted applications vulnerable to DoS via Image Optimizer remotePatterns configuration (CVE-2025-59471) | P3 | 37.6 | MEDIUM | 5.9 (hackerone (via CVE.org), CVSS v3.1) | Base 59/100 from CVSS 5.9 (hackerone (via CVE.org), CVSS v3.1); +0.2 exploitation: EPSS 0.006 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00043 | minimist 0.0.8: Prototype Pollution in minimist (CVE-2020-7598) | P3 | 36.2 | MEDIUM | 5.6 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 56/100 from CVSS 5.6 (NVD (nvd@nist.gov, CVSS v3.1)); +0.6 exploitation: EPSS 0.019 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00044 | lodash 4.17.15: Regular Expression Denial of Service (ReDoS) in lodash (CVE-2020-28500) | P3 | 36.0 | MEDIUM | 5.3 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 53/100 from CVSS 5.3 (NVD (nvd@nist.gov, CVSS v3.1)); +2.2 exploitation: EPSS 0.074 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00045 | Service 'web': secret-like variable DB\_PASSWORD has a literal value | P3 | 35.4 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00046 | Secret-like ENV 'API\_SECRET' has a literal value | P3 | 35.4 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00047 | Deployment/shop: container 'web' sets secret-like variable JWT\_SECRET to a literal | P3 | 35.4 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00048 | resource aws\_db\_instance.main: attribute 'password' holds a literal secret-like value | P3 | 35.4 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00049 | django 3.2.0: Django Access Control Bypass possibly leading to SSRF, RFI, and LFI attacks (CVE-2021-33571) | P3 | 35.1 | HIGH | 7.5 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.1)); +1.6 exploitation: EPSS 0.053 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00050 | django 3.2.0: Path Traversal in Django (CVE-2021-31542) | P3 | 35.0 | HIGH | 7.5 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.1)); +1.4 exploitation: EPSS 0.047 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00051 | flask 0.12.2: Flask is vulnerable to Denial of Service via incorrect encoding of JSON data (CVE-2018-1000656) | P4 | 34.8 | HIGH | 7.5 (NVD (nvd@nist.gov, CVSS v3.0)) | Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.0)); +1.2 exploitation: EPSS 0.039 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00052 | django 3.2.0: Django has regular expression denial of service vulnerability in EmailValidator/URLValidator (CVE-2023-36053) | P4 | 34.7 | HIGH | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1); +1.0 exploitation: EPSS 0.033 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00053 | django 3.2.0: Django denial-of-service vulnerability in internationalized URLs (CVE-2022-41323) | P4 | 34.7 | HIGH | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1); +1.0 exploitation: EPSS 0.035 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00054 | django 3.2.0: Resource exhaustion in Django (CVE-2023-24580) | P4 | 34.6 | HIGH | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1); +0.9 exploitation: EPSS 0.031 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00055 | django 3.2.0: Infinite Loop in Django (CVE-2022-23833) | P4 | 34.6 | HIGH | 7.5 (OSV advisory GHSA-6cw3-g6wv-c2xv) | Base 75/100 from CVSS 7.5 (OSV advisory GHSA-6cw3-g6wv-c2xv); +0.9 exploitation: EPSS 0.029 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00056 | django 3.2.0: Denial-of-service in Django (CVE-2021-45115) | P4 | 34.4 | HIGH | 7.5 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.1)); +0.7 exploitation: EPSS 0.022 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00057 | django 3.2.0: Information disclosure in Django (CVE-2021-45116) | P4 | 34.4 | HIGH | 7.5 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.1)); +0.6 exploitation: EPSS 0.020 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00058 | django 3.2.0: Django potential denial of service vulnerability in UsernameField on Windows (CVE-2023-46695) | P4 | 34.4 | HIGH | 7.5 (OSV advisory GHSA-qmf9-6jqf-j8fq) | Base 75/100 from CVSS 7.5 (OSV advisory GHSA-qmf9-6jqf-j8fq); +0.6 exploitation: EPSS 0.019 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00059 | django 3.2.0: Django denial-of-service attack in the intcomma template filter (CVE-2024-24680) | P4 | 34.4 | HIGH | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1); +0.6 exploitation: EPSS 0.020 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00060 | flask 0.12.2: Pallets Project Flask is vulnerable to Denial of Service via Unexpected memory usage (CVE-2019-1010083) | P4 | 34.4 | HIGH | 7.5 (NVD (nvd@nist.gov, CVSS v3.0)) | Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.0)); +0.5 exploitation: EPSS 0.018 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00061 | django 3.2.0: Django contains Uncontrolled Resource Consumption via cached header (CVE-2023-23969) | P4 | 34.3 | HIGH | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1); +0.5 exploitation: EPSS 0.015 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00062 | django 3.2.0: Django has a denial-of-service vulnerability in HttpResponseRedirect and HttpResponsePermanentRedirect on Windows (CVE-2025-64458) | P4 | 34.2 | HIGH | 7.5 (CISA-ADP (via CVE.org), CVSS v3.1) | Base 75/100 from CVSS 7.5 (CISA-ADP (via CVE.org), CVSS v3.1); +0.3 exploitation: EPSS 0.011 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00063 | flask 0.12.2: Flask vulnerable to possible disclosure of permanent session cookie due to missing Vary: Cookie header (CVE-2023-30861) | P4 | 34.2 | HIGH | 7.5 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 75/100 from CVSS 7.5 (GitHub\_M (via CVE.org), CVSS v3.1); +0.4 exploitation: EPSS 0.013 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00064 | Hardcoded credential | P4 | 34.0 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00065 | File path derived from request data | P4 | 34.0 | HIGH | not available | Base 75/100 from scanner severity HIGH (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00066 | Service 'web': shares the host network namespace | P4 | 34.0 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00067 | Service 'db': publishes PostgreSQL port 5432 on all interfaces | P4 | 34.0 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00068 | End-of-life base image python:3.6 | P4 | 34.0 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00069 | Deployment/shop: shares the host network namespace | P4 | 34.0 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00070 | Directory listing is enabled (autoindex on) | P4 | 34.0 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00071 | NGINX worker processes run as root | P4 | 34.0 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00072 | NGINX enables obsolete TLS protocols: TLSv1, TLSv1.1 | P4 | 34.0 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00073 | django 3.2.0: Potential bypass of an upstream access control based on URL paths in Django (CVE-2021-44420) | P4 | 33.5 | HIGH | 7.3 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 73/100 from CVSS 7.3 (NVD (nvd@nist.gov, CVSS v3.1)); +0.6 exploitation: EPSS 0.021 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00074 | django 3.2.0: Django is subject to SQL injection through its column aliases (CVE-2025-57833) | P4 | 32.4 | HIGH | 7.1 (mitre (via CVE.org), CVSS v3.1) | Base 71/100 from CVSS 7.1 (mitre (via CVE.org), CVSS v3.1); +0.3 exploitation: EPSS 0.008 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:L/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00075 | django 3.2.0: Django GeoDjango vulnerable to denial of service through deeply nested geometry collections (CVE-2026-15830) | P4 | 31.6 | MEDIUM | 6.9 (DSF (via CVE.org), CVSS v4.0) | Base 69/100 from CVSS 6.9 (DSF (via CVE.org), CVSS v4.0); +0.3 exploitation: EPSS 0.011 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00076 | django 3.2.0: Django: GDALRaster may over-read heap memory when constructed from bytes (CVE-2026-53877) | P4 | 28.9 | MEDIUM | 6.3 (DSF (via CVE.org), CVSS v4.0) | Base 63/100 from CVSS 6.3 (DSF (via CVE.org), CVSS v4.0); +0.2 exploitation: EPSS 0.005 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:L/SC:N/SI:N/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00077 | django 3.2.0: Cross-site Scripting in Django (CVE-2022-22818) | P4 | 28.5 | MEDIUM | 6.1 (OSV advisory GHSA-95rw-fx8r-36v6) | Base 61/100 from CVSS 6.1 (OSV advisory GHSA-95rw-fx8r-36v6); +0.8 exploitation: EPSS 0.028 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00078 | django 3.2.0: Header injection possible in Django (CVE-2021-32052) | P4 | 28.5 | MEDIUM | 6.1 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 61/100 from CVSS 6.1 (NVD (nvd@nist.gov, CVSS v3.1)); +0.8 exploitation: EPSS 0.027 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00079 | next 12.0.0: Next.js Content Injection Vulnerability for Image Optimization (CVE-2025-55173) | P4 | 28.0 | MEDIUM | 4.3 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 43/100 from CVSS 4.3 (GitHub\_M (via CVE.org), CVSS v3.1); +0.2 exploitation: EPSS 0.008 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00080 | django 3.2.0: Django Denial-of-service in django.utils.text.Truncator (CVE-2023-43665) | P4 | 27.4 | MEDIUM | 5.9 (OSV advisory GHSA-h8gc-pgj2-vjm3) | Base 59/100 from CVSS 5.9 (OSV advisory GHSA-h8gc-pgj2-vjm3); +0.5 exploitation: EPSS 0.015 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00081 | Debug mode or permissive host setting enabled in code | P4 | 27.2 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.85 evidence: confidence HIGH, status POTENTIAL |
| SEC-00082 | django 3.2.0: Directory-traversal in Django (CVE-2021-45452) | P4 | 25.0 | MEDIUM | 5.3 (OSV advisory GHSA-jrh2-hc4r-7jwx) | Base 53/100 from CVSS 5.3 (OSV advisory GHSA-jrh2-hc4r-7jwx); +0.8 exploitation: EPSS 0.026 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00083 | django 3.2.0: Regular expression denial-of-service in Django (CVE-2024-27351) | P4 | 24.9 | MEDIUM | 5.3 (CISA-ADP (via CVE.org), CVSS v3.1) | Base 53/100 from CVSS 5.3 (CISA-ADP (via CVE.org), CVSS v3.1); +0.7 exploitation: EPSS 0.024 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:H); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00084 | django 3.2.0: Django Denial of service vulnerability in django.utils.encoding.uri\_to\_iri (CVE-2023-41164) | P4 | 24.8 | MEDIUM | 5.3 (OSV advisory GHSA-7h4p-27mh-hmrw) | Base 53/100 from CVSS 5.3 (OSV advisory GHSA-7h4p-27mh-hmrw); +0.5 exploitation: EPSS 0.016 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00085 | django 3.2.0: Django allows enumeration of user e-mail addresses (CVE-2024-45231) | P4 | 24.7 | MEDIUM | 5.3 (CISA-ADP (via CVE.org), CVSS v3.1) | Base 53/100 from CVSS 5.3 (CISA-ADP (via CVE.org), CVSS v3.1); +0.3 exploitation: EPSS 0.011 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00086 | Downloaded script piped straight into a shell | P4 | 24.6 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00087 | Final image stage does not set a non-root USER | P4 | 24.6 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00088 | Deployment/shop: container 'web' allows privilege escalation | P4 | 24.6 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00089 | Deployment/shop: container 'web' may run as root | P4 | 24.6 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00090 | aws\_db\_instance.main: storage encryption is not set | P4 | 24.6 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00091 | django 3.2.0: Django: DomainNameValidator permits newline characters that may enable HTTP header injection (CVE-2026-53878) | P4 | 24.5 | MEDIUM | 5.3 (DSF (via CVE.org), CVSS v4.0) | Base 53/100 from CVSS 5.3 (DSF (via CVE.org), CVSS v4.0); +0.1 exploitation: EPSS 0.003 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00092 | next 12.0.0: Next.js Race Condition to Cache Poisoning (CVE-2025-32421) | P4 | 24.3 | LOW | 3.7 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 37/100 from CVSS 3.7 (GitHub\_M (via CVE.org), CVSS v3.1); +0.1 exploitation: EPSS 0.004 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00093 | django 3.2.0: Path Traversal in Django (CVE-2021-33203) | P4 | 23.2 | MEDIUM | 4.9 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 49/100 from CVSS 4.9 (NVD (nvd@nist.gov, CVSS v3.1)); +0.7 exploitation: EPSS 0.025 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00094 | HTML output built from unescaped dynamic data | P4 | 23.1 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00095 | requests (declared &gt;=2.0): Insufficiently Protected Credentials in Requests (CVE-2018-18074) | P4 | 19.1 | HIGH | 7.5 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 75/100 from CVSS 7.5 (NVD (nvd@nist.gov, CVSS v3.1)); +2.1 exploitation: EPSS 0.069 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY |
| SEC-00096 | django 3.2.0: Django Improper Output Neutralization for Logs vulnerability (CVE-2025-48432) | P4 | 19.0 | MEDIUM | 4.0 (mitre (via CVE.org), CVSS v3.1) | Base 40/100 from CVSS 4.0 (mitre (via CVE.org), CVSS v3.1); +0.3 exploitation: EPSS 0.011 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:L/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00097 | Service 'db': image postgres is not pinned to a version | P4 | 19.0 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00098 | COPY copies the whole build context and no .dockerignore exists | P4 | 19.0 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00099 | EXPOSE declares SSH port 22 | P4 | 19.0 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00100 | Deployment/shop: container 'web' image shop is not pinned to a version | P4 | 19.0 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00101 | .env is readable by other users (mode 0664) | P4 | 19.0 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00102 | TLS server does not send Strict-Transport-Security | P4 | 19.0 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00103 | NGINX version disclosure is enabled (server\_tokens) | P4 | 19.0 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00104 | HTML output built from unescaped dynamic data | P4 | 17.7 | MEDIUM | not available | Base 50/100 from scanner severity MEDIUM (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.55 evidence: confidence LOW, status POTENTIAL |
| SEC-00105 | next 12.0.0: Next.js missing cache-control header may lead to CDN caching empty reply (CVE-2023-46298) | P4 | 17.5 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +0.5 exploitation: EPSS 0.018 probability of exploitation in 30 days; +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00106 | requests (declared &gt;=2.0): Python Requests Session Fixation (CVE-2015-2296) | P4 | 17.1 | MEDIUM | 6.8 (NVD (nvd@nist.gov, CVSS v2.0)) | Base 68/100 from CVSS 6.8 (NVD (nvd@nist.gov, CVSS v2.0)); +0.9 exploitation: EPSS 0.032 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (AV:N/AC:M/Au:N/C:P/I:P/A:P); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY |
| SEC-00107 | Dependencies without a pinned version | P4 | 17.0 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00108 | requests (declared &gt;=2.0): Unintended leak of Proxy-Authorization header in requests (CVE-2023-32681) | P4 | 15.4 | MEDIUM | 6.1 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 61/100 from CVSS 6.1 (NVD (nvd@nist.gov, CVSS v3.1)); +0.8 exploitation: EPSS 0.026 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY |
| SEC-00109 | requests (declared &gt;=2.0): Requests \`Session\` object does not verify requests after making first request with verify=False (CVE-2024-35195) | P4 | 13.9 | MEDIUM | 5.6 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 56/100 from CVSS 5.6 (GitHub\_M (via CVE.org), CVSS v3.1); +0.1 exploitation: EPSS 0.004 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY |
| SEC-00110 | requests (declared &gt;=2.0): Requests has Insecure Temp File Reuse in its extract\_zipped\_paths() utility function (CVE-2026-25645) | P4 | 13.7 | MEDIUM | 5.5 (NVD (nvd@nist.gov, CVSS v3.1)) | Base 55/100 from CVSS 5.5 (NVD (nvd@nist.gov, CVSS v3.1)); +0.1 exploitation: EPSS 0.002 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY |
| SEC-00111 | Deployment/shop: container 'web' does not drop all capabilities | P4 | 13.7 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00112 | Deployment/shop: container 'web' has no memory limit | P4 | 13.7 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00113 | Deployment/shop: container 'web' has a writable root filesystem | P4 | 13.7 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00114 | No rule blocks dot-files under the served root | P4 | 13.7 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00115 | NGINX configuration sets no baseline security headers | P4 | 13.7 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00116 | requests (declared &gt;=2.0): Requests vulnerable to .netrc credentials leak via malicious URLs (CVE-2024-47081) | P4 | 13.3 | MEDIUM | 5.3 (GitHub\_M (via CVE.org), CVSS v3.1) | Base 53/100 from CVSS 5.3 (GitHub\_M (via CVE.org), CVSS v3.1); +0.4 exploitation: EPSS 0.013 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY |
| SEC-00117 | requests (declared &gt;=2.0): Exposure of Sensitive Information to an Unauthorized Actor in Requests (CVE-2014-1830) | P4 | 12.7 | MEDIUM | 5.0 (NVD (nvd@nist.gov, CVSS v2.0)) | Base 50/100 from CVSS 5.0 (NVD (nvd@nist.gov, CVSS v2.0)); +0.6 exploitation: EPSS 0.020 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (AV:N/AC:L/Au:N/C:P/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY |
| SEC-00118 | requests (declared &gt;=2.0): Exposure of Sensitive Information to an Unauthorized Actor in Requests (CVE-2014-1829) | P4 | 12.7 | MEDIUM | 5.0 (NVD (nvd@nist.gov, CVSS v2.0)) | Base 50/100 from CVSS 5.0 (NVD (nvd@nist.gov, CVSS v2.0)); +0.7 exploitation: EPSS 0.022 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (AV:N/AC:L/Au:N/C:P/I:N/A:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.39 evidence: confidence LOW, status UNVERIFIED\_ADVISORY |
| SEC-00119 | Environment file with secrets is not ignored by Git | P4 | 12.3 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00120 | django 3.2.0: Django: cache middleware may expose private responses when unrelated request cookies are present (CVE-2026-48588) | P4 | 11.5 | LOW | 2.3 (DSF (via CVE.org), CVSS v4.0) | Base 23/100 from CVSS 2.3 (DSF (via CVE.org), CVSS v4.0); +0.1 exploitation: EPSS 0.004 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00121 | django 3.2.0: Django: UpdateCacheMiddleware may disclose cached responses due to case-sensitive Cache-Control handling (CVE-2026-8404) | P4 | 11.5 | LOW | 2.3 (DSF (via CVE.org), CVSS v4.0) | Base 23/100 from CVSS 2.3 (DSF (via CVE.org), CVSS v4.0); +0.1 exploitation: EPSS 0.004 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00122 | django 3.2.0: Django: has\_vary\_header may expose cached responses when Vary values contain whitespace (CVE-2026-48587) | P4 | 11.5 | LOW | 2.3 (DSF (via CVE.org), CVSS v4.0) | Base 23/100 from CVSS 2.3 (DSF (via CVE.org), CVSS v4.0); +0.1 exploitation: EPSS 0.004 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00123 | django 3.2.0: Django: signed cookies are vulnerable to salt namespace collisions (CVE-2026-6873) | P4 | 11.5 | LOW | 2.3 (DSF (via CVE.org), CVSS v4.0) | Base 23/100 from CVSS 2.3 (DSF (via CVE.org), CVSS v4.0); +0.1 exploitation: EPSS 0.003 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00124 | flask 0.12.2: Flask session does not add \`Vary: Cookie\` header when accessed in some ways (CVE-2026-27205) | P4 | 11.5 | LOW | 2.3 (GitHub\_M (via CVE.org), CVSS v4.0) | Base 23/100 from CVSS 2.3 (GitHub\_M (via CVE.org), CVSS v4.0); +0.2 exploitation: EPSS 0.005 probability of exploitation in 30 days; Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base score (CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N); they are not counted a second time; +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00125 | No authorization check detected in this handler (heuristic) | P4 | 9.4 | LOW | not available | Base 25/100 from scanner severity LOW (no CVSS score); +2 exposure: found in source/manifests only; deployment and reachability not verified; x0.55 evidence: confidence LOW, status POTENTIAL |
| SEC-00126 | Base image python:3.6 is not pinned by digest | P4 | 7.0 | INFO | not available | Base 5/100 from scanner severity INFO (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x1.00 evidence: confidence HIGH, status CONFIRMED |
| SEC-00127 | Service 'db': does not set no-new-privileges | P4 | 5.1 | INFO | not available | Base 5/100 from scanner severity INFO (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00128 | Service 'web': has no resource limits | P4 | 5.1 | INFO | not available | Base 5/100 from scanner severity INFO (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00129 | Service 'db': has no resource limits | P4 | 5.1 | INFO | not available | Base 5/100 from scanner severity INFO (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00130 | Image defines no HEALTHCHECK | P4 | 5.1 | INFO | not available | Base 5/100 from scanner severity INFO (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |
| SEC-00131 | Deployment/shop: service account token is auto-mounted | P4 | 5.1 | INFO | not available | Base 5/100 from scanner severity INFO (no CVSS score); +4 exposure: deployment/configuration weakness (reachability not verified); x0.72 evidence: confidence MEDIUM, status POTENTIAL |

## Remediation Recommendations

1. Upgrade next to 12.3.5 or later.
   - Highest risk score addressed: 79.2
   - Fixes: SEC-00001
2. Upgrade minimist to 0.2.4 or later.
   - Highest risk score addressed: 62.2
   - Fixes: SEC-00002
3. Upgrade lodash to 4.18.0 or later.
   - Highest risk score addressed: 61.7
   - Fixes: SEC-00003
4. Upgrade next to 12.0.5 or later.
   - Highest risk score addressed: 61.2
   - Fixes: SEC-00004
5. Upgrade next to 15.5.24 or later.
   - Highest risk score addressed: 59.0
   - Fixes: SEC-00006
6. Upgrade next to 15.5.28 or later.
   - Highest risk score addressed: 59.0
   - Fixes: SEC-00005
7. Upgrade django to 3.2.5 or later.
   - Highest risk score addressed: 53.5
   - Fixes: SEC-00007
8. Upgrade next to 15.5.21 or later.
   - Highest risk score addressed: 51.9
   - Fixes: SEC-00008
9. Upgrade lodash to 4.17.21 or later.
   - Highest risk score addressed: 51.4
   - Fixes: SEC-00009, SEC-00044
10. Upgrade django to 4.2.26 or later.
   - Highest risk score addressed: 49.6
   - Fixes: SEC-00010, SEC-00062
11. Do not mount the runtime socket; use a restricted socket proxy if API access is needed.
   - Highest risk score addressed: 49.0
   - Fixes: SEC-00011
12. Remove privileged and grant only the specific capabilities needed.
   - Highest risk score addressed: 49.0
   - Fixes: SEC-00013
13. Remove privileged and grant only the specific capabilities or devices needed.
   - Highest risk score addressed: 49.0
   - Fixes: SEC-00012
14. Restrict the source to known CIDR ranges or a security group; use a bastion/SSM/VPN for admin access and keep data stores private.
   - Highest risk score addressed: 49.0
   - Fixes: SEC-00015
15. Set publicly\_accessible = false and reach the database through private networking.
   - Highest risk score addressed: 49.0
   - Fixes: SEC-00014
16. Use matching slashes: 'location /static/' with 'alias /var/www/shop/static/'.
   - Highest risk score addressed: 49.0
   - Fixes: SEC-00016
17. Upgrade django to 3.2.14 or later.
   - Highest risk score addressed: 48.6
   - Fixes: SEC-00017
18. Upgrade next to 14.2.15 or later.
   - Highest risk score addressed: 48.2
   - Fixes: SEC-00018
19. Upgrade lodash to 4.17.19 or later.
   - Highest risk score addressed: 48.0
   - Fixes: SEC-00019
20. Upgrade django to 3.2.13 or later.
   - Highest risk score addressed: 47.1
   - Fixes: SEC-00020, SEC-00023
21. Upgrade pyyaml to 5.4 or later.
   - Highest risk score addressed: 45.3
   - Fixes: SEC-00021
22. Upgrade pyyaml to 5.3.1 or later.
   - Highest risk score addressed: 44.9
   - Fixes: SEC-00022
23. Upgrade lodash to 4.17.23 or later.
   - Highest risk score addressed: 44.4
   - Fixes: SEC-00024
24. Upgrade django to 3.2.19 or later.
   - Highest risk score addressed: 44.2
   - Fixes: SEC-00025
25. Upgrade next to 15.5.14 or later.
   - Highest risk score addressed: 43.7
   - Fixes: SEC-00026
26. Upgrade next to 14.2.32 or later.
   - Highest risk score addressed: 41.7
   - Fixes: SEC-00027
27. Upgrade next to 15.5.13 or later.
   - Highest risk score addressed: 40.0
   - Fixes: SEC-00028
28. Avoid the shell; pass a fixed argument list and validate or quote every dynamic argument.
   - Highest risk score addressed: 39.9
   - Fixes: SEC-00029
29. Treat the value as compromised: rotate or revoke it at the issuer, then remove it from the code and load it at runtime from an environment variable or a secrets manager. If the file was ever committed, purge it from Git history after rotation.
   - Highest risk score addressed: 39.9
   - Fixes: SEC-00033
30. Upgrade next to 15.5.29 or later.
   - Highest risk score addressed: 39.9
   - Fixes: SEC-00034
31. Use a data-only format (JSON) or a safe loader; never deserialize untrusted input with this API.
   - Highest risk score addressed: 39.9
   - Fixes: SEC-00030, SEC-00031
32. Use parameterized queries / prepared statements and pass values as bound parameters.
   - Highest risk score addressed: 39.9
   - Fixes: SEC-00032
33. Upgrade django to 3.2.15 or later.
   - Highest risk score addressed: 39.8
   - Fixes: SEC-00035
34. Upgrade django to 5.2.17 or later.
   - Highest risk score addressed: 39.4
   - Fixes: SEC-00036, SEC-00075
35. Upgrade next to 14.2.31 or later.
   - Highest risk score addressed: 39.3
   - Fixes: SEC-00037, SEC-00079
36. Upgrade next to 12.0.9 or later.
   - Highest risk score addressed: 38.0
   - Fixes: SEC-00038
37. Upgrade next to 12.1.0 or later.
   - Highest risk score addressed: 37.9
   - Fixes: SEC-00039
38. Upgrade next to 14.2.7 or later.
   - Highest risk score addressed: 37.7
   - Fixes: SEC-00040
39. Upgrade next to 15.5.16 or later.
   - Highest risk score addressed: 37.7
   - Fixes: SEC-00041
40. Upgrade next to 15.5.10 or later.
   - Highest risk score addressed: 37.6
   - Fixes: SEC-00042
41. Upgrade minimist to 0.2.1 or later.
   - Highest risk score addressed: 36.2
   - Fixes: SEC-00043
42. Pass secrets at build time with RUN --mount=type=secret and at run time through the orchestrator's secret store; rotate the exposed value.
   - Highest risk score addressed: 35.4
   - Fixes: SEC-00046
43. Read the value from a sensitive variable, a secret manager data source or the environment, and rotate the exposed value.
   - Highest risk score addressed: 35.4
   - Fixes: SEC-00048
44. Reference a variable (${NAME}) from an untracked env file or use Compose secrets; rotate the exposed value.
   - Highest risk score addressed: 35.4
   - Fixes: SEC-00045
45. Store the value in a Secret (or external secret manager) and use valueFrom.secretKeyRef; rotate the exposed value.
   - Highest risk score addressed: 35.4
   - Fixes: SEC-00047
46. Upgrade django to 3.2.4 or later.
   - Highest risk score addressed: 35.1
   - Fixes: SEC-00049, SEC-00093
47. Upgrade django to 3.2.1 or later.
   - Highest risk score addressed: 35.0
   - Fixes: SEC-00050
48. Upgrade flask to 0.12.3 or later.
   - Highest risk score addressed: 34.8
   - Fixes: SEC-00051
49. Upgrade django to 3.2.16 or later.
   - Highest risk score addressed: 34.7
   - Fixes: SEC-00053
50. Upgrade django to 3.2.20 or later.
   - Highest risk score addressed: 34.7
   - Fixes: SEC-00052
51. Upgrade django to 3.2.12 or later.
   - Highest risk score addressed: 34.6
   - Fixes: SEC-00055, SEC-00077
52. Upgrade django to 3.2.18 or later.
   - Highest risk score addressed: 34.6
   - Fixes: SEC-00054
53. Upgrade django to 3.2.11 or later.
   - Highest risk score addressed: 34.4
   - Fixes: SEC-00056, SEC-00057, SEC-00082
54. Upgrade django to 3.2.23 or later.
   - Highest risk score addressed: 34.4
   - Fixes: SEC-00058
55. Upgrade django to 3.2.24 or later.
   - Highest risk score addressed: 34.4
   - Fixes: SEC-00059
56. Upgrade flask to 1.0 or later.
   - Highest risk score addressed: 34.4
   - Fixes: SEC-00060
57. Upgrade django to 3.2.17 or later.
   - Highest risk score addressed: 34.3
   - Fixes: SEC-00061
58. Upgrade flask to 2.2.5 or later.
   - Highest risk score addressed: 34.2
   - Fixes: SEC-00063
59. Bind to loopback ('127.0.0.1:PORT:PORT') or drop the mapping and use an internal network.
   - Highest risk score addressed: 34.0
   - Fixes: SEC-00067
60. Load the secret from the environment or a secret manager and rotate the exposed value.
   - Highest risk score addressed: 34.0
   - Fixes: SEC-00064
61. Move to a supported release of the base image and rebuild.
   - Highest risk score addressed: 34.0
   - Fixes: SEC-00068
62. Remove hostNetwork unless the workload is a node-level agent that needs it.
   - Highest risk score addressed: 34.0
   - Fixes: SEC-00069
63. Remove network\_mode: host and use a user-defined network / default namespaces.
   - Highest risk score addressed: 34.0
   - Fixes: SEC-00066
64. Remove the directive or set 'autoindex off;'.
   - Highest risk score addressed: 34.0
   - Fixes: SEC-00070
65. Resolve the path against a fixed base directory and reject results outside it; use basename/allow-lists for file names.
   - Highest risk score addressed: 34.0
   - Fixes: SEC-00065
66. Run workers as an unprivileged account, for example 'user www-data;'.
   - Highest risk score addressed: 34.0
   - Fixes: SEC-00071
67. Set 'ssl\_protocols TLSv1.2 TLSv1.3;'.
   - Highest risk score addressed: 34.0
   - Fixes: SEC-00072
68. Upgrade django to 3.2.10 or later.
   - Highest risk score addressed: 33.5
   - Fixes: SEC-00073
69. Upgrade django to 4.2.24 or later.
   - Highest risk score addressed: 32.4
   - Fixes: SEC-00074
70. Upgrade django to 5.2.16 or later.
   - Highest risk score addressed: 28.9
   - Fixes: SEC-00076, SEC-00091, SEC-00120
71. Upgrade django to 3.2.2 or later.
   - Highest risk score addressed: 28.5
   - Fixes: SEC-00078
72. Upgrade django to 3.2.22 or later.
   - Highest risk score addressed: 27.4
   - Fixes: SEC-00080
73. Drive debug settings from the environment and keep them off in production.
   - Highest risk score addressed: 27.2
   - Fixes: SEC-00081
74. Upgrade django to 3.2.25 or later.
   - Highest risk score addressed: 24.9
   - Fixes: SEC-00083
75. Upgrade django to 3.2.21 or later.
   - Highest risk score addressed: 24.8
   - Fixes: SEC-00084
76. Upgrade django to 4.2.16 or later.
   - Highest risk score addressed: 24.7
   - Fixes: SEC-00085
77. Create an unprivileged user and add 'USER &lt;name&gt;' before CMD/ENTRYPOINT.
   - Highest risk score addressed: 24.6
   - Fixes: SEC-00087
78. Download to a file, verify a pinned checksum or signature, then execute it.
   - Highest risk score addressed: 24.6
   - Fixes: SEC-00086
79. Set runAsNonRoot: true and a non-zero runAsUser.
   - Highest risk score addressed: 24.6
   - Fixes: SEC-00089
80. Set securityContext.allowPrivilegeEscalation: false.
   - Highest risk score addressed: 24.6
   - Fixes: SEC-00088
81. Set storage\_encrypted = true (with a KMS key where required).
   - Highest risk score addressed: 24.6
   - Fixes: SEC-00090
82. Upgrade next to 14.2.24 or later.
   - Highest risk score addressed: 24.3
   - Fixes: SEC-00092
83. Use auto-escaping templates / textContent; sanitize HTML with a vetted sanitizer when needed.
   - Highest risk score addressed: 23.1
   - Fixes: SEC-00094, SEC-00104
84. Upgrade requests to 2.20.0 or later.
   - Highest risk score addressed: 19.1
   - Fixes: SEC-00095
85. Add 'add\_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;' in the TLS server block.
   - Highest risk score addressed: 19.0
   - Fixes: SEC-00102
86. Add a .dockerignore, or copy only the paths the image needs.
   - Highest risk score addressed: 19.0
   - Fixes: SEC-00098
87. Do not run remote-administration services in application images; keep data-store ports on an internal network.
   - Highest risk score addressed: 19.0
   - Fixes: SEC-00099
88. Pin a specific version tag (ideally with a digest).
   - Highest risk score addressed: 19.0
   - Fixes: SEC-00097, SEC-00100
89. Restrict it to the owner: chmod 600.
   - Highest risk score addressed: 19.0
   - Fixes: SEC-00101
90. Set 'server\_tokens off;' in the http block.
   - Highest risk score addressed: 19.0
   - Fixes: SEC-00103
91. Upgrade django to 4.2.22 or later.
   - Highest risk score addressed: 19.0
   - Fixes: SEC-00096
92. Upgrade next to 13.4.20-canary.13 or later.
   - Highest risk score addressed: 17.5
   - Fixes: SEC-00105
93. Upgrade requests to 2.6.0 or later.
   - Highest risk score addressed: 17.1
   - Fixes: SEC-00106
94. Pin exact versions (\`name==1.2.3\`, ideally with \`--hash\`) or keep ranges in the manifest and commit a lockfile that records the resolved versions.
   - Highest risk score addressed: 17.0
   - Fixes: SEC-00107
95. Upgrade requests to 2.31.0 or later.
   - Highest risk score addressed: 15.4
   - Fixes: SEC-00108
96. Upgrade requests to 2.32.0 or later.
   - Highest risk score addressed: 13.9
   - Fixes: SEC-00109
97. Add 'location \~ /\\.(?!well-known) { deny all; }' to the server.
   - Highest risk score addressed: 13.7
   - Fixes: SEC-00114
98. Add the headers with 'add\_header ... always;' at server level and repeat them in every block that defines its own add\_header.
   - Highest risk score addressed: 13.7
   - Fixes: SEC-00115
99. Set capabilities.drop: \[ALL\].
   - Highest risk score addressed: 13.7
   - Fixes: SEC-00111
100. Set readOnlyRootFilesystem: true and mount emptyDir volumes for writable paths.
   - Highest risk score addressed: 13.7
   - Fixes: SEC-00113
101. Set resources.limits (memory at least) and matching requests.
   - Highest risk score addressed: 13.7
   - Fixes: SEC-00112
102. Upgrade requests to 2.33.0 or later.
   - Highest risk score addressed: 13.7
   - Fixes: SEC-00110
103. Upgrade requests to 2.32.4 or later.
   - Highest risk score addressed: 13.3
   - Fixes: SEC-00116
104. Upgrade requests to 2.3.0 or later.
   - Highest risk score addressed: 12.7
   - Fixes: SEC-00117, SEC-00118
105. Add the file to .gitignore, keep a .env.example with empty values in the repository instead, and if the file was ever committed rotate its credentials and purge it from Git history.
   - Highest risk score addressed: 12.3
   - Fixes: SEC-00119
106. Upgrade django to 5.2.15 or later.
   - Highest risk score addressed: 11.5
   - Fixes: SEC-00121, SEC-00122, SEC-00123
107. Upgrade flask to 3.1.3 or later.
   - Highest risk score addressed: 11.5
   - Fixes: SEC-00124
108. Confirm that authentication and authorization are enforced for this route.
   - Highest risk score addressed: 9.4
   - Fixes: SEC-00125
109. Append the image digest: FROM name:tag@sha256:&lt;digest&gt;.
   - Highest risk score addressed: 7.0
   - Fixes: SEC-00126
110. Add 'security\_opt: \["no-new-privileges:true"\]'.
   - Highest risk score addressed: 5.1
   - Fixes: SEC-00127
111. Add a HEALTHCHECK or rely on orchestrator liveness/readiness probes.
   - Highest risk score addressed: 5.1
   - Fixes: SEC-00130
112. Set automountServiceAccountToken: false for pods that do not call the API server.
   - Highest risk score addressed: 5.1
   - Fixes: SEC-00131
113. Set memory and CPU limits so one container cannot exhaust the host.
   - Highest risk score addressed: 5.1
   - Fixes: SEC-00128, SEC-00129

## Technical Evidence

### Evidence for SEC-00001

next 12.0.0: Authorization Bypass in Next.js Middleware (CVE-2025-29927)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-f82v-jwr5-mffw"\] |
| affected\_range | &gt;=12.0.0, &lt;12.3.5 |
| fixed\_versions | \["12.3.5", "13.5.9", "14.2.25", "15.2.3"\] |
| reasons | \["GHSA-f82v-jwr5-mffw: version 12.0.0 is inside the affected range &gt;=12.0.0, &lt;12.3.5"\] |
| sources | \["cve.org", "epss", "exploitdb", "osv"\] |
| verdict | affected |

### Evidence for SEC-00002

minimist 0.0.8: Prototype Pollution in minimist (CVE-2021-44906)

1. **MANIFEST**: lockfile-resolved dependency minimist 0.0.8 (at frontend/package-lock.json:18)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **MANIFEST**: declared dependency minimist 0.0.8 (at frontend/package.json:7)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | false |
| parents | \[\] |

3. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-xvch-5gv4-984h"\] |
| affected\_range | &lt;0.2.4 |
| fixed\_versions | \["0.2.4", "1.2.6"\] |
| reasons | \["GHSA-xvch-5gv4-984h: version 0.0.8 is inside the affected range &lt;0.2.4"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00003

lodash 4.17.15: lodash vulnerable to Code Injection via \`\_.template\` imports key names (CVE-2026-4800)

1. **MANIFEST**: lockfile-resolved dependency lodash 4.17.15 (at frontend/package-lock.json:13)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-r5fr-rjxr-66jc"\] |
| affected\_range | &gt;=4.0.0, &lt;4.18.0 |
| fixed\_versions | \["4.18.0"\] |
| reasons | \["GHSA-r5fr-rjxr-66jc: version 4.17.15 is inside the affected range &gt;=4.0.0, &lt;4.18.0"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00004

next 12.0.0: Unexpected server crash in Next.js. (CVE-2021-43803)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-25mp-g6fv-mqxx"\] |
| affected\_range | &gt;=12.0.0, &lt;12.0.5 |
| fixed\_versions | \["11.1.3", "12.0.5"\] |
| reasons | \["GHSA-25mp-g6fv-mqxx: version 12.0.0 is inside the affected range &gt;=12.0.0, &lt;12.0.5"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00005

next 12.0.0: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used (GHSA-2464-fhr4-w9xw)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-2464-fhr4-w9xw"\] |
| affected\_range | &gt;=10.0.0, &lt;15.5.28 |
| fixed\_versions | \["15.5.28", "16.4.1"\] |
| reasons | \["GHSA-2464-fhr4-w9xw: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;15.5.28"\] |
| sources | \["osv"\] |
| verdict | affected |

### Evidence for SEC-00006

next 12.0.0: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when AVIF files are used (GHSA-2xp9-vwfh-vxw4)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-2xp9-vwfh-vxw4"\] |
| affected\_range | &gt;=10.0.0, &lt;15.5.24 |
| fixed\_versions | \["15.5.24", "16.3.3"\] |
| reasons | \["GHSA-2xp9-vwfh-vxw4: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;15.5.24"\] |
| sources | \["osv"\] |
| verdict | affected |

### Evidence for SEC-00007

django 3.2.0: SQL Injection in Django (CVE-2021-35042)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-xpfp-f569-q3p2", "PYSEC-2021-109"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.5 |
| fixed\_versions | \["3.1.13", "3.2.5"\] |
| reasons | \["GHSA-xpfp-f569-q3p2: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-109: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00008

next 12.0.0: Next.js: Server-Side Request Forgery in rewrites via attacker-controlled destination hostname (CVE-2026-64645)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-p9j2-gv94-2wf4"\] |
| affected\_range | &gt;=12.0.0, &lt;15.5.21 |
| fixed\_versions | \["15.5.21", "16.2.11"\] |
| reasons | \["GHSA-p9j2-gv94-2wf4: version 12.0.0 is inside the affected range &gt;=12.0.0, &lt;15.5.21"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00009

lodash 4.17.15: Command Injection in lodash (CVE-2021-23337)

1. **MANIFEST**: lockfile-resolved dependency lodash 4.17.15 (at frontend/package-lock.json:13)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-35jh-r3h4-6jhm"\] |
| affected\_range | &lt;4.17.21 |
| fixed\_versions | \["4.17.21"\] |
| reasons | \["GHSA-35jh-r3h4-6jhm: version 4.17.15 is inside the affected range &lt;4.17.21"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00010

django 3.2.0: Django vulnerable to SQL injection via \_connector keyword argument in QuerySet and Q objects. (CVE-2025-64459)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-frmv-pr5f-9mcr"\] |
| affected\_range | &lt;4.2.26 |
| fixed\_versions | \["4.2.26", "5.1.14", "5.2.8"\] |
| reasons | \["GHSA-frmv-pr5f-9mcr: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "exploitdb", "osv"\] |
| verdict | affected |

### Evidence for SEC-00011

Service 'web': mounts the container runtime socket

1. **CONFIG**: Service 'web': mounts the container runtime socket (at infra/docker-compose.yml:7)

```text
- /var/run/docker.sock:/var/run/docker.sock
```

| Data field | Value |
| --- | --- |
| service | web |

### Evidence for SEC-00012

Service 'web': runs privileged

1. **CONFIG**: Service 'web': runs privileged (at infra/docker-compose.yml:4)

```text
privileged: true
```

| Data field | Value |
| --- | --- |
| service | web |

### Evidence for SEC-00013

Deployment/shop: container 'web' is privileged

1. **CONFIG**: Deployment/shop: container 'web' is privileged (at infra/k8s/deployment.yaml:18)

```text
privileged: true
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

### Evidence for SEC-00014

aws\_db\_instance.main: database is publicly accessible

1. **CONFIG**: aws\_db\_instance.main: database is publicly accessible (at infra/terraform/main.tf:14)

```text
publicly_accessible = true
```

### Evidence for SEC-00015

aws\_security\_group.web: ingress from the internet to SSH port 22

1. **CONFIG**: aws\_security\_group.web: ingress from the internet to SSH port 22 (at infra/terraform/main.tf:8)

```text
cidr_blocks = ["0.0.0.0/0"]
```

### Evidence for SEC-00016

Off-by-slash alias allows path traversal out of the aliased directory

1. **CONFIG**: Configuration file: directive as written (at infra/nginx/nginx.conf:13)

```text
alias /var/www/shop/static/;
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| alias | /var/www/shop/static/ |
| location | /static |

### Evidence for SEC-00017

django 3.2.0: Django \`Trunc()\` and \`Extract()\` database functions vulnerable to SQL Injection (CVE-2022-34265)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-p64x-8rxx-wf6q", "PYSEC-2022-213"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.14 |
| fixed\_versions | \["3.2.14", "4.0.6"\] |
| reasons | \["GHSA-p64x-8rxx-wf6q: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-213: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00018

next 12.0.0: Next.js authorization bypass vulnerability (CVE-2024-51479)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-7gfc-8cq8-jh5f"\] |
| affected\_range | &gt;=9.5.5, &lt;14.2.15 |
| fixed\_versions | \["14.2.15"\] |
| reasons | \["GHSA-7gfc-8cq8-jh5f: version 12.0.0 is inside the affected range &gt;=9.5.5, &lt;14.2.15"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00019

lodash 4.17.15: Prototype Pollution in lodash (CVE-2020-8203)

1. **MANIFEST**: lockfile-resolved dependency lodash 4.17.15 (at frontend/package-lock.json:13)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-p6mc-m468-83gw"\] |
| affected\_range | &gt;=3.7.0, &lt;4.17.19 |
| fixed\_versions | \["4.17.19"\] |
| reasons | \["GHSA-p6mc-m468-83gw: version 4.17.15 is inside the affected range &gt;=3.7.0, &lt;4.17.19"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00020

django 3.2.0: SQL Injection in Django (CVE-2022-28346)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-2gwj-7jmv-h26r", "PYSEC-2022-190"\] |
| affected\_range | &gt;=3.2, &lt;3.2.13 |
| fixed\_versions | \["2.2.28", "3.2.13", "4.0.4"\] |
| reasons | \["GHSA-2gwj-7jmv-h26r: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-190: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00021

pyyaml 5.3: Improper Input Validation in PyYAML (CVE-2020-14343)

1. **MANIFEST**: declared dependency pyyaml 5.3 (at backend/requirements.txt:3)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"\] |
| affected\_range | &lt;5.4 |
| fixed\_versions | \["5.4"\] |
| reasons | \["GHSA-8q59-q68h-6hv4: version 5.3 is explicitly listed as affected", "PYSEC-2021-142: version 5.3 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00022

pyyaml 5.3: Improper Input Validation in PyYAML (CVE-2020-1747)

1. **MANIFEST**: declared dependency pyyaml 5.3 (at backend/requirements.txt:3)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-6757-jp84-gxfx", "PYSEC-2020-96"\] |
| affected\_range | &gt;=5.1b7, &lt;5.3.1 |
| fixed\_versions | \["5.3.1"\] |
| reasons | \["GHSA-6757-jp84-gxfx: version 5.3 is explicitly listed as affected", "PYSEC-2020-96: version 5.3 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00023

django 3.2.0: SQL Injection in Django (CVE-2022-28347)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-w24h-v9qh-8gxj", "PYSEC-2022-191"\] |
| affected\_range | &gt;=3.2, &lt;3.2.13 |
| fixed\_versions | \["2.2.28", "3.2.13", "4.0.4"\] |
| reasons | \["GHSA-w24h-v9qh-8gxj: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-191: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00024

lodash 4.17.15: Lodash has Prototype Pollution Vulnerability in \`\_.unset\`, \`\_.omit\`, and \`\_.pullAt\` functions (CVE-2025-13465)

1. **MANIFEST**: lockfile-resolved dependency lodash 4.17.15 (at frontend/package-lock.json:13)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-xxjr-mmjv-4gpg"\] |
| affected\_range | &gt;=4.0.0, &lt;4.17.23 |
| fixed\_versions | \["4.17.23"\] |
| reasons | \["GHSA-xxjr-mmjv-4gpg: version 4.17.15 is inside the affected range &gt;=4.0.0, &lt;4.17.23"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00025

django 3.2.0: Django bypasses validation when using one form field to upload multiple files (CVE-2023-31047)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-r3xc-prgr-mg9p", "PYSEC-2023-61"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.19 |
| fixed\_versions | \["3.2.19", "4.1.9", "4.2.1"\] |
| reasons | \["GHSA-r3xc-prgr-mg9p: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-61: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00026

next 12.0.0: Next.js: Unbounded next/image disk cache growth can exhaust storage (CVE-2026-27980)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-3x4c-7xq6-9pq8"\] |
| affected\_range | &gt;=10.0.0, &lt;15.5.14 |
| fixed\_versions | \["15.5.14", "16.1.7"\] |
| reasons | \["GHSA-3x4c-7xq6-9pq8: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;15.5.14"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00027

next 12.0.0: Next.js Improper Middleware Redirect Handling Leads to SSRF (CVE-2025-57822)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-4342-x723-ch2f"\] |
| affected\_range | &gt;=0.9.9, &lt;14.2.32 |
| fixed\_versions | \["14.2.32", "15.4.7"\] |
| reasons | \["GHSA-4342-x723-ch2f: version 12.0.0 is inside the affected range &gt;=0.9.9, &lt;14.2.32"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00028

next 12.0.0: Next.js: HTTP request smuggling in rewrites (CVE-2026-29057)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-ggv3-7p47-pfv8"\] |
| affected\_range | &gt;=9.5.0, &lt;15.5.13 |
| fixed\_versions | \["15.5.13", "16.1.7"\] |
| reasons | \["GHSA-ggv3-7p47-pfv8: version 12.0.0 is inside the affected range &gt;=9.5.0, &lt;15.5.13"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00029

Operating system command built from dynamic data

1. **CODE**: Request data reaches a command run through the shell. Source: request.args (line 24). (at backend/app.py:25)

```text
return subprocess.check_output("ping -c 1 " + host, shell=True)
```

| Data field | Value |
| --- | --- |
| flow | \["host"\] |
| sink | {"call": "subprocess.check\_output", "line": 25} |
| source | {"expr": "request.args", "line": 24} |

### Evidence for SEC-00030

Unsafe deserialization API

1. **CODE**: Request data is deserialized with pickle.loads. Source: request.data (line 30). (at backend/app.py:30)

```text
return str(pickle.loads(request.data))
```

| Data field | Value |
| --- | --- |
| flow | \[\] |
| sink | {"call": "pickle.loads", "line": 30} |
| source | {"expr": "request.data", "line": 30} |

### Evidence for SEC-00031

Unsafe deserialization API

1. **CODE**: Request data is deserialized with yaml.load. Source: request.data (line 35). (at backend/app.py:35)

```text
return str(yaml.load(request.data))
```

| Data field | Value |
| --- | --- |
| flow | \[\] |
| sink | {"call": "yaml.load", "line": 35} |
| source | {"expr": "request.data", "line": 35} |

### Evidence for SEC-00032

SQL statement built from dynamic data

1. **CODE**: Request data reaches the SQL text without bound parameters. Source: request.args (line 15). (at backend/app.py:18)

```text
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
```

| Data field | Value |
| --- | --- |
| flow | \["name"\] |
| sink | {"call": "cur.execute", "line": 18} |
| source | {"expr": "request.args", "line": 15} |

### Evidence for SEC-00033

Database or broker URL with embedded password

1. **CODE**: Database or broker URL with embedded password (value redacted) (at backend/.env:1)

```text
DATABASE_URL=postgres://shop:[REDACTED]@db.internal:5432/shop
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| detector | pattern |
| kind | database-url-password |

### Evidence for SEC-00034

next 12.0.0: Next.js: Cross-client response injection and disclosure in self-hosted Next.js applications forwarding fetched responses (CVE-2026-119348)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-pc58-hwjq-p385"\] |
| affected\_range | &lt;15.5.29 |
| fixed\_versions | \["15.5.29", "16.4.5"\] |
| reasons | \["GHSA-pc58-hwjq-p385: version 12.0.0 is inside the affected range &lt;15.5.29"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00035

django 3.2.0: Django vulnerable to Reflected File Download attack (CVE-2022-36359)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-8x94-hmjh-97hq", "PYSEC-2022-245"\] |
| affected\_range | &lt;3.2.15 |
| fixed\_versions | \["3.2.15", "4.0.7"\] |
| reasons | \["GHSA-8x94-hmjh-97hq: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-245: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00036

django 3.2.0: Django GeoDjango spatial lookups allow file writes and outbound requests through GDAL raster parsing (CVE-2026-15307)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-wvqv-fj8w-qmhm", "PYSEC-2026-4035"\] |
| affected\_range | &lt;5.2.17 |
| fixed\_versions | \["5.2.17", "6.0.8"\] |
| reasons | \["GHSA-wvqv-fj8w-qmhm: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2026-4035: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00037

next 12.0.0: Next.js Affected by Cache Key Confusion for Image Optimization API Routes (CVE-2025-57752)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-g5qg-72qw-gw5v"\] |
| affected\_range | &gt;=0.9.9, &lt;14.2.31 |
| fixed\_versions | \["14.2.31", "15.4.5"\] |
| reasons | \["GHSA-g5qg-72qw-gw5v: version 12.0.0 is inside the affected range &gt;=0.9.9, &lt;14.2.31"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00038

next 12.0.0: Denial of Service Vulnerability in next.js (CVE-2022-21721)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-wr66-vrwm-5g5x"\] |
| affected\_range | &gt;=12.0.0, &lt;12.0.9 |
| fixed\_versions | \["12.0.9"\] |
| reasons | \["GHSA-wr66-vrwm-5g5x: version 12.0.0 is inside the affected range &gt;=12.0.0, &lt;12.0.9"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00039

next 12.0.0: Improper CSP in Image Optimization API for Next.js versions between 10.0.0 and 12.1.0 (CVE-2022-23646)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-fmvm-x8mv-47mj"\] |
| affected\_range | &gt;=10.0.0, &lt;12.1.0 |
| fixed\_versions | \["12.1.0"\] |
| reasons | \["GHSA-fmvm-x8mv-47mj: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;12.1.0"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00040

next 12.0.0: Denial of Service condition in Next.js image optimization (CVE-2024-47831)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-g77x-44xx-532m"\] |
| affected\_range | &gt;=10.0.0, &lt;14.2.7 |
| fixed\_versions | \["14.2.7"\] |
| reasons | \["GHSA-g77x-44xx-532m: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;14.2.7"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00041

next 12.0.0: Next.js has a Denial of Service in the Image Optimization API (CVE-2026-44577)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-h64f-5h5j-jqjh"\] |
| affected\_range | &gt;=10.0.0, &lt;15.5.16 |
| fixed\_versions | \["15.5.16", "16.2.5"\] |
| reasons | \["GHSA-h64f-5h5j-jqjh: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;15.5.16"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00042

next 12.0.0: Next.js self-hosted applications vulnerable to DoS via Image Optimizer remotePatterns configuration (CVE-2025-59471)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-9g9p-9gw9-jx7f"\] |
| affected\_range | &gt;=10.0.0, &lt;15.5.10 |
| fixed\_versions | \["15.5.10", "16.1.5"\] |
| reasons | \["GHSA-9g9p-9gw9-jx7f: version 12.0.0 is inside the affected range &gt;=10.0.0, &lt;15.5.10"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00043

minimist 0.0.8: Prototype Pollution in minimist (CVE-2020-7598)

1. **MANIFEST**: lockfile-resolved dependency minimist 0.0.8 (at frontend/package-lock.json:18)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **MANIFEST**: declared dependency minimist 0.0.8 (at frontend/package.json:7)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | false |
| parents | \[\] |

3. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-vh95-rmgr-6w4m"\] |
| affected\_range | &lt;0.2.1 |
| fixed\_versions | \["0.2.1", "1.2.3"\] |
| reasons | \["GHSA-vh95-rmgr-6w4m: version 0.0.8 is inside the affected range &lt;0.2.1"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00044

lodash 4.17.15: Regular Expression Denial of Service (ReDoS) in lodash (CVE-2020-28500)

1. **MANIFEST**: lockfile-resolved dependency lodash 4.17.15 (at frontend/package-lock.json:13)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-29mw-wpgm-hmr9"\] |
| affected\_range | &gt;=4.0.0, &lt;4.17.21 |
| fixed\_versions | \["4.17.21"\] |
| reasons | \["GHSA-29mw-wpgm-hmr9: version 4.17.15 is inside the affected range &gt;=4.0.0, &lt;4.17.21"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00045

Service 'web': secret-like variable DB\_PASSWORD has a literal value

1. **CONFIG**: Service 'web': secret-like variable DB\_PASSWORD has a literal value (at infra/docker-compose.yml:9)

```text
DB_PASSWORD=[REDACTED]
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| service | web |

### Evidence for SEC-00046

Secret-like ENV 'API\_SECRET' has a literal value

1. **CONFIG**: Secret-like ENV 'API\_SECRET' has a literal value (at infra/Dockerfile:2)

```text
ENV API_SECRET=[REDACTED]
```

Sensitive values in this evidence were redacted by the scanner.

### Evidence for SEC-00047

Deployment/shop: container 'web' sets secret-like variable JWT\_SECRET to a literal

1. **CONFIG**: Deployment/shop: container 'web' sets secret-like variable JWT\_SECRET to a literal (at infra/k8s/deployment.yaml:21)

```text
JWT_SECRET=[REDACTED]
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

### Evidence for SEC-00048

resource aws\_db\_instance.main: attribute 'password' holds a literal secret-like value

1. **CONFIG**: resource aws\_db\_instance.main: attribute 'password' holds a literal secret-like value (at infra/terraform/main.tf:15)

```text
password=[REDACTED]
```

Sensitive values in this evidence were redacted by the scanner.

### Evidence for SEC-00049

django 3.2.0: Django Access Control Bypass possibly leading to SSRF, RFI, and LFI attacks (CVE-2021-33571)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-p99v-5w3c-jqq9", "PYSEC-2021-99"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.4 |
| fixed\_versions | \["2.2.24", "3.1.12", "3.2.4"\] |
| reasons | \["GHSA-p99v-5w3c-jqq9: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-99: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00050

django 3.2.0: Path Traversal in Django (CVE-2021-31542)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-rxjp-mfm9-w4wr", "PYSEC-2021-7"\] |
| affected\_range | &gt;=3.2, &lt;3.2.1 |
| fixed\_versions | \["2.2.21", "3.1.9", "3.2.1"\] |
| reasons | \["GHSA-rxjp-mfm9-w4wr: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-7: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00051

flask 0.12.2: Flask is vulnerable to Denial of Service via incorrect encoding of JSON data (CVE-2018-1000656)

1. **MANIFEST**: declared dependency flask 0.12.2 (at backend/requirements.txt:2)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-562c-5r94-xh97", "PYSEC-2018-66"\] |
| affected\_range | &lt;0.12.3 |
| fixed\_versions | \["0.12.3"\] |
| reasons | \["GHSA-562c-5r94-xh97: version 0.12.2 is explicitly listed as affected", "PYSEC-2018-66: version 0.12.2 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00052

django 3.2.0: Django has regular expression denial of service vulnerability in EmailValidator/URLValidator (CVE-2023-36053)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-jh3w-4vvf-mjgr", "PYSEC-2023-100"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.20 |
| fixed\_versions | \["3.2.20", "4.1.10", "4.2.3"\] |
| reasons | \["GHSA-jh3w-4vvf-mjgr: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-100: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00053

django 3.2.0: Django denial-of-service vulnerability in internationalized URLs (CVE-2022-41323)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-qrw5-5h28-6cmg", "PYSEC-2022-304"\] |
| affected\_range | &gt;=3.2, &lt;3.2.16 |
| fixed\_versions | \["3.2.16", "4.0.8", "4.1.2"\] |
| reasons | \["GHSA-qrw5-5h28-6cmg: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-304: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00054

django 3.2.0: Resource exhaustion in Django (CVE-2023-24580)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-2hrw-hx67-34x6", "PYSEC-2023-13"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.18 |
| fixed\_versions | \["3.2.18", "4.0.10", "4.1.7"\] |
| reasons | \["GHSA-2hrw-hx67-34x6: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-13: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00055

django 3.2.0: Infinite Loop in Django (CVE-2022-23833)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-6cw3-g6wv-c2xv", "PYSEC-2022-20"\] |
| affected\_range | &gt;=3.2, &lt;3.2.12 |
| fixed\_versions | \["2.2.27", "3.2.12", "4.0.2"\] |
| reasons | \["GHSA-6cw3-g6wv-c2xv: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-20: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00056

django 3.2.0: Denial-of-service in Django (CVE-2021-45115)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-53qw-q765-4fww", "PYSEC-2022-1"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.11 |
| fixed\_versions | \["2.2.26", "3.2.11", "4.0.1"\] |
| reasons | \["GHSA-53qw-q765-4fww: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-1: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00057

django 3.2.0: Information disclosure in Django (CVE-2021-45116)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-8c5j-9r9f-c6w8", "PYSEC-2022-2"\] |
| affected\_range | &gt;=3.2, &lt;3.2.11 |
| fixed\_versions | \["2.2.26", "3.2.11", "4.0.1"\] |
| reasons | \["GHSA-8c5j-9r9f-c6w8: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-2: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00058

django 3.2.0: Django potential denial of service vulnerability in UsernameField on Windows (CVE-2023-46695)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-qmf9-6jqf-j8fq", "PYSEC-2023-222"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.23 |
| fixed\_versions | \["3.2.23", "4.1.13", "4.2.7"\] |
| reasons | \["GHSA-qmf9-6jqf-j8fq: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-222: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00059

django 3.2.0: Django denial-of-service attack in the intcomma template filter (CVE-2024-24680)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-xxj9-f6rv-m3x4", "PYSEC-2024-28"\] |
| affected\_range | &gt;=3.2, &lt;3.2.24 |
| fixed\_versions | \["3.2.24", "4.2.10", "5.0.2"\] |
| reasons | \["GHSA-xxj9-f6rv-m3x4: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2024-28: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00060

flask 0.12.2: Pallets Project Flask is vulnerable to Denial of Service via Unexpected memory usage (CVE-2019-1010083)

1. **MANIFEST**: declared dependency flask 0.12.2 (at backend/requirements.txt:2)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-5wv5-4vpf-pj6m", "PYSEC-2019-179"\] |
| affected\_range | &lt;1.0 |
| fixed\_versions | \["1.0"\] |
| reasons | \["GHSA-5wv5-4vpf-pj6m: version 0.12.2 is explicitly listed as affected", "PYSEC-2019-179: version 0.12.2 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00061

django 3.2.0: Django contains Uncontrolled Resource Consumption via cached header (CVE-2023-23969)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-q2jf-h9jm-m7p4", "PYSEC-2023-12"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.17 |
| fixed\_versions | \["3.2.17", "4.0.9", "4.1.6"\] |
| reasons | \["GHSA-q2jf-h9jm-m7p4: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-12: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00062

django 3.2.0: Django has a denial-of-service vulnerability in HttpResponseRedirect and HttpResponsePermanentRedirect on Windows (CVE-2025-64458)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-qw25-v68c-qjf3"\] |
| affected\_range | &lt;4.2.26 |
| fixed\_versions | \["4.2.26", "5.1.14", "5.2.8"\] |
| reasons | \["GHSA-qw25-v68c-qjf3: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00063

flask 0.12.2: Flask vulnerable to possible disclosure of permanent session cookie due to missing Vary: Cookie header (CVE-2023-30861)

1. **MANIFEST**: declared dependency flask 0.12.2 (at backend/requirements.txt:2)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-m2qf-hxjv-5gpq", "PYSEC-2023-62"\] |
| affected\_range | &lt;2.2.5 |
| fixed\_versions | \["2.2.5", "2.3.2"\] |
| reasons | \["GHSA-m2qf-hxjv-5gpq: version 0.12.2 is explicitly listed as affected", "PYSEC-2023-62: version 0.12.2 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00064

Hardcoded credential

1. **CODE**: 'DB\_PASSWORD' is assigned a string literal. (at backend/app.py:10)

```text
DB_PASSWORD = "[REDACTED]"
```

Sensitive values in this evidence were redacted by the scanner.

### Evidence for SEC-00065

File path derived from request data

1. **CODE**: Request data is used as a filesystem path. Source: request.args (line 40). (at backend/app.py:40)

```text
with open(os.path.join("/srv/data", request.args["path"])) as fh:
```

| Data field | Value |
| --- | --- |
| flow | \[\] |
| sink | {"call": "open", "line": 40} |
| source | {"expr": "request.args", "line": 40} |

### Evidence for SEC-00066

Service 'web': shares the host network namespace

1. **CONFIG**: Service 'web': shares the host network namespace (at infra/docker-compose.yml:5)

```text
network_mode: host
```

| Data field | Value |
| --- | --- |
| service | web |

### Evidence for SEC-00067

Service 'db': publishes PostgreSQL port 5432 on all interfaces

1. **CONFIG**: Service 'db': publishes PostgreSQL port 5432 on all interfaces (at infra/docker-compose.yml:13)

```text
- "5432:5432"
```

| Data field | Value |
| --- | --- |
| service | db |

### Evidence for SEC-00068

End-of-life base image python:3.6

1. **CONFIG**: End-of-life base image python:3.6 (at infra/Dockerfile:1)

```text
FROM python:3.6
```

### Evidence for SEC-00069

Deployment/shop: shares the host network namespace

1. **CONFIG**: Deployment/shop: shares the host network namespace (at infra/k8s/deployment.yaml:13)

```text
hostNetwork: true
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

### Evidence for SEC-00070

Directory listing is enabled (autoindex on)

1. **CONFIG**: Configuration file: directive as written (at infra/nginx/nginx.conf:10)

```text
autoindex on;
```

Sensitive values in this evidence were redacted by the scanner.

### Evidence for SEC-00071

NGINX worker processes run as root

1. **CONFIG**: Configuration file: directive as written (at infra/nginx/nginx.conf:1)

```text
user root;
```

Sensitive values in this evidence were redacted by the scanner.

### Evidence for SEC-00072

NGINX enables obsolete TLS protocols: TLSv1, TLSv1.1

1. **CONFIG**: Configuration file: directive as written (at infra/nginx/nginx.conf:8)

```text
ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| protocols | \["TLSv1", "TLSv1.1", "TLSv1.2"\] |
| weak | \["TLSv1", "TLSv1.1"\] |

### Evidence for SEC-00073

django 3.2.0: Potential bypass of an upstream access control based on URL paths in Django (CVE-2021-44420)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-v6rh-hp5x-86rv", "PYSEC-2021-439"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.10 |
| fixed\_versions | \["2.2.25", "3.1.14", "3.2.10"\] |
| reasons | \["GHSA-v6rh-hp5x-86rv: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-439: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00074

django 3.2.0: Django is subject to SQL injection through its column aliases (CVE-2025-57833)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-6w2r-r2m5-xq5w"\] |
| affected\_range | &lt;4.2.24 |
| fixed\_versions | \["4.2.24", "5.1.12", "5.2.6"\] |
| reasons | \["GHSA-6w2r-r2m5-xq5w: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00075

django 3.2.0: Django GeoDjango vulnerable to denial of service through deeply nested geometry collections (CVE-2026-15830)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-q238-5cxm-5c9h", "PYSEC-2026-3717"\] |
| affected\_range | &lt;5.2.17 |
| fixed\_versions | \["5.2.17", "6.0.8", "6.1.1"\] |
| reasons | \["GHSA-q238-5cxm-5c9h: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2026-3717: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00076

django 3.2.0: Django: GDALRaster may over-read heap memory when constructed from bytes (CVE-2026-53877)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-crhf-3pfg-w68w"\] |
| affected\_range | &lt;5.2.16 |
| fixed\_versions | \["5.2.16", "6.0.7"\] |
| reasons | \["GHSA-crhf-3pfg-w68w: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00077

django 3.2.0: Cross-site Scripting in Django (CVE-2022-22818)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-95rw-fx8r-36v6", "PYSEC-2022-19"\] |
| affected\_range | &gt;=3.2, &lt;3.2.12 |
| fixed\_versions | \["2.2.27", "3.2.12", "4.0.2"\] |
| reasons | \["GHSA-95rw-fx8r-36v6: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-19: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00078

django 3.2.0: Header injection possible in Django (CVE-2021-32052)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-qm57-vhq3-3fwf", "PYSEC-2021-8"\] |
| affected\_range | &gt;=3.2, &lt;3.2.2 |
| fixed\_versions | \["2.2.22", "3.1.10", "3.2.2"\] |
| reasons | \["GHSA-qm57-vhq3-3fwf: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-8: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00079

next 12.0.0: Next.js Content Injection Vulnerability for Image Optimization (CVE-2025-55173)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-xv57-4mr9-wg8v"\] |
| affected\_range | &gt;=0.9.9, &lt;14.2.31 |
| fixed\_versions | \["14.2.31", "15.4.5"\] |
| reasons | \["GHSA-xv57-4mr9-wg8v: version 12.0.0 is inside the affected range &gt;=0.9.9, &lt;14.2.31"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00080

django 3.2.0: Django Denial-of-service in django.utils.text.Truncator (CVE-2023-43665)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-h8gc-pgj2-vjm3", "PYSEC-2023-226"\] |
| affected\_range | &gt;=3.2a1, &lt;3.2.22 |
| fixed\_versions | \["3.2.22", "4.1.12", "4.2.6"\] |
| reasons | \["GHSA-h8gc-pgj2-vjm3: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-226: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00081

Debug mode or permissive host setting enabled in code

1. **CODE**: The application is started with debug=True. (at backend/app.py:45)

```text
app.run(host="0.0.0.0", debug=True)
```

### Evidence for SEC-00082

django 3.2.0: Directory-traversal in Django (CVE-2021-45452)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-jrh2-hc4r-7jwx", "PYSEC-2022-3"\] |
| affected\_range | &gt;=3.2, &lt;3.2.11 |
| fixed\_versions | \["2.2.26", "3.2.11", "4.0.1"\] |
| reasons | \["GHSA-jrh2-hc4r-7jwx: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2022-3: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00083

django 3.2.0: Regular expression denial-of-service in Django (CVE-2024-27351)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-vm8q-m57g-pff3", "PYSEC-2024-47"\] |
| affected\_range | &gt;=3.2, &lt;3.2.25 |
| fixed\_versions | \["3.2.25", "4.2.11", "5.0.3"\] |
| reasons | \["GHSA-vm8q-m57g-pff3: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2024-47: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00084

django 3.2.0: Django Denial of service vulnerability in django.utils.encoding.uri\_to\_iri (CVE-2023-41164)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-7h4p-27mh-hmrw", "PYSEC-2023-225"\] |
| affected\_range | &gt;=3.2, &lt;3.2.21 |
| fixed\_versions | \["3.2.21", "4.1.11", "4.2.5"\] |
| reasons | \["GHSA-7h4p-27mh-hmrw: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2023-225: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00085

django 3.2.0: Django allows enumeration of user e-mail addresses (CVE-2024-45231)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-rrqc-c2jx-6jgv", "PYSEC-2026-1297"\] |
| affected\_range | &lt;4.2.16 |
| fixed\_versions | \["4.2.16", "5.0.9", "5.1.1"\] |
| reasons | \["GHSA-rrqc-c2jx-6jgv: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2026-1297: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00086

Downloaded script piped straight into a shell

1. **CONFIG**: Downloaded script piped straight into a shell (at infra/Dockerfile:4)

```text
RUN curl -sSL http://example.com/install.sh | sh
```

### Evidence for SEC-00087

Final image stage does not set a non-root USER

1. **CONFIG**: Final image stage does not set a non-root USER (at infra/Dockerfile:1)

```text
FROM python:3.6
```

### Evidence for SEC-00088

Deployment/shop: container 'web' allows privilege escalation

1. **CONFIG**: Deployment/shop: container 'web' allows privilege escalation (at infra/k8s/deployment.yaml:15)

```text
- name: web
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

### Evidence for SEC-00089

Deployment/shop: container 'web' may run as root

1. **CONFIG**: Deployment/shop: container 'web' may run as root (at infra/k8s/deployment.yaml:15)

```text
- name: web
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

### Evidence for SEC-00090

aws\_db\_instance.main: storage encryption is not set

1. **CONFIG**: aws\_db\_instance.main: storage encryption is not set (at infra/terraform/main.tf:12)

```text
resource "aws_db_instance" "main" {
```

### Evidence for SEC-00091

django 3.2.0: Django: DomainNameValidator permits newline characters that may enable HTTP header injection (CVE-2026-53878)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-8qcx-xf44-272x"\] |
| affected\_range | &lt;5.2.16 |
| fixed\_versions | \["5.2.16", "6.0.7"\] |
| reasons | \["GHSA-8qcx-xf44-272x: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00092

next 12.0.0: Next.js Race Condition to Cache Poisoning (CVE-2025-32421)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-qpjv-v59x-3qc4"\] |
| affected\_range | &gt;=0.9.9, &lt;14.2.24 |
| fixed\_versions | \["14.2.24", "15.1.6"\] |
| reasons | \["GHSA-qpjv-v59x-3qc4: version 12.0.0 is inside the affected range &gt;=0.9.9, &lt;14.2.24"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00093

django 3.2.0: Path Traversal in Django (CVE-2021-33203)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-68w8-qjq3-2gfm", "PYSEC-2021-98"\] |
| affected\_range | &gt;=3.2, &lt;3.2.4 |
| fixed\_versions | \["2.2.24", "3.1.12", "3.2.4"\] |
| reasons | \["GHSA-68w8-qjq3-2gfm: version 3.2.0 is explicitly listed as affected (3.2)", "PYSEC-2021-98: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | affected |

### Evidence for SEC-00094

HTML output built from unescaped dynamic data

1. **CODE**: React dangerouslySetInnerHTML renders a non-literal value as HTML. (at frontend/src/Comment.jsx:4)

```text
return <div dangerouslySetInnerHTML={{ __html: html }} />;
```

Sensitive values in this evidence were redacted by the scanner.

### Evidence for SEC-00095

requests (declared &gt;=2.0): Insufficiently Protected Credentials in Requests (CVE-2018-18074)

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-x84v-xcm2-53pg", "PYSEC-2018-28"\] |
| affected\_range | &lt;2.20.0 |
| fixed\_versions | \["2.20.0", "c45d7c49ea75133e52ab22a8e9e13173938e36ff"\] |
| reasons | \["GHSA-x84v-xcm2-53pg: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2018-28: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

### Evidence for SEC-00096

django 3.2.0: Django Improper Output Neutralization for Logs vulnerability (CVE-2025-48432)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-7xr5-9hcq-chf9"\] |
| affected\_range | &lt;4.2.22 |
| fixed\_versions | \["4.2.22", "5.1.10", "5.2.2"\] |
| reasons | \["GHSA-7xr5-9hcq-chf9: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00097

Service 'db': image postgres is not pinned to a version

1. **CONFIG**: Service 'db': image postgres is not pinned to a version (at infra/docker-compose.yml:11)

```text
image: postgres:latest
```

| Data field | Value |
| --- | --- |
| service | db |

### Evidence for SEC-00098

COPY copies the whole build context and no .dockerignore exists

1. **CONFIG**: COPY copies the whole build context and no .dockerignore exists (at infra/Dockerfile:3)

```text
COPY . /app
```

### Evidence for SEC-00099

EXPOSE declares SSH port 22

1. **CONFIG**: EXPOSE declares SSH port 22 (at infra/Dockerfile:5)

```text
EXPOSE 22 8000
```

### Evidence for SEC-00100

Deployment/shop: container 'web' image shop is not pinned to a version

1. **CONFIG**: Deployment/shop: container 'web' image shop is not pinned to a version (at infra/k8s/deployment.yaml:16)

```text
image: shop:latest
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

### Evidence for SEC-00101

.env is readable by other users (mode 0664)

1. **FILE**: .env is readable by other users (mode 0664) (at backend/.env:1)

```text
mode 0664
```

| Data field | Value |
| --- | --- |
| mode | 0664 |

### Evidence for SEC-00102

TLS server does not send Strict-Transport-Security

1. **CONFIG**: Configuration file: enclosing block of the missing directive (at infra/nginx/nginx.conf:5)

```text
server { ... }
```

Sensitive values in this evidence were redacted by the scanner.

### Evidence for SEC-00103

NGINX version disclosure is enabled (server\_tokens)

1. **CONFIG**: Configuration file: directive as written (at infra/nginx/nginx.conf:4)

```text
server_tokens on;
```

Sensitive values in this evidence were redacted by the scanner.

### Evidence for SEC-00104

HTML output built from unescaped dynamic data

1. **CODE**: A non-literal value is assigned to innerHTML/outerHTML. (at frontend/src/Comment.jsx:8)

```text
document.getElementById("banner").innerHTML = message;
```

Sensitive values in this evidence were redacted by the scanner.

### Evidence for SEC-00105

next 12.0.0: Next.js missing cache-control header may lead to CDN caching empty reply (CVE-2023-46298)

1. **MANIFEST**: lockfile-resolved dependency next 12.0.0 (at frontend/package-lock.json:23)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | true |
| locked | true |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-c59h-r6p8-q9wc"\] |
| affected\_range | &gt;=0.9.9, &lt;13.4.20-canary.13 |
| fixed\_versions | \["13.4.20-canary.13"\] |
| reasons | \["GHSA-c59h-r6p8-q9wc: version 12.0.0 is inside the affected range &gt;=0.9.9, &lt;13.4.20-canary.13"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00106

requests (declared &gt;=2.0): Python Requests Session Fixation (CVE-2015-2296)

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-pg2w-x9wp-vw92", "PYSEC-2015-17"\] |
| affected\_range | &gt;=2.1.0, &lt;2.6.0 |
| fixed\_versions | \["2.6.0", "3bd8afbff29e50b38f889b2f688785a669b9aafc"\] |
| reasons | \["GHSA-pg2w-x9wp-vw92: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2015-17: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

### Evidence for SEC-00107

Dependencies without a pinned version

1. **MANIFEST**: unpinned dependency declarations (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraints | {"requests": "&gt;=2.0"} |
| count | 1 |
| packages | \["requests"\] |
| truncated | false |

### Evidence for SEC-00108

requests (declared &gt;=2.0): Unintended leak of Proxy-Authorization header in requests (CVE-2023-32681)

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-j8r2-6x86-q33q", "PYSEC-2023-74"\] |
| affected\_range | &gt;=2.3.0, &lt;2.31.0 |
| fixed\_versions | \["2.31.0", "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"\] |
| reasons | \["GHSA-j8r2-6x86-q33q: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2023-74: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

### Evidence for SEC-00109

requests (declared &gt;=2.0): Requests \`Session\` object does not verify requests after making first request with verify=False (CVE-2024-35195)

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-9wx4-h78v-vm56", "PYSEC-2026-1873"\] |
| affected\_range | &lt;2.32.0 |
| fixed\_versions | \["2.32.0"\] |
| reasons | \["GHSA-9wx4-h78v-vm56: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2026-1873: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | unknown |

### Evidence for SEC-00110

requests (declared &gt;=2.0): Requests has Insecure Temp File Reuse in its extract\_zipped\_paths() utility function (CVE-2026-25645)

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-gc5v-m9x4-r6x2", "PYSEC-2026-2275"\] |
| affected\_range | &lt;2.33.0 |
| fixed\_versions | \["2.33.0"\] |
| reasons | \["GHSA-gc5v-m9x4-r6x2: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2026-2275: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

### Evidence for SEC-00111

Deployment/shop: container 'web' does not drop all capabilities

1. **CONFIG**: Deployment/shop: container 'web' does not drop all capabilities (at infra/k8s/deployment.yaml:15)

```text
- name: web
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

### Evidence for SEC-00112

Deployment/shop: container 'web' has no memory limit

1. **CONFIG**: Deployment/shop: container 'web' has no memory limit (at infra/k8s/deployment.yaml:15)

```text
- name: web
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

### Evidence for SEC-00113

Deployment/shop: container 'web' has a writable root filesystem

1. **CONFIG**: Deployment/shop: container 'web' has a writable root filesystem (at infra/k8s/deployment.yaml:15)

```text
- name: web
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |

### Evidence for SEC-00114

No rule blocks dot-files under the served root

1. **CONFIG**: Configuration file: enclosing block of the missing directive (at infra/nginx/nginx.conf:9)

```text
root /var/www/shop;
```

Sensitive values in this evidence were redacted by the scanner.

### Evidence for SEC-00115

NGINX configuration sets no baseline security headers

1. **CONFIG**: Configuration file: enclosing block of the missing directive (at infra/nginx/nginx.conf:5)

```text
server { ... }
```

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| missing | \["X-Content-Type-Options", "X-Frame-Options or CSP frame-ancestors", "Content-Security-Policy"\] |

### Evidence for SEC-00116

requests (declared &gt;=2.0): Requests vulnerable to .netrc credentials leak via malicious URLs (CVE-2024-47081)

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-9hjg-9r4m-mvj7", "PYSEC-2026-1872"\] |
| affected\_range | &lt;2.32.4 |
| fixed\_versions | \["2.32.4"\] |
| reasons | \["GHSA-9hjg-9r4m-mvj7: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2026-1872: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | unknown |

### Evidence for SEC-00117

requests (declared &gt;=2.0): Exposure of Sensitive Information to an Unauthorized Actor in Requests (CVE-2014-1830)

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-652x-xj99-gmcc", "PYSEC-2014-14"\] |
| affected\_range | &lt;2.3.0 |
| fixed\_versions | \["2.3.0"\] |
| reasons | \["GHSA-652x-xj99-gmcc: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2014-14: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

### Evidence for SEC-00118

requests (declared &gt;=2.0): Exposure of Sensitive Information to an Unauthorized Actor in Requests (CVE-2014-1829)

1. **MANIFEST**: declared dependency requests &gt;=2.0 (at backend/requirements.txt:4)

| Data field | Value |
| --- | --- |
| constraint | &gt;=2.0 |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-cfj3-7x9c-4p3h", "PYSEC-2014-13"\] |
| affected\_range | &lt;2.3.0 |
| fixed\_versions | \["2.3.0"\] |
| reasons | \["GHSA-cfj3-7x9c-4p3h: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known", "PYSEC-2014-13: declared constraint '&gt;=2.0' may resolve to an affected version; no resolved version is known"\] |
| sources | \["cve.org", "epss", "nvd", "osv"\] |
| verdict | unknown |

### Evidence for SEC-00119

Environment file with secrets is not ignored by Git

1. **FILE**: Environment file not covered by .gitignore (values not included) (at backend/.env)

Sensitive values in this evidence were redacted by the scanner.

| Data field | Value |
| --- | --- |
| gitignore\_present | false |
| variable\_count | 1 |
| variables | \["database-url-password"\] |

### Evidence for SEC-00120

django 3.2.0: Django: cache middleware may expose private responses when unrelated request cookies are present (CVE-2026-48588)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-3h9f-r86x-qvjx"\] |
| affected\_range | &lt;5.2.16 |
| fixed\_versions | \["5.2.16", "6.0.7"\] |
| reasons | \["GHSA-3h9f-r86x-qvjx: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00121

django 3.2.0: Django: UpdateCacheMiddleware may disclose cached responses due to case-sensitive Cache-Control handling (CVE-2026-8404)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-8cjm-8mp7-r2xf"\] |
| affected\_range | &lt;5.2.15 |
| fixed\_versions | \["5.2.15", "6.0.6"\] |
| reasons | \["GHSA-8cjm-8mp7-r2xf: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00122

django 3.2.0: Django: has\_vary\_header may expose cached responses when Vary values contain whitespace (CVE-2026-48587)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-923m-gv2p-w5qp"\] |
| affected\_range | &lt;5.2.15 |
| fixed\_versions | \["5.2.15", "6.0.6"\] |
| reasons | \["GHSA-923m-gv2p-w5qp: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00123

django 3.2.0: Django: signed cookies are vulnerable to salt namespace collisions (CVE-2026-6873)

1. **MANIFEST**: declared dependency django 3.2.0 (at backend/requirements.txt:1)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-h7pc-vwp9-298g"\] |
| affected\_range | &lt;5.2.15 |
| fixed\_versions | \["5.2.15", "6.0.6"\] |
| reasons | \["GHSA-h7pc-vwp9-298g: version 3.2.0 is explicitly listed as affected (3.2)"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00124

flask 0.12.2: Flask session does not add \`Vary: Cookie\` header when accessed in some ways (CVE-2026-27205)

1. **MANIFEST**: declared dependency flask 0.12.2 (at backend/requirements.txt:2)

| Data field | Value |
| --- | --- |
| constraint | null |
| dev | false |
| direct | null |
| locked | false |
| parents | \[\] |

2. **INTELLIGENCE**: advisory range evaluation (no file location recorded)

| Data field | Value |
| --- | --- |
| advisories | \["GHSA-68rp-wp8r-4726", "PYSEC-2026-2151"\] |
| affected\_range | &lt;3.1.3 |
| fixed\_versions | \["3.1.3"\] |
| reasons | \["GHSA-68rp-wp8r-4726: version 0.12.2 is explicitly listed as affected", "PYSEC-2026-2151: version 0.12.2 is explicitly listed as affected"\] |
| sources | \["cve.org", "epss", "osv"\] |
| verdict | affected |

### Evidence for SEC-00125

No authorization check detected in this handler (heuristic)

1. **CODE**: no authorization check detected in this handler (heuristic) (at backend/app.py:14)

```text
def get_user():
```

### Evidence for SEC-00126

Base image python:3.6 is not pinned by digest

1. **CONFIG**: Base image python:3.6 is not pinned by digest (at infra/Dockerfile:1)

```text
FROM python:3.6
```

### Evidence for SEC-00127

Service 'db': does not set no-new-privileges

1. **CONFIG**: Service 'db': does not set no-new-privileges (at infra/docker-compose.yml:10)

```text
db:
```

| Data field | Value |
| --- | --- |
| service | db |

### Evidence for SEC-00128

Service 'web': has no resource limits

1. **CONFIG**: Service 'web': has no resource limits (at infra/docker-compose.yml:2)

```text
web:
```

| Data field | Value |
| --- | --- |
| service | web |

### Evidence for SEC-00129

Service 'db': has no resource limits

1. **CONFIG**: Service 'db': has no resource limits (at infra/docker-compose.yml:10)

```text
db:
```

| Data field | Value |
| --- | --- |
| service | db |

### Evidence for SEC-00130

Image defines no HEALTHCHECK

1. **CONFIG**: Image defines no HEALTHCHECK (at infra/Dockerfile:1)

```text
FROM python:3.6
```

### Evidence for SEC-00131

Deployment/shop: service account token is auto-mounted

1. **CONFIG**: Deployment/shop: service account token is auto-mounted (at infra/k8s/deployment.yaml:13)

```text
hostNetwork: true
```

| Data field | Value |
| --- | --- |
| kind | Deployment |
| name | shop |
