# Reporting audit

Renderers: `src/vulnix/reporting/` (HTML, JSON, Markdown, SARIF 2.1.0). Tests: 143 in `tests/unit/test_reporting_*`
plus `test_reports_in_all_formats_agree` and `test_no_secret_value_reaches_any_output_format` end to end.
Examples from a real scan of the fixture project with live intelligence: `reports/examples/vulnerable_app.{html,json,md,sarif}`.

## The 24 per-finding items

All 24 are rendered for every finding in HTML and Markdown, from one shared builder
(`reporting/finding_view.py`), so the two formats cannot drift apart: id, title, severity, confidence, affected
asset, affected component, vulnerability category and finding class, CWE, OWASP, MITRE ATT&CK, CAPEC, related
CVE/GHSA/OSV ids, CVSS score with vector, version and source, EPSS score, percentile and date, KEV status,
public exploit availability, attack scenario, attack type, prerequisites, CIA impact with its basis, business
impact, technical evidence, remediation, references and source attribution.

Missing data is shown as "not available", "no verified mapping", "none recorded", "not listed" or "not scored".
When no intelligence is attached the KEV row says "not applicable" or "not available" rather than "not listed",
because "not listed" would claim a lookup that did not happen.

Dependency findings add ecosystem, package, installed version (or "unknown: declared range …"), affected range,
fixed versions, direct/transitive and dependency path. Live findings add the affected URL, the recorded
request/response data, how it was observed and a limitations line.

## Structure

Seventeen sections in the required order. The executive summary gives totals, severity counts, counts per class,
top five risks, KEV-related findings, findings with public exploit references, most affected components,
remediation priorities, and an explicit statement when a scan is partial. Findings are separated into five
classes (confirmed vulnerabilities, potential vulnerabilities, configuration weaknesses, informational findings,
intelligence-only indicators), and every card carries its class as a text badge.

## Verified on a real scan

| Check | Result |
|---|---|
| Sections present in HTML | 17, in order |
| Findings in JSON / SARIF results / ids present in HTML and Markdown | 131 / 131 / all |
| Severity and class counts identical across formats | yes (`test_reporting_consistency.py`, 13 tests) |
| Scripts or external resources in HTML | none |
| Fixture secrets in any format | none |
| Rendering twice | byte-identical |
| EPSS wording | "estimated probability of exploitation in the next 30 days"; never called severity |
| Exploit caveat | present wherever an exploit is listed |

## Defects found and fixed

* SARIF reported `executionSuccessful: true` for a partial scan with a failed module.
* HTML and Markdown silently omitted rows when data was missing.
* An ATT&CK id containing markup would have been turned into a link target (the text was escaped, so it was not
  exploitable); ids must now be well-formed to be linked.
* Reports predated the attack profile, class, provenance and risk "not known" fields; all four formats now carry
  them, and the JSON exposes the flat keys requested for integrations.

## Limits

* SARIF is checked structurally by 23 tests but not validated against the official JSON schema (no schema
  validator dependency).
* Evidence is printed twice in HTML and Markdown (card and evidence section); the 131-finding example is 1.7 MB.
* The reproduction line restates recorded evidence; when a scanner did not record the HTTP method it says so.
* Older stored scans without an attack profile still render; their class is derived at report time and labelled
  as such.
