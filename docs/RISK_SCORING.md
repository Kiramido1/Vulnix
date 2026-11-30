# Risk scoring

The risk score is a **prioritisation aid**. It is shown beside the original severity and CVSS score and never
replaces them. Implementation: `src/vulnix/risk/scoring.py`. Tests: `tests/unit/test_attack_and_risk.py`,
`tests/unit/test_foundation.py`.

## Five different things, kept separate

| Concept | Meaning | Where it appears |
|---|---|---|
| CVSS | Severity of the vulnerability itself, with its stated source and version | `intel.cvss_score`, `cvss_vector`, `cvss_source` |
| EPSS | Estimated probability of exploitation activity in the next 30 days (not severity, not "is this target vulnerable") | `intel.epss_score`, `epss_percentile`, `epss_date` |
| CISA KEV | Exploitation observed in the wild | `intel.known_exploited`, `kev_*` |
| Exploit-DB | Public exploit metadata exists | `intel.public_exploits` |
| Detection confidence | How sure Vulnix is that *this* asset is affected | `confidence`, `status`, `attack.finding_class` |

## Formula

```
score = (base × 0.60 + exploitation + exposure) × evidence × business        (clamped to 0–100)
```

| Term | Value | Rationale line |
|---|---|---|
| base (0–100) | CVSS base score × 10 when a CVSS score exists; otherwise scanner severity (CRITICAL 95, HIGH 75, MEDIUM 50, LOW 25, INFO 5) | names the CVSS source, or says no CVSS score |
| exploitation (0–30) | KEV listed → 30. Otherwise max(EPSS × 30, public exploit 12, verified exploit 15) | states which signal was used; an exploit line always adds that availability does not prove this target is exploitable |
| exposure (0–10) | runtime exposure confirmed 10; live network-reachable target 7; live target on a private network 4; deployment/config weakness 4; source or manifest only 2 | states what reachability evidence exists |
| evidence | confidence (HIGH 1.0, MEDIUM 0.85, LOW 0.65) × status (CONFIRMED / RUNTIME 1.0, POTENTIAL 0.85, UNVERIFIED_ADVISORY 0.6, NOT_AFFECTED 0) | states both |
| business | operator-declared `business_criticality`: low 0.9, normal 1.0, high 1.1 | stated when not normal |

Priority: P1 ≥ 80, P2 ≥ 60, P3 ≥ 35, P4 below.

Authentication requirements, attacker privileges, user interaction and attack complexity are part of the CVSS
base score. They are reported as prerequisites in the attack profile and are **not counted a second time**; the
rationale says so and quotes the vector.

## Missing information is stated, not defaulted

`risk.unknowns` lists every input that was unavailable, for example "CVSS score unavailable for this CVE: base
taken from the advisory/scanner severity label", "EPSS score unavailable: contributes 0 (unknown, not
'unlikely')", "Installed version unknown: only a declared range is available". Reports print them under
"Not known". A finding without a CVE has no unknowns of this kind, because CVSS/EPSS do not apply to it.

## Worked scenarios (each is a test)

| # | Scenario | Factors | Score | Priority |
|---|---|---|---|---|
| 1 | CVSS 9.8, EPSS 0.001, not in KEV, lockfile-confirmed | 98×0.6 + 0.03 + 2 | 60.8 | P2 |
| 2 | CVSS 7.5, EPSS 0.94, in KEV | 75×0.6 + 30 + 2 | 77.0 | P2, ranks above #1 |
| 3 | CVSS 9.8, verified public exploit, applicability unconfirmed (unverified advisory, low confidence) | (58.8 + 15 + 2) × 0.39 | 29.6 | P4 |
| 4 | CVSS 7.5, EPSS 0.02, no public exploit | 45 + 0.6 + 2 | 47.6 | P3 |
| 5 | Informational header finding, no CVE, live target | (3 + 0 + 7) × 1.0 | 10.0 | P4 |
| 6 | Advisory exists, package version uncertain, no CVSS/EPSS cached | (45 + 0 + 2) × 0.39, three unknowns listed | 18.3 | P4 |

Consequences worth knowing: a public exploit alone can never lift a finding to Critical (severity is untouched and
the exploitation term is capped at 15); KEV membership raises priority but does not change the finding's class
or status; an unverified advisory is damped by the evidence multiplier however alarming its intelligence is.

## Limits

The weights are judgement calls, documented here so they can be disputed; they were not calibrated against
incident data. "Internet exposure" is inferred only from the scanned target's address, and business impact is a
single operator-declared setting.
