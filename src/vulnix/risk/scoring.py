"""Transparent risk prioritisation.

The score is *additional* to the original severity/CVSS, never a replacement: reports show
both. Every component of the score is recorded in ``Risk.factors`` with a rationale line.

    score = (base * 0.60 + exploitation + exposure) * evidence_multiplier * business_multiplier

* base (0-100): CVSS base score x 10 when a CVSS score exists, otherwise the scanner severity
* exploitation (0-30): CISA KEV = 30; else max(EPSS x 30, public exploit 12 / verified 15)
* exposure (0-10): how reachable the weakness is, from the evidence actually collected
* evidence multiplier: confidence and finding status (a pattern match is not a confirmed flaw)
* business multiplier: operator-declared criticality (0.9 / 1.0 / 1.1)
"""

from __future__ import annotations

from vulnix.models import Category, Confidence, Finding, FindingStatus, Risk, Severity

SEVERITY_BASE = {Severity.CRITICAL: 95.0, Severity.HIGH: 75.0, Severity.MEDIUM: 50.0, Severity.LOW: 25.0, Severity.INFO: 5.0}
CONFIDENCE_MULT = {Confidence.HIGH: 1.0, Confidence.MEDIUM: 0.85, Confidence.LOW: 0.65}
STATUS_MULT = {
    FindingStatus.CONFIRMED: 1.0,
    FindingStatus.RUNTIME_EXPOSURE_CONFIRMED: 1.0,
    FindingStatus.POTENTIAL: 0.85,
    FindingStatus.UNVERIFIED_ADVISORY: 0.6,
    FindingStatus.NOT_AFFECTED: 0.0,
}
BUSINESS_MULT = {"low": 0.9, "normal": 1.0, "high": 1.1}
LIVE_CATEGORIES = {Category.HTTP_SECURITY, Category.COOKIE_SECURITY, Category.CORS, Category.TLS, Category.WEB_SERVER}


def priority_for(score: float) -> str:
    if score >= 80:
        return "P1"
    if score >= 60:
        return "P2"
    if score >= 35:
        return "P3"
    return "P4"


def score_finding(finding: Finding, *, internet_facing: bool | None = None, business_criticality: str = "normal") -> Risk:
    """Compute the prioritisation score. ``internet_facing`` is None when unknown."""
    rationale: list[str] = []
    factors: dict[str, float] = {}
    unknowns: list[str] = []
    intel = finding.intel
    has_cve = bool(finding.cve_ids)

    if intel and intel.cvss_score is not None:
        base = intel.cvss_score * 10
        rationale.append(f"Base {base:.0f}/100 from CVSS {intel.cvss_score:.1f} ({intel.cvss_source or 'source unknown'})")
    else:
        base = SEVERITY_BASE[finding.severity]
        rationale.append(f"Base {base:.0f}/100 from scanner severity {finding.severity.value} (no CVSS score)")
        if has_cve:
            unknowns.append("CVSS score unavailable for this CVE: base taken from the advisory/scanner severity label")
    factors["base"] = round(base, 2)

    exploitation = 0.0
    if intel:
        if intel.known_exploited:
            exploitation = 30.0
            rationale.append("+30 exploitation: listed in CISA KEV (exploited in the wild)")
        else:
            epss_part = (intel.epss_score or 0.0) * 30
            exploit_part = 0.0
            if intel.public_exploits:
                verified = any(e.get("verified") for e in intel.public_exploits)
                exploit_part = 15.0 if verified else 12.0
            exploitation = max(epss_part, exploit_part)
            if exploitation and epss_part >= exploit_part:
                rationale.append(f"+{exploitation:.1f} exploitation: EPSS {intel.epss_score:.3f} probability of exploitation in 30 days")
            elif exploitation:
                rationale.append(
                    f"+{exploitation:.0f} exploitation: public exploit metadata exists in Exploit-DB "
                    "(availability of an exploit does not prove this target is exploitable)"
                )
        if intel.cvss_vector:
            rationale.append(
                "Attack prerequisites (privileges, user interaction, complexity) are already part of the CVSS base "
                f"score ({intel.cvss_vector}); they are not counted a second time"
            )
        if has_cve and intel.epss_score is None:
            unknowns.append("EPSS score unavailable: contributes 0 (unknown, not 'unlikely')")
        if finding.status is FindingStatus.UNVERIFIED_ADVISORY and (intel.public_exploits or intel.known_exploited):
            rationale.append(
                "Exploit intelligence is included, but applicability to this target is unconfirmed, so the evidence "
                "multiplier below reduces its weight"
            )
    elif has_cve:
        unknowns.append("No intelligence available for this CVE (sources not synchronized or offline)")
    if finding.package and not finding.package_version and finding.category is Category.DEPENDENCY:
        unknowns.append("Installed version unknown: only a declared range is available")
    factors["exploitation"] = round(exploitation, 2)

    if finding.status is FindingStatus.RUNTIME_EXPOSURE_CONFIRMED:
        exposure = 10.0
        rationale.append("+10 exposure: vulnerable component observed on the running target")
    elif finding.category in LIVE_CATEGORIES:
        if internet_facing is False:
            exposure = 4.0
            rationale.append("+4 exposure: observed on a live target on a private network")
        else:
            exposure = 7.0
            rationale.append("+7 exposure: observed on a live, network-reachable target")
    elif finding.category in (Category.SERVER_CONFIG, Category.INFRASTRUCTURE, Category.HOST):
        exposure = 4.0
        rationale.append("+4 exposure: deployment/configuration weakness (reachability not verified)")
    else:
        exposure = 2.0
        rationale.append("+2 exposure: found in source/manifests only; deployment and reachability not verified")
    factors["exposure"] = exposure

    evidence_mult = CONFIDENCE_MULT[finding.confidence] * STATUS_MULT[finding.status]
    factors["evidence_multiplier"] = round(evidence_mult, 3)
    rationale.append(
        f"x{evidence_mult:.2f} evidence: confidence {finding.confidence.value}, status {finding.status.value}"
    )
    business_mult = BUSINESS_MULT.get(business_criticality, 1.0)
    factors["business_multiplier"] = business_mult
    if business_mult != 1.0:
        rationale.append(f"x{business_mult:.1f} business impact: asset criticality declared '{business_criticality}'")

    score = min(100.0, max(0.0, (base * 0.60 + exploitation + exposure) * evidence_mult * business_mult))
    score = round(score, 1)
    return Risk(score=score, priority=priority_for(score), rationale=rationale, factors=factors, unknowns=unknowns)
