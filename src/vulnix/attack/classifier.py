"""Attack Impact Classification Engine.

Turns a finding's evidence-backed facts (CWE ids, CVSS vector, advisory text, intelligence flags,
status) into: what kind of statement the finding makes, the attack type, framework mappings,
prerequisites, a conditional attack scenario and the potential impact.

Rules it follows:

* Mappings come from the catalog only. No catalog entry -> the framework is listed under
  ``unmapped`` ("no verified mapping"), never guessed.
* CIA impact and prerequisites prefer the CVSS vector published for the CVE (stated source);
  otherwise the typical values for the weakness, labelled as typical.
* A vulnerable dependency is never described as remotely exploitable on the strength of a version
  match; a public exploit never changes severity or class; KEV and EPSS are reported as what they
  are (observed exploitation in the wild / estimated exploitation probability).
"""

from __future__ import annotations

import re

from vulnix.attack import catalog as C
from vulnix.models import AttackProfile, Category, Finding, FindingClass, FindingStatus, Severity

_CONFIG_CATEGORIES = {
    Category.HTTP_SECURITY, Category.COOKIE_SECURITY, Category.CORS, Category.TLS, Category.WEB_SERVER,
    Category.SERVER_CONFIG, Category.INFRASTRUCTURE, Category.HOST,
}
_LEVEL = {"H": "HIGH", "L": "LOW", "N": "NONE", "P": "LOW", "C": "HIGH"}  # P/C are CVSS v2 Partial/Complete
_AV = {"N": "Reachable over the network", "A": "Requires access to the adjacent network",
       "L": "Requires local access to the system", "P": "Requires physical access"}
_PR = {"N": "No privileges required", "L": "Requires a low-privileged account", "H": "Requires a high-privileged account"}
_UI = {"N": "No user interaction required", "R": "Requires a user to take an action", "P": "Requires passive user interaction",
       "A": "Requires active user interaction"}
_AC = {"L": "Low attack complexity", "H": "High attack complexity: conditions beyond the attacker's control must hold"}


def cwe_number(cwe: str) -> int | None:
    m = re.fullmatch(r"CWE-(\d+)", cwe.strip().upper())
    return int(m.group(1)) if m else None


def parse_cvss_vector(vector: str | None) -> dict[str, str]:
    """Metric -> value for CVSS v2, v3.x or v4.0 vectors ({} when absent or unparsable)."""
    if not vector:
        return {}
    out: dict[str, str] = {}
    for part in vector.split("/"):
        key, sep, value = part.partition(":")
        if sep and key and value and key != "CVSS":
            out[key] = value
    return out


def finding_class(finding: Finding) -> FindingClass:
    if finding.status is FindingStatus.UNVERIFIED_ADVISORY:
        return FindingClass.INTELLIGENCE_ONLY
    if finding.status is FindingStatus.NOT_AFFECTED:
        return FindingClass.INFORMATIONAL  # kept for traceability only: never a vulnerability
    if finding.severity is Severity.INFO:
        return FindingClass.INFORMATIONAL
    if finding.category in _CONFIG_CATEGORIES and finding.rule_id != "RUNTIME-CVE":
        return FindingClass.CONFIGURATION_WEAKNESS
    if finding.status in (FindingStatus.CONFIRMED, FindingStatus.RUNTIME_EXPOSURE_CONFIRMED):
        return FindingClass.CONFIRMED_VULNERABILITY
    return FindingClass.POTENTIAL_VULNERABILITY


def _where(finding: Finding) -> str:
    for e in finding.evidence:
        if e.file:
            return f"{e.file}:{e.line}" if e.line else e.file
    return finding.target


def _business_impact(cia: dict[str, str], basis: str | None, cls: FindingClass) -> str:
    phrases = []
    wording = {
        "confidentiality": ("exposure of data the system holds", "limited exposure of data"),
        "integrity": ("unauthorized modification of data or behaviour", "limited unauthorized modification"),
        "availability": ("loss of service availability", "reduced service availability"),
    }
    for aspect, (high, low) in wording.items():
        level = cia.get(aspect)
        if level == "HIGH":
            phrases.append(high)
        elif level == "LOW":
            phrases.append(low)
    if not phrases:
        if all(cia.get(a) == "NONE" for a in wording):
            return "No direct impact on confidentiality, integrity or availability by itself; it weakens a defence that limits other flaws."
        return "The impact on confidentiality, integrity and availability could not be determined from the available evidence."
    lead = {
        FindingClass.CONFIRMED_VULNERABILITY: "If exploited, this could lead to ",
        FindingClass.POTENTIAL_VULNERABILITY: "If the weakness is real and reachable, it could lead to ",
        FindingClass.CONFIGURATION_WEAKNESS: "Under the stated conditions this configuration could contribute to ",
        FindingClass.INFORMATIONAL: "On its own this is informational; in combination with other flaws it could contribute to ",
        FindingClass.INTELLIGENCE_ONLY: "If this component turns out to be affected, the advisory describes a flaw that could lead to ",
    }[cls]
    return lead + ", ".join(phrases) + (f" (rating basis: {basis})." if basis else ".")


def classify(finding: Finding) -> AttackProfile:
    """Build the attack profile of one finding from its evidence-backed fields."""
    cls = finding_class(finding)
    profile = AttackProfile(finding_class=cls)
    intel = finding.intel
    profile.exploit_available = bool(intel and intel.public_exploits)
    profile.known_exploited = bool(intel and intel.known_exploited)

    numbers = [n for n in (cwe_number(c) for c in finding.cwe_ids) if n is not None]
    known = [(n, C.WEAKNESSES[n]) for n in numbers if n in C.WEAKNESSES]
    primary = known[0][1] if known else None
    where = _where(finding)
    is_dependency = finding.rule_id in ("DEP-VULN", "RUNTIME-CVE")

    # ---- type / attack type
    if primary is not None:
        profile.vulnerability_type, profile.attack_type = primary.vulnerability_type, primary.attack_type
        profile.mapping_basis.append(f"CWE-{known[0][0]} ({primary.vulnerability_type})")
    else:
        fallback = C.CATEGORY_FALLBACK[finding.category.value]
        profile.vulnerability_type, profile.attack_type = fallback
        profile.mapping_basis.append(
            "category only: " + ("the finding carries no CWE" if not numbers else f"no catalog entry for {', '.join(finding.cwe_ids)}")
        )
    if is_dependency:
        inner = profile.vulnerability_type if primary is not None else None
        profile.vulnerability_type = "Vulnerable Dependency" + (f" ({inner})" if inner else "")
        profile.attack_type = "Component Exploitation" + (f": {primary.attack_type}" if primary else "")

    # ---- framework mappings
    capec: list[int] = []
    techniques: list[str] = []
    for n, weakness in known:
        capec += [c for c in weakness.capec if c not in capec]
        for t in weakness.attack:
            if t == "T1190" and not (weakness.server_side or is_dependency):
                continue
            if t not in techniques:
                techniques.append(t)
    override_type = None
    for prefix, override in C.RULE_OVERRIDES:
        if finding.rule_id.startswith(prefix):
            if "capec" in override:
                capec = list(override["capec"])  # type: ignore[arg-type]
            if "attack" in override:
                techniques = list(override["attack"])  # type: ignore[arg-type]
            override_type = override.get("vulnerability_type", override_type)
            if "attack_type" in override:
                profile.attack_type = str(override["attack_type"])
            profile.mapping_basis.append(f"rule {finding.rule_id}")
    if override_type and not is_dependency:
        profile.vulnerability_type = str(override_type)

    vector = parse_cvss_vector(intel.cvss_vector if intel else None)
    if is_dependency and "T1190" in techniques and vector.get("AV") not in (None, "N"):
        techniques.remove("T1190")  # not network-exploitable according to the published vector
    profile.capec = [f"CAPEC-{c}: {C.CAPEC[c]}" for c in capec]
    profile.mitre_attack = [f"{t}: {C.ATTACK[t]}" for t in techniques]

    for code, (name, cwes) in C.OWASP_2021.items():
        if any(n in cwes for n in numbers):
            profile.owasp.append(f"{code}:2021 {name}")
    if finding.category is Category.DEPENDENCY or finding.rule_id == "RUNTIME-CVE":
        label = "A06:2021 Vulnerable and Outdated Components"
        if label not in profile.owasp:
            profile.owasp.insert(0, label)
    if finding.component.value == "Backend" or finding.category is Category.CORS:
        profile.owasp_api = list(dict.fromkeys(C.OWASP_API_2023[n] for n in numbers if n in C.OWASP_API_2023))
    if profile.owasp:
        profile.mapping_basis.append("OWASP Top 10 2021 CWE mapping")
    else:
        profile.unmapped.append("OWASP Top 10: no category lists this weakness")
    if not profile.capec:
        profile.unmapped.append("CAPEC: no verified attack-pattern mapping")
    if not profile.mitre_attack:
        profile.unmapped.append("MITRE ATT&CK: no verified technique mapping (ATT&CK describes adversary behaviour, not every software weakness)")

    # ---- CIA and prerequisites: published CVSS vector first, typical values otherwise
    cia_keys = (("C", "VC"), ("I", "VI"), ("A", "VA"))
    if vector and any(vector.get(k3) or vector.get(k4) for k3, k4 in cia_keys):
        for aspect, (k3, k4) in zip(("confidentiality", "integrity", "availability"), cia_keys, strict=True):
            profile.cia[aspect] = _LEVEL.get(vector.get(k3) or vector.get(k4) or "", "UNKNOWN")
        profile.cia_basis = f"CVSS vector from {intel.cvss_source}" if intel and intel.cvss_source else "published CVSS vector"
        for table, key in ((_AV, "AV"), (_AC, "AC"), (_PR, "PR"), (_UI, "UI")):
            text = table.get(vector.get(key, ""))
            if text:
                profile.prerequisites.append(f"{text} (CVSS {key}:{vector[key]})")
        if vector.get("Au"):  # CVSS v2
            profile.prerequisites.append({"N": "No authentication required", "S": "Requires authentication",
                                          "M": "Requires multiple authentications"}.get(vector["Au"], "") + f" (CVSS Au:{vector['Au']})")
    elif primary is not None:
        profile.cia = dict(zip(("confidentiality", "integrity", "availability"), primary.cia, strict=True))
        profile.cia_basis = f"typical impact of {primary.vulnerability_type}; not measured for this target"
    else:
        profile.cia = {"confidentiality": "UNKNOWN", "integrity": "UNKNOWN", "availability": "UNKNOWN"}
    if primary is not None and not is_dependency:
        profile.prerequisites += [p for p in primary.prerequisites if p not in profile.prerequisites]

    # ---- scenario and impact
    if is_dependency:
        summary = finding.description.split(". ")[0].rstrip(".") if finding.description else "a published vulnerability"
        component = f"{finding.package} {finding.package_version or ''}".strip()
        profile.attack_scenario = (
            f"{component} is affected by a published vulnerability ({', '.join(finding.cve_ids) or 'see advisory'}): {summary}. "
            "An attacker would need to reach application functionality that exercises the vulnerable code in this component. "
            + ("The version was reported by the running service. " if finding.status is FindingStatus.RUNTIME_EXPOSURE_CONFIRMED
               else "Whether this application calls the vulnerable code path was not analysed. ")
        )
        profile.prerequisites.append("The application must use the vulnerable functionality of the component (reachability not analysed)")
        if cls is FindingClass.INTELLIGENCE_ONLY:
            profile.prerequisites.insert(0, "The installed version must actually fall in the affected range (not established)")
        profile.potential_impact = list(primary.impacts) if primary else ["Depends on the vulnerability; see the advisory"]
    elif primary is not None:
        profile.attack_scenario = primary.scenario.format(where=where)
        profile.potential_impact = list(primary.impacts)
    else:
        profile.attack_scenario = finding.impact or finding.description or "No attack scenario can be stated from the available evidence."
        profile.potential_impact = [finding.impact] if finding.impact else []
    if cls is FindingClass.POTENTIAL_VULNERABILITY and not is_dependency:
        profile.attack_scenario += " This is a static or heuristic match: exploitability has not been demonstrated."
    if profile.known_exploited:
        profile.attack_scenario += " CISA lists this CVE as exploited in the wild (KEV), which confirms attacker interest, not that this target is vulnerable."
    elif profile.exploit_available:
        profile.attack_scenario += " Public exploit code is referenced in Exploit-DB; that does not establish that it works against this target."
    profile.business_impact = _business_impact(profile.cia, profile.cia_basis, cls)
    return profile


def provenance(finding: Finding) -> list[dict[str, str]]:
    """Which source contributed which part of the finding."""
    out = [{"source": f"vulnix:{finding.scanner or 'scanner'}", "contributed": "detection and evidence", "reference": finding.rule_id}]
    intel = finding.intel
    if intel is None:
        return out
    sources = {s.lower() for s in intel.sources}
    for advisory in intel.advisory_ids:
        origin = "GitHub Advisory Database" if advisory.startswith("GHSA-") else "OSV.dev"
        url = f"https://github.com/advisories/{advisory}" if advisory.startswith("GHSA-") else f"https://osv.dev/vulnerability/{advisory}"
        out.append({"source": origin, "contributed": "affected version range, fixed versions", "reference": url})
    for cve in finding.cve_ids:
        if "nvd" in sources:
            out.append({"source": "NVD", "contributed": "CVSS, CWE, CPE configurations", "reference": f"https://nvd.nist.gov/vuln/detail/{cve}"})
        if "cve.org" in sources:
            out.append({"source": "CVE.org" + (f" (CNA: {intel.cna})" if intel.cna else ""), "contributed": "official record, CNA attribution",
                        "reference": f"https://www.cve.org/CVERecord?id={cve}"})
    if intel.epss_score is not None:
        out.append({"source": "FIRST EPSS", "contributed": f"exploitation probability ({intel.epss_date or 'date n/a'})",
                    "reference": "https://www.first.org/epss/"})
    if intel.known_exploited:
        out.append({"source": "CISA KEV", "contributed": "known exploitation, required action, due date",
                    "reference": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"})
    for exploit in intel.public_exploits:
        url = exploit.get("url") or (f"https://www.exploit-db.com/exploits/{exploit['edb_id']}" if exploit.get("edb_id") else "")
        out.append({"source": "Exploit-DB", "contributed": "public exploit metadata", "reference": str(url)})
    return out


def enrich(finding: Finding) -> Finding:
    finding.attack = classify(finding)
    finding.source_provenance = provenance(finding)
    return finding
