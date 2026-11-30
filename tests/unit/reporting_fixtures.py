"""Hand-built ScanReport objects for the reporting tests (no scanner code involved)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from vulnix.core.orchestrator import ModuleResult, ScanReport
from vulnix.models import (
    AttackProfile,
    Category,
    Component,
    Confidence,
    Dependency,
    Ecosystem,
    Evidence,
    EvidenceType,
    Finding,
    FindingClass,
    FindingStatus,
    Intel,
    Risk,
    Severity,
    TechEvidence,
    Technology,
)

PLANTED_SECRET = "PLANTED-RAW-SECRET-zq81Xw"
XSS_SCRIPT = "<script>alert(1)</script>"
XSS_ATTR = '"><img src=x onerror=alert(1)>'
XSS_URL = "javascript:alert(1)"

SETTINGS: dict[str, Any] = {
    "profile": "standard", "concurrency": 8, "no_network": False, "min_severity": "INFO",
    "excludes": [".git", "node_modules"], "allow_private": False, "allow_active": False,
    "allowed_hosts": ["example.com"],
    "modules_requested": ["discovery", "dependencies", "code", "secrets", "infra", "server-config", "headers",
                          "cookies", "cors", "tls", "webserver", "exposure", "host"],
}


def mk(
    n: int, rule: str, title: str, category: Category, component: Component, severity: Severity,
    status: FindingStatus, target: str, score: float, priority: str, *, evidence: list[Evidence] | None = None,
    remediation: str = "", **extra: Any,
) -> Finding:
    return Finding(
        finding_id=f"SEC-{n:05d}", rule_id=rule, title=title, category=category, component=component,
        severity=severity, confidence=Confidence.HIGH, status=status, target=target,
        description=f"Description of {rule}.", impact=f"Impact of {rule}.",
        remediation=remediation or f"Fix {rule}.",
        evidence=evidence if evidence is not None else [Evidence(type=EvidenceType.HTTP_RESPONSE, description="observed")],
        risk=Risk(score=score, priority=priority, rationale=[f"Base {score:.0f}/100 from scanner severity {severity.value}"]),
        **extra,
    )


def log4j_intel() -> Intel:
    return Intel(
        cvss_score=10.0, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", cvss_source="NVD",
        cvss_version="3.1", cna="Apache Software Foundation", rejected_cves=["CVE-2021-99999"],
        original_severity=Severity.CRITICAL, epss_score=0.94358, epss_percentile=0.99957, epss_date="2026-11-29",
        known_exploited=True, kev_date_added="2021-12-10", kev_due_date="2021-12-24",
        kev_required_action="Apply updates per vendor instructions.", kev_ransomware="Known",
        public_exploits=[
            {"edb_id": 50592, "title": "Apache Log4j 2 - Remote Code Execution (RCE)", "type": "remote",
             "platform": "java", "verified": True},
            {"edb_id": 50590, "title": "Apache Log4j2 2.14.1 - Information Disclosure", "type": "remote",
             "platform": "java", "verified": False},
        ],
        affected_range=">=2.0-beta9,<2.15.0", fixed_versions=["2.15.0", "2.17.1"],
        advisory_ids=["GHSA-jfh8-c2jp-5v3q", "PYSEC-2021-9999"], sources=["OSV", "NVD", "KEV", "EPSS", "ExploitDB"],
    )


def profile(cls: FindingClass, vulnerability_type: str, **extra: Any) -> AttackProfile:
    """A small but complete profile; the detailed ones below override every field."""
    base: dict[str, Any] = {
        "attack_type": f"{vulnerability_type} abuse",
        "attack_scenario": f"Scenario for {vulnerability_type}.",
        "prerequisites": [f"Prerequisite of {vulnerability_type}"],
        "potential_impact": [f"Impact of {vulnerability_type}"],
        "cia": {"confidentiality": "LOW", "integrity": "NONE", "availability": "NONE"},
        "cia_basis": f"typical impact of {vulnerability_type}; not measured for this target",
        "business_impact": f"Business impact of {vulnerability_type}.",
        "mapping_basis": ["category only: the finding carries no CWE"],
        "unmapped": ["OWASP Top 10: no category lists this weakness", "CAPEC: no verified attack-pattern mapping",
                     "MITRE ATT&CK: no verified technique mapping"],
    }
    return AttackProfile(finding_class=cls, vulnerability_type=vulnerability_type, **{**base, **extra})


LOG4J_PROFILE = AttackProfile(
    finding_class=FindingClass.CONFIRMED_VULNERABILITY,
    vulnerability_type="Vulnerable Dependency (Deserialization of Untrusted Data)",
    attack_type="Component Exploitation: Object Injection",
    owasp=["A06:2021 Vulnerable and Outdated Components", "A08:2021 Software and Data Integrity Failures"],
    owasp_api=["API8:2023 Security Misconfiguration"],
    capec=["CAPEC-586: Object Injection"],
    mitre_attack=["T1190: Exploit Public-Facing Application", "T1552.001: Credentials In Files"],
    attack_scenario="log4j-core 2.14.1 is affected by CVE-2021-44228. Whether this application calls the vulnerable "
                    "code path was not analysed.",
    prerequisites=["Reachable over the network (CVSS AV:N)", "No privileges required (CVSS PR:N)"],
    potential_impact=["Remote code execution", "Full compromise of the application process"],
    cia={"confidentiality": "HIGH", "integrity": "HIGH", "availability": "HIGH"},
    cia_basis="CVSS vector from NVD",
    business_impact="If exploited, this could lead to exposure of data the system holds.",
    exploit_available=True, known_exploited=True,
    mapping_basis=["CWE-502 (Deserialization of Untrusted Data)", "OWASP Top 10 2021 CWE mapping"],
)
SQLI_PROFILE = AttackProfile(
    finding_class=FindingClass.POTENTIAL_VULNERABILITY, vulnerability_type="SQL Injection",
    attack_type="Database Injection", owasp=["A03:2021 Injection"], owasp_api=[], capec=["CAPEC-66: SQL Injection"],
    mitre_attack=["T1190: Exploit Public-Facing Application"],
    attack_scenario="An attacker who controls uid could change the query at api/db.py:40. This is a static match: "
                    "exploitability has not been demonstrated.",
    prerequisites=["The affected code must be reachable with attacker-controlled input"],
    potential_impact=["Read or modify database content"],
    cia={"confidentiality": "HIGH", "integrity": "HIGH", "availability": "LOW"},
    cia_basis="typical impact of SQL Injection; not measured for this target",
    business_impact="If the weakness is real and reachable, it could lead to exposure of data the system holds.",
    mapping_basis=["CWE-89 (SQL Injection)", "OWASP Top 10 2021 CWE mapping"],
)
SOURCE_PROVENANCE = [
    {"source": "vulnix:dependencies", "contributed": "detection and evidence", "reference": "DEP-VULN"},
    {"source": "GitHub Advisory Database", "contributed": "affected version range, fixed versions",
     "reference": "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"},
    {"source": "NVD", "contributed": "CVSS, CWE, CPE configurations",
     "reference": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"},
    {"source": "FIRST EPSS", "contributed": "exploitation probability (2026-11-29)",
     "reference": "https://www.first.org/epss/"},
    {"source": "CISA KEV", "contributed": "known exploitation, required action, due date",
     "reference": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
]
# finding number -> class of the generic profile; 1, 2 and 11 get detailed profiles, 13 has none (older stored scan)
_GENERIC: dict[int, tuple[FindingClass, str]] = {
    3: (FindingClass.POTENTIAL_VULNERABILITY, "Cross-Site Scripting"),
    4: (FindingClass.CONFIRMED_VULNERABILITY, "Hard-coded Credentials"),
    5: (FindingClass.CONFIGURATION_WEAKNESS, "Weak Transport Security"),
    6: (FindingClass.CONFIGURATION_WEAKNESS, "Information Exposure"),
    7: (FindingClass.CONFIGURATION_WEAKNESS, "Directory Listing"),
    8: (FindingClass.CONFIGURATION_WEAKNESS, "Missing Security Header"),
    9: (FindingClass.CONFIGURATION_WEAKNESS, "Insecure Cookie Attributes"),
    10: (FindingClass.CONFIGURATION_WEAKNESS, "Permissive Cross-Origin Policy"),
    12: (FindingClass.CONFIGURATION_WEAKNESS, "Insecure Host Configuration"),
    14: (FindingClass.INFORMATIONAL, "Debug Feature Enabled"),
    15: (FindingClass.POTENTIAL_VULNERABILITY, "Vulnerable Dependency"),
}
NO_PROFILE_ID = "SEC-00013"


def rich_findings() -> list[Finding]:
    findings = _base_findings()
    for n, (cls, vulnerability_type) in _GENERIC.items():
        findings[n - 1].attack = profile(cls, vulnerability_type)
    findings[0].attack = LOG4J_PROFILE.model_copy(deep=True)
    findings[0].source_provenance = [dict(p) for p in SOURCE_PROVENANCE]
    findings[0].risk.unknowns = ["Internet exposure of the affected service", "Whether the vulnerable code path is reachable"]
    findings[1].attack = SQLI_PROFILE.model_copy(deep=True)
    findings[10].attack = profile(
        FindingClass.INTELLIGENCE_ONLY, "Vulnerable Dependency", owasp=["A06:2021 Vulnerable and Outdated Components"],
        prerequisites=["The installed version must actually fall in the affected range (not established)"],
        mapping_basis=["OWASP Top 10 2021 CWE mapping"],
        unmapped=["CAPEC: no verified attack-pattern mapping", "MITRE ATT&CK: no verified technique mapping"],
    )
    findings[10].risk.unknowns = ["Installed version of lodash"]
    assert findings[12].finding_id == NO_PROFILE_ID and findings[12].attack is None
    return findings


def _base_findings() -> list[Finding]:
    c, k, s, st, e, t = Category, Component, Severity, FindingStatus, Evidence, EvidenceType
    return [
        mk(1, "DEP-VULN", "Vulnerable dependency log4j-core", c.DEPENDENCY, k.DEPENDENCY, s.CRITICAL, st.CONFIRMED,
           "Maven:org.apache.logging.log4j:log4j-core@2.14.1", 98.0, "P1",
           evidence=[e(type=t.MANIFEST, description="declared in pom.xml", file="backend/pom.xml", line=21,
                       data={"locked": False, "direct": True, "dev": False, "constraint": "2.14.1", "parents": []})],
           remediation="Upgrade log4j-core to 2.17.1 or later.", cve_ids=["CVE-2021-44228"], cwe_ids=["CWE-502"],
           package="org.apache.logging.log4j:log4j-core", package_version="2.14.1", ecosystem="Maven",
           tags=["KNOWN_EXPLOITED", "PUBLIC_EXPLOIT_AVAILABLE", "direct"], intel=log4j_intel(),
           references=["https://logging.apache.org/log4j/2.x/security.html"]),
        mk(2, "SAST-SQLI", "SQL built by string concatenation", c.SOURCE_CODE, k.BACKEND, s.CRITICAL, st.POTENTIAL,
           "api/db.py", 80.0, "P1",
           evidence=[e(type=t.CODE, description="query concatenation", file="api/db.py", line=40, end_line=42,
                       snippet='cur.execute("SELECT * FROM t WHERE id=" + uid)')],
           remediation="Use parameterised queries.", cwe_ids=["CWE-89"]),
        mk(3, "SAST-DOM-XSS", "innerHTML assigned from location", c.SOURCE_CODE, k.FRONTEND, s.HIGH, st.POTENTIAL,
           "web/src/app.js", 70.0, "P2",
           evidence=[e(type=t.CODE, description="sink", file="web/src/app.js", line=12, snippet="el.innerHTML = q")],
           cwe_ids=["CWE-79"]),
        mk(4, "SEC-AWS-KEY", "Hard-coded AWS access key", c.SECRET, k.BACKEND, s.HIGH, st.CONFIRMED, "api/settings.py",
           68.0, "P2",
           evidence=[e(type=t.FILE, description="credential assignment", file="api/settings.py", line=5,
                       snippet="[REDACTED]", redacted=True,
                       data={"detector": "aws-access-key", "value": PLANTED_SECRET, "apiToken": PLANTED_SECRET,
                             "nested": {"db_password": PLANTED_SECRET}, "entropy_class": "high"})],
           remediation="Rotate the credential and load it from a secret manager.", cwe_ids=["CWE-798"]),
        mk(5, "TLS-PROTO-OLD", "TLS 1.0 accepted", c.TLS, k.SERVER, s.HIGH, st.RUNTIME_EXPOSURE_CONFIRMED,
           "example.com:443", 66.0, "P2", evidence=[e(type=t.TLS_HANDSHAKE, description="TLSv1 handshake completed")]),
        mk(6, "WEB-STATUS-EXPOSED", "Server status page exposed", c.WEB_SERVER, k.SERVER, s.MEDIUM, st.CONFIRMED,
           "https://example.com/server-status", 50.0, "P3"),
        mk(7, "NGX-AUTOINDEX", "Directory listing enabled", c.SERVER_CONFIG, k.SERVER, s.MEDIUM, st.CONFIRMED,
           "deploy/nginx.conf", 48.0, "P3",
           evidence=[e(type=t.CONFIG, description="autoindex on", file="deploy/nginx.conf", line=8, snippet="autoindex on;")]),
        mk(8, "HDR-CSP-MISSING", "Content-Security-Policy header missing", c.HTTP_SECURITY, k.FRONTEND, s.MEDIUM,
           st.CONFIRMED, "https://example.com/", 45.0, "P3", remediation="Set the recommended security headers.",
           evidence=[e(type=t.HTTP_RESPONSE, description="Content-Security-Policy header absent from the response",
                       data={"header": "Content-Security-Policy", "values": [], "url": "https://example.com/",
                             "method": "GET", "status": 200, "redirect_chain": ["http://example.com/", "https://example.com/"]})],
           references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"]),
        mk(9, "CKY-NO-SECURE", "Session cookie without Secure", c.COOKIE_SECURITY, k.BACKEND, s.MEDIUM, st.CONFIRMED,
           "https://example.com/", 44.0, "P3", remediation="Set the recommended security headers."),
        mk(10, "CORS-WILDCARD", "CORS allows any origin", c.CORS, k.BACKEND, s.LOW, st.CONFIRMED,
           "https://example.com/api", 30.0, "P4",
           evidence=[e(type=t.HTTP_EXCHANGE, description="arbitrary origin reflected",
                       data={"probe": "arbitrary", "status": 204, "origin": "https://attacker.example",
                             "request": {"method": "OPTIONS", "origin": "https://attacker.example"},
                             "response_headers": {"access-control-allow-origin": "https://attacker.example"}})]),
        mk(11, "DEP-ADVISORY", "Advisory for lodash (version unknown)", c.DEPENDENCY, k.DEPENDENCY, s.MEDIUM,
           st.UNVERIFIED_ADVISORY, "npm:lodash@^4.17.0", 28.0, "P4",
           evidence=[e(type=t.MANIFEST, description="declared dependency lodash ^4.17.0", file="web/package.json", line=7,
                       data={"locked": False, "direct": False, "dev": False, "constraint": "^4.17.0",
                             "parents": ["express@4.18.2", "body-parser@1.20.1"]}),
                     e(type=t.INTELLIGENCE, description="advisory matched by name only")],
           cve_ids=["CVE-2021-23337"], package="lodash", ecosystem="npm",
           intel=Intel(cvss_score=7.2, cvss_source="GHSA", fixed_versions=["4.17.21"])),
        mk(12, "HOST-SSH-ROOT", "SSH root login permitted", c.HOST, k.HOST, s.LOW, st.CONFIRMED, "localhost", 25.0, "P4",
           evidence=[e(type=t.COMMAND_OUTPUT, description="sshd_config", file="/etc/ssh/sshd_config", line=3)]),
        mk(13, "INF-DOCKER-ROOT", "Container runs as root", c.INFRASTRUCTURE, k.INFRASTRUCTURE, s.LOW, st.CONFIRMED,
           "Dockerfile", 20.0, "P4", evidence=[e(type=t.CONFIG, description="no USER instruction", file="Dockerfile")]),
        mk(14, "SAST-DEBUG", "Debug mode flag in source", c.SOURCE_CODE, k.UNKNOWN, s.INFO, st.POTENTIAL,
           "scripts/run.sh", 5.0, "P4",
           evidence=[e(type=t.CODE, description="flag", file="./scripts/run.sh", line=2, snippet="DEBUG=1 ``` nested")]),
        mk(15, "DEP-VULN", "Django advisory does not apply", c.DEPENDENCY, k.DEPENDENCY, s.LOW, st.NOT_AFFECTED,
           "PyPI:django@4.2.11", 1.0, "P4",
           evidence=[e(type=t.MANIFEST, description="locked", file="api/requirements.txt", line=1)],
           cve_ids=["CVE-2024-27351"], package="django", package_version="4.2.11", ecosystem="PyPI",
           intel=Intel(cvss_score=5.3, cvss_source="NVD", fixed_versions=["4.2.11"])),
    ]


def rich_report() -> ScanReport:
    ok = ["discovery", "dependencies", "code", "secrets", "infra", "server-config", "headers", "cookies", "cors",
          "tls", "webserver"]
    modules = [ModuleResult(name=n, title=n.title(), status="ok", duration=0.5, findings=1) for n in ok]
    modules.append(ModuleResult(name="exposure", title="Exposure", status="failed", reason="timed out after 600s"))
    modules.append(ModuleResult(name="host", title="Host", status="skipped", reason="no host target provided"))
    return ScanReport(
        run_id=7, command="scan full", target="/srv/app + https://example.com", profile="standard", status="partial",
        started_at=datetime(2026, 11, 30, 10, 0, 0), finished_at=datetime(2026, 11, 30, 10, 2, 5),
        settings=dict(SETTINGS), modules=modules, findings=rich_findings(),
        technologies=[
            Technology(name="Django", category="backend", version="4.2.11", version_source="lockfile",
                       confidence=Confidence.HIGH, root="api",
                       evidence=[TechEvidence(source="lockfile", detail="django==4.2.11", file="api/requirements.txt")]),
            Technology(name="NGINX", category="server", confidence=Confidence.MEDIUM,
                       evidence=[TechEvidence(source="http", detail="Server header without version")]),
        ],
        dependencies=[
            Dependency(name="lodash", ecosystem=Ecosystem.NPM, constraint="^4.17.0", source_file="web/package.json", line=7),
            Dependency(name="django", ecosystem=Ecosystem.PYPI, version="4.2.11", source_file="api/requirements.txt", line=1),
        ],
        notes=["web/yarn.lock: malformed, skipped", "Only unauthenticated pages were requested."],
    )


def empty_report() -> ScanReport:
    return ScanReport(command="scan headers", target="https://example.com", profile="quick",
                      started_at=datetime(2026, 11, 30, 10, 0, 0))


def headers_only_report() -> ScanReport:
    """A completed scan where only the headers module ran and found nothing."""
    r = empty_report()
    r.finished_at = datetime(2026, 11, 30, 10, 0, 3)
    r.modules = [ModuleResult(name="headers", title="HTTP headers", status="ok")]
    r.settings = {"modules_requested": ["headers"]}
    return r


def hostile_report() -> ScanReport:
    """Every untrusted text field carries an HTML/JS injection payload."""
    p = f"{XSS_SCRIPT} {XSS_ATTR}"
    intel = Intel(public_exploits=[{"edb_id": "1 onmouseover=alert(1)", "title": p, "type": p, "platform": p,
                                    "verified": True}], fixed_versions=[p], advisory_ids=[p, f"GHSA-{XSS_ATTR}", XSS_URL, "GHSA-jfh8-c2jp-5v3q"],
                  sources=[p], cvss_source=p, cvss_score=9.8, affected_range=p, cvss_vector=p, cvss_version=p, cna=p,
                  rejected_cves=[p, XSS_URL], epss_score=0.5, epss_percentile=0.5, epss_date=p, known_exploited=True,
                  kev_date_added=p, kev_due_date=p, kev_required_action=p, kev_ransomware=p)
    attack = AttackProfile(
        finding_class=FindingClass.POTENTIAL_VULNERABILITY, vulnerability_type=p, attack_type=p, owasp=[p, XSS_URL],
        owasp_api=[p], capec=[p, f"CAPEC-1{XSS_ATTR}", XSS_URL], mitre_attack=[p, f"T1190{XSS_ATTR}", XSS_URL],
        attack_scenario=f"{p} {XSS_URL}", prerequisites=[p, XSS_URL], potential_impact=[p, XSS_URL],
        cia={"confidentiality": p, "integrity": XSS_URL, p: p}, cia_basis=p, business_impact=p,
        mapping_basis=[p, XSS_URL], unmapped=[p, XSS_URL],
    )
    provenance = [
        {"source": p, "contributed": p, "reference": XSS_URL},
        {"source": XSS_URL, "contributed": XSS_URL, "reference": p},
        {"source": "ok", "contributed": "ok", "reference": "https://example.com/provenance"},
        {"source": "bad", "contributed": "bad", "reference": f"https://example.com/{XSS_ATTR}"},
    ]
    f = Finding(
        finding_id="SEC-00001", rule_id=f"X-{XSS_ATTR}", title=p, category=Category.SOURCE_CODE,
        component=Component.FRONTEND, severity=Severity.HIGH, status=FindingStatus.POTENTIAL, target=XSS_URL,
        description=p, impact=p, remediation=p, references=[XSS_URL, p, "https://example.com/ok", " JavaScript:alert(1)"],
        cve_ids=[f"CVE-{XSS_ATTR}", XSS_URL], cwe_ids=[p, XSS_URL], tags=[p, "KNOWN_EXPLOITED"], package=p,
        package_version=p, ecosystem=p, intel=intel, attack=attack, source_provenance=provenance,
        risk=Risk(score=60.0, priority=p, rationale=[p], unknowns=[p, XSS_URL]),
        evidence=[Evidence(type=EvidenceType.CODE, description=p, file=p, line=1, snippet=p + "\n" + XSS_URL,
                           data={p: p, "url": XSS_URL}),
                  Evidence(type=EvidenceType.MANIFEST, description=p, file=p,
                           data={"constraint": p, "direct": False, "parents": [p, XSS_URL], "locked": True}),
                  Evidence(type=EvidenceType.HTTP_RESPONSE, description=p,
                           data={"url": XSS_URL, "method": p, "status": p, "header": p, "values": [p, XSS_URL],
                                 "origin": XSS_URL, "redirect_chain": [p, XSS_URL], "set-cookie-secret": PLANTED_SECRET})],
    )
    return ScanReport(
        command=p, target=p, profile=p, status="partial", started_at=datetime(2026, 11, 30, 10, 0, 0),
        settings={"excludes": [p], "allowed_hosts": [p], "min_severity": p, "modules_requested": [p]},
        modules=[ModuleResult(name=p, status="failed", reason=p), ModuleResult(name="code", status="ok")],
        findings=[f], notes=[p],
        technologies=[Technology(name=p, category=p, version=p, version_source=p, root=p,
                                 evidence=[TechEvidence(source=p, detail=p, file=p)])],
    )
