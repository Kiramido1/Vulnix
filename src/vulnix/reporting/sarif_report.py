"""SARIF 2.1.0 report (OASIS Static Analysis Results Interchange Format).

One reportingDescriptor per distinct rule_id, one result per finding (NOT_AFFECTED findings are
omitted). Locations: evidence file/line (relative, %SRCROOT%), else the dependency manifest for
package findings, else the target URL. Result ``properties`` carry finding class, CWE, OWASP, ATT&CK, CAPEC,
risk score, confidence and status; rule ``properties.tags`` carry the category, CWE ids and OWASP codes.
``security-severity`` is the CVSS base score when intelligence supplied one, otherwise a fixed per-severity
fallback (CRITICAL 9.5, HIGH 8.0, MEDIUM 5.5, LOW 3.0, INFO 0.0) chosen to fall in the matching CVSS band.
Limits: only the first located evidence becomes the location; evidence data is not exported.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote

import vulnix
from vulnix.core.orchestrator import ScanReport
from vulnix.models import Finding, FindingStatus, Severity
from vulnix.reporting.common import class_of, http_url, iso_z
from vulnix.reporting.markdown_report import md_text

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
# No public project URL exists yet; set this to emit tool.driver.informationUri (never invent one).
INFORMATION_URI: str | None = None
LEVELS: dict[Severity, str] = {
    Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
    Severity.LOW: "note", Severity.INFO: "note",
}
DEFAULT_SECURITY_SEVERITY: dict[Severity, float] = {
    Severity.CRITICAL: 9.5, Severity.HIGH: 8.0, Severity.MEDIUM: 5.5, Severity.LOW: 3.0, Severity.INFO: 0.0,
}


def security_severity(f: Finding) -> float:
    if f.intel is not None and f.intel.cvss_score is not None:
        return min(max(float(f.intel.cvss_score), 0.0), 10.0)
    return DEFAULT_SECURITY_SEVERITY[f.severity]


def _rule_name(rule_id: str) -> str:
    return "".join(p.capitalize() for p in re.split(r"[^A-Za-z0-9]+", rule_id) if p) or "Rule"


def _relative_uri(path: str) -> str | None:
    """Relative POSIX URI for a path below the scan root; None when the path is absolute or escapes it."""
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    if not p or p.startswith("/") or re.match(r"^[A-Za-z]:", p) or ".." in p.split("/"):
        return None
    return quote(p, safe="/")


def _file_location(path: str, line: int | None, end_line: int | None) -> dict[str, Any] | None:
    uri = _relative_uri(path)
    if uri is None:
        return None
    physical: dict[str, Any] = {"artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"}}
    if line is not None and line >= 1:
        physical["region"] = {"startLine": line, "endLine": end_line if end_line and end_line >= line else line}
    return {"physicalLocation": physical}


def locations_for(f: Finding, report: ScanReport) -> list[dict[str, Any]]:
    for ev in f.evidence:
        if ev.file and (loc := _file_location(ev.file, ev.line, ev.end_line)):
            return [loc]
    if f.package:
        for dep in report.dependencies:
            same = dep.name == f.package and (f.package_version is None or dep.version == f.package_version)
            if same and (loc := _file_location(dep.source_file, dep.line, None)):
                return [loc]
    if url := http_url(f.target):
        return [{"physicalLocation": {"artifactLocation": {"uri": quote(url, safe=":/?#[]@!$&'()*+,;=%~")}}}]
    return []


def owasp_codes(f: Finding) -> list[str]:
    """Short OWASP codes ('A03:2021', 'API1:2023') of the stored mappings."""
    if f.attack is None:
        return []
    out = []
    for entry in [*f.attack.owasp, *f.attack.owasp_api]:
        m = re.match(r"(?:A\d{2}|API\d{1,2}):\d{4}", entry.strip())
        if m and m.group(0) not in out:
            out.append(m.group(0))
    return out


def _rule(rule_id: str, findings: list[Finding]) -> dict[str, Any]:
    f = findings[0]
    top = max(findings, key=security_severity)
    remediation = f.remediation.strip() or "No remediation text was recorded for this rule."
    refs = [u for r in f.references if (u := http_url(r))]
    help_md = f"**Remediation**\n\n{md_text(remediation)}"
    if refs:
        help_md += "\n\n**References**\n\n" + "\n".join(f"- <{u}>" for u in refs)
    rule: dict[str, Any] = {
        "id": rule_id,
        "name": _rule_name(rule_id),
        "shortDescription": {"text": f.title},
        "fullDescription": {"text": f.description.strip() or f.title},
        "help": {"text": remediation, "markdown": help_md},
        "defaultConfiguration": {"level": LEVELS[top.severity]},
        "properties": {
            "tags": list(dict.fromkeys([
                "security", f.category.value, *sorted({c for x in findings for c in x.cwe_ids}),
                *sorted({c for x in findings for c in owasp_codes(x)}),
            ])),
            "security-severity": f"{security_severity(top):.1f}",
        },
    }
    if refs:
        rule["helpUri"] = refs[0]
    return rule


def _result(f: Finding, rule_index: int, report: ScanReport) -> dict[str, Any]:
    text = f.title if not f.description.strip() else f"{f.title}: {f.description.strip()}"
    a = f.attack
    result: dict[str, Any] = {
        "ruleId": f.rule_id,
        "ruleIndex": rule_index,
        "level": LEVELS[f.severity],
        "message": {"text": f"{text} (target: {f.target})"},
        "partialFingerprints": {"vulnixFingerprint/v1": f.fingerprint},
        "properties": {
            "findingId": f.finding_id,
            "severity": f.severity.value,
            "confidence": f.confidence.value,
            "status": f.status.value,
            "findingClass": class_of(f).value,
            "owasp": list(a.owasp) if a else [],
            "owaspApi": list(a.owasp_api) if a else [],
            "mitreAttack": list(a.mitre_attack) if a else [],
            "capec": list(a.capec) if a else [],
            "vulnerabilityType": a.vulnerability_type if a else None,
            "knownExploited": bool(f.intel and f.intel.known_exploited),
            "publicExploitReferences": len(f.intel.public_exploits) if f.intel else 0,
            "riskScore": f.risk.score if f.risk else None,
            "cve": list(f.cve_ids),
            "cwe": list(f.cwe_ids),
            "package": f"{f.package}@{f.package_version}" if f.package and f.package_version else f.package,
            "tags": list(f.tags),
            "security-severity": f"{security_severity(f):.1f}",
        },
    }
    if locations := locations_for(f, report):
        result["locations"] = locations
    return result


def build_sarif(report: ScanReport) -> dict[str, Any]:
    findings = [f for f in report.findings if f.status is not FindingStatus.NOT_AFFECTED]
    by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    rule_ids = sorted(by_rule)
    index = {rid: i for i, rid in enumerate(rule_ids)}
    invocation: dict[str, Any] = {
        # false as soon as one module failed: the run did not assess everything it was asked to
        "executionSuccessful": report.status == "completed" and not any(m.status == "failed" for m in report.modules),
        "startTimeUtc": iso_z(report.started_at),
        "toolExecutionNotifications": [
            {
                "level": "error",
                "message": {"text": f"module '{m.name}' failed: {m.reason or 'no reason recorded'}"},
                "descriptor": {"id": m.name},
            }
            for m in report.modules if m.status == "failed"
        ],
    }
    if report.finished_at is not None:
        invocation["endTimeUtc"] = iso_z(report.finished_at)
    driver: dict[str, Any] = {"name": "vulnix", "version": vulnix.__version__}
    if INFORMATION_URI:
        driver["informationUri"] = INFORMATION_URI
    driver["rules"] = [_rule(rid, by_rule[rid]) for rid in rule_ids]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": driver},
                "results": [_result(f, index[f.rule_id], report) for f in findings],
                "invocations": [invocation],
            }
        ],
    }


def render_sarif(report: ScanReport) -> str:
    return json.dumps(build_sarif(report), indent=2, ensure_ascii=False) + "\n"
