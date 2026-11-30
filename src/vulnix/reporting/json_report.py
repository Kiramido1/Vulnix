"""Machine-readable JSON report (schema_version 1.0).

Findings are full ``Finding`` dumps (they validate back with ``Finding.model_validate``) plus a
``fingerprint`` and flat, derived integration keys (``vulnerability_type``, ``cwe``, ``owasp_categories``,
``mitre_attack``, ``capec``, ``ghsa_ids``, ``osv_ids``, ``cvss_score``, ...). The derived keys only restate
values of the nested ``attack`` / ``intel`` objects, which stay in place; a value that is not known is
``null`` (or an empty list), never a guess. Evidence.data values under secret-looking keys are masked.
"""

from __future__ import annotations

import json
from typing import Any

import vulnix
from vulnix.core.orchestrator import ScanReport
from vulnix.models import Finding
from vulnix.reporting.common import CLASS_GROUPS, class_of, iso_z, mask_sensitive, split_advisories

SCHEMA_VERSION = "1.0"


def finding_document(f: Finding) -> dict[str, Any]:
    doc = f.model_dump(mode="json")
    for ev in doc["evidence"]:
        ev["data"] = mask_sensitive(ev["data"])
    doc["fingerprint"] = f.fingerprint
    a, i = f.attack, f.intel
    ghsa, osv = split_advisories(list(i.advisory_ids) if i else [])
    doc.update({
        "finding_class": class_of(f).value,  # derived from status/severity/category when no attack profile is stored
        "vulnerability_type": a.vulnerability_type if a else None,
        "cwe": list(f.cwe_ids),
        "owasp_categories": [*a.owasp, *a.owasp_api] if a else [],
        "mitre_attack": list(a.mitre_attack) if a else [],
        "capec": list(a.capec) if a else [],
        "affected_asset": f.target,
        "affected_component": f.package or f.component.value,
        "detected_version": f.package_version,
        "ghsa_ids": ghsa,
        "osv_ids": osv,
        "exploit_available": bool(i and i.public_exploits) or bool(a and a.exploit_available),
        "known_exploited": bool(i and i.known_exploited) or bool(a and a.known_exploited),
        "epss_score": i.epss_score if i else None,
        "cvss_score": i.cvss_score if i else None,
        "attack_scenario": a.attack_scenario if a else None,
        "potential_impact": list(a.potential_impact) if a else [],
        "prerequisites": list(a.prerequisites) if a else [],
        "business_impact": a.business_impact if a else None,
    })
    return doc


def summary_document(report: ScanReport) -> dict[str, Any]:
    """``ScanReport.summary`` with ``by_class`` counting every finding (also those stored without a profile)."""
    counts: dict[str, int] = {}
    for f in report.findings:
        key = class_of(f).value
        counts[key] = counts.get(key, 0) + 1
    order = [cls.value for cls, _ in CLASS_GROUPS]
    return {**report.summary, "by_class": {k: counts[k] for k in order if k in counts}}


def build_document(report: ScanReport) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "vulnix", "version": vulnix.__version__},
        "scan": {
            "run_id": report.run_id,
            "command": report.command,
            "target": report.target,
            "profile": report.profile,
            "status": report.status,
            "started_at": iso_z(report.started_at),
            "finished_at": iso_z(report.finished_at),
            "settings": report.settings,
            "modules": [m.model_dump(mode="json") for m in report.modules],
            "notes": list(report.notes),
        },
        "summary": summary_document(report),
        "technologies": [t.model_dump(mode="json") for t in report.technologies],
        "dependencies": [d.model_dump(mode="json") for d in report.dependencies],
        "findings": [finding_document(f) for f in report.findings],
    }


def render_json(report: ScanReport) -> str:
    # sort_keys makes mapping order deterministic; list order (findings, modules) is meaningful and kept.
    return json.dumps(build_document(report), indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n"
