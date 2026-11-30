"""Deterministic supervision: facts about a run that do not depend on the model.

The AI reasons over these facts and may ask for corrections, but the facts themselves (which
module failed and why, what was not covered, whether a version really is inside an advisory range)
are computed here by trusted code.
"""

from __future__ import annotations

import re
from typing import Any

from vulnix.intelligence import versions as V
from vulnix.intelligence.store import IntelStore
from vulnix.models import Finding

_FAILURE_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    ("timeout", ("timed out", "timeout")),
    ("network_failure", ("network", "connect", "dns", "resolve", "unreachable", "rate limit", "http status", "ssl")),
    ("unsupported_format", ("unsupported", "could not parse", "parse error", "malformed", "invalid json", "invalid yaml", "not a valid")),
    ("environment_issue", ("permission denied", "no such file", "not installed", "not found", "read-only", "disk")),
    ("implementation_defect", ("typeerror", "attributeerror", "keyerror", "indexerror", "valueerror", "assertionerror",
                               "importerror", "failed to load", "nameerror", "recursionerror")),
]
RETRYABLE = {"timeout", "network_failure"}
_PYTHON_ERROR = re.compile(r"\b(?:Type|Attribute|Key|Index|Value|Assertion|Import|Name|Recursion|Runtime|ZeroDivision|NotImplemented)Error\b")


def classify_failure(reason: str | None) -> str:
    """Bucket a module failure message. Unknown messages are reported as 'unknown', never guessed."""
    low = (reason or "").lower()
    # A Python exception class in the message means the module itself broke: that is never "transient",
    # even when the message happens to contain a word such as 'network' (e.g. KeyError: 'network').
    if _PYTHON_ERROR.search(reason or "") and not any(word in low for word in ("timeout", "connecterror", "timed out")):
        return "implementation_defect"
    for category, needles in _FAILURE_PATTERNS:
        if any(n in low for n in needles):
            return category
    return "unknown"


def revalidate_dependency_findings(findings: list[Finding], store: IntelStore) -> dict[str, Any]:
    """Re-check every dependency finding against the stored advisory ranges with the version matcher.

    Returns counts and the findings whose stored status disagrees with the recomputed verdict.
    Nothing is modified here.
    """
    checked = 0
    mismatches: list[dict[str, str]] = []
    unverifiable = 0
    for f in findings:
        if f.rule_id != "DEP-VULN" or not f.intel or not f.package or not f.ecosystem:
            continue
        checked += 1
        if not f.package_version:
            continue  # declared range only: already reported as unverified
        verdicts: list[V.Verdict] = []
        for advisory_id in f.intel.advisory_ids:
            advisory = store.get_advisory(advisory_id)
            if advisory is None:
                continue
            for affected in advisory.affected:
                if affected.ecosystem != f.ecosystem.split(":")[0]:
                    continue
                if affected.package.lower().replace("_", "-") != f.package.lower().replace("_", "-") and affected.package != f.package:
                    continue
                if affected.ranges or affected.versions:
                    verdicts.append(V.match_osv(f.ecosystem, f.package_version, affected.ranges, affected.versions).verdict)
                else:
                    verdicts.append(V.match_range_text(f.ecosystem, f.package_version, affected.range_text).verdict)
        if not verdicts:
            unverifiable += 1
            continue
        recomputed = (V.Verdict.AFFECTED if V.Verdict.AFFECTED in verdicts
                      else V.Verdict.UNKNOWN if V.Verdict.UNKNOWN in verdicts else V.Verdict.NOT_AFFECTED)
        claims_affected = f.status.value in ("CONFIRMED", "POTENTIAL", "RUNTIME_EXPOSURE_CONFIRMED")
        if claims_affected and recomputed is not V.Verdict.AFFECTED:
            mismatches.append({
                "finding_id": f.finding_id, "fingerprint": f.fingerprint, "package": f"{f.package} {f.package_version}",
                "recomputed": recomputed.value,
                "issue": "the finding says this version is affected, but the stored advisory ranges do not place it in an affected range",
            })
    if checked == 0:
        summary = "performed; there were no dependency-vulnerability findings to re-check"
    elif mismatches:
        summary = f"performed on {checked} dependency findings; {len(mismatches)} contradict their advisory range"
    elif unverifiable:  # never call a match "confirmed" when its advisory could not be consulted
        summary = (f"performed on {checked} dependency findings; no contradiction found, but {unverifiable} could not be "
                   "verified (advisory not in the local intelligence store)")
    else:
        summary = f"performed on {checked} dependency findings; all version matches were confirmed"
    return {"performed": True, "summary": summary, "checked": checked, "mismatches": mismatches, "unverifiable": unverifiable}
