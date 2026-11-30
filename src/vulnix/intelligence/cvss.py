"""CVSS v3.0 / v3.1 base score calculation, written from the FIRST specification.

Reference: https://www.first.org/cvss/v3.1/specification-document (section 7, "CVSS v3.1 Equations").
Only the base metric group is evaluated; temporal and environmental metrics in a vector are ignored.
CVSS v2 and v4.0 vectors are not scored here (returns None): v4 needs the MacroVector lookup table and
those scores are taken from the publishing source instead. The v3.1 ``Roundup`` definition (integer
arithmetic, immune to floating-point artefacts) is used for both 3.0 and 3.1.
"""

from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_BASE = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _roundup(value: float) -> float:
    """Smallest number with one decimal place that is >= value (CVSS v3.1 Appendix A)."""
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    """Base score for a ``CVSS:3.0/...`` or ``CVSS:3.1/...`` vector; None for anything else or invalid."""
    if not isinstance(vector, str):
        return None
    parts = vector.strip().split("/")
    if len(parts) < 9 or parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        name, sep, value = part.partition(":")
        if not sep or not name or not value or name in metrics:
            return None
        metrics[name] = value
    if any(name not in metrics for name in _BASE):
        return None
    scope = metrics["S"]
    if scope not in ("U", "C"):
        return None
    try:
        av, ac, ui = _AV[metrics["AV"]], _AC[metrics["AC"]], _UI[metrics["UI"]]
        pr = (_PR_CHANGED if scope == "C" else _PR_UNCHANGED)[metrics["PR"]]
        c, i, a = _CIA[metrics["C"]], _CIA[metrics["I"]], _CIA[metrics["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        return _roundup(min(impact + exploitability, 10))
    return _roundup(min(1.08 * (impact + exploitability), 10))


def severity_from_score(score: float | None) -> str | None:
    """Qualitative severity rating scale (CVSS v3.1 section 5)."""
    if score is None or score < 0 or score > 10:
        return None
    if score == 0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


__all__ = ["cvss3_base_score", "severity_from_score"]
