"""Evaluation of an NVD CPE match criterion against an observed upstream product version.

Uses the generic dotted-numeric comparator. Limits: distribution package versions (epoch, '-1ubuntu2',
'+deb12u1') return UNKNOWN because vendors backport fixes without changing the upstream number; CPE
'update' fields other than '*'/'-' are only matched exactly.
"""

from __future__ import annotations

from vulnix.intelligence.records import CpeMatch
from vulnix.intelligence.versions.base import InvalidVersion
from vulnix.intelligence.versions.generic import generic_key, is_distro_version
from vulnix.intelligence.versions.ranges import Match, Verdict

DISTRO_REASON = "vendor package revision: backported fixes cannot be determined from the upstream version"
_ANY = ("*", "-", "")


def _describe(cpe: CpeMatch, concrete: str | None) -> str:
    parts = [
        f"{op}{value}"
        for op, value in (
            (">=", cpe.version_start_including), (">", cpe.version_start_excluding),
            ("<=", cpe.version_end_including), ("<", cpe.version_end_excluding),
        )
        if value
    ]  # fmt: skip
    if parts:
        return ", ".join(parts)
    return f"={concrete}" if concrete else "*"


def match_cpe(version: str | None, cpe: CpeMatch) -> Match:
    fields = cpe.fields
    cpe_version = cpe.version.replace("\\", "")
    update = fields[6].replace("\\", "") if len(fields) > 6 else "*"
    concrete = None if cpe_version in _ANY else cpe_version + ("" if update in _ANY else f"-{update}")
    text = _describe(cpe, concrete)
    fixed = [cpe.version_end_excluding] if cpe.version_end_excluding else []
    if not cpe.vulnerable:
        return Match(Verdict.NOT_AFFECTED, text, [], "CPE criterion is marked not vulnerable")
    if version is None or not version.strip():
        return Match(Verdict.UNKNOWN, text, fixed, "product version is not known")
    if is_distro_version(version):
        return Match(Verdict.UNKNOWN, text, fixed, DISTRO_REASON)
    bounds = (
        cpe.version_start_including, cpe.version_start_excluding,
        cpe.version_end_including, cpe.version_end_excluding,
    )  # fmt: skip
    try:
        key = generic_key(version)
        if any(bounds):
            inside = (
                (not bounds[0] or key >= generic_key(bounds[0]))
                and (not bounds[1] or key > generic_key(bounds[1]))
                and (not bounds[2] or key <= generic_key(bounds[2]))
                and (not bounds[3] or key < generic_key(bounds[3]))
            )
        elif concrete is not None:
            candidates = [concrete] if update in _ANY else [concrete, cpe_version + update]
            inside = any(key == generic_key(candidate) for candidate in candidates)
        elif cpe_version == "*":
            return Match(Verdict.AFFECTED, text, fixed, "CPE criterion covers all versions of the product")
        else:
            return Match(Verdict.UNKNOWN, text, fixed, "CPE criterion has no version information")
    except InvalidVersion as exc:
        return Match(Verdict.UNKNOWN, text, fixed, f"version cannot be compared: {exc}")
    if inside:
        return Match(Verdict.AFFECTED, text, fixed, f"version {version} matches the CPE version criterion {text}")
    return Match(Verdict.NOT_AFFECTED, text, fixed, f"version {version} is outside the CPE version criterion {text}")
