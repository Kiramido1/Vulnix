"""Declared-constraint evaluation: does a concrete version satisfy a manifest constraint, and can a
constraint with no resolved version be proven to exclude every affected version.

Semantics follow each package manager (npm/Cargo prerelease opt-in rule, Composer '-dev' bounds,
RubyGems '~>' release comparison, PEP 440 via packaging.specifiers). Limits: minimum-stability,
resolver preferences and dependency mediation are not modelled; a bare Maven version (a soft requirement)
is treated as the declared version. Anything not understood yields None / UNKNOWN.
"""

from __future__ import annotations

from typing import Any

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion as _PackagingInvalid
from packaging.version import Version

from vulnix.intelligence.versions import semver
from vulnix.intelligence.versions.base import InvalidVersion
from vulnix.intelligence.versions.constraint_parsers import Alternatives, Comparator, parse_constraint
from vulnix.intelligence.versions.ranges import Interval, Verdict, has_evaluable_ranges, osv_intervals
from vulnix.intelligence.versions.rubygems import gem_release
from vulnix.intelligence.versions.schemes import canonical_ecosystem, version_key

_PRERELEASE_OPT_IN = ("npm", "crates.io")


def _pypi_specifiers(constraint: str) -> SpecifierSet | None:
    try:
        return SpecifierSet(constraint.split(";", 1)[0].strip())
    except InvalidSpecifier:
        return None


def _holds(ecosystem: str, version: str, key: Any, comparator: Comparator) -> bool:
    bound = version_key(ecosystem, comparator.version)
    if comparator.on_release:
        key = version_key(ecosystem, gem_release(version))
    return {
        ">=": key >= bound, ">": key > bound, "<=": key <= bound, "<": key < bound,
        "==": key == bound, "!=": key != bound,
    }[comparator.op]  # fmt: skip


def _prerelease_allowed(ecosystem: str, key: Any, conj: list[Comparator]) -> bool:
    """npm/Cargo: a prerelease only satisfies a comparator set that names a prerelease of the same x.y.z."""
    for comparator in conj:
        bound = version_key(ecosystem, comparator.version)
        if semver.is_prerelease(bound) and semver.core(bound) == semver.core(key):
            return True
    return False


def satisfies(ecosystem: str, version: str, constraint: str) -> bool | None:
    """True/False when the constraint can be evaluated for ``version``; None when it cannot."""
    name = canonical_ecosystem(ecosystem)
    if name is None or not isinstance(constraint, str) or not isinstance(version, str):
        return None
    if name == "PyPI":
        specifiers = _pypi_specifiers(constraint)
        try:
            return None if specifiers is None else specifiers.contains(Version(version.strip()), prereleases=True)
        except _PackagingInvalid:
            return None
    alternatives = parse_constraint(name, constraint)
    if alternatives is None:
        return None
    try:
        key = version_key(name, version)
        for conj in alternatives:
            if name in _PRERELEASE_OPT_IN and semver.is_prerelease(key) and not _prerelease_allowed(name, key, conj):
                continue
            if all(_holds(name, version, key, comparator) for comparator in conj):
                return True
    except InvalidVersion:
        return None
    return False


def _pypi_alternatives(constraint: str) -> Alternatives | None:
    """A superset of what a PEP 440 specifier set admits, as comparators ('!=' is dropped: it only narrows)."""
    specifiers = _pypi_specifiers(constraint)
    if specifiers is None:
        return None
    conj: list[Comparator] = []
    for spec in specifiers:
        op, text = spec.operator, spec.version
        if op == "!=":
            continue
        if op == "===" or "+" in text:
            return None
        if op in (">=", "<=", ">", "<"):
            conj.append(Comparator(op, text))
            continue
        wildcard = text.endswith(".*")
        try:
            parsed = Version(text[:-2] if wildcard else text)
        except _PackagingInvalid:
            return None
        if op == "==" and not wildcard:
            conj.append(Comparator("==", text))
            continue
        release = list(parsed.release)
        if op == "~=":
            if len(release) < 2:
                return None
            lower, release = text, release[:-1]
        else:  # '==X.*' is a prefix match and admits X.dev0
            lower = f"{text[:-2]}.dev0"
        release[-1] += 1
        epoch = f"{parsed.epoch}!" if parsed.epoch else ""
        conj += [Comparator(">=", lower), Comparator("<", epoch + ".".join(str(n) for n in release))]
    return [conj]


def _bounds(ecosystem: str, conj: list[Comparator]) -> tuple[Any, bool, Any, bool]:
    """(lo, lo_inclusive, hi, hi_inclusive) enclosing every version the comparators admit; None = open."""
    lo: Any = None
    hi: Any = None
    lo_inclusive = hi_inclusive = True
    for comparator in conj:
        key = version_key(ecosystem, comparator.version)
        if comparator.op in (">=", ">", "==") and (lo is None or key >= lo):
            inclusive = comparator.op != ">"
            lo_inclusive = inclusive and (lo is None or key > lo or lo_inclusive)
            lo = key
        if comparator.op in ("<=", "<", "==") and (hi is None or key <= hi):
            inclusive = comparator.op != "<"
            hi_inclusive = inclusive and (hi is None or key < hi or hi_inclusive)
            hi = key
    return lo, lo_inclusive, hi, hi_inclusive


def _disjoint(bounds: tuple[Any, bool, Any, bool], affected: Interval) -> bool:
    lo, lo_inclusive, hi, hi_inclusive = bounds
    if hi is not None and affected.lo is not None and (hi < affected.lo or (hi == affected.lo and not hi_inclusive)):
        return True
    if lo is not None and affected.hi is not None:
        return affected.hi < lo or (affected.hi == lo and not (affected.hi_inclusive and lo_inclusive))
    return False


def constraint_may_include_affected(
    ecosystem: str, constraint: str, ranges: list[dict], versions: list[str]
) -> Verdict:
    """NOT_AFFECTED only when every version the constraint admits is provably outside all affected
    ranges and listed versions; UNKNOWN otherwise. Never AFFECTED: no concrete version is known."""
    name = canonical_ecosystem(ecosystem)
    ranges, versions = ranges or [], versions or []
    if name is None or not isinstance(constraint, str):
        return Verdict.UNKNOWN
    if not has_evaluable_ranges(ranges) and not versions:
        return Verdict.UNKNOWN
    alternatives = _pypi_alternatives(constraint) if name == "PyPI" else parse_constraint(name, constraint)
    if alternatives is None:
        return Verdict.UNKNOWN
    try:
        affected = osv_intervals(name, ranges)
        affected += [Interval(key, key, hi_inclusive=True) for key in (version_key(name, v) for v in versions)]
        if name == "PyPI" and any("+" in str(value) for rng in ranges for e in rng.get("events") or [] for value in e.values()):
            return Verdict.UNKNOWN  # local versions fall outside the public-version bounds used here
        for conj in alternatives:
            bounds = _bounds(name, conj)
            if not all(_disjoint(bounds, interval) for interval in affected):
                return Verdict.UNKNOWN
    except (InvalidVersion, TypeError, AttributeError):
        return Verdict.UNKNOWN
    return Verdict.NOT_AFFECTED
