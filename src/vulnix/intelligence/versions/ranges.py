"""Evaluation of affected-version data against a concrete version.

``match_osv`` implements the OSV schema evaluation algorithm (sorted event walk, ranges OR-ed, explicit
version enumeration). ``match_range_text`` evaluates GitHub advisory range strings ('>= 4.0, < 4.2.1').
Every comparison uses the ecosystem's own ordering; anything that cannot be parsed yields UNKNOWN with the
reason, never a guess. Limits: GIT (commit) ranges cannot be evaluated against a release version.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from vulnix.intelligence.versions.base import InvalidVersion
from vulnix.intelligence.versions.schemes import canonical_ecosystem, version_key

_EVALUABLE = ("ECOSYSTEM", "SEMVER")
_EVENT_RANK = {"fixed": 0, "limit": 0, "introduced": 1, "last_affected": 2}
_CLAUSE = re.compile(r"^(>=|<=|==|>|<|=)?\s*(\S+)$")


class Verdict(StrEnum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Match:
    verdict: Verdict
    range_text: str | None
    fixed: list[str] = field(default_factory=list)
    reason: str = ""


@dataclass(frozen=True)
class Interval:
    """One affected interval in ecosystem order. lo None = from the beginning; hi None = unbounded."""

    lo: Any
    hi: Any
    hi_inclusive: bool = False


def _evaluable(ranges: list[dict]) -> list[dict]:
    return [r for r in ranges or [] if isinstance(r, dict) and str(r.get("type", "")).upper() in _EVALUABLE]


def _sorted_events(ecosystem: str, rng: dict) -> list[tuple[str, Any]]:
    """(kind, key) pairs in version order; key None = introduced '0'. Raises InvalidVersion."""
    decorated: list[tuple[tuple[int, Any, int], str, Any]] = []
    for event in rng.get("events") or []:
        if not isinstance(event, dict) or len(event) != 1:
            raise InvalidVersion(f"malformed range event: {event!r}")
        (kind, value), = event.items()
        if kind not in _EVENT_RANK or not isinstance(value, str):
            raise InvalidVersion(f"unsupported range event: {event!r}")
        if kind == "introduced" and value.strip() == "0":
            decorated.append(((0, 0, _EVENT_RANK[kind]), kind, None))
        else:
            key = version_key(ecosystem, value)
            decorated.append(((1, key, _EVENT_RANK[kind]), kind, key))
    decorated.sort(key=lambda item: item[0])
    return [(kind, key) for _, kind, key in decorated]


def _in_range(ecosystem: str, key: Any, rng: dict) -> bool:
    affected = False
    for kind, bound in _sorted_events(ecosystem, rng):
        if kind == "introduced":
            if bound is None or key >= bound:
                affected = True
        elif kind == "last_affected":
            if key > bound:
                affected = False
        elif key >= bound:  # fixed / limit: exclusive upper bound
            affected = False
    return affected


def osv_intervals(ecosystem: str, ranges: list[dict]) -> list[Interval]:
    """The affected intervals of all ECOSYSTEM/SEMVER ranges. Raises InvalidVersion on a bad event."""
    intervals: list[Interval] = []
    for rng in _evaluable(ranges):
        is_open, lo = False, None
        for kind, bound in _sorted_events(ecosystem, rng):
            if kind == "introduced":
                if not is_open:
                    is_open, lo = True, bound
            elif is_open:
                intervals.append(Interval(lo, bound, hi_inclusive=kind == "last_affected"))
                is_open = False
        if is_open:
            intervals.append(Interval(lo, None))
    return intervals


def has_evaluable_ranges(ranges: list[dict]) -> bool:
    return bool(_evaluable(ranges))


def sort_versions(ecosystem: str, versions: list[str]) -> list[str]:
    """Unique versions ascending in ecosystem order; unparseable ones keep their order at the end."""
    good: list[tuple[Any, str]] = []
    bad: list[str] = []
    for version in dict.fromkeys(v for v in versions if isinstance(v, str) and v):
        try:
            good.append((version_key(ecosystem, version), version))
        except InvalidVersion:
            bad.append(version)
    good.sort(key=lambda pair: pair[0])
    return [version for _, version in good] + bad


def _fixed_versions(ecosystem: str, ranges: list[dict]) -> list[str]:
    found = [
        event["fixed"]
        for rng in _evaluable(ranges)
        for event in rng.get("events") or []
        if isinstance(event, dict) and isinstance(event.get("fixed"), str)
    ]
    return sort_versions(ecosystem, found)


def describe_osv_ranges(ranges: list[dict]) -> str:
    """Human text such as '>=2.0, <2.15.0 || >=3.0, <3.1.2' (events in their published order)."""
    clauses: list[str] = []
    for rng in _evaluable(ranges):
        current: list[str] = []
        for event in rng.get("events") or []:
            if not isinstance(event, dict):
                continue
            if "introduced" in event:
                if current:
                    clauses.append(", ".join(current))
                current = [f">={event['introduced']}"]
            elif "fixed" in event or "limit" in event:
                bound = f"<{event.get('fixed', event.get('limit'))}"
                clauses.append(bound if current in ([], [">=0"]) else ", ".join([*current, bound]))
                current = []
            elif "last_affected" in event:
                bound = f"<={event['last_affected']}"
                clauses.append(bound if current in ([], [">=0"]) else ", ".join([*current, bound]))
                current = []
        if current:
            clauses.append(", ".join(current))
    return " || ".join(clauses)


def match_osv(ecosystem: str, version: str | None, ranges: list[dict], versions: list[str]) -> Match:
    ranges, versions = ranges or [], versions or []
    text = describe_osv_ranges(ranges) or None
    fixed = _fixed_versions(ecosystem, ranges)
    if version is None or not str(version).strip():
        return Match(Verdict.UNKNOWN, text, fixed, "no resolved version is known")
    if version in versions:
        return Match(Verdict.AFFECTED, text, fixed, f"version {version} is explicitly listed as affected")
    if canonical_ecosystem(ecosystem) is None:
        return Match(Verdict.UNKNOWN, text, fixed, f"version ordering for ecosystem {ecosystem!r} is not supported")
    try:
        key = version_key(ecosystem, version)
    except InvalidVersion as exc:
        return Match(Verdict.UNKNOWN, text, fixed, f"version cannot be parsed: {exc}")
    for listed in versions:
        try:
            if isinstance(listed, str) and version_key(ecosystem, listed) == key:
                return Match(Verdict.AFFECTED, text, fixed, f"version {version} is explicitly listed as affected ({listed})")
        except InvalidVersion:
            continue
    evaluable = _evaluable(ranges)
    if not evaluable and not versions:
        reason = "only GIT commit ranges are published" if ranges else "no affected-version data is published"
        return Match(Verdict.UNKNOWN, text, fixed, f"{reason}; cannot be evaluated against a release version")
    problems: list[str] = []
    for rng in evaluable:
        try:
            if _in_range(ecosystem, key, rng):
                return Match(Verdict.AFFECTED, text, fixed, f"version {version} is inside the affected range {text}")
        except InvalidVersion as exc:
            problems.append(str(exc))
    if problems:
        return Match(Verdict.UNKNOWN, text, fixed, f"affected range cannot be evaluated: {problems[0]}")
    return Match(Verdict.NOT_AFFECTED, text, fixed, f"version {version} is outside the affected range {text or '(listed versions)'}")


def _clause_holds(ecosystem: str, key: Any, clause: str) -> bool:
    found = _CLAUSE.match(clause.strip())
    if not found:
        raise InvalidVersion(f"unsupported range clause: {clause!r}")
    op, bound = found.group(1) or "=", version_key(ecosystem, found.group(2))
    if op == ">=":
        return key >= bound
    if op == ">":
        return key > bound
    if op == "<=":
        return key <= bound
    if op == "<":
        return key < bound
    return key == bound


def match_range_text(ecosystem: str, version: str | None, text: str | None, first_patched: str | None = None) -> Match:
    """Evaluate a GitHub advisory range: comma = AND, '||' = OR, operators >=, >, <=, <, =."""
    fixed = [first_patched] if first_patched else []
    if version is None or not str(version).strip():
        return Match(Verdict.UNKNOWN, text, fixed, "no resolved version is known")
    if not text or not text.strip():
        return Match(Verdict.UNKNOWN, text, fixed, "advisory has no affected-version range")
    alternatives = [[c for c in alt.split(",") if c.strip()] for alt in text.split("||")]
    if canonical_ecosystem(ecosystem) is None:
        exact = any(len(alt) == 1 and re.sub(r"^\s*==?\s*", "", alt[0]).strip() == version for alt in alternatives)
        if exact:
            return Match(Verdict.AFFECTED, text, fixed, f"version {version} is explicitly listed as affected")
        return Match(Verdict.UNKNOWN, text, fixed, f"version ordering for ecosystem {ecosystem!r} is not supported")
    try:
        key = version_key(ecosystem, version)
        hit = any(alt and all(_clause_holds(ecosystem, key, clause) for clause in alt) for alt in alternatives)
    except InvalidVersion as exc:
        return Match(Verdict.UNKNOWN, text, fixed, f"range cannot be evaluated: {exc}")
    if hit:
        return Match(Verdict.AFFECTED, text, fixed, f"version {version} is inside the affected range {text}")
    return Match(Verdict.NOT_AFFECTED, text, fixed, f"version {version} is outside the affected range {text}")


def nearest_fix(ecosystem: str, version: str, fixed: list[str]) -> str | None:
    """The smallest fixed version greater than ``version``; None if there is none or it cannot be ordered."""
    try:
        key = version_key(ecosystem, version)
    except InvalidVersion:
        return None
    best: tuple[Any, str] | None = None
    for candidate in fixed or []:
        try:
            candidate_key = version_key(ecosystem, candidate)
        except InvalidVersion:
            continue
        if candidate_key > key and (best is None or candidate_key < best[0]):
            best = (candidate_key, candidate)
    return best[1] if best else None
