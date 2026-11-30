"""Parsers that desugar declared dependency constraints into plain comparators.

Each parser returns alternatives (OR) of comparator lists (AND), or None when the constraint is not
understood (tags, URLs, branches, unsupported syntax). An empty comparator list admits every version.
Covered: npm, Cargo, Composer, RubyGems, Maven/NuGet interval notation, Go (exact).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from vulnix.intelligence.versions.base import InvalidVersion
from vulnix.intelligence.versions.rubygems import gem_bump
from vulnix.intelligence.versions.schemes import version_key


@dataclass(frozen=True)
class Comparator:
    op: str  # '>=', '>', '<=', '<', '==', '!='
    version: str
    on_release: bool = False  # RubyGems '~>': the upper bound is tested against the candidate's release


Alternatives = list[list[Comparator]]

_NPM_CHARS = re.compile(r"^[0-9A-Za-z.*^~<>=|\s+-]+$")
_NPM_OP = re.compile(r"^(\^|~>|~|>=|<=|>|<|=)?(.+)$")
_HYPHEN = re.compile(r"^(\S+)\s+-\s+(\S+)$")
_PARTIAL = re.compile(
    r"^[vV=]?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
Partial = tuple[int | None, int | None, int | None, str | None]


def _partial(text: str) -> Partial | None:
    found = _PARTIAL.match(text)
    if not found:
        return None
    nums: list[int | None] = []
    for group in found.groups()[:3]:
        nums.append(int(group) if group and group.isdigit() and (not nums or nums[-1] is not None) else None)
    pre = found.group(4) if nums[2] is not None else None
    return nums[0], nums[1], nums[2], pre


def _semver_expand(op: str, partial: Partial) -> list[Comparator] | None:
    """node-semver / Cargo desugaring of one comparator with a possibly partial version."""
    major, minor, patch, pre = partial

    def ver(a: int, b: int, c: int, suffix: str | None = None) -> str:
        return f"{a}.{b}.{c}" + (f"-{suffix}" if suffix else "")

    if major is None:
        return None if op in (">", "<") else []
    full = ver(major, minor or 0, patch or 0, pre)
    next_major, next_minor = ver(major + 1, 0, 0), ver(major, (minor or 0) + 1, 0)
    if op == "^":
        if major > 0 or minor is None:
            upper = next_major
        elif minor > 0 or patch is None:
            upper = next_minor
        else:
            upper = ver(0, 0, patch + 1)
        return [Comparator(">=", full), Comparator("<", upper)]
    if op in ("~", "~>"):
        return [Comparator(">=", full), Comparator("<", next_major if minor is None else next_minor)]
    incomplete_upper = next_major if minor is None else next_minor if patch is None else None
    if op in ("", "="):
        if incomplete_upper:
            return [Comparator(">=", full), Comparator("<", incomplete_upper)]
        return [Comparator("==", full)]
    if op == ">":
        return [Comparator(">=", incomplete_upper)] if incomplete_upper else [Comparator(">", full)]
    if op == "<=":
        return [Comparator("<", incomplete_upper)] if incomplete_upper else [Comparator("<=", full)]
    return [Comparator(op, full)]  # '>=' and '<'


def _semver_tokens(tokens: list[str], default_op: str) -> list[Comparator] | None:
    result: list[Comparator] = []
    for token in tokens:
        found = _NPM_OP.match(token)
        partial = _partial(found.group(2)) if found else None
        if not found or partial is None:
            return None
        expanded = _semver_expand(found.group(1) or default_op, partial)
        if expanded is None:
            return None
        result += expanded
    return result


def parse_npm(text: str) -> Alternatives | None:
    text = text.strip()
    if text and not _NPM_CHARS.match(text):
        return None  # URLs, git refs, 'npm:' aliases, 'workspace:' and file: specifiers
    alternatives: Alternatives = []
    for alt in text.split("||"):
        alt = alt.strip()
        hyphen = _HYPHEN.match(alt)
        if hyphen:
            low, high = _partial(hyphen.group(1)), _partial(hyphen.group(2))
            if low is None or high is None:
                return None
            parts = [_semver_expand(">=", low), _semver_expand("<=", high)]
            if parts[0] is None or parts[1] is None:
                return None
            alternatives.append(parts[0] + parts[1])
            continue
        tokens = re.sub(r"(\^|~>|~|>=|<=|>|<|=)\s+", r"\1", alt).split()
        conj = _semver_tokens(tokens, "")
        if conj is None:
            return None  # includes dist-tags such as 'latest' or 'next'
        alternatives.append(conj)
    return alternatives


def parse_cargo(text: str) -> Alternatives | None:
    tokens = [re.sub(r"\s+", "", token) for token in text.split(",")]
    if not all(tokens):
        return None
    conj = _semver_tokens(tokens, "^")
    return None if conj is None else [conj]


_COMPOSER_OP = re.compile(r"^(\^|~|>=|<=|<>|!=|==|>|<|=)?(.+)$")
_COMPOSER_VER = re.compile(r"^v?(\d+(?:\.\d+){0,3})(.*)$", re.IGNORECASE)
_COMPOSER_WILD = re.compile(r"^v?(\d+(?:\.\d+){0,2})\.[xX*]$")


def _bump(nums: list[int], position: int) -> str:
    """Composer upper bound: increment the segment at ``position`` (1-based), zero the rest, lowest stability."""
    padded = (nums + [0, 0, 0])[:max(3, len(nums))]
    bumped = padded[: position - 1] + [padded[position - 1] + 1] + [0] * (len(padded) - position)
    return ".".join(str(n) for n in bumped) + "-dev"


def _composer_token(op: str, raw: str) -> list[Comparator] | None:
    if raw in ("*", "x", "X"):
        return [] if op in ("", "=", "==", ">=", "<=") else None
    wild = _COMPOSER_WILD.match(raw)
    if wild:
        if op not in ("", "=", "=="):
            return None
        nums = [int(n) for n in wild.group(1).split(".")]
        return [Comparator(">=", ".".join(map(str, nums)) + "-dev"), Comparator("<", _bump(nums, len(nums)))]
    found = _COMPOSER_VER.match(raw)
    if not found:
        return None
    nums, suffix = [int(n) for n in found.group(1).split(".")], found.group(2)
    floor = raw if suffix else raw + "-dev"  # Composer: '>=1.0' and range lower bounds admit 1.0.0-dev
    if op == "^":
        position = next((i + 1 for i, n in enumerate(nums) if n != 0), len(nums))
        return [Comparator(">=", floor), Comparator("<", _bump(nums, position))]
    if op == "~":
        return [Comparator(">=", floor), Comparator("<", _bump(nums, max(1, len(nums) - 1)))]
    if op == ">=":
        return [Comparator(">=", floor)]
    if op == "<":
        return [Comparator("<", floor)]
    if op in (">", "<="):
        return [Comparator(op, raw)]
    return [Comparator("!=" if op in ("!=", "<>") else "==", raw)]


def parse_composer(text: str) -> Alternatives | None:
    text = re.sub(r"@(dev|alpha|beta|rc|stable)\b", "", text.strip(), flags=re.IGNORECASE)
    if not text or " as " in text:
        return None
    alternatives: Alternatives = []
    for alt in re.split(r"\s*\|\|?\s*", text):
        alt = alt.strip()
        hyphen = _HYPHEN.match(alt)
        if hyphen:
            low, high = hyphen.group(1), hyphen.group(2)
            found = _COMPOSER_VER.match(high)
            lower = _composer_token(">=", low)
            if not found or lower is None:
                return None
            nums = [int(n) for n in found.group(1).split(".")]
            partial_upper = len(nums) < 3 and not found.group(2)
            upper = Comparator("<", _bump(nums, len(nums))) if partial_upper else Comparator("<=", high)
            alternatives.append([*lower, upper])
            continue
        tokens = re.split(r"[,\s]+", re.sub(r"(\^|~|>=|<=|<>|!=|==|>|<|=)\s+", r"\1", alt))
        conj: list[Comparator] = []
        for token in tokens:
            found = _COMPOSER_OP.match(token) if token else None
            expanded = _composer_token(found.group(1) or "", found.group(2)) if found else None
            if expanded is None:
                return None
            conj += expanded
        alternatives.append(conj)
    return alternatives


_GEM_REQ = re.compile(r"^(~>|>=|<=|!=|=|>|<)?\s*(\S+)$")


def parse_gem(text: str) -> Alternatives | None:
    conj: list[Comparator] = []
    for part in text.split(","):
        found = _GEM_REQ.match(part.strip().strip("'\""))
        if not found:
            return None
        op, version = found.group(1) or "=", found.group(2)
        if op == "~>":
            conj += [Comparator(">=", version), Comparator("<", gem_bump(version), on_release=True)]
        else:
            conj.append(Comparator("==" if op == "=" else op, version))
    return [conj]


_INTERVAL = r"[\[(][^\[\](),]*(?:,[^\[\](),]*)?[\])]"
_INTERVAL_SET = re.compile(rf"^{_INTERVAL}(?:\s*,\s*{_INTERVAL})*$")


def parse_intervals(text: str, bare_op: str) -> Alternatives | None:
    """Maven / NuGet notation: '[1.0,2.0)', '(,1.0]', '[1.5,)', '[1.0]', sets separated by commas.

    A bare version is ``bare_op``: '==' for Maven (soft requirement, treated as the declared version) and
    '>=' for NuGet (minimum version, inclusive).
    """
    text = text.strip()
    if not text.startswith(("[", "(")):
        if not text[:1].isdigit() and not (text[:1] in "vV" and text[1:2].isdigit()):
            return None  # LATEST, RELEASE, ${property}, floating '*'
        return [[Comparator(bare_op, text)]]
    if not _INTERVAL_SET.match(text):
        return None
    alternatives: Alternatives = []
    for item in re.findall(_INTERVAL, text):
        body = [part.strip() for part in item[1:-1].split(",")]
        if len(body) == 1:
            if item[0] != "[" or item[-1] != "]" or not body[0]:
                return None
            alternatives.append([Comparator("==", body[0])])
            continue
        conj: list[Comparator] = []
        if body[0]:
            conj.append(Comparator(">=" if item[0] == "[" else ">", body[0]))
        if body[1]:
            conj.append(Comparator("<=" if item[-1] == "]" else "<", body[1]))
        alternatives.append(conj)
    return alternatives


def parse_constraint(ecosystem: str, text: str) -> Alternatives | None:
    """Dispatch on canonical ecosystem name (PyPI is handled by packaging in constraints.py)."""
    parsers = {
        "npm": parse_npm, "crates.io": parse_cargo, "Packagist": parse_composer, "RubyGems": parse_gem,
        "Maven": lambda t: parse_intervals(t, "=="), "NuGet": lambda t: parse_intervals(t, ">="),
        "Go": lambda t: [[Comparator("==", t.strip())]],
    }  # fmt: skip
    parser = parsers.get(ecosystem)
    if parser is None or not isinstance(text, str):
        return None
    alternatives = parser(text)
    if alternatives is None:
        return None
    try:
        for conj in alternatives:
            for comparator in conj:
                version_key(ecosystem, comparator.version)
    except InvalidVersion:
        return None
    return alternatives
