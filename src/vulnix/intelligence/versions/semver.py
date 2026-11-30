"""SemVer 2.0.0 ordering for npm, crates.io, Go modules and NuGet.

Rules implemented: numeric core compared numerically; a prerelease sorts before its release; prerelease
identifiers compare left to right, numeric identifiers numerically and below alphanumeric ones, a shorter
identifier list sorts first; build metadata is ignored.

Tolerances (documented, not guesses): a leading ``v`` (Go form, also seen in npm), a leading ``=`` for npm,
Go ``+incompatible`` (it is build metadata), a missing minor/patch is read as zero, NuGet's optional fourth
numeric segment and case-insensitive prerelease labels. Go pseudo-versions
(``v0.0.0-20210101000000-abcdef123456``) are ordinary prereleases and order as such.
Limits: anything else (``1.0.0rc1``, ``latest``, ranges) raises InvalidVersion.
"""

from __future__ import annotations

import re

from vulnix.intelligence.versions.base import InvalidVersion

_RE = re.compile(
    r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)

SemverKey = tuple[tuple[int, int, int, int], int, tuple[tuple[int, int, str], ...]]


def semver_key(version: str, flavor: str = "semver") -> SemverKey:
    """flavor: 'npm' | 'cargo' | 'go' | 'nuget' | 'semver'."""
    text = version.strip()
    if flavor == "npm":
        text = text.lstrip("=").strip()
    if flavor in ("npm", "go") and text[:1] in ("v", "V"):
        text = text[1:]
    found = _RE.match(text)
    if not found:
        raise InvalidVersion(f"not a semantic version: {version!r}")
    major, minor, patch, revision, pre = found.groups()
    if revision is not None and flavor != "nuget":
        raise InvalidVersion(f"not a semantic version (four numeric segments): {version!r}")
    nums = (int(major), int(minor or 0), int(patch or 0), int(revision or 0))
    if pre is None:
        return (nums, 1, ())
    if flavor == "nuget":
        pre = pre.lower()
    idents = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in pre.split("."))
    return (nums, 0, idents)


def is_prerelease(key: SemverKey) -> bool:
    return key[1] == 0


def core(key: SemverKey) -> tuple[int, int, int, int]:
    return key[0]
