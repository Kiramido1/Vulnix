"""Ecosystem registry: maps OSV ecosystem names to their version scheme and exposes key/compare."""

from __future__ import annotations

from collections.abc import Callable
from functools import partial
from typing import Any

from vulnix.intelligence.versions.base import InvalidVersion, cmp
from vulnix.intelligence.versions.composer import composer_key
from vulnix.intelligence.versions.generic import generic_key
from vulnix.intelligence.versions.maven import maven_key
from vulnix.intelligence.versions.pep440 import pep440_key
from vulnix.intelligence.versions.rubygems import gem_key
from vulnix.intelligence.versions.semver import semver_key

_SCHEMES: dict[str, Callable[[str], Any]] = {
    "npm": partial(semver_key, flavor="npm"),
    "crates.io": partial(semver_key, flavor="cargo"),
    "Go": partial(semver_key, flavor="go"),
    "NuGet": partial(semver_key, flavor="nuget"),
    "PyPI": pep440_key,
    "Maven": maven_key,
    "RubyGems": gem_key,
    "Packagist": composer_key,
}
_ALIASES = {name.lower(): name for name in _SCHEMES} | {
    "cargo": "crates.io", "crates": "crates.io", "composer": "Packagist", "gem": "RubyGems",
    "golang": "Go", "pip": "PyPI",
}  # fmt: skip


def canonical_ecosystem(ecosystem: str | None) -> str | None:
    """OSV ecosystem name without any ':suffix' ('Maven:https://repo...' -> 'Maven'); None if unsupported."""
    if not ecosystem:
        return None
    return _ALIASES.get(ecosystem.split(":", 1)[0].strip().lower())


def version_key(ecosystem: str, version: str) -> Any:
    """Totally ordered key for ``version`` in the ecosystem's scheme. Unknown ecosystems use the generic key.

    Keys of different ecosystems must not be compared with each other. Raises InvalidVersion.
    """
    if not isinstance(version, str) or not version.strip():
        raise InvalidVersion(f"not a version: {version!r}")
    name = canonical_ecosystem(ecosystem)
    return _SCHEMES[name](version) if name else generic_key(version)


def compare(ecosystem: str, a: str, b: str) -> int:
    """-1, 0 or 1. Raises InvalidVersion if either side cannot be parsed."""
    return cmp(version_key(ecosystem, a), version_key(ecosystem, b))
