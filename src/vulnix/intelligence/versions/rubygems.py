"""RubyGems ordering: ``Gem::Version`` semantics.

Rules: segments are runs of digits or letters; '-' is read as '.pre.'; a letter segment marks a prerelease
and sorts before any number (so '1.0.a' < '1.0' and '1.0.rc1' < '1.0'); trailing zero segments are
insignificant ('1.0' == '1'); letter segments compare lexically, case-sensitively as Ruby does.
"""

from __future__ import annotations

import re

from vulnix.intelligence.versions.base import CmpKey, InvalidVersion, cmp

_VALID = re.compile(r"^[0-9]+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$")
_SEGMENT = re.compile(r"[0-9]+|[a-zA-Z]+")

Segments = list[int | str]


def _strip_zeros(part: Segments) -> Segments:
    while part and part[-1] == 0:
        part = part[:-1]
    return part


def _segments(version: str) -> Segments:
    text = version.strip()
    if not _VALID.match(text):
        raise InvalidVersion(f"not a RubyGems version: {version!r}")
    raw: Segments = [int(s) if s.isdigit() else s for s in _SEGMENT.findall(text.replace("-", ".pre."))]
    first_letter = next((i for i, seg in enumerate(raw) if isinstance(seg, str)), len(raw))
    return _strip_zeros(raw[:first_letter]) + _strip_zeros(raw[first_letter:])


def _compare(a: Segments, b: Segments) -> int:
    for index in range(max(len(a), len(b))):
        left = a[index] if index < len(a) else 0
        right = b[index] if index < len(b) else 0
        if left == right:
            continue
        if isinstance(left, str) and isinstance(right, int):
            return -1
        if isinstance(left, int) and isinstance(right, str):
            return 1
        return cmp(left, right)
    return 0


def gem_key(version: str) -> CmpKey:
    return CmpKey(_segments(version), _compare)


def gem_release(version: str) -> str:
    """``Gem::Version#release``: the version with its prerelease segments removed ('2.0.0.rc1' -> '2.0.0')."""
    kept: list[str] = []
    for part in version.strip().split("-")[0].split("."):
        if not part.isdigit():
            break
        kept.append(part)
    return ".".join(kept) or "0"


def gem_bump(version: str) -> str:
    """``Gem::Version#bump``: drop prerelease segments and the last segment, increment ('1.2.3' -> '1.3')."""
    parts = gem_release(version).split(".")
    if len(parts) > 1:
        parts.pop()
    parts[-1] = str(int(parts[-1]) + 1)
    return ".".join(parts)
