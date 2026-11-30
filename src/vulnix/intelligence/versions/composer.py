"""Packagist ordering: Composer version normalization plus PHP ``version_compare`` stability order.

Rules: leading 'v' stripped; up to four numeric segments, padded with zeros ('1.2' == '1.2.0.0'); stability
suffix order dev < alpha = a < beta = b < RC < stable (none) < patch = pl = p; the suffix may be joined by
'-', '_', '.' or nothing ('1.0.0-beta1', '1.0.0RC2', '1.0.0-p1') and carries an optional number; '+build'
metadata is ignored; a trailing '-dev' on a numeric version is the lowest stability of that version.

Limits: branch versions ('dev-main', '1.0.x-dev') have no position in the order and raise InvalidVersion.
"""

from __future__ import annotations

import re

from vulnix.intelligence.versions.base import InvalidVersion

_RE = re.compile(
    r"^v?(\d+(?:\.\d+){0,3})"
    r"(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+)*))?"
    r"([._-]?dev)?$"
)
_RANK = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "stable": 4, "patch": 5, "pl": 5, "p": 5}

ComposerKey = tuple[tuple[int, int, int, int], int, tuple[int, ...], int]


def composer_key(version: str) -> ComposerKey:
    text = version.strip().lower().split("+", 1)[0]
    found = _RE.match(text)
    if not found:
        raise InvalidVersion(f"not a Composer release version: {version!r}")
    numbers, modifier, modifier_numbers, dev = found.groups()
    parts = [int(p) for p in numbers.split(".")]
    nums = (parts + [0, 0, 0])[:4]
    if modifier is None:
        return ((nums[0], nums[1], nums[2], nums[3]), _RANK["dev"] if dev else _RANK["stable"], (), 1)
    extra = tuple(int(n) for n in re.findall(r"\d+", modifier_numbers or ""))
    return ((nums[0], nums[1], nums[2], nums[3]), _RANK[modifier], extra, 0 if dev else 1)
