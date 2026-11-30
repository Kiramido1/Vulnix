"""Conservative generic comparator for dotted-numeric versions with suffixes (CPE products, unknown
ecosystems): '1.18.0', '2.4.49', '1.1.1k', '8.2p1', '2.4.0-rc1'.

Rules: dot-separated segments compare numerically; missing segments count as zero ('1.0' == '1.0.0'); a
suffix on the last segment is either a prerelease marker (alpha, beta, rc, pre, dev, snapshot, milestone,
or a/b/m directly followed by a number), which sorts *before* the plain version, or anything else
(OpenSSL letters '1.1.1k', OpenSSH 'p1', numeric '-2'), which sorts *after* it. '+build' is ignored.

Limits: this is a heuristic order for upstream version numbers only. Distribution package versions
(epochs, '-1ubuntu2' revisions) must not be compared with it; see ``is_distro_version``.
"""

from __future__ import annotations

import re

from vulnix.intelligence.versions.base import CmpKey, InvalidVersion, cmp

_VALID = re.compile(r"^\d[0-9a-z._~-]*$")
_SEGMENT = re.compile(r"^(\d+)?([a-z][0-9a-z]*)?$")
_TOKEN = re.compile(r"\d+|[a-z]+")
_PRE_WORDS = {"dev": 0, "snapshot": 0, "alpha": 1, "beta": 2, "milestone": 3, "pre": 4, "preview": 4, "rc": 5, "cr": 5}
_PRE_SHORT = {"a": 1, "b": 2, "m": 3}
_DISTRO = re.compile(
    r"^\d+:"  # epoch
    r"|ubuntu|\+deb|deb\d|\.el\d|\.fc\d|amzn|~|\+dfsg|\.cm\d"  # vendor markers
    r"|-r?\d+([.+][0-9a-z.+]*)?$",  # trailing package revision: -2, -r6, -1.1
    re.IGNORECASE,
)

Token = tuple[int, int, str]
Segment = tuple[int, int, tuple[Token, ...]]
_ZERO: Segment = (0, 0, ())


def is_distro_version(version: str) -> bool:
    """True for vendor package versions (epoch, distro revision) whose fixes may be backported."""
    return bool(_DISTRO.search(version.strip()))


def _suffix(words: list[str]) -> tuple[int, tuple[Token, ...]]:
    if not words:
        return 0, ()
    first = words[0]
    followed_by_number = len(words) > 1 and words[1].isdigit()
    pre_rank = _PRE_WORDS.get(first, _PRE_SHORT.get(first) if followed_by_number else None)
    tokens: list[Token] = []
    for index, word in enumerate(words):
        if word.isdigit():
            tokens.append((1, int(word), ""))
        elif index == 0 and pre_rank is not None:
            tokens.append((0, pre_rank, ""))
        else:
            tokens.append((0, 99, word))
    return (-1 if pre_rank is not None else 1), tuple(tokens)


def _compare(a: list[Segment], b: list[Segment]) -> int:
    for index in range(max(len(a), len(b))):
        result = cmp(a[index] if index < len(a) else _ZERO, b[index] if index < len(b) else _ZERO)
        if result:
            return result
    return 0


def generic_key(version: str) -> CmpKey:
    text = version.strip().lower()
    if text[:1] == "v" and text[1:2].isdigit():
        text = text[1:]
    text = text.split("+", 1)[0]
    if not _VALID.match(text):
        raise InvalidVersion(f"not a comparable version: {version!r}")
    found = re.search(r"[-_~]", text)
    main, tail = (text[: found.start()], text[found.end():]) if found else (text, "")
    segments: list[Segment] = []
    pieces = main.split(".")
    for index, piece in enumerate(pieces):
        parsed = _SEGMENT.match(piece)
        if not piece or not parsed:
            raise InvalidVersion(f"not a comparable version: {version!r}")
        words = _TOKEN.findall(parsed.group(2) or "")
        if index == len(pieces) - 1:
            words += _TOKEN.findall(tail)
        rank, tokens = _suffix(words)
        segments.append((int(parsed.group(1) or 0), rank, tokens))
    return CmpKey(segments, _compare)
