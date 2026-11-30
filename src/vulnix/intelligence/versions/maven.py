"""Maven version ordering: a from-scratch implementation of ``ComparableVersion`` semantics.

Rules: case-insensitive; '.' and '-' separate items, and a digit/letter transition also starts a new item;
'-' and transitions open a nested list. Numbers compare numerically and rank above qualifiers.
Qualifier order: alpha(a) < beta(b) < milestone(m) < rc = cr < snapshot < '' = final = ga = release < sp,
unknown qualifiers sort after all known ones, lexically. Trailing "null" items (0, '', empty list) are
removed, so 1 == 1.0 == 1.0.0 == 1-ga. The single letters a/b/m are aliases only when directly followed by
a digit ('1-a1' == '1-alpha-1').

Limits: Maven releases have disagreed on a few exotic corners ('1.foo' vs '1-foo'); this follows the
long-standing algorithm. Property placeholders and range syntax raise InvalidVersion.
"""

from __future__ import annotations

import re
from typing import Any

from vulnix.intelligence.versions.base import CmpKey, InvalidVersion, cmp

_QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]
_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
_RELEASE_INDEX = str(_QUALIFIERS.index(""))
_VALID = re.compile(r"^[0-9a-z._+-]+$")

Item = Any  # int | str | list[Item]


def _string_item(value: str, followed_by_digit: bool) -> str:
    if followed_by_digit and len(value) == 1:
        value = _SHORT.get(value, value)
    return _ALIASES.get(value, value)


def _qualifier(value: str) -> str:
    return str(_QUALIFIERS.index(value)) if value in _QUALIFIERS else f"{len(_QUALIFIERS)}-{value}"


def _is_null(item: Item) -> bool:
    return item == 0 if isinstance(item, int) else len(item) == 0


def _normalize(items: list[Item]) -> None:
    for index in range(len(items) - 1, -1, -1):
        if _is_null(items[index]):
            del items[index]
        elif not isinstance(items[index], list):
            break


def _parse(text: str) -> list[Item]:
    root: list[Item] = []
    current = root
    stack = [root]
    is_digit = False
    start = 0

    def item(digit: bool, chunk: str) -> Item:
        return int(chunk) if digit else _string_item(chunk, False)

    def descend() -> None:
        nonlocal current
        nested: list[Item] = []
        current.append(nested)
        current = nested
        stack.append(nested)

    for i, ch in enumerate(text):
        if ch == ".":
            current.append(0 if i == start else item(is_digit, text[start:i]))
            start = i + 1
        elif ch == "-":
            current.append(0 if i == start else item(is_digit, text[start:i]))
            start = i + 1
            descend()
        elif ch.isdigit():
            if not is_digit and i > start:
                current.append(_string_item(text[start:i], True))
                start = i
                descend()
            is_digit = True
        else:
            if is_digit and i > start:
                current.append(item(True, text[start:i]))
                start = i
                descend()
            is_digit = False
    if len(text) > start:
        current.append(item(is_digit, text[start:]))
    while stack:
        _normalize(stack.pop())
    return root


def _cmp_item(a: Item, b: Item | None) -> int:
    if isinstance(a, int):
        if b is None:
            return 0 if a == 0 else 1
        return cmp(a, b) if isinstance(b, int) else 1
    if isinstance(a, str):
        if b is None:
            return cmp(_qualifier(a), _RELEASE_INDEX)
        return cmp(_qualifier(a), _qualifier(b)) if isinstance(b, str) else -1
    if b is None:
        return _cmp_item(a[0], None) if a else 0
    if isinstance(b, int):
        return -1
    if isinstance(b, str):
        return 1
    for index in range(max(len(a), len(b))):
        left = a[index] if index < len(a) else None
        right = b[index] if index < len(b) else None
        if left is None:
            result = 0 if right is None else -_cmp_item(right, None)
        else:
            result = _cmp_item(left, right)
        if result:
            return result
    return 0


def maven_key(version: str) -> CmpKey:
    text = version.strip().lower()
    if not text or not _VALID.match(text) or not any(ch.isdigit() for ch in text):
        raise InvalidVersion(f"not a Maven version: {version!r}")
    return CmpKey(_parse(text), _cmp_item)
