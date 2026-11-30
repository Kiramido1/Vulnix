"""Shared primitives for the version schemes: the error type and a comparator-backed sort key."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any


class InvalidVersion(ValueError):
    """The string is not a version in the requested scheme. Callers must not guess an ordering."""


class CmpKey:
    """Totally ordered key defined by a three-way comparison function (for schemes that need padding)."""

    __slots__ = ("_cmp", "value")
    __hash__ = None  # type: ignore[assignment]  # equal keys can have different structure

    def __init__(self, value: Any, cmp: Callable[[Any, Any], int]) -> None:
        self.value = value
        self._cmp = cmp

    def _c(self, other: object) -> int:
        if not isinstance(other, CmpKey):
            raise TypeError("cannot compare version keys of different schemes")
        return self._cmp(self.value, other.value)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, CmpKey) and self._cmp(self.value, other.value) == 0

    def __lt__(self, other: object) -> bool:
        return self._c(other) < 0

    def __le__(self, other: object) -> bool:
        return self._c(other) <= 0

    def __gt__(self, other: object) -> bool:
        return self._c(other) > 0

    def __ge__(self, other: object) -> bool:
        return self._c(other) >= 0

    def __repr__(self) -> str:
        return f"CmpKey({self.value!r})"


def cmp(a: Any, b: Any) -> int:
    return (a > b) - (a < b)
