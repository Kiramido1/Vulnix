"""Shared helpers for the dependency parsers: safe loaders, line lookup, de-duplication.

Nothing here executes or imports scanned content. XML with a DTD or entity declaration is rejected
before it reaches the XML parser.
"""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
import xml.etree.ElementTree as ET
from bisect import bisect_left
from collections.abc import Callable, Iterable
from typing import Any, TypeVar
from xml.parsers import expat

from vulnix.core.errors import ParseError
from vulnix.models.inventory import Dependency, Ecosystem

T = TypeVar("T")
Resolver = Callable[[str], str | None]
# What a parser may raise on content that is well-formed JSON/TOML/XML but not shaped as expected.
SOFT_ERRORS = (ParseError, AttributeError, TypeError, KeyError, ValueError, IndexError, RecursionError)

_USERINFO = re.compile(r"(?<=://)[^/@\s]+@")
_JSON_KEY = re.compile(r'^\s*"((?:[^"\\]|\\.)+)"\s*:\s*(\{?)')
_EXACT = re.compile(r"^[0-9]+(?:\.[0-9A-Za-z]+)*(?:[-+][0-9A-Za-z.+-]+)?$")
_PEP503 = re.compile(r"[-_.]+")
VCS_PREFIXES = ("git+", "git://", "git@", "github:", "gitlab:", "bitbucket:", "hg+", "svn+", "bzr+", "file:", "link:")


def clean_url(url: str | None) -> str | None:
    """Drop ``user:password@`` from a URL so credentials never reach the inventory."""
    if not url:
        return None
    return _USERINFO.sub("", url)


def is_exact(version: str) -> bool:
    """True for a plain version such as ``1.2.3`` or ``2.0.0-rc.1`` (no operators, ranges or wildcards)."""
    return bool(_EXACT.match(version)) and not any(part in ("x", "X") for part in version.split("."))


def pypi_name(name: str) -> str:
    return _PEP503.sub("-", name.strip()).lower()


def sibling(rel_path: str, name: str) -> str:
    """Scan-root-relative path of ``name`` resolved against the directory of ``rel_path``."""
    return posixpath.normpath(posixpath.join(posixpath.dirname(rel_path), name))


def read_sibling(resolver: Resolver | None, rel_path: str, name: str) -> str | None:
    if resolver is None:
        return None
    target = sibling(rel_path, name)
    if target.startswith(("../", "/")) or target == "..":
        return None
    return resolver(target)


def load_json(text: str, rel_path: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ParseError(rel_path, f"invalid JSON ({type(exc).__name__})") from None
    if not isinstance(data, dict):
        raise ParseError(rel_path, "expected a JSON object")
    return data


def load_toml(text: str, rel_path: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise ParseError(rel_path, f"invalid TOML ({type(exc).__name__})") from None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].rsplit(":", 1)[-1]


def load_xml(text: str, rel_path: str) -> tuple[ET.Element, dict[ET.Element, int]]:
    """Parse XML without DTD support. Returns the root element and an element -> line map.

    Namespace prefixes are dropped from element names. A document with a DOCTYPE or ENTITY
    declaration is rejected before parsing, and again by the parser handlers should one slip through.
    """
    head = text.upper()
    if "<!DOCTYPE" in head or "<!ENTITY" in head:
        raise ParseError(rel_path, "XML with DOCTYPE/ENTITY declarations is not parsed")
    builder = ET.TreeBuilder()
    lines: dict[ET.Element, int] = {}
    parser = expat.ParserCreate()
    parser.buffer_text = True

    def start(tag: str, attrs: dict[str, str]) -> None:
        lines[builder.start(_local(tag), attrs)] = parser.CurrentLineNumber

    def forbidden(*_: object) -> None:
        raise ValueError("DTD")

    parser.StartElementHandler = start
    parser.EndElementHandler = lambda tag: builder.end(_local(tag))
    parser.CharacterDataHandler = builder.data
    parser.StartDoctypeDeclHandler = forbidden
    parser.EntityDeclHandler = forbidden
    parser.ExternalEntityRefHandler = forbidden
    try:
        parser.Parse(text.encode("utf-8"), True)
        root = builder.close()
    except (expat.ExpatError, ValueError, AssertionError, RecursionError) as exc:
        raise ParseError(rel_path, f"invalid XML ({type(exc).__name__})") from None
    if root is None:
        raise ParseError(rel_path, "invalid XML (no root element)")
    return root, lines


def child_text(element: ET.Element, tag: str) -> str | None:
    node = element.find(tag)
    return node.text.strip() if node is not None and node.text and node.text.strip() else None


class KeyLines:
    """Line numbers of ``"key":`` occurrences in JSON text, for locating declarations."""

    def __init__(self, text: str, *, objects_only: bool = False) -> None:
        self._lines: dict[str, list[int]] = {}
        for number, line in enumerate(text.splitlines(), 1):
            match = _JSON_KEY.match(line)
            if match and (match.group(2) or not objects_only):
                self._lines.setdefault(match.group(1), []).append(number)

    def find(self, key: str, after: int = 0) -> int | None:
        """First line strictly after ``after`` on which ``key`` is declared."""
        lines = self._lines.get(key)
        if not lines:
            return None
        index = bisect_left(lines, after + 1)
        return lines[index] if index < len(lines) else None


def toml_table_lines(text: str, header: str = "[[package]]") -> list[int]:
    """1-based line numbers of every ``header`` line, in order (for [[package]] arrays)."""
    return [n for n, line in enumerate(text.splitlines(), 1) if line.strip() == header]


def toml_key_line(text: str, key: str, after: int = 0) -> int | None:
    """Line of the first ``key =`` assignment (bare or quoted key) after line ``after``."""
    pattern = re.compile(rf"""^\s*["']?{re.escape(key)}["']?\s*=""", re.IGNORECASE)
    for number, line in enumerate(text.splitlines(), 1):
        if number > after and pattern.match(line):
            return number
    return None


def make(
    name: str, ecosystem: Ecosystem, source_file: str, *, version: str | None = None, constraint: str | None = None,
    direct: bool | None = None, dev: bool = False, line: int | None = None, locked: bool = False,
    registry: str | None = None, integrity: str | None = None, parents: Iterable[str] = (),
) -> Dependency:
    return Dependency(
        name=name, ecosystem=ecosystem, version=version or None, constraint=clean_url(constraint),
        direct=direct, dev=dev, source_file=source_file, line=line, locked=locked,
        parents=sorted({clean_url(p) or p for p in parents}), registry=clean_url(registry), integrity=integrity or None,
    )


def dedupe(deps: list[Dependency]) -> list[Dependency]:
    """Merge entries with the same (ecosystem, name, version, source_file); parents are unioned.

    A merged entry is ``dev`` only if every occurrence is, and ``direct`` if any occurrence is.
    """
    merged: dict[tuple[str, str, str | None, str], Dependency] = {}
    for dep in deps:
        key = (dep.ecosystem.value, dep.name, dep.version, dep.source_file)
        seen = merged.get(key)
        if seen is None:
            merged[key] = dep
            continue
        seen.parents = sorted(set(seen.parents) | set(dep.parents))
        seen.dev = seen.dev and dep.dev
        if dep.direct or seen.direct:
            seen.direct = True
        elif seen.direct is None:
            seen.direct = dep.direct
        seen.constraint = seen.constraint or dep.constraint
        seen.registry = seen.registry or dep.registry
        seen.integrity = seen.integrity or dep.integrity
    return list(merged.values())


def reachable(graph: dict[T, list[T]], starts: Iterable[T]) -> set[T]:
    """Keys of ``graph`` reachable from ``starts`` (iterative, cycle-safe)."""
    seen: set[T] = set()
    stack = list(starts)
    while stack:
        node = stack.pop()
        if node in seen:
            continue
        seen.add(node)
        stack.extend(graph.get(node, ()))
    return seen
