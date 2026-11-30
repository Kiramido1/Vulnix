"""pnpm-lock.yaml parser (lockfile v5, v6 and v9 key styles), loaded with yaml.safe_load only.

Limits: lockfile v9 has no per-package dev flag, so ``dev`` there means "not reachable from a
production dependency of any importer". Workspace ``link:`` dependencies are skipped.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

from vulnix.core.errors import ParseError
from vulnix.models.inventory import Dependency, Ecosystem

from .common import Resolver, is_exact, make, reachable

_SECTIONS = (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True))
Key = tuple[str, str]


_V5_KEY = re.compile(r"^/((?:@[^/@]+/)?[^/@]+)/(\d[^/]*)$")
_ALIAS = re.compile(r"^(?:@[^/@]+/)?[^/@:]+@\d")


def split_key(key: str) -> Key:
    """('name', 'version-or-source') from '/name/1.0.0_peer', '/name@1.0.0(peer)' or 'name@1.0.0'."""
    body = key.split("(", 1)[0]
    v5 = _V5_KEY.match(body)
    if v5:
        return v5.group(1), v5.group(2).split("_", 1)[0]
    body = body.lstrip("/")
    cut = body.find("@", 1)
    if cut > 0:
        return body[:cut], body[cut + 1:]
    name, _, version = body.rpartition("/")
    return name, version


def _ref(name: str, value: Any) -> Key | None:
    """Normalise a dependency reference ('1.0.0(peer)', '1.0.0_peer', '/alias/1.0.0', {version: ...})."""
    if isinstance(value, dict):
        value = value.get("version")
    if not isinstance(value, str) or value.startswith(("link:", "workspace:")):
        return None
    if value.startswith("/"):
        return split_key(value)
    if value[:1].isdigit():  # plain version, possibly with a peer suffix: 1.0.4_react@18.2.0, 1.0.4(react@18.2.0)
        return name, re.split(r"[(_]", value, maxsplit=1)[0]
    if _ALIAS.match(value):
        return split_key(value)
    return name, value.split("(", 1)[0]


def _line_index(text: str) -> dict[str, int]:
    index: dict[str, int] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith("  ") and not line.startswith("   ") and line.rstrip().endswith(":"):
            index.setdefault(line.strip()[:-1].strip("'\""), number)
    return index


def parse_pnpm_lock(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    try:
        data = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError) as exc:
        raise ParseError(rel_path, f"invalid YAML ({type(exc).__name__})") from None
    if not isinstance(data, dict):
        raise ParseError(rel_path, "expected a YAML mapping")
    packages: dict[str, Any] = data.get("packages") or {}
    snapshots: dict[str, Any] = data.get("snapshots") or packages
    importers = list((data.get("importers") or {}).values()) or [data]

    direct: set[Key] = set()
    prod_direct: set[Key] = set()
    for importer in importers:
        for section, dev in _SECTIONS:
            for name, value in ((importer or {}).get(section) or {}).items():
                ref = _ref(name, value)
                if ref:
                    direct.add(ref)
                    if not dev:
                        prod_direct.add(ref)

    graph: dict[Key, list[Key]] = {}
    for key, entry in snapshots.items():
        node = split_key(key)
        targets = graph.setdefault(node, [])
        for section in ("dependencies", "optionalDependencies"):
            for name, value in ((entry or {}).get(section) or {}).items():
                ref = _ref(name, value)
                if ref:
                    targets.append(ref)
    parents: dict[Key, set[str]] = {}
    for node, targets in graph.items():
        for target in targets:
            parents.setdefault(target, set()).add(f"{node[0]}@{node[1]}")
    has_dev_flag = any(isinstance(e, dict) and "dev" in e for e in packages.values())
    prod = None if has_dev_flag else reachable(graph, prod_direct)

    lines = _line_index(text)
    out: list[Dependency] = []
    for key, entry in packages.items():
        entry = entry or {}
        node = split_key(key)
        name, version = node
        resolution = entry.get("resolution") or {}
        source = resolution.get("tarball") or resolution.get("repo")
        exact = is_exact(version)
        out.append(make(
            name, Ecosystem.NPM, rel_path, version=version if exact else None, constraint=None if exact else version,
            locked=True, direct=node in direct, dev=bool(entry.get("dev")) if prod is None else node not in prod,
            line=lines.get(key), registry=source or (None if exact else version),
            integrity=resolution.get("integrity"), parents=parents.get(node, ()),
        ))
    return out
