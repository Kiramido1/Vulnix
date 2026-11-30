"""Composer manifests and lockfiles: composer.json, composer.lock.

Limits: platform requirements (php, ext-*, lib-*, composer-*-api) are not packages and are skipped.
``direct`` in composer.lock is derived from the sibling composer.json and is None without it.
A branch alias such as ``dev-main`` is kept as a constraint, never as a version.
"""

from __future__ import annotations

import re
from typing import Any

from vulnix.models.inventory import Dependency, Ecosystem

from .common import SOFT_ERRORS, KeyLines, Resolver, is_exact, load_json, make, read_sibling

_PLATFORM = re.compile(r"^(php(-.*)?|hhvm|ext-.*|lib-.*|composer(-plugin-api|-runtime-api)?)$", re.IGNORECASE)
_NAME_LINE = re.compile(r'^\s*"name"\s*:\s*"([^"]+)"')


def _is_package(name: str) -> bool:
    return not _PLATFORM.match(name)


def parse_composer_json(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    data = load_json(text, rel_path)
    lines = KeyLines(text)
    out: list[Dependency] = []
    for section, dev in (("require", False), ("require-dev", True)):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        start = lines.find(section) or 0
        for name, spec in block.items():
            if _is_package(name):
                spec = spec.strip() if isinstance(spec, str) else None
                pinned = spec.lstrip("=vV") if spec else ""
                exact = bool(spec) and is_exact(pinned)  # exact pin; still only a declaration (locked=False)
                out.append(make(
                    name, Ecosystem.PACKAGIST, rel_path, version=pinned if exact else None,
                    constraint=None if exact else spec, direct=True, dev=dev, line=lines.find(name, start),
                ))
    return out


def _declared(text: str | None) -> set[str] | None:
    if not text:
        return None
    try:
        return {d.name.lower() for d in parse_composer_json(text, "composer.json")}
    except SOFT_ERRORS:
        return None


def parse_composer_lock(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    data = load_json(text, rel_path)
    declared = _declared(read_sibling(resolver, rel_path, "composer.json"))
    name_lines: dict[str, int] = {}
    for number, line in enumerate(text.splitlines(), 1):
        match = _NAME_LINE.match(line)
        if match:
            name_lines.setdefault(match.group(1), number)
    entries: list[tuple[dict[str, Any], bool]] = [
        (package, dev) for section, dev in (("packages", False), ("packages-dev", True))
        for package in data.get(section) or [] if isinstance(package, dict) and isinstance(package.get("name"), str)
    ]
    parents: dict[str, set[str]] = {}
    for package, _ in entries:
        for required in package.get("require") or {}:
            parents.setdefault(required.lower(), set()).add(f"{package['name']}@{_version(package)[0] or package.get('version')}")
    out: list[Dependency] = []
    for package, dev in entries:
        name = package["name"]
        version, constraint = _version(package)
        dist = package.get("dist") if isinstance(package.get("dist"), dict) else {}
        source = package.get("source") if isinstance(package.get("source"), dict) else {}
        out.append(make(
            name, Ecosystem.PACKAGIST, rel_path, version=version, constraint=constraint, locked=True, dev=dev,
            direct=None if declared is None else name.lower() in declared, line=name_lines.get(name),
            registry=dist.get("url") or source.get("url"), integrity=dist.get("shasum"),
            parents=parents.get(name.lower(), ()),
        ))
    return out


def _version(package: dict[str, Any]) -> tuple[str | None, str | None]:
    raw = str(package.get("version") or "")
    stripped = raw[1:] if raw[:1] in "vV" and raw[1:2].isdigit() else raw
    return (stripped, None) if is_exact(stripped) else (None, raw or None)
