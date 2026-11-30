"""Cargo manifests and lockfiles: Cargo.toml, Cargo.lock.

Limits: a Cargo.toml requirement such as ``"1.0"`` is a caret range, so only ``=x.y.z`` yields a
version. In Cargo.lock, packages without a ``source`` are workspace members or path crates: they are
not reported, and what they require is treated as direct when no Cargo.toml is available.
Cargo.lock has no dev scope; ``dev`` is set only for direct dev-dependencies named in Cargo.toml.
"""

from __future__ import annotations

from typing import Any

from vulnix.models.inventory import Dependency, Ecosystem

from .common import (
    SOFT_ERRORS,
    Resolver,
    is_exact,
    load_toml,
    make,
    read_sibling,
    toml_key_line,
    toml_table_lines,
)

_SECTIONS = (("dependencies", False), ("dev-dependencies", True), ("build-dependencies", False))


def _requirement(name: str, value: Any, workspace: dict[str, Any]) -> tuple[str, str | None, str | None, str | None]:
    """(real crate name, version, constraint, registry) for one manifest entry."""
    if isinstance(value, dict) and value.get("workspace") is True and name in workspace:
        value = workspace[name]
    if isinstance(value, dict):
        name = value.get("package") or name
        for key, prefix in (("git", "git+"), ("path", "file:")):
            if isinstance(value.get(key), str) and not isinstance(value.get("version"), str):
                source = prefix + value[key]
                return name, None, source, source
        value = value.get("version")
    if not isinstance(value, str):
        return name, None, None, None
    spec = value.strip()
    if spec.startswith("=") and is_exact(spec[1:].strip()):
        return name, spec[1:].strip(), None, None
    return name, None, spec, None


def _tables(data: dict[str, Any]) -> list[tuple[dict[str, Any], bool, str]]:
    tables = [(data.get(section) or {}, dev, f"[{section}]") for section, dev in _SECTIONS]
    for target, body in (data.get("target") or {}).items():
        for section, dev in _SECTIONS:
            tables.append(((body or {}).get(section) or {}, dev, f"[target.{target}.{section}]"))
    return tables


def parse_cargo_toml(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    data = load_toml(text, rel_path)
    workspace = (data.get("workspace") or {}).get("dependencies") or {}
    tables = [*_tables(data), (workspace, False, "[workspace.dependencies]")]
    source_lines = text.splitlines()
    out: list[Dependency] = []
    for table, dev, header in tables:
        start = next((n for n, raw in enumerate(source_lines, 1) if raw.strip().replace("'", '"') == header.replace("'", '"')), 0)
        for name, value in table.items():
            real, version, constraint, registry = _requirement(name, value, workspace)
            line = toml_key_line(text, name, start) or toml_key_line(text, f"{header[1:-1]}.{name}") or _table_line(text, name)
            out.append(make(
                real, Ecosystem.CRATES, rel_path, version=version, constraint=constraint, direct=True, dev=dev,
                line=line, registry=registry,
            ))
    return out


def _table_line(text: str, name: str) -> int | None:
    """Line of a ``[dependencies.name]`` style sub-table header."""
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.rstrip("]").endswith(f".{name}"):
            return number
    return None


def manifest_names(text: str | None) -> tuple[set[str], set[str]] | None:
    """(all declared crate names, dev-only names) from a Cargo.toml text."""
    if not text:
        return None
    try:
        deps = parse_cargo_toml(text, "Cargo.toml")
    except SOFT_ERRORS:
        return None
    every = {d.name for d in deps}
    return every, every - {d.name for d in deps if not d.dev}


def parse_cargo_lock(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    data = load_toml(text, rel_path)
    lines = toml_table_lines(text)
    packages = [p for p in data.get("package") or [] if isinstance(p, dict) and isinstance(p.get("name"), str)]
    by_name: dict[str, list[int]] = {}
    for index, package in enumerate(packages):
        by_name.setdefault(package["name"], []).append(index)

    def targets(reference: str) -> list[int]:
        parts = reference.split()
        found = by_name.get(parts[0], [])
        if len(parts) > 1:
            found = [i for i in found if packages[i].get("version") == parts[1]]
        return found

    manifest = manifest_names(read_sibling(resolver, rel_path, "Cargo.toml"))
    parents: dict[int, set[str]] = {}
    required_by_local: set[int] = set()
    local = {i for i, p in enumerate(packages) if not p.get("source")}
    for index, package in enumerate(packages):
        for reference in package.get("dependencies") or []:
            for target in targets(str(reference)):
                if index in local:
                    required_by_local.add(target)
                else:
                    parents.setdefault(target, set()).add(f"{package['name']}@{package.get('version')}")
    out: list[Dependency] = []
    for index, package in enumerate(packages):
        if index in local:
            continue
        name = package["name"]
        if manifest:
            direct: bool | None = name in manifest[0] and (index in required_by_local or not local)
        else:
            direct = index in required_by_local if local else None
        out.append(make(
            name, Ecosystem.CRATES, rel_path, version=str(package.get("version") or "") or None, locked=True,
            direct=direct, dev=bool(manifest and direct and name in manifest[1]),
            line=lines[index] if index < len(lines) else None, registry=package.get("source"),
            integrity=package.get("checksum"), parents=parents.get(index, ()),
        ))
    return out
