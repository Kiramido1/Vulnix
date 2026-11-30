"""NuGet: *.csproj / *.fsproj / *.vbproj PackageReference, Directory.Packages.props, packages.config,
packages.lock.json.

Limits: MSBuild is not evaluated. ``$(Property)`` is resolved only from literal PropertyGroup values
in the same file, conditions are ignored, and central versions come from the nearest
Directory.Packages.props reachable through the resolver. A plain ``Version="1.2.3"`` is NuGet's
minimum version and is reported as the declared version; floating or range versions are constraints.
"""

from __future__ import annotations

import posixpath
import re
import xml.etree.ElementTree as ET

from vulnix.models.inventory import Dependency, Ecosystem

from .common import SOFT_ERRORS, KeyLines, Resolver, is_exact, load_json, load_xml, make

_MSBUILD_PROP = re.compile(r"\$\(([^)]+)\)")


def _attr(node: ET.Element, name: str) -> str | None:
    """Attribute or child element value, case-insensitive on the name (MSBuild is case-insensitive)."""
    for key, value in node.attrib.items():
        if key.lower() == name.lower():
            return value.strip() or None
    for child in node:
        if child.tag.lower() == name.lower() and child.text and child.text.strip():
            return child.text.strip()
    return None


def _nuget_version(raw: str | None) -> tuple[str | None, str | None]:
    if not raw:
        return None, None
    bare = raw[1:-1] if raw.startswith("[") and raw.endswith("]") and "," not in raw else raw
    return (bare, None) if is_exact(bare) else (None, raw)


def _properties(root: ET.Element) -> dict[str, str]:
    return {
        node.tag.lower(): node.text.strip()
        for group in root.iter("PropertyGroup") for node in group if node.text and node.text.strip()
    }


def _expand(value: str | None, properties: dict[str, str]) -> str | None:
    if not value:
        return value
    return _MSBUILD_PROP.sub(lambda m: properties.get(m.group(1).lower(), m.group(0)), value)


def _central_versions(text: str | None) -> dict[str, str]:
    if not text:
        return {}
    try:
        root, _ = load_xml(text, "Directory.Packages.props")
    except SOFT_ERRORS:
        return {}
    properties = _properties(root)
    return {
        name.lower(): version
        for node in root.iter("PackageVersion")
        if (name := _attr(node, "Include")) and (version := _expand(_attr(node, "Version"), properties))
    }


def _find_central(rel_path: str, resolver: Resolver | None) -> dict[str, str]:
    if resolver is None:
        return {}
    directory = posixpath.dirname(rel_path)
    while True:
        text = resolver(posixpath.join(directory, "Directory.Packages.props"))
        if text is not None:
            return _central_versions(text)
        if not directory:
            return {}
        directory = posixpath.dirname(directory)


def parse_msbuild_project(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    root, lines = load_xml(text, rel_path)
    properties = _properties(root)
    central: dict[str, str] | None = None
    out: list[Dependency] = []
    for node in root.iter("PackageReference"):
        name = _attr(node, "Include")
        if not name:
            continue
        raw = _expand(_attr(node, "VersionOverride") or _attr(node, "Version"), properties)
        if raw is None:
            if central is None:
                central = _find_central(rel_path, resolver)
            raw = central.get(name.lower())
        version, constraint = _nuget_version(raw)
        out.append(make(
            name, Ecosystem.NUGET, rel_path, version=version, constraint=constraint, direct=True,
            dev=(_attr(node, "PrivateAssets") or "").lower() == "all", line=lines.get(node),
        ))
    return out


def parse_packages_props(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    root, lines = load_xml(text, rel_path)
    properties = _properties(root)
    out: list[Dependency] = []
    for node in root.iter("PackageVersion"):
        name = _attr(node, "Include")
        if name:
            version, constraint = _nuget_version(_expand(_attr(node, "Version"), properties))
            out.append(make(name, Ecosystem.NUGET, rel_path, version=version, constraint=constraint, line=lines.get(node)))
    return out


def parse_packages_config(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    root, lines = load_xml(text, rel_path)
    out: list[Dependency] = []
    for node in root.iter("package"):
        name = _attr(node, "id")
        if name:
            version, constraint = _nuget_version(_attr(node, "version"))
            out.append(make(
                name, Ecosystem.NUGET, rel_path, version=version, constraint=constraint, locked=version is not None,
                dev=(_attr(node, "developmentDependency") or "").lower() == "true", line=lines.get(node),
            ))
    return out


def parse_packages_lock(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    data = load_json(text, rel_path)
    lines = KeyLines(text, objects_only=True)
    out: list[Dependency] = []
    for framework, packages in (data.get("dependencies") or {}).items():
        if not isinstance(packages, dict):
            continue
        start = lines.find(framework) or 0
        resolved = {n.lower(): e.get("resolved") for n, e in packages.items() if isinstance(e, dict)}
        parents: dict[str, set[str]] = {}
        for name, entry in packages.items():
            if isinstance(entry, dict) and entry.get("type") != "Project":
                for required in entry.get("dependencies") or {}:
                    parents.setdefault(required.lower(), set()).add(f"{name}@{entry.get('resolved')}")
        for name, entry in packages.items():
            if not isinstance(entry, dict) or entry.get("type") == "Project" or not resolved.get(name.lower()):
                continue
            out.append(make(
                name, Ecosystem.NUGET, rel_path, version=str(entry["resolved"]), locked=True,
                constraint=entry.get("requested") if isinstance(entry.get("requested"), str) else None,
                direct=entry.get("type") == "Direct", line=lines.find(name, start),
                integrity=entry.get("contentHash"), parents=parents.get(name.lower(), ()),
            ))
    return out
