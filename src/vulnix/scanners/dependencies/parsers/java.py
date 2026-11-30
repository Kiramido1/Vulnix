"""Maven and Gradle: pom.xml, build.gradle / build.gradle.kts, gradle.lockfile.

Limits: a pom.xml is read on its own (no parent POM, BOM import or profile activation is resolved),
so a dependency whose version is managed elsewhere has version None. Gradle build scripts are
matched with patterns, not evaluated: only literal string/map notations and simple literal
variables are understood; version catalogs (libs.versions.toml) are not read.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from vulnix.core.errors import ParseError
from vulnix.models.inventory import Dependency, Ecosystem

from .common import Resolver, child_text, is_exact, load_xml, make

_PROPERTY = re.compile(r"\$\{([^}]+)\}")
_DEP_PATHS = (
    ("dependencies/dependency", True),
    ("dependencyManagement/dependencies/dependency", False),
    ("profiles/profile/dependencies/dependency", True),
    ("profiles/profile/dependencyManagement/dependencies/dependency", False),
)
_DEV_SCOPES = {"test"}


def _maven_version(raw: str | None) -> tuple[str | None, str | None]:
    if not raw:
        return None, None
    if "${" in raw or any(ch in raw for ch in "[(,") or not is_exact(raw):
        return None, raw
    return raw, None


def parse_pom(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    root, lines = load_xml(text, rel_path)
    if root.tag != "project":
        raise ParseError(rel_path, "not a Maven POM (root element is not <project>)")
    parent = root.find("parent")
    parent_version = child_text(parent, "version") if parent is not None else None
    parent_group = child_text(parent, "groupId") if parent is not None else None
    properties: dict[str, str] = {}
    for node in root.findall("properties/*"):
        if node.text and node.text.strip():
            properties[node.tag] = node.text.strip()
    builtin = {
        "project.version": child_text(root, "version") or parent_version,
        "project.groupId": child_text(root, "groupId") or parent_group,
        "project.artifactId": child_text(root, "artifactId"),
        "project.parent.version": parent_version,
        "project.parent.groupId": parent_group,
    }
    for key, value in list(builtin.items()):
        if value:
            properties.setdefault(key, value)
            properties.setdefault(key.replace("project.", "pom."), value)

    def expand(value: str | None) -> str | None:
        for _ in range(10):  # bounded: properties may reference each other
            if not value or "${" not in value:
                break
            replaced = _PROPERTY.sub(lambda m: properties.get(m.group(1), m.group(0)), value)
            if replaced == value:
                break
            value = replaced
        return value

    def coordinates(node: ET.Element) -> str | None:
        group, artifact = expand(child_text(node, "groupId")), expand(child_text(node, "artifactId"))
        return f"{group}:{artifact}" if group and artifact else None

    managed: dict[str, str] = {}
    for node in root.findall("dependencyManagement/dependencies/dependency"):
        name, version = coordinates(node), expand(child_text(node, "version"))
        if name and version:
            managed.setdefault(name, version)
    out: list[Dependency] = []
    for path, is_direct in _DEP_PATHS:
        for node in root.findall(path):
            name = coordinates(node)
            if not name:
                continue
            version, constraint = _maven_version(expand(child_text(node, "version")) or managed.get(name))
            out.append(make(
                name, Ecosystem.MAVEN, rel_path, version=version, constraint=constraint,
                direct=True if is_direct else None, dev=(child_text(node, "scope") or "").lower() in _DEV_SCOPES,
                line=lines.get(node),
            ))
    return out


_GRADLE_CONFIG = re.compile(
    r"(?i)^(?:\w*(?:implementation|api|compile|compileonly|runtimeonly|runtime|classpath|annotationprocessor)|kapt\w*|ksp\w*)$"
)
_GRADLE_CALL = re.compile(r"^\s*([A-Za-z]\w*)\s*[( ]\s*(.+)$")
_GRADLE_STRING = re.compile(r"""^(?:(?:enforcedPlatform|platform)\s*\(\s*)?(["'])([^"']+)\1""")
_GRADLE_MAP = re.compile(r"""\b(group|name|version)\s*[:=]\s*(["'])([^"']*)\2""")
_GRADLE_VAR = re.compile(r"""^\s*(?:def|val|var|const val|ext\.)?\s*(?:ext\.)?([A-Za-z_]\w*)\s*=\s*(["'])([^"'$]+)\2\s*;?\s*$""")
_GRADLE_REF = re.compile(r"\$\{?([A-Za-z_][\w.]*)\}?")


def _gradle_version(raw: str | None, variables: dict[str, str]) -> tuple[str | None, str | None]:
    if not raw:
        return None, None
    value = _GRADLE_REF.sub(lambda m: variables.get(m.group(1).split(".")[-1], m.group(0)), raw)
    if "$" in value or "+" in value or value.startswith("latest.") or not is_exact(value.split("@")[0]):
        return None, value
    return value.split("@")[0], None


def parse_gradle(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    source = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.DOTALL)
    lines = [line.split("//", 1)[0] if "://" not in line else line for line in source.splitlines()]
    variables: dict[str, str] = {}
    for line in lines:
        match = _GRADLE_VAR.match(line)
        if match:
            variables.setdefault(match.group(1), match.group(3))
    out: list[Dependency] = []
    for number, line in enumerate(lines, 1):
        call = _GRADLE_CALL.match(line)
        if not call or not _GRADLE_CONFIG.match(call.group(1)):
            continue
        config, rest = call.group(1).lower(), call.group(2).strip()
        string = _GRADLE_STRING.match(rest)
        if string:
            parts = string.group(2).split(":")
            if len(parts) < 2 or not parts[0] or not parts[1]:
                continue
            group, artifact, raw = parts[0], parts[1], parts[2] if len(parts) > 2 else None
        else:
            fields = {m.group(1): m.group(3) for m in _GRADLE_MAP.finditer(rest)}
            if "group" not in fields or "name" not in fields:
                continue
            group, artifact, raw = fields["group"], fields["name"], fields.get("version")
        version, constraint = _gradle_version(raw, variables)
        out.append(make(
            f"{group}:{artifact}", Ecosystem.MAVEN, rel_path, version=version, constraint=constraint, direct=True,
            dev=config.startswith(("test", "androidtest")), line=number,
        ))
    return out


def parse_gradle_lockfile(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    out: list[Dependency] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", "empty=")):
            continue
        coordinate, separator, configurations = line.partition("=")
        parts = coordinate.split(":")
        if not separator or len(parts) != 3 or not all(parts):
            raise ParseError(rel_path, f"unexpected content at line {number}")
        configs = [c for c in configurations.split(",") if c]
        out.append(make(
            f"{parts[0]}:{parts[1]}", Ecosystem.MAVEN, rel_path, version=parts[2], locked=True, line=number,
            dev=bool(configs) and all(c.lower().startswith(("test", "androidtest")) for c in configs),
        ))
    return out
