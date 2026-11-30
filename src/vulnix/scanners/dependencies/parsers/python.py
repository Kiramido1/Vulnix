"""Python manifests: requirements/constraints files, pyproject.toml (PEP 621, PEP 735, Poetry, PDM/uv dev
groups), Pipfile.lock.

Limits: ``-r`` includes are followed through the resolver callback only (never outside the scan
root); ``-c`` constraint references are not followed. Environment markers are dropped, so a
dependency that only applies to another platform is still listed. Requirements files do not say
whether an entry is direct, so ``direct`` is None there.
"""

from __future__ import annotations

import re
from typing import Any

from vulnix.models.inventory import Dependency, Ecosystem

from .common import (
    SOFT_ERRORS,
    VCS_PREFIXES,
    KeyLines,
    Resolver,
    is_exact,
    load_json,
    load_toml,
    make,
    pypi_name,
    sibling,
    toml_key_line,
)

_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")
_AT_URL = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*@\s*(\S+)")
_PIN = re.compile(r"^={2,3}\s*([^\s,;*]+)$")
_HASH = re.compile(r"--hash[= ]\s*(\S+)")
_EGG = re.compile(r"[#&]egg=([A-Za-z0-9._-]+)")
_OPTION_INCLUDE = re.compile(r"^(?:-r|--requirement)(?:\s+|=)(\S+)")
_OPTION_EDITABLE = re.compile(r"^(?:-e|--editable)(?:\s+|=)(.+)$")
_DEV_GROUPS = {"dev", "develop", "development", "test", "tests", "testing", "lint", "docs", "doc", "typing", "ci"}
_PATHLIKE = ("./", "../", "/", "~/", ".\\")


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """(start line, text) with backslash continuations joined and comments removed."""
    out: list[tuple[int, str]] = []
    buffer, start = "", 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not buffer:
            start = number
        line = raw.rstrip()
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        buffer += line
        cleaned = re.sub(r"(^|\s)#.*$", "", buffer).strip()
        if cleaned:
            out.append((start, cleaned))
        buffer = ""
    if buffer.strip():
        out.append((start, buffer.strip()))
    return out


def _is_source(spec: str) -> bool:
    return "://" in spec or spec.startswith((*VCS_PREFIXES, *_PATHLIKE)) or spec in (".", "..")


def _source_name(spec: str) -> str | None:
    egg = _EGG.search(spec)
    if egg:
        return egg.group(1)
    tail = re.split(r"[#?]", spec)[0].rstrip("/").rsplit("/", 1)[-1].split("@")[0]
    tail = re.sub(r"\.(git|zip|whl|tar\.gz|tgz|tar\.bz2)$", "", tail)
    tail = re.sub(r"-\d.*$", "", tail)  # sdist / wheel version suffix
    return tail if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", tail) else None


def parse_requirement(spec: str, rel_path: str, line: int | None = None, **flags: Any) -> Dependency | None:
    """One PEP 508 requirement or pip source line -> Dependency (None when no package name is derivable)."""
    hashes = _HASH.findall(spec)
    spec = re.sub(r"\s--[A-Za-z-]+(?:[= ]\S+)?", "", " " + spec).strip()  # per-requirement options
    integrity = " ".join(hashes) or None
    at_url = _AT_URL.match(spec)
    if at_url:
        url = at_url.group(2)
        return make(pypi_name(at_url.group(1)), Ecosystem.PYPI, rel_path, constraint=url, registry=url, line=line, **flags)
    if _is_source(spec):
        name = _source_name(spec)
        source = spec if "://" in spec or spec.startswith(VCS_PREFIXES) else f"file:{spec}"
        if not name:
            return None
        return make(pypi_name(name), Ecosystem.PYPI, rel_path, constraint=source, registry=source, line=line, **flags)
    spec = spec.split(";", 1)[0].strip()
    match = _REQ.match(spec)
    if not match:
        return None
    specifier = match.group(2).replace(" ", "").strip("()")
    pin = _PIN.match(specifier)
    return make(
        pypi_name(match.group(1)), Ecosystem.PYPI, rel_path, version=pin.group(1) if pin else None,
        constraint=None if pin else (specifier or None), line=line, integrity=integrity, **flags,
    )


def parse_requirements(
    text: str, rel_path: str, resolver: Resolver | None = None, _seen: frozenset[str] = frozenset(),
) -> list[Dependency]:
    out: list[Dependency] = []
    seen = _seen | {rel_path}
    for number, line in _logical_lines(text):
        include = _OPTION_INCLUDE.match(line)
        if include:
            target = sibling(rel_path, include.group(1))
            if resolver and target not in seen and not target.startswith(("../", "/")):
                included = resolver(target)
                if included is not None:
                    out.extend(parse_requirements(included, target, resolver, seen))
            continue
        editable = _OPTION_EDITABLE.match(line)
        if editable:
            line = editable.group(1).strip()
            if not _is_source(line):
                line = f"./{line}"
        elif line.startswith("-"):
            continue  # index / constraint / global options
        dep = parse_requirement(line, rel_path, number)
        if dep:
            out.append(dep)
    return out


def _poetry_dep(name: str, value: Any, rel_path: str, dev: bool, line: int | None) -> list[Dependency]:
    if isinstance(value, list):
        return [d for item in value[:1] for d in _poetry_dep(name, item, rel_path, dev, line)]
    flags: dict[str, Any] = {"direct": True, "dev": dev, "line": line}
    if isinstance(value, dict):
        for key, prefix in (("git", "git+"), ("url", ""), ("path", "file:")):
            if isinstance(value.get(key), str):
                source = prefix + value[key]
                return [make(pypi_name(name), Ecosystem.PYPI, rel_path, constraint=source, registry=source, **flags)]
        value = value.get("version")
    if not isinstance(value, str):
        return [make(pypi_name(name), Ecosystem.PYPI, rel_path, **flags)]
    spec = value.strip()
    exact = spec.removeprefix("==").strip()
    if is_exact(exact) and (spec.startswith("==") or spec[:1].isdigit()):
        return [make(pypi_name(name), Ecosystem.PYPI, rel_path, version=exact, **flags)]
    return [make(pypi_name(name), Ecosystem.PYPI, rel_path, constraint=spec, **flags)]


def parse_pyproject(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    data = load_toml(text, rel_path)
    out: list[Dependency] = []

    def pep508(items: Any, dev: bool) -> None:
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, str):
                continue  # PEP 735 {include-group = "..."}
            dep = parse_requirement(item, rel_path, _string_line(text, item), direct=True, dev=dev)
            if dep:
                out.append(dep)

    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    pep508(project.get("dependencies"), False)
    for group, items in (project.get("optional-dependencies") or {}).items():
        pep508(items, group.lower() in _DEV_GROUPS)
    for items in (data.get("dependency-groups") or {}).values():
        pep508(items, True)

    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
    for items in ((tool.get("pdm") or {}).get("dev-dependencies") or {}).values():
        pep508(items, True)
    pep508((tool.get("uv") or {}).get("dev-dependencies"), True)

    poetry = tool.get("poetry") or {}
    tables: list[tuple[dict[str, Any], bool, str]] = [
        (poetry.get("dependencies") or {}, False, "[tool.poetry.dependencies]"),
        (poetry.get("dev-dependencies") or {}, True, "[tool.poetry.dev-dependencies]"),
    ]
    for group, body in (poetry.get("group") or {}).items():
        tables.append(((body or {}).get("dependencies") or {}, group != "main", f"[tool.poetry.group.{group}.dependencies]"))
    for table, dev, header in tables:
        start = next((n for n, raw in enumerate(text.splitlines(), 1) if raw.strip() == header), 0)
        for name, value in table.items():
            if name.lower() != "python":
                out.extend(_poetry_dep(name, value, rel_path, dev, toml_key_line(text, name, start)))
    return out


def _string_line(text: str, literal: str) -> int | None:
    for number, line in enumerate(text.splitlines(), 1):
        if f'"{literal}"' in line or f"'{literal}'" in line:
            return number
    return None


def declared_names(pyproject_text: str | None) -> set[str] | None:
    """Normalised names declared in a pyproject.toml (for marking lockfile entries direct)."""
    if not pyproject_text:
        return None
    try:
        return {dep.name for dep in parse_pyproject(pyproject_text, "pyproject.toml")}
    except SOFT_ERRORS:
        return None


def parse_pipfile_lock(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    data = load_json(text, rel_path)
    lines = KeyLines(text, objects_only=True)
    out: list[Dependency] = []
    for section, dev in (("default", False), ("develop", True)):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        start = lines.find(section) or 0
        for name, entry in block.items():
            entry = entry if isinstance(entry, dict) else {}
            raw = entry.get("version")
            version = raw.lstrip("=").strip() if isinstance(raw, str) and raw.startswith("==") else None
            source = next((p + entry[k] for k, p in (("git", "git+"), ("file", ""), ("path", "file:")) if entry.get(k)), None)
            if source and entry.get("git") and isinstance(entry.get("ref"), str):
                source = f"{source}@{entry['ref']}"
            hashes = entry.get("hashes")
            out.append(make(
                pypi_name(name), Ecosystem.PYPI, rel_path, version=version, locked=True, dev=dev,
                constraint=None if version else (source or (raw if isinstance(raw, str) else None)),
                registry=source, integrity=" ".join(hashes) if isinstance(hashes, list) else None,
                line=lines.find(name, start),
            ))
    return out
