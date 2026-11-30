"""Python lockfiles built from TOML ``[[package]]`` tables: poetry.lock, uv.lock, pdm.lock.

Limits: ``direct`` comes from the sibling pyproject.toml (or, for uv.lock, from the workspace
member entries inside the lock) and is None when neither is available. Older poetry.lock files
without ``category``/``groups`` carry no dev information, so ``dev`` is False there.
"""

from __future__ import annotations

import re
from typing import Any

from vulnix.models.inventory import Dependency, Ecosystem

from .common import Resolver, load_toml, make, pypi_name, reachable, read_sibling, toml_table_lines
from .python import declared_names

_REQ_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")


def _packages(text: str, rel_path: str) -> list[tuple[dict[str, Any], int | None]]:
    data = load_toml(text, rel_path)
    lines = toml_table_lines(text)
    packages = [p for p in data.get("package") or [] if isinstance(p, dict) and isinstance(p.get("name"), str)]
    return [(p, lines[i] if i < len(lines) else None) for i, p in enumerate(packages)]


def _emit(
    packages: list[tuple[dict[str, Any], int | None]], rel_path: str, *, requires: list[list[str]],
    dev: list[bool], direct: set[str] | None, sources: list[str | None], skip: frozenset[int] | set[int] = frozenset(),
) -> list[Dependency]:
    by_name: dict[str, list[int]] = {}
    for index, (package, _) in enumerate(packages):
        by_name.setdefault(pypi_name(package["name"]), []).append(index)
    parents: dict[int, set[str]] = {}
    for index, (package, _) in enumerate(packages):
        if index in skip:
            continue
        for name in requires[index]:
            for target in by_name.get(name, ()):
                parents.setdefault(target, set()).add(f"{pypi_name(package['name'])}@{package.get('version')}")
    out: list[Dependency] = []
    for index, (package, line) in enumerate(packages):
        if index in skip:
            continue
        name = pypi_name(package["name"])
        out.append(make(
            name, Ecosystem.PYPI, rel_path, version=str(package.get("version") or "") or None, locked=True,
            direct=None if direct is None else name in direct, dev=dev[index], line=line,
            registry=sources[index], parents=parents.get(index, ()),
        ))
    return out


def _source(package: dict[str, Any]) -> str | None:
    source = package.get("source")
    if not isinstance(source, dict):
        return None
    if "git" in source or source.get("type") == "git":
        return "git+" + str(source.get("git") or source.get("url"))
    for key in ("path", "directory", "editable", "virtual"):
        if key in source:
            return f"file:{source[key]}"
    if source.get("type") in ("directory", "file"):
        return f"file:{source.get('url')}"
    url = source.get("url") or source.get("registry")
    return str(url) if url else None


def parse_poetry_lock(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    packages = _packages(text, rel_path)
    requires = [[pypi_name(n) for n in (p.get("dependencies") or {})] for p, _ in packages]
    dev = [
        p.get("category") == "dev" or (isinstance(p.get("groups"), list) and "main" not in p["groups"])
        for p, _ in packages
    ]
    return _emit(
        packages, rel_path, requires=requires, dev=dev, sources=[_source(p) for p, _ in packages],
        direct=declared_names(read_sibling(resolver, rel_path, "pyproject.toml")),
    )


def parse_pdm_lock(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    packages = _packages(text, rel_path)
    requires = [
        [pypi_name(m.group(0)) for item in p.get("dependencies") or [] if isinstance(item, str) and (m := _REQ_NAME.match(item))]
        for p, _ in packages
    ]
    dev = [isinstance(p.get("groups"), list) and "default" not in p["groups"] for p, _ in packages]
    return _emit(
        packages, rel_path, requires=requires, dev=dev, sources=[_source(p) for p, _ in packages],
        direct=declared_names(read_sibling(resolver, rel_path, "pyproject.toml")),
    )


def _uv_names(items: Any) -> list[str]:
    return [pypi_name(i["name"]) for i in items or [] if isinstance(i, dict) and isinstance(i.get("name"), str)]


def parse_uv_lock(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    packages = _packages(text, rel_path)
    members = {
        i for i, (p, _) in enumerate(packages)
        if isinstance(p.get("source"), dict) and ({"virtual", "editable"} & set(p["source"]))
    }
    requires = [_uv_names(p.get("dependencies")) for p, _ in packages]
    direct: set[str] | None = None
    prod_direct: set[str] = set()
    if members:
        direct = set()
        for index in members:
            package = packages[index][0]
            prod_direct |= set(requires[index])
            direct |= set(requires[index])
            for section in ("optional-dependencies", "dev-dependencies"):
                for items in (package.get(section) or {}).values():
                    direct |= set(_uv_names(items))
    else:
        direct = declared_names(read_sibling(resolver, rel_path, "pyproject.toml"))
    graph = {pypi_name(p["name"]): requires[i] for i, (p, _) in enumerate(packages)}
    prod = reachable(graph, prod_direct) if members else None
    dev = [prod is not None and pypi_name(p["name"]) not in prod for p, _ in packages]
    return _emit(
        packages, rel_path, requires=requires, dev=dev, direct=direct, skip=members,
        sources=[_source(p) for p, _ in packages],
    )
