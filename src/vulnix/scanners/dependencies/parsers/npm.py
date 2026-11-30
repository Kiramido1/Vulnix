"""npm manifests and lockfiles: package.json, package-lock.json / npm-shrinkwrap.json (v1, v2, v3).

Limits: package.json yields declared constraints; only an exact pin such as ``1.3.0`` yields a version, and it is
never ``locked`` (a declaration is not proof of what is installed). Workspace packages inside a
lockfile are not reported as dependencies; their declared dependencies count as direct.
"""

from __future__ import annotations

from typing import Any

from vulnix.models.inventory import Dependency, Ecosystem

from .common import SOFT_ERRORS, KeyLines, Resolver, is_exact, load_json, make, read_sibling

MANIFEST_SECTIONS = (
    ("dependencies", False), ("devDependencies", True), ("optionalDependencies", False), ("peerDependencies", False),
)
_NM = "node_modules/"


def manifest_specs(text: str | None) -> tuple[dict[str, set[str]], set[str]] | None:
    """(declared name -> ranges, dev-only names) of a package.json text; None when unusable."""
    if not text:
        return None
    try:
        data = load_json(text, "package.json")
    except SOFT_ERRORS:
        return None
    every: dict[str, set[str]] = {}
    prod: set[str] = set()
    for section, dev in MANIFEST_SECTIONS:
        block = data.get(section)
        if isinstance(block, dict):
            for name, spec in block.items():
                every.setdefault(name, set()).add(str(spec))
            if not dev:
                prod |= set(block)
    return every, set(every) - prod


def parse_package_json(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    data = load_json(text, rel_path)
    lines = KeyLines(text)
    out: list[Dependency] = []
    for section, dev in MANIFEST_SECTIONS:
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        start = lines.find(section) or 0
        for name, spec in block.items():
            spec = spec.strip() if isinstance(spec, str) else None
            pinned = spec.lstrip("=v") if spec else ""
            exact = bool(spec) and is_exact(pinned)  # "1.3.0" pins one version; still a declaration (locked=False)
            out.append(make(
                name, Ecosystem.NPM, rel_path, version=pinned if exact else None, constraint=None if exact else spec,
                direct=True, dev=dev, line=lines.find(name, start),
            ))
    return out


def parse_package_lock(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    data = load_json(text, rel_path)
    lines = KeyLines(text, objects_only=True)
    if isinstance(data.get("packages"), dict):
        return _lock_v2(data["packages"], rel_path, lines)
    if isinstance(data.get("dependencies"), dict):
        return _lock_v1(data["dependencies"], rel_path, lines, manifest_specs(read_sibling(resolver, rel_path, "package.json")))
    return []


def _version_fields(raw: Any, resolved: Any) -> tuple[str | None, str | None, str | None]:
    """(version, constraint, registry) for a lock entry; a non-registry spec is not a version."""
    registry = resolved if isinstance(resolved, str) else None
    if isinstance(raw, str) and is_exact(raw):
        return raw, None, registry
    spec = raw if isinstance(raw, str) else None
    return None, spec, registry or spec


def _lock_v2(packages: dict[str, Any], rel_path: str, lines: KeyLines) -> list[Dependency]:
    direct: set[str] = set()
    for path, entry in packages.items():
        if _NM not in path and isinstance(entry, dict):  # root ("") and workspace packages
            for section, _ in MANIFEST_SECTIONS:
                direct |= set(entry.get(section) or {})
    labels: dict[str, str] = {}
    names: dict[str, str] = {}
    for path, entry in packages.items():
        if _NM in path and isinstance(entry, dict) and not entry.get("link"):
            name = entry.get("name") if isinstance(entry.get("name"), str) else path.rsplit(_NM, 1)[1]
            names[path] = name
            labels[path] = f"{name}@{entry.get('version')}"
    parents: dict[str, set[str]] = {}
    for path, entry in packages.items():
        if path not in labels:
            continue
        required: set[str] = set()
        for section in ("dependencies", "optionalDependencies", "peerDependencies"):
            required |= set(entry.get(section) or {})
        for name in required:
            found = _resolve(path, name, labels)
            if found:
                parents.setdefault(found, set()).add(labels[path])
    out: list[Dependency] = []
    for path, name in names.items():
        entry = packages[path]
        version, constraint, registry = _version_fields(entry.get("version"), entry.get("resolved"))
        out.append(make(
            name, Ecosystem.NPM, rel_path, version=version, constraint=constraint, locked=True,
            direct=path == _NM + name and name in direct, dev=bool(entry.get("dev")), line=lines.find(path),
            registry=registry, integrity=entry.get("integrity"), parents=parents.get(path, ()),
        ))
    return out


def _resolve(path: str, name: str, known: dict[str, str]) -> str | None:
    """Node resolution: look in the package's own node_modules, then in each ancestor's."""
    base = path
    while True:
        candidate = f"{base}/{_NM}{name}"
        if candidate in known:
            return candidate
        cut = base.rfind("/" + _NM)
        if cut < 0:
            top = _NM + name
            return top if top in known else None
        base = base[:cut]


def _lock_v1(
    tree: dict[str, Any], rel_path: str, lines: KeyLines, manifest: tuple[dict[str, set[str]], set[str]] | None,
) -> list[Dependency]:
    # nodes: (name, entry, chain of enclosing dependency maps from the root to this node's own level)
    nodes: list[tuple[str, dict[str, Any], tuple[dict[str, Any], ...]]] = []
    stack = [(iter(tree.items()), (tree,))]
    while stack:  # pre-order, i.e. the order the entries appear in the file
        items, chain = stack[-1]
        for name, entry in items:
            if not isinstance(entry, dict):
                continue
            nodes.append((name, entry, chain))
            nested = entry.get("dependencies")
            if isinstance(nested, dict):
                stack.append((iter(nested.items()), (*chain, nested)))
                break
        else:
            stack.pop()
    parents: dict[int, set[str]] = {}
    for name, entry, chain in nodes:
        scopes = [entry["dependencies"], *reversed(chain)] if isinstance(entry.get("dependencies"), dict) else list(reversed(chain))
        for required in entry.get("requires") or {}:
            for scope in scopes:
                if isinstance(scope.get(required), dict):
                    parents.setdefault(id(scope[required]), set()).add(f"{name}@{entry.get('version')}")
                    break
    out: list[Dependency] = []
    last_line = 0
    for name, entry, chain in nodes:
        version, constraint, registry = _version_fields(entry.get("version"), entry.get("resolved"))
        top = len(chain) == 1
        direct = (name in manifest[0]) if (manifest and top) else (None if top else False)
        line = lines.find(name, last_line)
        last_line = line or last_line
        out.append(make(
            name, Ecosystem.NPM, rel_path, version=version, constraint=constraint, locked=True, direct=direct,
            dev=bool(entry.get("dev")), line=line, registry=registry, integrity=entry.get("integrity"),
            parents=parents.get(id(entry), ()),
        ))
    return out
