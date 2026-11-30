"""Python project detection: FastAPI, Django, Flask and the Python language from dependency manifests.

Reads requirements*.txt, pyproject.toml (PEP 621 and Poetry tables), Pipfile, setup.py / setup.cfg and
resolves versions through poetry.lock, uv.lock or Pipfile.lock. Also recognises Django's manage.py and
settings.py (INSTALLED_APPS). Limits: '-r' includes and constraints files are not followed; setup.py
is pattern-matched, never executed.
"""

from __future__ import annotations

import re
import tomllib

from vulnix.discovery.collector import Collector, Tree, basename, parent
from vulnix.discovery.versions import (
    exact_version,
    norm_py,
    pipfile_lock_version,
    python_pin,
    toml_package_version,
)
from vulnix.models import Confidence

FRAMEWORKS: dict[str, str] = {"fastapi": "FastAPI", "django": "Django", "flask": "Flask"}
_LOCKS = (
    ("poetry.lock", toml_package_version),
    ("uv.lock", toml_package_version),
    ("Pipfile.lock", pipfile_lock_version),
)
_REQ_FILE = re.compile(r"^requirements([-_.][\w.-]*)?\.(txt|in)$", re.IGNORECASE)
_PEP508 = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)")
_SETUP = re.compile(r"""['"]\s*(fastapi|django|flask)\s*(?:\[[^\]]*\])?\s*((?:[=<>~!]=|[<>])[^'";]*)?['"]""", re.IGNORECASE)
_SETUP_CFG = re.compile(r"^\s*(fastapi|django|flask)\s*(?:\[[^\]]*\])?\s*((?:[=<>~!]=|[<>])[^;#\n]*)?$", re.IGNORECASE | re.MULTILINE)

Specs = dict[str, tuple[str | None, str]]  # normalised package -> (specifier or None, manifest path)


def _requirement(line: str) -> tuple[str, str | None] | None:
    line = line.strip()
    if not line or line[0] in "#-" or re.match(r"[\w+.-]+://|\.{0,2}/", line):
        return None
    m = _PEP508.match(line.split(" --hash")[0])
    if not m:
        return None
    spec = m.group(2).strip()
    if spec.startswith("@"):  # direct URL reference: no version information
        spec = ""
    return norm_py(m.group(1)), spec or None


def _poetry_spec(value: object) -> str | None:
    if isinstance(value, dict):
        value = value.get("version")
    if not isinstance(value, str) or value.strip() in ("", "*"):
        return None
    value = value.strip()
    return f"=={value}" if exact_version(value) else value  # Poetry treats a bare version as exact


def _pyproject(text: str) -> dict[str, str | None]:
    data = tomllib.loads(text)
    out: dict[str, str | None] = {}
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    groups: list[object] = [project.get("dependencies")]
    groups += list((project.get("optional-dependencies") or {}).values())
    groups += list((data.get("dependency-groups") or {}).values())
    for group in groups:
        for item in group if isinstance(group, list) else []:
            parsed = _requirement(item) if isinstance(item, str) else None
            if parsed:
                out.setdefault(*parsed)
    poetry = (data.get("tool") or {}).get("poetry") or {}
    tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    tables += [(g or {}).get("dependencies") for g in (poetry.get("group") or {}).values()]
    for table in tables:
        for name, value in (table or {}).items() if isinstance(table, dict) else []:
            if norm_py(name) != "python":
                out.setdefault(norm_py(name), _poetry_spec(value))
    return out


def _pipfile(text: str) -> dict[str, str | None]:
    data = tomllib.loads(text)
    out: dict[str, str | None] = {}
    for section in ("packages", "dev-packages"):
        for name, value in (data.get(section) or {}).items():
            if isinstance(value, dict):
                value = value.get("version")
            out.setdefault(norm_py(name), value if isinstance(value, str) and value != "*" else None)
    return out


def _collect(tree: Tree, col: Collector) -> dict[str, Specs]:
    """Declared dependencies per project root; every manifest also marks the root as a Python project."""
    roots: dict[str, Specs] = {}

    def record(root: str, path: str, deps: dict[str, str | None]) -> None:
        col.add("Python", "language", root, source="manifest", detail=f"{basename(path)} present", file=path,
                confidence=Confidence.HIGH)
        specs = roots.setdefault(root, {})
        for name, spec in deps.items():
            specs.setdefault(name, (spec, path))

    for path in tree.paths:
        name, directory = basename(path), parent(path)
        low = name.lower()
        in_req_dir = basename(directory) == "requirements" and low.endswith(".txt")
        if not (_REQ_FILE.match(name) or in_req_dir or low in ("pyproject.toml", "pipfile", "setup.py", "setup.cfg")):
            continue
        text = tree.text(path)
        if text is None:
            col.note(f"discovery: {path} could not be read; skipped")
            continue
        root = parent(directory) if in_req_dir else directory
        try:
            if low == "pyproject.toml":
                deps = _pyproject(text)
            elif low == "pipfile":
                deps = _pipfile(text)
            elif low == "setup.py":
                deps = {m.group(1).lower(): (m.group(2) or "").strip() or None for m in _SETUP.finditer(text)}
            elif low == "setup.cfg":
                deps = {m.group(1).lower(): (m.group(2) or "").strip() or None for m in _SETUP_CFG.finditer(text)}
            else:
                deps = dict(filter(None, (_requirement(line) for line in text.splitlines())))
        except (tomllib.TOMLDecodeError, AttributeError, TypeError, ValueError):
            col.note(f"discovery: {path} could not be parsed; skipped")
            continue
        record(root, path, deps)
    return roots


def detect(tree: Tree, col: Collector) -> None:
    for root, specs in _collect(tree, col).items():
        for package, tech in FRAMEWORKS.items():
            if package in specs:
                spec, manifest = specs[package]
                col.add_dependency(tech, "backend", root, package=package, manifest=manifest, spec=spec,
                                   pinned=python_pin(spec), locked=tree.locked(root, _LOCKS, package))
    # frameworks present only in a lockfile (transitive or manifest missing)
    for filename, lookup in _LOCKS:
        for path in tree.named(filename):
            text, root = tree.text(path), parent(path)
            for package, tech in FRAMEWORKS.items():
                if text is None or col.has(tech, root):
                    continue
                try:
                    version = lookup(text, package)
                except (ValueError, TypeError, AttributeError):
                    col.note(f"discovery: {path} could not be parsed; skipped")
                    break
                if version:
                    col.add(tech, "backend", root, source="lockfile", detail=f"'{package}' resolved to {version}",
                            file=path, confidence=Confidence.HIGH, version=version, version_source=basename(path))
    for path in tree.named("manage.py"):
        if re.search(r"\bdjango\b", tree.head(path) or ""):
            col.add("Django", "backend", parent(path), source="config", detail="manage.py references django",
                    file=path, confidence=Confidence.HIGH)
    for path in tree.named("settings.py"):
        if re.search(r"^\s*INSTALLED_APPS\s*[+=]", tree.head(path) or "", re.MULTILINE):
            col.add("Django", "backend", _project_root(tree, path), source="config",
                    detail="settings.py defines INSTALLED_APPS", file=path, confidence=Confidence.HIGH)


def _project_root(tree: Tree, path: str) -> str:
    """Nearest ancestor holding manage.py or a Python manifest, else the file's own directory."""
    directory = parent(path)
    probe = directory
    while True:
        for marker in ("manage.py", "pyproject.toml", "requirements.txt", "Pipfile", "setup.py"):
            if tree.exists(marker if probe == "." else f"{probe}/{marker}"):
                return probe
        if probe == ".":
            return directory
        probe = parent(probe)
