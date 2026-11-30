"""Dependency inventory from manifests and lockfiles, parsed by custom parsers (no package manager
is invoked and nothing in the scanned tree is executed).

``parse_file`` is a pure dispatcher by file name; ``parse_project`` walks a scan context. A
declaration is not proof of installation: ``version`` is set only when the file states one exact
version, ``locked`` only when it comes from a lockfile. go.sum is deliberately not a dependency list.
"""

from __future__ import annotations

import fnmatch
import posixpath
from collections.abc import Callable
from pathlib import Path

from vulnix.core.errors import ParseError
from vulnix.core.scanner import ScanContext
from vulnix.models.inventory import Dependency

from . import dotnet, golang, java, npm, php, pnpm, python, python_locks, ruby, rust, yarn
from .common import SOFT_ERRORS, Resolver, dedupe

Parser = Callable[[str, str, Resolver | None], list[Dependency]]

_BY_NAME: dict[str, Parser] = {
    "package.json": npm.parse_package_json,
    "package-lock.json": npm.parse_package_lock,
    "npm-shrinkwrap.json": npm.parse_package_lock,
    "yarn.lock": yarn.parse_yarn_lock,
    "pnpm-lock.yaml": pnpm.parse_pnpm_lock,
    "poetry.lock": python_locks.parse_poetry_lock,
    "uv.lock": python_locks.parse_uv_lock,
    "pdm.lock": python_locks.parse_pdm_lock,
    "pipfile.lock": python.parse_pipfile_lock,
    "pyproject.toml": python.parse_pyproject,
    "composer.json": php.parse_composer_json,
    "composer.lock": php.parse_composer_lock,
    "pom.xml": java.parse_pom,
    "build.gradle": java.parse_gradle,
    "build.gradle.kts": java.parse_gradle,
    "gradle.lockfile": java.parse_gradle_lockfile,
    "go.mod": golang.parse_go_mod,
    "cargo.toml": rust.parse_cargo_toml,
    "cargo.lock": rust.parse_cargo_lock,
    "gemfile.lock": ruby.parse_gemfile_lock,
    "packages.config": dotnet.parse_packages_config,
    "packages.lock.json": dotnet.parse_packages_lock,
    "directory.packages.props": dotnet.parse_packages_props,
}
_BY_GLOB: tuple[tuple[str, Parser], ...] = (
    ("requirements*.txt", python.parse_requirements),
    ("constraints*.txt", python.parse_requirements),
    ("*requirements.txt", python.parse_requirements),
    ("*.csproj", dotnet.parse_msbuild_project),
    ("*.fsproj", dotnet.parse_msbuild_project),
    ("*.vbproj", dotnet.parse_msbuild_project),
)
_REQUIREMENTS_DIR_GLOB = "requirements/*.txt"

SUPPORTED_FILES: tuple[str, ...] = (*_BY_NAME, *(glob for glob, _ in _BY_GLOB), _REQUIREMENTS_DIR_GLOB)
LOCKFILE_MAX_BYTES = 64_000_000  # lockfiles routinely exceed the generic per-file limit

__all__ = [
    "SUPPORTED_FILES", "Resolver", "dedupe", "is_requirements_file", "is_supported", "parse_file", "parse_project",
]


def _parser_for(name: str, rel_path: str) -> Parser | None:
    low = name.lower()
    if low in _BY_NAME:
        return _BY_NAME[low]
    for glob, parser in _BY_GLOB:
        if fnmatch.fnmatchcase(low, glob):
            return parser
    if low.endswith(".txt") and posixpath.basename(posixpath.dirname(rel_path)).lower() == "requirements":
        return python.parse_requirements
    return None


def is_requirements_file(name: str, rel_path: str = "") -> bool:
    """True for pip requirements / constraints files (by name, or any .txt inside a requirements/ directory)."""
    return _parser_for(name, rel_path) is python.parse_requirements


def is_supported(name: str, rel_path: str = "") -> bool:
    return _parser_for(name, rel_path) is not None


def parse_file(name: str, text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    """Parse one manifest or lockfile. Unknown names and blank files yield []; bad content raises ParseError.

    ``resolver`` maps a scan-root-relative path to that file's text (or None); it is used for
    ``-r`` includes and to read a sibling manifest when marking lockfile entries direct.
    """
    parser = _parser_for(name, rel_path)
    if parser is None or not text.strip():
        return []
    try:
        return dedupe(parser(text, rel_path, resolver))
    except ParseError:
        raise
    except SOFT_ERRORS as exc:
        raise ParseError(rel_path, f"unexpected structure ({type(exc).__name__})") from None


def _read(ctx: ScanContext, path: Path) -> str | None:
    text = ctx.read_text(path)
    if text is not None:
        return text
    try:
        if path.is_symlink() or path.stat().st_size > LOCKFILE_MAX_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    return None if b"\x00" in raw[:4096] else raw.decode("utf-8", errors="replace")


def project_resolver(ctx: ScanContext) -> Resolver:
    """Resolver that reads files below ``ctx.root`` only (no symlinks, no excluded paths)."""
    cache: dict[str, str | None] = {}

    def resolve(rel_path: str) -> str | None:
        rel = posixpath.normpath(rel_path)
        if ctx.root is None or rel.startswith(("../", "/")) or rel == ".." or ctx.is_excluded(rel):
            return None
        if rel not in cache:
            path = ctx.root / rel
            inside = path.resolve().is_relative_to(ctx.root.resolve())
            cache[rel] = _read(ctx, path) if inside and path.is_file() and not path.is_symlink() else None
        return cache[rel]

    return resolve


def parse_project(ctx: ScanContext) -> list[Dependency]:
    """Every dependency found under ``ctx.root``. Never raises on a bad file: it is noted and skipped."""
    resolver = project_resolver(ctx)
    found: list[Dependency] = []
    for path in ctx.iter_files(names=_BY_NAME, globs=[*(glob for glob, _ in _BY_GLOB), "*.txt"]):
        rel = ctx.rel(path)
        if not is_supported(path.name, rel):
            continue
        text = _read(ctx, path)
        if text is None:
            ctx.inventory.notes.append(f"dependencies: {rel} skipped (unreadable, binary or too large)")
            continue
        try:
            found.extend(parse_file(path.name, text, rel, resolver))
        except ParseError as exc:
            ctx.inventory.notes.append(f"dependencies: {exc}")
    return dedupe(found)
