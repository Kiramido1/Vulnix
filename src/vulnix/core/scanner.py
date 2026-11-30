"""Scanner interface, scan context and registry. Every engine plugs in through this module."""

from __future__ import annotations

import fnmatch
import os
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from vulnix.core.config import Settings
from vulnix.core.net import SafeHttpClient
from vulnix.models import Dependency, Finding, Technology


class ScanKind(StrEnum):
    SOURCE = "source"  # needs ctx.root (a directory of source code)
    LIVE = "live"  # needs ctx.url and ctx.http
    CONFIG = "config"  # needs ctx.root (server / infra configuration files)
    HOST = "host"  # needs ctx.host (local or SSH command runner)


@dataclass
class Inventory:
    technologies: list[Technology] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # limitations worth surfacing in the report

    def has_tech(self, name: str) -> bool:
        return any(t.name.lower() == name.lower() for t in self.technologies)

    def add_tech(self, tech: Technology) -> None:
        for existing in self.technologies:
            if existing.name == tech.name and existing.root == tech.root:
                existing.evidence.extend(tech.evidence)
                if tech.version and not existing.version:
                    existing.version, existing.version_source = tech.version, tech.version_source
                if tech.confidence.value == "HIGH":
                    existing.confidence = tech.confidence
                return
        self.technologies.append(tech)


@dataclass
class ScanContext:
    settings: Settings
    root: Path | None = None
    url: str | None = None
    http: SafeHttpClient | None = None
    host: object | None = None  # vulnix.scanners.host.runner.CommandRunner
    store: object | None = None  # vulnix.intelligence.store.IntelStore (None = no intelligence available)
    component_hint: str | None = None  # "frontend" | "backend" when the user scoped the scan
    inventory: Inventory = field(default_factory=Inventory)

    # -- filesystem helpers (all scanners must use these so excludes and size limits apply) -----
    def rel(self, path: Path) -> str:
        if self.root is None:
            return str(path)
        try:
            return path.resolve().relative_to(self.root.resolve()).as_posix()
        except ValueError:
            return str(path)

    def is_excluded(self, rel_path: str) -> bool:
        parts = rel_path.split("/")
        for pattern in self.settings.excludes:
            if "/" in pattern or "*" in pattern:
                if fnmatch.fnmatch(rel_path, pattern) or fnmatch.fnmatch(rel_path, pattern.rstrip("/") + "/*"):
                    return True
            if pattern in parts:
                return True
        return False

    def iter_files(
        self,
        *,
        names: Iterable[str] = (),
        suffixes: Iterable[str] = (),
        globs: Iterable[str] = (),
    ) -> Iterator[Path]:
        """Yield files under root matching any exact name, suffix or glob (all files if none given).

        Never follows symlinks and skips excluded directories without descending into them.
        """
        if self.root is None:
            return
        names_l = {n.lower() for n in names}
        suffixes_l = tuple(s.lower() for s in suffixes)
        globs_l = list(globs)
        match_all = not (names_l or suffixes_l or globs_l)
        if self.root.is_file():
            yield self.root
            return
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            base = Path(dirpath)
            rel_dir = self.rel(base)
            dirnames[:] = sorted(
                d for d in dirnames
                if not self.is_excluded(d if rel_dir == "." else f"{rel_dir}/{d}") and not (base / d).is_symlink()
            )
            for fname in sorted(filenames):
                path = base / fname
                if path.is_symlink():
                    continue
                rel = fname if rel_dir == "." else f"{rel_dir}/{fname}"
                if self.is_excluded(rel):
                    continue
                low = fname.lower()
                if (
                    match_all
                    or low in names_l
                    or (suffixes_l and low.endswith(suffixes_l))
                    or any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(fname, g) for g in globs_l)
                ):
                    yield path

    def read_text(self, path: Path) -> str | None:
        """Read a text file; returns None for oversized, unreadable or binary files."""
        try:
            if path.stat().st_size > self.settings.max_file_bytes:
                return None
            raw = path.read_bytes()
        except OSError:
            return None
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8", errors="replace")


class Scanner(ABC):
    """Base class of every scanning engine.

    Subclasses set ``name`` (CLI/module id), ``title`` and ``kind`` and implement ``run``.
    ``run`` returns findings and may enrich ``ctx.inventory``. It must not print, must not
    write outside the report/data directories, and must raise ``ScannerError`` for expected
    failures (the orchestrator isolates any exception so one module never aborts a scan).
    """

    name: str = ""
    title: str = ""
    kind: ScanKind = ScanKind.SOURCE
    stage: int = 1  # 0 = discovery (runs first), 1 = regular, 2 = needs other scanners' inventory

    def applicable(self, ctx: ScanContext) -> bool:
        if self.kind in (ScanKind.SOURCE, ScanKind.CONFIG):
            return ctx.root is not None
        if self.kind is ScanKind.LIVE:
            return ctx.url is not None and ctx.http is not None
        return ctx.host is not None

    @abstractmethod
    async def run(self, ctx: ScanContext) -> list[Finding]: ...


_REGISTRY: dict[str, type[Scanner]] = {}


def register(cls: type[Scanner]) -> type[Scanner]:
    if not cls.name:
        raise ValueError(f"{cls.__name__} has no name")
    _REGISTRY[cls.name] = cls
    return cls


def get_scanner(name: str) -> Scanner:
    load_builtin_scanners()
    return _REGISTRY[name]()


def all_scanners() -> dict[str, type[Scanner]]:
    load_builtin_scanners()
    return dict(_REGISTRY)


_BUILTIN_MODULES = [
    "vulnix.discovery.engine",
    "vulnix.scanners.headers.scanner",
    "vulnix.scanners.cookies.scanner",
    "vulnix.scanners.cors.scanner",
    "vulnix.scanners.tls.scanner",
    "vulnix.scanners.webserver.scanner",
    "vulnix.scanners.fingerprint.scanner",
    "vulnix.scanners.dependencies.scanner",
    "vulnix.scanners.source_code.scanner",
    "vulnix.scanners.secrets.scanner",
    "vulnix.scanners.infrastructure.scanner",
    "vulnix.scanners.server_config.scanner",
    "vulnix.scanners.host.scanner",
]


def load_builtin_scanners() -> list[str]:
    """Import every built-in scanner module. Returns modules that failed to import."""
    import importlib

    from vulnix.utils.logging import get_logger

    failed: list[str] = []
    for mod in _BUILTIN_MODULES:
        try:
            importlib.import_module(mod)
        except ModuleNotFoundError as exc:
            if exc.name == mod or (exc.name and mod.startswith(exc.name)):
                failed.append(mod)  # module not built yet
            else:
                raise
        except Exception:
            get_logger("registry").exception("scanner module %s failed to import", mod)
            failed.append(mod)
    return failed
