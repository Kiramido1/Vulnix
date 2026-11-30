"""Environment understanding: a deterministic, structured description of what is in the scan root.

This is what the AI "sees". It is produced entirely by trusted filesystem code: the model never
reads the disk, never chooses a path that is not listed here, and receives names and paths only,
never file contents.
"""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from vulnix.core.config import Settings
from vulnix.core.scanner import ScanContext
from vulnix.discovery.engine import classify_roots, discover
from vulnix.scanners.dependencies import parsers
from vulnix.scanners.infrastructure.permissions import is_env_file, is_key_material
from vulnix.scanners.source_code import LANGUAGES

LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "uv.lock", "pdm.lock",
    "composer.lock", "gradle.lockfile", "cargo.lock", "gemfile.lock", "packages.lock.json", "go.sum",
}
PACKAGE_MANAGERS = {
    "package-lock.json": "npm", "yarn.lock": "yarn", "pnpm-lock.yaml": "pnpm", "poetry.lock": "poetry", "pipfile.lock": "pipenv",
    "uv.lock": "uv", "pdm.lock": "pdm", "requirements.txt": "pip", "composer.json": "composer", "pom.xml": "maven",
    "build.gradle": "gradle", "build.gradle.kts": "gradle", "go.mod": "go modules", "cargo.toml": "cargo", "gemfile.lock": "bundler",
    "package.json": "npm",
}
ECOSYSTEMS = {
    "package.json": "npm", "requirements.txt": "PyPI", "pyproject.toml": "PyPI", "pipfile.lock": "PyPI", "poetry.lock": "PyPI",
    "composer.json": "Packagist", "pom.xml": "Maven", "build.gradle": "Maven", "build.gradle.kts": "Maven", "go.mod": "Go",
    "cargo.toml": "crates.io", "gemfile.lock": "RubyGems",
}
# Manifests of ecosystems Vulnix cannot analyse: reported as unsupported, never silently ignored.
UNSUPPORTED_MANIFESTS = {
    "gemfile": "Ruby Gemfile without Gemfile.lock (only the lockfile is parsed)", "mix.exs": "Elixir (Hex)", "pubspec.yaml": "Dart / Flutter",
    "package.swift": "Swift Package Manager", "build.sbt": "Scala (sbt)", "conanfile.txt": "C/C++ (Conan)", "cmakelists.txt": "C/C++ (CMake)",
    "deno.json": "Deno", "bun.lockb": "Bun binary lockfile", "podfile": "CocoaPods", "cabal.project": "Haskell", "stack.yaml": "Haskell",
}
INFRA_NAMES = ("dockerfile", "containerfile")
# Everything the infrastructure scanner analyses by name: a component holding any of these needs infrastructure_scan,
# otherwise the AI workflow would report less than the classic `scan all` (which runs that scanner on the whole tree).
INFRA_GLOBS = ("dockerfile.*", "*.dockerfile", "containerfile.*", "*.containerfile", "docker-compose*.yml", "docker-compose*.yaml",
               "compose*.yml", "compose*.yaml", "*.tf", "*.tf.json", "*.tfvars", "*.tfvars.json", "*.tfstate", "*.tfstate.backup",
               "*.pem", "*.key")
SERVER_NAMES = ("nginx.conf", "httpd.conf", "apache2.conf", ".htaccess")
FIXTURE_PARTS = ("fixtures", "__fixtures__", "testdata", "test-data", "test_data", "__snapshots__", "corpus")
SKIP_REASONS = {
    ".git": "version control data", "node_modules": "dependency directory", "site-packages": "dependency directory",
    "vendor": "vendor directory", ".venv": "virtual environment", "venv": "virtual environment", "dist": "generated build output",
    "build": "generated build output", ".next": "generated build output", ".nuxt": "generated build output", "target": "generated build output",
    "coverage": "generated artifacts", "__pycache__": "generated artifacts", "test-results": "generated artifacts",
    "playwright-report": "generated artifacts",
}
MAX_COMPONENTS = 60


class Component(BaseModel):
    name: str
    path: str  # relative to the scan root, "." for the root itself
    kind: str = "unknown"  # frontend | backend | fullstack | infrastructure | unknown
    role: str = "project"  # project | test_fixture
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    ecosystems: list[str] = Field(default_factory=list)
    package_managers: list[str] = Field(default_factory=list)
    manifests: list[str] = Field(default_factory=list)
    lockfiles: list[str] = Field(default_factory=list)
    infrastructure_files: list[str] = Field(default_factory=list)
    server_configs: list[str] = Field(default_factory=list)
    source_files: int = 0

    @property
    def evidence(self) -> set[str]:
        """Which kinds of scannable material this component holds (keys of capabilities.RELEVANT)."""
        kinds = set()
        if self.manifests or self.lockfiles:
            kinds.add("manifests")
        if self.source_files:
            kinds.add("source")
        if self.infrastructure_files:
            kinds.add("infrastructure")
        if self.server_configs:
            kinds.add("server_config")
        return kinds


class SkippedDirectory(BaseModel):
    path: str
    reason: str


class Environment(BaseModel):
    working_directory: str
    root: str
    is_git_repository: bool = False
    has_vulnix_config: bool = False
    files_considered: int = 0
    components: list[Component] = Field(default_factory=list)
    skipped_directories: list[SkippedDirectory] = Field(default_factory=list)
    unsupported: list[dict[str, str]] = Field(default_factory=list)
    previous_scans: list[dict[str, Any]] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    def component(self, path: str) -> Component | None:
        wanted = normalize_rel(path)
        return next((c for c in self.components if c.path == wanted), None)

    @property
    def projects(self) -> list[Component]:
        return [c for c in self.components if c.role == "project"]


def normalize_rel(path: str) -> str:
    cleaned = path.replace("\\", "/").strip().strip("/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned or "."


def _parent(rel: str) -> str:
    return rel.rsplit("/", 1)[0] if "/" in rel else "."


def _is_fixture(rel_dir: str) -> bool:
    return any(part in FIXTURE_PARTS for part in rel_dir.lower().split("/"))


def _skipped(ctx: ScanContext, root: Path) -> list[SkippedDirectory]:
    """Directories that are deliberately not scanned, with the reason (top three levels)."""
    out: dict[str, str] = {}
    base_depth = len(root.parts)
    for dirpath, dirnames, _ in os.walk(root, followlinks=False):
        here = Path(dirpath)
        depth = len(here.parts) - base_depth
        rel_here = ctx.rel(here)
        keep = []
        for d in sorted(dirnames):
            rel = d if rel_here == "." else f"{rel_here}/{d}"
            auto = ctx.auto_skip_reason(here / d, rel)
            if ctx.is_excluded(rel):
                out[rel] = SKIP_REASONS.get(d.lower(), "excluded by configuration")
            elif auto:
                out[rel] = "virtual environment" if auto == "virtual environment" else "ignored by .gitignore"
            elif (here / d).is_symlink():
                out[rel] = "symbolic link (never followed)"
            elif depth < 2:
                keep.append(d)
        dirnames[:] = keep
        if len(out) >= 80:
            break
    return [SkippedDirectory(path=p, reason=r) for p, r in sorted(out.items())]


def discover_environment(root: Path, settings: Settings, *, cwd: Path | None = None, previous_scans: list[dict[str, Any]] | None = None) -> Environment:
    """Describe the project(s) under ``root`` using deterministic filesystem inspection only."""
    root = root.resolve()
    env = Environment(working_directory=str((cwd or Path.cwd()).resolve()), root=str(root), previous_scans=previous_scans or [])
    if not root.is_dir():
        env.notes.append("The scan root is a single file, not a project directory.")
        return env
    env.is_git_repository = (root / ".git").exists()
    env.has_vulnix_config = any((root / n).is_file() for n in ("vulnix.yaml", ".vulnix.yaml"))
    ctx = ScanContext(settings=settings, root=root)
    files = [ctx.rel(p) for p in ctx.iter_files()]
    env.files_considered = len(files)
    env.skipped_directories = _skipped(ctx, root)

    notes: list[str] = []
    technologies = discover(dict.fromkeys(files), lambda rel: ctx.read_text(root / rel), notes)
    kinds = classify_roots(technologies)
    roots: dict[str, Component] = {}

    def comp(rel_dir: str) -> Component:
        if rel_dir not in roots:
            name = root.name if rel_dir == "." else rel_dir.rsplit("/", 1)[-1]
            roots[rel_dir] = Component(name=name, path=rel_dir, role="test_fixture" if _is_fixture(rel_dir) else "project")
        return roots[rel_dir]

    # 1. every directory holding a dependency manifest is a (sub)project root
    for rel in files:
        name = rel.rsplit("/", 1)[-1]
        low = name.lower()
        if low in UNSUPPORTED_MANIFESTS:
            if low == "gemfile" and rel + ".lock" in files:
                continue
            env.unsupported.append({"file": rel, "reason": UNSUPPORTED_MANIFESTS[low]})
            continue
        if parsers.is_supported(name, rel) or low in LOCKFILES:
            c = comp(_parent(rel))
            (c.lockfiles if low in LOCKFILES else c.manifests).append(rel)
            if low in PACKAGE_MANAGERS and PACKAGE_MANAGERS[low] not in c.package_managers:
                c.package_managers.append(PACKAGE_MANAGERS[low])
            if low in ECOSYSTEMS and ECOSYSTEMS[low] not in c.ecosystems:
                c.ecosystems.append(ECOSYSTEMS[low])
    for tech in technologies:  # roots recognised by discovery without a manifest we parse
        if tech.root and tech.category in ("frontend", "backend") and tech.root not in roots:
            comp(tech.root)

    def owner(rel: str) -> Component:
        """Nearest enclosing project root; otherwise the top-level directory (or the root itself)."""
        current = _parent(rel)
        while True:
            if current in roots:
                return roots[current]
            if current == ".":
                break
            current = _parent(current)
        return comp(rel.split("/", 1)[0] if "/" in rel else ".")

    # 2. attach infrastructure, server configuration and source files to their owning component
    kube_roots = {t.root for t in technologies if t.name == "Kubernetes"}
    for rel in files:
        name = rel.rsplit("/", 1)[-1]
        low = name.lower()
        if low in INFRA_NAMES or is_env_file(low) or is_key_material(low) or any(fnmatch.fnmatch(low, g) for g in INFRA_GLOBS) or low.endswith((".yml", ".yaml")) and any(rel.startswith(f"{k}/") or k == "." for k in kube_roots if k) and (
            "k8s" in rel.lower() or "kube" in rel.lower() or "manifests" in rel.lower() or "deploy" in rel.lower()
        ):
            owner(rel).infrastructure_files.append(rel)
        elif low in SERVER_NAMES or (low.endswith(".conf") and any(part in ("nginx", "apache2", "httpd", "conf.d", "sites-available", "sites-enabled")
                                                                    for part in rel.lower().split("/"))):
            owner(rel).server_configs.append(rel)
        elif low.endswith(tuple(LANGUAGES)):
            owner(rel).source_files += 1

    # 3. technologies and classification from the discovery engine
    for tech in technologies:
        target = roots.get(tech.root or ".")
        if target is None:
            continue
        if tech.category == "language":
            if tech.name not in target.languages:
                target.languages.append(tech.name)
        elif tech.category in ("frontend", "backend") and tech.name not in target.frameworks:
            target.frameworks.append(tech.name + (f" {tech.version}" if tech.version else ""))
    for rel_dir, c in roots.items():
        c.kind = kinds.get(rel_dir, "infrastructure" if c.infrastructure_files and not c.source_files and not c.manifests else "unknown")
        for attr in ("manifests", "lockfiles", "infrastructure_files", "server_configs"):
            setattr(c, attr, sorted(set(getattr(c, attr)))[:25])

    components = [c for c in roots.values() if c.evidence]
    components.sort(key=lambda c: (c.role != "project", c.path.count("/"), c.path))
    if len(components) > MAX_COMPONENTS:
        env.notes.append(f"{len(components)} components found; only the first {MAX_COMPONENTS} are listed.")
        components = components[:MAX_COMPONENTS]
    env.components = components
    env.notes.extend(n for n in notes if n not in env.notes)
    if not components:
        env.notes.append("No recognisable project was found in this directory.")
    for c in env.projects:
        if c.manifests and not c.lockfiles and "Go" not in c.ecosystems and "Maven" not in c.ecosystems:
            env.notes.append(f"{c.path}: dependency manifest without a lockfile; installed versions cannot be confirmed.")
        if c.source_files and not c.manifests and not c.lockfiles:
            env.notes.append(f"{c.path}: source code without a dependency manifest; dependencies cannot be assessed.")
    return env
