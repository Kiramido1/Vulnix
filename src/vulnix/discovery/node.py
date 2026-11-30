"""Node.js ecosystem detection: package.json dependencies, framework config files, lockfile versions.

Detects React, Next.js, Vue, Nuxt, Angular, Svelte, SvelteKit, Vite, Express, NestJS, TypeScript,
JavaScript and the Node.js runtime. Only the dependency sections of package.json count (a name in
'description' or 'keywords' is not a dependency). Limits: workspaces are not expanded; a version is
reported only from a lockfile entry or an exact pin, never from 'engines' or a range.
"""

from __future__ import annotations

import json
import re

from vulnix.discovery.collector import Collector, Tree, basename, join, parent
from vulnix.discovery.versions import exact_version, npm_lock_version, pnpm_lock_version, yarn_lock_version
from vulnix.models import Confidence

# dependency name -> (technology, category)
FRAMEWORKS: dict[str, tuple[str, str]] = {
    "react": ("React", "frontend"),
    "next": ("Next.js", "frontend"),
    "vue": ("Vue", "frontend"),
    "nuxt": ("Nuxt", "frontend"),
    "nuxt3": ("Nuxt", "frontend"),
    "@angular/core": ("Angular", "frontend"),
    "svelte": ("Svelte", "frontend"),
    "@sveltejs/kit": ("SvelteKit", "frontend"),
    "vite": ("Vite", "frontend"),
    "express": ("Express", "backend"),
    "@nestjs/core": ("NestJS", "backend"),
    "typescript": ("TypeScript", "language"),
}
_CONFIGS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"^next\.config\.(js|mjs|cjs|ts)$"), "Next.js", "frontend"),
    (re.compile(r"^nuxt\.config\.(js|mjs|cjs|ts)$"), "Nuxt", "frontend"),
    (re.compile(r"^angular\.json$"), "Angular", "frontend"),
    (re.compile(r"^svelte\.config\.(js|mjs|cjs|ts)$"), "Svelte", "frontend"),
    (re.compile(r"^vite\.config\.(js|mjs|cjs|ts|mts)$"), "Vite", "frontend"),
    (re.compile(r"^nest-cli\.json$"), "NestJS", "backend"),
    (re.compile(r"^tsconfig\.json$"), "TypeScript", "language"),
]
_LOCKS = (
    ("package-lock.json", npm_lock_version),
    ("npm-shrinkwrap.json", npm_lock_version),
    ("yarn.lock", yarn_lock_version),
    ("pnpm-lock.yaml", pnpm_lock_version),
)
_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NEXT_DIRS = ("app", "pages", "src/app", "src/pages")


def detect(tree: Tree, col: Collector) -> None:
    for path in tree.named("package.json"):
        _package_json(tree, col, path)
    for path in tree.paths:
        name = basename(path).lower()
        for pattern, tech, category in _CONFIGS:
            if pattern.match(name):
                col.add(tech, category, parent(path), source="config", detail=f"framework config file {name}",
                        file=path, confidence=Confidence.HIGH)
    for root in sorted({t.root for t in col.technologies() if t.name == "Next.js" and t.root}):
        for d in _NEXT_DIRS:
            if tree.has_dir(join(root, d)):
                col.add("Next.js", "frontend", root, source="code", detail=f"directory convention {d}/",
                        file=None, confidence=Confidence.MEDIUM)


def _package_json(tree: Tree, col: Collector, path: str) -> None:
    root = parent(path)
    text = tree.text(path)
    if text is None:
        col.note(f"discovery: {path} could not be read; skipped")
        return
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        col.note(f"discovery: {path} is not a valid package.json; skipped")
        return
    col.add("Node.js", "language", root, source="manifest", detail="package.json present", file=path,
            confidence=Confidence.HIGH)
    col.add("JavaScript", "language", root, source="manifest", detail="package.json present", file=path,
            confidence=Confidence.HIGH)
    engines = data.get("engines")
    if isinstance(engines, dict) and isinstance(engines.get("node"), str):
        col.add("Node.js", "language", root, source="manifest", file=path, confidence=Confidence.HIGH,
                detail=f"engines.node declared constraint {engines['node']} (not an installed version)")
    declared: dict[str, str | None] = {}
    for section in _DEP_SECTIONS:
        deps = data.get(section)
        if isinstance(deps, dict):
            for dep, spec in deps.items():
                declared.setdefault(str(dep), spec if isinstance(spec, str) else None)
    for dep, (tech, category) in FRAMEWORKS.items():
        if dep not in declared:
            continue
        spec = declared[dep]
        col.add_dependency(tech, category, root, package=dep, manifest=path, spec=spec,
                           pinned=exact_version(spec, min_parts=3), locked=tree.locked(root, _LOCKS, dep))
