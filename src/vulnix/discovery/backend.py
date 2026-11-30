"""Backend ecosystems other than Python and Node: PHP, Java, .NET, Go, Ruby and Rust.

Detects Laravel, Symfony, Spring Boot, ASP.NET Core, Gin/Echo/Fiber/chi, Rails and the languages
themselves from composer.json, pom.xml, build.gradle(.kts), *.csproj, go.mod, Gemfile and Cargo.toml.
Limits: Maven property/BOM-managed versions and Gradle version catalogs are not resolved (version stays
None); XML containing a DOCTYPE or ENTITY declaration is refused, never parsed.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET

from vulnix.discovery.collector import Collector, Tree, basename, join, parent
from vulnix.discovery.versions import composer_lock_version, exact_version, gemfile_lock_version, go_mod_info
from vulnix.models import Confidence

HIGH = Confidence.HIGH
GO_FRAMEWORKS: dict[str, str] = {
    "github.com/gin-gonic/gin": "Gin",
    "github.com/labstack/echo": "Echo",
    "github.com/gofiber/fiber": "Fiber",
    "github.com/go-chi/chi": "chi",
}
_COMPOSER_LOCK = (("composer.lock", composer_lock_version),)
_GEM_LOCK = (("Gemfile.lock", gemfile_lock_version),)


def detect(tree: Tree, col: Collector) -> None:
    _php(tree, col)
    _java(tree, col)
    _dotnet(tree, col)
    _go(tree, col)
    _ruby(tree, col)
    for path in tree.named("Cargo.toml"):
        col.add("Rust", "language", parent(path), source="manifest", detail="Cargo.toml present", file=path,
                confidence=HIGH)


def _safe_xml(tree: Tree, col: Collector, path: str) -> ET.Element | None:
    text = tree.text(path)
    if text is None:
        col.note(f"discovery: {path} could not be read; skipped")
        return None
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        col.note(f"discovery: {path} contains a DOCTYPE/ENTITY declaration; not parsed")
        return None
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        col.note(f"discovery: {path} is not well-formed XML; skipped")
        return None
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


# -- PHP ---------------------------------------------------------------------------------------------
def _php(tree: Tree, col: Collector) -> None:
    for path in tree.named("composer.json"):
        root, text = parent(path), tree.text(path)
        try:
            data = json.loads(text or "")
        except ValueError:
            data = None
        if not isinstance(data, dict):
            col.note(f"discovery: {path} is not a valid composer.json; skipped")
            continue
        col.add("PHP", "language", root, source="manifest", detail="composer.json present", file=path, confidence=HIGH)
        deps: dict[str, str | None] = {}
        for section in ("require", "require-dev"):
            if isinstance(data.get(section), dict):
                for name, spec in data[section].items():
                    deps.setdefault(str(name).lower(), spec if isinstance(spec, str) else None)
        if deps.get("php"):
            col.add("PHP", "language", root, source="manifest", file=path, confidence=HIGH,
                    detail=f"platform requirement php, declared constraint {deps['php']} (not an installed version)")
        symfony = "symfony/framework-bundle" if "symfony/framework-bundle" in deps else None
        if symfony is None and tree.exists(join(root, "bin/console")):
            symfony = next((d for d in sorted(deps) if d.startswith("symfony/")), None)
        for package, tech in (("laravel/framework", "Laravel"), (symfony, "Symfony")):
            if package and package in deps:
                spec = deps[package]
                col.add_dependency(tech, "backend", root, package=package, manifest=path, spec=spec,
                                   pinned=exact_version(spec), locked=tree.locked(root, _COMPOSER_LOCK, package))
    for path in tree.named("artisan"):
        col.add("Laravel", "backend", parent(path), source="config", detail="artisan file present (filename hint)",
                file=path, confidence=Confidence.LOW)
    for path in tree.named("symfony.lock"):
        col.add("Symfony", "backend", parent(path), source="config", detail="symfony.lock (Symfony Flex) present",
                file=path, confidence=HIGH)


# -- Java --------------------------------------------------------------------------------------------
def _maven_version(el: ET.Element) -> str | None:
    version = (el.findtext("version") or "").strip()
    return exact_version(version)  # '${...}' properties and '[1.0,2.0)' ranges are not literals


def _java(tree: Tree, col: Collector) -> None:
    for path in tree.named("pom.xml"):
        root = parent(path)
        pom = _safe_xml(tree, col, path)
        if pom is None:
            continue
        col.add("Java", "language", root, source="manifest", detail="pom.xml present", file=path, confidence=HIGH)
        parent_el = pom.find("parent")
        if parent_el is not None and (parent_el.findtext("artifactId") or "").strip() == "spring-boot-starter-parent":
            version = _maven_version(parent_el)
            detail = "parent spring-boot-starter-parent" + (f" version {version}" if version else " (version not literal)")
            col.add("Spring Boot", "backend", root, source="manifest", detail=detail, file=path, confidence=HIGH,
                    version=version, version_source="pom.xml")
        for dep in pom.iter("dependency"):
            artifact = (dep.findtext("artifactId") or "").strip()
            if artifact.startswith("spring-boot-starter") or artifact == "spring-boot":
                version = _maven_version(dep)
                detail = f"dependency {artifact}" + (f" version {version}" if version else " (version managed elsewhere)")
                col.add("Spring Boot", "backend", root, source="manifest", detail=detail, file=path, confidence=HIGH,
                        version=version, version_source="pom.xml")
                break
    for path in tree.named("build.gradle", "build.gradle.kts"):
        root, text = parent(path), tree.text(path) or ""
        col.add("Java", "language", root, source="manifest", detail=f"{basename(path)} present", file=path,
                confidence=HIGH)
        m = re.search(r"""org\.springframework\.boot['"]\s*\)?(?:\s*version\s*\(?\s*['"]([^'"]+)['"])?""", text)
        if m:
            version = exact_version(m.group(1))
            detail = "plugin org.springframework.boot" + (f" version {version}" if version else "")
            col.add("Spring Boot", "backend", root, source="manifest", detail=detail, file=path, confidence=HIGH,
                    version=version, version_source=basename(path))
        elif re.search(r"org\.springframework\.boot:spring-boot-starter", text):
            col.add("Spring Boot", "backend", root, source="manifest", detail="dependency spring-boot-starter*",
                    file=path, confidence=HIGH)


# -- .NET --------------------------------------------------------------------------------------------
def _dotnet(tree: Tree, col: Collector) -> None:
    for path in tree.with_suffix(".csproj"):
        root = parent(path)
        proj = _safe_xml(tree, col, path)
        if proj is None:
            continue
        col.add("C#", "language", root, source="manifest", detail=f"{basename(path)} present", file=path,
                confidence=HIGH)
        framework = next((e.text.strip() for e in proj.iter("TargetFramework") if e.text), None)
        suffix = f"; TargetFramework {framework} (target, not a package version)" if framework else ""
        if proj.get("Sdk", "").startswith("Microsoft.NET.Sdk.Web"):
            col.add("ASP.NET Core", "backend", root, source="manifest", file=path, confidence=HIGH,
                    detail=f'project Sdk="{proj.get("Sdk")}"{suffix}')
        for ref in proj.iter("PackageReference"):
            include = ref.get("Include", "")
            if include.startswith("Microsoft.AspNetCore"):
                col.add("ASP.NET Core", "backend", root, source="manifest", file=path, confidence=HIGH,
                        detail=f"package reference {include}{suffix}")
                break


# -- Go ----------------------------------------------------------------------------------------------
def _go(tree: Tree, col: Collector) -> None:
    for path in tree.named("go.mod"):
        root = parent(path)
        module, go, requires = go_mod_info(tree.text(path) or "")
        if module is None and go is None and not requires:
            col.note(f"discovery: {path} has no module/go/require directives; skipped")
            continue
        detail = f"go.mod module {module or '?'}"
        if go:
            detail += f"; go directive {go} is a language version constraint, not the toolchain version"
        col.add("Go", "language", root, source="manifest", detail=detail, file=path, confidence=HIGH)
        for mod, version in requires.items():
            base = re.sub(r"/v\d+$", "", mod)
            if base in GO_FRAMEWORKS:
                # a go.mod require line names the exact selected module version, so it is lockfile-grade
                col.add(GO_FRAMEWORKS[base], "backend", root, source="lockfile", file=path, confidence=HIGH,
                        detail=f"require {mod} v{version}", version=version, version_source="go.mod")


# -- Ruby --------------------------------------------------------------------------------------------
def _ruby(tree: Tree, col: Collector) -> None:
    for path in tree.named("Gemfile"):
        root, text = parent(path), tree.text(path) or ""
        col.add("Ruby", "language", root, source="manifest", detail="Gemfile present", file=path, confidence=HIGH)
        m = re.search(r"""^\s*gem\s+['"]rails['"]\s*((?:,\s*['"][^'"]*['"])*)""", text, re.MULTILINE)
        if not m:
            continue
        specs = re.findall(r"""['"]([^'"]*)['"]""", m.group(1))
        spec = ", ".join(specs) or None
        pinned = exact_version(specs[0].lstrip("= ")) if len(specs) == 1 else None
        col.add_dependency("Rails", "backend", root, package="rails", manifest=path, spec=spec, pinned=pinned,
                           locked=tree.locked(root, _GEM_LOCK, "rails"))
