"""Discovery version rules: lockfile -> exact + HIGH, exact pin -> manifest version, range/name -> None."""

from __future__ import annotations

import json

import pytest

from vulnix.discovery import versions as v
from vulnix.discovery.engine import discover
from vulnix.models import Technology


def one(files: dict[str, str], name: str) -> Technology:
    techs = [t for t in discover(dict(files), lambda _p: None) if t.name == name]
    assert len(techs) == 1, [t.name for t in techs]
    return techs[0]


def npm(**deps: str) -> str:
    return json.dumps({"dependencies": deps})


@pytest.mark.parametrize("spec", ["^18.2.0", "~18.2.0", ">=18", "18.x", "18.2", "*", "latest", "18.2.0 || 19.0.0",
                                  "npm:preact@10.0.0", "github:facebook/react"])
def test_npm_range_gives_no_version_and_records_constraint(spec: str) -> None:
    react = one({"package.json": npm(react=spec)}, "React")
    assert (react.version, react.version_source, react.confidence.value) == (None, None, "HIGH")
    assert react.evidence[0].detail == f"dependency 'react', declared constraint {spec} (not a resolved version)"


def test_npm_exact_pin_uses_manifest() -> None:
    react = one({"package.json": npm(react="18.2.0")}, "React")
    assert (react.version, react.version_source) == ("18.2.0", "package.json")
    assert react.evidence[0].detail == "dependency 'react' pinned to 18.2.0"


@pytest.mark.parametrize(
    ("lockfile", "content", "expected"),
    [
        ("package-lock.json", json.dumps({"packages": {"node_modules/react": {"version": "18.3.1"},
                                                      "node_modules/react-dom": {"version": "17.0.0"}}}), "18.3.1"),
        ("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {"react": {"version": "16.14.0"}}}),
         "16.14.0"),
        ("yarn.lock", ('# yarn lockfile v1\n\nreact-dom@^18.2.0:\n  version "18.0.0"\n\nreact@^18.2.0:\n'
                       '  version "18.2.0"\n  resolved "https://registry.yarnpkg.com/react/-/react-18.2.0.tgz"\n'),
         "18.2.0"),
        ("yarn.lock", '__metadata:\n  version: 8\n\n"react@npm:^18.2.0":\n  version: 18.3.0\n  resolution: "react@npm:18.3.0"\n',
         "18.3.0"),
        ("pnpm-lock.yaml", ("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      react:\n"
                            "        specifier: ^18.2.0\n        version: 18.2.0\n"), "18.2.0"),
        ("pnpm-lock.yaml", ("lockfileVersion: '6.0'\npackages:\n\n  /react-dom@18.1.0(react@18.2.0):\n    dev: false\n\n"
                            "  /react@18.2.0:\n    resolution: {integrity: sha512-x}\n"), "18.2.0"),
    ],
)
def test_node_lockfile_gives_exact_version(lockfile: str, content: str, expected: str) -> None:
    react = one({"package.json": npm(react="^18.2.0"), lockfile: content}, "React")
    assert (react.version, react.version_source, react.confidence.value) == (expected, lockfile, "HIGH")
    assert [(e.source, e.file) for e in react.evidence] == [("manifest", "package.json"), ("lockfile", lockfile)]
    assert react.evidence[1].detail == f"'react' resolved to {expected}"


def test_lockfile_beats_manifest_pin_and_parent_lockfile_is_used() -> None:
    react = one({"apps/web/package.json": npm(react="18.2.0"),
                 "package-lock.json": json.dumps({"packages": {"node_modules/react": {"version": "18.2.1"}}})}, "React")
    assert (react.root, react.version, react.version_source) == ("apps/web", "18.2.1", "package-lock.json")


def test_lockfile_without_the_package_gives_no_version() -> None:
    react = one({"package.json": npm(react="^18.2.0"),
                 "package-lock.json": json.dumps({"packages": {"node_modules/react-dom": {"version": "18.2.0"}}})},
                "React")
    assert (react.version, react.version_source) == (None, None)


@pytest.mark.parametrize(
    ("files", "name"),
    [
        ({"next.config.js": "module.exports = {}\n"}, "Next.js"),
        ({"angular.json": '{"version": 1}'}, "Angular"),
        ({"app.py": "from fastapi import FastAPI\n"}, "FastAPI"),
        ({"manage.py": "import django  # Django 4.2\n"}, "Django"),
        ({"package.json": json.dumps({"name": "next-14-app", "version": "14.0.0", "dependencies": {"next": "latest"}})},
         "Next.js"),
        ({"Dockerfile": "FROM node:20.11.0\n", "package.json": npm(express="^4.18.0")}, "Node.js"),
        ({"package.json": json.dumps({"engines": {"node": "20.11.0"}})}, "Node.js"),
        ({"go.mod": "module example.com/a\n\ngo 1.22.1\n"}, "Go"),
        ({"Api.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework>'
                        "</PropertyGroup></Project>"}, "ASP.NET Core"),
    ],
)
def test_framework_name_or_config_alone_never_sets_a_version(files: dict[str, str], name: str) -> None:
    tech = one(files, name)
    assert (tech.version, tech.version_source) == (None, None)


@pytest.mark.parametrize(
    ("line", "version"),
    [("django==4.2.11", "4.2.11"), ("Django == 4.2.11  # pinned", "4.2.11"), ("django[argon2]==5.0.3 ; python_version>'3.9'", "5.0.3"),
     ("django>=4.0", None), ("django~=4.2", None), ("django==4.2.*", None), ("django>=4.0,<5.0", None), ("django", None),
     ("django @ https://example.com/django.whl", None)],
)
def test_requirements_pin_rules(line: str, version: str | None) -> None:
    django = one({"requirements.txt": line + "\n"}, "Django")
    assert django.version == version
    assert django.version_source == ("requirements.txt" if version else None)
    assert django.confidence.value == "HIGH"


@pytest.mark.parametrize(
    ("lockfile", "content"),
    [
        ("poetry.lock", ('[[package]]\nname = "django-environ"\nversion = "0.11.2"\n\n[[package]]\nname = "Django"\n'
                         'version = "4.2.11"\n')),
        ("uv.lock", 'version = 1\n\n[[package]]\nname = "django"\nversion = "4.2.11"\n'),
        ("Pipfile.lock", json.dumps({"default": {"django": {"version": "==4.2.11"}}, "develop": {}})),
    ],
)
def test_python_lockfiles(lockfile: str, content: str) -> None:
    django = one({"pyproject.toml": '[project]\nname = "a"\ndependencies = ["django>=4.0"]\n', lockfile: content}, "Django")
    assert (django.version, django.version_source, django.confidence.value) == ("4.2.11", lockfile, "HIGH")
    assert "declared constraint >=4.0" in django.evidence[0].detail


def test_python_framework_only_in_lockfile() -> None:
    fastapi = one({"poetry.lock": '[[package]]\nname = "fastapi"\nversion = "0.110.0"\n'}, "FastAPI")
    assert (fastapi.version, fastapi.version_source, fastapi.confidence.value) == ("0.110.0", "poetry.lock", "HIGH")
    assert [e.source for e in fastapi.evidence] == ["lockfile"]


def test_poetry_bare_version_is_exact_and_caret_is_not() -> None:
    exact = one({"pyproject.toml": '[tool.poetry.dependencies]\nflask = "3.0.2"\n'}, "Flask")
    assert (exact.version, exact.version_source) == ("3.0.2", "pyproject.toml")
    caret = one({"pyproject.toml": '[tool.poetry.dependencies]\nflask = {version = "^3.0", extras = ["async"]}\n'}, "Flask")
    assert caret.version is None
    assert "declared constraint ^3.0" in caret.evidence[0].detail


def test_composer_versions() -> None:
    manifest = json.dumps({"require": {"laravel/framework": "^11.0"}})
    ranged = one({"composer.json": manifest}, "Laravel")
    assert ranged.version is None and "declared constraint ^11.0" in ranged.evidence[0].detail
    lock = json.dumps({"packages": [{"name": "laravel/framework", "version": "v11.9.2"}], "packages-dev": []})
    locked = one({"composer.json": manifest, "composer.lock": lock}, "Laravel")
    assert (locked.version, locked.version_source, locked.confidence.value) == ("11.9.2", "composer.lock", "HIGH")
    pinned = one({"composer.json": json.dumps({"require": {"symfony/framework-bundle": "7.0.4"}})}, "Symfony")
    assert (pinned.version, pinned.version_source) == ("7.0.4", "composer.json")
    dev = json.dumps({"packages": [{"name": "laravel/framework", "version": "dev-master"}]})
    assert one({"composer.json": manifest, "composer.lock": dev}, "Laravel").version is None


def test_maven_and_gradle_versions() -> None:
    def pom(version: str) -> str:
        return ('<project xmlns="http://maven.apache.org/POM/4.0.0"><parent><groupId>org.springframework.boot</groupId>'
                f"<artifactId>spring-boot-starter-parent</artifactId><version>{version}</version></parent></project>")

    literal = one({"pom.xml": pom("3.2.1")}, "Spring Boot")
    assert (literal.version, literal.version_source, literal.confidence.value) == ("3.2.1", "pom.xml", "HIGH")
    assert one({"pom.xml": pom("${spring.version}")}, "Spring Boot").version is None
    assert one({"pom.xml": pom("[3.0,4.0)")}, "Spring Boot").version is None
    gradle = one({"build.gradle": "plugins {\n  id 'org.springframework.boot' version '3.2.1'\n}\n"}, "Spring Boot")
    assert (gradle.version, gradle.version_source) == ("3.2.1", "build.gradle")
    kts = one({"build.gradle.kts": 'plugins {\n  id("org.springframework.boot") version "3.3.0"\n}\n'}, "Spring Boot")
    assert (kts.version, kts.version_source) == ("3.3.0", "build.gradle.kts")
    dep_only = one({"build.gradle": "dependencies {\n  implementation 'org.springframework.boot:spring-boot-starter-web'\n}\n"},
                   "Spring Boot")
    assert dep_only.version is None


def test_go_require_is_exact() -> None:
    gomod = ("module example.com/api\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n"
             "\tgithub.com/labstack/echo/v4 v4.11.4 // indirect\n\tgithub.com/go-chi/chi/v5 v5.0.12\n)\n"
             "require github.com/gofiber/fiber/v2 v2.52.0\n")
    files = {"svc/go.mod": gomod}
    expected = {"Gin": "1.9.1", "Echo": "4.11.4", "chi": "5.0.12", "Fiber": "2.52.0"}
    for name, version in expected.items():
        tech = one(files, name)
        assert (tech.root, tech.category, tech.version, tech.version_source, tech.confidence.value) == (
            "svc", "backend", version, "go.mod", "HIGH"), name
    assert one(files, "Go").version is None


def test_rails_versions() -> None:
    ranged = one({"Gemfile": "gem 'rails', '~> 7.1', '>= 7.1.2'\n"}, "Rails")
    assert ranged.version is None and "declared constraint ~> 7.1, >= 7.1.2" in ranged.evidence[0].detail
    pinned = one({"Gemfile": 'gem "rails", "7.1.3"\n'}, "Rails")
    assert (pinned.version, pinned.version_source) == ("7.1.3", "Gemfile")
    lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.1.3.2)\n      actioncable (= 7.1.3.2)\n    rails-html-sanitizer (1.6.0)\n"
    locked = one({"Gemfile": "gem 'rails', '~> 7.1'\n", "Gemfile.lock": lock}, "Rails")
    assert (locked.version, locked.version_source) == ("7.1.3.2", "Gemfile.lock")


# -- helper unit tests (hand-written expectations) ----------------------------------------------------
@pytest.mark.parametrize(
    ("spec", "min_parts", "expected"),
    [("1.2.3", 3, "1.2.3"), ("v1.2.3", 3, "1.2.3"), ("1.2.3-beta.1", 3, "1.2.3-beta.1"), ("1.2", 3, None),
     ("1.2", 2, "1.2"), ("1.2.x", 2, None), ("^1.2.3", 3, None), ("1.2.3 - 2.0.0", 3, None), ("", 2, None),
     (None, 2, None), ("3.2.1.RELEASE", 2, "3.2.1.RELEASE"), ("${x}", 2, None), ("dev-master", 1, None)],
)
def test_exact_version(spec: str | None, min_parts: int, expected: str | None) -> None:
    assert v.exact_version(spec, min_parts=min_parts) == expected


def test_lock_helpers_return_none_when_absent_or_wrong_shape() -> None:
    assert v.npm_lock_version("{}", "react") is None
    assert v.npm_lock_version('{"packages": {"node_modules/react": {"version": 5}}}', "react") is None
    with pytest.raises(TypeError):
        v.npm_lock_version("[]", "react")
    assert v.yarn_lock_version('react-dom@^18:\n  version "18.0.0"\n', "react") is None
    assert v.yarn_lock_version('"@angular/core@^17.0.0", "@angular/core@^17.1.0":\n  version "17.1.2"\n', "@angular/core") == "17.1.2"
    assert v.pnpm_lock_version("packages:\n  /react-dom@18.0.0:\n", "react") is None
    assert v.toml_package_version('[[package]]\nname = "x"\nversion = "1.0"\n', "django") is None
    assert v.pipfile_lock_version('{"default": {"django": {"version": ">=4"}}}', "django") is None
    assert v.gemfile_lock_version("    railties (7.1.0)\n      rails (= 7.1.0)\n", "rails") is None
    assert v.go_mod_info("") == (None, None, {})
