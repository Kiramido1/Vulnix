"""Dependency manifest / lockfile parsers.

Every expected inventory below is a hand-written literal read from the fixture file (never derived
from parser output). A row is (name, version, constraint, direct, dev, locked, line, parents).
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from vulnix.core.errors import ParseError
from vulnix.models.inventory import Dependency, Ecosystem
from vulnix.scanners.dependencies import parsers

FIX = Path(__file__).parent.parent / "fixtures" / "dependencies"


def _resolver(rel: str) -> str | None:
    path = FIX / rel
    return path.read_text(encoding="utf-8") if path.is_file() else None


def parse(rel: str, *, siblings: bool = True) -> list[Dependency]:
    """Parse a fixture; ``siblings`` lets the parser read neighbouring manifests like a real scan."""
    path = FIX / rel
    deps = parsers.parse_file(path.name, path.read_text(encoding="utf-8"), rel, _resolver if siblings else None)
    assert all(d.source_file == rel for d in deps)
    return deps


def parse_text(name: str, text: str, files: dict[str, str] | None = None) -> list[Dependency]:
    return parsers.parse_file(name.rsplit("/", 1)[-1], text, name, (files or {}).get)


def D(name, version=None, constraint=None, *, direct=None, dev=False, locked=False, line=None, parents=()):
    return (name, version, constraint, direct, dev, locked, line, tuple(parents))


def rows(deps: list[Dependency]) -> list[tuple]:
    return [(d.name, d.version, d.constraint, d.direct, d.dev, d.locked, d.line, tuple(d.parents)) for d in deps]


def by_key(deps: list[Dependency]) -> dict[str, Dependency]:
    return {f"{d.name}@{d.version}": d for d in deps}


def ecosystems(deps: list[Dependency]) -> set[Ecosystem]:
    return {d.ecosystem for d in deps}


# ------------------------------------------------------------------------------------------- npm

def test_package_json_ranges_are_constraints_and_nothing_is_locked():
    deps = parse("npm/package.json")
    assert ecosystems(deps) == {Ecosystem.NPM}
    assert rows(deps) == [
        D("express", constraint="^4.18.2", direct=True, line=5),
        D("@scope/ui-kit", constraint="~2.1.0", direct=True, line=6),
        # an exact pin states one version, but a manifest never proves what is installed (locked=False)
        D("left-pad", "1.3.0", direct=True, line=7),
        D("jest", constraint="^29.7.0", direct=True, dev=True, line=10),
        D("fsevents", constraint="*", direct=True, line=13),
        D("react", constraint=">=17", direct=True, line=16),
    ]
    assert not any(d.locked for d in deps)


def test_package_lock_v3_packages_map():
    deps = parse("npm/package-lock.json")
    assert ecosystems(deps) == {Ecosystem.NPM}
    assert rows(deps) == [
        D("@scope/ui-kit", "2.1.3", direct=True, locked=True, line=18),
        D("debug", "2.6.9", direct=False, locked=True, line=26, parents=["express@4.18.2"]),
        # nested node_modules duplicate at another version, required by the package that nests it
        D("debug", "4.3.4", direct=False, locked=True, line=34, parents=["@scope/ui-kit@2.1.3"]),
        D("ms", "2.1.2", direct=False, locked=True, line=42, parents=["debug@4.3.4"]),
        D("express", "4.18.2", direct=True, locked=True, line=47),
        D("jest", "29.7.0", direct=True, dev=True, locked=True, line=55),
        D("ms", "2.0.0", direct=False, locked=True, line=61, parents=["debug@2.6.9"]),
        # a git source is not a version
        D("private-fork", None, "git+ssh://github.com/acme/private-fork.git#0a1b2c3d", direct=False, locked=True, line=65),
    ]
    found = by_key(deps)
    assert found["express@4.18.2"].registry == "https://registry.npmjs.org/express/-/express-4.18.2.tgz"
    assert found["express@4.18.2"].integrity == "sha512-express"
    assert found["ms@2.0.0"].registry == "http://registry.npmjs.org/ms/-/ms-2.0.0.tgz"
    assert found["ms@2.0.0"].integrity is None
    assert found["private-fork@None"].registry == "git+ssh://github.com/acme/private-fork.git#0a1b2c3d"


def test_package_lock_v2_workspace_and_link_entries_are_not_dependencies():
    lock = {
        "lockfileVersion": 2,
        "packages": {
            "": {"name": "mono", "workspaces": ["packages/*"]},
            "packages/api": {"name": "@mono/api", "version": "1.0.0", "dependencies": {"koa": "^2.0.0"}},
            "node_modules/@mono/api": {"resolved": "packages/api", "link": True},
            "node_modules/koa": {"version": "2.14.2", "resolved": "https://registry.npmjs.org/koa/-/koa-2.14.2.tgz",
                                 "integrity": "sha512-koa"},
        },
        "dependencies": {"koa": {"version": "2.14.2"}},  # v2 keeps a legacy tree: must not be double counted
    }
    deps = parse_text("package-lock.json", json.dumps(lock))
    assert rows(deps) == [D("koa", "2.14.2", direct=True, locked=True)]


def test_package_lock_v1_nested_dependencies_with_manifest():
    deps = parse("npm_v1/package-lock.json")
    assert rows(deps) == [
        D("mocha", "6.2.3", direct=True, dev=True, locked=True, line=7),
        D("qs", "6.9.7", direct=False, dev=True, locked=True, line=16, parents=["mocha@6.2.3"]),
        D("qs", "6.5.2", direct=False, locked=True, line=24, parents=["request@2.88.2"]),
        D("request", "2.88.2", direct=True, locked=True, line=29),
    ]
    assert by_key(deps)["qs@6.9.7"].integrity == "sha512-qs697"


def test_package_lock_v1_without_manifest_direct_is_unknown_at_top_level():
    deps = parse("npm_v1/package-lock.json", siblings=False)
    assert [(d.name, d.version, d.direct) for d in deps] == [
        ("mocha", "6.2.3", None), ("qs", "6.9.7", False), ("qs", "6.5.2", None), ("request", "2.88.2", None),
    ]


# ------------------------------------------------------------------------------------------ yarn

def test_yarn_lock_v1_with_manifest():
    deps = parse("yarn1/yarn.lock")
    assert ecosystems(deps) == {Ecosystem.NPM}
    assert rows(deps) == [
        D("@babel/core", "7.23.2", direct=True, locked=True, line=5),
        D("@babel/helper-x", "7.22.5", direct=False, locked=True, line=13, parents=["@babel/core@7.23.2"]),
        D("eslint", "8.52.0", direct=True, dev=True, locked=True, line=18),
        D("lodash", "4.17.21", direct=True, locked=True, line=25),
        D("semver", "6.3.1", direct=False, locked=True, line=30, parents=["@babel/core@7.23.2"]),
        # only reachable through the devDependency eslint
        D("semver", "7.5.4", direct=False, dev=True, locked=True, line=35, parents=["eslint@8.52.0"]),
    ]
    lodash = by_key(deps)["lodash@4.17.21"]
    assert lodash.registry == "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#ccc"
    assert lodash.integrity == "sha512-lodash"


def test_yarn_lock_v1_without_manifest_has_unknown_direct_and_no_dev():
    deps = parse("yarn1/yarn.lock", siblings=False)
    assert [(d.name, d.version) for d in deps] == [
        ("@babel/core", "7.23.2"), ("@babel/helper-x", "7.22.5"), ("eslint", "8.52.0"), ("lodash", "4.17.21"),
        ("semver", "6.3.1"), ("semver", "7.5.4"),
    ]
    assert all(d.direct is None and d.dev is False and d.locked for d in deps)


def test_yarn_berry_lock():
    deps = parse("berry/yarn.lock")
    assert rows(deps) == [
        D("@types/node", "20.8.10", direct=True, locked=True, line=8),
        D("chalk", "5.3.0", direct=True, locked=True, line=26),
        D("undici-types", "5.26.5", direct=False, locked=True, line=33, parents=["@types/node@20.8.10"]),
        # a patched package reports the package it patches; a git protocol is recorded as the source
        D("left-pad", "1.3.0", direct=False, locked=True, line=40),
        D("my-fork", "2.0.0", direct=False, locked=True, line=47),
    ]
    found = by_key(deps)
    assert found["chalk@5.3.0"].integrity == "10c0/chalk"
    assert found["chalk@5.3.0"].registry is None
    assert found["my-fork@2.0.0"].registry == "https://github.com/acme/my-fork.git#commit=0a1b2c3d"


# ------------------------------------------------------------------------------------------ pnpm

_PNPM_NAMES = ["@scope/widgets", "js-tokens", "loose-envify", "react", "typescript"]


def _pnpm_expected(lines: list[int]) -> list[tuple]:
    widgets, tokens, loose, react, typescript = lines
    return [
        D("@scope/widgets", "1.0.4", direct=True, locked=True, line=widgets),
        D("js-tokens", "4.0.0", direct=False, locked=True, line=tokens, parents=["loose-envify@1.4.0"]),
        D("loose-envify", "1.4.0", direct=False, locked=True, line=loose,
          parents=["@scope/widgets@1.0.4", "react@18.2.0"]),
        D("react", "18.2.0", direct=True, locked=True, line=react, parents=["@scope/widgets@1.0.4"]),
        D("typescript", "5.2.2", direct=True, dev=True, locked=True, line=typescript),
    ]


@pytest.mark.parametrize(("rel", "lines"), [
    ("pnpm5/pnpm-lock.yaml", [17, 26, 30, 36, 42]),  # '/name/1.0.0_peer@x' keys
    ("pnpm6/pnpm-lock.yaml", [23, 32, 36, 42, 48]),  # '/name@1.0.0(peer@x)' keys, importers, link: skipped
    ("pnpm9/pnpm-lock.yaml", [23, 28, 31, 34, 37]),  # 'name@1.0.0' keys, snapshots, no dev flag
])
def test_pnpm_lock_versions(rel, lines):
    deps = parse(rel)
    assert ecosystems(deps) == {Ecosystem.NPM}
    assert rows(deps) == _pnpm_expected(lines)
    assert by_key(deps)["react@18.2.0"].integrity == "sha512-react"


def test_pnpm_lock_tarball_and_git_sources_are_not_versions():
    text = (
        "lockfileVersion: '9.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      fork:\n"
        "        specifier: github:acme/fork\n"
        "        version: https://codeload.github.com/acme/fork/tar.gz/0a1b2c3\n"
        "packages:\n"
        "  fork@https://codeload.github.com/acme/fork/tar.gz/0a1b2c3:\n"
        "    resolution: {tarball: https://codeload.github.com/acme/fork/tar.gz/0a1b2c3}\n"
        "    version: 1.2.0\n"
        "snapshots:\n"
        "  fork@https://codeload.github.com/acme/fork/tar.gz/0a1b2c3: {}\n"
    )
    deps = parse_text("pnpm-lock.yaml", text)
    assert rows(deps) == [
        D("fork", None, "https://codeload.github.com/acme/fork/tar.gz/0a1b2c3", direct=True, locked=True, line=9),
    ]
    assert deps[0].registry == "https://codeload.github.com/acme/fork/tar.gz/0a1b2c3"


# ---------------------------------------------------------------------------------------- Python

def test_requirements_txt_all_line_forms():
    rel = "python_req/requirements.txt"
    deps = parsers.parse_file("requirements.txt", (FIX / rel).read_text(encoding="utf-8"), rel, _resolver)
    assert ecosystems(deps) == {Ecosystem.PYPI}
    assert rows(deps) == [
        D("six", "1.16.0", line=1),  # from "-r base.txt" (whose "-r requirements.txt" cycle is ignored)
        D("django", "4.2.7", line=4),
        D("requests", None, ">=2.28,<3", line=5),  # extras and marker dropped
        D("flask-login", "0.6.3", line=6),  # PEP 503 normalised name, spaces around ==
        D("urllib3", "1.26.18", line=7),  # backslash continuation with --hash
        D("numpy", line=10),
        D("uvicorn", "0.24.0", line=11),
        D("internal-lib", None, "git+https://github.com/acme/internal-lib.git@v1.2#egg=internal_lib", line=12),
        D("tooling", None, "git+https://github.com/acme/tooling.git@main#egg=tooling", line=13),
        D("legacy", None, "https://files.example.com/pkgs/legacy-1.0.2.tar.gz", line=14),
        D("localpkg", None, "file:./vendor/localpkg", line=15),
        D("pillow", None, "https://example.com/wheels/Pillow-10.1.0-py3-none-any.whl", line=16),
        D("celery", None, "~=5.3", line=17),
        D("pytz", None, "==2023.*", line=18),  # a wildcard pin is a range
    ]
    assert [d.source_file for d in deps] == ["python_req/base.txt"] + [rel] * 13
    found = {d.name: d for d in deps}
    assert found["urllib3"].integrity == "sha256:aaa sha256:bbb"
    assert found["internal-lib"].registry == "git+https://github.com/acme/internal-lib.git@v1.2#egg=internal_lib"
    assert found["django"].registry is None
    assert "s3cr3t" not in repr(deps)


def test_requirements_include_is_not_followed_without_resolver_or_outside_root():
    assert rows(parse_text("requirements.txt", "-r base.txt\nsix==1.16.0\n")) == [D("six", "1.16.0", line=2)]
    escaped = parse_text("requirements.txt", "-r ../../etc/other.txt\n", {"../../etc/other.txt": "evil==1.0\n"})
    assert escaped == []


def test_requirements_file_name_variants_are_supported():
    for name in ("requirements.txt", "requirements-dev.txt", "dev-requirements.txt", "constraints.txt"):
        assert rows(parse_text(name, "attrs==23.1.0\n")) == [D("attrs", "23.1.0", line=1)]
    assert parsers.is_supported("prod.txt", "requirements/prod.txt")
    assert not parsers.is_supported("notes.txt", "docs/notes.txt")


def test_pyproject_pep621_and_dependency_groups():
    deps = parse("python_pep621/pyproject.toml")
    assert ecosystems(deps) == {Ecosystem.PYPI}
    assert rows(deps) == [
        D("fastapi", None, ">=0.104,<1", direct=True, line=6),
        D("pydantic", "2.5.0", direct=True, line=7),  # exact pin: a version, but declared (locked=False)
        D("httpx", None, "~=0.25", direct=True, line=8),
        D("internal-sdk", None, "git+https://github.com/acme/internal-sdk.git@v2", direct=True, line=9),
        D("psycopg", None, ">=3.1", direct=True, line=13),  # optional extra that is not a dev group
        D("pytest", None, ">=7", direct=True, dev=True, line=14),
        D("ruff", "0.1.6", direct=True, dev=True, line=17),
        D("coverage", direct=True, dev=True, line=18),
    ]


def test_pyproject_poetry_tables():
    deps = parse("python_poetry/pyproject.toml")
    assert rows(deps) == [
        D("flask", None, "^2.3", direct=True, line=7),
        D("requests", None, ">=2.28", direct=True, line=8),
        D("attrs", "23.1.0", direct=True, line=9),  # a bare version is an exact pin in Poetry
        D("internal", None, "git+https://github.com/acme/internal.git", direct=True, line=10),
        D("localdep", None, "file:../localdep", direct=True, line=11),
        D("black", "23.11.0", direct=True, dev=True, line=17),
        D("pytest", None, "^7.4", direct=True, dev=True, line=14),
    ]
    assert "python" not in {d.name for d in deps}


def test_pyproject_pdm_dev_dependencies():
    assert rows(parse("python_pdm/pyproject.toml")) == [
        D("click", None, ">=8", direct=True, line=4),
        D("pytest", None, ">=7", direct=True, dev=True, line=7),
    ]


def test_poetry_lock():
    deps = parse("python_poetry/poetry.lock")
    assert ecosystems(deps) == {Ecosystem.PYPI}
    assert rows(deps) == [
        D("attrs", "23.1.0", direct=True, locked=True, line=3),
        D("flask", "2.3.3", direct=True, locked=True, line=11),
        D("click", "8.1.7", direct=False, locked=True, line=23, parents=["flask@2.3.3", "pytest@7.4.3"]),
        D("internal", "0.4.0", direct=True, locked=True, line=31),
        D("pytest", "7.4.3", direct=True, dev=True, locked=True, line=45),
        D("werkzeug", "2.3.7", direct=False, locked=True, line=56, parents=["flask@2.3.3"]),
    ]
    assert by_key(deps)["internal@0.4.0"].registry == "git+https://github.com/acme/internal.git"
    assert by_key(deps)["flask@2.3.3"].registry is None


def test_poetry_lock_without_pyproject_has_unknown_direct():
    deps = parse("python_poetry/poetry.lock", siblings=False)
    assert [d.name for d in deps] == ["attrs", "flask", "click", "internal", "pytest", "werkzeug"]
    assert all(d.direct is None and d.locked for d in deps)


def test_poetry_lock_legacy_category_field_marks_dev():
    text = (
        '[[package]]\nname = "pytest"\nversion = "6.2.5"\ncategory = "dev"\n\n'
        '[[package]]\nname = "requests"\nversion = "2.25.1"\ncategory = "main"\n'
    )
    assert rows(parse_text("poetry.lock", text)) == [
        D("pytest", "6.2.5", dev=True, locked=True, line=1),
        D("requests", "2.25.1", locked=True, line=6),
    ]


def test_pipfile_lock():
    deps = parse("python_pipenv/Pipfile.lock")
    assert ecosystems(deps) == {Ecosystem.PYPI}
    assert rows(deps) == [
        D("certifi", "2023.7.22", locked=True, line=16),
        D("internal-lib", None, "git+https://github.com/acme/internal-lib.git@0a1b2c3d", locked=True, line=24),
        D("jinja2", "3.1.2", locked=True, line=28),
        D("pytest", "7.4.3", dev=True, locked=True, line=36),
    ]
    found = {d.name: d for d in deps}
    assert found["certifi"].integrity == "sha256:aaa sha256:bbb"
    assert found["internal-lib"].registry == "git+https://github.com/acme/internal-lib.git@0a1b2c3d"


def test_uv_lock_workspace_member_defines_direct_and_dev():
    deps = parse("python_uv/uv.lock")
    assert ecosystems(deps) == {Ecosystem.PYPI}
    assert rows(deps) == [
        D("anyio", "4.1.0", direct=True, locked=True, line=4),
        D("idna", "3.6", direct=False, locked=True, line=13, parents=["anyio@4.1.0"]),
        D("pytest", "7.4.3", direct=True, dev=True, locked=True, line=18),
        D("iniconfig", "2.0.0", direct=False, dev=True, locked=True, line=26, parents=["pytest@7.4.3"]),
        D("sniffio", "1.3.0", direct=False, locked=True, line=31, parents=["anyio@4.1.0"]),
        # the project itself (source = virtual) at line 36 is not a dependency
        D("tooling", "0.2.0", direct=True, locked=True, line=50),
    ]
    found = {d.name: d for d in deps}
    assert found["anyio"].registry == "https://pypi.org/simple"
    assert found["tooling"].registry == "git+https://github.com/acme/tooling.git?rev=main#0a1b2c3d"


def test_pdm_lock():
    deps = parse("python_pdm/pdm.lock")
    assert rows(deps) == [
        D("click", "8.1.7", direct=True, locked=True, line=10),
        D("colorama", "0.4.6", direct=False, locked=True, line=20, parents=["click@8.1.7", "pytest@7.4.3"]),
        D("pytest", "7.4.3", direct=True, dev=True, locked=True, line=26),
    ]


# ------------------------------------------------------------------------------------------- PHP

def test_composer_json():
    deps = parse("php/composer.json")
    assert ecosystems(deps) == {Ecosystem.PACKAGIST}
    assert rows(deps) == [  # php and ext-json are platform requirements, not packages
        D("laravel/framework", None, "^10.0", direct=True, line=6),
        D("guzzlehttp/guzzle", "7.8.0", direct=True, line=7),
        D("acme/internal", None, "dev-main", direct=True, line=8),
        D("phpunit/phpunit", None, "^10.4", direct=True, dev=True, line=11),
    ]


def test_composer_lock():
    deps = parse("php/composer.lock")
    assert ecosystems(deps) == {Ecosystem.PACKAGIST}
    assert rows(deps) == [
        D("guzzlehttp/guzzle", "7.8.0", direct=True, locked=True, line=5, parents=["laravel/framework@10.30.1"]),
        D("laravel/framework", "10.30.1", direct=True, locked=True, line=12),  # leading "v" removed
        D("psr/http-message", "2.0", direct=False, locked=True, line=17, parents=["guzzlehttp/guzzle@7.8.0"]),
        D("acme/internal", None, "dev-main", direct=True, locked=True, line=22),  # a branch is not a version
        D("phpunit/phpunit", "10.4.2", direct=True, dev=True, locked=True, line=29),
    ]
    found = {d.name: d for d in deps}
    assert found["guzzlehttp/guzzle"].registry == "https://api.github.com/repos/guzzle/guzzle/zipball/aaa"
    assert found["psr/http-message"].integrity == "5d1c"
    assert found["acme/internal"].registry == "https://git.acme.example/internal.git"
    assert "x-oauth-t0ken" not in repr(deps)


def test_composer_lock_without_manifest_has_unknown_direct():
    deps = parse("php/composer.lock", siblings=False)
    assert [d.direct for d in deps] == [None] * 5


# ------------------------------------------------------------------------------------- Maven/Gradle

def test_pom_xml_properties_management_scope_and_unresolved():
    deps = parse("maven/pom.xml")
    assert ecosystems(deps) == {Ecosystem.MAVEN}
    assert rows(deps) == [
        D("com.fasterxml.jackson.core:jackson-databind", "2.15.2", direct=True, line=27),  # ${jackson.version}
        D("org.springframework:spring-core", "5.3.30.RELEASE", direct=True, line=32),  # nested property
        D("org.slf4j:slf4j-api", "2.0.9", direct=True, line=37),  # version from dependencyManagement
        D("junit:junit", "4.13.2", direct=True, dev=True, line=41),  # test scope
        D("org.example:unresolved", None, "${undefined.version}", direct=True, line=47),
        D("com.acme:shop-api", "1.2.0", direct=True, line=52),  # ${project.groupId} / ${project.version}
        D("org.example:ranged", None, "[1.0,2.0)", direct=True, line=57),
        D("org.example:parent-managed", direct=True, line=62),  # version managed outside this file
        # managed but not declared here: listed, with direct unknown
        D("com.h2database:h2", "2.1.214", direct=None, line=19),
    ]


def test_build_gradle_groovy():
    deps = parse("gradle/build.gradle")
    assert ecosystems(deps) == {Ecosystem.MAVEN}
    assert rows(deps) == [
        D("org.springframework:spring-core", "5.3.30", direct=True, line=6),
        D("com.fasterxml.jackson.core:jackson-databind", "2.15.2", direct=True, line=7),  # ext.jacksonVersion
        D("com.squareup.okhttp3:okhttp", "4.12.0", direct=True, line=8),  # def okhttpVersion
        D("com.google.guava:guava", "32.1.3-jre", direct=True, line=9),  # map notation
        D("org.postgresql:postgresql", None, "42.+", direct=True, line=10),  # dynamic version
        D("junit:junit", "4.13.2", direct=True, dev=True, line=11),
        D("org.springframework.boot:spring-boot-dependencies", "3.1.5", direct=True, line=12),  # platform()
        D("org.slf4j:slf4j-api", direct=True, line=13),
        # commented-out lines and project(':core') are skipped; an undefined variable stays unresolved
        D("org.projectlombok:lombok", None, "$lombokVersion", direct=True, line=16),
    ]


def test_build_gradle_kts():
    assert rows(parse("gradle_kts/build.gradle.kts")) == [
        D("io.ktor:ktor-server-core", "2.3.6", direct=True, line=4),
        D("org.jetbrains.kotlin:kotlin-test", "1.9.20", direct=True, dev=True, line=5),
    ]


def test_gradle_lockfile():
    deps = parse("gradle/gradle.lockfile")
    assert ecosystems(deps) == {Ecosystem.MAVEN}
    assert rows(deps) == [
        D("com.google.guava:guava", "32.1.3-jre", locked=True, line=4),
        D("junit:junit", "4.13.2", dev=True, locked=True, line=5),  # test configurations only
        D("org.slf4j:slf4j-api", "2.0.9", locked=True, line=6),
    ]


# -------------------------------------------------------------------------------------------- Go

def test_go_mod_indirect_and_replace():
    deps = parse("go/go.mod")
    assert ecosystems(deps) == {Ecosystem.GO}
    assert rows(deps) == [
        D("github.com/gin-gonic/gin", "v1.9.1", direct=True, locked=True, line=6),
        D("github.com/old/lib", "v2.0.0", direct=True, locked=True, line=7),  # +incompatible removed
        D("golang.org/x/crypto", "v0.14.0", direct=False, locked=True, line=8),  # // indirect
        D("github.com/acme/forked", "v1.0.1", direct=True, locked=True, line=9),  # replaced module + version
        D("example.com/local", None, "file:../local", direct=True, locked=True, line=10),  # local replace
        D("github.com/stretchr/testify", "v1.8.4", direct=True, locked=True, line=13),
    ]


def test_go_sum_is_not_a_dependency_list():
    assert parse_text("go.sum", "github.com/gin-gonic/gin v1.9.1 h1:abc=\n") == []
    assert not parsers.is_supported("go.sum")


# ------------------------------------------------------------------------------------------ Rust

def test_cargo_toml():
    deps = parse("rust/Cargo.toml")
    assert ecosystems(deps) == {Ecosystem.CRATES}
    assert rows(deps) == [
        D("serde", None, "1.0", direct=True, line=6),  # "1.0" is a caret range in Cargo
        D("tokio", None, "1.34", direct=True, line=7),
        D("openssl", "0.10.60", direct=True, line=8),  # "=0.10.60" is exact
        D("internal", None, "git+https://github.com/acme/internal.git", direct=True, line=9),
        D("localcrate", None, "file:../localcrate", direct=True, line=10),
        D("real-crate", None, "0.5", direct=True, line=11),  # renamed = { package = "real-crate" }
        D("criterion", None, "0.5", direct=True, dev=True, line=14),
        D("cc", None, "1.0", direct=True, line=17),
        D("libc", None, "0.2", direct=True, line=20),
    ]


def test_cargo_lock():
    deps = parse("rust/Cargo.lock")
    assert ecosystems(deps) == {Ecosystem.CRATES}
    assert rows(deps) == [  # the workspace member "svc" (no source) is not reported
        D("criterion", "0.5.1", direct=True, dev=True, locked=True, line=5),
        D("internal", "0.3.0", direct=True, locked=True, line=11),
        D("itoa", "1.0.9", direct=False, locked=True, line=16, parents=["serde@1.0.193"]),
        D("serde", "1.0.193", direct=True, locked=True, line=22),
    ]
    found = {d.name: d for d in deps}
    assert found["serde"].integrity == "serde"
    assert found["serde"].registry == "registry+https://github.com/rust-lang/crates.io-index"
    assert found["internal"].registry == "git+https://github.com/acme/internal.git?branch=main#0a1b2c3d"


def test_cargo_lock_without_manifest_uses_local_package_for_direct():
    deps = parse("rust/Cargo.lock", siblings=False)
    assert [(d.name, d.direct, d.dev) for d in deps] == [
        ("criterion", True, False), ("internal", True, False), ("itoa", False, False), ("serde", True, False),
    ]


# ------------------------------------------------------------------------------------------ Ruby

def test_gemfile_lock():
    deps = parse("ruby/Gemfile.lock")
    assert ecosystems(deps) == {Ecosystem.RUBYGEMS}
    assert rows(deps) == [  # the PATH gem "myapp" is the project itself
        D("internal-gem", "0.2.0", direct=True, locked=True, line=5),
        D("nokogiri", "1.15.4", direct=False, locked=True, line=16, parents=["rails@7.0.8"]),  # platform removed
        D("racc", "1.7.3", direct=False, locked=True, line=18, parents=["nokogiri@1.15.4"]),
        D("rack", "2.2.8", direct=False, locked=True, line=19, parents=["internal-gem@0.2.0", "rails@7.0.8"]),
        D("rails", "7.0.8", direct=True, locked=True, line=20),
    ]
    found = {d.name: d for d in deps}
    assert found["internal-gem"].registry == "git+https://github.com/acme/internal-gem.git"
    assert found["rails"].registry == "https://rubygems.org/"


# ----------------------------------------------------------------------------------------- NuGet

def test_csproj_package_references():
    deps = parse("dotnet/App.csproj")
    assert ecosystems(deps) == {Ecosystem.NUGET}
    assert rows(deps) == [
        D("Newtonsoft.Json", "13.0.3", direct=True, line=7),
        D("Serilog", "3.1.1", direct=True, line=8),  # $(SerilogVersion)
        D("Dapper", None, "[2.0,3.0)", direct=True, line=9),
        D("Polly", None, "8.*", direct=True, line=10),
        D("Managed.Central", "4.2.0", direct=True, line=11),  # from Directory.Packages.props
        D("StyleCop.Analyzers", "1.1.118", direct=True, dev=True, line=12),  # PrivateAssets=all
        D("Child.Version", "2.0.0", direct=True, line=15),  # <Version> child element
        D("Unknown.Prop", None, "$(Nope)", direct=True, line=18),
    ]


def test_csproj_without_central_file_leaves_version_unknown():
    deps = parse("dotnet/App.csproj", siblings=False)
    assert rows(deps)[4] == D("Managed.Central", direct=True, line=11)


def test_directory_packages_props():
    assert rows(parse("dotnet/Directory.Packages.props")) == [
        D("Managed.Central", "4.2.0", line=6),
        D("Unused.Pkg", "1.0.0", line=7),
    ]


def test_packages_config():
    deps = parse("dotnet_legacy/packages.config")
    assert ecosystems(deps) == {Ecosystem.NUGET}
    assert rows(deps) == [
        D("EntityFramework", "6.4.4", locked=True, line=3),
        D("NUnit", "3.13.3", dev=True, locked=True, line=4),
    ]


def test_packages_lock_json():
    deps = parse("dotnet/packages.lock.json")
    assert rows(deps) == [  # the "Project" entry shared.lib is not a package
        D("Newtonsoft.Json", "13.0.3", "[13.0.3, )", direct=True, locked=True, line=5),
        D("Serilog", "3.1.1", "[3.1.1, )", direct=True, locked=True, line=11),
        D("System.Diagnostics.DiagnosticSource", "7.0.2", direct=False, locked=True, line=20,
          parents=["Serilog@3.1.1"]),
    ]
    assert deps[0].integrity == "hashA"


# ------------------------------------------------------------------------------------ robustness

MALFORMED = [
    ("package.json", '{"dependencies": {"a": "1.0.0",}'),
    ("package-lock.json", '{"packages": {'),
    ("composer.lock", "not json at all"),
    ("Pipfile.lock", "[1, 2"),
    ("packages.lock.json", "{]"),
    ("pyproject.toml", "[project\nname = 'x'"),
    ("poetry.lock", '[[package]]\nname = "x"\nversion = '),
    ("uv.lock", "[[package]\n"),
    ("Cargo.toml", "[dependencies]\nserde = = 1\n"),
    ("Cargo.lock", '[[package]]\nname "x"\n'),
    ("pom.xml", "<project><dependencies><dependency></project>"),
    ("App.csproj", "<Project><ItemGroup></Project>"),
    ("packages.config", "<packages><package id='x' version='1.0'"),
    ("pnpm-lock.yaml", "packages:\n  a: [unclosed\n"),
    ("pnpm-lock.yaml", "key: value: other\n\t- broken"),
]


@pytest.mark.parametrize(("name", "text"), MALFORMED)
def test_malformed_file_raises_parse_error(name, text):
    with pytest.raises(ParseError) as raised:
        parsers.parse_file(name, text, f"sub/{name}")
    assert raised.value.path == f"sub/{name}"


@pytest.mark.parametrize(("name", "text"), [
    ("package.json", "[]"),  # valid JSON, wrong shape
    ("package-lock.json", '{"packages": {"node_modules/a": {"version": 3, "dependencies": [1]}}}'),
    ("pnpm-lock.yaml", "- just\n- a list\n"),
    ("pom.xml", "<notaproject/>"),
    ("composer.lock", '{"packages": [{"name": "a/b", "require": 5}]}'),
])
def test_well_formed_but_unexpected_structure_raises_parse_error_or_parses(name, text):
    try:
        deps = parsers.parse_file(name, text, name)
    except ParseError:
        return
    assert all(isinstance(d, Dependency) for d in deps)


def test_parse_project_turns_bad_files_into_notes(tmp_path, source_ctx):
    (tmp_path / "package.json").write_text('{"dependencies": {', encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text("[project\n", encoding="utf-8")
    (tmp_path / "pom.xml").write_text("<project><oops></project>", encoding="utf-8")
    (tmp_path / "pnpm-lock.yaml").write_text("a: [1,\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("flask==2.3.3\n", encoding="utf-8")
    ctx = source_ctx(tmp_path)
    deps = parsers.parse_project(ctx)
    assert rows(deps) == [D("flask", "2.3.3", line=1)]
    assert deps[0].source_file == "requirements.txt"
    notes = "\n".join(ctx.inventory.notes)
    for name in ("package.json", "pyproject.toml", "pom.xml", "pnpm-lock.yaml"):
        assert f"dependencies: {name}: invalid" in notes
    assert len(ctx.inventory.notes) == 4


XXE = """<?xml version="1.0"?>
<!DOCTYPE project [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<project><dependencies><dependency>
<groupId>org.evil</groupId><artifactId>&xxe;</artifactId><version>1.0</version>
</dependency></dependencies></project>
"""
BILLION_LAUGHS = '<!DOCTYPE p [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><packages><package id="&b;" version="1"/></packages>'


@pytest.mark.parametrize(("name", "text"), [
    ("pom.xml", XXE),
    ("pom.xml", "<!doctype project><project/>"),
    ("App.csproj", XXE.replace("project", "Project")),
    ("packages.config", BILLION_LAUGHS),
    ("Directory.Packages.props", '<Project><!ENTITY x "y"></Project>'),
])
def test_xml_with_doctype_or_entity_is_rejected_not_parsed(name, text):
    with pytest.raises(ParseError, match="DOCTYPE/ENTITY"):
        parsers.parse_file(name, text, name)


def test_xxe_file_in_project_is_skipped_with_a_note(tmp_path, source_ctx):
    (tmp_path / "pom.xml").write_text(XXE, encoding="utf-8")
    ctx = source_ctx(tmp_path)
    assert parsers.parse_project(ctx) == []
    assert ctx.inventory.notes == ["dependencies: pom.xml: XML with DOCTYPE/ENTITY declarations is not parsed"]


def test_namespaced_and_prefixed_pom_is_understood():
    text = (
        '<m:project xmlns:m="http://maven.apache.org/POM/4.0.0"><m:dependencies><m:dependency>'
        "<m:groupId>g</m:groupId><m:artifactId>a</m:artifactId><m:version>1.0</m:version>"
        "</m:dependency></m:dependencies></m:project>"
    )
    assert rows(parse_text("pom.xml", text)) == [D("g:a", "1.0", direct=True, line=1)]


@pytest.mark.parametrize("name", [
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt", "poetry.lock",
    "Pipfile.lock", "pyproject.toml", "uv.lock", "pdm.lock", "composer.json", "composer.lock", "pom.xml",
    "build.gradle", "build.gradle.kts", "gradle.lockfile", "go.mod", "Cargo.toml", "Cargo.lock", "Gemfile.lock",
    "App.csproj", "packages.config", "packages.lock.json", "Directory.Packages.props",
])
def test_empty_file_yields_no_dependencies(name):
    assert parsers.is_supported(name)
    assert parsers.parse_file(name, "", name) == []
    assert parsers.parse_file(name, "  \n\n", name) == []


@pytest.mark.parametrize("name", ["README.md", "package.json.bak", "setup.py", "go.sum", "Gemfile", "notes.txt", ""])
def test_unknown_file_name_yields_no_dependencies(name):
    assert not parsers.is_supported(name)
    assert parsers.parse_file(name, '{"dependencies": {"a": "1.0.0"}}', name) == []


def test_file_names_are_matched_case_insensitively():
    assert rows(parse_text("PACKAGE.JSON", '{"dependencies": {"a": "^1"}}')) == [D("a", None, "^1", direct=True)]
    assert parsers.is_supported("Pipfile.lock") and parsers.is_supported("Web.CSPROJ")


def test_large_package_lock_parses_quickly():
    packages: dict[str, dict] = {"": {"name": "big", "dependencies": {f"pkg-{i}": "^1.0.0" for i in range(0, 5000, 50)}}}
    for i in range(5000):
        packages[f"node_modules/pkg-{i}"] = {
            "version": f"1.{i % 40}.{i % 7}",
            "resolved": f"https://registry.npmjs.org/pkg-{i}/-/pkg-{i}-1.{i % 40}.{i % 7}.tgz",
            "integrity": f"sha512-{i:08d}",
            "dependencies": {f"pkg-{(i * 7 + k) % 5000}": "^1.0.0" for k in range(1, 4)},
        }
    text = json.dumps({"name": "big", "lockfileVersion": 3, "packages": packages}, indent=2)
    started = time.perf_counter()
    deps = parsers.parse_file("package-lock.json", text, "package-lock.json")
    elapsed = time.perf_counter() - started
    assert len(deps) == 5000
    assert sum(1 for d in deps if d.direct) == 100
    assert deps[4999].name == "pkg-4999" and deps[4999].version == "1.39.1" and deps[4999].line is not None
    assert elapsed < 2.0, f"parsing 5,000 packages took {elapsed:.2f}s"


SECRET = "s3cr3t-T0ken"
CREDENTIAL_CASES = [
    ("package.json", json.dumps({"dependencies": {
        "priv": f"git+https://ci-user:{SECRET}@github.com/acme/priv.git#v1",
        "tarball": f"https://{SECRET}@pkgs.example.com/tarball-1.0.0.tgz"}})),
    ("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"priv": "^1.0.0"}},
        "node_modules/priv": {"version": "1.0.0", "integrity": "sha512-x",
                              "resolved": f"https://ci-user:{SECRET}@npm.acme.example/priv/-/priv-1.0.0.tgz"},
        "node_modules/gitdep": {"version": f"git+https://ci-user:{SECRET}@github.com/acme/gitdep.git#abc",
                                "resolved": f"git+https://ci-user:{SECRET}@github.com/acme/gitdep.git#abc"}}})),
    ("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {
        "priv": {"version": f"https://ci-user:{SECRET}@npm.acme.example/priv-1.0.0.tgz"}}})),
    ("yarn.lock", f'priv@^1.0.0:\n  version "1.0.0"\n  resolved "https://ci-user:{SECRET}@npm.acme.example/priv-1.0.0.tgz#abc"\n'),
    ("yarn.lock", (f'"priv@https://ci-user:{SECRET}@github.com/acme/priv.git":\n  version: 1.0.0\n'
                  f'  resolution: "priv@https://ci-user:{SECRET}@github.com/acme/priv.git#commit=abc"\n')),
    ("pnpm-lock.yaml", ("lockfileVersion: '9.0'\npackages:\n"
                       f"  priv@https://ci-user:{SECRET}@codeload.github.com/acme/priv/tar.gz/abc:\n"
                       f"    resolution: {{tarball: 'https://ci-user:{SECRET}@codeload.github.com/acme/priv/tar.gz/abc'}}\n")),
    ("requirements.txt", (f"git+https://ci-user:{SECRET}@github.com/acme/priv.git@v1#egg=priv\n"
                         f"other @ https://ci-user:{SECRET}@pkgs.example.com/other-1.0.tar.gz\n"
                         f"-e git+ssh://git:{SECRET}@github.com/acme/third.git#egg=third\n"
                         f"--extra-index-url https://ci-user:{SECRET}@pypi.acme.example/simple\n"
                         f"https://ci-user:{SECRET}@pkgs.example.com/fourth-2.0.zip\n")),
    ("pyproject.toml", (f'[project]\ndependencies = ["priv @ git+https://ci-user:{SECRET}@github.com/acme/priv.git"]\n'
                       f'[tool.poetry.dependencies]\nother = {{ git = "https://ci-user:{SECRET}@github.com/acme/other.git" }}\n'
                       f'third = {{ url = "https://ci-user:{SECRET}@pkgs.example.com/third-1.0.whl" }}\n')),
    ("poetry.lock", (f'[[package]]\nname = "priv"\nversion = "1.0.0"\n[package.source]\ntype = "legacy"\n'
                    f'url = "https://ci-user:{SECRET}@pypi.acme.example/simple"\nreference = "private"\n')),
    ("uv.lock", (f'[[package]]\nname = "priv"\nversion = "1.0.0"\n'
                f'source = {{ git = "https://ci-user:{SECRET}@github.com/acme/priv.git#abc" }}\n')),
    ("Pipfile.lock", json.dumps({"default": {"priv": {"git": f"https://ci-user:{SECRET}@github.com/acme/priv.git", "ref": "abc"},
                                             "other": {"file": f"https://ci-user:{SECRET}@pkgs.example.com/other-1.0.zip"}}})),
    ("composer.lock", json.dumps({"packages": [{"name": "acme/priv", "version": "1.0.0", "dist": {
        "type": "zip", "url": f"https://ci-user:{SECRET}@repo.acme.example/dist/priv.zip"}}]})),
    ("Cargo.toml", f'[dependencies]\npriv = {{ git = "https://ci-user:{SECRET}@github.com/acme/priv.git" }}\n'),
    ("Cargo.lock", (f'[[package]]\nname = "priv"\nversion = "1.0.0"\n'
                   f'source = "git+https://ci-user:{SECRET}@github.com/acme/priv.git#abc"\n')),
    ("Gemfile.lock", (f"GIT\n  remote: https://ci-user:{SECRET}@github.com/acme/priv.git\n  revision: abc\n  specs:\n"
                     f"    priv (1.0.0)\n\nGEM\n  remote: https://ci-user:{SECRET}@gems.acme.example/\n  specs:\n"
                     "    rack (2.2.8)\n\nDEPENDENCIES\n  priv!\n  rack\n")),
]


@pytest.mark.parametrize(("name", "text"), CREDENTIAL_CASES, ids=[f"{i}-{c[0]}" for i, c in enumerate(CREDENTIAL_CASES)])
def test_credentials_in_urls_never_reach_the_inventory(name, text):
    assert SECRET in text
    deps = parsers.parse_file(name, text, name)
    assert deps, "the fixture must yield at least one dependency"
    for dep in deps:
        dumped = dep.model_dump_json()
        assert SECRET not in dumped and "ci-user" not in dumped, dumped


def test_credentials_do_not_leak_through_parent_labels():
    url = f"git+https://ci-user:{SECRET}@github.com/acme/gitdep.git#abc"
    lock = {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"gitdep": url}},
        "node_modules/gitdep": {"version": url, "resolved": url, "dependencies": {"child": "^1.0.0"}},
        "node_modules/child": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/child/-/child-1.0.0.tgz"},
    }}
    deps = parse_text("package-lock.json", json.dumps(lock))
    child = by_key(deps)["child@1.0.0"]
    assert child.parents == ["gitdep@git+https://github.com/acme/gitdep.git#abc"]
    assert SECRET not in repr(deps)
