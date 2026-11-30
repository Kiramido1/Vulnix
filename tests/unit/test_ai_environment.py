"""Environment understanding: what the AI is told exists. Deterministic filesystem inspection only."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from ai_helpers import copy_fixture, make_settings, write

from vulnix.ai.environment import Environment, discover_environment, normalize_rel
from vulnix.ai.plan import fallback_plan
from vulnix.core.config import Settings

PKG = '{"name": "x", "dependencies": {"lodash": "4.17.20"}}'
LOCK = '{"name": "x", "lockfileVersion": 3, "packages": {"": {"name": "x"}, "node_modules/lodash": {"version": "4.17.20"}}}'


def env_of(tmp_path: Path, root: Path, **settings) -> Environment:
    return discover_environment(root, make_settings(tmp_path, **settings))


def paths(env: Environment) -> list[str]:
    return [c.path for c in env.components]


def skipped(env: Environment) -> dict[str, str]:
    return {s.path: s.reason for s in env.skipped_directories}


def planned(env: Environment) -> set[tuple[str, str]]:
    return {(s.capability, s.target) for s in fallback_plan(env, authorized_urls=[]).steps}


# ------------------------------------------------------------------ 1. empty directory
def test_s01_empty_directory_has_no_components_and_says_so(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    env = env_of(tmp_path, root)
    assert env.components == [] and env.projects == []
    assert env.files_considered == 0
    assert env.root == str(root.resolve())
    assert any("No recognisable project" in n for n in env.notes)
    assert fallback_plan(env, authorized_urls=[]).steps == []


def test_s01_directory_with_only_unrelated_files(tmp_path):
    root = tmp_path / "docs"
    write(root, "notes.txt", "hello")
    write(root, "pictures/cat.png", "not really a png")
    env = env_of(tmp_path, root)
    assert env.components == []
    assert env.files_considered == 2
    assert any("No recognisable project" in n for n in env.notes)


def test_root_that_is_a_file_is_reported_not_scanned(tmp_path):
    target = write(tmp_path, "single.py", "print(1)")
    env = env_of(tmp_path, target)
    assert env.components == []
    assert any("single file" in n for n in env.notes)


# ------------------------------------------------------------------ 2. one project
def test_s02_single_project_at_root(tmp_path):
    root = tmp_path / "app"
    write(root, "package.json", PKG)
    write(root, "package-lock.json", LOCK)
    write(root, "src/index.js", "console.log(1)")
    write(root, "src/util.ts", "export const a = 1")
    env = env_of(tmp_path, root)
    assert paths(env) == ["."]
    c = env.components[0]
    assert c.name == "app" and c.role == "project"
    assert c.manifests == ["package.json"] and c.lockfiles == ["package-lock.json"]
    assert c.ecosystems == ["npm"] and c.package_managers == ["npm"]
    assert c.source_files == 2
    assert c.evidence == {"manifests", "source"}
    assert env.component(".") is c and env.component("./") is c
    assert env.notes == []  # manifest and lockfile both present: nothing to warn about


# ------------------------------------------------------------------ 3. sibling projects
def test_s03_sibling_projects_are_separate_components(tmp_path):
    root = tmp_path / "work"
    write(root, "shop/package.json", '{"name": "shop", "dependencies": {"react": "18.2.0"}}')
    write(root, "shop/package-lock.json", LOCK)
    write(root, "shop/src/a.js", "console.log(1)")
    write(root, "blog/requirements.txt", "flask==2.0.0\n")
    write(root, "blog/app.py", "import flask\n")
    env = env_of(tmp_path, root)
    assert paths(env) == ["blog", "shop"]
    blog, shop = env.components
    assert blog.ecosystems == ["PyPI"] and blog.manifests == ["blog/requirements.txt"] and blog.source_files == 1
    assert shop.ecosystems == ["npm"] and shop.lockfiles == ["shop/package-lock.json"] and shop.source_files == 1
    assert (blog.kind, shop.kind) == ("backend", "frontend")
    assert env.component(".") is None  # the parent directory itself holds nothing scannable


# ------------------------------------------------------------------ 4. nested frontend / backend / infra
def test_s04_nested_frontend_backend_and_infra(tmp_path):
    env = env_of(tmp_path, copy_fixture(tmp_path))
    by_path = {c.path: c for c in env.components}
    assert sorted(by_path) == ["backend", "frontend", "infra"]
    assert by_path["frontend"].kind == "frontend" and by_path["frontend"].ecosystems == ["npm"]
    assert by_path["backend"].kind == "backend" and by_path["backend"].ecosystems == ["PyPI"]
    assert by_path["infra"].kind == "infrastructure" and by_path["infra"].ecosystems == []
    assert by_path["frontend"].manifests == ["frontend/package.json"]
    assert by_path["frontend"].lockfiles == ["frontend/package-lock.json"]
    assert by_path["backend"].manifests == ["backend/requirements.txt"]
    assert by_path["backend"].source_files == 2 and by_path["frontend"].source_files == 1
    assert set(by_path["infra"].infrastructure_files) == {
        "infra/Dockerfile", "infra/docker-compose.yml", "infra/k8s/deployment.yaml", "infra/terraform/main.tf"}
    assert by_path["infra"].server_configs == ["infra/nginx/nginx.conf"]
    assert by_path["infra"].evidence == {"infrastructure", "server_config"}
    assert by_path["backend"].infrastructure_files == ["backend/.env"]  # env files are audited by the infrastructure scanner
    assert by_path["backend"].evidence == {"manifests", "source", "infrastructure"}
    assert by_path["frontend"].evidence == {"manifests", "source"}
    assert all(c.role == "project" for c in env.components)
    assert "Python" in by_path["backend"].languages
    assert any(f.startswith("React") for f in by_path["frontend"].frameworks)


def test_s04_project_nested_inside_another_project(tmp_path):
    root = tmp_path / "mono"
    write(root, "package.json", PKG)
    write(root, "package-lock.json", LOCK)
    write(root, "src/a.js", "console.log(1)")
    write(root, "api/requirements.txt", "flask==2.0.0\n")
    write(root, "api/app.py", "import flask\n")
    write(root, "api/handlers/users.py", "x = 1\n")
    env = env_of(tmp_path, root)
    assert paths(env) == [".", "api"]
    top, api = env.components
    assert top.source_files == 1  # api's files belong to api, not to the enclosing project
    assert api.source_files == 2


@pytest.mark.parametrize("name", [".env", ".env.production", "prod.env", "terraform.tfvars", "terraform.tfstate", "main.tf.json",
                                  "Containerfile.dev", "server.pem", "tls.key", "id_rsa", "Dockerfile", "docker-compose.override.yml"])
def test_s04_files_the_infrastructure_scanner_audits_make_a_component_need_it(tmp_path, name):
    """Otherwise the AI workflow silently reports less than the classic `scan all`, which audits these everywhere."""
    root = tmp_path / "p"
    write(root, "svc/requirements.txt", "flask==2.0.0\n")
    write(root, f"svc/{name}", "X=1\n")
    env = env_of(tmp_path, root)
    assert env.components[0].infrastructure_files == [f"svc/{name}"]
    assert ("infrastructure_scan", "svc") in planned(env)


# ------------------------------------------------------------------ 5. unsupported formats
def test_s05_unsupported_project_formats_are_reported(tmp_path):
    root = tmp_path / "poly"
    write(root, "elixir/mix.exs", "defmodule X do end")
    write(root, "flutter/pubspec.yaml", "name: app")
    write(root, "ruby/Gemfile", "gem 'rails'")
    write(root, "swift/Package.swift", "// swift")
    env = env_of(tmp_path, root)
    reported = {u["file"]: u["reason"] for u in env.unsupported}
    assert set(reported) == {"elixir/mix.exs", "flutter/pubspec.yaml", "ruby/Gemfile", "swift/Package.swift"}
    assert "Elixir" in reported["elixir/mix.exs"]
    assert "Dart" in reported["flutter/pubspec.yaml"]
    assert "Gemfile.lock" in reported["ruby/Gemfile"]
    assert env.components == []
    assert any("No recognisable project" in n for n in env.notes)


@pytest.mark.parametrize("directory", ["ruby", ".", ".config", "a/b"])
def test_s05_gemfile_with_lockfile_is_supported_not_reported(tmp_path, directory):
    root = tmp_path / "rb"
    prefix = "" if directory == "." else f"{directory}/"
    write(root, f"{prefix}Gemfile", "gem 'rails'")
    write(root, f"{prefix}Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (6.0.0)\n")
    env = env_of(tmp_path, root)
    assert env.unsupported == []
    assert paths(env) == [directory]
    assert env.components[0].lockfiles == [f"{prefix}Gemfile.lock"]
    assert env.components[0].ecosystems == ["RubyGems"]


# ------------------------------------------------------------------ 6. missing dependency files
def test_s06_source_without_manifest_and_manifest_without_lockfile(tmp_path):
    root = tmp_path / "gaps"
    write(root, "scripts/tool.py", "print(1)")
    write(root, "web/package.json", PKG)
    write(root, "complete/package.json", PKG)
    write(root, "complete/package-lock.json", LOCK)
    env = env_of(tmp_path, root)
    assert paths(env) == ["complete", "scripts", "web"]
    assert "scripts: source code without a dependency manifest; dependencies cannot be assessed." in env.notes
    assert "web: dependency manifest without a lockfile; installed versions cannot be confirmed." in env.notes
    assert not any(n.startswith("complete:") for n in env.notes)
    assert planned(env) >= {("source_scan", "scripts"), ("secret_scan", "scripts"), ("dependency_scan", "web")}
    assert ("dependency_scan", "scripts") not in planned(env)  # nothing to parse there


def test_s06_loose_source_file_at_root(tmp_path):
    root = tmp_path / "loose"
    write(root, "main.py", "print(1)")
    env = env_of(tmp_path, root)
    assert paths(env) == ["."]
    assert any(n.startswith(".: source code without a dependency manifest") for n in env.notes)


# ------------------------------------------------------------------ 7. excluded directories
@pytest.fixture
def cluttered(tmp_path) -> Path:
    root = tmp_path / "cluttered"
    for directory in ("node_modules/left-pad", ".venv/lib/pkg", "oddly_named_env/lib/pkg", "dist", "build", "vendor/lib",
                      "ignored_by_git", "my_output", "tests/fixtures/sample", "real"):
        write(root, f"{directory}/package.json", PKG)
        write(root, f"{directory}/index.js", "eval(location.hash)")
    write(root, "oddly_named_env/pyvenv.cfg", "home = /usr/bin\n")
    write(root, ".gitignore", "ignored_by_git/\n*.log\n")
    return root


def test_s07_excluded_directories_are_not_components(tmp_path, cluttered):
    env = env_of(tmp_path, cluttered, excludes=[*Settings().excludes, "my_output"])
    assert paths(env) == ["real", "tests/fixtures/sample"]
    reasons = skipped(env)
    assert reasons["node_modules"] == "dependency directory"
    assert reasons[".venv"] == "virtual environment"
    assert reasons["oddly_named_env"] == "virtual environment"
    assert reasons["dist"] == "generated build output"
    assert reasons["build"] == "generated build output"
    assert reasons["vendor"] == "vendor directory"
    assert reasons["ignored_by_git"] == "ignored by .gitignore"
    assert reasons["my_output"] == "excluded by configuration"
    assert "real" not in reasons and "tests" not in reasons
    # nothing from an excluded directory is listed anywhere in the component data
    listed = [f for c in env.components for f in (*c.manifests, *c.lockfiles, *c.infrastructure_files, *c.server_configs)]
    assert listed == ["real/package.json", "tests/fixtures/sample/package.json"]
    assert env.files_considered == 5  # .gitignore + two files in each of the two kept directories


def test_s07_test_fixture_role_is_not_planned_by_fallback(tmp_path, cluttered):
    env = env_of(tmp_path, cluttered)
    fixture = env.component("tests/fixtures/sample")
    assert fixture is not None and fixture.role == "test_fixture"
    assert env.component("real").role == "project"
    assert [c.path for c in env.projects] == ["real", "my_output"] or [c.path for c in env.projects] == ["my_output", "real"]
    targets = {target for _, target in planned(env)}
    assert targets == {"real", "my_output"}  # my_output is only excluded when the user configures it
    assert not any(n.startswith("tests/fixtures/sample") for n in env.notes)


@pytest.mark.parametrize("directory", ["fixtures/a", "pkg/__fixtures__/a", "testdata/a", "spec/test-data/a", "corpus"])
def test_s07_fixture_like_directories_get_fixture_role(tmp_path, directory):
    root = tmp_path / "proj"
    write(root, f"{directory}/requirements.txt", "flask==0.12\n")
    env = env_of(tmp_path, root)
    assert [(c.path, c.role) for c in env.components] == [(directory, "test_fixture")]
    assert planned(env) == set()


def test_s07_include_ignored_brings_gitignored_and_venv_back(tmp_path, cluttered):
    env = env_of(tmp_path, cluttered, include_ignored=True)
    assert "ignored_by_git" in paths(env) and "oddly_named_env/lib/pkg" in paths(env)
    assert "ignored_by_git" not in skipped(env) and "oddly_named_env" not in skipped(env)
    assert "node_modules" in skipped(env)  # still excluded by configuration


def test_s07_nested_excluded_directory_is_reported_with_its_path(tmp_path):
    root = tmp_path / "deep"
    write(root, "web/package.json", PKG)
    write(root, "web/node_modules/evil/package.json", PKG)
    env = env_of(tmp_path, root)
    assert paths(env) == ["web"]
    assert skipped(env) == {"web/node_modules": "dependency directory"}


# ------------------------------------------------------------------ 16. symlinks never widen the scope
def test_s16_symlinked_directory_is_not_a_component(tmp_path):
    outside = tmp_path / "outside"
    write(outside, "secret/requirements.txt", "flask==0.12\n")
    write(outside, "secret/app.py", "password = 'hunter2hunter2'\n")
    root = tmp_path / "proj"
    write(root, "app/requirements.txt", "flask==2.0.0\n")
    os.symlink(outside / "secret", root / "linked")
    os.symlink(outside / "secret" / "app.py", root / "app" / "linked.py")
    os.symlink(outside / "secret", root / "app" / "deps")
    env = env_of(tmp_path, root)
    assert paths(env) == ["app"]
    assert env.components[0].source_files == 0  # the symlinked file is not counted
    assert env.component("linked") is None and env.component("app/deps") is None
    assert skipped(env)["linked"] == "symbolic link (never followed)"
    assert skipped(env)["app/deps"] == "symbolic link (never followed)"
    assert env.files_considered == 1
    everything = env.model_dump_json()
    assert "secret" not in everything and "outside" not in everything.replace(str(tmp_path), "")


def test_s16_symlinked_root_is_resolved(tmp_path):
    real = tmp_path / "real"
    write(real, "requirements.txt", "flask==2.0.0\n")
    link = tmp_path / "link"
    os.symlink(real, link)
    env = env_of(tmp_path, link)
    assert env.root == str(real.resolve())
    assert paths(env) == ["."]


# ------------------------------------------------------------------ helpers
@pytest.mark.parametrize("raw,expected", [
    (".", "."), ("", "."), ("./", "."), ("backend", "backend"), ("./backend/", "backend"), ("backend\\api", "backend/api"),
    ("  backend  ", "backend"), ("/", "."), ("././x", "x"),
])
def test_normalize_rel(raw, expected):
    assert normalize_rel(raw) == expected


def test_component_lookup_is_exact(tmp_path):
    env = env_of(tmp_path, copy_fixture(tmp_path))
    assert env.component("backend").path == "backend"
    assert env.component("./backend/").path == "backend"
    for missing in ("Backend", "backend/app.py", "back", "backend/..", "infra/k8s", ".", ""):
        assert env.component(missing) is None, missing


def test_previous_scans_and_working_directory_are_recorded(tmp_path):
    root = tmp_path / "p"
    write(root, "requirements.txt", "flask==2.0.0\n")
    env = discover_environment(root, make_settings(tmp_path), cwd=tmp_path, previous_scans=[{"run": 3, "command": "all", "findings": 9}])
    assert env.working_directory == str(tmp_path.resolve())
    assert env.previous_scans == [{"run": 3, "command": "all", "findings": 9}]
    assert env.is_git_repository is False and env.has_vulnix_config is False
    (root / ".git").mkdir()
    write(root, "vulnix.yaml", "profile: standard\n")
    env = discover_environment(root, make_settings(tmp_path))
    assert env.is_git_repository is True and env.has_vulnix_config is True
