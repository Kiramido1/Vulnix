"""Discovery engine: framework/infra detection, monorepo roots, robustness. Version rules are in
test_discovery_versions.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnix.core.scanner import get_scanner
from vulnix.discovery.engine import DiscoveryScanner, classify_roots, discover
from vulnix.models import Technology


def run(files: dict[str, str]) -> tuple[dict[tuple[str, str], Technology], list[str]]:
    notes: list[str] = []
    techs = discover(dict(files), lambda _p: None, notes)
    return {(t.name, t.root or "."): t for t in techs}, notes


def pkg(**deps: str) -> str:
    return json.dumps({"name": "app", "dependencies": deps})


def write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


MONOREPO = {
    "frontend/package.json": json.dumps(
        {"name": "web", "description": "ui", "dependencies": {"next": "^14.1.0", "react": "^18.2.0"},
         "engines": {"node": ">=18"}}
    ),
    "frontend/package-lock.json": json.dumps(
        {"lockfileVersion": 3, "packages": {"node_modules/next": {"version": "14.1.3"},
                                            "node_modules/react": {"version": "18.2.0"}}}
    ),
    "frontend/next.config.mjs": "export default {}\n",
    "frontend/app/page.tsx": "import React from 'react'\nexport default function Page() { return null }\n",
    "frontend/node_modules/vue/package.json": pkg(vue="3.4.0"),
    "backend/requirements.txt": "fastapi==0.110.0\nDjango>=4.0\nuvicorn[standard]~=0.27\n",
    "backend/app/main.py": "from fastapi import FastAPI\napp = FastAPI()\n",
    "infra/Dockerfile": "FROM python:3.12-slim\nCOPY . /app\n",
    "infra/docker-compose.yml": "services:\n  api:\n    build: .\n",
    "infra/k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n",
    "infra/main.tf": 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n',
    "infra/nginx.conf": "http {\n  server {\n    listen 80;\n  }\n}\n",
}


async def test_monorepo_scanner_on_disk(tmp_path: Path, source_ctx) -> None:
    write_tree(tmp_path, MONOREPO)
    ctx = source_ctx(tmp_path)
    scanner = get_scanner("discovery")
    assert isinstance(scanner, DiscoveryScanner)
    assert (scanner.name, scanner.kind.value, scanner.stage) == ("discovery", "source", 0)
    assert await scanner.run(ctx) == []
    techs = {(t.name, t.root): t for t in ctx.inventory.technologies}

    nxt = techs[("Next.js", "frontend")]
    assert (nxt.category, nxt.version, nxt.version_source, nxt.confidence.value) == (
        "frontend", "14.1.3", "package-lock.json", "HIGH")
    assert {e.source for e in nxt.evidence} == {"manifest", "lockfile", "config", "code"}
    react = techs[("React", "frontend")]
    assert (react.version, react.version_source, react.confidence.value) == ("18.2.0", "package-lock.json", "HIGH")
    node = techs[("Node.js", "frontend")]
    assert node.version is None
    assert any("engines.node declared constraint >=18" in e.detail for e in node.evidence)
    assert ("Vue", "frontend") not in techs  # node_modules is excluded by the scan context
    assert not any(t.root and "node_modules" in t.root for t in ctx.inventory.technologies)

    fastapi = techs[("FastAPI", "backend")]
    assert (fastapi.category, fastapi.version, fastapi.version_source, fastapi.confidence.value) == (
        "backend", "0.110.0", "requirements.txt", "HIGH")
    assert any(e.source == "code" and e.file == "backend/app/main.py" for e in fastapi.evidence)
    django = techs[("Django", "backend")]
    assert (django.version, django.version_source, django.confidence.value) == (None, None, "HIGH")
    assert any("declared constraint >=4.0" in e.detail for e in django.evidence)
    assert techs[("Python", "backend")].category == "language"

    for name, category in [("Docker", "infrastructure"), ("Docker Compose", "infrastructure"),
                           ("Kubernetes", "infrastructure"), ("Terraform", "infrastructure"), ("NGINX", "server")]:
        tech = techs[(name, "infra")]
        assert (tech.category, tech.version, tech.confidence.value) == (category, None, "HIGH"), name
    docker = techs[("Docker", "infra")]
    assert docker.evidence[0].file == "infra/Dockerfile"
    assert "python:3.12-slim" in docker.evidence[0].detail
    assert ("Python", "infra") not in techs  # a base image is not evidence of a project language

    assert classify_roots(ctx.inventory.technologies) == {
        "frontend": "frontend", "backend": "backend", "infra": "infrastructure"}
    assert ctx.inventory.notes == []


def test_classify_roots_fullstack_and_language_only() -> None:
    techs, _ = run({"package.json": pkg(react="18.2.0", express="4.18.2"), "lib/util.py": "x = 1\n"})
    assert classify_roots(techs.values()) == {".": "fullstack"}
    only_lang, _ = run({"tool/x.py": "x = 1\n"})
    assert classify_roots(only_lang.values()) == {}


# -- frontend -------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("files", "name", "category"),
    [
        ({"package.json": pkg(react="^18.0.0")}, "React", "frontend"),
        ({"package.json": pkg(next="^14.0.0")}, "Next.js", "frontend"),
        ({"next.config.js": "module.exports = {}\n"}, "Next.js", "frontend"),
        ({"package.json": pkg(vue="^3.4.0")}, "Vue", "frontend"),
        ({"package.json": pkg(nuxt="^3.10.0")}, "Nuxt", "frontend"),
        ({"nuxt.config.ts": "export default {}\n"}, "Nuxt", "frontend"),
        ({"package.json": pkg(**{"@angular/core": "^17.0.0"})}, "Angular", "frontend"),
        ({"angular.json": "{}"}, "Angular", "frontend"),
        ({"package.json": pkg(svelte="^4.2.0")}, "Svelte", "frontend"),
        ({"svelte.config.js": "export default {}\n"}, "Svelte", "frontend"),
        ({"package.json": pkg(**{"@sveltejs/kit": "^2.0.0"})}, "SvelteKit", "frontend"),
        ({"package.json": pkg(vite="^5.0.0")}, "Vite", "frontend"),
        ({"vite.config.ts": "export default {}\n"}, "Vite", "frontend"),
        ({"package.json": pkg(typescript="^5.3.0")}, "TypeScript", "language"),
        ({"tsconfig.json": "{}"}, "TypeScript", "language"),
        ({"package.json": pkg()}, "Node.js", "language"),
        ({"package.json": pkg()}, "JavaScript", "language"),
        ({"package.json": pkg(express="^4.18.0")}, "Express", "backend"),
        ({"package.json": pkg(**{"@nestjs/core": "^10.0.0"})}, "NestJS", "backend"),
        ({"nest-cli.json": "{}"}, "NestJS", "backend"),
    ],
)
def test_node_ecosystem_high_confidence(files: dict[str, str], name: str, category: str) -> None:
    techs, notes = run(files)
    tech = techs[(name, ".")]
    assert (tech.category, tech.confidence.value, tech.version) == (category, "HIGH", None)
    assert tech.evidence[0].source in ("manifest", "config")
    assert tech.evidence[0].file == next(iter(files))
    assert notes == []


def test_component_files_and_extension_counts() -> None:
    techs, _ = run({"src/App.vue": "<template/>", "src/B.vue": "<template/>", "ui/C.svelte": "<p/>",
                    "src/a.ts": "export {}\n", "src/b.tsx": "export {}\n", "src/c.js": "\n", "types/x.d.ts": ""})
    assert (techs[("Vue", ".")].confidence.value, techs[("Vue", ".")].evidence[0].detail) == ("MEDIUM", "2 .vue files")
    assert techs[("Svelte", ".")].evidence[0].detail == "1 .svelte file"
    assert sorted(e.detail for e in techs[("TypeScript", ".")].evidence) == ["1 .ts file", "1 .tsx file"]
    assert techs[("JavaScript", ".")].confidence.value == "MEDIUM"


def test_next_directory_convention_needs_next() -> None:
    with_next, _ = run({"package.json": pkg(next="^14.0.0"), "pages/index.js": "export default () => null\n"})
    assert "directory convention pages/" in [e.detail for e in with_next[("Next.js", ".")].evidence]
    without, _ = run({"app/models.py": "x = 1\n", "pages/readme.txt": "hi"})
    assert ("Next.js", ".") not in without


def test_description_mentioning_react_is_not_a_dependency() -> None:
    manifest = json.dumps({"name": "docs", "description": "a react and express and next tutorial",
                           "keywords": ["react", "vue"], "scripts": {"react": "echo"}})
    techs, _ = run({"package.json": manifest})
    assert sorted(name for name, _ in techs) == ["JavaScript", "Node.js"]


# -- backend --------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("files", "name", "evidence_file"),
    [
        ({"requirements.txt": "fastapi>=0.100\n"}, "FastAPI", "requirements.txt"),
        ({"pyproject.toml": '[project]\nname = "a"\ndependencies = ["fastapi[all]>=0.100"]\n'}, "FastAPI",
         "pyproject.toml"),
        ({"pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.12"\ndjango = "^5.0"\n'}, "Django",
         "pyproject.toml"),
        ({"manage.py": "import os\nfrom django.core.management import execute_from_command_line\n"}, "Django",
         "manage.py"),
        ({"settings.py": "INSTALLED_APPS = [\n  'django.contrib.admin',\n]\n"}, "Django", "settings.py"),
        ({"Pipfile": '[packages]\nflask = "*"\n'}, "Flask", "Pipfile"),
        ({"setup.py": "from setuptools import setup\nsetup(install_requires=['Flask>=2.0'])\n"}, "Flask",
         "setup.py"),
        ({"composer.json": json.dumps({"require": {"php": "^8.2", "laravel/framework": "^11.0"}})}, "Laravel",
         "composer.json"),
        ({"composer.json": json.dumps({"require": {"symfony/framework-bundle": "^7.0"}})}, "Symfony",
         "composer.json"),
        ({"composer.json": json.dumps({"require": {"symfony/console": "^7.0"}}), "bin/console": "#!/usr/bin/env php\n"},
         "Symfony", "composer.json"),
        ({"symfony.lock": "{}"}, "Symfony", "symfony.lock"),
        ({"pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
                     "<artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"},
         "Spring Boot", "pom.xml"),
        ({"build.gradle": "plugins {\n  id 'org.springframework.boot'\n}\n"}, "Spring Boot", "build.gradle"),
        ({"Api.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0'
                        "</TargetFramework></PropertyGroup></Project>"}, "ASP.NET Core", "Api.csproj"),
        ({"Api.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference '
                        'Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="8.0.1" /></ItemGroup></Project>'},
         "ASP.NET Core", "Api.csproj"),
        ({"Gemfile": "source 'https://rubygems.org'\ngem 'rails', '~> 7.1'\n"}, "Rails", "Gemfile"),
    ],
)
def test_backend_frameworks_high_without_version(files: dict[str, str], name: str, evidence_file: str) -> None:
    techs, notes = run(files)
    tech = techs[(name, ".")]
    assert (tech.category, tech.confidence.value, tech.version, tech.version_source) == ("backend", "HIGH", None, None)
    assert evidence_file in [e.file for e in tech.evidence]
    assert notes == []


def test_backend_safe_lookalikes_do_not_fire() -> None:
    techs, _ = run({
        "requirements.txt": "# fastapi is great\nflask-cors==4.0.0\ndjango-environ>=0.11\n",
        "manage.py": "print('manage things')\n",
        "conf/settings.py": "DEBUG = True\n",
        "composer.json": json.dumps({"require": {"symfony/console": "^7.0", "laravel/tinker": "^2.0"}}),
        "pom.xml": "<project><dependencies><dependency><artifactId>spring-core</artifactId></dependency>"
                   "</dependencies></project>",
        "Lib.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" '
                      'Version="13.0.3" /></ItemGroup></Project>',
        "Gemfile": "gem 'rails-html-sanitizer'\ngem 'sinatra'\n",
        "go.mod": "module example.com/app\n\ngo 1.22\n\nrequire github.com/stretchr/testify v1.9.0\n",
    })
    assert sorted(name for name, _ in techs) == ["C#", "Go", "Java", "PHP", "Python", "Ruby"]


def test_laravel_artisan_alone_is_low() -> None:
    techs, _ = run({"artisan": "#!/usr/bin/env php\n"})
    assert (techs[("Laravel", ".")].confidence.value, techs[("Laravel", ".")].version) == ("LOW", None)


def test_languages_from_manifests() -> None:
    techs, _ = run({
        "py/requirements.txt": "requests\n", "php/composer.json": '{"require": {"php": "^8.2"}}',
        "java/pom.xml": "<project/>", "cs/App.csproj": '<Project Sdk="Microsoft.NET.Sdk"/>',
        "go/go.mod": "module example.com/svc\n\ngo 1.21\n", "rb/Gemfile": "gem 'rake'\n",
        "rs/Cargo.toml": '[package]\nname = "x"\n',
    })
    expected = {("Python", "py"), ("PHP", "php"), ("Java", "java"), ("C#", "cs"), ("Go", "go"), ("Ruby", "rb"),
                ("Rust", "rs")}
    assert set(techs) == expected
    assert all(t.category == "language" and t.confidence.value == "HIGH" and t.version is None for t in techs.values())
    assert any("declared constraint ^8.2" in e.detail for e in techs[("PHP", "php")].evidence)
    go = techs[("Go", "go")]
    assert "module example.com/svc" in go.evidence[0].detail
    assert "go directive 1.21 is a language version constraint" in go.evidence[0].detail


# -- code signatures ------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("path", "content", "name"),
    [
        ("src/App.jsx", "import React, { useState } from 'react'\n", "React"),
        ("src/app.py", "import os\nfrom fastapi import FastAPI\n", "FastAPI"),
        ("src/app.py", "app = FastAPI(title='x')\n", "FastAPI"),
        ("src/views.py", "from django.http import HttpResponse\n", "Django"),
        ("src/app.py", "from flask import Flask\n", "Flask"),
        ("server.js", "const express = require('express')\n", "Express"),
        ("src/main.ts", "import { NestFactory } from '@nestjs/core'\n", "NestJS"),
        ("src/App.java", "@SpringBootApplication\npublic class App {}\n", "Spring Boot"),
        ("Program.cs", "var builder = WebApplication.CreateBuilder(args);\n", "ASP.NET Core"),
        ("main.go", 'import (\n\t"github.com/gin-gonic/gin"\n)\n', "Gin"),
        ("main.go", 'import "github.com/labstack/echo/v4"\n', "Echo"),
        ("app/Http/Kernel.php", "<?php\nuse Illuminate\\Foundation\\Http\\Kernel;\n", "Laravel"),
    ],
)
def test_code_signature_only_is_medium_without_version(path: str, content: str, name: str) -> None:
    techs, _ = run({path: content})
    tech = techs[(name, ".")]
    assert (tech.confidence.value, tech.version, tech.version_source) == ("MEDIUM", None, None)
    assert [(e.source, e.file) for e in tech.evidence] == [("code", path)]


def test_code_lookalikes_do_not_fire() -> None:
    techs, _ = run({
        "a.js": "import x from 'react-dom-utils'\nconst e = require('express-session')\n// reactive\n",
        "b.py": "import flask_cors\nfrom fastapi_utils import x\nname = 'django'\nimport djangorestframework\n",
        "C.java": "// SpringBootApp\nclass C {}\n",
        "d.go": 'import "github.com/gin-contrib/cors"\n',
    })
    assert sorted(name for name, _ in techs) == ["Go", "Java", "JavaScript", "Python"]


def test_code_sampling_is_bounded() -> None:
    files = {f"src/m{i:04d}.py": "x = 1\n" for i in range(400)}
    files["src/zzz_last.py"] = "from flask import Flask\n"
    reads: list[str] = []

    def read(path: str) -> str:
        reads.append(path)
        return "x = 1\n"

    notes: list[str] = []
    techs = discover(dict.fromkeys(files), read, notes)
    assert len(reads) == 400 and "src/zzz_last.py" not in reads
    assert [t.name for t in techs] == ["Python"]
    assert notes == ["discovery: code signatures sampled from 400 of 401 source files"]


def test_signals_merge_and_raise_confidence() -> None:
    techs, _ = run({"api/requirements.txt": "flask>=2\n", "api/app.py": "from flask import Flask\n"})
    flask = techs[("Flask", "api")]
    assert flask.confidence.value == "HIGH"
    assert [e.source for e in flask.evidence] == ["manifest", "code"]
    assert len([k for k in techs if k[0] == "Flask"]) == 1


# -- infrastructure -------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("path", "content", "name", "category", "confidence"),
    [
        ("nginx.conf", "events {}\nhttp {\n  server {\n    listen 80;\n  }\n}\n", "NGINX", "server", "HIGH"),
        ("nginx.conf", "# empty\n", "NGINX", "server", "LOW"),
        ("app.conf", "server {\n  listen 443 ssl;\n  server_name x.test;\n}\n", "NGINX", "server", "HIGH"),
        ("httpd.conf", 'ServerRoot "/etc/httpd"\nListen 80\n', "Apache HTTP Server", "server", "HIGH"),
        ("apache2.conf", "<VirtualHost *:80>\n</VirtualHost>\n", "Apache HTTP Server", "server", "HIGH"),
        (".htaccess", "RewriteEngine On\n", "Apache HTTP Server", "server", "HIGH"),
        ("Dockerfile", "FROM node:20-alpine\n", "Docker", "infrastructure", "HIGH"),
        ("Dockerfile.prod", "FROM nginx:1.25\n", "Docker", "infrastructure", "HIGH"),
        (".dockerignore", "node_modules\n", "Docker", "infrastructure", "LOW"),
        ("docker-compose.yml", "services:\n  db:\n    image: postgres:16\n", "Docker Compose", "infrastructure",
         "HIGH"),
        ("compose.yaml", "services: {}\n", "Docker Compose", "infrastructure", "HIGH"),
        ("deploy.yaml", "apiVersion: v1\nkind: Service\n---\napiVersion: apps/v1\nkind: Deployment\n", "Kubernetes",
         "infrastructure", "HIGH"),
        ("Chart.yaml", "apiVersion: v2\nname: app\nversion: 0.1.0\n", "Helm", "infrastructure", "HIGH"),
        ("main.tf", 'provider "aws" {\n  region = "eu-west-1"\n}\n', "Terraform", "infrastructure", "HIGH"),
        ("app.service", "[Unit]\nDescription=app\n[Service]\nExecStart=/usr/bin/app\n", "systemd unit",
         "infrastructure", "HIGH"),
        ("Procfile", "web: gunicorn app:app\n", "Procfile", "infrastructure", "HIGH"),
        ("deploy.sh", "#!/bin/sh\nrsync -a . host:/srv\n", "Deploy script", "infrastructure", "LOW"),
        (".github/workflows/ci.yml", "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n", "GitHub Actions",
         "infrastructure", "HIGH"),
        (".gitlab-ci.yml", "stages: [test]\n", "GitLab CI", "infrastructure", "HIGH"),
        ("site.yml", "- hosts: web\n  become: true\n  tasks:\n    - name: x\n      ping:\n", "Ansible",
         "infrastructure", "HIGH"),
        ("Vagrantfile", 'Vagrant.configure("2") do |config|\nend\n', "Vagrant", "infrastructure", "HIGH"),
    ],
)
def test_infrastructure(path: str, content: str, name: str, category: str, confidence: str) -> None:
    techs, notes = run({path: content})
    assert list(techs) == [(name, ".")]
    tech = techs[(name, ".")]
    assert (tech.category, tech.confidence.value, tech.version) == (category, confidence, None)
    assert [(e.source, e.file) for e in tech.evidence] == [("config", path)]
    assert notes == []


def test_docker_base_image_tag_is_not_a_framework_version() -> None:
    techs, _ = run({"Dockerfile": "FROM node:20.11.0 AS build\nFROM nginx:1.25.3\n"})
    assert list(techs) == [("Docker", ".")]
    docker = techs[("Docker", ".")]
    assert docker.version is None
    assert docker.evidence[0].detail == "Dockerfile with base image node:20.11.0, nginx:1.25.3 (image tag only)"


@pytest.mark.parametrize(
    ("path", "content"),
    [
        (".github/workflows/deploy.yml", "name: deploy\non: push\njobs:\n  d:\n    steps:\n      - run: kubectl apply\n"),
        ("openapi.yaml", "openapi: 3.0.3\ninfo:\n  title: API\n  version: 1.0.0\npaths: {}\n"),
        ("values.yaml", "kind: thing\nreplicas: 2\n"),
        ("config.yaml", "apiVersion: v1\nname: not-a-manifest\n"),
        ("nested.yaml", "spec:\n  apiVersion: v1\n  kind: Pod\n"),
        ("chart/templates/deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n"),
    ],
)
def test_yaml_that_is_not_kubernetes(path: str, content: str) -> None:
    techs, notes = run({path: content})
    assert not any(name == "Kubernetes" for name, _ in techs)
    assert [n for n in notes if "no recognizable technology" not in n] == []


def test_infra_lookalikes_do_not_fire() -> None:
    techs, notes = run({
        "app.conf": "[server]\nport = 80\n",
        "notes.service.txt": "[Unit]\n",
        "tasks.yml": "- name: just a list\n  value: 1\n",
        "Dockerfile.md": "docs\n",
    })
    assert [name for name, _ in techs] == ["Docker"]  # Dockerfile.* by name only
    assert techs[("Docker", ".")].confidence.value == "LOW"
    assert notes == []


# -- robustness -----------------------------------------------------------------------------------
def test_malformed_inputs_do_not_crash_and_leave_notes() -> None:
    techs, notes = run({
        "web/package.json": '{"dependencies": {"react": ',
        "arr/package.json": "[1, 2]",
        "k8s/bad.yaml": "apiVersion: v1\nkind: Pod\nmetadata: [unclosed\n",
        "java/pom.xml": '<?xml version="1.0"?><!DOCTYPE project [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
                        "<project><parent><artifactId>spring-boot-starter-parent</artifactId>"
                        "<version>3.2.1</version></parent></project>",
        "java2/pom.xml": "<project><parent>",
        "py/pyproject.toml": "[project\nname=",
        "php/composer.json": "not json",
    })
    assert techs == {}
    assert notes == [
        "discovery: arr/package.json is not a valid package.json; skipped",
        "discovery: web/package.json is not a valid package.json; skipped",
        "discovery: py/pyproject.toml could not be parsed; skipped",
        "discovery: php/composer.json is not a valid composer.json; skipped",
        "discovery: java/pom.xml contains a DOCTYPE/ENTITY declaration; not parsed",
        "discovery: java2/pom.xml is not well-formed XML; skipped",
        "discovery: k8s/bad.yaml is not valid YAML; skipped",
        "discovery: no recognizable technology was found in the scanned tree",
    ]


def test_malformed_lockfile_keeps_detection_without_version() -> None:
    techs, _ = run({"package.json": pkg(react="^18.2.0"), "package-lock.json": "{ broken"})
    react = techs[("React", ".")]
    assert (react.version, react.confidence.value) == (None, "HIGH")


async def test_empty_directory_gives_note(tmp_path: Path, source_ctx) -> None:
    ctx = source_ctx(tmp_path)
    assert await DiscoveryScanner().run(ctx) == []
    assert ctx.inventory.technologies == []
    assert ctx.inventory.notes == ["discovery: no recognizable technology was found in the scanned tree"]


async def test_unreadable_binary_manifest_on_disk(tmp_path: Path, source_ctx) -> None:
    (tmp_path / "package.json").write_bytes(b"\x00\x01\x02binary")
    ctx = source_ctx(tmp_path)
    assert await DiscoveryScanner().run(ctx) == []
    assert ctx.inventory.technologies == []
    assert "discovery: package.json could not be read; skipped" in ctx.inventory.notes


def test_pure_discover_ignores_node_modules_and_reads_lazily() -> None:
    contents = {"package.json": pkg(vue="3.4.21"), "node_modules/react/package.json": pkg(react="18.2.0")}
    asked: list[str] = []

    def read(path: str) -> str | None:
        asked.append(path)
        return contents[path]

    techs = discover(dict.fromkeys(contents), read)
    assert sorted(t.name for t in techs) == ["JavaScript", "Node.js", "Vue"]
    assert asked == ["package.json"]
