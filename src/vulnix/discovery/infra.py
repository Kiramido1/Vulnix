"""Infrastructure and deployment detection: web servers, containers, orchestration, IaC, CI and deploy files.

Reports NGINX, Apache HTTP Server, Docker, Docker Compose, Kubernetes, Helm, Terraform, systemd unit, Procfile,
Deploy script, GitHub Actions, GitLab CI, Ansible and Vagrant. A recognised filename alone is LOW
confidence; content that parses/looks like the format raises it to HIGH. Docker base image tags are
recorded as evidence of the image only. Limits: Helm templates (Go-templated YAML) are not parsed;
at most MAX_YAML YAML files are inspected, and only their first 64 KB.
"""

from __future__ import annotations

import re
from collections.abc import Callable

import yaml

from vulnix.discovery.collector import READ_CAP, Collector, Tree, basename, parent
from vulnix.models import Confidence

MAX_YAML = 400
HIGH, LOW = Confidence.HIGH, Confidence.LOW
_NGINX = re.compile(r"^\s*(server|http|events|upstream\s+\S+)\s*\{", re.MULTILINE)
_NGINX_SERVER = re.compile(r"^\s*server\s*\{", re.MULTILINE)
_APACHE = re.compile(r"^\s*(<VirtualHost\b|<Directory\b|<IfModule\b|ServerRoot\b|LoadModule\b|DocumentRoot\b|Listen\s)",
                     re.MULTILINE | re.IGNORECASE)
_HTACCESS = re.compile(
    r"^\s*(Rewrite(Engine|Rule|Cond)|Options|Require|Deny|Allow|Order|Auth\w+|Header|ErrorDocument|DirectoryIndex"
    r"|<IfModule|<Files|AddType|Redirect\w*)\b", re.MULTILINE | re.IGNORECASE)
_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.MULTILINE | re.IGNORECASE)
_TF_BLOCK = re.compile(r'^\s*(resource|provider|module|variable|output|data|terraform|locals)\b[^\n{]*\{', re.MULTILINE)
_K8S_HINT = (re.compile(r"^apiVersion\s*:", re.MULTILINE), re.compile(r"^kind\s*:", re.MULTILINE))
_ANSIBLE_HINT = re.compile(r"^-\s+(name|hosts)\s*:", re.MULTILINE)
_COMPOSE_NAME = re.compile(r"^(docker-)?compose([.-][\w.-]+)?\.ya?ml$")
_DEPLOY_NAME = re.compile(r"^deploy[\w.-]*\.(sh|bash)$|^deploy$")

RootOf = Callable[[str], str]


def detect(tree: Tree, col: Collector, root_of: RootOf) -> None:
    yaml_seen = 0
    for path in tree.paths:
        name = basename(path)
        low = name.lower()
        root = root_of(path)

        def add(tech: str, detail: str, confidence: Confidence, category: str = "infrastructure",
                *, _root: str = root, _path: str = path) -> None:
            col.add(tech, category, _root, source="config", detail=detail, file=_path, confidence=confidence)

        def graded(tech: str, pattern: re.Pattern[str], what: str, category: str = "infrastructure",
                   *, _path: str = path, _name: str = name, _add: Callable[..., None] = add) -> None:
            if pattern.search(tree.head(_path) or ""):
                _add(tech, f"{_name} contains {what}", HIGH, category)
            else:
                _add(tech, f"{_name} present (filename hint)", LOW, category)

        if low == "nginx.conf":
            graded("NGINX", _NGINX, "nginx blocks", "server")
        elif low in ("httpd.conf", "apache2.conf"):
            graded("Apache HTTP Server", _APACHE, "Apache directives", "server")
        elif low == ".htaccess":
            graded("Apache HTTP Server", _HTACCESS, "Apache directives", "server")
        elif low.endswith(".conf"):
            text = tree.head(path) or ""
            if _NGINX_SERVER.search(text) and re.search(r"^\s*(listen|server_name|location)\b", text, re.MULTILINE):
                add("NGINX", f"{name} contains a 'server {{' block", HIGH, "server")
            elif re.search(r"^\s*<VirtualHost\b", text, re.MULTILINE | re.IGNORECASE):
                add("Apache HTTP Server", f"{name} contains a <VirtualHost> block", HIGH, "server")
        elif low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
            images = _FROM.findall(tree.head(path) or "")
            if images:
                add("Docker", f"{name} with base image {', '.join(dict.fromkeys(images))} (image tag only)", HIGH)
            else:
                add("Docker", f"{name} present (filename hint)", LOW)
        elif low == ".dockerignore":
            add("Docker", ".dockerignore present (filename hint)", LOW)
        elif low.endswith(".tf"):
            graded("Terraform", _TF_BLOCK, "Terraform blocks")
        elif low.endswith(".service"):
            graded("systemd unit", re.compile(r"^\s*\[(Unit|Service|Install)\]", re.MULTILINE), "unit sections")
        elif name == "Procfile":
            graded("Procfile", re.compile(r"^[A-Za-z0-9_-]+:\s*\S", re.MULTILINE), "process type declarations")
        elif name == "Vagrantfile":
            graded("Vagrant", re.compile(r"Vagrant\.configure"), "Vagrant.configure")
        elif low == "ansible.cfg":
            add("Ansible", "ansible.cfg present", HIGH)
        elif _DEPLOY_NAME.match(low):
            add("Deploy script", f"{name} present (filename hint)", LOW)
        elif low.endswith((".yml", ".yaml")):
            if yaml_seen >= MAX_YAML:
                col.note(f"discovery: more than {MAX_YAML} YAML files; the rest were not inspected")
                continue
            yaml_seen += 1
            _yaml_file(tree, col, path, low, root, add)


def _yaml_file(tree: Tree, col: Collector, path: str, low: str, root: str, add: Callable[..., None]) -> None:
    directory = parent(path)
    if directory.endswith(".github/workflows"):
        col.add("GitHub Actions", "infrastructure", parent(parent(directory)), source="config",
                detail=f"workflow {basename(path)}", file=path, confidence=HIGH)
        return
    if low == ".gitlab-ci.yml":
        add("GitLab CI", ".gitlab-ci.yml present", HIGH)
        return
    if low == "chart.yaml":
        add("Helm", "Chart.yaml present", HIGH)
        return
    text = tree.head(path) or ""
    if _COMPOSE_NAME.match(low):
        if re.search(r"^services\s*:", text, re.MULTILINE):
            add("Docker Compose", f"{basename(path)} defines services", HIGH)
        else:
            add("Docker Compose", f"{basename(path)} present (filename hint)", LOW)
        return
    k8s_hint = all(p.search(text) for p in _K8S_HINT)
    ansible_hint = bool(_ANSIBLE_HINT.search(text)) and "hosts:" in text
    if not (k8s_hint or ansible_hint) or "{{-" in text or "/templates/" in f"/{path}":
        return
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except (yaml.YAMLError, ValueError, RecursionError):
        if len(text) < READ_CAP:
            col.note(f"discovery: {path} is not valid YAML; skipped")
        return
    kinds = [str(d["kind"]) for d in docs
             if isinstance(d, dict) and isinstance(d.get("apiVersion"), str) and isinstance(d.get("kind"), str)]
    if kinds:
        add("Kubernetes", f"manifest kind {', '.join(dict.fromkeys(kinds))}", HIGH)
        return
    for doc in docs:
        plays = doc if isinstance(doc, list) else []
        if any(isinstance(p, dict) and "hosts" in p and ({"tasks", "roles"} & p.keys()) for p in plays):
            add("Ansible", f"playbook {basename(path)} (plays with hosts and tasks/roles)", HIGH)
            return
