"""Vulnix must own its detection logic: no prohibited scanner may be imported, executed or depended on."""

from __future__ import annotations

import ast
import functools
import operator
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "vulnix"
PROHIBITED = [
    "trivy", "zaproxy", "zap-cli", "zap.sh", "nuclei", "semgrep", "grype", "gitleaks", "nikto", "lynis",
    "searchsploit", "bandit", "pip-audit", "pip_audit", "safety", "snyk", "trufflehog", "detect-secrets",
    "detect_secrets", "sslyze", "testssl", "nmap", "wapiti", "sqlmap", "osv-scanner", "checkov", "tfsec",
    "hadolint", "kube-bench", "kubesec", "retire", "dependency-check",
]
# Only these modules may spawn processes, and only for the stated purpose: the read-only SSH transport of
# the host audit, and `vulnix update`, which runs git and the installer that owns the environment.
SUBPROCESS_ALLOWED = {"scanners/host/runner.py", "cli/update.py"}


def _python_files() -> list[Path]:
    return sorted(SRC.rglob("*.py"))


def test_no_prohibited_dependency_declared():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    declared = " ".join(project["project"]["dependencies"] + functools.reduce(operator.iadd, project.get("dependency-groups", {}).values(), [])).lower()
    for name in PROHIBITED:
        assert not re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", declared), f"prohibited dependency: {name}"
    lock = (ROOT / "uv.lock").read_text().lower()
    for name in PROHIBITED:
        assert f'name = "{name}"' not in lock, f"prohibited package locked: {name}"


def test_no_prohibited_import_or_process_spawn():
    offenders: list[str] = []
    for path in _python_files():
        rel = path.relative_to(SRC).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0].lower()
                if top in {p.replace("-", "_") for p in PROHIBITED}:
                    offenders.append(f"{rel}: imports {name}")
                if top in ("subprocess", "pty", "pexpect") and rel not in SUBPROCESS_ALLOWED:
                    offenders.append(f"{rel}: imports {name} (process spawning is restricted)")
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                dotted = f"{node.value.id}.{node.attr}"
                if dotted in ("os.system", "os.popen", "os.execv", "os.execvp", "os.spawnv", "asyncio.create_subprocess_shell"):
                    offenders.append(f"{rel}: uses {dotted}")
                if dotted == "asyncio.create_subprocess_exec" and rel not in SUBPROCESS_ALLOWED:
                    offenders.append(f"{rel}: uses {dotted}")
    assert offenders == []


def test_no_prohibited_tool_named_as_a_command():
    """String literals that look like an argv[0] of a scanner (e.g. ["trivy", "fs", ...])."""
    offenders: list[str] = []
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
                first = node.elts[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value.lower() in PROHIBITED:
                    offenders.append(f"{path.relative_to(SRC)}:{node.lineno}: argv starts with {first.value!r}")
    assert offenders == []


def test_shell_is_never_used():
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "shell":
                assert isinstance(node.value, ast.Constant) and node.value.value is False, f"{path}: shell= must not be enabled"
