"""Terraform rules (INFRA-TF-*): entry points, shared helpers and provider-independent checks.

``analyze_terraform`` works on blocks from ``hcl.parse_hcl`` (or ``blocks_from_json`` for *.tf.json).
``analyze_tfvars`` / ``analyze_tfstate`` report committed variable/state files holding secret-like values.

Limits: nothing is evaluated. Values given by variables, locals, modules or ``dynamic`` blocks are unknown
and are not judged; only literals written in the file are. Findings describe the configuration, not the
deployed cloud state.
"""

from __future__ import annotations

import json
import re
from typing import Any

from vulnix.models import Confidence, Finding, FindingStatus, Severity
from vulnix.scanners.infrastructure.common import (
    ADMIN_PORTS,
    SENSITIVE_PORTS,
    is_literal_secret,
    make_finding,
    secret_snippet,
    sensitive_in,
)
from vulnix.scanners.infrastructure.hcl import Block, parse_hcl

_SECRET_ATTR = re.compile(
    r"(?i)(^|_)(password|passwd|secret|token|access_key|secret_key|api_key|private_key|client_secret|"
    r"secret_string|auth_token|master_password|shared_key|connection_string)$"
)
_REF_SENSITIVE = "https://developer.hashicorp.com/terraform/language/manage-sensitive-data"
_REF_STATE = "https://developer.hashicorp.com/terraform/language/state/sensitive-data"
_LOOPBACK = re.compile(r"(?i)^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)")


class TF:
    """Collects findings for one Terraform file."""

    def __init__(self, text: str, rel: str) -> None:
        self.text, self.rel = text, rel
        self.findings: list[Finding] = []

    def add(self, rule: str, title: str, severity: Severity, line: int, description: str, remediation: str, *,
            impact: str, cwe: tuple[str, ...] = (), refs: tuple[str, ...] = (), potential: bool = False,
            snippet: str | None = None) -> None:
        self.findings.append(make_finding(
            f"INFRA-TF-{rule}", title, severity, self.rel, line, self.text, description=description,
            impact=impact, remediation=remediation, cwe=cwe, refs=refs, snippet=snippet,
            redacted=snippet is not None,
            status=FindingStatus.POTENTIAL if potential else FindingStatus.CONFIRMED,
            confidence=Confidence.MEDIUM if potential else Confidence.HIGH,
        ))


def children(block: Block, name: str) -> list[Block]:
    """Nested blocks called ``name``, including the attribute form ``name = [{...}]`` / ``name = {...}``."""
    found = [b for b in block.blocks if b.type == name]
    value = block.attrs.get(name)
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, dict):
            line = block.attr_lines.get(name, block.line)
            found.append(Block(name, [], dict(item), [], line, dict.fromkeys(item, line)))
    return found


def strings(value: object) -> list[str]:
    """Literal strings of a string-or-list attribute (expressions are dropped)."""
    if isinstance(value, str):
        return [value]
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def attr_line(block: Block, name: str) -> int:
    return block.attr_lines.get(name, block.line)


def address(block: Block) -> str:
    return ".".join(block.labels) if block.labels else block.type


def exposure_severity(lo: int, hi: int) -> tuple[Severity, str] | None:
    """Severity of opening the port range [lo, hi] to the world; None when no sensitive port is covered."""
    if lo == 0 and hi >= 65535:
        return Severity.HIGH, "all ports"
    hits = sensitive_in(lo, hi)
    if not hits:
        return None
    admin = [p for p in hits if p in ADMIN_PORTS]
    port = (admin or hits)[0]
    return (Severity.HIGH if admin else Severity.MEDIUM), f"{SENSITIVE_PORTS[port]} port {port}"


def blocks_from_json(obj: object) -> list[Block]:
    """Convert Terraform JSON syntax (*.tf.json) into blocks. Line numbers are not available (line 1)."""
    out: list[Block] = []
    if not isinstance(obj, dict):
        return out
    depth = {"resource": 2, "data": 2, "provider": 1, "variable": 1, "terraform": 0}

    def body(type_: str, labels: list[str], value: object) -> None:
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, dict):
                block = Block(type_, labels, dict(item), [], 1, dict.fromkeys(item, 1))
                if type_ == "terraform":
                    for kind, cfg in (item.get("backend") or {}).items() if isinstance(
                        item.get("backend"), dict) else []:
                        block.blocks.append(Block("backend", [kind], dict(cfg) if isinstance(cfg, dict) else {}))
                out.append(block)

    def walk(type_: str, labels: list[str], value: object, remaining: int) -> None:
        if remaining == 0:
            body(type_, labels, value)
        else:
            for item in value if isinstance(value, list) else [value]:
                if isinstance(item, dict):
                    for key, sub in item.items():
                        walk(type_, [*labels, str(key)], sub, remaining - 1)

    for type_, levels in depth.items():
        if type_ in obj:
            walk(type_, [], obj[type_], levels)
    return out


def _secret_attrs(tf: TF, block: Block, owner: str) -> None:
    for name, value in block.attrs.items():
        if _SECRET_ATTR.search(name) and isinstance(value, str) and is_literal_secret(value):
            tf.add("HARDCODED-SECRET", f"{owner}: attribute '{name}' holds a literal secret-like value",
                   Severity.HIGH, attr_line(block, name),
                   f"The attribute {name} is assigned a string literal in the Terraform source.",
                   "Read the value from a sensitive variable, a secret manager data source or the environment, "
                   "and rotate the exposed value.",
                   impact="The credential is readable by anyone with access to the repository and the state.",
                   cwe=("CWE-798",), refs=(_REF_SENSITIVE,), potential=True, snippet=secret_snippet(name))
    for child in block.blocks:
        _secret_attrs(tf, child, owner)


def _generic(tf: TF, block: Block) -> None:
    if block.type in ("resource", "data", "provider", "module"):
        _secret_attrs(tf, block, f"{block.type} {address(block)}")
    elif block.type == "variable" and block.labels:
        default = block.attrs.get("default")
        if _SECRET_ATTR.search(block.labels[0]) and isinstance(default, str) and is_literal_secret(default):
            tf.add("HARDCODED-SECRET", f"variable {block.labels[0]}: secret-like default value", Severity.HIGH,
                   attr_line(block, "default"), "A variable with a secret-like name has a literal default.",
                   "Remove the default, mark the variable sensitive and supply it at run time.",
                   impact="The credential is readable by anyone with access to the repository.",
                   cwe=("CWE-798",), refs=(_REF_SENSITIVE,), potential=True, snippet=secret_snippet("default"))
    elif block.type == "terraform":
        for backend in (b for b in block.blocks if b.type == "backend" and b.labels == ["http"]):
            for name in ("address", "lock_address", "unlock_address"):
                url = backend.attrs.get(name)
                if isinstance(url, str) and url.lower().startswith("http://") and not _LOOPBACK.match(url):
                    tf.add("HTTP-BACKEND", "Terraform state backend uses plain HTTP", Severity.MEDIUM,
                           attr_line(backend, name), f"The http backend's {name} is an http:// URL.",
                           "Use an https:// endpoint for remote state.",
                           impact="State (which contains secrets) and backend credentials cross the network "
                           "unencrypted.", cwe=("CWE-319",),
                           refs=("https://developer.hashicorp.com/terraform/language/backend/http",))
                    break


def analyze_terraform(blocks: list[Block], text: str, rel: str) -> list[Finding]:
    """Audit the blocks of one Terraform file."""
    from vulnix.scanners.infrastructure.tf_aws import check_aws
    from vulnix.scanners.infrastructure.tf_cloud import check_cloud

    tf = TF(text, rel)
    for block in blocks:
        _generic(tf, block)
        if block.type in ("resource", "data") and len(block.labels) >= 2:
            check_aws(tf, block)
            check_cloud(tf, block)
    return tf.findings


def _var_file_finding(tf: TF, names: list[str], line: int, what: str) -> None:
    tf.add("STATE-LOCAL-SECRETS", f"{what} with secret-like values is present in the scanned tree", Severity.HIGH,
           line, f"The {what} holds {len(names)} secret-like value(s) (names: {', '.join(sorted(set(names))[:10])}).",
           "Remove the file from version control, add it to .gitignore, use a remote encrypted backend / secret "
           "manager, and rotate the values.",
           impact="Anyone with access to the tree or its history can read the credentials.",
           cwe=("CWE-312", "CWE-798"), refs=(_REF_STATE,), potential=True,
           snippet=secret_snippet(min(set(names))))


def analyze_tfvars(text: str, rel: str) -> list[Finding]:
    """Report a *.tfvars / *.tfvars.json file that assigns literals to secret-like variables."""
    tf = TF(text, rel)
    if rel.endswith(".json"):
        try:
            data = json.loads(text)
        except ValueError:
            return []
        attrs: dict[str, Any] = data if isinstance(data, dict) else {}
        lines: dict[str, int] = {}
    else:
        blocks = parse_hcl(text)
        root = blocks[0] if blocks and blocks[0].type == "" else Block("", [])
        attrs, lines = root.attrs, root.attr_lines
    names = [n for n, v in attrs.items() if _SECRET_ATTR.search(n) and isinstance(v, str) and is_literal_secret(v)]
    if names:
        _var_file_finding(tf, names, min(lines.get(n, 1) for n in names), "Terraform variable file")
    return tf.findings


def analyze_tfstate(text: str, rel: str) -> list[Finding]:
    """Report a Terraform state file whose resources carry secret-like attribute values."""
    try:
        state = json.loads(text)
    except ValueError:
        return []
    if not isinstance(state, dict) or "terraform_version" not in state:
        return []
    names: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, str) and _SECRET_ATTR.search(str(key)) and is_literal_secret(value):
                    names.append(str(key))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(state.get("resources"))
    walk(state.get("outputs"))
    tf = TF(text, rel)
    if names:
        _var_file_finding(tf, names, 1, "Terraform state file")
    return tf.findings

