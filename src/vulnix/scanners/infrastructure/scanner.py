"""MODULE I - infrastructure configuration auditor. I/O only: detects file types and feeds the analyzers."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import yaml

from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.models import Finding
from vulnix.scanners.infrastructure import yamlpos
from vulnix.scanners.infrastructure.compose import analyze_compose
from vulnix.scanners.infrastructure.dockerfile import analyze_dockerfile, build_stages, parse_instructions
from vulnix.scanners.infrastructure.envfiles import analyze_env
from vulnix.scanners.infrastructure.hcl import ParseError, parse_hcl
from vulnix.scanners.infrastructure.kubernetes import analyze_k8s
from vulnix.scanners.infrastructure.permissions import (
    analyze_permissions,
    is_config_or_script,
    is_env_file,
    is_key_material,
    modes_are_meaningful,
)
from vulnix.scanners.infrastructure.terraform import (
    analyze_terraform,
    analyze_tfstate,
    analyze_tfvars,
    blocks_from_json,
)

_COMPOSE_NAME = re.compile(r"^(docker-)?compose.*\.ya?ml$")
_YAML_HINT = re.compile(r"(?m)^(apiVersion|services)\s*:")
_KEY_SUFFIXES = (".pem", ".key")


def is_dockerfile(name: str) -> bool:
    low = name.lower()
    return low in ("dockerfile", "containerfile") or low.startswith(("dockerfile.", "containerfile.")) or (
        low.endswith((".dockerfile", ".containerfile"))
    )


@register
class InfraScanner(Scanner):
    name = "infra"
    title = "Infrastructure configuration"
    kind = ScanKind.CONFIG
    stage = 1

    async def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for path in ctx.iter_files():
            rel = ctx.rel(path)
            if rel == ".":  # the scan root is this single file
                rel = path.name
            try:
                findings.extend(self._scan_file(ctx, path, rel))
            except (ParseError, yaml.YAMLError, RecursionError) as exc:
                reason = str(exc) if isinstance(exc, ParseError) else type(exc).__name__
                ctx.inventory.notes.append(f"infra: skipped {rel} (could not parse: {reason})")
            except (TypeError, ValueError, AttributeError, KeyError, IndexError) as exc:
                # an analyzer met a structure it does not handle: lose this file, not the whole module
                ctx.inventory.notes.append(f"infra: skipped {rel} (analysis error: {type(exc).__name__})")
            if os.name == "posix":
                findings.extend(self._permissions(ctx, path, rel))
        return findings

    def _scan_file(self, ctx: ScanContext, path: Path, rel: str) -> list[Finding]:
        low = path.name.lower()
        if is_dockerfile(low):
            text = ctx.read_text(path)
            ignore = (path.parent / ".dockerignore").is_file() or bool(
                ctx.root and ctx.root.is_dir() and (ctx.root / ".dockerignore").is_file()
            )
            if not text or not build_stages(parse_instructions(text)):
                ctx.inventory.notes.append(f"infra: skipped {rel} (no FROM instruction found)")
                return []
            return analyze_dockerfile(text, rel, has_dockerignore=ignore)
        if low.endswith((".yml", ".yaml")):
            return self._yaml(ctx, path, rel)
        if low.endswith(".tf"):
            text = ctx.read_text(path)
            return analyze_terraform(parse_hcl(text), text, rel) if text else []
        if low.endswith(".tf.json"):
            text = ctx.read_text(path)
            return analyze_terraform(self._json(ctx, text, rel), text, rel) if text else []
        if low.endswith((".tfvars", ".tfvars.json")):
            text = ctx.read_text(path)
            return analyze_tfvars(text, rel) if text else []
        if low.endswith((".tfstate", ".tfstate.backup")):
            text = ctx.read_text(path)
            return analyze_tfstate(text, rel) if text else []
        if is_env_file(low):
            text = ctx.read_text(path)
            return analyze_env(text, rel) if text else []
        return []

    def _json(self, ctx: ScanContext, text: str, rel: str) -> list:  # type: ignore[type-arg]
        try:
            return blocks_from_json(json.loads(text))
        except ValueError:
            ctx.inventory.notes.append(f"infra: skipped {rel} (invalid JSON)")
            return []

    def _yaml(self, ctx: ScanContext, path: Path, rel: str) -> list[Finding]:
        text = ctx.read_text(path)
        compose_named = bool(_COMPOSE_NAME.match(path.name.lower()))
        if not text or not (compose_named or _YAML_HINT.search(text)):
            return []
        if "{{" in text and not compose_named:
            ctx.inventory.notes.append(f"infra: skipped {rel} (Helm/Go template, not rendered)")
            return []
        docs = yamlpos.load_all(text)
        findings: list[Finding] = []
        for doc in docs:
            if isinstance(doc, dict) and isinstance(doc.get("services"), dict) and "apiVersion" not in doc:
                findings.extend(analyze_compose(doc, text, rel))
        findings.extend(analyze_k8s([d for d in docs if isinstance(d, dict)], text, rel))
        return findings

    def _permissions(self, ctx: ScanContext, path: Path, rel: str) -> list[Finding]:
        checked = ctx.__dict__.get("_posix_modes")
        if checked is None:
            checked = modes_are_meaningful(str(ctx.root))
            ctx.__dict__["_posix_modes"] = checked
            if not checked:
                ctx.inventory.notes.append(
                    "File permission checks skipped: this filesystem (NTFS/FAT/network mount) does not store POSIX "
                    "permission bits, so the modes shown by the system are not real."
                )
        if not checked:
            return []
        name = path.name
        key_candidate = name.lower().endswith(_KEY_SUFFIXES)
        if not (is_config_or_script(name) or is_key_material(name) or key_candidate):
            return []
        try:
            mode = path.stat().st_mode
        except OSError:
            return []
        holds_key = False
        if key_candidate:
            head = ctx.read_text(path) or ""
            holds_key = "PRIVATE KEY-----" in head[:4096]
        return analyze_permissions(rel, mode, holds_private_key=holds_key)
