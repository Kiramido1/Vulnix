"""Default / placeholder secrets that are actually in use.

A signing key such as ``SECRET_KEY = "dev-secret-change-me"`` in code is a placeholder, so the
ordinary detectors rightly ignore it. It becomes a real problem when an environment file sets
the same variable to that same published value: tokens are then signed with a key anyone who has
the source can read. This module finds exactly that, comparing values in memory only; no value is
ever placed in a finding.
"""

from __future__ import annotations

import re

from vulnix.models import (
    Category,
    Component,
    Confidence,
    Evidence,
    EvidenceType,
    Finding,
    FindingStatus,
    Severity,
)
from vulnix.utils.redact import MASK

_KEY_NAME = re.compile(r"(?i)^(?:[A-Z0-9]+_)*(?:SECRET(?:_KEY)?|JWT_SECRET(?:_KEY)?|SIGNING_KEY|SESSION_SECRET|ENCRYPTION_KEY|APP_KEY|API_SECRET|AUTH_SECRET)$")
_DEFAULT_PREFIX = re.compile(r"^_*(?:(?:DEV|DEVELOPMENT|DEFAULT|FALLBACK|INSECURE)_)*")  # _DEV_JWT_SECRET -> JWT_SECRET
_CODE_ASSIGN = re.compile(r"""^\s*(?:export\s+|const\s+|let\s+|var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[\w\[\], |.]+)?\s*=\s*["']([^"'\n]{8,200})["']""")
_ENV_ASSIGN = re.compile(r"""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?([^"'\n#]{8,200}?)["']?\s*(?:#.*)?$""")
_DEBUG_ON = re.compile(r"(?im)^\s*(?:export\s+)?(?:APP_)?DEBUG\s*=\s*[\"']?(?:true|1|yes|on)\b")
CODE_SUFFIXES = (".py", ".js", ".ts", ".mjs", ".cjs", ".php", ".rb", ".go", ".java")


def _is_env(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    return (name == ".env" or name.startswith(".env.") or name.endswith(".env")) and not any(
        marker in name for marker in ("example", "sample", "template", "dist"))


def find_default_secrets_in_use(files: dict[str, str]) -> list[Finding]:
    """``files`` maps a relative path to its text (code and env files of one scan)."""
    defaults: dict[str, list[tuple[str, str, int]]] = {}  # variable -> [(value, file, line)]
    for rel, text in files.items():
        if not rel.lower().endswith(CODE_SUFFIXES) or "/test" in f"/{rel.lower()}":
            continue
        for number, line in enumerate(text.splitlines(), 1):
            m = _CODE_ASSIGN.match(line)
            name = _DEFAULT_PREFIX.sub("", m.group(1).upper()) if m else ""
            if m and _KEY_NAME.match(name):
                defaults.setdefault(name, []).append((m.group(2), rel, number))
    findings: list[Finding] = []
    if not defaults:
        return findings
    for rel, text in files.items():
        if not _is_env(rel):
            continue
        debug = bool(_DEBUG_ON.search(text))
        for number, line in enumerate(text.splitlines(), 1):
            m = _ENV_ASSIGN.match(line)
            if not m or m.group(1).upper() not in defaults:
                continue
            name = m.group(1)
            hit = next(((file, ln) for value, file, ln in defaults[name.upper()] if value == m.group(2).strip()), None)
            if hit is None:
                continue
            findings.append(Finding(
                rule_id="SECRET-DEFAULT-IN-USE",
                title=f"{name} in {rel} is the default value published in the source code",
                category=Category.SECRET, component=Component.BACKEND, severity=Severity.HIGH, confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED, target=rel, cwe_ids=["CWE-1188", "CWE-798"],
                description=(
                    f"The environment file sets {name} to exactly the default written in {hit[0]}:{hit[1]}. That value is not "
                    "secret: anyone who can read the source knows it."
                    + (" The same file enables debug mode, which commonly disables the application's own check against default keys." if debug else "")
                ),
                impact="If an instance runs with this file, session or API tokens can be forged by anyone who knows the default value.",
                remediation=(f"Generate a unique random value for {name} (for example `python -c \"import secrets; print(secrets.token_urlsafe(48))\"`) "
                             "for every environment, and make the application refuse to start with the default."),
                references=["https://cwe.mitre.org/data/definitions/1188.html"],
                tags=["default-secret"],
                evidence=[
                    Evidence(type=EvidenceType.CONFIG, description="environment file uses the default value", file=rel, line=number,
                             snippet=f"{name}={MASK}", redacted=True, data={"variable": name, "default_defined_in": f"{hit[0]}:{hit[1]}", "debug_enabled": debug}),
                    Evidence(type=EvidenceType.CODE, description="default value defined in source", file=hit[0], line=hit[1],
                             snippet=f"{name} = {MASK}", redacted=True),
                ],
            ))
    return findings
