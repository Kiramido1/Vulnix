"""Secret redaction. Nothing derived from a secret value (prefix, suffix, length, hash) is ever emitted."""

from __future__ import annotations

import re

MASK = "[REDACTED]"

_INLINE = [
    # key = "value" / key: value for sensitive-looking keys
    re.compile(
        r"""(?ix)(\b[\w.-]*(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|apikey|auth[_-]?(?:token|key|secret)|authorization
            |credentials?|private[_-]?key|access[_-]?key)[\w.-]*\b
            \s*["']?\s*[:=]\s*)(["']?)(?!(?:bearer|basic)\s)(?!\[REDACTED\])
            (?!(?:true|false|null|none|nil|undefined|\d{1,6})\b["']?\s*(?:[,;)}\]]|$))   # flags and small numbers are not secrets
            ([^\s"',;]{4,})(\2)"""
    ),
    re.compile(r"(?i)(\b(?:bearer|basic)\s+)([A-Za-z0-9._~+/=-]{8,})"),
    re.compile(r"(?i)(://[^/\s:@]+:)([^@\s/]+)(@)"),  # credentials in URLs
]
_BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL)
_SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"}


def redact_value(_: str) -> str:
    """Replacement for a known secret value. Deliberately reveals nothing about it."""
    return MASK


def redact_text(text: str, known_secrets: list[str] | None = None) -> str:
    """Redact secrets inside free text (log lines, snippets, command output)."""
    out = text
    for secret in sorted(known_secrets or [], key=len, reverse=True):
        if secret:
            out = out.replace(secret, MASK)
    out = _BLOCK.sub("-----BEGIN PRIVATE KEY----- " + MASK, out)
    out = _INLINE[1].sub(lambda m: f"{m.group(1)}{MASK}", out)
    out = _INLINE[0].sub(lambda m: f"{m.group(1)}{m.group(2)}{MASK}{m.group(4)}", out)
    out = _INLINE[2].sub(lambda m: f"{m.group(1)}{MASK}{m.group(3)}", out)
    return out


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Redact credential-bearing HTTP headers; cookie attributes are kept, values are not."""
    out: dict[str, str] = {}
    for name, value in headers.items():
        low = name.lower()
        if low == "set-cookie":
            out[name] = redact_set_cookie(value)
        elif low in _SENSITIVE_HEADERS:
            out[name] = MASK
        else:
            out[name] = value
    return out


def redact_set_cookie(value: str) -> str:
    first, sep, rest = value.partition(";")
    name, eq, _ = first.partition("=")
    return f"{name}{eq}{MASK}{sep}{rest}"
