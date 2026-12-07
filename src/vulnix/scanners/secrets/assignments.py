"""Generic assignments (layer 2) and gated entropy (layer 3), evaluated line by line.

Layer 2 reports a literal assigned to a secret-like key name (``DB_PASSWORD=...``,
``"apiKey": "..."``, ``<password>...</password>``, HCL/YAML/properties). Layer 3 reports a
high-entropy token only when a secret-like name precedes it on the line or the file is a
configuration/env file. Limits: single-line literals only; values built at runtime, multi-line
YAML scalars and string concatenation are not followed.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from vulnix.models import Confidence, Severity
from vulnix.scanners.secrets import context as cx
from vulnix.scanners.secrets.entropy import high_entropy_tokens, is_high_entropy, shannon_entropy
from vulnix.scanners.secrets.hits import Hit

MAX_LINE_LEN = 2000  # longer lines are minified/generated; only provider patterns apply to them

_KEY = r"(?P<key>[A-Za-z_][\w.\-]*)"
_OP = r"(?::\s*[A-Za-z_][\w.\[\], |?]*\s*=(?!=)|=>|:=|:|=(?![=>]))"
_QUOTED_RE = re.compile(
    _KEY + r"\s*[\"']?\s*\]?\s*" + _OP + r"\s*(?:[bruf]{1,2})?(?P<q>[\"'`])(?P<val>(?:\\.|(?!(?P=q)).)*)(?P=q)"
)
_UNQUOTED_RE = re.compile(
    r"^\s*(?:export\s+|ENV\s+|ARG\s+|-\s+)?" + _KEY + r"\s*(?:=|:(?=\s))\s*(?P<val>[^\s\"'`#;|>&!*\[{][^\s#]*)\s*(?:[#;].*)?$"
)
_XML_ELEM_RE = re.compile(r"<(?P<key>[A-Za-z_][\w.\-]*)(?:\s[^<>]*)?>(?P<val>[^<>\s][^<>]*)</(?P=key)>")
_XML_KV_RE = re.compile(r"(?:key|name)\s*=\s*\"(?P<key>[^\"]+)\"\s+value\s*=\s*\"(?P<val>[^\"]*)\"")
_XML_NAMED_RE = re.compile(r"<\w+\s+name\s*=\s*\"(?P<key>[^\"]+)\"\s*>(?P<val>[^<>]+)</")
_SCHEME_RE = re.compile(r"(?i)^(?:bearer|basic|token)\s+")
_IDENT_RE = re.compile(r"[A-Za-z_][\w.\-]*")

_GENERIC = {
    "password": ("SECRET-GENERIC-PASSWORD", "generic-password", "Hardcoded password", ("CWE-798", "CWE-259")),
    "api-key": ("SECRET-GENERIC-API-KEY", "generic-api-key", "Hardcoded API key, token or secret", ("CWE-798",)),
    "jwt": ("SECRET-JWT-SECRET", "jwt-signing-secret", "Hardcoded JWT signing secret", ("CWE-321", "CWE-798")),
    "crypto": ("SECRET-CRYPTO-KEY", "crypto-key", "Hardcoded cryptographic key or application secret",
               ("CWE-321", "CWE-798")),
}


def _candidates(line: str, config_file: bool) -> Iterator[tuple[str, int, int]]:
    """(key, value_start, value_end) for every literal assignment found on the line."""
    seen: set[int] = set()
    # XML forms first: in <add key="ApiKey" value="..."/> the name is the key attribute, not "value"
    regexes = [_XML_KV_RE, _XML_NAMED_RE, _XML_ELEM_RE] if "<" in line else []
    regexes.append(_QUOTED_RE)
    if config_file:
        regexes.append(_UNQUOTED_RE)
    for rx in regexes:
        for m in rx.finditer(line):
            start, end = m.span("val")
            scheme = _SCHEME_RE.match(line[start:end])
            if scheme:
                start += scheme.end()
            if start not in seen:
                seen.add(start)
                yield m.group("key"), start, end


def _usable(value: str, key: str) -> bool:
    return not (cx.is_placeholder(value) or cx.is_non_secret_value(value, key))


def _assignment_hit(key: str, kind: str, value: str, start: int, end: int) -> Hit | None:
    strong = is_high_entropy(value)
    if not _usable(value, key) or (cx.looks_like_plain_word(value) and not strong) or cx.looks_like_label(value):
        return None
    if kind == "api-key" and cx.looks_like_identifier(value):
        return None  # a cookie, header or context-key *name* (AuthProxyUserKey = "proxy_user"), not a key
    rule_id, hit_kind, title, cwe = _GENERIC[kind]
    return Hit(
        rule_id=rule_id, kind=hit_kind, title=title, severity=Severity.HIGH if strong else Severity.MEDIUM,
        confidence=Confidence.MEDIUM, detector="assignment", start=start, end=end, value=value, key_name=key,
        entropy=round(shannon_entropy(value), 1) if strong else None, cwe=cwe,
    )


def _entropy_hit(key: str, value: str, start: int, end: int, entropy: float) -> Hit | None:
    if not _usable(value, key) or cx.key_is_hashish(key) or cx.ends_with_pin(value):
        return None
    return Hit(
        rule_id="SECRET-HIGH-ENTROPY", kind="high-entropy-string", title="High-entropy string in a secret-like context",
        severity=Severity.MEDIUM, confidence=Confidence.LOW, detector="entropy", start=start, end=end, value=value,
        key_name=key, entropy=round(entropy, 1), cwe=("CWE-798",),
    )


def _secret_name_before(line: str, pos: int) -> str | None:
    """Nearest secret-like identifier in the 80 characters preceding ``pos`` (None if absent)."""
    names = _IDENT_RE.findall(line[max(0, pos - 80) : pos])
    return next((n for n in reversed(names) if cx.secret_key_kind(n)), None)


def line_hits(line: str, offset: int, config_file: bool, taken: list[tuple[int, int]]) -> list[Hit]:
    """Layer 2 and 3 hits of one line. ``taken`` holds absolute spans already claimed by layer 1."""
    if len(line) > MAX_LINE_LEN:
        return []

    def free(start: int, end: int) -> bool:
        return not any(start + offset < t_end and t_start < end + offset for t_start, t_end in taken)

    hits: list[Hit] = []
    claimed: list[tuple[int, int]] = []
    line_key = ""
    for key, start, end in _candidates(line, config_file):
        claimed.append((start, end))
        line_key = line_key or key
        if start >= end or not free(start, end):
            continue
        value = line[start:end]
        kind = cx.secret_key_kind(key)
        if kind:
            hit = _assignment_hit(key, kind, value, start, end)
        elif config_file and is_high_entropy(value):
            hit = _entropy_hit(key, value, start, end, shannon_entropy(value))
        else:
            hit = None
        if hit:
            hits.append(hit)
    for start, end, entropy in high_entropy_tokens(line):
        if not free(start, end) or any(start < c_end and c_start < end for c_start, c_end in claimed):
            continue
        name = _secret_name_before(line, start) or (line_key if config_file else "")
        if not name or line[max(0, start - 3) : start] == "://" or cx.is_pinned_reference(line, start, end):
            continue
        hit = _entropy_hit(name, line[start:end], start, end, entropy)
        if hit:
            hits.append(hit)
    for hit in hits:
        hit.start += offset
        hit.end += offset
    return hits
