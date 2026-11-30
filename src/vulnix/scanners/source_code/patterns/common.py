"""Rules shared by every language: hardcoded credentials and CORS response headers."""

from __future__ import annotations

import re

from vulnix.models import Confidence
from vulnix.scanners.source_code.patterns.engine import TAINTED, Call, Ctx, Span

_CRED = re.compile(
    r"(?i)(?:pass(?:word|wd|phrase)?|pwd|secret|api_?key|token|private_?key|access_?key|auth_?key)"
)
_NOT_CRED = re.compile(
    r"(?i)(?:url|uri|path|file|name|field|header|label|type|id|prefix|suffix|param|placeholder|hint|error"
    r"|message|msg|regex|pattern|length|len|min|max|expir\w*|ttl|selector|input|endpoint|policy|format|env"
    r"|var|column|col|prompt|title|text|cookie|timeout|duration|kind|mode|algo\w*|scheme|location|storage"
    r"|store|index|count|limit|rule|valid\w*|required|strength|reset|confirm\w*|check|form|page|route|view"
    r"|class|style|icon|ref|element|node|tag|attr\w*|prop\w*|event|handler|callback|description|help)s?$"
)
_PLACEHOLDER = re.compile(
    r"(?i)^(?:change[_-]?me\w*|x{3,}|\*{3,}|<.*>|your[_-]?\w*|placeholder|todo|\.{3}|none|null"
    r"|undefined|n/a|true|false)$|\$\{|\{\{|%[sdv1-9]|process\.env|getenv|example"
)
_PASSWORD_NAME = re.compile(r"(?i)pass(?:word|wd|phrase)?|pwd")
_ASSIGNED = (
    r"(?<![\w$])(\$?[A-Za-z_][\w$]*)\s*(?::\s*[\w.]+\s*)?(=>|:=|=|:)\s*([\"'`])\x00+\3(?!\s*[+.]\s*[\w$(\"'])"
)
_KEYED = r"([\"'])(\x00+)\1\s*(=>|:)\s*([\"'`])\x00+\4"


def is_credential_name(name: str) -> bool:
    name = name.strip("$")
    return bool(_CRED.search(name)) and not _NOT_CRED.search(name)


def _is_real_value(name: str, value: str) -> bool:
    if not value or _PLACEHOLDER.search(value) or any(c.isspace() for c in value):
        return False
    if value.startswith("[") and value.endswith("]"):  # attribute selector such as [type=password]
        return False
    squash = re.sub(r"[\W_]", "", value).lower()
    if not squash or squash in re.sub(r"[\W_]", "", name).lower():
        return False
    if _PASSWORD_NAME.search(name):
        return True
    # token / key / secret names are also used for pagination tokens, map keys and message ids:
    # require a value that looks generated
    return len(value) >= 24 or (len(value) >= 8 and any(c.isdigit() for c in value))


def property_position(ctx: Ctx, off: int) -> bool:
    """``name: "x"`` counts only as an object/struct member, never as the arm of a ternary."""
    j = off - 1
    while j >= 0 and ctx.skel[j] in " \t\r\n":
        j -= 1
    return j < 0 or ctx.skel[j] in "{,("


def _mask(ctx: Ctx, lit: Span) -> Span:
    line = ctx.line_of(lit[0])
    start = lit[0] - ctx.col_of(lit[0])
    return lit[0] - start, min(lit[1] - start, len(ctx.lines[line - 1]))


def _report(ctx: Ctx, name: str, lit: Span) -> None:
    if is_credential_name(name) and _is_real_value(name, ctx.text[lit[0] + 1 : lit[1] - 1]):
        ctx.add(
            "HARDCODED-CREDENTIAL", lit[0], Confidence.MEDIUM,
            f"'{name.strip('$')}' is assigned a string literal.", mask=_mask(ctx, lit),
        )


def hardcoded_credentials(ctx: Ctx) -> None:
    for m in ctx.find(_ASSIGNED):
        if m.group(2) == ":" and not property_position(ctx, m.start()):
            continue
        _report(ctx, m.group(1), (m.start(3), m.end()))
    for m in ctx.find(_KEYED):
        if property_position(ctx, m.start()) or m.group(3) == "=>":
            _report(ctx, ctx.text[m.start(2) : m.end(2)], (m.start(4), m.end()))
    if ctx.lang.code == "PHP":
        for c in ctx.calls(r"(?<![\w$>:])define"):
            if len(c.args) >= 2 and (name := ctx.lit(c.args[0])) and ctx.lit(c.args[1]) is not None:
                _report(ctx, name, c.args[1])


def cors_headers(ctx: Ctx, setter: str, reflected: str) -> None:
    """``Access-Control-Allow-Origin`` set to ``*`` with credentials in the same file, or to the request origin."""
    credentials = False
    origins: list[Call] = []
    for c in ctx.calls(setter):
        if len(c.args) < 2:
            continue
        name = (ctx.lit(c.args[0]) or "").lower()
        if name == "access-control-allow-credentials" and "true" in ctx.t(c.args[1]).lower():
            credentials = True
        elif name == "access-control-allow-origin":
            origins.append(c)
    echo = re.compile(reflected)
    for c in origins:
        value = ctx.lit(c.args[1])
        if value == "*":
            if credentials:
                ctx.add(
                    "CORS", c.start, Confidence.HIGH,
                    "Access-Control-Allow-Origin is '*' and Access-Control-Allow-Credentials is true in this file.",
                )
        elif value is None and any(echo.search(ctx.t(s)) for s in ctx.resolved(c.args[1])):
            ctx.add(
                "CORS", c.start, Confidence.HIGH if credentials else Confidence.MEDIUM,
                "Access-Control-Allow-Origin is set to the Origin header of the request"
                + (" and credentials are allowed." if credentials else "."),
            )


def tmp_literal(ctx: Ctx, span: Span) -> bool:
    lead = ctx.lead(span)
    return lead is not None and lead.startswith("/tmp/")


def conf(level: int) -> Confidence:
    return Confidence.HIGH if level == TAINTED else Confidence.LOW
