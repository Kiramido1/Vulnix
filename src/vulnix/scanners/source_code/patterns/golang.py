"""Go rules (ids ``SAST-GO-*``)."""

from __future__ import annotations

import re

from vulnix.models import Confidence, Severity
from vulnix.scanners.source_code.patterns.common import cors_headers, hardcoded_credentials, tmp_literal
from vulnix.scanners.source_code.patterns.engine import CONST, DYNAMIC, TAINTED, Ctx

_SQL_CALL = (
    r"\.(?:Query|QueryRow|Exec|Prepare|QueryContext|QueryRowContext|ExecContext|PrepareContext|Raw|Queryx"
    r"|Get|Select|NamedExec|MustExec)"
)
_SHELLS = {"sh", "bash", "zsh", "/bin/sh", "/bin/bash", "/usr/bin/env", "cmd", "cmd.exe", "powershell"}
_WEAK_PKG = {
    "crypto/md5": (r"\bmd5\.(?:New|Sum)", "MD5"),
    "crypto/sha1": (r"\bsha1\.(?:New|Sum)", "SHA-1"),
    "crypto/des": (r"\bdes\.(?:NewCipher|NewTripleDESCipher)", "DES/3DES"),
    "crypto/rc4": (r"\brc4\.NewCipher", "RC4"),
}


def _imports(ctx: Ctx, package: str) -> bool:
    return any(True for _ in ctx.lit_find('"' + re.escape(package) + '"'))


def _sqli(ctx: Ctx) -> None:
    for c in ctx.calls(_SQL_CALL):
        level = max((ctx.built_sql(a) for a in c.args[:2]), default=CONST)
        if level == TAINTED:
            ctx.add("SQLI", c.start, Confidence.HIGH, "Request-controlled data is placed into the SQL text.")
        elif level == DYNAMIC:
            ctx.add(
                "SQLI", c.start, Confidence.MEDIUM,
                "The SQL text is built with concatenation or fmt.Sprintf; the origin of the dynamic part was "
                "not traced to a request source.",
            )


def _cmdi(ctx: Ctx) -> None:
    for c in ctx.calls(r"\bexec\.Command(?:Context)?"):
        args = c.args[1:] if "Context" in ctx.s((c.start, c.open)) else c.args
        if not args:
            continue
        program = ctx.lit(args[0])
        if program in _SHELLS and len(args) > 2 and ctx.lit(args[1]) in ("-c", "/C", "/c", "-Command"):
            level = max(ctx.level(a) for a in args[2:])
            if level != CONST:
                ctx.add(
                    "CMDI", c.start, Confidence.HIGH if level == TAINTED else Confidence.MEDIUM,
                    "A shell (-c) runs a command line built from non-constant data.",
                )
        elif program is None:
            ctx.add_level("CMDI", c.start, ctx.level(args[0]), "the program name of exec.Command")


def _path(ctx: Ctx) -> None:
    for c in ctx.calls(r"\b(?:os|ioutil)\.(?:Open|OpenFile|ReadFile|Create|Remove|RemoveAll|WriteFile|ReadDir)"):
        if c.args and ctx.tainted(c.args[0]):
            ctx.add("PATH-TRAVERSAL", c.start, Confidence.HIGH, "Request data is used as a file path.")
    for c in ctx.calls(r"\bhttp\.ServeFile|\bc\.File"):
        if c.args and ctx.tainted(c.args[-1]):
            ctx.add("PATH-TRAVERSAL", c.start, Confidence.HIGH, "Request data selects the served file.")


def _weak_crypto(ctx: Ctx) -> None:
    for package, (pattern, label) in _WEAK_PKG.items():
        if _imports(ctx, package):
            for c in ctx.calls(pattern):
                ctx.add("WEAK-CRYPTO", c.start, Confidence.MEDIUM, f"{label} from {package} is used.")


def _weak_random(ctx: Ctx) -> None:
    if not _imports(ctx, "math/rand") and not _imports(ctx, "math/rand/v2"):
        return
    for c in ctx.calls(r"(?<![\w.])rand\.(?:Int\w*|Uint\w*|Float\w*|Read|Perm|N)"):
        if ctx.sec_context(c.start):
            ctx.add(
                "WEAK-RANDOM", c.start, Confidence.MEDIUM,
                "math/rand produces a value whose name suggests a security use.", cwe="CWE-330",
            )


def _tls(ctx: Ctx) -> None:
    for m in ctx.find(r"\bInsecureSkipVerify\s*[:=]\s*true\b"):
        ctx.add("TLS-VERIFY", m.start(), Confidence.HIGH, "InsecureSkipVerify is true.")


def _xss(ctx: Ctx) -> None:
    for c in ctx.calls(r"\bfmt\.Fprint(?:f|ln)?|\bio\.WriteString"):
        if len(c.args) > 1 and ctx.s(c.args[0]) in ("w", "rw", "writer", "resp") and any(
            ctx.tainted(a) for a in c.args[1:]
        ):
            ctx.add("XSS", c.start, Confidence.MEDIUM, "Request data is written to the response without escaping.")
    for c in ctx.calls(r"\btemplate\.(?:HTML|JS|HTMLAttr)"):
        if c.args and ctx.level(c.args[0]) != CONST:
            ctx.add(
                "XSS", c.start, Confidence.HIGH if ctx.tainted(c.args[0]) else Confidence.LOW,
                "A non-constant value is marked as trusted HTML (template.HTML).",
            )


def _redirect(ctx: Ctx) -> None:
    for c in ctx.calls(r"\bhttp\.Redirect"):
        if len(c.args) > 2 and ctx.tainted(c.args[2]):
            ctx.add("OPEN-REDIRECT", c.start, Confidence.HIGH, "The redirect target comes from request data.")
    for c in ctx.calls(r"\bc\.Redirect"):
        if len(c.args) > 1 and ctx.tainted(c.args[1]):
            ctx.add("OPEN-REDIRECT", c.start, Confidence.HIGH, "The redirect target comes from request data.")


def _jwt(ctx: Ctx) -> None:
    for m in ctx.find(r"\bjwt\.UnsafeAllowNoneSignatureType\b"):
        ctx.add("JWT", m.start(), Confidence.HIGH, "Tokens with the 'none' algorithm are accepted.")
    for c in ctx.calls(r"\.ParseUnverified"):
        ctx.add(
            "JWT", c.start, Confidence.LOW,
            "ParseUnverified() does not verify the signature; flagged because verification is expected "
            "wherever the token content is trusted.",
            severity=Severity.LOW,
        )


def _cookie(ctx: Ctx) -> None:
    for m in ctx.find(r"\bhttp\.Cookie\s*\{"):
        block = ctx.block_after(m.end() - 1)
        hit = re.search(r"\b(HttpOnly|Secure)\s*:\s*false\b", ctx.s(block)) if block else None
        if block and hit:
            ctx.add(
                "COOKIE", block[0] + hit.start(), Confidence.HIGH, f"Cookie field {hit.group(1)} is false.",
                cwe="CWE-1004" if hit.group(1) == "HttpOnly" else "CWE-614",
            )


def _cors(ctx: Ctx) -> None:
    cors_headers(ctx, r"\.(?:Set|Add|Header)", r"(?i)Header\.Get\(\s*\"origin\"|GetHeader\(\s*\"origin\"")


def _info_leak(ctx: Ctx) -> None:
    for c in ctx.calls(r"\bfmt\.Fprint(?:f|ln)?"):
        if len(c.args) > 1 and ctx.s(c.args[0]) in ("w", "rw", "writer", "resp") and any(
            re.fullmatch(r"err(?:\.Error\(\))?", ctx.s(a)) for a in c.args[1:]
        ):
            ctx.add("INFO-LEAK", c.start, Confidence.LOW, "An error value is written to the response.")
    for c in ctx.calls(r"\bhttp\.Error"):
        if len(c.args) > 1 and re.search(r"\berr\b", ctx.s(c.args[1])):
            ctx.add("INFO-LEAK", c.start, Confidence.LOW, "An error value is written to the response.")


def _auth(ctx: Ctx) -> None:
    pattern = (
        r"(?i)\b[\w.]*pass(?:word|wd)?\w*\s*[!=]=\s*\"\x00+\"|\"\x00+\"\s*[!=]=\s*[\w.]*pass(?:word|wd)?\w*\b"
    )
    for m in ctx.find(pattern):
        ctx.add("AUTH-WEAK", m.start(), Confidence.MEDIUM, "A password is compared with a string literal.")


def _tempfile(ctx: Ctx) -> None:
    for c in ctx.calls(r"\b(?:os|ioutil)\.(?:Create|WriteFile|OpenFile)"):
        if c.args and tmp_literal(ctx, c.args[0]):
            ctx.add("TEMPFILE", c.start, Confidence.MEDIUM, "A file with a fixed name is written under /tmp.")


def _ssrf(ctx: Ctx) -> None:
    for c in ctx.calls(r"\b(?:http|client|httpClient)\.(?:Get|Post|Head|PostForm)"):
        if c.args and ctx.tainted(c.args[0]):
            ctx.add("SSRF", c.start, Confidence.HIGH, "The request URL comes from request data.")
    for c in ctx.calls(r"\bhttp\.NewRequest(?:WithContext)?"):
        url = c.args[2:3] if "WithContext" in ctx.s((c.start, c.open)) else c.args[1:2]
        if url and ctx.tainted(url[0]):
            ctx.add("SSRF", c.start, Confidence.HIGH, "The request URL comes from request data.")


RULES = (
    _sqli, _cmdi, _path, _weak_crypto, _weak_random, _tls, _xss, _redirect, hardcoded_credentials, _jwt,
    _cookie, _cors, _info_leak, _auth, _tempfile, _ssrf,
)
