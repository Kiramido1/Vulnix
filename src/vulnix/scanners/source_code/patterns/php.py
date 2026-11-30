"""PHP rules (ids ``SAST-PHP-*``)."""

from __future__ import annotations

import re

from vulnix.models import Confidence
from vulnix.scanners.source_code.patterns.common import hardcoded_credentials, tmp_literal
from vulnix.scanners.source_code.patterns.engine import CONST, DYNAMIC, TAINTED, Ctx, Span

_FN = r"(?<![\w$>:\\])(?<!function )"  # a plain function call: not a method, not a declaration
_FALSE = re.compile(r"(?i)^(?:false|0|'0'|\"0\")$")
_URLISH = re.compile(r"(?i)url|uri|link|host|endpoint|webhook|feed|remote|callback")
_SESSIONISH = re.compile(r"(?i)sess|sid|auth|token|login|remember|jwt|user")
_SECRET_VAR = r"\$\w*(?:pass|pwd|hash|token|secret|hmac|signature|digest|csrf|otp)\w*(?:\[[^\]]*\]|->\w+)*"
_FILES_NAME = re.compile(r"""\$_FILES\s*\[[^\]]+\]\s*\[\s*['"]name['"]\s*\]""")
_REQUEST_KEY = (
    r"""\$_(?:POST|GET|REQUEST|COOKIE)\[\s*['"]\w*(?:pass|pwd|token|hash|secret|csrf|otp)\w*['"]\s*\]"""
)


def _sqli(ctx: Ctx) -> None:
    calls = (
        _FN + r"(?:mysqli_query|mysqli_multi_query|mysqli_real_query|mysql_query|pg_query|sqlite_query)"
        r"|->(?:query|exec|prepare|multi_query|execute|raw|unprepared|whereRaw|selectRaw|statement|select)"
        r"|\bDB::(?:raw|select|statement|unprepared|insert|update|delete)"
    )
    for c in ctx.calls(calls):
        level = max((ctx.built_sql(a) for a in c.args), default=CONST)
        if level == TAINTED:
            ctx.add("SQLI", c.start, Confidence.HIGH, "Request-controlled data is placed into the SQL text.")
        elif level == DYNAMIC:
            ctx.add(
                "SQLI", c.start, Confidence.MEDIUM,
                "The SQL text is built with interpolation or concatenation; the origin of the dynamic part "
                "was not traced to a request source.",
            )


def _cmdi(ctx: Ctx) -> None:
    for c in ctx.calls(_FN + r"(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)"):
        if c.args:
            level = ctx.level(c.args[0])
            if level != CONST:
                ctx.add(
                    "CMDI", c.start, Confidence.HIGH if level == TAINTED else Confidence.MEDIUM,
                    "Request-controlled data reaches a shell command." if level == TAINTED
                    else "A shell command contains a variable; its origin was not traced to a request source.",
                )
    for m in ctx.find(r"`[^`]*\$\w+[^`]*`"):
        level = ctx.level((m.start() + 1, m.end() - 1))
        ctx.add(
            "CMDI", m.start(), Confidence.HIGH if level == TAINTED else Confidence.MEDIUM,
            "A backtick shell command contains a variable.",
        )


def _is_url_arg(ctx: Ctx, span: Span) -> bool:
    lead = ctx.lead(span) or ""
    return bool(re.match(r"(?i)(?:https?|ftp)://", lead)) or any(_URLISH.search(ctx.t(s)) for s in ctx.resolved(span))


def _path_and_ssrf(ctx: Ctx) -> None:
    for m in ctx.find(r"(?<![\w$>:])(?:include|include_once|require|require_once)\b\s*\(?"):
        if ctx.tainted((m.end(), ctx.stmt_end(m.end()))):
            ctx.add("PATH-TRAVERSAL", m.start(), Confidence.HIGH, "Request data selects the included file.")
    for c in ctx.calls(_FN + r"(?:fopen|file_get_contents|readfile|file|unlink|file_put_contents|opendir|scandir)"):
        if not c.args or not ctx.tainted(c.args[0]) or (ctx.lead(c.args[0]) or "").startswith("php://"):
            continue
        name = ctx.s((c.start, c.open)).strip()
        if name in ("file_get_contents", "fopen") and _is_url_arg(ctx, c.args[0]):
            ctx.add("SSRF", c.start, Confidence.MEDIUM, f"{name}() fetches a URL taken from request data.")
        else:
            ctx.add("PATH-TRAVERSAL", c.start, Confidence.HIGH, "Request data is used as a file path.")
    for c in ctx.calls(_FN + r"(?:curl_init|get_headers)"):
        if c.args and ctx.tainted(c.args[0]):
            ctx.add("SSRF", c.start, Confidence.HIGH, "The request URL comes from request data.")
    for c in ctx.calls(_FN + r"curl_setopt"):
        if len(c.args) > 2 and ctx.s(c.args[1]) == "CURLOPT_URL" and ctx.tainted(c.args[2]):
            ctx.add("SSRF", c.start, Confidence.HIGH, "CURLOPT_URL comes from request data.")


def _deserialization(ctx: Ctx) -> None:
    for c in ctx.calls(_FN + r"unserialize"):
        if not c.args or (len(c.args) > 1 and re.search(r"=>\s*false\b", ctx.s(c.args[1]))):
            continue
        level = ctx.level(c.args[0])
        if level != CONST:
            ctx.add(
                "DESERIALIZATION", c.start, Confidence.HIGH if level == TAINTED else Confidence.MEDIUM,
                "unserialize() is called on non-constant input without allowed_classes => false.",
            )


def _eval(ctx: Ctx) -> None:
    for c in ctx.calls(_FN + r"eval"):
        if c.args:
            ctx.add_level("EVAL", c.start, ctx.level(c.args[0]), "eval()")
    for c in ctx.calls(_FN + r"assert"):
        if c.args and (ctx.lead(c.args[0]) is not None or ctx.tainted(c.args[0])):
            ctx.add("EVAL", c.start, Confidence.MEDIUM, "assert() is given a string, which PHP < 8 evaluates as code.")
    for c in ctx.calls(_FN + r"create_function"):
        ctx.add("EVAL", c.start, Confidence.MEDIUM, "create_function() evaluates its body string as code.")
    for c in ctx.calls(_FN + r"preg_replace"):
        pattern = ctx.lit(c.args[0]) if c.args else None
        if pattern and re.search(r"^(\W).*\1[a-zA-Z]*e[a-zA-Z]*$", pattern, re.DOTALL):
            ctx.add("EVAL", c.start, Confidence.HIGH, "preg_replace() uses the /e modifier (replacement is evaluated).")


def _weak_crypto(ctx: Ctx) -> None:
    for c in ctx.calls(_FN + r"(?:md5|sha1)"):
        if c.args and re.search(r"(?i)passw|pwd", ctx.t(c.args[0])):
            ctx.add("WEAK-CRYPTO", c.start, Confidence.HIGH, "A password is hashed with MD5/SHA-1.")
    for c in ctx.calls(_FN + r"hash"):
        if len(c.args) > 1 and (ctx.lit(c.args[0]) or "").lower() in ("md5", "sha1") and re.search(
            r"(?i)passw|pwd", ctx.t(c.args[1])
        ):
            ctx.add("WEAK-CRYPTO", c.start, Confidence.HIGH, "A password is hashed with MD5/SHA-1.")
    for c in ctx.calls(_FN + r"(?:openssl_encrypt|openssl_decrypt)"):
        algo = (ctx.lit(c.args[1]) or "").lower() if len(c.args) > 1 else ""
        if re.search(r"^(?:des|rc4|rc2|bf)|ecb", algo):
            ctx.add("WEAK-CRYPTO", c.start, Confidence.HIGH, f"Cipher '{algo}'.")
    for c in ctx.calls(_FN + r"mcrypt_\w+"):
        ctx.add("WEAK-CRYPTO", c.start, Confidence.MEDIUM, "The mcrypt extension is obsolete (DES/ECB era ciphers).")


def _weak_random(ctx: Ctx) -> None:
    for c in ctx.calls(_FN + r"(?:rand|mt_rand|uniqid|lcg_value|str_shuffle)"):
        if ctx.sec_context(c.start):
            ctx.add(
                "WEAK-RANDOM", c.start, Confidence.MEDIUM,
                "A predictable generator produces a value whose name suggests a security use.", cwe="CWE-330",
            )


def _tls(ctx: Ctx) -> None:
    for c in ctx.calls(_FN + r"curl_setopt"):
        if len(c.args) > 2 and ctx.s(c.args[1]) in ("CURLOPT_SSL_VERIFYPEER", "CURLOPT_SSL_VERIFYHOST") and (
            _FALSE.match(ctx.t(c.args[2]))
        ):
            ctx.add("TLS-VERIFY", c.start, Confidence.HIGH, f"{ctx.s(c.args[1])} is disabled.")
    for m in ctx.find(r"\bCURLOPT_SSL_VERIFY(?:PEER|HOST)\s*=>\s*(?:false|FALSE|0)\b"):
        ctx.add("TLS-VERIFY", m.start(), Confidence.HIGH, "Certificate verification is disabled in the cURL options.")
    for m in ctx.lit_find(r"""['"](?:verify|verify_peer|verify_peer_name)['"]\s*(=>)\s*(?:false|FALSE|0)\b"""):
        if ctx.code_at(m.start(1)):
            ctx.add("TLS-VERIFY", m.start(), Confidence.HIGH, "TLS verification is disabled in the client options.")


def _xss(ctx: Ctx) -> None:
    for m in ctx.find(r"(?<![\w$>:])(?:echo|print)\b(?!\s*\()\s*|(?<![\w$>:])(?:echo|print|printf)\s*\(|<\?=\s*"):
        span = (m.end(), ctx.stmt_end(m.end()))
        if ctx.tainted(span):
            direct = bool(ctx.lang.sources.search(ctx.s(span)))
            ctx.add(
                "XSS", m.start(), Confidence.HIGH if direct else Confidence.MEDIUM,
                "Request data is written to the page without htmlspecialchars()/htmlentities().",
            )


def _redirect(ctx: Ctx) -> None:
    for c in ctx.calls(_FN + r"header"):
        if c.args and (ctx.lead(c.args[0]) or "").lower().startswith("location:") and ctx.tainted(c.args[0]):
            ctx.add("OPEN-REDIRECT", c.start, Confidence.HIGH, "The Location header is built from request data.")


def _cookie(ctx: Ctx) -> None:
    for c in ctx.calls(_FN + r"(?:setcookie|setrawcookie)"):
        if not c.args or not _SESSIONISH.search(ctx.t(c.args[0])):
            continue
        if len(c.args) > 2 and ctx.s(c.args[2]).lstrip().startswith(("[", "array")):
            options = ctx.t(c.args[2])
            secure = re.search(r"""(?i)['"]secure['"]\s*=>\s*true""", options)
            http_only = re.search(r"""(?i)['"]httponly['"]\s*=>\s*true""", options)
        else:
            secure = len(c.args) > 5 and re.match(r"(?i)true|1$", ctx.s(c.args[5]))
            http_only = len(c.args) > 6 and re.match(r"(?i)true|1$", ctx.s(c.args[6]))
        if not http_only:
            ctx.add("COOKIE", c.start, Confidence.MEDIUM, "Session-like cookie is set without the httponly flag.",
                    cwe="CWE-1004")
        elif not secure:
            ctx.add("COOKIE", c.start, Confidence.MEDIUM, "Session-like cookie is set without the secure flag.",
                    cwe="CWE-614")


def _cors(ctx: Ctx) -> None:
    headers = [(c, ctx.lead(c.args[0]) or "") for c in ctx.calls(_FN + r"header") if c.args]
    credentials = any(re.match(r"(?i)access-control-allow-credentials:\s*true", h) for _, h in headers)
    for c, head in headers:
        m = re.match(r"(?i)access-control-allow-origin:\s*(.*)", head)
        if not m:
            continue
        if m.group(1).strip() == "*" and ctx.lit(c.args[0]) is not None:
            if credentials:
                ctx.add(
                    "CORS", c.start, Confidence.HIGH,
                    "Access-Control-Allow-Origin is '*' and Access-Control-Allow-Credentials is true in this file.",
                )
        elif any("HTTP_ORIGIN" in ctx.t(s) for part in [c.args[0]] for s in _parts(ctx, part)):
            ctx.add(
                "CORS", c.start, Confidence.HIGH if credentials else Confidence.MEDIUM,
                "Access-Control-Allow-Origin is set to the Origin header of the request"
                + (" and credentials are allowed." if credentials else "."),
            )


def _parts(ctx: Ctx, span: Span) -> list[Span]:
    """The expression and the expressions assigned to the variables it uses."""
    out = [span]
    for name in set(ctx.lang.ident.findall(ctx.s(span))):
        out.extend(a.rhs for a in ctx.visible(name, span[0]) if a.rhs)
    return out


def _upload(ctx: Ctx) -> None:
    for c in ctx.calls(_FN + r"move_uploaded_file"):
        if len(c.args) > 1 and any(_FILES_NAME.search(ctx.t(s)) for s in _parts(ctx, c.args[1])):
            ctx.add(
                "UPLOAD", c.start, Confidence.HIGH,
                "The client-supplied file name ($_FILES[...]['name']) is used in the destination path.",
            )


def _info_leak(ctx: Ctx) -> None:
    for c in ctx.calls(_FN + r"ini_set"):
        if len(c.args) > 1 and ctx.lit(c.args[0]) in ("display_errors", "display_startup_errors") and re.match(
            r"""(?i)^['"]?(?:1|on|true|stdout)['"]?$""", ctx.t(c.args[1])
        ):
            ctx.add("INFO-LEAK", c.start, Confidence.HIGH, "display_errors is switched on in code.")
    for c in ctx.calls(_FN + r"(?:var_dump|print_r|var_export)"):
        if c.args and re.search(r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|SESSION|FILES|ENV)\b|\$GLOBALS\b", ctx.s(c.args[0])):
            ctx.add("INFO-LEAK", c.start, Confidence.MEDIUM, "A request/server superglobal is dumped to the output.")
    for m in ctx.find(r"(?<![\w$>:])(?:echo|print|die|exit)\b[^;]*->(?:getTraceAsString|getMessage)\s*\("):
        ctx.add("INFO-LEAK", m.start(), Confidence.MEDIUM, "Exception details are written to the output.")


def _auth(ctx: Ctx) -> None:
    seen: set[int] = set()
    pattern = (
        r"(" + _SECRET_VAR + r")\s*(?<![=!<>])(==|!=)(?!=)\s*([^\s;)&|=]+)"
        r"|([^\s;(&|!=<>]+)\s*(?<![=!<>])(==|!=)(?!=)\s*(" + _SECRET_VAR + ")"
    )
    for m in ctx.find(pattern, re.IGNORECASE):
        other = m.group(3) if m.group(1) else m.group(4)
        if re.fullmatch(r"(?i)(?:''|\"\"|null|true|false|\d+)", other):
            continue
        seen.add(ctx.line_of(m.start()))
        ctx.add(
            "AUTH-WEAK", m.start(), Confidence.MEDIUM,
            "A secret-like value is compared with a loose operator (==/!=); use hash_equals() or ===.",
        )
    for m in re.finditer(_REQUEST_KEY + r"\s*(==|!=)(?!=)", ctx.text):
        if ctx.code_at(m.start()) and ctx.code_at(m.start(1)) and ctx.line_of(m.start()) not in seen:
            ctx.add(
                "AUTH-WEAK", m.start(), Confidence.MEDIUM,
                "A secret-like request value is compared with a loose operator (==/!=); use hash_equals() or ===.",
            )


def _tempfile(ctx: Ctx) -> None:
    for c in ctx.calls(_FN + r"(?:file_put_contents|fopen|touch)"):
        if not c.args or not tmp_literal(ctx, c.args[0]):
            continue
        name = ctx.s((c.start, c.open)).strip()
        if name != "fopen" or (len(c.args) > 1 and re.search(r"[wax+]", ctx.lit(c.args[1]) or "")):
            ctx.add("TEMPFILE", c.start, Confidence.MEDIUM, "A file with a fixed name is written under /tmp.")


RULES = (
    _sqli, _cmdi, _path_and_ssrf, _deserialization, _eval, _weak_crypto, _weak_random, _tls, _xss, _redirect,
    hardcoded_credentials, _cookie, _cors, _upload, _info_leak, _auth, _tempfile,
)
