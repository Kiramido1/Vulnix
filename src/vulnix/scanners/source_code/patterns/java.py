"""Java rules (ids ``SAST-JAVA-*``)."""

from __future__ import annotations

import re

from vulnix.models import Confidence, Severity
from vulnix.scanners.source_code.patterns.common import cors_headers, hardcoded_credentials, tmp_literal
from vulnix.scanners.source_code.patterns.engine import CONST, DYNAMIC, FILL, TAINTED, Ctx, is_const

_SQL_CALL = (
    r"\.(?:executeQuery|executeUpdate|execute|executeLargeUpdate|prepareStatement|prepareCall|addBatch"
    r"|createQuery|createNativeQuery|createSQLQuery|queryForObject|queryForList|queryForMap|queryForRowSet"
    r"|query|update|batchUpdate)"
)
_FILE_API = (
    r"\bnew\s+(?:java\.io\.)?(?:File|FileInputStream|FileReader|FileOutputStream|FileWriter|RandomAccessFile)"
    r"|\bPaths\.get|\bPath\.of"
    r"|\bFiles\.(?:readAllBytes|readString|readAllLines|lines|newInputStream|newBufferedReader|delete|copy)"
)
_WEB_FILE = re.compile(r"\bHttpServlet\b|@(?:Rest)?Controller\b|\bHttpServletResponse\b|@WebServlet\b|@RequestMapping\b")
_WEAK_CIPHER = re.compile(r"(?i)^(?:des|desede|tripledes|rc4|arcfour|rc2|blowfish)(?:/|$)|/ecb/|^aes$")
_PW_EQUALS = (
    r"(?i)\b\w*pass(?:word|wd)?\w*\.equals\(\s*\"\x00+\"\s*\)|\"\x00+\"\.equals\(\s*\w*pass(?:word|wd)?\w*\s*\)"
)


def _sqli(ctx: Ctx) -> None:
    for c in ctx.calls(_SQL_CALL):
        if not c.args:
            continue
        level = ctx.built_sql(c.args[0])
        if level == TAINTED:
            ctx.add("SQLI", c.start, Confidence.HIGH, "Request-controlled data is concatenated into the SQL text.")
        elif level == DYNAMIC:
            ctx.add(
                "SQLI", c.start, Confidence.MEDIUM,
                "The SQL text is built with concatenation or String.format; the origin of the dynamic part "
                "was not traced to a request source.",
            )


def _cmdi(ctx: Ctx) -> None:
    for c in ctx.calls(r"\bRuntime\.getRuntime\(\)\.exec"):
        if c.args:
            arg = ctx.s(c.args[0])
            level = ctx.level(c.args[0])
            if re.match(r"new\s+String\s*\[\s*\]\s*\{", arg) and level != TAINTED:
                # an argument array is only suspicious when an element is built by concatenation
                inner = arg[arg.index("{") + 1 :].rstrip("} \n")
                level = DYNAMIC if FILL in inner and "+" in inner and not is_const(inner) else CONST
            if level != CONST:
                ctx.add(
                    "CMDI", c.start, Confidence.HIGH if level == TAINTED else Confidence.MEDIUM,
                    "Request-controlled data reaches Runtime.exec()." if level == TAINTED
                    else "Runtime.exec() receives a non-constant command; its origin was not traced.",
                )
    for c in ctx.calls(r"\bnew\s+ProcessBuilder"):
        best = CONST
        for arg in c.args:
            for span in ctx.resolved(arg):
                s = ctx.s(span)
                if ctx.tainted(span):
                    best = TAINTED
                elif FILL in s and "+" in s and not is_const(s):
                    best = max(best, DYNAMIC)
        if best != CONST:
            ctx.add(
                "CMDI", c.start, Confidence.HIGH if best == TAINTED else Confidence.MEDIUM,
                "Request-controlled data reaches ProcessBuilder." if best == TAINTED
                else "A ProcessBuilder argument is built with string concatenation.",
            )


def _path(ctx: Ctx) -> None:
    for c in ctx.calls(_FILE_API):
        if any(ctx.tainted(a) for a in c.args):
            ctx.add("PATH-TRAVERSAL", c.start, Confidence.HIGH, "Request data is used as a file path.")


def _deserialization(ctx: Ctx) -> None:
    if ctx.has(r"\bObjectInputStream\b") and not ctx.has(r"\b(?:setObjectInputFilter|ObjectInputFilter|ValidatingObjectInputStream)\b"):
        for c in ctx.calls(r"\.(?:readObject|readUnshared)"):
            if not c.args:
                ctx.add(
                    "DESERIALIZATION", c.start, Confidence.MEDIUM,
                    "ObjectInputStream deserializes objects without an ObjectInputFilter in this file.",
                )
    for c in ctx.calls(r"\bnew\s+(?:java\.beans\.)?XMLDecoder"):
        ctx.add("DESERIALIZATION", c.start, Confidence.MEDIUM, "XMLDecoder can instantiate arbitrary classes.")


def _eval(ctx: Ctx) -> None:
    if not ctx.has(r"\bScriptEngine(?:Manager)?\b"):
        return
    for c in ctx.calls(r"\.eval"):
        if c.args:
            ctx.add_level("EVAL", c.start, ctx.level(c.args[0]), "ScriptEngine.eval()")


def _weak_crypto(ctx: Ctx) -> None:
    for c in ctx.calls(r"\bMessageDigest\.getInstance"):
        algo = (ctx.lit(c.args[0]) or "") if c.args else ""
        if algo.upper().replace("-", "") in ("MD5", "SHA1", "MD2", "MD4"):
            ctx.add("WEAK-CRYPTO", c.start, Confidence.MEDIUM, f"MessageDigest '{algo}'.")
    for c in ctx.calls(r"\b(?:Cipher|KeyGenerator|SecretKeyFactory)\.getInstance"):
        algo = (ctx.lit(c.args[0]) or "") if c.args else ""
        if algo and _WEAK_CIPHER.search(algo) and not (algo.lower() == "aes" and "Cipher" not in ctx.s((c.start, c.open))):
            ctx.add("WEAK-CRYPTO", c.start, Confidence.HIGH, f"Cipher transformation '{algo}'.")


def _weak_random(ctx: Ctx) -> None:
    detail = "A predictable generator produces a value whose name suggests a security use."
    generators = {
        a.name for a in ctx.assign_list
        if a.rhs and re.match(r"\s*new\s+(?:java\.util\.)?Random\s*\(", ctx.s(a.rhs))
    }
    patterns = [r"\bMath\.random\s*\(", r"\bnew\s+(?:java\.util\.)?Random\s*\(\s*\)\s*\.", r"\bThreadLocalRandom\.current\s*\("]
    if generators:
        patterns.append(r"\b(?:" + "|".join(sorted(map(re.escape, generators))) + r")\.next\w*\s*\(")
    for pattern in patterns:
        for m in ctx.find(pattern):
            if ctx.sec_context(m.start()):
                ctx.add("WEAK-RANDOM", m.start(), Confidence.MEDIUM, detail, cwe="CWE-330")


def _tls(ctx: Ctx) -> None:
    for m in ctx.find(r"\bcheckServerTrusted\s*\([^()]*\)\s*(?:throws\s+[\w.,\s]+?)?\{\s*(?:return\s*;\s*)?\}"):
        ctx.add("TLS-VERIFY", m.start(), Confidence.HIGH, "TrustManager.checkServerTrusted() accepts every certificate.")
    for m in ctx.find(r"\bverify\s*\(\s*(?:final\s+)?String\s+\w+\s*,\s*(?:final\s+)?SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\s*;"):
        ctx.add("TLS-VERIFY", m.start(), Confidence.HIGH, "HostnameVerifier.verify() always returns true.")
    for c in ctx.calls(r"\.(?:setHostnameVerifier|setDefaultHostnameVerifier|hostnameVerifier|setSSLHostnameVerifier)"):
        if c.args and re.fullmatch(r"\(\s*\w+\s*,\s*\w+\s*\)\s*->\s*true", ctx.s((c.open + 1, c.close)).strip()):
            ctx.add("TLS-VERIFY", c.start, Confidence.HIGH, "The hostname verifier accepts every host.")
    for m in ctx.find(r"\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|AllowAllHostnameVerifier|TrustAllStrategy)\b"):
        if not ctx.line_skel(m.start()).lstrip().startswith("import"):
            ctx.add("TLS-VERIFY", m.start(), Confidence.HIGH, "Hostname or certificate verification is disabled.")


def _writers(ctx: Ctx) -> str:
    names = {
        a.name for a in ctx.assign_list
        if a.rhs and re.search(r"\.getWriter\s*\(\s*\)\s*$", ctx.s(a.rhs).strip())
    }
    alt = "".join(r"|\b" + re.escape(n) for n in sorted(names))
    return r"(?:\.getWriter\s*\(\s*\)" + alt + r")\s*\.\s*(?:print|println|write|printf|append|format)"


def _xss_and_leak(ctx: Ctx) -> None:
    for c in ctx.calls(_writers(ctx)):
        if any(ctx.tainted(a) for a in c.args):
            ctx.add("XSS", c.start, Confidence.HIGH, "Request data is written to the response without HTML encoding.")
        elif re.search(r"\.(?:getMessage|getStackTrace|getLocalizedMessage|toString)\s*\(\s*\)", ctx.s((c.open, c.close))) and re.search(
            r"\b(?:e|ex|exc|exception|err|error|t)\.", ctx.s((c.open, c.close))
        ):
            ctx.add("INFO-LEAK", c.start, Confidence.MEDIUM, "Exception details are written to the response.")
    web = bool(_WEB_FILE.search(ctx.skel))
    for c in ctx.calls(r"\.printStackTrace"):
        if c.args and re.search(r"getWriter|getOutputStream|\bout\b|\bwriter\b|\bresponse\b", ctx.s(c.args[0])):
            ctx.add("INFO-LEAK", c.start, Confidence.HIGH, "A stack trace is written to the response.")
        elif not c.args and web:
            ctx.add("INFO-LEAK", c.start, Confidence.LOW, "printStackTrace() is used in web request handling code.")


def _redirect(ctx: Ctx) -> None:
    for c in ctx.calls(r"\.sendRedirect"):
        if c.args and ctx.tainted(c.args[0]):
            ctx.add("OPEN-REDIRECT", c.start, Confidence.HIGH, "The redirect target comes from request data.")
    for m in ctx.lit_find(r'"redirect:"\s*\+\s*'):
        if ctx.tainted((m.end(), ctx.stmt_end(m.end()))):
            ctx.add("OPEN-REDIRECT", m.start(), Confidence.HIGH, "The redirect target comes from request data.")


def _cookie(ctx: Ctx) -> None:
    for m in ctx.find(r"\.setSecure\s*\(\s*false\s*\)"):
        ctx.add("COOKIE", m.start(), Confidence.HIGH, "Cookie is created with setSecure(false).", cwe="CWE-614")
    for m in ctx.find(r"\.setHttpOnly\s*\(\s*false\s*\)"):
        ctx.add("COOKIE", m.start(), Confidence.HIGH, "Cookie is created with setHttpOnly(false).", cwe="CWE-1004")


def _cors(ctx: Ctx) -> None:
    cors_headers(ctx, r"\.(?:setHeader|addHeader|header|set|add)", r"(?i)getHeader\(\s*\"origin\"")
    for m in ctx.find(r"@CrossOrigin\s*\("):
        close = ctx.args(m.end() - 1)[1]
        text = ctx.text[m.end() : close] if close else ""
        if close and re.search(r'origins?\s*=\s*\{?\s*"\*"', text) and re.search(r'allowCredentials\s*=\s*"true"', text):
            ctx.add("CORS", m.start(), Confidence.HIGH, "@CrossOrigin allows any origin together with credentials.")
    if ctx.has(r"\.allowCredentials\s*\(\s*true\s*\)") or ctx.has(r"\.setAllowCredentials\s*\(\s*true\s*\)"):
        for c in ctx.calls(r"\.(?:allowedOrigins|addAllowedOrigin|allowedOriginPatterns|addAllowedOriginPattern)"):
            if any(ctx.lit(a) == "*" for a in c.args):
                ctx.add("CORS", c.start, Confidence.HIGH, "CORS configuration allows any origin with credentials.")


def _auth(ctx: Ctx) -> None:
    for m in ctx.find(_PW_EQUALS):
        ctx.add("AUTH-WEAK", m.start(), Confidence.MEDIUM, "A password is compared with a string literal.")


def _tempfile(ctx: Ctx) -> None:
    for c in ctx.calls(r"\bnew\s+(?:java\.io\.)?(?:File|FileWriter|FileOutputStream|PrintWriter)"):
        if c.args and tmp_literal(ctx, c.args[0]):
            ctx.add(
                "TEMPFILE", c.start, Confidence.LOW, "A file with a fixed name is used under /tmp.",
                severity=Severity.LOW,
            )


def _ssrf(ctx: Ctx) -> None:
    calls = (
        r"\bnew\s+(?:java\.net\.)?URL|\bURI\.create"
        r"|\b\w*[rR]estTemplate\.(?:getForObject|getForEntity|postForObject|postForEntity|exchange)"
    )
    for c in ctx.calls(calls):
        if c.args and ctx.tainted(c.args[0]):
            ctx.add("SSRF", c.start, Confidence.HIGH, "The request URL comes from request data.")


RULES = (
    _sqli, _cmdi, _path, _deserialization, _eval, _weak_crypto, _weak_random, _tls, _xss_and_leak, _redirect,
    hardcoded_credentials, _cookie, _cors, _auth, _tempfile, _ssrf,
)
