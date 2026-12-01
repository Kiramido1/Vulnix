"""JavaScript / TypeScript rules (ids ``SAST-JS-*``). Also used for the script of .vue/.svelte files."""

from __future__ import annotations

import re

from vulnix.models import Confidence, Severity
from vulnix.scanners.source_code.patterns.common import (
    cors_headers,
    hardcoded_credentials,
    property_position,
    tmp_literal,
)
from vulnix.scanners.source_code.patterns.engine import CONST, DYNAMIC, TAINTED, Ctx, is_const

_NB = r"(?<![\w$.])"  # not a member access, not the tail of an identifier
_SQL_CALL = (
    r"\.(?:query|execute|raw|exec|run|all|get|each|prepare|unsafe|\$queryRawUnsafe|\$executeRawUnsafe)"
)
_FS_READ = (
    r"\bfs\.(?:promises\.)?(?:readFile|readFileSync|createReadStream|readdir|readdirSync|unlink|unlinkSync"
    r"|writeFile|writeFileSync|createWriteStream|stat|statSync|access|open|openSync)"
    r"|\.(?:sendFile|download)"
)
_FS_WRITE = (
    r"\bfs\.(?:promises\.)?(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|open|openSync)"
)
_HTTP_CLIENT = (
    _NB + r"(?:axios|got|needle|superagent|request)(?:\.(?:get|post|put|patch|delete|head|request))?"
    r"|" + _NB + r"fetch|\bhttps?\.(?:get|request)"
)
_RESPOND = r"\bres(?:ponse)?(?:\.\w+\([^()]*\))*\.(?:send|json|end|write|render)"
_ERR_OBJ = r"(?:err|error|e|ex|exception)"
# A string literal that starts with one "/" and then a path character: a path on the current site.
_LOCAL_PATH_PREFIX = re.compile(r"""^(['"`])/[A-Za-z0-9_~.-]""")
_CALLBACK_PARAMS = re.compile(r"(?:\bfunction\s*\w*\s*\([^()]*\)|\([^()]*\)\s*=>|\b\w+\s*=>)")
_AUTH_HINT = re.compile(r"(?i)\b\w*(?:auth|login|session|passport|jwt|guard|protect|admin|role|permission|acl)\w*")
_JQUERY_RECV = re.compile(r"(?:\$\([^()]*\)|jQuery\([^()]*\)|\$[A-Za-z_]\w*)(?:\.\w+\([^()]*\))*$")
_PW_LITERAL = (
    r"(?i)\b[\w$.]*pass(?:word|wd)?\w*\s*[!=]==?\s*([\"'])\x00+\1|([\"'])\x00+\2\s*[!=]==?\s*[\w$.]*pass(?:word|wd)?\w*\b"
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
                "The SQL text is built with concatenation or a template literal; the origin of the dynamic "
                "part was not traced to a request source.",
            )


def _cmdi(ctx: Ctx) -> None:
    if "child_process" not in ctx.text:
        return
    for c in ctx.calls(r"(?:\b(?:child_process|cp|childProcess)\.|" + _NB + r")exec(?:Sync)?"):
        if c.args:
            ctx.add_level("CMDI", c.start, ctx.level(c.args[0]), "a shell command (child_process.exec)")


def _path(ctx: Ctx) -> None:
    for c in ctx.calls(_FS_READ):
        if c.args and ctx.tainted(c.args[0]):
            name = ctx.s((c.start, c.open))
            if name.endswith(("sendFile", "download")) and re.search(r"\broot\s*:", ctx.s((c.open, c.close))):
                continue  # Express resolves the name under `root` and rejects paths that leave it
            ctx.add("PATH-TRAVERSAL", c.start, Confidence.HIGH, "Request data is used as a file path.")


def _deserialization(ctx: Ctx) -> None:
    if "node-serialize" in ctx.text or "serialize-to-js" in ctx.text:
        for c in ctx.calls(r"\.(?:unserialize|deserialize)"):
            if c.args and ctx.level(c.args[0]) != CONST:
                ctx.add(
                    "DESERIALIZATION", c.start, Confidence.MEDIUM,
                    "unserialize() of this module can run functions embedded in the serialized data.",
                )
    for c in ctx.calls(r"\b(?:yaml|YAML|jsyaml)\.(?:load|loadAll|unsafeLoad|unsafeLoadAll)"):
        name = ctx.s((c.start, c.open))
        if "unsafe" in name or (len(c.args) > 1 and re.search(r"(?i)unsafe|DEFAULT_FULL_SCHEMA", ctx.s(c.args[1]))):
            ctx.add("DESERIALIZATION", c.start, Confidence.MEDIUM, "YAML is loaded with a schema that allows JS types.")


def _eval(ctx: Ctx) -> None:
    for c in ctx.calls(_NB + r"eval|\bnew\s+Function|\bvm\.(?:runInNewContext|runInThisContext|runInContext)|\bnew\s+vm\.Script"):
        name = ctx.s((c.start, c.open))
        arg = c.args[-1] if "Function" in name and c.args else (c.args[0] if c.args else None)
        if arg:
            ctx.add_level("EVAL", c.start, ctx.level(arg), "dynamic code evaluation")
    for c in ctx.calls(_NB + r"(?:window\.)?set(?:Timeout|Interval)"):
        if not c.args:
            continue
        # only a string being assembled counts: an expression that starts with a literal and is not constant
        if any(ctx.lead(s) is not None and not is_const(ctx.s(s)) for s in ctx.resolved(c.args[0])):
            ctx.add_level("EVAL", c.start, max(ctx.level(c.args[0]), DYNAMIC), "a timer that evaluates a string")


def _weak_crypto(ctx: Ctx) -> None:
    for c in ctx.calls(r"\bcreateHash"):
        if c.args and (ctx.lit(c.args[0]) or "").lower() in ("md5", "sha1", "md4"):
            ctx.add("WEAK-CRYPTO", c.start, Confidence.MEDIUM, f"createHash('{ctx.lit(c.args[0])}').")
    for c in ctx.calls(r"\bcreate(?:Cipher|Decipher)(?:iv)?"):
        algo = (ctx.lit(c.args[0]) or "").lower() if c.args else ""
        if re.search(r"^(?:des|rc4|rc2|bf|blowfish)|ecb", algo):
            ctx.add("WEAK-CRYPTO", c.start, Confidence.HIGH, f"Cipher '{algo}'.")
    for c in ctx.calls(_NB + r"(?:md5|sha1)"):
        if c.args and re.search(r"(?i)passw|pwd", ctx.s(c.args[0])):
            ctx.add("WEAK-CRYPTO", c.start, Confidence.MEDIUM, "A password is hashed with MD5/SHA-1.")


def _weak_random(ctx: Ctx) -> None:
    for m in ctx.find(r"\bMath\.random\s*\("):
        if ctx.sec_context(m.start()):
            ctx.add(
                "WEAK-RANDOM", m.start(), Confidence.MEDIUM,
                "Math.random() produces a value whose name suggests a security use.", cwe="CWE-330",
            )


def _tls(ctx: Ctx) -> None:
    for m in ctx.find(r"\brejectUnauthorized\s*:\s*false\b"):
        if property_position(ctx, m.start()):
            ctx.add("TLS-VERIFY", m.start(), Confidence.HIGH, "rejectUnauthorized is false.")
    for m in re.finditer(r"NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*\]?\s*(=)\s*(?:['\"]0['\"]|0\b)", ctx.text):
        if ctx.code_at(m.start(1)):
            ctx.add("TLS-VERIFY", m.start(), Confidence.HIGH, "NODE_TLS_REJECT_UNAUTHORIZED is set to 0.")


def _xss(ctx: Ctx) -> None:
    for m in ctx.find(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*"):
        level = ctx.level((m.end(), ctx.stmt_end(m.end())))
        if level != CONST:
            ctx.add(
                "XSS", m.start(), Confidence.HIGH if level == TAINTED else Confidence.LOW,
                "A non-literal value is assigned to innerHTML/outerHTML.",
            )
    for c in ctx.calls(r"\bdocument\.write(?:ln)?"):
        if c.args and (level := ctx.level((c.args[0][0], c.args[-1][1]))) != CONST:
            ctx.add("XSS", c.start, Confidence.HIGH if level == TAINTED else Confidence.LOW,
                    "A non-literal value is passed to document.write.")
    for c in ctx.calls(r"\.insertAdjacentHTML"):
        if len(c.args) > 1 and (level := ctx.level(c.args[1])) != CONST:
            ctx.add("XSS", c.start, Confidence.HIGH if level == TAINTED else Confidence.LOW,
                    "A non-literal value is passed to insertAdjacentHTML.")
    for m in ctx.find(r"\bdangerouslySetInnerHTML\s*[=:]\s*\{"):
        block = ctx.block_after(m.end() - 1) or (m.end(), m.end())
        inner = re.search(r"__html\s*:", ctx.s(block))
        value = (block[0] + inner.end(), block[1] - 1) if inner else block
        value = (value[0], ctx.stmt_end(value[0])) if inner else value
        if ctx.lang.sanitizers.search(ctx.s(value)) or (inner and is_const(ctx.s(value))):
            continue
        ctx.add("XSS", m.start(), Confidence.HIGH if ctx.tainted(value) else Confidence.MEDIUM,
                "React dangerouslySetInnerHTML renders a non-literal value as HTML.")
    for m in ctx.find(r"(?<![\w$-])v-html\s*=\s*[\"']"):
        ctx.add("XSS", m.start(), Confidence.MEDIUM, "Vue v-html renders the bound value as HTML.")
    for m in ctx.find(r"\{@html\s+"):
        if not ctx.lang.sanitizers.search(ctx.s((m.end(), ctx.stmt_end(m.end())))):
            ctx.add("XSS", m.start(), Confidence.MEDIUM, "Svelte {@html} renders the value as HTML.")
    for c in ctx.calls(r"\.bypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)"):
        if c.args and ctx.level(c.args[0]) != CONST:
            ctx.add("XSS", c.start, Confidence.MEDIUM, "Angular sanitization is bypassed for a non-literal value.")
    for c in ctx.calls(r"\.html"):
        before = ctx.skel[max(0, c.start - 160) : c.start]
        if len(c.args) == 1 and _JQUERY_RECV.search(before) and (level := ctx.level(c.args[0])) != CONST:
            ctx.add("XSS", c.start, Confidence.HIGH if level == TAINTED else Confidence.LOW,
                    "A non-literal value is passed to jQuery .html().")


def _redirect(ctx: Ctx) -> None:
    for c in ctx.calls(r"\.redirect"):
        if c.args and ctx.tainted(c.args[-1]):
            if _LOCAL_PATH_PREFIX.match(ctx.text[c.args[-1][0] : c.args[-1][1]].strip()):
                continue  # '/users/' + id stays on this site: the request data cannot change the host
            ctx.add("OPEN-REDIRECT", c.start, Confidence.HIGH, "The redirect target comes from request data.")
    for m in ctx.find(_NB + r"(?:window\.|document\.)?location(?:\.href)?\s*=(?!=)\s*"):
        if ctx.tainted((m.end(), ctx.stmt_end(m.end()))):
            ctx.add("OPEN-REDIRECT", m.start(), Confidence.MEDIUM, "location is assigned from URL-controlled data.")
    for c in ctx.calls(r"\blocation\.(?:replace|assign)"):
        if c.args and ctx.tainted(c.args[0]):
            ctx.add("OPEN-REDIRECT", c.start, Confidence.MEDIUM, "location is changed to URL-controlled data.")


def _jwt(ctx: Ctx) -> None:
    for c in ctx.calls(r"\b(?:jwt|jsonwebtoken|JWT)\.verify"):
        body = (c.open, c.close)
        m = re.search(r"\balgorithms?\s*:\s*", ctx.s(body))
        if m:
            start = c.open + m.end()
            if re.search(r"(?i)\bnone\b", ctx.lit_text((start, ctx.stmt_end(start)))):
                ctx.add("JWT", c.start, Confidence.HIGH, "jwt.verify accepts the 'none' algorithm.")
        if re.search(r"\bignoreExpiration\s*:\s*true\b", ctx.s(body)):
            ctx.add("JWT", c.start, Confidence.HIGH, "jwt.verify is called with ignoreExpiration: true.")
    for c in ctx.calls(r"\b(?:jwt|jsonwebtoken|JWT)\.decode|" + _NB + r"jwt_decode|" + _NB + r"jwtDecode"):
        ctx.add(
            "JWT", c.start, Confidence.LOW,
            "jwt.decode() does not verify the signature; flagged because verify is expected wherever the "
            "token content is trusted.",
            severity=Severity.LOW,
        )


def _cookie(ctx: Ctx) -> None:
    for c in ctx.calls(r"\.cookie"):
        if len(c.args) < 3:
            continue
        options = [ctx.s(span) for span in ctx.resolved(c.args[2])]
        if any(re.search(r"\bhttpOnly\s*:\s*false\b", o) for o in options):
            ctx.add("COOKIE", c.start, Confidence.HIGH, "Cookie is set with httpOnly: false.", cwe="CWE-1004")
        elif any(re.search(r"\bsecure\s*:\s*false\b", o) for o in options):
            ctx.add("COOKIE", c.start, Confidence.HIGH, "Cookie is set with secure: false.", cwe="CWE-614")
    for m in ctx.find(r"\bcookie\s*:\s*\{"):
        block = ctx.block_after(m.end() - 1)
        hit = re.search(r"\b(httpOnly|secure)\s*:\s*false\b", ctx.s(block)) if block else None
        if block and hit:
            ctx.add(
                "COOKIE", block[0] + hit.start(), Confidence.HIGH, f"Session cookie option {hit.group(1)} is false.",
                cwe="CWE-1004" if hit.group(1) == "httpOnly" else "CWE-614",
            )


def _cors(ctx: Ctx) -> None:
    for c in ctx.calls(_NB + r"cors"):
        if not c.args:
            continue
        options = " ".join(ctx.s(s) for s in ctx.resolved(c.args[0]))
        literal_star = any(
            re.search(r"\borigin\s*:\s*[\"']\x00[\"']", ctx.s(s)) and "*" in ctx.lit_text(s)
            for s in ctx.resolved(c.args[0])
        )
        if re.search(r"\bcredentials\s*:\s*true\b", options) and (
            re.search(r"\borigin\s*:\s*true\b", options) or literal_star
        ):
            ctx.add("CORS", c.start, Confidence.HIGH, "cors() allows any origin together with credentials.")
    cors_headers(
        ctx, r"\.(?:setHeader|header|set|append)",
        r"""(?i)headers\.origin|headers\[\s*['"]origin|\.(?:get|header)\(\s*['"]origin""",
    )


def _upload(ctx: Ctx) -> None:
    for c in ctx.calls(_NB + r"multer"):
        options = " ".join(ctx.s(s) for s in ctx.resolved(c.args[0])) if c.args else ""
        if not re.search(r"\b(?:limits|fileFilter)\b", options):
            ctx.add(
                "UPLOAD", c.start, Confidence.LOW, "multer() is configured without limits or fileFilter.",
                severity=Severity.LOW,
            )


def _info_leak(ctx: Ctx) -> None:
    for c in ctx.calls(_RESPOND):
        body = _CALLBACK_PARAMS.sub("(", ctx.s((c.open + 1, c.close)))  # a callback's `err` parameter is not output
        if re.search(r"\b" + _ERR_OBJ + r"\.stack\b", body) or re.search(
            r"(?:^|[:,(]\s*)" + _ERR_OBJ + r"\s*(?:$|[,})])", body.strip()
        ):
            ctx.add("INFO-LEAK", c.start, Confidence.MEDIUM, "An error object or stack trace is sent in the response.")


def _auth(ctx: Ctx) -> None:
    for m in ctx.find(_PW_LITERAL):
        ctx.add("AUTH-WEAK", m.start(), Confidence.MEDIUM, "A password is compared with a string literal.")
    global_guard = any(
        _AUTH_HINT.search(ctx.s((c.open, c.close))) for c in ctx.calls(r"\b(?:app|router)\.use")
    )
    for c in ctx.calls(r"\b(?:app|router)\.(get|post|put|patch|delete|all)"):
        if len(c.args) != 2 or global_guard:
            continue
        path = ctx.lit(c.args[0]) or ""
        privileged = re.search(r"(?i)(?:^|/)admin\b|/(?:delete|remove|destroy)\b", path) or (
            path and c.match.group(1) == "delete"
        )
        handler = ctx.s(c.args[1])
        if privileged and not _AUTH_HINT.search(handler):
            ctx.add(
                "AUTHZ-MISSING", c.start, Confidence.LOW,
                f"Route '{path}': no authorization middleware detected (heuristic).", severity=Severity.LOW,
            )


def _tempfile(ctx: Ctx) -> None:
    for c in ctx.calls(_FS_WRITE):
        if c.args and tmp_literal(ctx, c.args[0]):
            ctx.add("TEMPFILE", c.start, Confidence.MEDIUM, "A file with a fixed name is written under /tmp.")


def _ssrf(ctx: Ctx) -> None:
    for c in ctx.calls(_HTTP_CLIENT):
        if c.args and ctx.tainted(c.args[0]):
            ctx.add("SSRF", c.start, Confidence.HIGH, "The request URL comes from request data.")


RULES = (
    _sqli, _cmdi, _path, _deserialization, _eval, _weak_crypto, _weak_random, _tls, _xss, _redirect,
    hardcoded_credentials, _jwt, _cookie, _cors, _upload, _info_leak, _auth, _tempfile, _ssrf,
)
