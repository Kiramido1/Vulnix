"""Analysis context shared by the per-language rule sets.

Built on the lexer skeleton (see ``lexer``): call extraction with argument spans, constant versus
dynamic string construction, and a light taint map. The taint map is assignment based: a value is
*tainted* when its expression contains a request source or a variable that was assigned (earlier,
in the same or an enclosing function-like block) from a tainted expression. There is no control
flow, no inter-procedural analysis and no field sensitivity.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache

from vulnix.models import Component, Confidence, Finding, Severity
from vulnix.scanners.source_code.findings import make_finding
from vulnix.scanners.source_code.patterns.lexer import CODE, FILL, STRING, lex
from vulnix.scanners.source_code.rules import rule

CONST, DYNAMIC, TAINTED = 0, 1, 2
Span = tuple[int, int]

LIT = r"""(?:"[\x00\n]*"|'[\x00\n]*'|`[\x00\n]*`)"""
_LIT_FULL = re.compile(LIT)
_CONST_STRIP = re.compile(
    LIT + r"|\b\d[\w.]*\b|\b(?:true|false|null|nil|undefined|TRUE|FALSE|NULL)\b"
    r"|(?<![\w$.>])[A-Z][A-Z0-9_]{2,}\b(?!\s*[(\[])|[\s+.()\[\],]"
)
_FILL_RUN = re.compile(r"\x00+")
_ARG = re.compile(r"[()\[\]{},]")
_STMT = re.compile(r"[()\[\]{};,\n]")
_BRACE = re.compile(r"[{}]")
_CTRL = re.compile(
    r"\s*(?:else\s+)?(?:if|for|foreach|while|switch|catch|elseif|try|do|else|finally|synchronized|select|with)\b"
)
_FN_NAME = re.compile(
    r"(?:function|func)\s+(?:\([^)]*\)\s*)?&?([A-Za-z_$][\w$]*)"
    r"|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?="
    r"|([A-Za-z_$][\w$]*)\s*\([^()]*\)[^()]*$"
)
_SQL = re.compile(
    r"(?is)\bselect\b.+?\bfrom\b|\binsert\s+into\b|\bupdate\b.+?\bset\b|\bdelete\s+from\b|\bwhere\b"
    r"|\border\s+by\b|\bunion\s+select\b|\bdrop\s+table\b"
)
SEC_NAME = re.compile(
    r"(?i:token|secret|passw|pwd|session|nonce|salt|csrf|api_?key)|(?<![A-Za-z])(?:otp|key)(?![a-z])"
    r"|(?:Otp|OTP|Key|KEY)(?![a-z])"
)
_CONTINUE_PREV = set("+.,=&|?:-*/<(")
_CONTINUE_NEXT = set("+.?:&|*/")


@cache
def rx(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


def is_const(skel: str) -> bool:
    """True when a skeleton expression is made only of literals, numbers and ALL_CAPS constants."""
    return not _CONST_STRIP.sub("", skel)


@dataclass(frozen=True)
class Lang:
    code: str  # rule id part: JS, PHP, JAVA, GO
    assign: re.Pattern[str]  # group 1: assigned name(s)
    ident: re.Pattern[str]
    lone: re.Pattern[str]
    sources: re.Pattern[str]  # matched on the skeleton
    sanitizers: re.Pattern[str]
    sql_sanitizers: re.Pattern[str]
    newline_ends: bool
    text_sources: re.Pattern[str] | None = None  # matched on the original text (need literal content)


_C_IDENT = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*")
_C_LONE = re.compile(r"[A-Za-z_$][\w$]*")

LANGS: dict[str, Lang] = {
    "javascript": Lang(
        code="JS",
        assign=re.compile(
            r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::\s*[\w$<>\[\]|&., ]+?\s*)?\+?=(?![=>])\s*"
        ),
        ident=_C_IDENT,
        lone=_C_LONE,
        sources=re.compile(
            r"\b(?:req|request)\.(?:query|body|params|headers|cookies)\b"
            r"|\bctx\.(?:query|params|request\.(?:body|query))\b"
            r"|\blocation\.(?:hash|search|href)\b|\bdocument\.(?:URL|location|referrer)\b"
            r"|\bevent\.data\b|\bwindow\.name\b"
        ),
        sanitizers=re.compile(
            r"\b(?:parseInt|parseFloat|Number|encodeURIComponent|encodeURI|escapeHtml|escape)\s*\("
            r"|\bpath\.basename\s*\(|\bDOMPurify\.sanitize\s*\(|\bsanitize\w*\s*\(|\bvalidator\.\w+\s*\("
        ),
        sql_sanitizers=re.compile(r"\b(?:parseInt|parseFloat|Number)\s*\(|\.escape(?:Id)?\s*\("),
        newline_ends=True,
    ),
    "php": Lang(
        code="PHP",
        assign=re.compile(r"(\$\w+)\s*\.?=(?![=>])\s*"),
        ident=re.compile(r"\$\w+"),
        lone=re.compile(r"\$\w+"),
        sources=re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b"),
        text_sources=re.compile(
            r"""\$_SERVER\s*\[\s*['"]HTTP_|\bfile_get_contents\s*\(\s*['"]php://input"""
        ),
        sanitizers=re.compile(
            r"(?i)\b(?:intval|floatval|htmlspecialchars|htmlentities|basename|escapeshellarg|escapeshellcmd"
            r"|filter_var|filter_input|mysqli_real_escape_string|urlencode|rawurlencode|strip_tags|ctype_\w+"
            r"|realpath)\s*\(|\(\s*(?:int|float|bool)\s*\)|->(?:quote|real_escape_string|escape)\s*\("
        ),
        sql_sanitizers=re.compile(
            r"(?i)\b(?:intval|floatval|mysqli_real_escape_string)\s*\(|\(\s*(?:int|float)\s*\)"
            r"|->(?:quote|real_escape_string|escape)\s*\("
        ),
        newline_ends=False,
    ),
    "java": Lang(
        code="JAVA",
        assign=re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\+?=(?!=)\s*"),
        ident=_C_IDENT,
        lone=_C_LONE,
        sources=re.compile(
            r"\.(?:getParameter|getHeader|getQueryString|getParameterValues|getParameterMap)\s*\("
        ),
        sanitizers=re.compile(
            r"\b(?:Integer\.parseInt|Integer\.valueOf|Long\.parseLong|Long\.valueOf|UUID\.fromString"
            r"|FilenameUtils\.getName|Encode\.for\w+|URLEncoder\.encode)\s*\("
            r"|\bescape(?:Html|Html4|Xml|Java)\w*\s*\(|\.getFileName\s*\(|\bsanitize\w*\s*\("
        ),
        sql_sanitizers=re.compile(r"\b(?:Integer\.parseInt|Integer\.valueOf|Long\.parseLong|Long\.valueOf)\s*\("),
        newline_ends=False,
    ),
    "go": Lang(
        code="GO",
        assign=re.compile(r"(?<![\w.])([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?::=|\+?=(?!=))\s*"),
        ident=_C_IDENT,
        lone=_C_LONE,
        sources=re.compile(
            r"\.URL\.Query\s*\(\s*\)|\.(?:FormValue|PostFormValue)\s*\(|\bmux\.Vars\s*\("
            r"|\bc\.(?:Query|Param|PostForm|DefaultQuery)\s*\(|\bchi\.URLParam\s*\("
        ),
        sanitizers=re.compile(
            r"\bstrconv\.(?:Atoi|Parse\w+)\s*\(|\b(?:filepath|path)\.Base\s*\(|\bhtml\.EscapeString\s*\("
            r"|\btemplate\.(?:HTMLEscapeString|JSEscapeString)\s*\(|\burl\.(?:QueryEscape|PathEscape)\s*\("
        ),
        sql_sanitizers=re.compile(r"\bstrconv\.(?:Atoi|Parse\w+)\s*\("),
        newline_ends=True,
    ),
}
LANGS["typescript"] = LANGS["javascript"]
_GO_NO_TAINT = {"err", "ok", "_"}  # second results of multi-value assignments carry no request data
_KEYWORDS = {"return", "typeof", "new", "await", "yield", "case", "else", "var", "let", "const", "in", "of"}


@dataclass
class Assign:
    name: str
    off: int
    rhs: Span | None
    scope: Span
    forced: bool = False  # tainted by declaration (e.g. an annotated request parameter)
    taint: bool | None = None  # memo
    level: int | None = None  # memo


@dataclass(frozen=True)
class Call:
    start: int
    open: int
    close: int
    args: tuple[Span, ...]
    match: re.Match[str]


class Ctx:
    def __init__(self, language: str, text: str, rel_path: str) -> None:
        self.language = language
        self.lang = LANGS[language]
        self.rel_path = rel_path
        lexed = lex(text, language)
        self.text, self.skel, self.kinds = lexed.text, lexed.skel, lexed.kinds
        self.lines = text.split("\n")
        self._starts = [0]
        for line in self.lines[:-1]:
            self._starts.append(self._starts[-1] + len(line) + 1)
        self.findings: list[Finding] = []
        self._fns: list[tuple[int, int, str, int]] = []  # start, end, header, parent index
        self._fn_starts: list[int] = []
        self.assigns: dict[str, list[Assign]] = {}
        self.assign_list: list[Assign] = []
        self._blocks()
        self._collect_assigns()

    # -- positions and findings ----------------------------------------------------------------
    def line_of(self, off: int) -> int:
        return bisect_right(self._starts, off)

    def col_of(self, off: int) -> int:
        return off - self._starts[self.line_of(off) - 1]

    def line_skel(self, off: int) -> str:
        line = self.line_of(off)
        start = self._starts[line - 1]
        return self.skel[start : start + len(self.lines[line - 1])]

    def add(
        self, kind: str, off: int, confidence: Confidence = Confidence.MEDIUM, detail: str = "", *,
        severity: Severity | None = None, cwe: str | None = None, mask: Span | None = None,
    ) -> None:
        self.findings.append(
            make_finding(
                rule(self.lang.code, kind), self.rel_path, self.line_of(off), self.lines,
                component=Component.UNKNOWN, confidence=confidence, severity=severity, detail=detail,
                cwe=cwe, mask=mask,
            )
        )

    def add_level(self, kind: str, off: int, level: int, what: str, **kw: object) -> None:
        """Finding whose confidence follows the taint level of the value reaching ``what``."""
        if level == TAINTED:
            self.add(kind, off, Confidence.HIGH, f"Request-controlled data reaches {what}.", **kw)  # type: ignore[arg-type]
        elif level == DYNAMIC:
            self.add(
                kind, off, Confidence.LOW,
                f"Non-constant data reaches {what}; its origin was not traced to a request source.",
                **kw,  # type: ignore[arg-type]
            )

    # -- text access ---------------------------------------------------------------------------
    def t(self, span: Span) -> str:
        return self.text[span[0] : span[1]]

    def s(self, span: Span) -> str:
        return self.skel[span[0] : span[1]]

    def find(self, pattern: str, flags: int = 0) -> Iterator[re.Match[str]]:
        return rx(pattern, flags).finditer(self.skel)

    def has(self, pattern: str) -> bool:
        return rx(pattern).search(self.skel) is not None

    def lit(self, span: Span) -> str | None:
        """Value of ``span`` when it is exactly one plain (non-interpolated) string literal."""
        a, b = self._trim(*span)
        if b - a >= 2 and _LIT_FULL.fullmatch(self.skel, a, b):
            return self.text[a + 1 : b - 1]
        return None

    def lead(self, span: Span) -> str | None:
        """Static text at the start of an expression that begins with a string literal."""
        a, b = self._trim(*span)
        if a < b and self.skel[a] in "\"'`":
            m = _FILL_RUN.match(self.skel, a + 1, b)
            return self.text[a + 1 : m.end()] if m else ""
        return None

    def lit_text(self, span: Span) -> str:
        """All static string content inside ``span`` joined by spaces."""
        return " ".join(self.text[m.start() : m.end()] for m in _FILL_RUN.finditer(self.skel, span[0], span[1]))

    def lit_find(self, pattern: str, flags: int = 0) -> Iterator[re.Match[str]]:
        """Matches of a text pattern that starts with a quote, only where a literal really starts."""
        for m in rx(pattern, flags).finditer(self.text):
            if self.kinds[m.start()] == STRING and self.skel[m.start()] in "\"'`":
                yield m

    def code_at(self, off: int) -> bool:
        return self.kinds[off] == CODE

    def _trim(self, a: int, b: int) -> Span:
        sk = self.skel
        while a < b and sk[a] in " \t\r\n":
            a += 1
        while b > a and sk[b - 1] in " \t\r\n":
            b -= 1
        return a, b

    # -- structure -----------------------------------------------------------------------------
    def _blocks(self) -> None:
        sk = self.skel
        stack: list[tuple[int, str, bool]] = []
        fns: list[tuple[int, int, str]] = []
        for m in _BRACE.finditer(sk):
            i = m.start()
            if sk[i] == "{":
                lo = max(0, i - 400)
                lo = max(sk.rfind(";", lo, i), sk.rfind("{", lo, i), sk.rfind("}", lo, i), lo - 1) + 1
                header = sk[lo:i]
                is_fn = (
                    not (i and sk[i - 1] == "$") and not _CTRL.match(header) and ("(" in header or "=>" in header)
                )
                stack.append((i, header, is_fn))
            elif stack:
                start, header, is_fn = stack.pop()
                if is_fn:
                    fns.append((start, i + 1, header))
        fns.extend((start, len(sk), header) for start, header, is_fn in stack if is_fn)
        fns.sort()
        open_idx: list[int] = []
        for idx, (start, end, header) in enumerate(fns):
            while open_idx and fns[open_idx[-1]][1] <= start:
                open_idx.pop()
            self._fns.append((start, end, header, open_idx[-1] if open_idx else -1))
            open_idx.append(idx)
        self._fn_starts = [f[0] for f in self._fns]

    def _fn_index(self, off: int) -> int:
        idx = bisect_right(self._fn_starts, off) - 1
        while idx >= 0 and self._fns[idx][1] <= off:
            idx = self._fns[idx][3]
        return idx

    def scope_of(self, off: int) -> Span:
        idx = self._fn_index(off)
        return (self._fns[idx][0], self._fns[idx][1]) if idx >= 0 else (0, len(self.skel) + 1)

    def fn_name(self, off: int) -> str:
        """Name of the innermost named function-like block around ``off`` ('' when unknown)."""
        idx = self._fn_index(off)
        while idx >= 0:
            m = _FN_NAME.search(self._fns[idx][2])
            name = next((g for g in m.groups() if g), "") if m else ""
            if name and name not in ("function", "func", "if", "for", "while", "switch", "catch"):
                return name
            idx = self._fns[idx][3]
        return ""

    def block_after(self, off: int) -> Span | None:
        """The brace block opening at the first ``{`` after ``off``."""
        start = self.skel.find("{", off)
        if start < 0:
            return None
        depth = 0
        for m in _BRACE.finditer(self.skel, start):
            depth += 1 if m.group() == "{" else -1
            if depth == 0:
                return start, m.end()
        return start, len(self.skel)

    def stmt_end(self, pos: int, limit: int = 3000) -> int:
        """End of the expression starting at ``pos``: ``;``, a top-level ``,``, a closing bracket or a line end."""
        sk = self.skel
        stop = min(len(sk), pos + limit)
        depth = 0
        for m in _STMT.finditer(sk, pos, stop):
            c = m.group()
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    return m.start()
                depth -= 1
            elif depth:
                continue
            elif c != "\n":
                return m.start()
            elif self.lang.newline_ends:
                before = sk[pos : m.start()].rstrip()
                after = sk[m.end() : m.end() + 200].lstrip()
                if before and before[-1] in _CONTINUE_PREV:
                    continue
                if after and after[0] in _CONTINUE_NEXT and not after.startswith(("//", "/*")):
                    continue
                return m.start()
        return stop

    def args(self, open_paren: int, limit: int = 6000) -> tuple[tuple[Span, ...], int | None]:
        sk = self.skel
        depth = 0
        start = open_paren + 1
        out: list[Span] = []
        for m in _ARG.finditer(sk, open_paren, min(len(sk), open_paren + limit)):
            c = m.group()
            if c in "([{":
                depth += 1
            elif c == ",":
                if depth == 1:
                    out.append(self._trim(start, m.start()))
                    start = m.end()
            else:
                depth -= 1
                if depth == 0:
                    last = self._trim(start, m.start())
                    if last[0] < last[1]:
                        out.append(last)
                    return tuple(out), m.start()
        return (), None

    def calls(self, pattern: str) -> Iterator[Call]:
        """Calls whose callee matches ``pattern`` (a skeleton regex), with their argument spans."""
        generics = r"(?:<[\w$<>\[\], .|]*>)?" if self.lang.code == "JS" else ""
        for m in rx("(?:" + pattern + ")" + generics + r"\s*\(").finditer(self.skel):
            open_paren = m.end() - 1
            args, close = self.args(open_paren)
            if close is not None:
                yield Call(m.start(), open_paren, close, args, m)

    # -- assignments and taint -----------------------------------------------------------------
    def _add_assign(self, name: str, off: int, rhs: Span | None, scope: Span | None = None, forced: bool = False) -> None:
        item = Assign(name, off, rhs, scope or self.scope_of(off), forced)
        self.assigns.setdefault(name, []).append(item)
        self.assign_list.append(item)

    def _collect_assigns(self) -> None:
        sk = self.skel
        for m in self.lang.assign.finditer(sk):
            end = self.stmt_end(m.end())
            for name in m.group(1).split(","):
                name = name.strip()
                if name and name not in _KEYWORDS and not (self.lang.code == "GO" and name in _GO_NO_TAINT):
                    self._add_assign(name, m.start(1), (m.end(), end))
        if self.lang.code == "JS":  # const { a, b: c } = source
            for m in rx(r"(?:const|let|var)\s*\{([^{}=]*)\}\s*=\s*").finditer(sk):
                end = self.stmt_end(m.end())
                for part in m.group(1).split(","):
                    name = part.split(":")[-1].strip()
                    if _C_LONE.fullmatch(name):
                        self._add_assign(name, m.start(), (m.end(), end))
        if self.lang.code == "JAVA":
            pattern = (
                r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)\b(?:\s*\([^()]*\))?"
                r"\s+(?:final\s+)?[\w.]+(?:<[^<>()]*>)?(?:\[\])?\s+([A-Za-z_]\w*)\s*[,)]"
            )
            for m in rx(pattern).finditer(sk):
                brace, semi = sk.find("{", m.end()), sk.find(";", m.end())
                if brace < 0 or 0 <= semi < brace:
                    continue
                self._add_assign(m.group(1), m.start(), None, self.block_after(m.end()), forced=True)
        self.assign_list.sort(key=lambda a: a.off)
        for items in self.assigns.values():
            items.sort(key=lambda a: a.off)

    def visible(self, name: str, off: int) -> list[Assign]:
        return [a for a in self.assigns.get(name, ()) if a.off < off and a.scope[0] <= off < a.scope[1]]

    def assigned_name(self, off: int) -> str:
        """Name of the variable whose assigned expression contains ``off`` ('' when none)."""
        idx = bisect_right(self.assign_list, off, key=lambda a: a.off) - 1
        for item in reversed(self.assign_list[max(0, idx - 8) : idx + 1]):
            if item.rhs and item.rhs[0] <= off < item.rhs[1]:
                return item.name
        return ""

    def _assign_tainted(self, item: Assign) -> bool:
        if item.taint is None:
            item.taint = False  # guards against cycles
            item.taint = item.forced or (item.rhs is not None and self.tainted(item.rhs, item.off))
        return item.taint

    def tainted(self, span: Span, off: int | None = None) -> bool:
        """True when ``span`` contains a request source or a variable traced back to one."""
        a, b = span
        off = a if off is None else off
        s = self.skel[a:b]
        if self.lang.sanitizers.search(s):
            return False
        if self.lang.sources.search(s):
            return True
        if self.lang.text_sources and self.lang.text_sources.search(self.text[a:b]) and self.code_at(a):
            return True
        return any(
            self._assign_tainted(item)
            for name in set(self.lang.ident.findall(s))
            for item in self.visible(name, off)
        )

    def lone_name(self, span: Span) -> str:
        a, b = self._trim(*span)
        return self.skel[a:b] if self.lang.lone.fullmatch(self.skel, a, b) else ""

    def resolved(self, span: Span, off: int | None = None) -> list[Span]:
        """``span`` itself plus, for a lone variable, the expressions assigned to it."""
        name = self.lone_name(span)
        if not name:
            return [span]
        off = span[0] if off is None else off
        return [span] + [a.rhs for a in self.visible(name, off) if a.rhs]

    def level(self, span: Span, off: int | None = None, _depth: int = 0) -> int:
        """CONST, DYNAMIC or TAINTED for the value of ``span``."""
        a, b = self._trim(*span)
        if a >= b:
            return CONST
        off = a if off is None else off
        if self.tainted((a, b), off):
            return TAINTED
        if is_const(self.skel[a:b]) or self.lang.sanitizers.search(self.skel, a, b):
            return CONST
        name = self.lone_name((a, b))
        if name and _depth < 4:
            items = self.visible(name, off)
            if items:
                best = CONST
                for item in items:
                    if item.level is None:
                        item.level = DYNAMIC if item.rhs is None else self.level(item.rhs, item.off, _depth + 1)
                    best = max(best, item.level)
                return best
        return DYNAMIC

    def built_sql(self, span: Span, off: int | None = None, _depth: int = 0) -> int:
        """TAINTED/DYNAMIC when ``span`` is SQL text assembled with non-constant parts, else CONST."""
        a, b = self._trim(*span)
        if a >= b:
            return CONST
        off = a if off is None else off
        s = self.skel[a:b]
        if FILL in s or '""' in s or "''" in s:
            if is_const(s) or not _SQL.search(self.lit_text((a, b))):
                return CONST
            if self.tainted((a, b), off):
                return TAINTED
            return CONST if self.lang.sql_sanitizers.search(s) else DYNAMIC
        name = self.lone_name((a, b))
        if name and _depth < 3:
            items = [i for i in self.visible(name, off) if i.rhs]
            best = max((self.built_sql(i.rhs, i.off, _depth + 1) for i in items), default=CONST)
            if best == CONST and any(_SQL.search(self.lit_text(i.rhs)) for i in items if i.rhs):
                # SQL text in a variable that also receives a request value (sql += input)
                return TAINTED if any(self._assign_tainted(i) for i in items) else CONST
            return best
        return CONST

    def sec_context(self, off: int) -> bool:
        """The value at ``off`` is used for something named like a token, key, password, salt..."""
        return bool(
            SEC_NAME.search(self.line_skel(off))
            or SEC_NAME.search(self.assigned_name(off))
            or SEC_NAME.search(self.fn_name(off))
        )
