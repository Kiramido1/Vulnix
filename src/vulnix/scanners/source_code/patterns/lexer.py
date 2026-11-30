"""Character classifier for C-like languages (JavaScript/TypeScript, PHP, Java, Go).

Every character of the file is classified as code, comment or string literal. Two results:

* ``kinds``  one byte per character: ``CODE``, ``COMMENT`` or ``STRING``;
* ``skel``   the *skeleton*: same length and same line breaks as the source, comments replaced by
  spaces and string literal contents replaced by ``FILL`` (the quote characters stay). Dynamic
  parts of strings (JS ``${...}``, PHP ``$var`` / ``{$expr}``) stay visible as code.

Rules match the skeleton, so text inside comments and plain string literals can never match, and
read literal values from the original text at the same offsets. The lexer never raises: an
unterminated literal simply ends at the line end (or the end of the file where the language
allows multi-line literals).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

CODE, COMMENT, STRING = 0, 1, 2
FILL = "\x00"

_NOT_NL = re.compile(r"[^\n]")
_DQ = re.compile(r'(?:[^"\\\n]|\\[\s\S])*')
_SQ = re.compile(r"(?:[^'\\\n]|\\[\s\S])*")
_SQ_MULTI = re.compile(r"(?:[^'\\]|\\[\s\S])*")
_TEMPLATE = re.compile(r"\\[\s\S]|`|\$\{")
_TEXT_BLOCK = re.compile(r'\\[\s\S]|"""')
_JS_REGEX = re.compile(r"/(?![/*])(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-zA-Z]*")
_SPECIAL = {
    "javascript": re.compile(r"[\"'`/{}]"),
    "typescript": re.compile(r"[\"'`/{}]"),
    "java": re.compile(r"[\"'/]"),
    "go": re.compile(r"[\"'`/]"),
}
_PHP_SPECIAL = re.compile(r"[\"'`/#?<]")
_PHP_INTERP = {
    '"': re.compile(r'\\[\s\S]|"|\$[A-Za-z_]\w*|\{\$|\$\{'),
    "`": re.compile(r"\\[\s\S]|`|\$[A-Za-z_]\w*|\{\$|\$\{"),
    None: re.compile(r"\\[\s\S]|\$[A-Za-z_]\w*|\{\$|\$\{"),
}
_HEREDOC = re.compile(r"<<<[ \t]*([\"']?)([A-Za-z_]\w*)\1[ \t]*\r?\n")
_REGEX_PREV = set("(,=:[!&|?{;")
_REGEX_WORDS = {"return", "typeof", "case", "in", "of", "void", "delete", "throw", "do", "else", "yield", "await"}


@dataclass(frozen=True)
class Lexed:
    text: str
    skel: str
    kinds: bytes


class _Lexer:
    def __init__(self, text: str, lang: str) -> None:
        self.t = text
        self.n = len(text)
        self.lang = lang
        self.out = list(text)
        self.kinds = bytearray(self.n)

    # -- marking -------------------------------------------------------------------------------
    def _kind(self, a: int, b: int, kind: int) -> None:
        b = min(b, self.n)
        if b > a:
            self.kinds[a:b] = bytes([kind]) * (b - a)

    def _fill(self, a: int, b: int, kind: int) -> None:
        b = min(b, self.n)
        if b > a:
            self.kinds[a:b] = bytes([kind]) * (b - a)
            self.out[a:b] = _NOT_NL.sub(" " if kind == COMMENT else FILL, self.t[a:b])

    def _string(self, a: int, b: int, closed: bool) -> None:
        """Literal from the opening quote at ``a`` to ``b`` (exclusive); quote characters stay visible."""
        self._kind(a, b, STRING)
        self._fill(a + 1, b - 1 if closed else b, STRING)

    # -- shared pieces -------------------------------------------------------------------------
    def _line_comment(self, i: int, php: bool = False) -> int:
        j = self.t.find("\n", i)
        j = self.n if j < 0 else j
        if php:
            k = self.t.find("?>", i, j)
            j = k if k >= 0 else j
        self._fill(i, j, COMMENT)
        return j

    def _block_comment(self, i: int) -> int:
        j = self.t.find("*/", i + 2)
        j = self.n if j < 0 else j + 2
        self._fill(i, j, COMMENT)
        return j

    def _quoted(self, i: int, pattern: re.Pattern[str]) -> int:
        j = pattern.match(self.t, i + 1).end()  # type: ignore[union-attr]  # pattern matches empty
        closed = self.t[j : j + 1] == self.t[i]
        end = j + 1 if closed else j
        self._string(i, end, closed)
        return max(end, i + 1)

    # -- JavaScript / TypeScript / Java / Go ---------------------------------------------------
    def _regex_allowed(self, i: int) -> bool:
        j = i - 1
        while j >= 0 and self.t[j] in " \t\r\n":
            j -= 1
        if j < 0:
            return True
        ch = self.t[j]
        if ch in _REGEX_PREV:
            return self.kinds[j] == CODE
        if ch.isalnum() or ch == "_":
            k = j
            while k >= 0 and (self.t[k].isalnum() or self.t[k] in "_$"):
                k -= 1
            return self.t[k + 1 : j + 1] in _REGEX_WORDS
        return False

    def _template(self, seg: int, opened: bool, stack: list[int]) -> int:
        """Scan template literal text from ``seg``; stops after the closing backtick or after ``${``."""
        t = self.t
        start = seg + 1 if opened else seg
        p = start
        while True:
            m = _TEMPLATE.search(t, p)
            if m is None:
                self._kind(seg, self.n, STRING)
                self._fill(start, self.n, STRING)
                return self.n
            if m.group() == "`":
                self._kind(seg, m.end(), STRING)
                self._fill(start, m.start(), STRING)
                return m.end()
            if m.group() == "${":
                self._kind(seg, m.start(), STRING)
                self._fill(start, m.start(), STRING)
                stack.append(0)
                return m.end()
            p = m.end()

    def run_c(self) -> None:
        t, n, lang = self.t, self.n, self.lang
        js = lang in ("javascript", "typescript")
        special = _SPECIAL[lang]
        stack: list[int] = []  # brace depth inside each open template interpolation
        i = 0
        while i < n:
            m = special.search(t, i)
            if m is None:
                break
            i = m.start()
            c = t[i]
            if c == "/":
                nxt = t[i + 1 : i + 2]
                if nxt == "/":
                    i = self._line_comment(i)
                elif nxt == "*":
                    i = self._block_comment(i)
                elif js and self._regex_allowed(i) and (rm := _JS_REGEX.match(t, i)):
                    self._string(i, rm.end(), True)
                    i = rm.end()
                else:
                    i += 1
            elif c == '"':
                if lang == "java" and t.startswith('"""', i):
                    i = self._text_block(i)
                else:
                    i = self._quoted(i, _DQ)
            elif c == "'":
                i = self._quoted(i, _SQ)
            elif c == "`":
                if js:
                    i = self._template(i, True, stack)
                else:  # Go raw string
                    j = t.find("`", i + 1)
                    end = n if j < 0 else j + 1
                    self._string(i, end, j >= 0)
                    i = end
            elif c == "{":
                if stack:
                    stack[-1] += 1
                i += 1
            else:  # "}"
                if stack and stack[-1] == 0:
                    stack.pop()
                    i = self._template(i + 1, False, stack)
                else:
                    if stack:
                        stack[-1] -= 1
                    i += 1

    def _text_block(self, i: int) -> int:
        p = i + 3
        while True:
            m = _TEXT_BLOCK.search(self.t, p)
            if m is None:
                self._kind(i, self.n, STRING)
                self._fill(i + 3, self.n, STRING)
                self.out[i + 1 : i + 3] = FILL * 2
                return self.n
            if m.group() == '"""':
                self._kind(i, m.end(), STRING)
                # keep one quote on each side so the skeleton shows an ordinary literal
                self._fill(i + 1, m.end() - 1, STRING)
                return m.end()
            p = m.end()

    # -- PHP -----------------------------------------------------------------------------------
    def _php_html(self, a: int) -> int:
        """Inline HTML from ``a`` up to the next open tag; returns the offset of the first PHP character."""
        j = self.t.find("<?", a)
        if j < 0:
            self._fill(a, self.n, STRING)
            return self.n
        self._fill(a, j, STRING)
        if self.t.startswith("<?php", j):
            self.out[j : j + 5] = "     "
            return j + 5
        if self.t.startswith("<?=", j):
            return j + 3  # kept: behaves like ``echo``
        self.out[j : j + 2] = "  "
        return j + 2

    def _php_interp(self, i: int, quote: str | None, limit: int) -> int:
        """Interpolating literal body from ``i`` (after the opening delimiter) up to ``quote`` or ``limit``."""
        t = self.t
        pattern = _PHP_INTERP[quote]
        seg = p = i
        while True:
            m = pattern.search(t, p, limit)
            if m is None:
                self._fill(seg, limit, STRING)
                return limit
            g = m.group()
            if g[0] == "\\":
                p = m.end()
                continue
            self._fill(seg, m.start(), STRING)
            if g == quote:
                self._kind(m.start(), m.end(), STRING)
                return m.end()
            if g in ("{$", "${"):
                depth, j = 1, m.end()
                while j < limit and depth:
                    if t[j] == "{":
                        depth += 1
                    elif t[j] == "}":
                        depth -= 1
                    j += 1
                seg = p = j
            else:
                seg = p = m.end()

    def _heredoc(self, i: int) -> int:
        t = self.t
        m = _HEREDOC.match(t, i)
        if m is None:
            return i + 3
        end = re.compile(r"^[ \t]*" + re.escape(m.group(2)) + r"\b", re.MULTILINE).search(t, m.end())
        body_end = end.start() if end else self.n
        opener_end = m.end() - 1  # the newline stays
        self._fill(i, opener_end, STRING)
        self.out[i] = '"'
        if m.group(1) == "'":
            self._fill(m.end(), body_end, STRING)
        else:
            self._php_interp(m.end(), None, body_end)
        if end is None:
            return self.n
        self._fill(end.start(), end.end(), STRING)
        self.out[end.end() - 1] = '"'
        return end.end()

    def run_php(self) -> None:
        t, n = self.t, self.n
        i = self._php_html(0) if "<?" in t else 0
        while i < n:
            m = _PHP_SPECIAL.search(t, i)
            if m is None:
                break
            i = m.start()
            c = t[i]
            if c == "/":
                nxt = t[i + 1 : i + 2]
                if nxt == "/":
                    i = self._line_comment(i, php=True)
                elif nxt == "*":
                    i = self._block_comment(i)
                else:
                    i += 1
            elif c == "#":
                i = i + 1 if t[i + 1 : i + 2] == "[" else self._line_comment(i, php=True)
            elif c == "'":
                i = self._quoted(i, _SQ_MULTI)
            elif c in '"`':
                self._kind(i, i + 1, STRING)
                i = self._php_interp(i + 1, c, n)
            elif c == "?":
                if t.startswith("?>", i):
                    self.out[i : i + 2] = "; "  # a close tag ends the statement
                    i = self._php_html(i + 2)
                else:
                    i += 1
            else:  # "<"
                i = self._heredoc(i) if t.startswith("<<<", i) else i + 1


def lex(text: str, lang: str) -> Lexed:
    lexer = _Lexer(text, lang)
    if lang == "php":
        lexer.run_php()
    elif lang in _SPECIAL:
        lexer.run_c()
    return Lexed(text, "".join(lexer.out), bytes(lexer.kinds))
