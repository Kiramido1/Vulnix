"""A small recursive-descent HCL2 parser (the subset Terraform configuration uses). No external library.

Parses blocks with labels, nested blocks and attributes. Literal values become Python values (str, int,
float, bool, None, list, dict); string templates keep their ``${...}`` text verbatim; anything that needs
evaluation (references, operators, conditionals, ``for`` expressions) becomes an opaque ``Expr`` holding the
raw source. A function call keeps its name and parsed arguments so ``jsonencode({...})`` can be inspected.

Limits: nothing is evaluated (no variables, locals, modules, functions); ``<<-`` heredocs are dedented but
template directives inside strings are not interpreted.
"""

from __future__ import annotations

import re
import textwrap
from dataclasses import dataclass, field
from typing import Any


class ParseError(ValueError):
    """Syntax error; the message carries the line number but never file content."""


@dataclass
class Expr:
    raw: str
    func: str | None = None  # set for a plain function call such as jsonencode(...)
    args: list[Any] = field(default_factory=list)


Value = str | int | float | bool | None | list[Any] | dict[str, Any] | Expr


@dataclass
class Block:
    type: str
    labels: list[str]
    attrs: dict[str, Value] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)
    line: int = 1
    attr_lines: dict[str, int] = field(default_factory=dict)


@dataclass
class _Tok:
    kind: str  # ident | number | string | heredoc | punct | newline | eof
    value: Any
    line: int
    start: int
    end: int


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_NUMBER = re.compile(r"\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")
_HEREDOC = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n")
_PUNCT3 = ("...",)
_PUNCT2 = ("==", "!=", "<=", ">=", "&&", "||", "=>", "::")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}
_CLOSERS = {"(": ")", "[": "]", "{": "}"}


def _lex_string(src: str, pos: int, line: int) -> tuple[str, int]:
    """Read a quoted string starting after the opening quote; returns (value, index after closing quote)."""
    out: list[str] = []
    i = pos
    while i < len(src):
        ch = src[i]
        if ch == '"':
            return "".join(out), i + 1
        if ch == "\n":
            break
        if ch == "\\" and i + 1 < len(src):
            out.append(_ESCAPES.get(src[i + 1], "\\" + src[i + 1]))
            i += 2
        elif ch in "$%" and src.startswith("{", i + 1) and not (i > 0 and src[i - 1] == ch):
            end = _skip_template(src, i + 2, line)
            out.append(src[i:end])
            i = end
        else:
            out.append(ch)
            i += 1
    raise ParseError(f"unterminated string starting on line {line}")


def _skip_template(src: str, pos: int, line: int) -> int:
    """Skip a ``${ ... }`` sequence (may contain nested braces and quoted strings)."""
    depth, i = 1, pos
    while i < len(src):
        ch = src[i]
        if ch == '"':
            _, i = _lex_string(src, i + 1, line)
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        elif ch == "\n":
            break
        i += 1
    raise ParseError(f"unterminated template sequence on line {line}")


def tokenize(src: str) -> list[_Tok]:
    toks: list[_Tok] = []
    i, line, n = 0, 1, len(src)
    while i < n:
        ch = src[i]
        if ch == "\n":
            toks.append(_Tok("newline", "\n", line, i, i + 1))
            line += 1
            i += 1
        elif ch in " \t\r﻿":
            i += 1
        elif ch == "#" or src.startswith("//", i):
            end = src.find("\n", i)
            i = n if end < 0 else end
        elif src.startswith("/*", i):
            end = src.find("*/", i + 2)
            if end < 0:
                raise ParseError(f"unterminated comment starting on line {line}")
            line += src.count("\n", i, end)
            i = end + 2
        elif ch == '"':
            value, end = _lex_string(src, i + 1, line)
            toks.append(_Tok("string", value, line, i, end))
            i = end
        elif m := _HEREDOC.match(src, i):
            body_start, start_line = m.end(), line
            closing = re.compile(rf"^[ \t]*{m.group(2)}[ \t]*\r?$", re.MULTILINE)
            found = closing.search(src, body_start)
            if not found:
                raise ParseError(f"unterminated heredoc starting on line {line}")
            body = src[body_start:found.start()]
            if m.group(1):
                body = textwrap.dedent(body)
            line += src.count("\n", i, found.end())
            toks.append(_Tok("heredoc", body, start_line, i, found.end()))
            i = found.end()
        elif m := _NUMBER.match(src, i):
            text = m.group(0)
            toks.append(_Tok("number", float(text) if re.search(r"[.eE]", text) else int(text), line, i, m.end()))
            i = m.end()
        elif m := _IDENT.match(src, i):
            toks.append(_Tok("ident", m.group(0), line, i, m.end()))
            i = m.end()
        else:
            for width, table in ((3, _PUNCT3), (2, _PUNCT2)):
                if src[i:i + width] in table:
                    break
            else:
                width = 1
                if ch not in "{}[]()=,.:?!<>+-*/%&|":
                    raise ParseError(f"unexpected character on line {line}")
            toks.append(_Tok("punct", src[i:i + width], line, i, i + width))
            i += width
    toks.append(_Tok("eof", None, line, n, n))
    return toks


class _Parser:
    def __init__(self, src: str) -> None:
        self.src = src
        self.toks = tokenize(src)
        self.pos = 0

    def peek(self, offset: int = 0) -> _Tok:
        return self.toks[min(self.pos + offset, len(self.toks) - 1)]

    def is_punct(self, value: str, offset: int = 0) -> bool:
        tok = self.peek(offset)
        return tok.kind == "punct" and tok.value == value

    def expect(self, value: str) -> _Tok:
        tok = self.peek()
        if not (tok.kind == "punct" and tok.value == value):
            raise ParseError(f"expected '{value}' on line {tok.line}")
        self.pos += 1
        return tok

    def skip_newlines(self) -> None:
        while self.peek().kind == "newline":
            self.pos += 1

    # -- structure -----------------------------------------------------------------------------
    def body(self, block: Block, *, top: bool) -> None:
        while True:
            self.skip_newlines()
            tok = self.peek()
            if tok.kind == "eof":
                if not top:
                    raise ParseError(f"unclosed block '{block.type}' opened on line {block.line}")
                return
            if not top and self.is_punct("}"):
                return
            if tok.kind not in ("ident", "string"):
                raise ParseError(f"expected an attribute or block name on line {tok.line}")
            self.pos += 1
            name = str(tok.value)
            if self.is_punct("="):
                self.pos += 1
                block.attrs[name] = self.expression()
                block.attr_lines[name] = tok.line
                self.end_of_item()
                continue
            labels: list[str] = []
            while self.peek().kind in ("ident", "string"):
                labels.append(str(self.peek().value))
                self.pos += 1
            self.expect("{")
            child = Block(name, labels, line=tok.line)
            self.body(child, top=False)
            self.expect("}")
            block.blocks.append(child)
            self.end_of_item()

    def end_of_item(self) -> None:
        tok = self.peek()
        if tok.kind in ("newline", "eof") or self.is_punct("}"):
            return
        raise ParseError(f"unexpected token after value on line {tok.line}")

    # -- expressions ---------------------------------------------------------------------------
    def span_end(self) -> int:
        """Index of the token that ends the expression starting at ``self.pos``."""
        stack: list[str] = []
        i = self.pos
        while True:
            tok = self.toks[i]
            if tok.kind == "eof":
                if stack:
                    raise ParseError(f"unclosed '{stack[-1]}' in expression near line {tok.line}")
                return i
            if tok.kind == "punct":
                if tok.value in _CLOSERS:
                    stack.append(tok.value)
                elif tok.value in _CLOSERS.values():
                    if not stack:
                        return i
                    if _CLOSERS[stack.pop()] != tok.value:
                        raise ParseError(f"mismatched '{tok.value}' on line {tok.line}")
                elif tok.value == "," and not stack:
                    return i
            elif tok.kind == "newline" and not stack:
                return i
            i += 1

    def matching(self, start: int) -> int:
        depth = 0
        for i in range(start, len(self.toks)):
            tok = self.toks[i]
            if tok.kind == "punct" and tok.value in _CLOSERS:
                depth += 1
            elif tok.kind == "punct" and tok.value in _CLOSERS.values():
                depth -= 1
                if depth == 0:
                    return i
        raise ParseError(f"unclosed bracket on line {self.toks[start].line}")

    def expression(self) -> Value:
        start, end = self.pos, self.span_end()
        if end == start:
            raise ParseError(f"missing value on line {self.peek().line}")
        first = self.toks[start]
        raw = self.src[first.start:self.toks[end - 1].end]
        single = end - start == 1
        value: Value
        if single and first.kind in ("string", "heredoc", "number"):
            value = first.value
        elif single and first.kind == "ident" and first.value in ("true", "false", "null"):
            value = {"true": True, "false": False, "null": None}[first.value]
        elif end - start == 2 and self.is_punct("-") and self.toks[start + 1].kind == "number":
            value = -self.toks[start + 1].value
        elif first.kind == "punct" and first.value in "[{" and self.matching(start) == end - 1:
            if self.toks[start + 1].kind == "ident" and self.toks[start + 1].value == "for":
                value = Expr(raw)
            else:
                self.pos = start + 1
                return self.collection(first.value)
        elif (first.kind == "ident" and self.is_punct("(", 1) and self.matching(start + 1) == end - 1):
            self.pos = start + 2
            args: list[Any] = []
            while True:
                self.skip_newlines()
                if self.is_punct(")"):
                    break
                args.append(self.expression())
                self.skip_newlines()
                if self.is_punct(",") or self.is_punct("..."):
                    self.pos += 1
            value = Expr(raw, func=str(first.value), args=args)
        else:
            value = Expr(raw)
        self.pos = end
        return value

    def collection(self, opener: str) -> Value:
        """Parse a tuple ``[...]`` or object ``{...}``; ``self.pos`` is just after the opener."""
        items: list[Any] = []
        obj: dict[str, Any] = {}
        while True:
            self.skip_newlines()
            if self.is_punct(_CLOSERS[opener]):
                self.pos += 1
                return items if opener == "[" else obj
            if opener == "[":
                items.append(self.expression())
            else:
                tok = self.peek()
                if tok.kind in ("ident", "string", "number"):
                    key = str(tok.value)
                    self.pos += 1
                elif self.is_punct("("):
                    close = self.matching(self.pos)
                    key = self.src[tok.start:self.toks[close].end]
                    self.pos = close + 1
                else:
                    raise ParseError(f"invalid object key on line {tok.line}")
                if not (self.is_punct("=") or self.is_punct(":")):
                    raise ParseError(f"expected '=' or ':' after object key on line {tok.line}")
                self.pos += 1
                obj[key] = self.expression()
            if self.is_punct(","):
                self.pos += 1


def parse_hcl(text: str) -> list[Block]:
    """Parse HCL source into top-level blocks. Top-level attributes (as in *.tfvars) are collected into a
    synthetic leading block of type ``""`` when present. Raises ``ParseError`` on a syntax error."""
    parser = _Parser(text)
    root = Block("", [])
    parser.body(root, top=True)
    return ([root] if root.attrs else []) + root.blocks
