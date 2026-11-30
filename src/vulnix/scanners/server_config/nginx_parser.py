"""NGINX configuration tokenizer and parser (written from scratch, no nginx binary involved).

Handles ';'-terminated directives, '{ }' blocks, single/double quoted strings with escapes, '#' comments
(only at the start of a token, never inside quotes), ``${var}``, regex arguments (including ``{n,m}``
quantifiers that are attached to a word), ``map``/``geo``/``types`` style table blocks, ``if (...)``
blocks and ``*_by_lua_block`` bodies (skipped as raw text). ``include`` is resolved through an injected
loader, with a cycle guard; unresolved includes stay in the tree and are listed in ``NginxTree.notes``.

Limits: the parser is syntactic. It does not know each directive's allowed contexts or arity, and it is
more lenient than nginx itself for unquoted regexes that contain braces.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from vulnix.scanners.server_config.includes import IncludeLoader

MAX_INCLUDE_DEPTH = 16
# Blocks whose children are table entries or foreign syntax, not directives.
RAW_BLOCKS = frozenset({"map", "geo", "types", "charset_map", "split_clients", "match", "upstream"})
_QUANTIFIER = re.compile(r"\{(?:\d+,?\d*|,\d+)\}")  # {3} {1,} {1,2} {,2} - never an empty "{}" block
_NEEDS_QUOTES = re.compile(r"[\s;{}\"']")


class ParseError(ValueError):
    """Syntax error in a configuration file; ``line`` is 1-based."""

    def __init__(self, message: str, line: int, file: str = "") -> None:
        super().__init__(f"{file or '<config>'}:{line}: {message}")
        self.message = message
        self.line = line
        self.file = file


@dataclass
class Directive:
    name: str
    args: list[str] = field(default_factory=list)
    block: list[Directive] | None = None
    line: int = 0
    file: str = ""
    parent: Directive | None = field(default=None, repr=False, compare=False)

    @property
    def text(self) -> str:
        """The directive re-rendered on one line (block bodies elided)."""
        words = [self.name, *(f'"{a}"' if _NEEDS_QUOTES.search(a) or a == "" else a for a in self.args)]
        return " ".join(words) + (" { ... }" if self.block is not None else ";")

    def find(self, name: str) -> list[Directive]:
        """Direct children with this directive name."""
        return [d for d in self.block or [] if d.name == name]

    def first(self, name: str) -> Directive | None:
        found = self.find(name)
        return found[0] if found else None

    def walk(self) -> Iterator[Directive]:
        """Every directive below this one, depth first. Table/raw blocks are yielded but not entered."""
        for child in self.block or []:
            yield child
            if child.block is not None and child.name not in RAW_BLOCKS:
                yield from child.walk()

    def ancestors(self) -> Iterator[Directive]:
        node = self.parent
        while node is not None:
            yield node
            node = node.parent

    def enclosing(self, name: str) -> Directive | None:
        return next((a for a in self.ancestors() if a.name == name), None)


@dataclass
class NginxTree:
    root: Directive  # synthetic 'main' block holding the top-level directives
    file: str = ""
    notes: list[str] = field(default_factory=list)
    included: list[str] = field(default_factory=list)  # files merged in through include

    @property
    def directives(self) -> list[Directive]:
        return self.root.block or []

    def find(self, name: str) -> list[Directive]:
        """Every directive with this name anywhere in the tree (document order)."""
        return [d for d in self.root.walk() if d.name == name]

    @property
    def unresolved_includes(self) -> list[Directive]:
        return self.find("include")


def effective(block: Directive, name: str) -> list[Directive]:
    """Directives ``name`` in force inside ``block``: those of the nearest level that defines any.

    This is NGINX inheritance for ordinary directives *and* for array directives such as ``add_header``
    and ``proxy_set_header``: a level that defines at least one of them inherits none from above.
    """
    return effective_any(block, (name,))


def effective_any(block: Directive, names: tuple[str, ...]) -> list[Directive]:
    """Like ``effective`` for a directive family that is inherited as one unit (e.g. allow + deny)."""
    node: Directive | None = block
    while node is not None:
        found = [d for d in node.block or [] if d.name in names]
        if found:
            return found
        node = node.parent
    return []


def effective_value(block: Directive, name: str, default: str | None = None) -> str | None:
    """First argument of the effective single-valued directive, or ``default`` when it is not set."""
    found = effective(block, name)
    return found[-1].args[0] if found and found[-1].args else default


# -- tokenizer -------------------------------------------------------------------------------------
@dataclass
class _Token:
    kind: str  # 'word' | ';' | '{' | '}'
    value: str
    line: int


class _Lexer:
    def __init__(self, text: str, file: str) -> None:
        self.text = text
        self.file = file
        self.pos = 0
        self.line = 1

    def _skip_space_and_comments(self) -> None:
        text, n = self.text, len(self.text)
        while self.pos < n:
            ch = text[self.pos]
            if ch == "\n":
                self.line += 1
                self.pos += 1
            elif ch in " \t\r﻿":
                self.pos += 1
            elif ch == "#":
                end = text.find("\n", self.pos)
                self.pos = n if end == -1 else end
            else:
                return

    def next(self) -> _Token | None:
        self._skip_space_and_comments()
        if self.pos >= len(self.text):
            return None
        ch = self.text[self.pos]
        if ch in ";{}":
            self.pos += 1
            return _Token(ch, ch, self.line)
        if ch in "\"'":
            return self._quoted(ch)
        return self._bare()

    def _quoted(self, quote: str) -> _Token:
        start_line = self.line
        self.pos += 1
        out: list[str] = []
        text, n = self.text, len(self.text)
        while self.pos < n:
            ch = text[self.pos]
            if ch == "\\" and self.pos + 1 < n:
                nxt = text[self.pos + 1]
                out.append(nxt if nxt in "\"'\\" else ch + nxt)
                if nxt == "\n":
                    self.line += 1
                self.pos += 2
                continue
            if ch == quote:
                self.pos += 1
                return _Token("word", "".join(out), start_line)
            if ch == "\n":
                self.line += 1
            out.append(ch)
            self.pos += 1
        raise ParseError("unterminated quoted string", start_line, self.file)

    def _bare(self) -> _Token:
        start, start_line = self.pos, self.line
        text, n = self.text, len(self.text)
        while self.pos < n:
            ch = text[self.pos]
            if ch == "\\" and self.pos + 1 < n:
                self.pos += 2  # escaped character stays part of the word, backslash kept (regexes)
                continue
            if ch in " \t\r\n;}":
                break
            if ch == "{":
                if self.pos > start and text[self.pos - 1] == "$":
                    end = text.find("}", self.pos)  # ${var}
                    if end != -1:
                        self.pos = end + 1
                        continue
                quant = _QUANTIFIER.match(text, self.pos)
                if quant and self.pos > start:  # regex quantifier glued to a word: \d{3}, a{1,2}
                    self.pos = quant.end()
                    continue
                break
            self.pos += 1
        return _Token("word", text[start:self.pos], start_line)

    def skip_raw_block(self, open_line: int) -> None:
        """Consume a lua block body up to its matching '}' (strings and '--' comments are honoured)."""
        depth = 1
        text, n = self.text, len(self.text)
        while self.pos < n:
            ch = text[self.pos]
            if ch == "\n":
                self.line += 1
            elif ch in "\"'":
                self.pos += 1
                while self.pos < n and text[self.pos] != ch and text[self.pos] != "\n":
                    self.pos += 2 if text[self.pos] == "\\" else 1
                self.pos += 1  # closing quote
                continue
            elif text.startswith("--", self.pos) and not text.startswith("--[", self.pos):
                end = text.find("\n", self.pos)
                self.pos = n if end == -1 else end
                continue
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    self.pos += 1
                    return
            self.pos += 1
        raise ParseError("unbalanced braces: lua block is never closed", open_line, self.file)


# -- parser ----------------------------------------------------------------------------------------
class _Parser:
    def __init__(self, loader: IncludeLoader | None, tree: NginxTree) -> None:
        self.loader = loader
        self.tree = tree

    def parse_file(self, text: str, file: str, parent: Directive, stack: tuple[str, ...]) -> list[Directive]:
        lexer = _Lexer(text, file)
        return self._block(lexer, parent, stack, open_line=None)

    def _block(self, lexer: _Lexer, parent: Directive, stack: tuple[str, ...],
               open_line: int | None) -> list[Directive]:
        out: list[Directive] = []
        words: list[_Token] = []
        while True:
            tok = lexer.next()
            if tok is None:
                if words:
                    raise ParseError(f"unexpected end of file after '{words[0].value}', expecting ';' or '{{'",
                                     words[0].line, lexer.file)
                if open_line is not None:
                    raise ParseError("unbalanced braces: block opened here is never closed", open_line, lexer.file)
                return out
            if tok.kind == "word":
                words.append(tok)
                continue
            if tok.kind == "}":
                if words:
                    raise ParseError(f"directive '{words[0].value}' is not terminated by ';'", words[0].line,
                                     lexer.file)
                if open_line is None:
                    raise ParseError("unbalanced braces: unexpected '}'", tok.line, lexer.file)
                return out
            if not words:
                if tok.kind == ";":
                    continue  # stray ';' is harmless
                raise ParseError("unexpected '{' without a directive name", tok.line, lexer.file)
            node = Directive(words[0].value, [w.value for w in words[1:]], None, words[0].line, lexer.file, parent)
            words = []
            if tok.kind == "{":
                node.block = []
                if node.name.endswith("_by_lua_block"):
                    lexer.skip_raw_block(tok.line)
                else:
                    node.block = self._block(lexer, node, stack, open_line=tok.line)
                out.append(node)
            elif node.name == "include" and node.args:
                out.extend(self._include(node, parent, stack))
            else:
                out.append(node)

    def _include(self, node: Directive, parent: Directive, stack: tuple[str, ...]) -> list[Directive]:
        pattern = node.args[0]
        if self.loader is None:
            self.tree.notes.append(f"{node.file}:{node.line}: include '{pattern}' not resolved (no loader)")
            return [node]
        if len(stack) >= MAX_INCLUDE_DEPTH:
            self.tree.notes.append(f"{node.file}:{node.line}: include nesting too deep, '{pattern}' skipped")
            return [node]
        result = self.loader(pattern, node.file)
        if result.note:
            self.tree.notes.append(result.note)
        if not result.files:
            return [node]
        out: list[Directive] = []
        for rel, text in result.files:
            if rel in stack:
                self.tree.notes.append(f"{node.file}:{node.line}: include cycle through '{rel}' skipped")
                continue
            if rel not in self.tree.included:
                self.tree.included.append(rel)
            try:
                out.extend(self.parse_file(text, rel, parent, (*stack, rel)))
            except ParseError as exc:
                self.tree.notes.append(f"included file skipped, syntax error: {exc}")
        return out


def parse_nginx(text: str, file: str = "", loader: IncludeLoader | None = None) -> NginxTree:
    """Parse NGINX configuration text into a tree. Raises ``ParseError`` (with line) on bad syntax."""
    root = Directive("main", [], [], 1, file)
    tree = NginxTree(root=root, file=file)
    root.block = _Parser(loader, tree).parse_file(text, file, root, (file,))
    return tree
