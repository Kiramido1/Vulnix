"""Apache httpd configuration parser (httpd.conf / apache2.conf / vhost files / .htaccess).

Line based: backslash continuation, '#' comment lines, quoted arguments, nested ``<Section args>`` ...
``</Section>`` containers. Conditional containers (IfModule, IfDefine, IfVersion, If/ElseIf/Else, Macro)
are treated as present and are transparent for ``ApacheNode.directives``; ``ApacheNode.conditions`` names
them so a finding can say it sits behind a condition. ``LoadModule`` lines are tracked and ``Include`` /
``IncludeOptional`` are resolved through an injected loader (cycle guard included).

Limits: conditions are not evaluated, ``Use`` macro calls are not expanded and ``Define`` variables are
not substituted.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from vulnix.scanners.server_config.includes import IncludeLoader
from vulnix.scanners.server_config.nginx_parser import MAX_INCLUDE_DEPTH, ParseError

CONDITIONAL = frozenset({
    "ifmodule", "ifdefine", "ifversion", "if", "elseif", "else", "iffile", "ifdirective", "ifsection", "macro",
})

SERVER_SCOPE = "<server>"  # name of the synthetic root node

__all__ = ["CONDITIONAL", "ApacheNode", "ApacheTree", "ParseError", "module_name", "parse_apache"]


@dataclass
class ApacheNode:
    name: str  # as written; compare through ``lname``
    args: list[str] = field(default_factory=list)
    children: list[ApacheNode] | None = None  # None for a plain directive, list for a <Section>
    line: int = 0
    file: str = ""
    parent: ApacheNode | None = field(default=None, repr=False, compare=False)

    @property
    def lname(self) -> str:
        return self.name.lower()

    @property
    def is_section(self) -> bool:
        return self.children is not None

    @property
    def text(self) -> str:
        if self.parent is None and self.name == SERVER_SCOPE:
            return "(server-level configuration)"
        words = " ".join([self.name, *(f'"{a}"' if (" " in a or a == "") else a for a in self.args)])
        return f"<{words}>" if self.is_section else words

    @property
    def conditions(self) -> list[str]:
        """Enclosing conditional containers, outermost first, e.g. ['IfModule mod_ssl.c']."""
        out = [a.text.strip("<>") for a in self.ancestors() if a.lname in CONDITIONAL]
        return out[::-1]

    def ancestors(self) -> Iterator[ApacheNode]:
        node = self.parent
        while node is not None:
            yield node
            node = node.parent

    @property
    def scope(self) -> ApacheNode:
        """Nearest enclosing non-conditional container (the tree root for server-level directives)."""
        node = self.parent
        while node is not None and node.lname in CONDITIONAL:
            node = node.parent
        assert node is not None
        return node

    def items(self) -> Iterator[ApacheNode]:
        """Direct children, looking through conditional containers."""
        for child in self.children or []:
            if child.is_section and child.lname in CONDITIONAL:
                yield from child.items()
            else:
                yield child

    def directives(self, name: str) -> list[ApacheNode]:
        """Plain directives ``name`` (case-insensitive) directly in this container."""
        low = name.lower()
        return [c for c in self.items() if not c.is_section and c.lname == low]

    def sections(self, *names: str) -> list[ApacheNode]:
        low = {n.lower() for n in names}
        return [c for c in self.items() if c.is_section and c.lname in low]

    def walk(self) -> Iterator[ApacheNode]:
        for child in self.children or []:
            yield child
            if child.is_section:
                yield from child.walk()


@dataclass
class ApacheTree:
    root: ApacheNode  # synthetic container for server-level directives
    file: str = ""
    kind: str = "fragment"  # 'main' | 'fragment' | 'htaccess'
    modules: dict[str, int] = field(default_factory=dict)  # short module name ('userdir') -> line of LoadModule
    notes: list[str] = field(default_factory=list)
    included: list[str] = field(default_factory=list)
    unresolved: list[ApacheNode] = field(default_factory=list)  # Include directives that could not be read

    def find(self, name: str) -> list[ApacheNode]:
        """Every plain directive ``name`` anywhere in the tree."""
        low = name.lower()
        return [n for n in self.root.walk() if not n.is_section and n.lname == low]

    def find_sections(self, *names: str) -> list[ApacheNode]:
        low = {n.lower() for n in names}
        return [n for n in self.root.walk() if n.is_section and n.lname in low]


def module_name(identifier: str) -> str:
    """'userdir_module' / 'mod_userdir.c' / 'modules/mod_userdir.so' -> 'userdir'."""
    base = identifier.rsplit("/", 1)[-1].lower()
    for suffix in (".so", ".c", ".dll"):
        base = base.removesuffix(suffix)
    return base.removeprefix("mod_").removesuffix("_module")


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """(first line number, joined text) for each logical line, honouring backslash continuation."""
    buf: list[str] = []
    start = 0
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if not buf:
            start = number
        if line.endswith("\\") and not line.endswith("\\\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        yield start, "".join(buf)
        buf = []
    if buf:
        yield start, "".join(buf)


def split_args(text: str, line: int, file: str) -> list[str]:
    """Split a directive line into words; single/double quotes group, backslash escapes inside quotes."""
    out: list[str] = []
    cur: list[str] = []
    quote = ""
    in_word = False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\" and i + 1 < n and text[i + 1] in (quote, "\\"):
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = ""
            else:
                cur.append(ch)
        elif ch in "\"'":
            quote, in_word = ch, True
        elif ch in " \t":
            if in_word:
                out.append("".join(cur))
                cur, in_word = [], False
        else:
            cur.append(ch)
            in_word = True
        i += 1
    if quote:
        raise ParseError("unterminated quoted argument", line, file)
    if in_word:
        out.append("".join(cur))
    return out


class _Parser:
    def __init__(self, loader: IncludeLoader | None, tree: ApacheTree) -> None:
        self.loader = loader
        self.tree = tree

    def parse_file(self, text: str, file: str, parent: ApacheNode, stack: tuple[str, ...]) -> None:
        open_sections: list[ApacheNode] = []
        current = parent
        for line_no, raw in _logical_lines(text.lstrip("﻿")):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("</"):
                if not line.endswith(">"):
                    raise ParseError("closing tag is missing '>'", line_no, file)
                name = line[2:-1].strip()
                if not open_sections:
                    raise ParseError(f"closing tag </{name}> without an open section", line_no, file)
                top = open_sections.pop()
                if top.lname != name.lower():
                    raise ParseError(
                        f"mismatched closing tag </{name}>; <{top.name}> opened on line {top.line} is still open",
                        line_no, file,
                    )
                current = top.parent if top.parent is not None else parent
                continue
            if line.startswith("<"):
                if not line.endswith(">"):
                    raise ParseError("section tag is missing '>'", line_no, file)
                words = split_args(line[1:-1], line_no, file)
                if not words:
                    raise ParseError("empty section tag", line_no, file)
                node = ApacheNode(words[0], words[1:], [], line_no, file, current)
                assert current.children is not None
                current.children.append(node)
                open_sections.append(node)
                current = node
                continue
            words = split_args(line, line_no, file)
            node = ApacheNode(words[0], words[1:], None, line_no, file, current)
            assert current.children is not None
            if node.lname in ("include", "includeoptional") and node.args:
                self._include(node, current, stack)
                continue
            if node.lname == "loadmodule" and node.args:
                self.tree.modules.setdefault(module_name(node.args[0]), line_no)
            current.children.append(node)
        if open_sections:
            top = open_sections[-1]
            raise ParseError(f"section <{top.name}> is never closed", top.line, file)

    def _include(self, node: ApacheNode, current: ApacheNode, stack: tuple[str, ...]) -> None:
        assert current.children is not None
        pattern = node.args[0]
        optional = node.lname == "includeoptional"
        result = None
        if self.loader is not None and len(stack) < MAX_INCLUDE_DEPTH:
            result = self.loader(pattern, node.file)
        if result is None or not result.files:
            current.children.append(node)
            self.tree.unresolved.append(node)
            if result is None:
                self.tree.notes.append(f"{node.file}:{node.line}: {node.name} '{pattern}' not resolved")
            elif result.note and not (optional and "*" in pattern):
                self.tree.notes.append(result.note)
            return
        for rel, text in result.files:
            if rel in stack:
                self.tree.notes.append(f"{node.file}:{node.line}: include cycle through '{rel}' skipped")
                continue
            if rel not in self.tree.included:
                self.tree.included.append(rel)
            before = len(current.children)
            try:
                self.parse_file(text, rel, current, (*stack, rel))
            except ParseError as exc:
                del current.children[before:]
                self.tree.notes.append(f"included file skipped, syntax error: {exc}")


def parse_apache(text: str, file: str = "", loader: IncludeLoader | None = None,
                 kind: str = "fragment") -> ApacheTree:
    """Parse Apache configuration text. ``kind``: 'main', 'fragment' or 'htaccess'. Raises ``ParseError``."""
    root = ApacheNode(SERVER_SCOPE, [], [], 1, file)
    tree = ApacheTree(root=root, file=file, kind=kind)
    _Parser(loader, tree).parse_file(text, file, root, (file,))
    return tree
