"""Intraprocedural taint state for one Python function.

Tracks which variables hold request-derived data, which hold constants and which hold dynamically
built strings. Flow-sensitive in statement order, path-insensitive (branches share one state), no
inter-procedural propagation: a value returned by a project function is treated as untainted.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, replace

from vulnix.scanners.source_code.findings import short
from vulnix.scanners.source_code.python.names import qualname, raw_key

REQUEST_ATTRS = {
    "args", "form", "values", "json", "data", "cookies", "headers", "files", "GET", "POST", "FILES", "body",
    "query_params", "path_params", "get_json", "get_data", "stream", "COOKIES", "META", "query_string",
    "view_args", "content",
}
_SANITIZERS = {
    "int", "float", "bool", "len", "abs", "round", "ord", "hash", "id", "isinstance", "type",
    "shlex.quote", "pipes.quote", "os.path.basename", "posixpath.basename", "ntpath.basename",
    "uuid.UUID", "re.escape", "werkzeug.utils.secure_filename", "secure_filename",
    "django.utils.text.get_valid_filename", "decimal.Decimal", "ipaddress.ip_address",
}
_HTML_ESCAPERS = {
    "html.escape", "markupsafe.escape", "flask.escape", "django.utils.html.escape", "bleach.clean",
    "django.utils.html.conditional_escape", "cgi.escape", "escape",
}
_PROPAGATORS = {
    "str", "repr", "bytes", "bytearray", "list", "tuple", "dict", "set", "sorted", "reversed", "format",
    "os.path.join", "posixpath.join", "os.path.abspath", "os.path.normpath", "os.path.expanduser",
    "os.path.realpath", "urllib.parse.unquote", "urllib.parse.unquote_plus", "urllib.parse.urljoin",
    "urllib.parse.quote", "json.loads", "json.dumps", "base64.b64decode", "base64.b64encode", "getattr",
    "copy.copy", "copy.deepcopy", "os.fspath", "next", "iter", "enumerate", "zip", "map", "filter",
}
_BOOL_METHODS = {
    "isdigit", "isalnum", "isalpha", "isnumeric", "isdecimal", "startswith", "endswith", "count", "index",
    "find", "save", "close", "__len__", "isidentifier", "is_valid",
}
_NUMERIC = {"int", "float", "bool", "len", "abs", "round"}
# Calls whose result is a canonical path: ".." segments (and, for realpath/resolve, symlinks) are gone,
# so a later prefix / containment test on the result is meaningful.
_PATH_NORMALIZERS = {"os.path.realpath", "os.path.abspath", "os.path.normpath", "posixpath.realpath",
                     "posixpath.abspath", "posixpath.normpath"}
_PATH_NORMALIZER_METHODS = {"resolve"}
_EXITS = {"abort", "flask.abort", "sys.exit", "exit", "quit", "os._exit"}


@dataclass(frozen=True)
class Taint:
    line: int
    expr: str
    html_safe: bool = False
    flow: tuple[tuple[int, str], ...] = ()


def unparse(node: ast.AST) -> str:
    try:
        return short(ast.unparse(node))
    except (ValueError, RecursionError):
        return "<expression>"


class Scope:
    """Mutable taint/constant state of one function (or the module body)."""

    def __init__(self, aliases: dict[str, str], module_consts: set[str]) -> None:
        self.aliases = aliases
        self.tainted: dict[str, Taint] = {}
        self.consts: set[str] = set(module_consts)
        self.dynamic: set[str] = set()
        self.html: set[str] = set()
        self.normalized: set[str] = set()  # variables holding a canonicalised path
        self.path_checked: set[str] = set()  # normalised paths proven to lie under a base directory

    # -- path containment ------------------------------------------------------------------------
    def _is_normalizer(self, value: ast.AST | None) -> bool:
        if not isinstance(value, ast.Call):
            return False
        if (qualname(value.func, self.aliases) or "") in _PATH_NORMALIZERS:
            return True
        return isinstance(value.func, ast.Attribute) and value.func.attr in _PATH_NORMALIZER_METHODS and not value.args

    def _contained(self, test: ast.AST) -> str | None:
        """Variable that ``test`` proves to be inside a base directory, if ``test`` is such a check.

        Recognised only for a variable that already holds a normalised path; a prefix test on a raw
        path is defeated by ``..`` and does not count.
        """
        var: ast.AST | None = None
        if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
            if test.func.attr in ("startswith", "is_relative_to") and test.args:
                var = test.func.value
        elif isinstance(test, ast.Compare) and len(test.ops) == 1:
            left, op, right = test.left, test.ops[0], test.comparators[0]
            if isinstance(op, ast.Eq):  # os.path.commonpath([base, p]) == base
                for side in (left, right):
                    if (isinstance(side, ast.Call) and (qualname(side.func, self.aliases) or "").endswith(".commonpath")
                            and side.args and isinstance(side.args[0], ast.List | ast.Tuple)):
                        var = next((e for e in side.args[0].elts if raw_key(e) in self.normalized), None)
            elif isinstance(op, ast.In) and isinstance(right, ast.Attribute) and right.attr == "parents":
                var = right.value  # base in p.parents
        key = raw_key(var) if var is not None else None
        return key if key and key in self.normalized else None

    def _not_contained(self, test: ast.AST) -> str | None:
        """Variable that ``test`` proves to be *outside* the base directory (the negated check)."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._contained(test.operand)
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotEq | ast.NotIn):
            flipped = ast.Eq() if isinstance(test.ops[0], ast.NotEq) else ast.In()
            return self._contained(ast.Compare(left=test.left, ops=[flipped], comparators=test.comparators))
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):  # any failing clause rejects
            return next((k for k in map(self._not_contained, test.values) if k), None)
        return None

    def guard(self, test: ast.AST, body: list[ast.stmt], orelse: list[ast.stmt]) -> tuple[str | None, str | None]:
        """Classify an ``if``: (variable contained inside the body, variable contained after the statement).

        ``if p.startswith(base): ...`` protects its body. ``if not p.startswith(base): abort()``
        protects everything after it, provided the body always leaves the function.
        """
        inside = self._contained(test)
        if inside is None and isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            inside = next((k for k in map(self._contained, test.values) if k), None)
        after = self._not_contained(test) if not orelse and body and self._leaves(body[-1]) else None
        return inside, after

    def _leaves(self, stmt: ast.stmt) -> bool:
        if isinstance(stmt, ast.Raise | ast.Return | ast.Continue | ast.Break):
            return True
        return (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                and (qualname(stmt.value.func, self.aliases) or "") in _EXITS)

    def path_taint_of(self, nodes: list[ast.AST]) -> Taint | None:
        """Taint relevant to a filesystem sink: containment-checked paths no longer count."""
        return self._any(n for n in nodes if raw_key(n) not in self.path_checked)

    # -- taint -----------------------------------------------------------------------------------
    def taint_of(self, node: ast.AST | None) -> Taint | None:
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return self.tainted.get(node.id)
        if isinstance(node, ast.Attribute):
            return self._attribute(node)
        if isinstance(node, ast.Call):
            return self._call(node)
        if isinstance(node, ast.Subscript):
            return self.taint_of(node.value)
        if isinstance(node, ast.JoinedStr):
            return self._any(v.value for v in node.values if isinstance(v, ast.FormattedValue))
        if isinstance(node, ast.BinOp):
            return self._any([node.left, node.right])
        if isinstance(node, ast.BoolOp):
            return self._any(node.values)
        if isinstance(node, ast.IfExp):
            return self._any([node.body, node.orelse])
        if isinstance(node, ast.Tuple | ast.List | ast.Set):
            return self._any(node.elts)
        if isinstance(node, ast.Dict):
            return self._any(node.values)
        if isinstance(node, ast.Await | ast.Starred | ast.FormattedValue):
            return self.taint_of(node.value)
        if isinstance(node, ast.NamedExpr):
            return self.taint_of(node.value)
        if isinstance(node, ast.ListComp | ast.SetComp | ast.GeneratorExp):
            return self._comprehension(node)
        return None

    def _any(self, nodes) -> Taint | None:
        found: Taint | None = None
        for n in nodes:
            t = self.taint_of(n)
            if t is not None:
                if not t.html_safe:
                    return t
                found = found or t
        return found

    def _attribute(self, node: ast.Attribute) -> Taint | None:
        key = raw_key(node)
        if key and key in self.tainted:
            return self.tainted[key]
        q = qualname(node, self.aliases)
        if q:
            if q == "sys.argv":
                return Taint(node.lineno, "sys.argv")
            parts = q.split(".")
            for i, part in enumerate(parts[:-1]):
                if part in ("request", "req") and parts[i + 1] in REQUEST_ATTRS:
                    return Taint(node.lineno, unparse(node))
        return self.taint_of(node.value)

    def _call(self, node: ast.Call) -> Taint | None:
        q = qualname(node.func, self.aliases) or ""
        args = [*node.args, *(k.value for k in node.keywords)]
        if q in _SANITIZERS or q.rsplit(".", 1)[-1] == "secure_filename":
            return None
        if q in _HTML_ESCAPERS:
            t = self._any(args)
            return replace(t, html_safe=True) if t else None
        if q == "input":
            return Taint(node.lineno, "input()")
        if q in _PROPAGATORS:
            return self._any(args)
        if isinstance(node.func, ast.Attribute):
            method = node.func.attr
            if method in _BOOL_METHODS:
                return None
            # the attribute itself may be a source (request.get_json()), else the receiver's taint
            receiver = self.taint_of(node.func.value) or self.taint_of(node.func)
            if receiver is not None:
                return receiver
            if method in ("format", "format_map", "join"):
                return self._any(args)
        return None

    def _comprehension(self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp) -> Taint | None:
        added: list[str] = []
        for gen in node.generators:
            t = self.taint_of(gen.iter)
            if t is not None:
                for name in ast.walk(gen.target):
                    if isinstance(name, ast.Name) and name.id not in self.tainted:
                        self.tainted[name.id] = t
                        added.append(name.id)
        result = self.taint_of(node.elt)
        for name in added:
            del self.tainted[name]
        return result

    # -- constness -------------------------------------------------------------------------------
    def is_safe(self, node: ast.AST | None) -> bool:
        """True for values that cannot carry attacker data: literals, constants, numeric casts."""
        if node is None or isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.consts or (node.id.isupper() and node.id not in self.tainted)
        if isinstance(node, ast.Attribute):
            return node.attr.isupper()
        if isinstance(node, ast.Tuple | ast.List | ast.Set):
            return all(self.is_safe(e) for e in node.elts)
        if isinstance(node, ast.JoinedStr):
            return all(self.is_safe(v) for v in node.values)
        if isinstance(node, ast.FormattedValue | ast.Starred):
            return self.is_safe(node.value)
        if isinstance(node, ast.BinOp):
            return self.is_safe(node.left) and self.is_safe(node.right)
        if isinstance(node, ast.IfExp):
            return self.is_safe(node.body) and self.is_safe(node.orelse)
        if isinstance(node, ast.Call):
            q = qualname(node.func, self.aliases) or ""
            if q in _NUMERIC or q in ("shlex.quote", "uuid.UUID"):
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("format", "join"):
                return self.is_safe(node.func.value) and all(self.is_safe(a) for a in node.args) and all(
                    self.is_safe(k.value) for k in node.keywords
                )
        return False

    def _strish(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str)
        if isinstance(node, ast.JoinedStr):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.dynamic
        return isinstance(node, ast.BinOp) and (self._strish(node.left) or self._strish(node.right))

    def is_dynamic_str(self, node: ast.AST | None) -> bool:
        """True for a string assembled from at least one non-constant part."""
        if node is None:
            return False
        if isinstance(node, ast.Name):
            return node.id in self.dynamic
        if isinstance(node, ast.JoinedStr):
            return not self.is_safe(node)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
            return self._strish(node) and not self.is_safe(node)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            return self._strish(node.func.value) and not self.is_safe(node)
        if isinstance(node, ast.Tuple | ast.List):
            return any(self.is_dynamic_str(e) for e in node.elts)
        return False

    # -- assignment ------------------------------------------------------------------------------
    def bind(self, target: ast.AST, value: ast.AST | None, line: int, *, augmented: bool = False) -> None:
        if isinstance(target, ast.Tuple | ast.List):
            if isinstance(value, ast.Tuple | ast.List) and len(value.elts) == len(target.elts):
                for t, v in zip(target.elts, value.elts, strict=True):
                    self.bind(t, v, line)
            else:
                for t in target.elts:
                    self._set(t, value, line, augmented=False, whole=False)
            return
        self._set(target, value, line, augmented=augmented, whole=True)

    def _set(self, target: ast.AST, value: ast.AST | None, line: int, *, augmented: bool, whole: bool) -> None:
        if isinstance(target, ast.Starred):
            target = target.value
        additive = augmented or isinstance(target, ast.Subscript)
        key = raw_key(target.value if isinstance(target, ast.Subscript) else target)
        if key is None:
            return
        self.path_checked.discard(key)
        if whole and not additive and self._is_normalizer(value):
            self.normalized.add(key)
        else:
            self.normalized.discard(key)
        taint = self.taint_of(value)
        if taint is not None:
            self.tainted[key] = replace(taint, flow=(*taint.flow, (line, f"{key} = {unparse(value)}")))
        elif not additive:
            self.tainted.pop(key, None)
        safe = whole and self.is_safe(value)
        dynamic = whole and (self.is_dynamic_str(value) or (augmented and not safe))
        if safe and not additive:
            self.consts.add(key)
        elif not safe:
            self.consts.discard(key)
        if dynamic:
            self.dynamic.add(key)
            if value is not None and any("<" in (c.value if isinstance(c.value, str) else "")
                                         for c in ast.walk(value) if isinstance(c, ast.Constant)):
                self.html.add(key)
        elif not additive:
            self.dynamic.discard(key)
            self.html.discard(key)
