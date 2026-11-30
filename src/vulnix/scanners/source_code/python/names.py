"""Name resolution helpers for the Python AST engine: import aliases, dotted names, route detection."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef
_TOKEN = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_ROUTE_METHODS = {"route", "get", "post", "put", "delete", "patch", "head", "options", "api_route", "websocket"}
_SAFE_ANNOTATIONS = {
    "int", "float", "bool", "UUID", "date", "datetime", "Decimal", "Request", "Response", "Session",
    "AsyncSession", "BackgroundTasks", "WebSocket", "HttpRequest",
}


def collect_aliases(tree: ast.AST) -> dict[str, str]:
    """Map local names to the fully qualified name they were imported as."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
                else:
                    root = a.name.split(".")[0]
                    aliases[root] = root
        elif isinstance(node, ast.ImportFrom):
            mod = "." * node.level + (node.module or "")
            for a in node.names:
                aliases[a.asname or a.name] = f"{mod}.{a.name}" if mod else a.name
    return aliases


def qualname(node: ast.AST, aliases: dict[str, str]) -> str | None:
    """Dotted name of a Name/Attribute chain with the root resolved through import aliases.

    A call in the chain is rendered as ``name()`` (``hashlib.md5().hexdigest``).
    """
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Call):
        inner = qualname(node.func, aliases)
        if inner is None:
            return None
        base = inner + "()"
    elif isinstance(node, ast.Name):
        base = aliases.get(node.id, node.id)
    else:
        return None
    return ".".join([base, *reversed(parts)])


def raw_key(node: ast.AST) -> str | None:
    """Unresolved dotted name used as a variable key (``x``, ``self.path``)."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = raw_key(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def leaf_name(node: ast.AST) -> str | None:
    """Identifier a value is known by: variable, attribute, or constant subscript key."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        return const_str(node.slice) or leaf_name(node.value)
    return None


def tokens(name: str) -> set[str]:
    """Lower-case word tokens of an identifier (snake_case and camelCase)."""
    return {t.lower() for t in _TOKEN.findall(name)}


def const_str(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def is_const(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


@dataclass
class Route:
    path: str  # route path when literal, else ""
    kind: str  # "decorator" | "django"


def route_of(fn: FunctionNode, aliases: dict[str, str]) -> Route | None:
    """Recognise Flask/FastAPI/DRF route decorators and Django-style ``view(request, ...)`` functions."""
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        q = qualname(target, aliases) or ""
        last = q.rsplit(".", 1)[-1]
        if "mock" in q.lower():  # mock.patch(...) is not a route
            continue
        if last == "api_view" or ("." in q and last in _ROUTE_METHODS and not q.startswith(("functools.", "os."))):
            path = const_str(dec.args[0]) if isinstance(dec, ast.Call) and dec.args else None
            return Route(path or "", "decorator")
    params = [a.arg for a in fn.args.args if a.arg not in ("self", "cls")]
    if params and params[0] == "request":
        return Route("", "django")
    return None


def tainted_params(fn: FunctionNode, aliases: dict[str, str]) -> list[ast.arg]:
    """Parameters of a route handler that carry request data (path/query/body values)."""
    args = fn.args
    positional = [*args.posonlyargs, *args.args]
    defaults: dict[str, ast.expr | None] = {
        a.arg: d for a, d in zip(positional[len(positional) - len(args.defaults):], args.defaults, strict=False)
    }
    defaults.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults, strict=False)})
    out: list[ast.arg] = []
    for a in [*positional, *args.kwonlyargs]:
        if a.arg in ("self", "cls", "request", "req", "db", "session", "response"):
            continue
        ann = a.annotation
        ann_name = (qualname(ann, aliases) or "").rsplit(".", 1)[-1] if ann is not None else ""
        if ann_name in _SAFE_ANNOTATIONS:
            continue
        default = defaults.get(a.arg)
        if isinstance(default, ast.Call) and (qualname(default.func, aliases) or "").endswith("Depends"):
            continue
        out.append(a)
    return out
