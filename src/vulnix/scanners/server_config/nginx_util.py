"""Small helpers shared by the NGINX rule modules: server/listen facts, access control, variables."""

from __future__ import annotations

import re

from vulnix.scanners.server_config.nginx_parser import Directive, NginxTree, effective, effective_any

DOCS = "https://nginx.org/en/docs/http/"
_LOOPBACK = ("127.", "localhost", "[::1]", "unix:")
# Request-controlled variables (the client chooses their value).
TAINTED_VAR = re.compile(
    r"\$\{?(arg_\w+|http_\w+|cookie_\w+|args|query_string|request_uri|uri|document_uri|host|request_body|"
    r"is_args|\d)\b\}?"
)
NORMALIZED_URI = re.compile(r"\$\{?(uri|document_uri)\}?(?![A-Za-z0-9_])")
_VAR = re.compile(r"\$\{?(\w+)\}?")


def servers(tree: NginxTree) -> list[Directive]:
    return [d for d in tree.root.walk() if d.name == "server" and d.block is not None]


def locations(block: Directive) -> list[Directive]:
    return [d for d in block.walk() if d.name == "location" and d.block is not None]


def listens(server: Directive) -> list[Directive]:
    return server.find("listen")


def is_ssl(server: Directive) -> bool:
    if any("ssl" in d.args[1:] or "quic" in d.args[1:] for d in listens(server)):
        return True
    return any(d.args[:1] == ["on"] for d in server.find("ssl"))


def listen_port(listen: Directive) -> int | None:
    """Port of a listen directive (80 when only an address is given), None for unix sockets."""
    addr = listen.args[0] if listen.args else ""
    if addr.startswith("unix:"):
        return None
    tail = addr.rsplit(":", 1)[-1] if not addr.endswith("]") else ""
    if tail.isdigit():
        return int(tail)
    return 80


def plain_http_ports(server: Directive) -> list[Directive]:
    """Listen directives without ``ssl``; a server with no listen at all listens on 80 (not modelled)."""
    return [d for d in listens(server) if "ssl" not in d.args[1:] and "quic" not in d.args[1:]]


def loopback_only(server: Directive) -> bool:
    ls = listens(server)
    return bool(ls) and all(d.args and d.args[0].startswith(_LOOPBACK) for d in ls)


def server_names(server: Directive) -> set[str]:
    return {a.lower() for d in server.find("server_name") for a in d.args if a not in ("_", "")}


def location_path(loc: Directive) -> tuple[str, str]:
    """(modifier, path) of a location; modifier is '' for a plain prefix location."""
    if len(loc.args) >= 2 and loc.args[0] in ("=", "~", "~*", "^~"):
        return loc.args[0], loc.args[1]
    arg = loc.args[0] if loc.args else ""
    for mod in ("~*", "^~", "~", "="):  # modifier glued to the path: 'location ~\.php$'
        if arg.startswith(mod) and len(arg) > len(mod):
            return mod, arg[len(mod):]
    return "", arg


def is_regex(loc: Directive) -> bool:
    return location_path(loc)[0] in ("~", "~*")


def restricted(block: Directive) -> bool:
    """True when access to ``block`` is limited by deny rules, authentication, or ``internal``."""
    access = effective_any(block, ("allow", "deny"))
    if any(d.name == "deny" for d in access):
        return True
    for name in ("auth_basic", "auth_request", "auth_jwt"):
        found = effective(block, name)
        if found and found[-1].args[:1] != ["off"]:
            return True
    if block.find("internal") or block.find("satisfy") and block.find("auth_basic"):
        return True
    server = block if block.name == "server" else block.enclosing("server")
    return server is not None and loopback_only(server)


def has_unresolved_include(block: Directive, ignore: tuple[str, ...] = ()) -> bool:
    """True when ``block`` or an ancestor still holds an include that could not be read."""
    node: Directive | None = block
    while node is not None:
        for inc in node.find("include"):
            if not inc.args or inc.args[0].rsplit("/", 1)[-1] not in ignore:
                return True
        node = node.parent
    return False


def tainted_user_vars(tree: NginxTree) -> set[str]:
    """Names of ``set`` variables whose value is built from request-controlled variables."""
    tainted: set[str] = set()
    for _ in range(3):  # a few passes cover chains of set $a $b
        for d in tree.find("set"):
            if len(d.args) >= 2:
                value = d.args[1]
                if TAINTED_VAR.search(value) or any(v in tainted for v in _VAR.findall(value)):
                    tainted.add(d.args[0].lstrip("$"))
    return tainted


def variables(text: str) -> list[str]:
    return _VAR.findall(text)
