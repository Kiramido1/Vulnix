"""go.mod parser (require / replace directives). go.sum is a checksum list, not a dependency list.

Limits: ``exclude`` and ``retract`` are ignored. go.mod states the exact selected version of each
module, so entries are reported as locked; ``+incompatible`` is removed from the version string.
A module replaced by a local directory has no version.
"""

from __future__ import annotations

from vulnix.core.errors import ParseError
from vulnix.models.inventory import Dependency, Ecosystem

from .common import Resolver, make


def _statements(text: str, rel_path: str) -> list[tuple[str, str, bool, int]]:
    """(directive, arguments, has '// indirect' comment, line) with parenthesised blocks flattened."""
    out: list[tuple[str, str, bool, int]] = []
    block = ""
    for number, raw in enumerate(text.splitlines(), 1):
        code, _, comment = raw.partition("//")
        code = code.strip()
        if not code:
            continue
        if block:
            if code == ")":
                block = ""
            else:
                out.append((block, code, comment.strip().startswith("indirect"), number))
            continue
        directive, _, rest = code.partition(" ")
        rest = rest.strip()
        if rest == "(" or directive.endswith("("):
            block = directive.rstrip("(")
        elif rest:
            out.append((directive, rest, comment.strip().startswith("indirect"), number))
        else:
            raise ParseError(rel_path, f"unexpected content at line {number}")
    if block:
        raise ParseError(rel_path, f"unterminated {block} block")
    return out


def _is_path(target: str) -> bool:
    return target.startswith(("./", "../", "/")) or target in (".", "..")


def parse_go_mod(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    statements = _statements(text, rel_path)
    replace: dict[tuple[str, str | None], tuple[str, str | None]] = {}
    for directive, args, _, _ in statements:
        if directive != "replace" or "=>" not in args:
            continue
        old, new = (side.split() for side in args.split("=>", 1))
        if old and new:
            replace[(old[0], old[1] if len(old) > 1 else None)] = (new[0], new[1] if len(new) > 1 else None)
    out: list[Dependency] = []
    for directive, args, indirect, line in statements:
        parts = args.split()
        if directive != "require" or len(parts) < 2:
            continue
        name, version = parts[0], parts[1]
        target = replace.get((name, version)) or replace.get((name, None))
        flags = {"direct": not indirect, "line": line, "locked": True}
        if target and _is_path(target[0]):
            source = f"file:{target[0]}"
            out.append(make(name, Ecosystem.GO, rel_path, constraint=source, registry=source, **flags))
            continue
        if target:
            name, version = target[0], target[1] or version
        out.append(make(name, Ecosystem.GO, rel_path, version=version.removesuffix("+incompatible"), **flags))
    return out
