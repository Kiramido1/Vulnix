"""yarn.lock parser for Yarn Classic (v1) and Yarn Berry (v2+), written against the text format.

Limits: yarn.lock does not record dev scope; ``dev`` and (for v1) ``direct`` are derived from the
sibling package.json when it is available, otherwise ``direct`` is None and ``dev`` False.
Berry ``patch:`` entries collapse into the package they patch.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vulnix.core.errors import ParseError
from vulnix.models.inventory import Dependency, Ecosystem

from .common import Resolver, make, reachable, read_sibling
from .npm import manifest_specs


@dataclass
class _Block:
    specs: list[str]
    line: int
    fields: dict[str, str] = field(default_factory=dict)
    requires: list[tuple[str, str]] = field(default_factory=list)


def _pair(stripped: str) -> tuple[str, str]:
    """Split ``key value`` (v1) or ``key: value`` (Berry); either side may be quoted."""
    if stripped.startswith('"'):
        end = stripped.find('"', 1)
        key, rest = stripped[1:end], stripped[end + 1:]
    else:
        end = next((i for i, ch in enumerate(stripped) if ch in " :"), len(stripped))
        key, rest = stripped[:end], stripped[end:]
    return key, rest.lstrip(": ").strip().strip('"')


def _blocks(text: str, rel_path: str) -> list[_Block]:
    blocks: list[_Block] = []
    section = ""
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if indent == 0:
            if not stripped.endswith(":"):
                raise ParseError(rel_path, f"unexpected content at line {number}")
            specs = [part.strip().strip('"') for part in stripped[:-1].split(",")]
            blocks.append(_Block([s for s in specs if s], number))
            section = ""
        elif not blocks:
            raise ParseError(rel_path, f"indented content before the first entry (line {number})")
        elif indent == 2:
            if stripped.endswith(":"):
                section = stripped[:-1]
            else:
                section = ""
                key, value = _pair(stripped)
                blocks[-1].fields[key] = value
        elif section in ("dependencies", "optionalDependencies"):
            blocks[-1].requires.append(_pair(stripped))
    return blocks


def _name(spec: str) -> str:
    cut = spec.find("@", 1)
    return spec if cut < 0 else spec[:cut]


def _real_name(block: _Block) -> str:
    """Package name of a block; an alias (``alias@npm:real@^1``) reports the real package."""
    resolution = block.fields.get("resolution")
    if resolution:
        return _name(resolution)
    name = _name(block.specs[0])
    wanted = block.specs[0][len(name) + 1:]
    return _name(wanted[4:]) if wanted.startswith("npm:") and "@" in wanted[5:] else name


def parse_yarn_lock(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    blocks = _blocks(text, rel_path)
    workspaces = [b for b in blocks if any("@workspace:" in s for s in b.specs)]
    entries = [
        b for b in blocks
        if b not in workspaces and b.specs != ["__metadata"] and b.fields.get("version")
    ]
    by_spec = {spec: index for index, block in enumerate(entries) for spec in block.specs}

    def lookup(name: str, wanted: str) -> int | None:
        for candidate in (f"{name}@{wanted}", f"{name}@npm:{wanted}"):
            if candidate in by_spec:
                return by_spec[candidate]
        return None

    graph: dict[int, list[int]] = {}
    for index, block in enumerate(entries):
        graph[index] = [t for t in (lookup(n, r) for n, r in block.requires) if t is not None]
    manifest = manifest_specs(read_sibling(resolver, rel_path, "package.json"))
    direct: set[int] | None = None
    if workspaces:
        direct = {t for b in workspaces for n, r in b.requires if (t := lookup(n, r)) is not None}
    elif manifest:
        direct = {t for n, ranges in manifest[0].items() for r in ranges if (t := lookup(n, r)) is not None}
    prod: set[int] | None = None
    if manifest and direct:
        prod = reachable(graph, [i for i in direct if _name(entries[i].specs[0]) not in manifest[1]])

    parents: dict[int, set[str]] = {}
    for index, targets in graph.items():
        block = entries[index]
        for target in targets:
            parents.setdefault(target, set()).add(f"{_real_name(block)}@{block.fields['version']}")
    out: list[Dependency] = []
    for index, block in enumerate(entries):
        fields = block.fields
        resolution = fields.get("resolution", "")
        protocol = resolution[resolution.find("@", 1) + 1:] if "@" in resolution[1:] else ""
        registry = fields.get("resolved") or (protocol if protocol and not protocol.startswith("npm:") else None)
        out.append(make(
            _real_name(block), Ecosystem.NPM, rel_path, version=fields["version"], locked=True,
            direct=None if direct is None else index in direct, dev=prod is not None and index not in prod,
            line=block.line, registry=registry, integrity=fields.get("integrity") or fields.get("checksum"),
            parents=parents.get(index, ()),
        ))
    return out
