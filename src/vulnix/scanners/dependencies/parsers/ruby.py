"""Gemfile.lock parser (GEM / GIT / PATH spec sections and the DEPENDENCIES section).

Limits: Gemfile groups are not recorded in the lockfile, so ``dev`` is always False. Gems from a
PATH section (the project itself or vendored gems) are not reported. A platform suffix such as
``-x86_64-linux`` is removed from the version.
"""

from __future__ import annotations

import re

from vulnix.core.errors import ParseError
from vulnix.models.inventory import Dependency, Ecosystem

from .common import Resolver, make

_SPEC = re.compile(r"^([A-Za-z0-9_.-]+)(?: \(([^)]*)\))?(!)?$")
_SECTIONS = {"GEM", "GIT", "PATH", "PLATFORMS", "DEPENDENCIES", "RUBY VERSION", "BUNDLED WITH", "CHECKSUMS", "PLUGIN SOURCE"}


def parse_gemfile_lock(text: str, rel_path: str, resolver: Resolver | None = None) -> list[Dependency]:
    gems: list[tuple[str, str, str | None, int, list[str]]] = []  # name, version, source, line, required names
    direct: set[str] = set()
    section, remote = "", None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not line:
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if indent == 0:
            if body not in _SECTIONS:
                raise ParseError(rel_path, f"unknown section at line {number}")
            section, remote = body, None
        elif not section:
            raise ParseError(rel_path, f"content before the first section (line {number})")
        elif section in ("GEM", "GIT", "PATH"):
            if indent == 2 and body.startswith("remote:"):
                remote = body.split(":", 1)[1].strip()
            match = _SPEC.match(body)
            if indent == 4 and match and match.group(2) and section != "PATH":
                source = f"git+{remote}" if section == "GIT" and remote else remote
                gems.append((match.group(1), match.group(2).split("-", 1)[0], source, number, []))
            elif indent == 6 and match and gems and section != "PATH":
                gems[-1][4].append(match.group(1))
        elif section == "DEPENDENCIES" and indent == 2:
            match = _SPEC.match(body)
            if match:
                direct.add(match.group(1))
    parents: dict[str, set[str]] = {}
    for name, version, _, _, required in gems:
        for target in required:
            parents.setdefault(target, set()).add(f"{name}@{version}")
    return [
        make(
            name, Ecosystem.RUBYGEMS, rel_path, version=version, locked=True, direct=name in direct, line=line,
            registry=source, parents=parents.get(name, ()),
        )
        for name, version, source, line, _ in gems
    ]
