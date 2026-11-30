"""Dockerfile instruction parser and entry point ``analyze_dockerfile``.

The parser handles line continuations (including a custom ``# escape=`` directive), comment lines inside
continued instructions, heredocs (``RUN <<EOF``), ``--flag=value`` options, JSON-array (exec) form and
multi-stage builds with global ``ARG`` defaults substituted into ``FROM``.

Limits: build-time values (``--build-arg``) are unknown, so a ``FROM`` whose image still contains a variable
after substitution is not judged; the user configured by a base image is not known either.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from vulnix.models import Finding

_HEREDOC = re.compile(r"<<-?\s*([\"']?)([A-Za-z_][\w.]*)\1")
_FLAG = re.compile(r"--([a-z][\w-]*)(?:=(\S+))?\s*")
_VAR = re.compile(r"\$(?:\{(\w+)(?::?[-+][^}]*)?\}|(\w+))")
_FROM = re.compile(r"(?i)^(\S+)(?:\s+as\s+(\S+))?\s*$")


@dataclass
class Instruction:
    cmd: str  # upper-case keyword
    args: str  # arguments with continuations joined and leading --flags removed
    line: int
    end_line: int
    flags: dict[str, str] = field(default_factory=dict)
    json_args: list[str] | None = None  # exec form, e.g. CMD ["node", "app.js"]
    heredoc: str = ""  # heredoc bodies, newline-joined


@dataclass
class Stage:
    image: str  # after ARG substitution
    alias: str | None
    line: int
    resolved: bool  # False when the image still contains an unresolved variable
    instructions: list[Instruction] = field(default_factory=list)


def parse_instructions(text: str) -> list[Instruction]:
    lines = text.splitlines()
    escape = "\\"
    for raw in lines:  # parser directives must precede everything else
        m = re.match(r"(?i)^#\s*(\w+)\s*=\s*(\S+)\s*$", raw)
        if not m:
            break
        if m.group(1).lower() == "escape" and m.group(2) in ("\\", "`"):
            escape = m.group(2)
    out: list[Instruction] = []
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start = i
        parts: list[str] = []
        while i < len(lines):
            cur = lines[i].rstrip()
            i += 1
            if parts and (not cur.strip() or cur.lstrip().startswith("#")):
                continue  # blank or comment line inside a continued instruction
            if cur.endswith(escape):
                parts.append(cur[:-1])
                continue
            parts.append(cur)
            break
        logical = " ".join(p.strip() for p in parts if p.strip())
        keyword, rest = (logical.split(None, 1) + [""])[:2]
        if not re.fullmatch(r"[A-Za-z]+", keyword):
            continue  # not an instruction (truncated or garbage line): tolerate
        cmd = keyword.upper()
        heredoc_lines: list[str] = []
        if cmd in ("RUN", "COPY", "ADD"):
            for marker in _HEREDOC.finditer(rest):
                while i < len(lines) and lines[i].strip() != marker.group(2):
                    heredoc_lines.append(lines[i])
                    i += 1
                i += 1  # the terminator (or EOF for an unterminated heredoc)
        flags: dict[str, str] = {}
        rest = rest.strip()
        if cmd in ("FROM", "RUN", "COPY", "ADD", "HEALTHCHECK"):
            while m := _FLAG.match(rest):
                flags[m.group(1)] = m.group(2) or ""
                rest = rest[m.end():]
        json_args: list[str] | None = None
        if rest.startswith("["):
            try:
                parsed = json.loads(rest)
            except ValueError:
                parsed = None
            if isinstance(parsed, list) and all(isinstance(x, str) for x in parsed):
                json_args = parsed
        out.append(Instruction(cmd, rest, start + 1, min(i, len(lines)), flags, json_args, "\n".join(heredoc_lines)))
    return out


def split_pairs(args: str) -> list[tuple[str, str | None]]:
    """Split ``ENV``/``ARG`` arguments into (name, value) pairs; value is None when not given."""
    tokens = re.findall(r"""(?:[^\s"']+|"(?:\\.|[^"\\])*"|'[^']*')+""", args)
    if not tokens:
        return []
    if "=" not in tokens[0]:  # legacy "ENV NAME some value" or "ARG NAME"
        rest = args[len(tokens[0]):].strip() if len(tokens) > 1 else None
        return [(tokens[0], _unquote(rest) if rest is not None else None)]
    pairs: list[tuple[str, str | None]] = []
    for token in tokens:
        name, sep, value = token.partition("=")
        if sep:
            pairs.append((name, _unquote(value)))
    return pairs


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def build_stages(instructions: list[Instruction]) -> list[Stage]:
    """Group instructions into build stages, substituting global ARG defaults into FROM."""
    global_args: dict[str, str] = {}
    stages: list[Stage] = []
    for ins in instructions:
        if ins.cmd == "FROM":
            m = _FROM.match(ins.args)
            if not m:
                continue

            def sub(v: re.Match[str]) -> str:
                return global_args.get(v.group(1) or v.group(2), v.group(0))

            image = _VAR.sub(sub, m.group(1))
            stages.append(Stage(image, m.group(2), ins.line, "$" not in image))
        elif not stages:
            if ins.cmd == "ARG":
                for name, value in split_pairs(ins.args):
                    if value is not None:
                        global_args[name] = value
        else:
            stages[-1].instructions.append(ins)
    return stages


def analyze_dockerfile(text: str, rel: str, *, has_dockerignore: bool | None = None) -> list[Finding]:
    """Audit one Dockerfile. ``has_dockerignore`` False enables the COPY-ALL rule (None = unknown)."""
    from vulnix.scanners.infrastructure.docker_rules import DockerRules

    instructions = parse_instructions(text)
    stages = build_stages(instructions)
    if not stages:
        return []
    return DockerRules(text, rel, stages, has_dockerignore).run()
