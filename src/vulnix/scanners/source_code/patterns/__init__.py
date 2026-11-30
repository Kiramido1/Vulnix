"""Pattern engine for JavaScript/TypeScript, PHP, Java and Go.

A custom lexer classifies every character as code, comment or string literal; rules match code
only, tell constant strings from dynamic construction and use a light per-function taint map
(see ``engine``). Nothing is executed and no external scanner is involved. Every finding is
``POTENTIAL``: the engine sees patterns, not reachability.
"""

from __future__ import annotations

from collections.abc import Callable

from vulnix.models import Finding
from vulnix.scanners.source_code.findings import finalize
from vulnix.scanners.source_code.patterns import golang, java, javascript, php
from vulnix.scanners.source_code.patterns.engine import Ctx

MAX_LINE = 2000  # longer lines mean minified or generated code
_RULES: dict[str, tuple[Callable[[Ctx], None], ...]] = {
    "javascript": javascript.RULES,
    "typescript": javascript.RULES,
    "php": php.RULES,
    "java": java.RULES,
    "go": golang.RULES,
}
LANGUAGES = tuple(_RULES)


def analyze_source(language: str, text: str, rel_path: str) -> list[Finding]:
    """Findings for one source file. Pure: no I/O, the text is never executed."""
    rules = _RULES.get(language)
    if not rules or not text.strip():
        return []
    if any(len(line) > MAX_LINE for line in text.split("\n")):
        return []
    ctx = Ctx(language, text, rel_path)
    for check in rules:
        check(ctx)
    return finalize(ctx.findings, ctx.lines)


__all__ = ["LANGUAGES", "analyze_source"]
