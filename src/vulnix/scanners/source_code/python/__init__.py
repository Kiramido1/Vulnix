"""Python half of the static analysis engine (AST based, with intraprocedural taint tracking)."""

from __future__ import annotations

from vulnix.models import Finding
from vulnix.scanners.source_code.python.engine import analyze


def analyze_python(text: str, rel_path: str) -> list[Finding]:
    """Findings of one Python source file. Pure; a file that does not parse yields ``[]``."""
    return analyze(text, rel_path)[0]


__all__ = ["analyze", "analyze_python"]
