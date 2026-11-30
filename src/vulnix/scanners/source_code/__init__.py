"""MODULE G - static source code analysis (custom engines; no external scanner is used)."""

from __future__ import annotations

from vulnix.models import Finding
from vulnix.scanners.source_code.python import analyze_python

LANGUAGES: dict[str, str] = {
    ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".vue": "javascript", ".svelte": "javascript",
    ".php": "php", ".java": "java", ".go": "go",
}


def analyze_source(language: str, text: str, rel_path: str) -> list[Finding]:
    """Dispatch to the engine of ``language``; ``[]`` when that engine is not available."""
    if language == "python":
        return analyze_python(text, rel_path)
    try:
        from vulnix.scanners.source_code import patterns
    except ImportError:
        return []
    engine = getattr(patterns, "analyze_source", None)
    return list(engine(language, text, rel_path)) if callable(engine) else []


__all__ = ["LANGUAGES", "analyze_python", "analyze_source"]
