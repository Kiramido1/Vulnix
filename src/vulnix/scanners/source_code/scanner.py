"""MODULE G - static source code analysis scanner: gathers files and dispatches to the engines."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.models import Component, Finding
from vulnix.scanners.source_code import LANGUAGES, analyze_source
from vulnix.scanners.source_code.python import analyze as analyze_python_file

MAX_LINE = 2000  # longer lines mean minified or generated code
_BACKEND_SUFFIXES = {".py", ".php", ".java", ".go"}
_FRONTEND_SUFFIXES = {".jsx", ".tsx", ".vue", ".svelte"}
_FRONTEND_DIRS = {
    "frontend", "client", "web", "ui", "public", "static", "components", "pages", "views", "assets", "www",
}
_FRONTEND_CODE = re.compile(
    r"""\b(?:document|window|localStorage|sessionStorage)\.|from\s+['"](?:react|vue|svelte|@angular/core)\b"""
)


def component_for(rel_path: str, text: str, hint: str | None = None) -> Component:
    """Frontend/Backend attribution of a source file (the user's scope hint wins)."""
    if hint in ("frontend", "backend"):
        return Component.FRONTEND if hint == "frontend" else Component.BACKEND
    path = PurePosixPath(rel_path)
    suffix = path.suffix.lower()
    if suffix in _BACKEND_SUFFIXES:
        return Component.BACKEND
    if suffix in _FRONTEND_SUFFIXES:
        return Component.FRONTEND
    if any(part.lower() in _FRONTEND_DIRS for part in path.parts[:-1]) or _FRONTEND_CODE.search(text):
        return Component.FRONTEND
    return Component.BACKEND  # plain .js/.ts without browser markers: server-side


@register
class SourceCodeScanner(Scanner):
    name = "code"
    title = "Static source code analysis"
    kind = ScanKind.SOURCE

    async def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        skipped_minified = 0
        for path in ctx.iter_files(suffixes=LANGUAGES):
            text = ctx.read_text(path)
            if not text:
                continue
            rel = ctx.rel(path)
            language = LANGUAGES.get(path.suffix.lower())
            if language is None:
                continue
            if any(len(line) > MAX_LINE for line in text.splitlines()):
                skipped_minified += 1
                continue
            try:
                if language == "python":
                    found, error = analyze_python_file(text, rel)
                    if error:
                        ctx.inventory.notes.append(f"code: {rel} could not be parsed as Python ({error})")
                else:
                    found = analyze_source(language, text, rel)
            except Exception as exc:  # noqa: BLE001 - one unreadable file must not abort the scan
                ctx.inventory.notes.append(f"code: analysis of {rel} failed ({type(exc).__name__})")
                continue
            component = component_for(rel, text, ctx.component_hint)
            for finding in found:
                finding.component = component
            findings.extend(found)
        if skipped_minified:
            ctx.inventory.notes.append(
                f"code: {skipped_minified} minified or generated file(s) skipped (line longer than {MAX_LINE} chars)"
            )
        return findings
