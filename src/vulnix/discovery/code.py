"""Source-level signals: language file counts and import/usage signatures in a bounded sample of files.

A code signature alone yields MEDIUM confidence and never a version. Limits: at most MAX_SAMPLED source
files are read (first 64 KB each, in path order); matching is textual, so an import inside a comment
or string can match.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable

from vulnix.discovery.collector import Collector, Tree
from vulnix.models import Confidence

MAX_SAMPLED = 400
MAX_FILES_PER_SIGNAL = 3
MEDIUM = Confidence.MEDIUM

LANGUAGES: dict[str, str] = {
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".py": "Python", ".php": "PHP", ".java": "Java",
    ".cs": "C#", ".go": "Go", ".rb": "Ruby", ".rs": "Rust",
}
_COMPONENT_FILES: dict[str, str] = {".vue": "Vue", ".svelte": "Svelte"}


def _js(module: str) -> re.Pattern[str]:
    q = re.escape(module)
    return re.compile(rf"""(?:from\s+|require\(\s*|import\s+)['"]{q}(?:/[^'"]*)?['"]""")


_JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
# (extensions, technology, category, pattern, description)
SIGNATURES: list[tuple[tuple[str, ...], str, str, re.Pattern[str], str]] = [
    (_JS, "React", "frontend", _js("react"), "imports 'react'"),
    (_JS, "Next.js", "frontend", _js("next"), "imports 'next/*'"),
    (_JS, "Vue", "frontend", _js("vue"), "imports 'vue'"),
    (_JS, "Angular", "frontend", _js("@angular/core"), "imports '@angular/core'"),
    (_JS, "Svelte", "frontend", _js("svelte"), "imports 'svelte'"),
    (_JS, "Express", "backend", _js("express"), "imports/requires 'express'"),
    (_JS, "NestJS", "backend", _js("@nestjs/core"), "imports '@nestjs/core'"),
    ((".py",), "FastAPI", "backend",
     re.compile(r"^\s*(?:from\s+fastapi(?:\.\w+)*\s+import|import\s+fastapi\b)|\bFastAPI\(", re.MULTILINE),
     "imports fastapi / calls FastAPI("),
    ((".py",), "Django", "backend", re.compile(r"^\s*(?:from|import)\s+django\b", re.MULTILINE), "imports django"),
    ((".py",), "Flask", "backend",
     re.compile(r"^\s*(?:from\s+flask\s+import|import\s+flask\b)", re.MULTILINE), "imports flask"),
    ((".java", ".kt"), "Spring Boot", "backend", re.compile(r"@SpringBootApplication\b"),
     "@SpringBootApplication annotation"),
    ((".cs",), "ASP.NET Core", "backend", re.compile(r"\bWebApplication\.CreateBuilder\s*\("),
     "WebApplication.CreateBuilder call"),
    ((".php",), "Laravel", "backend", re.compile(r"^\s*use\s+Illuminate\\", re.MULTILINE), "uses Illuminate\\ namespace"),
    ((".php",), "Symfony", "backend", re.compile(r"^\s*use\s+Symfony\\(?:Component|Bundle)\\", re.MULTILINE),
     "uses Symfony\\ namespace"),
    ((".go",), "Gin", "backend", re.compile(r'"github\.com/gin-gonic/gin"'), "imports gin"),
    ((".go",), "Echo", "backend", re.compile(r'"github\.com/labstack/echo(?:/v\d+)?"'), "imports echo"),
    ((".go",), "Fiber", "backend", re.compile(r'"github\.com/gofiber/fiber(?:/v\d+)?"'), "imports fiber"),
    ((".go",), "chi", "backend", re.compile(r'"github\.com/go-chi/chi(?:/v\d+)?"'), "imports chi"),
]
_SOURCE_EXTS = tuple(sorted({e for exts, *_ in SIGNATURES for e in exts}))


def _ext(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    return "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""


def detect(tree: Tree, col: Collector, root_of: Callable[[str], str]) -> None:
    counts: Counter[tuple[str, str, str]] = Counter()
    sources: list[str] = []
    for path in tree.paths:
        ext = _ext(path)
        if path.endswith(".d.ts"):
            continue
        tech = LANGUAGES.get(ext) or _COMPONENT_FILES.get(ext)
        if tech:
            counts[(tech, root_of(path), ext)] += 1
        if ext in _SOURCE_EXTS:
            sources.append(path)
    for (tech, root, ext), n in sorted(counts.items()):
        category = "frontend" if ext in _COMPONENT_FILES else "language"
        col.add(tech, category, root, source="code", detail=f"{n} {ext} file{'s' if n != 1 else ''}", file=None,
                confidence=MEDIUM)
    if len(sources) > MAX_SAMPLED:
        col.note(f"discovery: code signatures sampled from {MAX_SAMPLED} of {len(sources)} source files")
    hits: Counter[tuple[str, str]] = Counter()
    for path in sources[:MAX_SAMPLED]:
        ext = _ext(path)
        text: str | None = None
        for exts, tech, category, pattern, what in SIGNATURES:
            if ext not in exts:
                continue
            root = root_of(path)
            if hits[(tech, root)] >= MAX_FILES_PER_SIGNAL:
                continue
            if text is None:
                text = tree.head(path) or ""
            if pattern.search(text):
                hits[(tech, root)] += 1
                col.add(tech, category, root, source="code", detail=what, file=path, confidence=MEDIUM)
