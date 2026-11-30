"""Project discovery engine (scanner 'discovery', stage 0).

Builds the technology inventory of a source tree: frontend and backend frameworks, languages, web
servers, container/orchestration/IaC and deployment configuration, each with evidence, confidence and
the sub-project root it was found in. It reports no vulnerabilities.

Version honesty: a version is set only from a lockfile entry (HIGH trust) or an exact manifest pin;
a range is recorded as a 'declared constraint' in the evidence and the version stays None. A framework
name, a config file, a code import or a Docker image tag never produce a version.

Limits: purely static (nothing is executed or imported); code signatures are sampled (see code.py);
monorepo workspaces are not resolved beyond looking for lockfiles in parent directories.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.discovery import backend, code, infra, node, python
from vulnix.discovery.collector import Collector, Tree, ancestors, basename, parent
from vulnix.models import Finding, Technology

_MANIFESTS = frozenset({
    "package.json", "pyproject.toml", "pipfile", "setup.py", "requirements.txt", "manage.py", "composer.json",
    "pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "gemfile", "cargo.toml",
})
NOTHING_FOUND = "discovery: no recognizable technology was found in the scanned tree"


def project_roots(tree: Tree) -> set[str]:
    """Directories that contain a project manifest."""
    roots: set[str] = set()
    for path in tree.paths:
        low = basename(path).lower()
        if low in _MANIFESTS or low.endswith(".csproj"):
            roots.add(parent(path))
    return roots


def discover(
    files: dict[str, str | None],
    read: Callable[[str], str | None],
    notes: list[str] | None = None,
) -> list[Technology]:
    """Detect technologies in a file listing.

    ``files`` maps a relative posix path to its content, or to None to have it read lazily through
    ``read(path)``. Messages about skipped/malformed files are appended to ``notes`` when given.
    """
    tree = Tree(files, read)
    col = Collector(notes)
    roots = project_roots(tree)

    def code_root(path: str) -> str:
        """Nearest enclosing project root, else the top level."""
        return next((d for d in ancestors(parent(path)) if d in roots), ".")

    def infra_root(path: str) -> str:
        """Nearest enclosing sub-project; else the top-level directory holding the file ('.' at top)."""
        directory = parent(path)
        nested = next((d for d in ancestors(directory) if d in roots and d != "."), None)
        if nested:
            return nested
        first = directory.split("/", 1)[0]
        return "." if first.startswith(".") else first

    node.detect(tree, col)
    python.detect(tree, col)
    backend.detect(tree, col)
    infra.detect(tree, col, infra_root)
    code.detect(tree, col, code_root)
    technologies = col.technologies()
    if not technologies:
        col.note(NOTHING_FOUND)
    return technologies


def classify_roots(technologies: Iterable[Technology]) -> dict[str, str]:
    """Map each root directory to 'frontend' | 'backend' | 'fullstack' | 'infrastructure'.

    Roots holding only languages (no framework, no infrastructure) are omitted: the role is unknown.
    """
    seen: dict[str, set[str]] = {}
    for tech in technologies:
        seen.setdefault(tech.root or ".", set()).add(tech.category)
    out: dict[str, str] = {}
    for root, categories in sorted(seen.items()):
        front, back = "frontend" in categories, "backend" in categories
        if front and back:
            out[root] = "fullstack"
        elif front or back:
            out[root] = "frontend" if front else "backend"
        elif categories & {"infrastructure", "server"}:
            out[root] = "infrastructure"
    return out


@register
class DiscoveryScanner(Scanner):
    name = "discovery"
    title = "Project and technology discovery"
    kind = ScanKind.SOURCE
    stage = 0

    async def run(self, ctx: ScanContext) -> list[Finding]:
        assert ctx.root is not None
        root = ctx.root
        base = root.parent if root.is_file() else root
        files: dict[str, str | None] = {ctx.rel(p) if root.is_dir() else p.name: None for p in ctx.iter_files()}
        notes: list[str] = []
        for tech in discover(files, lambda rel: ctx.read_text(base / rel), notes):
            ctx.inventory.add_tech(tech)
        for note in notes:
            if note not in ctx.inventory.notes:
                ctx.inventory.notes.append(note)
        return []
