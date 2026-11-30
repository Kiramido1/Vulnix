"""MODULE F - dependency security scanner: parse manifests/lockfiles, then correlate with intelligence."""

from __future__ import annotations

from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.intelligence.correlation.engine import Correlator
from vulnix.models import Finding
from vulnix.scanners.dependencies import hygiene, parsers

CONFIG_FILES = (".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", "pip.ini", ".pypirc", "nuget.config", "auth.json")


@register
class DependencyScanner(Scanner):
    name = "dependencies"
    title = "Dependency vulnerabilities"
    kind = ScanKind.SOURCE

    async def run(self, ctx: ScanContext) -> list[Finding]:
        deps = parsers.parse_project(ctx)
        ctx.inventory.dependencies.extend(deps)
        files: dict[str, str] = {}
        wanted = {d.source_file for d in deps}
        for path in ctx.iter_files():
            rel = ctx.rel(path)
            if (rel in wanted or path.name.lower() in CONFIG_FILES or path.name.lower() in hygiene.HYGIENE_CONFIG_FILES
                    or parsers.is_supported(path.name, rel)):
                text = ctx.read_text(path)
                if text is not None:
                    files[rel] = text
        findings = hygiene.analyze_hygiene(deps, files)
        if not deps:
            ctx.inventory.notes.append("No dependency manifests or lockfiles were found.")
            return findings
        if ctx.store is None:
            ctx.inventory.notes.append("Vulnerability intelligence store unavailable; dependencies were inventoried but not correlated.")
            return findings
        correlator = Correlator(ctx.store, ctx.settings)  # type: ignore[arg-type]
        findings += await correlator.correlate_dependencies(deps)
        ctx.inventory.notes.extend(correlator.stats.notes)
        declared_only = sum(1 for d in deps if not d.version)
        if declared_only:
            ctx.inventory.notes.append(
                f"{declared_only} dependencies are declared with a version range only. A declaration is not proof of what "
                "is installed or deployed; add a lockfile for exact matching."
            )
        return findings
