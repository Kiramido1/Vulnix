"""Report rendering: one entry point, four formats (json, html, markdown, sarif).

Renderers are pure functions of a ScanReport: no I/O besides loading the bundled HTML template,
no network, deterministic output for the same input.
"""

from __future__ import annotations

from vulnix.core.errors import VulnixError
from vulnix.core.orchestrator import ScanReport

FORMATS: tuple[str, ...] = ("json", "html", "markdown", "sarif")


def render(report: ScanReport, fmt: str) -> str:
    """Render ``report`` as ``fmt`` ('json' | 'html' | 'markdown' | 'sarif')."""
    key = fmt.strip().lower() if isinstance(fmt, str) else ""
    if key == "json":
        from vulnix.reporting.json_report import render_json

        return render_json(report)
    if key == "html":
        from vulnix.reporting.html_report import render_html

        return render_html(report)
    if key in ("markdown", "md"):
        from vulnix.reporting.markdown_report import render_markdown

        return render_markdown(report)
    if key == "sarif":
        from vulnix.reporting.sarif_report import render_sarif

        return render_sarif(report)
    raise VulnixError(f"unknown report format '{fmt}' (available: {', '.join(FORMATS)})")


__all__ = ["FORMATS", "render"]
