"""Self-contained HTML report.

Rendered from ``templates/report.html.j2`` with autoescaping on and StrictUndefined. The page embeds its
CSS, loads nothing external and contains no JavaScript. Only http(s) URLs become hyperlinks (decided in
``common.http_url``); every data value is escaped by Jinja2 and ``|safe`` is never applied to data.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

import vulnix
from vulnix.core.orchestrator import ScanReport
from vulnix.reporting.common import iso_z
from vulnix.reporting.sections import SECTION_TITLES, build_view

TEMPLATE_DIR = Path(__file__).parent / "templates"
TEMPLATE_NAME = "report.html.j2"


@lru_cache(maxsize=1)
def _environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html", "j2"), default_for_string=True, default=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render_html(report: ScanReport) -> str:
    template = _environment().get_template(TEMPLATE_NAME)
    return template.render(
        view=build_view(report),
        sections=SECTION_TITLES,
        version=vulnix.__version__,
        generated=iso_z(report.finished_at or report.started_at),
    )
