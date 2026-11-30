"""Live checks against the real Groq API. Skipped unless VULNIX_LIVE=1 and GROQ_API_KEY are both set.

Run with:  VULNIX_LIVE=1 GROQ_API_KEY=... uv run pytest -o addopts="" -m live tests/integration/test_ai_groq_live.py

Only project metadata of the bundled fixture (file names, package names, finding summaries) is sent.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from vulnix.ai.brain import Brain, summarize_environment, summarize_finding
from vulnix.ai.environment import discover_environment
from vulnix.ai.plan import validate_plan
from vulnix.ai.provider import GroqProvider
from vulnix.ai.session import Workflow
from vulnix.core.config import Settings
from vulnix.database import Database

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "vulnerable_app"
ENABLED = os.environ.get("VULNIX_LIVE") == "1" and bool(os.environ.get("GROQ_API_KEY", "").strip())

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not ENABLED, reason="live Groq tests need VULNIX_LIVE=1 and GROQ_API_KEY"),
]


@pytest.fixture
def project(tmp_path) -> Path:
    dest = tmp_path / "shop"
    shutil.copytree(FIXTURE, dest)
    return dest


@pytest.fixture
def settings(tmp_path) -> Settings:
    # no_network keeps the *scanners* offline; the provider talks to Groq directly and is the only network user here
    return Settings(data_dir=tmp_path / "home", no_network=True)


async def test_live_groq_plan_validates_and_covers_frontend_and_backend(project, settings):
    env = discover_environment(project, settings)
    provider = GroqProvider(settings.ai)
    plan = await Brain(provider).plan(env, "full security assessment", [])

    assert plan.source == "ai" and plan.steps
    validated = validate_plan(plan, env, authorized_urls=[], approved=set())
    assert validated.rejected == [], [r.model_dump() for r in validated.rejected]
    assert validated.awaiting_approval == []
    targets = {s.target for s in validated.steps}
    assert {"frontend", "backend"} <= targets
    by_target = {t: {s.capability for s in validated.steps if s.target == t} for t in targets}
    assert "dependency_scan" in by_target["frontend"] and "dependency_scan" in by_target["backend"]
    assert "source_scan" in by_target["backend"]
    assert provider.usage.requests >= 1 and provider.usage.prompt_tokens > 0


async def test_live_groq_ask_answers_from_scan_context(project, settings):
    db = Database(settings.db_path)
    try:
        result = await Workflow(settings, db, provider=None).run(project)  # deterministic scan: the context to ask about
    finally:
        db.dispose()
    findings = result.report.findings
    assert findings
    context = {"environment": summarize_environment(result.environment), "findings_total": len(findings),
               "findings": [summarize_finding(f) for f in findings[:30]]}
    valid_ids = {f.finding_id for f in findings}
    provider = GroqProvider(settings.ai)
    answer = await Brain(provider).ask("Which three findings should be fixed first, and why?", context, valid_ids)

    assert answer.answer.strip()
    assert answer.confidence in ("low", "medium", "high")
    assert set(answer.finding_ids) <= valid_ids
    assert provider.usage.requests >= 1
