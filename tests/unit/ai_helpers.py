"""Shared helpers for the AI-brain tests: a recording fake provider and small project builders."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vulnix.ai.provider import Usage
from vulnix.ai.session import AIRunResult, Workflow
from vulnix.core.config import Settings
from vulnix.database import Database

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "vulnerable_app"

# evidence kind -> capabilities a well-behaved model plans (written by hand, not imported from the code under test)
WANTED = {
    "manifests": ["dependency_scan"],
    "source": ["source_scan", "secret_scan"],
    "infrastructure": ["infrastructure_scan"],
    "server_config": ["server_config_scan"],
}


@dataclass
class Call:
    schema_name: str
    system: str
    user: str  # the raw JSON string sent as the user message
    schema: dict[str, Any]

    @property
    def payload(self) -> dict[str, Any]:
        return json.loads(self.user)

    @property
    def text(self) -> str:
        return self.system + "\n" + self.user


def accept_review(**extra: Any) -> dict[str, Any]:
    return {"verdict": "accept", "assessment": "Looks complete.", "corrections": [], "related_findings": [],
            "attack_chains": [], "concerns": [], "next_steps": [], **extra}


def correction(action: str, capability: str = "", target: str = "", finding_ids: list[str] | None = None, reason: str = "because") -> dict:
    return {"action": action, "capability": capability, "target": target, "finding_ids": finding_ids or [], "reason": reason}


def good_plan(payload: dict[str, Any], *, only: set[str] | None = None) -> dict[str, Any]:
    """What an obedient model returns: every relevant capability for every project component in the prompt."""
    steps = []
    for comp in payload["untrusted_data"]["environment"]["components"]:
        if comp["role"] != "project" or (only is not None and comp["path"] not in only):
            continue
        for kind in comp["contains"]:
            for cap in WANTED[kind]:
                steps.append({"capability": cap, "target": comp["path"], "reason": f"has {kind}"})
    for url in payload.get("authorized_urls", []):
        steps.append({"capability": "live_web_scan", "target": url, "reason": "URL given by the operator"})
    return {"project_type": "full_stack", "summary": "planned by the fake model", "steps": steps}


def plan_of(*steps: tuple[str, str]) -> dict[str, Any]:
    return {"project_type": "unknown", "summary": "hand-written plan",
            "steps": [{"capability": c, "target": t, "reason": "test"} for c, t in steps]}


class FakeProvider:
    """Stands in for Groq. ``plan`` / ``review`` / ``answer`` may each be a value, an exception to raise,
    a callable ``(payload) -> value``, or a list consumed one item per call (last repeats)."""

    name = "fake"
    model = "fake-model"

    def __init__(self, plan: Any = good_plan, review: Any = None, answer: Any = None) -> None:
        self.usage = Usage()
        self.calls: list[Call] = []
        self._outputs = {
            "execution_plan": plan,
            "scan_review": accept_review() if review is None else review,
            "answer": answer if answer is not None else {"answer": "fake answer", "finding_ids": [], "confidence": "low", "limits": "none"},
        }

    def of(self, schema_name: str) -> list[Call]:
        return [c for c in self.calls if c.schema_name == schema_name]

    @property
    def sent(self) -> str:
        """Everything that was sent to the model, as one string."""
        return "\n".join(c.text for c in self.calls)

    async def complete_json(self, system: str, user: str, *, schema: dict[str, Any], schema_name: str) -> dict[str, Any]:
        call = Call(schema_name, system, user, schema)
        self.calls.append(call)
        n = len(self.of(schema_name))
        out = self._outputs[schema_name]
        if isinstance(out, list):
            out = out[min(n, len(out)) - 1]
        if callable(out) and not isinstance(out, BaseException):
            out = out(call.payload)
        if isinstance(out, BaseException):
            raise out
        self.usage.add(self.model, {"prompt_tokens": 10, "completion_tokens": 5})
        return out


def make_settings(tmp_path: Path, **kwargs: Any) -> Settings:
    return Settings(data_dir=tmp_path / "home", no_network=True, **kwargs)


def copy_fixture(tmp_path: Path, name: str = "shop") -> Path:
    """A copy of the vulnerable fixture outside any ``tests/`` directory."""
    dest = tmp_path / name
    shutil.copytree(FIXTURE, dest)
    return dest


def write(root: Path, rel: str, text: str = "") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


async def run_workflow(settings: Settings, db: Database, root: Path, provider: Any = None, *,
                       ask_approval: Any = None, **run_kwargs: Any) -> tuple[AIRunResult, Workflow]:
    workflow = Workflow(settings, db, provider=provider, ask_approval=ask_approval)
    result = await workflow.run(root, **run_kwargs)
    return result, workflow


def events(workflow: Workflow, kind: str | None = None) -> list[dict[str, Any]]:
    all_events = workflow.store.get(workflow.wf)["events"]
    return [e for e in all_events if kind is None or e["kind"] == kind]


def executed(workflow: Workflow) -> list[tuple[str, str]]:
    """(capability, target) of every step the workflow started executing, from its audit trail."""
    return [(e["detail"]["capability"], e["detail"]["target"]) for e in events(workflow, "execute")]


def evidence_files(result: AIRunResult) -> list[str]:
    return [e.file for f in result.report.findings for e in f.evidence if e.file]
