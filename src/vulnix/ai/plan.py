"""Execution plans and their validation.

The model proposes; this module decides what is allowed. A step survives only if its capability
is registered, its target is a component the discovery engine found inside the authorized root
(or a URL the operator supplied), and any required approval has been given. Everything else is
rejected and recorded. The model cannot widen the scope: it has no way to name a path or URL that
is not already in the validated environment.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, ValidationError

from vulnix.ai.capabilities import CAPABILITIES, CORRECTIONS, RELEVANT
from vulnix.ai.environment import Environment, normalize_rel

MAX_STEPS = 60


class PlanStep(BaseModel):
    capability: str
    target: str  # component path relative to the root, or a URL for live capabilities
    reason: str = ""


class ExecutionPlan(BaseModel):
    project_type: str = "unknown"
    summary: str = ""
    steps: list[PlanStep] = Field(default_factory=list)
    source: str = "ai"  # "ai" | "deterministic-fallback"


class Rejection(BaseModel):
    capability: str
    target: str
    reason: str


class ValidatedPlan(BaseModel):
    plan: ExecutionPlan
    steps: list[PlanStep] = Field(default_factory=list)  # approved to run now
    awaiting_approval: list[PlanStep] = Field(default_factory=list)
    rejected: list[Rejection] = Field(default_factory=list)


# JSON schema given to the model (strict mode: every property required, no extras).
PLAN_SCHEMA: dict[str, Any] = {
    "type": "object", "additionalProperties": False, "required": ["project_type", "summary", "steps"],
    "properties": {
        "project_type": {"type": "string"},
        "summary": {"type": "string"},
        "steps": {"type": "array", "items": {
            "type": "object", "additionalProperties": False, "required": ["capability", "target", "reason"],
            "properties": {"capability": {"type": "string"}, "target": {"type": "string"}, "reason": {"type": "string"}},
        }},
    },
}


def parse_plan(data: dict[str, Any]) -> ExecutionPlan:
    """Model output -> ExecutionPlan. Raises ValueError when the shape is wrong."""
    try:
        plan = ExecutionPlan.model_validate({**data, "source": "ai"})
    except ValidationError as exc:
        raise ValueError(f"plan does not match the expected structure: {exc.errors()[0]['msg']}") from exc
    plan.steps = plan.steps[:MAX_STEPS]
    return plan


def _inside(root: Path, rel: str) -> bool:
    try:
        (root / rel).resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def validate_plan(
    plan: ExecutionPlan, env: Environment, *, authorized_urls: list[str], approved: set[str]
) -> ValidatedPlan:
    """Keep only steps that name a registered capability and an authorized target."""
    result = ValidatedPlan(plan=plan)
    root = Path(env.root)
    urls = {u.rstrip("/") for u in authorized_urls}
    seen: set[tuple[str, str]] = set()
    for step in plan.steps:
        cap = CAPABILITIES.get(step.capability)
        if cap is None:
            result.rejected.append(Rejection(capability=step.capability[:60], target=step.target[:200],
                                             reason="not a registered capability"))
            continue
        if cap.target == "url":
            target = step.target.strip()
            parts = urlsplit(target)
            if parts.scheme not in ("http", "https") or target.rstrip("/") not in urls:
                result.rejected.append(Rejection(capability=cap.name, target=target[:200],
                                                 reason="URL was not authorized by the operator for this run"))
                continue
        else:
            raw = step.target.strip()
            target = normalize_rel(raw)
            absolute = raw.startswith(("/", "~", "\\")) or re.match(r"[A-Za-z]:", raw) is not None  # POSIX, home, UNC, drive
            if absolute or ".." in target.split("/") or not _inside(root, target):
                result.rejected.append(Rejection(capability=cap.name, target=raw[:200], reason="path is outside the authorized scan root"))
                continue
            if env.component(target) is None:
                result.rejected.append(Rejection(capability=cap.name, target=raw[:200],
                                                 reason="not a component found by project discovery"))
                continue
        key = (cap.name, target)
        if key in seen:
            continue
        seen.add(key)
        clean = PlanStep(capability=cap.name, target=target, reason=step.reason[:300])
        if cap.approval and cap.approval not in approved:
            result.awaiting_approval.append(clean)
        else:
            result.steps.append(clean)
    return result


def fallback_plan(env: Environment, *, authorized_urls: list[str]) -> ExecutionPlan:
    """Rule-based plan used when the AI provider is unavailable. Clearly labelled as such."""
    steps: list[PlanStep] = []
    for component in env.projects:
        for kind in sorted(component.evidence):
            for capability in RELEVANT[kind]:
                steps.append(PlanStep(capability=capability, target=component.path, reason=f"component contains {kind.replace('_', ' ')}"))
        if ("source" in component.evidence or "manifests" in component.evidence) and not any(
            s.capability == "secret_scan" and s.target == component.path for s in steps
        ):
            steps.append(PlanStep(capability="secret_scan", target=component.path, reason="configuration files may hold credentials"))
    for url in authorized_urls:
        steps.append(PlanStep(capability="live_web_scan", target=url, reason="URL supplied by the operator"))
    kinds = {c.kind for c in env.projects}
    project_type = "full_stack" if {"frontend", "backend"} <= kinds or "fullstack" in kinds else (min(kinds) if kinds else "unknown")
    return ExecutionPlan(project_type=project_type, summary="Rule-based plan (AI reasoning was not used).", steps=steps,
                         source="deterministic-fallback")


def coverage_gaps(env: Environment, executed: list[PlanStep]) -> list[dict[str, str]]:
    """Scannable material that no successfully executed step covered. Deterministic."""
    done = {(s.capability, s.target) for s in executed}
    root_done = {s.capability for s in executed if s.target == "."}
    gaps = []
    for component in env.projects:
        for kind in sorted(component.evidence):
            for capability in RELEVANT[kind]:
                covered = (capability, component.path) in done or capability in root_done or any(
                    cap == capability and component.path.startswith(target + "/") for cap, target in done
                )
                if not covered:
                    gaps.append({"component": component.path, "capability": capability,
                                 "reason": f"{component.path} contains {kind.replace('_', ' ')} but {capability} was not run on it"})
    return gaps


CORRECTION_SCHEMA_ACTIONS = sorted(CORRECTIONS)
