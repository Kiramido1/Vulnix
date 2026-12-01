"""AI-directed workflow: discover -> plan -> (approve) -> run -> review -> correct -> report.

The model proposes a plan and corrections. This module validates each proposal, executes the
approved operations through the existing scanner modules, records every step, and finalizes one
report. If the AI provider is unavailable at any point the workflow continues with rule-based
planning and supervision, and says so in the report: scan results never depend on the AI.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from vulnix.ai.brain import Brain, Review, summarize_environment, summarize_finding
from vulnix.ai.capabilities import CAPABILITIES
from vulnix.ai.environment import Environment, discover_environment
from vulnix.ai.plan import ExecutionPlan, PlanStep, ValidatedPlan, coverage_gaps, fallback_plan, validate_plan
from vulnix.ai.provider import AIProvider, AIUnavailableError
from vulnix.ai.supervisor import RETRYABLE, classify_failure, revalidate_dependency_findings
from vulnix.ai.workflow import TRANSITIONS, WorkflowState, WorkflowStore
from vulnix.core.config import Settings
from vulnix.core.errors import NetworkDisabledError, ScopeError
from vulnix.core.net import SafeHttpClient
from vulnix.core.orchestrator import ModuleResult, ProgressFn, ScanReport, finalize_findings, run_modules
from vulnix.core.scanner import ScanContext
from vulnix.database import Database, utcnow
from vulnix.database.repository import ScanRepository
from vulnix.intelligence.store import IntelStore
from vulnix.models import Dependency, Finding, Technology
from vulnix.utils.logging import audit

S = WorkflowState
ApprovalFn = Callable[[list[PlanStep]], bool]
MAX_STORED_RESULT_BYTES = 6_000_000


@dataclass
class StepResult:
    step: PlanStep
    status: str  # ok | failed | skipped
    modules: list[ModuleResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    technologies: list[Technology] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    reason: str | None = None

    @property
    def key(self) -> str:
        return f"{self.step.capability}|{self.step.target}"

    def dump(self) -> dict[str, Any]:
        return {"step": self.step.model_dump(), "status": self.status, "reason": self.reason, "notes": self.notes,
                "modules": [m.model_dump() for m in self.modules], "findings": [f.model_dump(mode="json") for f in self.findings],
                "technologies": [t.model_dump(mode="json") for t in self.technologies],
                "dependencies": [d.model_dump(mode="json") for d in self.dependencies]}

    @classmethod
    def load(cls, data: dict[str, Any]) -> StepResult:
        return cls(step=PlanStep.model_validate(data["step"]), status=data["status"], reason=data.get("reason"), notes=data.get("notes", []),
                   modules=[ModuleResult.model_validate(m) for m in data.get("modules", [])],
                   findings=[Finding.model_validate(f) for f in data.get("findings", [])],
                   technologies=[Technology.model_validate(t) for t in data.get("technologies", [])],
                   dependencies=[Dependency.model_validate(d) for d in data.get("dependencies", [])])


@dataclass
class AIRunResult:
    workflow_id: int
    state: WorkflowState
    report: ScanReport
    environment: Environment
    plan: ValidatedPlan
    ai_used: bool
    model: str | None
    review: Review | None = None
    ai_notes: list[str] = field(default_factory=list)
    corrections: list[dict[str, Any]] = field(default_factory=list)
    usage: dict[str, Any] = field(default_factory=dict)


def same_project(target: str, root: Path) -> bool:
    """A stored scan target belongs to this root: the root itself, optionally followed by ' + <url>'."""
    return target == str(root) or target.startswith(f"{root} + ")


def _prefix(rel_dir: str, path: str | None) -> str | None:
    if path is None or rel_dir == ".":
        return path
    return f"{rel_dir}/{path}"


class Workflow:
    def __init__(
        self, settings: Settings, db: Database, *, provider: AIProvider | None, progress: ProgressFn | None = None,
        ask_approval: ApprovalFn | None = None,
    ) -> None:
        self.settings, self.db = settings, db
        self.provider = provider
        self.brain = Brain(provider) if provider is not None else None
        self.progress = progress
        self.ask_approval = ask_approval
        self.store = WorkflowStore(db)
        self.intel = IntelStore(db)
        self.ai_notes: list[str] = []
        self.ai_used = False
        self.wf = 0

    # ------------------------------------------------------------------ AI calls (never fatal)
    def _ai_failed(self, stage: str, exc: Exception) -> None:
        message = f"AI {stage} was NOT performed ({exc}); rule-based {stage} was used instead."
        if message not in self.ai_notes:
            self.ai_notes.append(message)
        self.store.event(self.wf, "ai_unavailable", stage=stage, error=str(exc)[:300])

    def _answering_model(self) -> str | None:
        """The model that actually answered; notes once when it was not the configured one."""
        if self.provider is None:
            return None
        reason = getattr(self.provider, "fallback_reason", None)
        model = getattr(self.provider, "answered_by", None) or self.provider.model
        if reason and model != self.provider.model:
            note = f"The configured AI model {self.provider.model} did not answer ({reason}); the smaller model {model} was used."
            if not any(n.startswith("The configured AI model") for n in self.ai_notes):  # once per run
                self.ai_notes.append(note)
        return model

    async def _plan(self, env: Environment, request: str | None, urls: list[str]) -> ExecutionPlan:
        if self.brain is None:
            self.ai_notes.append("AI reasoning was not used for this run (no AI provider configured); the plan is rule-based.")
            return fallback_plan(env, authorized_urls=urls)
        try:
            plan = await self.brain.plan(env, request, urls)
            self.ai_used = True
            self.store.event(self.wf, "ai_plan", model=self._answering_model(), project_type=plan.project_type,
                             steps=[s.model_dump() for s in plan.steps])
            return plan
        except AIUnavailableError as exc:
            self._ai_failed("planning", exc)
            return fallback_plan(env, authorized_urls=urls)

    # ------------------------------------------------------------------ execution
    async def _execute(self, step: PlanStep, root: Path) -> StepResult:
        cap = CAPABILITIES[step.capability]
        result = StepResult(step=step, status="ok")
        http = None
        try:
            if cap.target == "url":
                host = urlsplit(step.target).hostname or ""
                if host not in self.settings.scope.allowed_hosts:
                    self.settings.scope.allowed_hosts.append(host)
                http = SafeHttpClient(self.settings)
                await http.check_target(step.target)
                ctx = ScanContext(settings=self.settings, url=step.target, http=http, store=self.intel)
            else:
                ctx = ScanContext(settings=self.settings, root=(root / step.target).resolve(), store=self.intel)
            modules, findings = await run_modules(ctx, list(cap.modules), progress=self.progress)
        except (ScopeError, NetworkDisabledError) as exc:
            result.status, result.reason = "failed", str(exc)
            return result
        finally:
            if http is not None:
                await http.aclose()
        rel = step.target if cap.target == "path" else "."
        for f in findings:
            original = {e.file for e in f.evidence if e.file}
            for e in f.evidence:
                e.file = _prefix(rel, e.file)
            if f.target in original:
                f.target = _prefix(rel, f.target) or f.target
        for dep in ctx.inventory.dependencies:
            dep.source_file = _prefix(rel, dep.source_file) or dep.source_file
        for tech in ctx.inventory.technologies:
            tech.root = rel if tech.root in (None, ".") else _prefix(rel, tech.root)
        label = step.target if cap.target == "url" else rel
        for module in modules:
            module.title = f"{module.title or module.name} [{label}]"
        failed = [m for m in modules if m.status == "failed"]
        result.modules, result.findings = modules, findings
        result.technologies, result.dependencies = ctx.inventory.technologies, ctx.inventory.dependencies
        result.notes = [n if rel == "." else f"{rel}: {n}" for n in ctx.inventory.notes]
        if failed:
            result.status = "failed"
            result.reason = "; ".join(f"{m.name}: {m.reason}" for m in failed)[:500]
        return result

    async def _run_steps(self, steps: list[PlanStep], root: Path, results: dict[str, StepResult]) -> None:
        for step in steps:
            key = f"{step.capability}|{step.target}"
            if key in results and results[key].status == "ok":
                continue  # already done (resumed workflow or duplicate request)
            self.store.event(self.wf, "execute", capability=step.capability, target=step.target, reason=step.reason)
            res = await self._execute(step, root)
            results[key] = res
            self.store.event(self.wf, "executed", capability=step.capability, target=step.target, status=res.status,
                             findings=len(res.findings), reason=res.reason,
                             failure_category=classify_failure(res.reason) if res.status == "failed" else None)
            self._persist(results)

    def _persist(self, results: dict[str, StepResult]) -> None:
        dumped = {k: r.dump() for k, r in results.items()}
        size = sum(len(str(v)) for v in dumped.values())
        if size <= MAX_STORED_RESULT_BYTES:
            self.store.update(self.wf, results=dumped, resumable=True)
        else:  # too large to keep: the run stays auditable but cannot be resumed without re-running
            self.store.update(self.wf, results={}, resumable=False)

    # ------------------------------------------------------------------ review
    def _facts(self, env: Environment, validated: ValidatedPlan, results: dict[str, StepResult], findings: list[Finding]) -> dict[str, Any]:
        ok = [r.step for r in results.values() if r.status == "ok"]
        failures = [
            {"capability": r.step.capability, "target": r.step.target, "reason": r.reason, "category": classify_failure(r.reason),
             "retryable": classify_failure(r.reason) in RETRYABLE}
            for r in results.values() if r.status == "failed"
        ]
        return {
            "executed_ok": [s.model_dump() for s in ok], "failures": failures,
            "coverage_gaps": coverage_gaps(env, ok),
            "skipped_for_approval": [s.model_dump() for s in validated.awaiting_approval],
            "rejected_operations": [r.model_dump() for r in validated.rejected],
            "revalidation": revalidate_dependency_findings(findings, self.intel),
        }

    def _context(self, env: Environment, validated: ValidatedPlan, facts: dict[str, Any], findings: list[Finding]) -> dict[str, Any]:
        ranked = sorted(findings, key=lambda f: (-(f.risk.score if f.risk else 0), f.finding_id))
        limit = self.settings.ai.max_findings_in_context
        counts: dict[str, int] = {}
        for f in findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return {
            "environment": summarize_environment(env), "plan": [s.model_dump() for s in validated.plan.steps], **facts,
            "finding_counts": counts, "findings_total": len(findings), "findings_shown": min(limit, len(ranked)),
            "findings": [summarize_finding(f) for f in ranked[:limit]],
        }

    def _rule_based_corrections(self, facts: dict[str, Any], attempted: set[str]) -> list[dict[str, Any]]:
        out = [{"action": "scan_component", "capability": g["capability"], "target": g["component"], "finding_ids": [],
                "reason": g["reason"], "by": "rule"} for g in facts["coverage_gaps"]]
        out += [{"action": "retry_step", "capability": f["capability"], "target": f["target"], "finding_ids": [],
                 "reason": f"transient failure ({f['category']})", "by": "rule"} for f in facts["failures"] if f["retryable"]]
        return [c for c in out if f"{c['action']}|{c['capability']}|{c['target']}" not in attempted]

    def _validate_corrections(self, wanted: list[dict[str, Any]], env: Environment, urls: list[str], approved: set[str],
                              attempted: set[str]) -> tuple[list[PlanStep], list[dict[str, Any]]]:
        """Corrections -> runnable steps (through the same validator as the plan) plus tagging actions."""
        steps: list[PlanStep] = []
        tagging: list[dict[str, Any]] = []
        for c in wanted:
            key = f"{c['action']}|{c.get('capability', '')}|{c.get('target', '')}"
            if key in attempted:
                continue
            attempted.add(key)
            if c["action"] in ("scan_component", "retry_step"):
                steps.append(PlanStep(capability=c.get("capability", ""), target=c.get("target", ""), reason=c.get("reason", "")))
            else:
                tagging.append(c)
        checked = validate_plan(ExecutionPlan(steps=steps), env, authorized_urls=urls, approved=approved)
        for rejection in checked.rejected:
            self.store.event(self.wf, "rejected_operation", stage="correction", **rejection.model_dump())
            note = f"Rejected AI-requested correction: {rejection.capability} on {rejection.target} ({rejection.reason})"
            if note not in self.ai_notes:
                self.ai_notes.append(note)
        return checked.steps, tagging

    # ------------------------------------------------------------------ the workflow
    async def run(self, root: Path, *, urls: list[str] | None = None, request: str | None = None,
                  approved: set[str] | None = None, resume: bool = False) -> AIRunResult:
        root = root.resolve()
        urls, approved = list(urls or []), set(approved or ())
        results: dict[str, StepResult] = {}
        previous = self.store.interrupted(str(root)) if resume else None
        self.wf = self.store.create(str(root), request)
        audit("ai_workflow_start", workflow=self.wf, root=str(root), ai=self.provider is not None)
        started = utcnow()
        try:
            return await self._run(root, urls, request, approved, results, previous, started)
        except BaseException as exc:  # includes Ctrl-C: leave an accurate state behind, then re-raise
            cancelled = isinstance(exc, (KeyboardInterrupt, SystemExit)) or type(exc).__name__ == "CancelledError"
            state = S.CANCELLED if cancelled else S.FAILED
            try:
                self.store.event(self.wf, "aborted", error=f"{type(exc).__name__}: {exc}"[:300])
                current = WorkflowState(self.store.get(self.wf)["state"])
                if state in TRANSITIONS[current]:
                    self.store.transition(self.wf, state)
            except Exception:  # noqa: BLE001 - bookkeeping must not mask the original error
                audit("ai_workflow_bookkeeping_failed", workflow=self.wf)
            raise

    async def _run(self, root: Path, urls: list[str], request: str | None, approved: set[str],
                   results: dict[str, StepResult], previous: dict[str, Any] | None, started: Any) -> AIRunResult:
        repo = ScanRepository(self.db)
        env = discover_environment(root, self.settings, previous_scans=[
            {"run": r["id"], "command": r["command"], "findings": r["total"]} for r in repo.list_runs(5) if same_project(r["target"], root)
        ])
        self.store.event(self.wf, "environment", components=[c.path for c in env.components], skipped=len(env.skipped_directories),
                         unsupported=len(env.unsupported))
        self.store.transition(self.wf, S.PLANNING)

        if previous and previous["data"].get("resumable") and previous["data"].get("plan"):
            plan = ExecutionPlan.model_validate(previous["data"]["plan"])
            results.update({k: StepResult.load(v) for k, v in previous["data"].get("results", {}).items() if v.get("status") == "ok"})
            self.ai_notes.append(f"Resumed workflow #{previous['id']}: {len(results)} completed step(s) reused, plan unchanged.")
            self.store.event(self.wf, "resumed", from_workflow=previous["id"], reused=sorted(results))
        else:
            plan = await self._plan(env, request, urls)
        validated = validate_plan(plan, env, authorized_urls=urls, approved=approved)
        for rejection in validated.rejected:
            self.store.event(self.wf, "rejected_operation", stage="plan", **rejection.model_dump())
        self.store.update(self.wf, plan=plan.model_dump(), ai_used=self.ai_used, model=self._answering_model() if self.ai_used else None)

        if validated.awaiting_approval:
            self.store.transition(self.wf, S.WAITING_FOR_APPROVAL, steps=[s.model_dump() for s in validated.awaiting_approval])
            granted = bool(self.ask_approval and self.ask_approval(validated.awaiting_approval))
            self.store.event(self.wf, "approval", granted=granted, steps=[s.model_dump() for s in validated.awaiting_approval])
            if granted:
                approved |= {CAPABILITIES[s.capability].approval or "" for s in validated.awaiting_approval}
                validated = validate_plan(plan, env, authorized_urls=urls, approved=approved)
        # "Nothing to scan" is only true when discovery found nothing: an empty or fully rejected AI plan for a real
        # project goes on to the review loop, where the uncovered components are scanned by rule.
        if not validated.steps and not validated.awaiting_approval and not coverage_gaps(env, []):
            self.store.transition(self.wf, S.COMPLETED, note="nothing to scan")
            return self._finish(env, validated, results, {}, None, [], root, urls, started, S.COMPLETED)

        self.store.transition(self.wf, S.RUNNING)
        await self._run_steps(validated.steps, root, results)

        review: Review | None = None
        applied: list[dict[str, Any]] = []
        attempted: set[str] = set()
        facts: dict[str, Any] = {}
        tags: dict[str, list[str]] = {}
        self.store.transition(self.wf, S.REVIEWING)
        for round_no in range(self.settings.ai.max_review_rounds + 1):
            findings = self._merged(results, root, tags)
            facts = self._facts(env, validated, results, findings)
            wanted: list[dict[str, Any]] = []
            if self.brain is not None:
                try:
                    review = await self.brain.review(self._context(env, validated, facts, findings), {f.finding_id for f in findings})
                    self.ai_used = True
                    self._answering_model()
                    self.store.event(self.wf, "ai_review", round=round_no, verdict=review.verdict,
                                     corrections=[c.model_dump() for c in review.corrections], assessment=review.assessment[:600])
                    wanted = [{**c.model_dump(), "by": "ai"} for c in review.corrections]
                except AIUnavailableError as exc:
                    self._ai_failed("review", exc)
                    review = None
            # Coverage gaps and transient failures are corrected whether or not the model asked for it.
            wanted += self._rule_based_corrections(facts, attempted)
            last_round = round_no >= self.settings.ai.max_review_rounds
            if last_round:  # no budget left to run anything, but findings contradicted by revalidation are still tagged
                wanted = []
            steps, tagging = self._validate_corrections(wanted, env, urls, approved, attempted)
            mismatch_ids = {m["finding_id"] for m in facts["revalidation"]["mismatches"]}
            # Finding ids are renumbered when more results arrive, so tags are kept by stable fingerprint.
            fingerprint = {f.finding_id: f.fingerprint for f in findings}
            for action in tagging:
                ids = [i for i in action.get("finding_ids", []) if i in fingerprint]
                if action["action"] == "revalidate_findings":
                    for fid in ids:
                        tags.setdefault(fingerprint[fid], []).append(
                            "revalidated:range-mismatch" if fid in mismatch_ids else "revalidated:range-confirmed")
                else:
                    for fid in ids:
                        tags.setdefault(fingerprint[fid], []).append("needs-review")
                applied.append({**action, "result": "applied"})
                self.store.event(self.wf, "correction", **{k: action[k] for k in ("action", "finding_ids", "reason", "by") if k in action})
            for fid in mismatch_ids:  # a contradicted version match is always flagged, AI or not
                key = fingerprint.get(fid, "")
                if key and "revalidated:range-mismatch" not in tags.get(key, []):
                    tags.setdefault(key, []).append("revalidated:range-mismatch")
            if not steps or last_round:
                break
            self.store.transition(self.wf, S.CORRECTING, round=round_no + 1, steps=[s.model_dump() for s in steps])
            before = {k: r.status for k, r in results.items()}
            await self._run_steps(steps, root, results)
            for step in steps:
                key = f"{step.capability}|{step.target}"
                applied.append({"action": "retry_step" if key in before else "scan_component", "capability": step.capability,
                                "target": step.target, "reason": step.reason, "result": results[key].status})
            self.store.transition(self.wf, S.REVIEWING, round=round_no + 1)

        ok = [r for r in results.values() if r.status == "ok"]
        failed = [r for r in results.values() if r.status == "failed"]
        if results and not ok:
            state = S.FAILED
        elif failed or facts.get("coverage_gaps") or validated.awaiting_approval:
            state = S.PARTIALLY_COMPLETED
        else:
            state = S.COMPLETED
        self.store.transition(self.wf, state)
        return self._finish(env, validated, results, facts, review, applied, root, urls, started, state, tags)

    def _merged(self, results: dict[str, StepResult], root: Path, tags: dict[str, list[str]]) -> list[Finding]:
        """One normalized finding list over every successful step (dedupe, classify, score, number)."""
        raw = [f.model_copy(deep=True) for r in results.values() for f in r.findings]
        findings = finalize_findings(raw, ScanContext(settings=self.settings, root=root))
        ScanRepository(self.db).assign_ids(findings, str(root))  # same ids as earlier scans of this project
        for f in findings:
            for tag in tags.get(f.fingerprint, []):
                if tag not in f.tags:
                    f.tags.append(tag)
        return findings

    def _finish(self, env: Environment, validated: ValidatedPlan, results: dict[str, StepResult], facts: dict[str, Any],
                review: Review | None, applied: list[dict[str, Any]], root: Path, urls: list[str], started: Any,
                state: WorkflowState, tags: dict[str, list[str]] | None = None) -> AIRunResult:
        findings = self._merged(results, root, tags or {})
        modules = [m for r in results.values() for m in r.modules]
        for step in validated.awaiting_approval:
            modules.append(ModuleResult(name=step.capability, title=f"{step.capability} [{step.target}]", status="skipped",
                                        reason="operator approval for live scanning was not given"))
        for r in results.values():
            if r.status == "failed" and not r.modules:
                modules.append(ModuleResult(name=r.step.capability, title=f"{r.step.capability} [{r.step.target}]", status="failed", reason=r.reason))
        notes = list(dict.fromkeys(n for r in results.values() for n in r.notes))
        notes += env.notes  # what discovery could not assess (nothing recognisable, no lockfile, no manifest)
        notes += [f"{u['file']}: not analysed ({u['reason']} is not supported)" for u in env.unsupported]
        notes += [f"Coverage gap: {g['reason']}" for g in facts.get("coverage_gaps", [])]
        notes += [f"Rejected AI-requested operation: {r.capability} on {r.target} ({r.reason})" for r in validated.rejected]
        for m in facts.get("revalidation", {}).get("mismatches", []):
            notes.append(f"{m['finding_id']} ({m['package']}): {m['issue']}; tagged for review.")
        model = self._answering_model() if self.ai_used else None
        if self.ai_used and review is not None:
            notes.append(f"AI assessment ({model}; reasoning aid, not evidence): {review.assessment[:700]}")
            notes += [f"AI concern: {c[:300]}" for c in review.concerns[:6]]
            for chain in review.attack_chains[:5]:
                notes.append(f"AI-suggested attack chain ({chain.get('confidence', 'low')} confidence, unverified): "
                             f"{chain.get('title', '')[:120]} [{', '.join(chain['finding_ids'])}] {chain.get('explanation', '')[:400]}")
        notes += self.ai_notes
        status = {S.COMPLETED: "completed", S.PARTIALLY_COMPLETED: "partial", S.FAILED: "failed"}.get(state, "partial")
        dependencies, technologies = [], []
        seen_deps: set[tuple[str, str, str | None]] = set()
        for r in results.values():
            for d in r.dependencies:
                key = (d.source_file, d.name, d.version)
                if key not in seen_deps:
                    seen_deps.add(key)
                    dependencies.append(d)
            for t in r.technologies:
                if not any(x.name == t.name and x.root == t.root for x in technologies):
                    technologies.append(t)
        target = " + ".join([str(root), *urls])
        report = ScanReport(
            command="ai-scan" if self.ai_used else "scan (rule-based workflow)", target=target, profile=self.settings.profile, status=status,
            started_at=started, finished_at=utcnow(), modules=modules, findings=findings, technologies=technologies,
            dependencies=dependencies, notes=list(dict.fromkeys(notes)),
            settings={"profile": self.settings.profile, "min_severity": self.settings.min_severity, "no_network": self.settings.no_network,
                      "excludes": self.settings.excludes, "allowed_hosts": self.settings.scope.allowed_hosts,
                      "ai_used": self.ai_used, "ai_model": model, "plan_source": validated.plan.source,
                      "modules_requested": [f"{s.capability}@{s.target}" for s in validated.plan.steps]},
        )
        if results or findings:
            report.run_id = ScanRepository(self.db).save(report, project_identifier=str(root), project_name=root.name, asset_type="directory")
        usage = self.provider.usage.as_dict() if self.provider is not None else {}
        self.store.update(self.wf, ai_used=self.ai_used, model=model, scan_run_id=report.run_id, usage=usage,
                          summary={"state": state.value, "findings": len(findings), "corrections": applied,
                                   "coverage_gaps": facts.get("coverage_gaps", []), "ai_notes": self.ai_notes})
        audit("ai_workflow_end", workflow=self.wf, state=state.value, ai_used=self.ai_used, findings=len(findings))
        return AIRunResult(workflow_id=self.wf, state=state, report=report, environment=env, plan=validated, ai_used=self.ai_used,
                           model=model, review=review, ai_notes=list(self.ai_notes), corrections=applied, usage=usage)
