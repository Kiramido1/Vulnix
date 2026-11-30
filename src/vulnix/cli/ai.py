"""AI-directed commands: `vulnix analyze`, `vulnix ask`, `vulnix status`,
and the AI workflow behind `vulnix scan all --ai`."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.table import Table

from vulnix.ai.brain import Brain, summarize_environment, summarize_finding
from vulnix.ai.environment import Environment, discover_environment
from vulnix.ai.plan import PlanStep, ValidatedPlan, fallback_plan, validate_plan
from vulnix.ai.provider import AIProvider, AIUnavailableError, GroqProvider
from vulnix.ai.session import AIRunResult, Workflow, same_project
from vulnix.ai.workflow import WorkflowStore
from vulnix.cli import main as cli
from vulnix.core.config import Settings
from vulnix.core.orchestrator import ScanReport
from vulnix.database.repository import ScanRepository

Path_ = Annotated[Path, typer.Argument(help="Project directory (default: current directory).")]


def make_provider(settings: Settings) -> AIProvider | None:
    """The configured provider, or None when no API key is available (the caller says so)."""
    from vulnix.cli.setup import ensure_key

    if settings.no_network:  # --no-network means nothing leaves this machine, the project summary included
        cli.err.print("[dim]AI reasoning is off for this run: --no-network was given.[/]")
        return None
    ensure_key(settings)  # first AI use on this machine: ask for the Groq key once and store it
    return GroqProvider(settings.ai) if GroqProvider.configured(settings.ai) else None


def _no_ai_message(settings: Settings) -> str:
    return (f"AI reasoning is not available: set the {settings.ai.api_key_env} environment variable "
            "(create a key at https://console.groq.com/keys). Deterministic scanning works without it.")


def _show_environment(env: Environment) -> None:
    o = cli.out
    o.print(f"[bold]{env.root}[/]  ·  {env.files_considered} files considered  ·  git: {'yes' if env.is_git_repository else 'no'}"
            f"  ·  vulnix.yaml: {'yes' if env.has_vulnix_config else 'no'}")
    if env.components:
        t = Table("Component", "Kind", "Languages / frameworks", "Ecosystems", "Contains", title="Project components")
        for c in env.components:
            label = c.path + ("  [dim](test fixture)[/]" if c.role != "project" else "")
            tech = ", ".join([*c.frameworks[:4], *[x for x in c.languages[:3] if x not in " ".join(c.frameworks)]]) or "-"
            t.add_row(label, c.kind, tech, ", ".join(c.ecosystems) or "-", ", ".join(sorted(c.evidence)).replace("_", " "))
        o.print(t)
    if env.skipped_directories:
        shown = ", ".join(f"{s.path} ({s.reason})" for s in env.skipped_directories[:8])
        more = f" and {len(env.skipped_directories) - 8} more" if len(env.skipped_directories) > 8 else ""
        o.print(f"[dim]Not scanned: {shown}{more}[/]")
    for item in env.unsupported[:6]:
        o.print(f"[yellow]Unsupported:[/] {item['file']} ({item['reason']})")
    for note in env.notes[:6]:
        o.print(f"[dim]note: {note}[/]")


def _show_plan(validated: ValidatedPlan) -> None:
    o = cli.out
    origin = "AI plan" if validated.plan.source == "ai" else "Rule-based plan (AI not used)"
    t = Table("Capability", "Target", "Why", title=f"{origin}: {validated.plan.project_type}")
    for step in validated.steps:
        t.add_row(step.capability, step.target, step.reason)
    for step in validated.awaiting_approval:
        t.add_row(f"[yellow]{step.capability}[/]", step.target, "needs your approval (contacts the target over the network)")
    o.print(t)
    for r in validated.rejected:
        o.print(f"[red]Rejected:[/] {r.capability} on {r.target} ({r.reason})")


def _approve(steps: list[PlanStep]) -> bool:
    if not sys.stdin.isatty():
        return False
    cli.err.print("[yellow]The plan includes live checks that send requests to:[/] " + ", ".join(sorted({s.target for s in steps})))
    return typer.confirm("Run them? Only approve targets you are authorized to test", default=False)


def run_workflow(settings: Settings, root: Path, *, urls: list[str], request: str | None, approve_live: bool,
                 resume: bool = False, use_ai: bool = True) -> AIRunResult:
    """Drive one workflow and print what happened. Used by `scan all --ai` and the interactive session."""
    provider = make_provider(settings) if use_ai else None
    if use_ai and provider is None and not cli.state.quiet:
        cli.err.print(f"[yellow]{_no_ai_message(settings)}[/] Continuing with the rule-based workflow.")
    db = cli._open_db(settings)
    workflow = Workflow(settings, db, provider=provider, progress=cli._progress, ask_approval=_approve)
    result = asyncio.run(workflow.run(root, urls=urls, request=request, approved={"live"} if approve_live else set(), resume=resume))
    db.dispose()
    return result


def show_result(result: AIRunResult) -> None:
    if cli.state.quiet:
        return
    o = cli.out
    _show_plan(result.plan)
    cli._print_summary(result.report)
    brain = f"AI brain: {result.model}" if result.ai_used else "AI brain: not used"
    colour = {"COMPLETED": "green", "PARTIALLY_COMPLETED": "yellow"}.get(result.state.value, "red")
    o.print(f"\nworkflow #{result.workflow_id}: [{colour}]{result.state.value}[/]  ·  {brain}"
            + (f"  ·  {result.usage.get('requests', 0)} AI request(s), {result.usage.get('prompt_tokens', 0)} prompt tokens" if result.ai_used else ""))
    for c in result.corrections:
        target = f"{c.get('capability', '')} on {c.get('target', '')}".strip() if c.get("capability") else ", ".join(c.get("finding_ids", []))
        o.print(f"  correction ({c.get('by', 'workflow')}): {c['action']} {target} → {c.get('result', '')}  [dim]{c.get('reason', '')[:90]}[/]")
    if result.review is not None and result.ai_used:
        o.print(f"\n[bold]AI assessment[/] [dim](reasoning aid; the findings above are the evidence)[/]\n{result.review.assessment}")
        for step in result.review.next_steps[:5]:
            o.print(f"  • {step}")


# --------------------------------------------------------------------------------------------- commands
@cli.app.command("analyze")
def analyze(path: Path_ = Path("."), verbose: cli.Verbose = False, quiet: cli.Quiet = False) -> None:
    """Understand the project: components, technologies, what will be scanned, and the proposed plan. Scans nothing."""
    cli._flags(verbose, quiet)
    settings = cli._settings()
    root = cli._check_path(path)
    env = discover_environment(root, settings)
    _show_environment(env)
    provider = make_provider(settings)
    plan = None
    if provider is not None:
        try:
            plan = asyncio.run(Brain(provider).plan(env, None, []))
        except AIUnavailableError as exc:
            cli.err.print(f"[yellow]AI planning was not performed ({exc}); showing the rule-based plan.[/]")
    else:
        cli.err.print(f"[yellow]{_no_ai_message(settings)}[/]")
    plan = plan or fallback_plan(env, authorized_urls=[])
    validated = validate_plan(plan, env, authorized_urls=[], approved=set())
    _show_plan(validated)
    if plan.source == "ai" and plan.summary:
        cli.out.print(f"\n[bold]AI summary[/] ({getattr(provider, 'answered_by', None) or provider.model}): {plan.summary}")
    cli.out.print("\nRun it with:  [bold]vulnix scan all --ai[/]")


def _latest_report(settings: Settings, root: Path, run: int | None) -> tuple[ScanReport | None, Any]:
    db = cli._open_db(settings)
    repo = ScanRepository(db)
    if run is None:
        run = next((r["id"] for r in repo.list_runs(50) if same_project(r["target"], root)), None)
    return (repo.load(run) if run is not None else None), db


def _relevant(report: ScanReport, question: str, limit: int) -> list[Any]:
    """Findings most related to the question's words, then by risk. Deterministic selection."""
    words = {w.strip("?.,:;\"'()").lower() for w in question.split() if len(w) > 3}

    def score(f: Any) -> tuple[int, float]:
        text = " ".join([f.title, f.rule_id, f.package or "", " ".join(f.cve_ids), f.category.value,
                         f.attack.vulnerability_type or "" if f.attack else "", f.target]).lower()
        return (sum(1 for w in words if w in text), f.risk.score if f.risk else 0.0)

    return sorted(report.findings, key=score, reverse=True)[:limit]


def answer_question(settings: Settings, root: Path, question: str, run: int | None = None) -> int:
    report, db = _latest_report(settings, root, run)
    if report is None:
        db.dispose()
        cli.err.print("No stored scan for this project yet. Run `vulnix scan all` first.")
        return cli.EXIT_USAGE
    provider = make_provider(settings)
    if provider is None:
        db.dispose()
        cli.err.print(f"[yellow]{_no_ai_message(settings)}[/]\nThe scan results are still available: `vulnix report`.")
        return cli.EXIT_SCAN_FAILED
    env = discover_environment(root, settings) if root.is_dir() else None
    workflow = WorkflowStore(db).latest(str(root))
    selected = _relevant(report, question, settings.ai.max_findings_in_context)
    context = {
        "scan": {"run": report.run_id, "command": report.command, "status": report.status, "summary": report.summary,
                 "modules": [{"module": m.title or m.name, "status": m.status, "reason": m.reason} for m in report.modules],
                 "notes": report.notes[:25]},
        "environment": summarize_environment(env) if env else None,
        "workflow": {"state": workflow["state"], "summary": workflow["data"].get("summary")} if workflow else None,
        "findings_total": len(report.findings), "findings_shown": len(selected),
        "findings": [{**summarize_finding(f), "description": f.description[:300], "remediation": f.remediation[:200],
                      "risk_rationale": (f.risk.rationale[:3] if f.risk else []),
                      "impact": f.attack.business_impact[:200] if f.attack else ""} for f in selected],
    }
    try:
        answer = asyncio.run(Brain(provider).ask(question, context, {f.finding_id for f in report.findings}))
    except AIUnavailableError as exc:
        cli.err.print(f"[yellow]The AI could not answer ({exc}).[/] The scan results are unaffected: `vulnix report`.")
        return cli.EXIT_SCAN_FAILED
    finally:
        db.dispose()
    cli.out.print(answer.answer)
    if answer.finding_ids:
        cli.out.print(f"\n[dim]Based on: {', '.join(answer.finding_ids)} (scan #{report.run_id})[/]")
    if answer.limits:
        cli.out.print(f"[dim]Limits: {answer.limits}[/]")
    cli.out.print(f"[dim]Answer by {getattr(provider, 'answered_by', None) or provider.model}, confidence {answer.confidence}. It explains the scan results; it is not new evidence.[/]")
    return cli.EXIT_OK


@cli.app.command("ask")
def ask(
    question: Annotated[str, typer.Argument(help="Question about this project's latest scan.")],
    path: Annotated[Path, typer.Option("--path", help="Project directory (default: current directory).")] = Path("."),
    run: Annotated[int | None, typer.Option("--run", help="Use this scan run instead of the latest.")] = None,
) -> None:
    """Ask the AI about the stored scan results of this project."""
    settings = cli._settings()
    raise typer.Exit(answer_question(settings, cli._check_path(path), question, run))


@cli.app.command("status")
def status(path: Annotated[Path, typer.Option("--path", help="Project directory (default: current directory).")] = Path(".")) -> None:
    """Workflow state for this project, AI provider configuration and scanner status."""
    settings = cli._settings()
    root = cli._check_path(path)
    o = cli.out
    key = GroqProvider.configured(settings.ai)
    o.print(f"AI provider      groq  ·  model {settings.ai.model}  ·  key ({settings.ai.api_key_env}): "
            + ("[green]set[/]" if key else "[yellow]not set[/] (AI commands fall back to rule-based behaviour)"))
    db = cli._open_db(settings)
    store = WorkflowStore(db)
    latest = store.latest(str(root))
    if latest is None:
        o.print(f"workflow         none recorded for {root}")
    else:
        o.print(f"workflow #{latest['id']}      {latest['state']}  ·  AI used: {'yes (' + str(latest['model']) + ')' if latest['ai_used'] else 'no'}"
                f"  ·  scan run: {latest['scan_run_id'] or '-'}  ·  updated {latest['updated_at']:%Y-%m-%d %H:%M} UTC")
        summary = latest["data"].get("summary") or {}
        for gap in summary.get("coverage_gaps", [])[:5]:
            o.print(f"  [yellow]coverage gap:[/] {gap['reason']}")
        t = Table("Time (UTC)", "Event", "Detail", title="Audit trail (most recent)")
        for e in latest["events"][-14:]:
            detail = ", ".join(f"{k}={str(v)[:60]}" for k, v in e["detail"].items() if v not in (None, "", [], {}))
            t.add_row(f"{e['at']:%H:%M:%S}", e["kind"], detail[:150])
        o.print(t)
        if store.interrupted(str(root)):
            o.print("[yellow]This workflow did not finish.[/] Resume it with: vulnix scan all --ai --resume")
    runs = [r for r in ScanRepository(db).list_runs(50) if same_project(r["target"], root)][:5]
    if runs:
        o.print("recent scans     " + "  ".join(f"#{r['id']} {r['command']} ({r['total']} findings, {r['status']})" for r in runs))
    db.dispose()
