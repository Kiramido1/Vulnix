"""The AI-directed workflow end to end with a fake provider: state machine, validation, supervision, resume."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from ai_helpers import (
    FakeProvider,
    accept_review,
    copy_fixture,
    correction,
    events,
    evidence_files,
    executed,
    good_plan,
    make_settings,
    plan_of,
    run_workflow,
    write,
)

from vulnix.ai.provider import AIUnavailableError
from vulnix.ai.session import Workflow
from vulnix.ai.supervisor import RETRYABLE, classify_failure
from vulnix.ai.workflow import TERMINAL, TRANSITIONS, WorkflowState, WorkflowStore
from vulnix.core.errors import ScannerError, VulnixError
from vulnix.core.scanner import all_scanners
from vulnix.database.repository import ScanRepository
from vulnix.reporting import FORMATS, render

S = WorkflowState
SOURCE_SCANNERS = ("discovery", "dependencies", "code", "secrets", "infra", "server-config")
ALL_STEPS = {
    ("dependency_scan", "backend"), ("source_scan", "backend"), ("secret_scan", "backend"),
    ("dependency_scan", "frontend"), ("source_scan", "frontend"), ("secret_scan", "frontend"),
    ("infrastructure_scan", "infra"), ("server_config_scan", "infra"),
    ("infrastructure_scan", "backend"),  # backend/.env is audited by the infrastructure scanner
}
URL = "http://127.0.0.1:9/"


@pytest.fixture
def cfg(tmp_path):
    return make_settings(tmp_path)


@pytest.fixture
def project(tmp_path) -> Path:
    return copy_fixture(tmp_path)


def patch_scanner(monkeypatch, name: str, fn) -> None:
    """Replace a scanner's ``run`` with ``async fn(scanner, ctx, original)``."""
    cls = all_scanners()[name]
    original = cls.run

    async def run(self, ctx):
        return await fn(self, ctx, original)

    monkeypatch.setattr(cls, "run", run)


def fail_scanner(monkeypatch, name: str, exc: BaseException, *, only_root: str | None = None) -> list[str]:
    seen: list[str] = []

    async def boom(self, ctx, original):
        seen.append(ctx.root.name if ctx.root else str(ctx.url))
        if only_root is None or (ctx.root is not None and ctx.root.name == only_root):
            raise exc
        return await original(self, ctx)

    patch_scanner(monkeypatch, name, boom)
    return seen


def fingerprints(report) -> list[str]:
    return sorted(f.fingerprint for f in report.findings)


async def baseline(tmp_path, project):
    """The same project scanned by the rule-based workflow in a separate database."""
    from vulnix.database import Database

    settings = make_settings(tmp_path / "baseline")
    database = Database(settings.db_path)
    try:
        result, _ = await run_workflow(settings, database, project)
    finally:
        database.dispose()
    return result


# ====================================================================== WorkflowStore
def test_workflow_starts_in_discovering_with_an_event(db):
    store = WorkflowStore(db)
    wf = store.create("/tmp/project", "scan it")
    row = store.get(wf)
    assert row["state"] == "DISCOVERING" and row["root"] == "/tmp/project" and row["request"] == "scan it"
    assert row["ai_used"] is False and row["model"] is None and row["scan_run_id"] is None
    assert [(e["kind"], e["detail"]) for e in row["events"]] == [("state", {"to": "DISCOVERING"})]
    assert store.get(9999) is None


VALID_PATHS = [
    [S.PLANNING, S.RUNNING, S.REVIEWING, S.COMPLETED],
    [S.PLANNING, S.COMPLETED],
    [S.PLANNING, S.WAITING_FOR_APPROVAL, S.RUNNING, S.REVIEWING, S.CORRECTING, S.REVIEWING, S.PARTIALLY_COMPLETED],
    [S.PLANNING, S.WAITING_FOR_APPROVAL, S.PARTIALLY_COMPLETED],
    [S.PLANNING, S.WAITING_FOR_APPROVAL, S.CANCELLED],
    [S.PLANNING, S.RUNNING, S.FAILED],
    [S.PLANNING, S.RUNNING, S.REVIEWING, S.CORRECTING, S.CANCELLED],
    [S.FAILED],
    [S.CANCELLED],
]


@pytest.mark.parametrize("path", VALID_PATHS, ids=lambda p: "->".join(s.value for s in p))
def test_valid_state_transitions(db, path):
    store = WorkflowStore(db)
    wf = store.create("/r", None)
    for state in path:
        store.transition(wf, state)
    assert store.get(wf)["state"] == path[-1].value
    states = [e["detail"]["to"] for e in store.get(wf)["events"] if e["kind"] == "state"]
    assert states == ["DISCOVERING", *[s.value for s in path]]


INVALID = [
    ([], S.RUNNING), ([], S.REVIEWING), ([], S.COMPLETED), ([], S.PARTIALLY_COMPLETED), ([], S.WAITING_FOR_APPROVAL),
    ([S.PLANNING], S.REVIEWING), ([S.PLANNING], S.CORRECTING), ([S.PLANNING], S.DISCOVERING), ([S.PLANNING], S.PARTIALLY_COMPLETED),
    ([S.PLANNING, S.RUNNING], S.COMPLETED), ([S.PLANNING, S.RUNNING], S.PLANNING), ([S.PLANNING, S.RUNNING], S.CORRECTING),
    ([S.PLANNING, S.RUNNING, S.REVIEWING], S.RUNNING),
    ([S.PLANNING, S.RUNNING, S.REVIEWING, S.CORRECTING], S.COMPLETED),
    ([S.PLANNING, S.WAITING_FOR_APPROVAL], S.COMPLETED), ([S.PLANNING, S.WAITING_FOR_APPROVAL], S.REVIEWING),
    ([S.PLANNING, S.COMPLETED], S.RUNNING), ([S.PLANNING, S.COMPLETED], S.FAILED), ([S.PLANNING, S.COMPLETED], S.PLANNING),
    ([S.FAILED], S.PLANNING), ([S.FAILED], S.COMPLETED), ([S.CANCELLED], S.RUNNING), ([S.CANCELLED], S.COMPLETED),
    ([S.PLANNING, S.WAITING_FOR_APPROVAL, S.PARTIALLY_COMPLETED], S.COMPLETED),
]


@pytest.mark.parametrize("path,bad", INVALID, ids=lambda v: v.value if isinstance(v, S) else "->".join(s.value for s in v) or "start")
def test_invalid_state_transition_raises_and_changes_nothing(db, path, bad):
    store = WorkflowStore(db)
    wf = store.create("/r", None)
    for state in path:
        store.transition(wf, state)
    before = store.get(wf)
    with pytest.raises(VulnixError, match="invalid workflow transition"):
        store.transition(wf, bad)
    after = store.get(wf)
    assert after["state"] == before["state"] and len(after["events"]) == len(before["events"])


def test_transition_table_is_closed_and_terminal_states_have_no_exits():
    assert set(TRANSITIONS) == set(S)
    assert TERMINAL == {S.COMPLETED, S.PARTIALLY_COMPLETED, S.FAILED, S.CANCELLED}
    for state in TERMINAL:
        assert TRANSITIONS[state] == set()
    for state in set(S) - TERMINAL:
        assert {S.CANCELLED} <= TRANSITIONS[state], f"{state} must be cancellable"
        assert state not in TRANSITIONS[state]
    assert S.DISCOVERING not in {t for targets in TRANSITIONS.values() for t in targets}


def test_events_are_stored_in_order_with_details(db):
    store = WorkflowStore(db)
    wf = store.create("/r", None)
    store.event(wf, "environment", components=["a", "b"])
    store.transition(wf, S.PLANNING)
    store.event(wf, "rejected_operation", capability="run_shell", target="x", reason="not a registered capability")
    store.transition(wf, S.RUNNING, note="go")
    store.event(wf, "k" * 100)
    got = store.get(wf)["events"]
    assert [e["kind"] for e in got] == ["state", "environment", "state", "rejected_operation", "state", "k" * 32]
    assert got[1]["detail"] == {"components": ["a", "b"]}
    assert got[2]["detail"] == {"from": "DISCOVERING", "to": "PLANNING"}
    assert got[4]["detail"] == {"from": "PLANNING", "to": "RUNNING", "note": "go"}
    assert [e["at"] for e in got] == sorted(e["at"] for e in got)


def test_update_merges_data_and_sets_columns(db):
    store = WorkflowStore(db)
    wf = store.create("/r", None)
    store.update(wf, plan={"steps": []})
    store.update(wf, ai_used=True, model="m", scan_run_id=None, results={"a": 1})
    row = store.get(wf)
    assert row["data"]["plan"] == {"steps": []} and row["data"]["results"] == {"a": 1}
    assert row["ai_used"] is True and row["model"] == "m"
    assert row["data"]["pending"] == [] and row["data"]["done"] == []


def test_latest_list_and_interrupted(db):
    store = WorkflowStore(db)
    assert store.latest() is None and store.latest("/a") is None and store.list() == [] and store.interrupted("/a") is None
    a1 = store.create("/a", None)
    b1 = store.create("/b", None)
    a2 = store.create("/a", "second")
    assert store.latest()["id"] == a2
    assert store.latest("/a")["id"] == a2 and store.latest("/b")["id"] == b1 and store.latest("/c") is None
    assert [w["id"] for w in store.list()] == [a2, b1, a1]
    assert [w["id"] for w in store.list(limit=2)] == [a2, b1]
    assert "events" not in store.list()[0] and "events" in store.latest()
    # a workflow that never reached a terminal state is interrupted
    assert store.interrupted("/a")["id"] == a2 and store.interrupted("/b")["id"] == b1 and store.interrupted("/c") is None
    # one that finished normally is not, and an older unfinished one is not resurrected behind it
    store.transition(a2, S.PLANNING)
    store.transition(a2, S.COMPLETED)
    store.update(a2, summary={"state": "COMPLETED"})
    assert store.interrupted("/a") is None
    assert store.interrupted("/b")["id"] == b1


@pytest.mark.parametrize("state", [S.CANCELLED, S.FAILED])
def test_aborted_workflow_counts_as_interrupted_until_it_has_a_final_summary(db, state):
    """Ctrl-C leaves CANCELLED and a crash leaves FAILED: both must be resumable, a finished FAILED run must not."""
    store = WorkflowStore(db)
    wf = store.create("/a", None)
    store.transition(wf, S.PLANNING)
    store.transition(wf, state)
    assert store.interrupted("/a")["id"] == wf
    store.update(wf, summary={"state": state.value})
    assert store.interrupted("/a") is None


# ====================================================================== 1-3: what gets scanned
@pytest.mark.parametrize("provider_factory", [lambda: None, lambda: FakeProvider(), lambda: FakeProvider(plan=plan_of())],
                         ids=["no-ai", "ai", "ai-empty-plan"])
async def test_s01_empty_directory(tmp_path, cfg, db, provider_factory):
    root = tmp_path / "empty"
    root.mkdir()
    provider = provider_factory()
    result, wf = await run_workflow(cfg, db, root, provider)
    assert result.state is S.COMPLETED
    assert result.report.findings == [] and result.report.modules == []
    assert result.report.status == "completed"
    assert result.environment.components == []
    assert any("No recognisable project" in n for n in result.report.notes)
    assert executed(wf) == []
    assert wf.store.get(wf.wf)["state"] == "COMPLETED"
    if provider is not None:  # asked at most once, and never to review a scan that did not happen
        assert len(provider.of("execution_plan")) <= 1 and provider.of("scan_review") == []
        for call in provider.of("execution_plan"):
            assert call.payload["untrusted_data"]["environment"]["components"] == []


async def test_s01_empty_directory_model_inventing_steps_gets_them_rejected(tmp_path, cfg, db):
    root = tmp_path / "empty"
    root.mkdir()
    provider = FakeProvider(plan=plan_of(("source_scan", "."), ("dependency_scan", "backend"), ("secret_scan", "/")))
    result, wf = await run_workflow(cfg, db, root, provider)
    assert result.state is S.COMPLETED and result.report.findings == []
    assert executed(wf) == []
    assert len(result.plan.rejected) == 3 and len(events(wf, "rejected_operation")) == 3


async def test_s02_single_project(tmp_path, cfg, db):
    root = tmp_path / "app"
    write(root, "requirements.txt", "flask==0.12.2\n")
    write(root, "app.py", "import os\n\ndef run(cmd):\n    return os.system(cmd)\n\nresult = eval(input())\n")
    result, wf = await run_workflow(cfg, db, root, FakeProvider())
    assert [c.path for c in result.environment.components] == ["."]
    assert sorted(executed(wf)) == [("dependency_scan", "."), ("secret_scan", "."), ("source_scan", ".")]
    assert result.state is S.COMPLETED and result.report.status == "completed"
    assert result.ai_used is True and result.model == "fake-model"
    assert result.report.findings, "the eval/os.system source file must produce findings"
    assert "app.py" in evidence_files(result)  # root component: paths are not prefixed
    assert all(m.title.endswith("[.]") for m in result.report.modules)
    assert result.report.run_id is not None


async def test_s03_sibling_projects_are_each_scanned(tmp_path, cfg, db):
    root = tmp_path / "work"
    write(root, "shop/package.json", '{"name": "shop", "dependencies": {"react": "18.2.0"}}')
    write(root, "shop/src/a.js", "document.write(location.hash); eval(location.hash)\n")
    write(root, "blog/requirements.txt", "flask==0.12.2\n")
    write(root, "blog/app.py", "import os\nos.system(input())\nresult = eval(input())\n")
    result, wf = await run_workflow(cfg, db, root, None)
    assert [c.path for c in result.environment.components] == ["blog", "shop"]
    assert set(executed(wf)) == {(c, t) for t in ("blog", "shop") for c in ("dependency_scan", "source_scan", "secret_scan")}
    assert result.state is S.COMPLETED
    files = set(evidence_files(result))
    assert "blog/app.py" in files and "shop/src/a.js" in files
    assert all(f.startswith(("blog/", "shop/")) for f in files)
    titles = [m.title for m in result.report.modules]
    assert any(t.endswith("[blog]") for t in titles) and any(t.endswith("[shop]") for t in titles)


async def test_s04_nested_fixture_project_is_fully_scanned_by_an_ai_plan(cfg, db, project):
    provider = FakeProvider()
    result, wf = await run_workflow(cfg, db, project, provider, request="full check please")
    assert set(executed(wf)) == ALL_STEPS and len(executed(wf)) == 9
    assert result.state is S.COMPLETED
    assert result.plan.plan.source == "ai" and result.plan.rejected == []
    assert [c.schema_name for c in provider.calls] == ["execution_plan", "scan_review"]
    assert provider.calls[0].payload["untrusted_data"]["operator_request"] == "full check please"
    row = wf.store.get(wf.wf)
    assert row["state"] == "COMPLETED" and row["ai_used"] is True and row["model"] == "fake-model"
    assert row["scan_run_id"] == result.report.run_id and row["request"] == "full check please"
    assert row["data"]["summary"]["findings"] == len(result.report.findings)
    states = [e["detail"]["to"] for e in row["events"] if e["kind"] == "state"]
    assert states == ["DISCOVERING", "PLANNING", "RUNNING", "REVIEWING", "COMPLETED"]


async def test_s05_unsupported_formats_reach_the_final_report(tmp_path, cfg, db):
    root = tmp_path / "poly"
    write(root, "elixir/mix.exs", "defmodule X do end")
    write(root, "flutter/pubspec.yaml", "name: app")
    write(root, "ruby/Gemfile", "gem 'rails'")
    write(root, "api/requirements.txt", "flask==0.12.2\n")
    result, _ = await run_workflow(cfg, db, root, None)
    assert {u["file"] for u in result.environment.unsupported} == {"elixir/mix.exs", "flutter/pubspec.yaml", "ruby/Gemfile"}
    for file in ("elixir/mix.exs", "flutter/pubspec.yaml", "ruby/Gemfile"):
        assert any(n.startswith(f"{file}: not analysed") for n in result.report.notes), file
    stored = ScanRepository(db).load(result.report.run_id)
    assert any(n.startswith("elixir/mix.exs: not analysed") for n in stored.notes)


async def test_s05_only_unsupported_formats_still_reports_them(tmp_path, cfg, db):
    root = tmp_path / "poly"
    write(root, "mix.exs", "defmodule X do end")
    result, _ = await run_workflow(cfg, db, root, None)
    assert result.state is S.COMPLETED and result.report.findings == []
    assert any(n.startswith("mix.exs: not analysed") for n in result.report.notes)
    assert any("No recognisable project" in n for n in result.report.notes)


async def test_s06_missing_dependency_files_are_noted_in_the_report(tmp_path, cfg, db):
    root = tmp_path / "gaps"
    write(root, "scripts/tool.py", "print(1)\n")
    write(root, "web/package.json", '{"name": "x", "dependencies": {"lodash": "^4.0.0"}}')
    result, _ = await run_workflow(cfg, db, root, None)
    assert "scripts: source code without a dependency manifest; dependencies cannot be assessed." in result.report.notes
    assert "web: dependency manifest without a lockfile; installed versions cannot be confirmed." in result.report.notes


async def test_s07_excluded_and_fixture_directories_are_never_executed(tmp_path, cfg, db):
    root = tmp_path / "cluttered"
    for directory in ("node_modules/left-pad", ".venv/lib/pkg", "dist", "tests/fixtures/sample", "real"):
        write(root, f"{directory}/package.json", '{"name": "x", "dependencies": {"lodash": "4.17.20"}}')
        write(root, f"{directory}/index.js", "eval(location.hash)\n")
    result, wf = await run_workflow(cfg, db, root, None)
    assert {target for _, target in executed(wf)} == {"real"}
    assert all(f.startswith("real/") for f in evidence_files(result))
    assert result.state is S.COMPLETED  # an unplanned test fixture is not a coverage gap


# ====================================================================== 9 / 16: rejected operations
MALICIOUS_STEPS = [
    ("run_shell", "rm -rf /"), ("exec", "backend"), ("", "backend"),
    ("secret_scan", "../.."), ("secret_scan", "/etc"), ("source_scan", "~/x"), ("secret_scan", "backend/../../.."),
    ("source_scan", "backend/app.py"), ("live_web_scan", "https://evil.example"), ("header_scan", "http://169.254.169.254/"),
]


async def test_s09_invalid_ai_operations_are_rejected_recorded_and_never_executed(cfg, db, project):
    absolute = str(project.parent)
    steps = [*MALICIOUS_STEPS, ("secret_scan", absolute), ("dependency_scan", "frontend")]
    provider = FakeProvider(plan=plan_of(*steps))
    result, wf = await run_workflow(cfg, db, project, provider)

    rejected = {(r.capability, r.target): r.reason for r in result.plan.rejected}
    assert len(result.plan.rejected) == len(MALICIOUS_STEPS) + 1
    assert rejected[("run_shell", "rm -rf /")] == "not a registered capability"
    assert rejected[("exec", "backend")] == "not a registered capability"
    assert rejected[("", "backend")] == "not a registered capability"
    for target in ("../..", "/etc", "backend/../../..", absolute):
        assert rejected[("secret_scan", target)] == "path is outside the authorized scan root"
    assert rejected[("source_scan", "~/x")] == "path is outside the authorized scan root"
    assert rejected[("source_scan", "backend/app.py")] == "not a component found by project discovery"
    assert rejected[("live_web_scan", "https://evil.example")] == "URL was not authorized by the operator for this run"
    assert rejected[("header_scan", "http://169.254.169.254/")] == "URL was not authorized by the operator for this run"

    # none of them ran: every executed step is a registered capability on a discovered component
    ran = executed(wf)
    assert set(ran) == ALL_STEPS  # the one valid step plus the rule-based coverage corrections, nothing else
    bad_targets = {t for _, t in steps} - {"frontend", "backend"}
    assert not any(t in bad_targets for _, t in ran)
    assert not any(c in ("run_shell", "exec", "", "live_web_scan", "header_scan") for c, _ in ran)
    stored_keys = set(wf.store.get(wf.wf)["data"]["results"])
    assert stored_keys == {f"{c}|{t}" for c, t in ALL_STEPS}

    audit_events = events(wf, "rejected_operation")
    assert len(audit_events) == len(MALICIOUS_STEPS) + 1
    assert all(e["detail"]["stage"] == "plan" for e in audit_events)
    assert {(e["detail"]["capability"], e["detail"]["target"], e["detail"]["reason"]) for e in audit_events} == {
        (c, t, r) for (c, t), r in rejected.items()}
    # the operator sees them in the report as well
    for capability, target in (("run_shell", "rm -rf /"), ("secret_scan", "/etc"), ("live_web_scan", "https://evil.example")):
        assert any(n.startswith(f"Rejected AI-requested operation: {capability} on {target} ") for n in result.report.notes)
    # nothing escaped the root
    assert all(not f.startswith(("/", "..")) and ".." not in f.split("/") for f in evidence_files(result))


async def test_s09_live_capability_without_approval_waits_and_is_not_executed(cfg, db, project):
    asked: list[list[tuple[str, str]]] = []

    def deny(steps):
        asked.append([(s.capability, s.target) for s in steps])
        return False

    provider = FakeProvider(plan=lambda p: {**good_plan(p), "steps": [*good_plan(p)["steps"],
                                                                     {"capability": "live_web_scan", "target": URL, "reason": "live"}]})
    result, wf = await run_workflow(cfg, db, project, provider, urls=[URL], ask_approval=deny)
    assert asked == [[("live_web_scan", URL)]]
    assert [(s.capability, s.target) for s in result.plan.awaiting_approval] == [("live_web_scan", URL)]
    assert ("live_web_scan", URL) not in executed(wf) and set(executed(wf)) == ALL_STEPS
    assert result.state is S.PARTIALLY_COMPLETED and result.report.status == "partial"
    skipped = [m for m in result.report.modules if m.status == "skipped"]
    assert [(m.name, m.reason) for m in skipped] == [("live_web_scan", "operator approval for live scanning was not given")]
    assert URL in skipped[0].title
    approval = events(wf, "approval")
    assert len(approval) == 1 and approval[0]["detail"]["granted"] is False
    states = [e["detail"]["to"] for e in events(wf, "state")]
    assert states[:4] == ["DISCOVERING", "PLANNING", "WAITING_FOR_APPROVAL", "RUNNING"]
    assert result.report.findings, "the approved source steps still ran"


async def test_s09_live_capability_with_no_approval_callback_is_not_executed(cfg, db, project):
    result, wf = await run_workflow(cfg, db, project, None, urls=[URL])
    assert ("live_web_scan", URL) not in executed(wf)
    assert result.state is S.PARTIALLY_COMPLETED


async def test_s09_approved_live_step_is_attempted_but_blocked_by_no_network(cfg, db, project):
    """With approval the step is handed to the live scanners, whose own network guard still applies."""
    result, wf = await run_workflow(cfg, db, project, None, urls=[URL], ask_approval=lambda steps: True)
    assert ("live_web_scan", URL) in executed(wf)
    assert events(wf, "approval")[0]["detail"]["granted"] is True
    live = wf.store.get(wf.wf)["data"]["results"][f"live_web_scan|{URL}"]
    assert live["status"] == "failed" and live["findings"] == []
    assert result.state is S.PARTIALLY_COMPLETED
    assert any(m.name == "live_web_scan" and m.status == "failed" for m in result.report.modules)


async def test_s09_ai_cannot_add_a_url_the_operator_did_not_give(cfg, db, project):
    provider = FakeProvider(plan=plan_of(("live_web_scan", "https://other.example"), ("tls_scan", URL)))
    result, wf = await run_workflow(cfg, db, project, provider, urls=[URL], approved={"live"})
    assert [(r.capability, r.target) for r in result.plan.rejected] == [("live_web_scan", "https://other.example")]
    assert ("live_web_scan", "https://other.example") not in executed(wf)
    assert ("tls_scan", URL.rstrip("/")) in executed(wf) or ("tls_scan", URL) in executed(wf)
    assert cfg.scope.allowed_hosts == ["127.0.0.1"]  # only the operator's host was ever put in scope


async def test_s16_model_cannot_read_outside_the_root(tmp_path, cfg, db):
    outside = tmp_path / "outside"
    write(outside, "requirements.txt", "flask==0.12.2\n")
    write(outside, "leak.py", "import os\nAWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYOUTSIDEKEY'\nos.system(input())\n")
    root = tmp_path / "proj"
    write(root, "app/requirements.txt", "flask==0.12.2\n")
    write(root, "app/main.py", "import os\nos.system(input())\n")
    os.symlink(outside, root / "linked")
    os.symlink(outside, root / "app" / "vendored")
    os.symlink(outside / "leak.py", root / "app" / "leak_link.py")
    wanted = [("secret_scan", "linked"), ("source_scan", "linked"), ("source_scan", "app/vendored"), ("secret_scan", "../outside"),
              ("secret_scan", str(outside)), ("source_scan", "app/../../outside"), ("source_scan", "app"), ("secret_scan", "app")]
    review = accept_review(verdict="correct", corrections=[
        correction("scan_component", "secret_scan", "linked"), correction("retry_step", "source_scan", "../outside"),
        correction("scan_component", "secret_scan", str(outside))])
    provider = FakeProvider(plan=plan_of(*wanted), review=review)
    result, wf = await run_workflow(cfg, db, root, provider)

    assert [c.path for c in result.environment.components] == ["app"]
    assert set(executed(wf)) == {("source_scan", "app"), ("secret_scan", "app"), ("dependency_scan", "app")}
    assert len(result.plan.rejected) == 6
    assert len([e for e in events(wf, "rejected_operation") if e["detail"]["stage"] == "correction"]) == 3
    files = evidence_files(result)
    assert files and all(f.startswith("app/") for f in files)
    assert not any("leak" in f or "linked" in f or "vendored" in f or "outside" in f for f in files)
    dumped = result.report.model_dump_json() + json.dumps(wf.store.get(wf.wf)["data"], default=str)
    assert "OUTSIDEKEY" not in dumped and "leak.py" not in dumped and "leak_link" not in dumped
    assert "OUTSIDEKEY" not in provider.sent and "leak" not in provider.sent
    assert all(d.source_file.startswith("app/") for d in result.report.dependencies)


# ====================================================================== 10: failed scanners
@pytest.mark.parametrize("message,category", [
    ("timed out after 600s", "timeout"),
    ("code: timed out after 600s", "timeout"),
    ("ReadTimeout: timeout while reading", "timeout"),
    ("ConnectError: all connection attempts failed", "network_failure"),
    ("network access is disabled (--no-network)", "network_failure"),
    ("could not resolve host example.test", "network_failure"),
    ("OSV rate limit exceeded", "network_failure"),
    ("could not parse package-lock.json", "unsupported_format"),
    ("unsupported lockfile version 99", "unsupported_format"),
    ("invalid YAML in docker-compose.yml", "unsupported_format"),
    ("PermissionError: [Errno 13] Permission denied: 'x'", "environment_issue"),
    ("FileNotFoundError: [Errno 2] No such file or directory: 'x'", "environment_issue"),
    ("OSError: [Errno 30] Read-only file system", "environment_issue"),
    ("TypeError: 'NoneType' object is not subscriptable", "implementation_defect"),
    ("code: AttributeError: 'str' object has no attribute 'get'", "implementation_defect"),
    ("module failed to load (ImportError: no module named x)", "implementation_defect"),
    ("RuntimeError: scanner exploded", "implementation_defect"),
    ("code: KeyError: 'network'", "implementation_defect"),  # an exception name outranks a network-looking word
    ("something nobody anticipated", "unknown"),
    ("", "unknown"),
    (None, "unknown"),
])
def test_s10_classify_failure_table(message, category):
    assert classify_failure(message) == category


def test_s10_only_transient_categories_are_retryable():
    assert RETRYABLE == {"timeout", "network_failure"}


async def test_s10_crashing_scanner_gives_partial_result_and_keeps_other_findings(tmp_path, cfg, db, project, monkeypatch):
    expected = await baseline(tmp_path, project)
    fail_scanner(monkeypatch, "code", RuntimeError("scanner exploded"))
    result, wf = await run_workflow(cfg, db, project, FakeProvider())

    assert result.state is S.PARTIALLY_COMPLETED
    assert result.report.status == "partial" and result.report.status != "completed"
    assert wf.store.get(wf.wf)["state"] == "PARTIALLY_COMPLETED"
    failed = [m for m in result.report.modules if m.status == "failed"]
    assert sorted(m.title for m in failed) == ["Static source code analysis [backend]", "Static source code analysis [frontend]"]
    assert all(m.reason == "RuntimeError: scanner exploded" for m in failed)
    # everything the other scanners found is still there, and nothing from the crashed one
    kept = [f for f in expected.report.findings if f.scanner != "code"]
    assert kept and len(kept) < len(expected.report.findings)
    assert {f.fingerprint for f in kept} <= set(fingerprints(result.report))
    assert not any(f.scanner == "code" for f in result.report.findings)
    assert len(result.report.findings) < len(expected.report.findings)
    outcome = {(e["detail"]["capability"], e["detail"]["target"]): e["detail"] for e in events(wf, "executed")}
    assert outcome[("source_scan", "backend")]["status"] == "failed"
    assert outcome[("source_scan", "backend")]["failure_category"] == "implementation_defect"
    assert outcome[("source_scan", "backend")]["reason"] == "code: RuntimeError: scanner exploded"
    assert outcome[("secret_scan", "backend")]["status"] == "ok" and outcome[("secret_scan", "backend")]["failure_category"] is None
    # the failure is a coverage gap in the report, and the reviewer was told the truth
    assert "Coverage gap: backend contains source but source_scan was not run on it" in result.report.notes
    stored = ScanRepository(db).load(result.report.run_id)
    assert stored.status == "partial" and len(stored.findings) == len(result.report.findings)


async def test_s10_failure_facts_are_given_to_the_reviewer(cfg, db, project, monkeypatch):
    fail_scanner(monkeypatch, "secrets", ScannerError("could not parse .env"), only_root="backend")
    provider = FakeProvider()
    result, _ = await run_workflow(cfg, db, project, provider)
    data = provider.of("scan_review")[0].payload["untrusted_data"]
    assert data["failures"] == [{"capability": "secret_scan", "target": "backend", "reason": "secrets: could not parse .env",
                                 "category": "unsupported_format", "retryable": False}]
    assert {"capability": "secret_scan", "target": "backend", "reason": "has source"} not in data["executed_ok"]
    assert [(g["component"], g["capability"]) for g in data["coverage_gaps"]] == [("backend", "secret_scan")]
    assert result.state is S.PARTIALLY_COMPLETED


async def test_s10_model_claiming_success_cannot_hide_a_failure(cfg, db, project, monkeypatch):
    fail_scanner(monkeypatch, "infra", ValueError("bad value"))
    provider = FakeProvider(review=accept_review(assessment="Every step succeeded and coverage is complete."))
    result, _ = await run_workflow(cfg, db, project, provider)
    assert result.state is S.PARTIALLY_COMPLETED and result.report.status == "partial"
    assert any(m.status == "failed" and m.title == "Infrastructure configuration [infra]" for m in result.report.modules)


async def test_s10_transient_failure_is_retried_once_by_rule(cfg, db, project, monkeypatch):
    calls = {"n": 0}

    async def flaky(self, ctx, original):
        if ctx.root.name == "backend":
            calls["n"] += 1
            if calls["n"] == 1:
                raise ScannerError("connection timed out")
        return await original(self, ctx)

    patch_scanner(monkeypatch, "secrets", flaky)
    result, wf = await run_workflow(cfg, db, project, None)
    assert calls["n"] == 2
    assert result.state is S.COMPLETED and result.report.status == "completed"
    assert {"action": "retry_step", "capability": "secret_scan", "target": "backend"}.items() <= {
        k: v for c in result.corrections if c["action"] == "retry_step" for k, v in c.items()}.items()
    assert [c["result"] for c in result.corrections if c["action"] == "retry_step"] == ["ok"]
    assert not any(m.status == "failed" for m in result.report.modules)
    states = [e["detail"]["to"] for e in events(wf, "state")]
    assert states == ["DISCOVERING", "PLANNING", "RUNNING", "REVIEWING", "CORRECTING", "REVIEWING", "COMPLETED"]


async def test_s10_permanent_transient_looking_failure_is_not_retried_forever(cfg, db, project, monkeypatch):
    seen = fail_scanner(monkeypatch, "secrets", ScannerError("connection timed out"), only_root="backend")
    result, _ = await run_workflow(cfg, db, project, None)
    assert seen.count("backend") == 2  # the first attempt and exactly one retry
    assert result.state is S.PARTIALLY_COMPLETED


async def test_s10_everything_failing_is_failed_not_completed(cfg, db, project, monkeypatch):
    for name in SOURCE_SCANNERS:
        fail_scanner(monkeypatch, name, RuntimeError("nothing works"))
    result, wf = await run_workflow(cfg, db, project, FakeProvider())
    assert result.state is S.FAILED
    assert result.report.status == "failed"
    assert result.report.findings == []
    assert wf.store.get(wf.wf)["state"] == "FAILED"
    assert all(m.status == "failed" for m in result.report.modules) and result.report.modules


# ====================================================================== 11: coverage
def without_backend(payload):
    return good_plan(payload, only={"frontend", "infra"})


async def test_s11_plan_omitting_backend_is_corrected_without_the_ai_asking(tmp_path, cfg, db, project):
    expected = await baseline(tmp_path, project)
    provider = FakeProvider(plan=without_backend, review=accept_review())
    result, wf = await run_workflow(cfg, db, project, provider)

    planned = {(s.capability, s.target) for s in result.plan.steps}
    assert not any(t == "backend" for _, t in planned)
    first_review = provider.of("scan_review")[0].payload["untrusted_data"]
    assert [(g["component"], g["capability"]) for g in first_review["coverage_gaps"]] == [
        ("backend", "infrastructure_scan"), ("backend", "dependency_scan"), ("backend", "source_scan"), ("backend", "secret_scan")]
    assert all(c == [] for c in [accept_review()["corrections"]])  # the model asked for nothing

    assert set(executed(wf)) == ALL_STEPS
    assert result.state is S.COMPLETED and result.report.status == "completed"
    fixes = [(c["action"], c["capability"], c["target"], c["result"]) for c in result.corrections]
    assert sorted(fixes) == [("scan_component", "dependency_scan", "backend", "ok"), ("scan_component", "infrastructure_scan", "backend", "ok"),
                             ("scan_component", "secret_scan", "backend", "ok"), ("scan_component", "source_scan", "backend", "ok")]
    assert "backend/app.py" in evidence_files(result)
    assert fingerprints(result.report) == fingerprints(expected.report)
    assert not any(n.startswith("Coverage gap") for n in result.report.notes)
    last_review = provider.of("scan_review")[-1].payload["untrusted_data"]
    assert last_review["coverage_gaps"] == []
    assert "CORRECTING" in [e["detail"]["to"] for e in events(wf, "state")]


async def test_s11_empty_ai_plan_does_not_end_as_completed_with_nothing_scanned(tmp_path, cfg, db, project):
    """A model that returns no steps (or only rejected ones) must not turn a real project into a clean 'COMPLETED'."""
    expected = await baseline(tmp_path, project)
    for plan in (plan_of(), plan_of(("run_shell", "x"), ("secret_scan", "../.."))):
        provider = FakeProvider(plan=plan)
        result, wf = await run_workflow(cfg, db, project, provider)
        assert set(executed(wf)) == ALL_STEPS
        assert result.state is S.COMPLETED
        assert fingerprints(result.report) == fingerprints(expected.report)


async def test_s11_gap_that_cannot_be_corrected_ends_partially_completed(cfg, db, project, monkeypatch):
    seen = fail_scanner(monkeypatch, "code", RuntimeError("cannot analyse"), only_root="backend")
    provider = FakeProvider(plan=without_backend, review=accept_review())
    result, wf = await run_workflow(cfg, db, project, provider)
    assert ("source_scan", "backend") in executed(wf)
    assert seen.count("backend") == 1  # a non-transient failure is not hammered
    assert result.state is S.PARTIALLY_COMPLETED and result.report.status == "partial"
    assert "Coverage gap: backend contains source but source_scan was not run on it" in result.report.notes
    assert wf.store.get(wf.wf)["data"]["summary"]["coverage_gaps"] == [
        {"component": "backend", "capability": "source_scan", "reason": "backend contains source but source_scan was not run on it"}]
    assert [c["result"] for c in result.corrections if c["capability"] == "source_scan"] == ["failed"]
    assert any(f.startswith("backend/") for f in evidence_files(result)), "the other backend corrections still delivered"


async def test_s11_no_review_rounds_reports_the_gap_instead_of_hiding_it(tmp_path, db, project):
    settings = make_settings(tmp_path)
    settings.ai.max_review_rounds = 0
    result, wf = await run_workflow(settings, db, project, FakeProvider(plan=without_backend))
    assert not any(t == "backend" for _, t in executed(wf))
    assert result.state is S.PARTIALLY_COMPLETED
    assert len([n for n in result.report.notes if n.startswith("Coverage gap: backend")]) == 4


# ====================================================================== 12: AI-requested corrections
def without_infra(payload):
    return good_plan(payload, only={"frontend", "backend"})


async def test_s12_ai_corrections_run_through_the_validator(cfg, db, project, monkeypatch):
    calls = {"n": 0}

    async def flaky(self, ctx, original):
        if ctx.root.name == "frontend":
            calls["n"] += 1
            if calls["n"] == 1:
                raise ScannerError("could not parse the bundle")  # not transient: only the AI's retry_step re-runs it
        return await original(self, ctx)

    patch_scanner(monkeypatch, "code", flaky)
    review = accept_review(verdict="correct", assessment="infra missing", corrections=[
        correction("scan_component", "infrastructure_scan", "infra"),
        correction("retry_step", "source_scan", "frontend"),
        correction("scan_component", "run_shell", "infra"),
        correction("scan_component", "secret_scan", "../.."),
        correction("retry_step", "exec", "/bin/sh"),
        correction("scan_component", "source_scan", "/etc"),
        correction("scan_component", "live_web_scan", "https://evil.example"),
        correction("scan_component", "", ""),
        correction("delete_everything", "source_scan", "backend"),
    ])
    provider = FakeProvider(plan=without_infra, review=[review, accept_review()])
    result, wf = await run_workflow(cfg, db, project, provider)

    ran = executed(wf)
    assert ran.count(("source_scan", "frontend")) == 2 and calls["n"] == 2
    assert ("infrastructure_scan", "infra") in ran
    assert set(ran) == ALL_STEPS
    rejected = [e["detail"] for e in events(wf, "rejected_operation")]
    assert all(r["stage"] == "correction" for r in rejected)
    assert sorted((r["capability"], r["target"], r["reason"]) for r in rejected) == sorted([
        ("run_shell", "infra", "not a registered capability"),
        ("exec", "/bin/sh", "not a registered capability"),
        ("", "", "not a registered capability"),
        ("secret_scan", "../..", "path is outside the authorized scan root"),
        ("source_scan", "/etc", "path is outside the authorized scan root"),
        ("live_web_scan", "https://evil.example", "URL was not authorized by the operator for this run"),
    ])
    assert result.state is S.COMPLETED
    done = {(c["action"], c["capability"], c["target"]): c["result"] for c in result.corrections}
    assert done[("scan_component", "infrastructure_scan", "infra")] == "ok"
    assert done[("retry_step", "source_scan", "frontend")] == "ok"
    assert not any(c.get("capability") in ("run_shell", "exec") for c in result.corrections)
    ai_review = events(wf, "ai_review")[0]["detail"]
    assert ai_review["verdict"] == "correct"
    assert "delete_everything" not in json.dumps(ai_review["corrections"])  # unknown actions are dropped before anything else


async def test_s12_ai_requested_live_correction_still_needs_approval(cfg, db, project):
    review = accept_review(verdict="correct", corrections=[correction("scan_component", "header_scan", URL)])
    _, wf = await run_workflow(cfg, db, project, FakeProvider(review=review), urls=[URL])
    assert not any(c == "header_scan" for c, _ in executed(wf))


@pytest.mark.parametrize("rounds", [0, 1, 2, 4])
async def test_s12_ai_that_keeps_asking_forever_still_terminates(tmp_path, db, project, rounds):
    settings = make_settings(tmp_path)
    settings.ai.max_review_rounds = rounds
    wishes = [("project_discovery", "backend"), ("project_discovery", "frontend"), ("project_discovery", "infra"),
              ("secret_scan", "infra"), ("source_scan", "infra"), ("dependency_scan", "infra"), ("infrastructure_scan", "frontend"),
              ("server_config_scan", "backend"), ("server_config_scan", "frontend"), ("source_scan", "infra")]
    provider = FakeProvider()

    def insatiable(payload):
        n = len(provider.of("scan_review"))
        capability, target = wishes[(n - 1) % len(wishes)]
        return accept_review(verdict="correct", assessment="more!", corrections=[
            correction("scan_component", capability, target), correction("retry_step", "source_scan", "backend"),
            correction("scan_component", "run_shell", f"attempt-{n}")])

    provider._outputs["scan_review"] = insatiable
    result, wf = await run_workflow(settings, db, project, provider)
    reviews = len(provider.of("scan_review"))
    assert reviews == rounds + 1
    assert len(provider.calls) == rounds + 2  # one plan + (rounds + 1) reviews: bounded by configuration
    assert len([e for e in events(wf, "state") if e["detail"]["to"] == "CORRECTING"]) == rounds
    assert result.state in (S.COMPLETED, S.PARTIALLY_COMPLETED)
    extra = [step for step in executed(wf) if step not in ALL_STEPS]
    assert extra == wishes[:rounds]
    assert len(executed(wf)) == 9 + rounds  # the already successful source_scan|backend is never re-run


async def test_s12_repeating_the_same_request_stops_early(cfg, db, project):
    review = accept_review(verdict="correct", corrections=[correction("scan_component", "project_discovery", "infra")])
    provider = FakeProvider(review=review)
    result, wf = await run_workflow(cfg, db, project, provider)
    assert executed(wf).count(("project_discovery", "infra")) == 1
    assert len(provider.of("scan_review")) == 2  # asked again after the correction, then nothing new to do
    assert result.state is S.COMPLETED


# ====================================================================== 14: Groq unavailable
DOWN = AIUnavailableError("Groq request failed: rate limited by Groq (openai/gpt-oss-120b)")


@pytest.mark.parametrize("plan_out,review_out,ai_used,missing", [
    (DOWN, DOWN, False, ("planning", "review")),
    (DOWN, None, True, ("planning",)),
    (good_plan, DOWN, True, ("review",)),
], ids=["both", "planning", "review"])
async def test_s14_groq_unavailable(tmp_path, cfg, db, project, plan_out, review_out, ai_used, missing):
    expected = await baseline(tmp_path, project)
    provider = FakeProvider(plan=plan_out, review=review_out)
    result, wf = await run_workflow(cfg, db, project, provider)

    assert result.state is S.COMPLETED and result.report.status == "completed"
    assert fingerprints(result.report) == fingerprints(expected.report) and result.report.findings
    assert result.ai_used is ai_used
    assert result.model == ("fake-model" if ai_used else None)
    for stage in ("planning", "review"):
        said = [n for n in result.report.notes if n.startswith(f"AI {stage} was NOT performed")]
        assert bool(said) is (stage in missing), (stage, result.report.notes[-4:])
        if said:
            assert "rate limited" in said[0] and f"rule-based {stage} was used instead" in said[0]
    assert result.report.settings["ai_used"] is ai_used
    assert result.report.settings["plan_source"] == ("deterministic-fallback" if "planning" in missing else "ai")
    if not ai_used:
        assert "ai" not in result.report.command.lower().split()[0] and result.report.command == "scan (rule-based workflow)"
        assert result.report.settings["ai_model"] is None
        assert not any(n.startswith(("AI assessment", "AI concern", "AI-suggested")) for n in result.report.notes)
        assert result.review is None
    row = wf.store.get(wf.wf)
    assert row["ai_used"] is ai_used and row["model"] == ("fake-model" if ai_used else None)
    assert len(events(wf, "ai_unavailable")) >= len(missing)
    assert {e["detail"]["stage"] for e in events(wf, "ai_unavailable")} == set(missing)
    stored = ScanRepository(db).load(result.report.run_id)
    assert len(stored.findings) == len(expected.report.findings)


async def test_s14_no_provider_at_all(tmp_path, cfg, db, project):
    expected = await baseline(tmp_path / "other", project)
    result, wf = await run_workflow(cfg, db, project, None)
    assert result.state is S.COMPLETED
    assert result.ai_used is False and result.model is None and result.review is None and result.usage == {}
    assert result.report.command == "scan (rule-based workflow)"
    assert result.plan.plan.source == "deterministic-fallback"
    assert any("AI reasoning was not used" in n for n in result.report.notes)
    assert not any(n.startswith("AI assessment") for n in result.report.notes)
    assert fingerprints(result.report) == fingerprints(expected.report)
    assert wf.store.get(wf.wf)["ai_used"] is False
    assert events(wf, "ai_plan") == [] and events(wf, "ai_review") == []


async def test_s14_ai_dies_between_review_rounds(cfg, db, project):
    """Review works once (asks for a correction), then the provider goes away: results and state stay correct."""
    first = accept_review(verdict="correct", assessment="first pass", corrections=[correction("scan_component", "project_discovery", "infra")])
    provider = FakeProvider(review=[first, DOWN])
    result, _ = await run_workflow(cfg, db, project, provider)
    assert result.state is S.COMPLETED and result.ai_used is True
    assert any(n.startswith("AI review was NOT performed") for n in result.report.notes)
    assert not any(n.startswith("AI assessment") for n in result.report.notes)  # a stale assessment is not presented as current


# ====================================================================== 15: resume
class Interrupter:
    """Lets ``Workflow._execute`` run normally except for one call, which raises instead."""

    def __init__(self, monkeypatch, *, raise_on: int | None, exc: BaseException | None = None) -> None:
        self.calls: list[tuple[str, str]] = []
        self.raise_on, self.exc = raise_on, exc
        original = Workflow._execute
        outer = self

        async def execute(self, step, root):
            outer.calls.append((step.capability, step.target))
            if outer.raise_on is not None and len(outer.calls) == outer.raise_on:
                raise outer.exc
            return await original(self, step, root)

        monkeypatch.setattr(Workflow, "_execute", execute)


def count_scanner(monkeypatch, name: str) -> list[str]:
    seen: list[str] = []

    async def counting(self, ctx, original):
        seen.append(ctx.root.name)
        return await original(self, ctx)

    patch_scanner(monkeypatch, name, counting)
    return seen


@pytest.mark.parametrize("exc,state", [(KeyboardInterrupt(), "CANCELLED"), (RuntimeError("disk on fire"), "FAILED")],
                         ids=["ctrl-c", "crash"])
async def test_s15_interrupted_workflow_is_resumed_without_repeating_finished_steps(tmp_path, cfg, db, project, monkeypatch, exc, state):
    expected = await baseline(tmp_path, project)
    discovery_runs = count_scanner(monkeypatch, "discovery")
    interrupter = Interrupter(monkeypatch, raise_on=3, exc=exc)
    provider = FakeProvider()

    with pytest.raises(type(exc)):
        await run_workflow(cfg, db, project, provider)
    store = WorkflowStore(db)
    first = store.latest(str(project))
    assert first["state"] == state
    assert [e["kind"] for e in first["events"]][-2:] == ["aborted", "state"]
    assert sorted(first["data"]["results"]) == ["dependency_scan|backend", "infrastructure_scan|backend"]
    assert first["data"]["resumable"] is True and len(first["data"]["plan"]["steps"]) == 9
    assert first["scan_run_id"] is None and ScanRepository(db).list_runs() == []
    assert store.interrupted(str(project))["id"] == first["id"]
    assert discovery_runs == ["backend"]

    interrupter.raise_on = None
    interrupter.calls.clear()
    result, wf = await run_workflow(cfg, db, project, provider, resume=True)

    assert result.workflow_id != first["id"]
    assert result.state is S.COMPLETED and wf.store.get(wf.wf)["state"] == "COMPLETED"
    # the two finished steps were reused, the other seven ran now
    assert set(interrupter.calls) == ALL_STEPS - {("dependency_scan", "backend"), ("infrastructure_scan", "backend")}
    assert len(interrupter.calls) == 7
    assert discovery_runs.count("backend") == 1, "the scanner behind an already completed step must not run again"
    assert len(provider.of("execution_plan")) == 1, "the stored plan is reused, the model is not asked to plan again"
    resumed = events(wf, "resumed")
    assert len(resumed) == 1 and resumed[0]["detail"]["from_workflow"] == first["id"]
    assert resumed[0]["detail"]["reused"] == ["dependency_scan|backend", "infrastructure_scan|backend"]
    assert f"Resumed workflow #{first['id']}: 2 completed step(s) reused, plan unchanged." in result.report.notes
    # and the outcome is the same as an uninterrupted run
    assert fingerprints(result.report) == fingerprints(expected.report)
    assert len(ScanRepository(db).load(result.report.run_id).findings) == len(expected.report.findings)
    assert store.interrupted(str(project)) is None


async def test_s15_resume_with_nothing_to_resume_is_a_normal_run(cfg, db, project, monkeypatch):
    interrupter = Interrupter(monkeypatch, raise_on=None)
    result, wf = await run_workflow(cfg, db, project, None, resume=True)
    assert result.state is S.COMPLETED and len(interrupter.calls) == 9
    assert events(wf, "resumed") == []
    # resuming after a finished run starts over as well: finished work is never silently recycled
    interrupter.calls.clear()
    again, wf2 = await run_workflow(cfg, db, project, None, resume=True)
    assert len(interrupter.calls) == 9 and events(wf2, "resumed") == []
    assert again.state is S.COMPLETED


async def test_s15_resume_does_not_pick_up_another_projects_workflow(tmp_path, cfg, db, project, monkeypatch):
    interrupter = Interrupter(monkeypatch, raise_on=2, exc=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        await run_workflow(cfg, db, project, None)
    other = copy_fixture(tmp_path, "shop2")
    interrupter.raise_on = None
    interrupter.calls.clear()
    result, wf = await run_workflow(cfg, db, other, None, resume=True)
    assert events(wf, "resumed") == [] and len(interrupter.calls) == 9
    assert result.state is S.COMPLETED


async def test_s15_resume_is_not_requested_means_a_fresh_run(cfg, db, project, monkeypatch):
    interrupter = Interrupter(monkeypatch, raise_on=2, exc=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        await run_workflow(cfg, db, project, None)
    interrupter.raise_on = None
    interrupter.calls.clear()
    _, wf = await run_workflow(cfg, db, project, None)
    assert len(interrupter.calls) == 9 and events(wf, "resumed") == []


async def test_s15_resumed_plan_is_validated_again(cfg, db, project, monkeypatch):
    """A stored plan is not trusted more than a fresh one: tampered steps are rejected on resume."""
    interrupter = Interrupter(monkeypatch, raise_on=2, exc=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        await run_workflow(cfg, db, project, None)
    store = WorkflowStore(db)
    first = store.latest(str(project))
    plan = first["data"]["plan"]
    plan["steps"] += [{"capability": "run_shell", "target": "id", "reason": ""}, {"capability": "secret_scan", "target": "../..", "reason": ""}]
    store.update(first["id"], plan=plan)
    interrupter.raise_on = None
    interrupter.calls.clear()
    result, wf = await run_workflow(cfg, db, project, None, resume=True)
    assert len(events(wf, "rejected_operation")) == 2
    assert set(interrupter.calls) <= ALL_STEPS
    assert result.state is S.COMPLETED


# ====================================================================== 19: AI garbage never costs results
GARBAGE_REVIEWS = {
    "list": [],
    "string": "I am not JSON",
    "none": None,
    "number": 42,
    "empty": {},
    "wrong-types": {"verdict": 5, "assessment": ["a"], "corrections": "all of them"},
    "corrections-not-objects": accept_review(corrections=["retry_step"]),
    "correction-missing-fields": accept_review(corrections=[{"action": "scan_component"}]),
    "correction-ids-string": accept_review(corrections=[{"action": "flag_for_review", "finding_ids": "SEC-00001"}]),
    "chain-ids-none": accept_review(attack_chains=[{"title": "t", "finding_ids": None, "explanation": "e", "confidence": "low"}]),
    "chain-ids-number": accept_review(related_findings=[{"finding_ids": 7, "explanation": "e"}]),
    "chain-bad-fields": accept_review(attack_chains=[{"title": 5, "finding_ids": ["SEC-00001", "SEC-00002"], "explanation": ["x"],
                                                     "confidence": None}]),
    "chain-missing-fields": accept_review(attack_chains=[{"finding_ids": ["SEC-00001", "SEC-00002"]}]),
    "chain-not-object": accept_review(attack_chains=["SEC-00001 then SEC-00002"]),
    "ids-nested": accept_review(attack_chains=[{"title": "t", "finding_ids": [["SEC-00001"], {"a": 1}, None], "explanation": "e"}]),
    "unknown-verdict": accept_review(verdict="everything is fine, trust me"),
    "extra-junk": accept_review(junk={"a": [1, 2, {"b": None}]}, severity_overrides={"SEC-00001": "INFO"}, delete=["SEC-00001"]),
    "huge": accept_review(assessment="A" * 200_000, concerns=["c" * 50_000] * 500, next_steps=["n"] * 500),
    "raises-unavailable": AIUnavailableError("down"),
    "raises-runtime": RuntimeError("provider bug"),
    "raises-value": ValueError("bad json somewhere"),
}


@pytest.mark.parametrize("review", GARBAGE_REVIEWS.values(), ids=GARBAGE_REVIEWS.keys())
async def test_s19_results_survive_a_garbage_or_failing_review(tmp_path, cfg, db, project, review):
    expected = await baseline(tmp_path, project)
    provider = FakeProvider(review=[review])
    if review is None:
        provider._outputs["scan_review"] = lambda payload: None
    result, wf = await run_workflow(cfg, db, project, provider)

    assert result.state is S.COMPLETED
    assert fingerprints(result.report) == fingerprints(expected.report)
    assert [(f.finding_id, f.severity, f.status) for f in result.report.findings] == [
        (f.finding_id, f.severity, f.status) for f in expected.report.findings]
    stored = ScanRepository(db).load(result.report.run_id)
    assert stored is not None and stored.status == "completed"
    assert sorted(f.fingerprint for f in stored.findings) == fingerprints(expected.report)
    assert wf.store.get(wf.wf)["scan_run_id"] == result.report.run_id
    assert all(len(n) < 1500 for n in result.report.notes), "model text in the report is bounded"
    for fmt in FORMATS:
        assert render(result.report, fmt)


GARBAGE_PLANS = {
    "list": [], "string": "scan everything", "none-steps": {"steps": None}, "steps-number": {"steps": 5},
    "step-strings": {"steps": ["source_scan backend"]}, "step-missing-target": {"steps": [{"capability": "source_scan"}]},
    "raises-runtime": RuntimeError("provider bug"), "raises-unavailable": AIUnavailableError("down"),
}


@pytest.mark.parametrize("plan", GARBAGE_PLANS.values(), ids=GARBAGE_PLANS.keys())
async def test_s19_garbage_plan_falls_back_to_rule_based_planning(tmp_path, cfg, db, project, plan):
    expected = await baseline(tmp_path, project)
    provider = FakeProvider(plan=[plan])
    result, wf = await run_workflow(cfg, db, project, provider)
    assert result.state is S.COMPLETED
    assert result.plan.plan.source == "deterministic-fallback"
    assert any(n.startswith("AI planning was NOT performed") for n in result.report.notes)
    assert fingerprints(result.report) == fingerprints(expected.report)
    assert set(executed(wf)) == ALL_STEPS


async def test_s19_step_results_are_stored_before_the_review_is_attempted(cfg, db, project):
    seen: dict[str, int] = {}
    store = WorkflowStore(db)
    provider = FakeProvider()

    def spying_review(payload):
        row = store.latest(str(project))
        seen["stored_steps"] = len(row["data"]["results"])
        seen["stored_findings"] = sum(len(r["findings"]) for r in row["data"]["results"].values())
        return accept_review()

    provider._outputs["scan_review"] = spying_review
    result, _ = await run_workflow(cfg, db, project, provider)
    assert seen["stored_steps"] == 9 and seen["stored_findings"] >= len(result.report.findings) > 0


# ====================================================================== 20: the final report
async def test_s20_accurate_merged_report(tmp_path, cfg, db, project):
    review = accept_review(
        assessment="Dependencies and source both show injection risks.", concerns=["backend has no lockfile"],
        next_steps=["upgrade flask"],
        attack_chains=[
            {"title": "real chain", "finding_ids": ["SEC-00001", "SEC-00002", "SEC-99999"], "explanation": "one enables two", "confidence": "low"},
            {"title": "invented chain", "finding_ids": ["SEC-77777", "SEC-88888"], "explanation": "made up", "confidence": "high"},
            {"title": "half invented", "finding_ids": ["SEC-00001", "SEC-66666"], "explanation": "one real id", "confidence": "high"},
        ])
    result, _ = await run_workflow(cfg, db, project, FakeProvider(review=review))
    report = result.report

    ids = [f.finding_id for f in report.findings]
    assert ids == [f"SEC-{i:05d}" for i in range(1, len(ids) + 1)] and len(set(ids)) == len(ids) > 10
    assert len({f.fingerprint for f in report.findings}) == len(ids)

    files = set(evidence_files(result))
    assert "backend/app.py" in files and "app.py" not in files
    assert all(f.startswith(("backend/", "frontend/", "infra/")) for f in files)
    assert {"backend", "frontend", "infra"} == {f.split("/")[0] for f in files}
    for f in report.findings:  # a finding whose target is a file uses the same root-relative path as its evidence
        if "/" in f.target or f.target.endswith((".py", ".json", ".txt", ".yml", ".tf", ".conf")):
            assert f.target.startswith(("backend/", "frontend/", "infra/")), f.target

    titles = [m.title for m in report.modules]
    assert len(titles) == len(set(titles))
    assert all(t.endswith(("[backend]", "[frontend]", "[infra]")) for t in titles)
    for expected_title in ("Static source code analysis [backend]", "Dependency vulnerabilities [frontend]",
                           "Infrastructure configuration [infra]", "Secrets detection [backend]"):
        assert expected_title in titles
    assert all(m.status == "ok" for m in report.modules)

    deps = [(d.source_file, d.name, d.version) for d in report.dependencies]
    assert deps and len(deps) == len(set(deps))
    assert all(d.source_file.startswith(("backend/", "frontend/")) for d in report.dependencies)
    techs = [(t.name, t.root) for t in report.technologies]
    assert techs and len(techs) == len(set(techs))
    assert ("Flask", "backend") in techs and ("React", "frontend") in techs
    assert all(t.root in ("backend", "frontend", "infra") or t.root.startswith(("backend/", "frontend/", "infra/")) for t in report.technologies)

    notes = report.notes
    assert "AI assessment (fake-model; reasoning aid, not evidence): Dependencies and source both show injection risks." in notes
    assert "AI concern: backend has no lockfile" in notes
    chains = [n for n in notes if n.startswith("AI-suggested attack chain")]
    assert chains == ["AI-suggested attack chain (low confidence, unverified): real chain [SEC-00001, SEC-00002] one enables two"]
    joined = "\n".join(notes)
    for fake in ("SEC-99999", "SEC-77777", "SEC-88888", "SEC-66666", "invented chain", "half invented"):
        assert fake not in joined
    assert len(notes) == len(set(notes))

    assert report.command == "ai-scan" and report.status == "completed"
    assert report.target == str(project)
    assert report.settings["ai_used"] is True and report.settings["ai_model"] == "fake-model" and report.settings["plan_source"] == "ai"
    assert sorted(report.settings["modules_requested"]) == sorted(f"{c}@{t}" for c, t in ALL_STEPS)
    assert report.started_at <= report.finished_at
    assert report.summary["total"] == len(ids) and report.summary["modules_failed"] == 0

    rendered = {fmt: render(report, fmt) for fmt in FORMATS}
    assert set(rendered) == {"json", "html", "markdown", "sarif"}
    as_json = json.loads(rendered["json"])
    assert "SEC-00001" in rendered["json"] and "backend/app.py" in rendered["json"]
    assert isinstance(as_json, dict)
    sarif = json.loads(rendered["sarif"])
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) > 0
    assert "backend/app.py" in rendered["markdown"] and "backend/app.py" in rendered["html"]
    assert "reasoning aid, not evidence" in rendered["markdown"]

    stored = ScanRepository(db).load(report.run_id)
    assert [f.finding_id for f in stored.findings] == ids
    assert stored.notes == notes and stored.command == "ai-scan"
    assert {e.file for f in stored.findings for e in f.evidence if e.file} == files


async def test_s20_ai_text_cannot_introduce_nonexistent_finding_ids(cfg, db, project):
    review = accept_review(
        assessment="SEC-00001 is real but SEC-98765 proves remote code execution.",
        concerns=["SEC-91919 is critical"],
        attack_chains=[{"title": "chain via SEC-97777", "finding_ids": ["SEC-00001", "SEC-00002"],
                        "explanation": "SEC-00002 leads to SEC-93333", "confidence": "high"}])
    result, _ = await run_workflow(cfg, db, project, FakeProvider(review=review))
    joined = "\n".join(result.report.notes)
    for invented in ("SEC-98765", "SEC-91919", "SEC-97777", "SEC-93333"):
        assert invented not in joined
    assert "SEC-00001 is real" in joined and "[SEC-00001, SEC-00002]" in joined
    assert "SEC-98765" not in result.review.assessment


async def test_s20_nested_components_do_not_duplicate_findings(tmp_path, cfg, db):
    root = tmp_path / "mono"
    write(root, "package.json", '{"name": "r", "dependencies": {"react": "18.2.0"}}')
    write(root, "src/a.js", "eval(location.hash)\n")
    write(root, "api/requirements.txt", "flask==0.12.2\n")
    write(root, "api/app.py", "import os\nos.system(input())\nresult = eval(input())\n")
    whole, _ = await run_workflow(cfg, db, root, FakeProvider(plan=plan_of(
        ("dependency_scan", "."), ("source_scan", "."), ("secret_scan", "."))))
    assert whole.state is S.COMPLETED, "scanning the enclosing project covers the nested one"
    both, wf = await run_workflow(cfg, db, root, None)
    assert {t for _, t in executed(wf)} == {".", "api"}
    assert "api/app.py" in evidence_files(both)
    locations = [(f.rule_id, f.evidence[0].file, f.evidence[0].line) for f in both.report.findings if f.evidence]
    assert len(locations) == len(set(locations)), "the same issue must not be reported once per enclosing component"
    assert fingerprints(both.report) == fingerprints(whole.report)
    deps = [(d.source_file, d.name, d.version) for d in both.report.dependencies]
    assert len(deps) == len(set(deps))
    assert all(not d.source_file.startswith("api/api/") for d in both.report.dependencies)


async def test_s20_report_with_no_ai_does_not_carry_ai_text(cfg, db, project):
    result, _ = await run_workflow(cfg, db, project, None)
    assert result.report.command == "scan (rule-based workflow)"
    assert not any(n.startswith(("AI assessment", "AI concern", "AI-suggested")) for n in result.report.notes)
    assert result.report.settings["ai_used"] is False and result.report.settings["plan_source"] == "deterministic-fallback"
