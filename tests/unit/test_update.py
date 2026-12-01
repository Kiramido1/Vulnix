"""`vulnix update`: how the install is recognised, what gets pulled and reinstalled, and what the user is told."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from vulnix.cli import update as up
from vulnix.cli.main import app

runner = CliRunner()
OLD, NEW = "a" * 40, "b" * 40


def _clone(path: Path) -> Path:
    (path / ".git").mkdir(parents=True)
    (path / "pyproject.toml").write_text("[project]\nname='vulnix'\n")
    return path


@pytest.fixture
def tools(monkeypatch):
    monkeypatch.setattr(up.shutil, "which", lambda name: f"/bin/{name}")


def test_detect_recognises_the_installer_and_the_origin(tmp_path):
    (tmp_path / "uv-receipt.toml").write_text("")
    clone = _clone(tmp_path / "Vulnix")
    local = up.detect(tmp_path, {"url": clone.as_uri(), "dir_info": {"editable": True}})
    assert (local.manager, local.checkout, local.editable, local.git_url) == ("uv-tool", clone, True, None)
    git = up.detect(tmp_path / "missing", {"url": "https://example.test/v.git", "vcs_info": {"vcs": "git", "commit_id": OLD}})
    assert (git.manager, git.checkout, git.git_url, git.commit) == ("pip", None, "https://example.test/v.git", OLD)
    (tmp_path / "px").mkdir()
    (tmp_path / "px" / "pipx_metadata.json").write_text("{}")
    assert up.detect(tmp_path / "px", {}).manager == "pipx"
    assert up.detect(tmp_path / "px", {"url": 5, "vcs_info": "x"}).checkout is None  # malformed metadata is ignored


def test_plan_for_a_local_clone_pulls_then_reinstalls_from_it(tmp_path, tools):
    clone = _clone(tmp_path / "Vulnix")
    plan = up.plan(up.Install("uv-tool", checkout=clone), python="/py")
    assert plan.pull == clone
    assert plan.install == [["/bin/uv", "tool", "install", "--force", "--reinstall-package", "vulnix", str(clone)]]
    editable = up.plan(up.Install("pipx", checkout=clone, editable=True), python="/py")
    assert editable.install == [["/bin/pipx", "install", "--force", "--editable", str(clone)]]
    dev = up.plan(up.Install("pip", checkout=clone, editable=True), python="/py")
    assert dev.pull == clone and dev.install == []  # an editable checkout only needs the pull


def test_plan_falls_back_to_the_repository(tmp_path, tools):
    gone = up.plan(up.Install("uv-tool", checkout=tmp_path / "deleted"), python="/py")
    assert gone.pull is None and gone.install[0][-1] == f"git+{up.REPOSITORY}"
    assert any("not a Git clone" in n for n in gone.notes)
    from_git = up.plan(up.Install("uv-tool", git_url="https://example.test/fork.git"), python="/py")
    assert from_git.install[0][-1] == "git+https://example.test/fork.git"
    override = up.plan(up.Install("uv-tool", checkout=_clone(tmp_path / "c")), source="git+https://example.test/x.git", python="/py")
    assert override.pull is None and override.install[0][-1] == "git+https://example.test/x.git"


def test_plan_reports_a_missing_installer(tmp_path, monkeypatch):
    monkeypatch.setattr(up.shutil, "which", lambda name: None)
    plan = up.plan(up.Install("uv-tool", git_url="https://example.test/v.git"), python="/py")
    assert plan.install == [] and any("not on PATH" in n for n in plan.notes)


def test_pip_replaces_the_package_then_resolves_dependencies(tools, monkeypatch):
    monkeypatch.setattr(up.metadata, "distribution", lambda name: object())  # pip is present
    steps = up.plan(up.Install("pip", git_url="https://example.test/v.git"), python="/py").install
    assert steps == [
        ["/py", "-m", "pip", "install", "--upgrade", "--force-reinstall", "--no-deps", "git+https://example.test/v.git"],
        ["/py", "-m", "pip", "install", "--upgrade", "git+https://example.test/v.git"],
    ]


# ------------------------------------------------------------------------------------- command
@pytest.fixture
def fake(monkeypatch, tmp_path, tools):
    """A uv-tool install from a local clone whose remote is one commit ahead."""
    state = {"head": OLD, "upstream": NEW, "git": [], "installed": [], "pull_code": 0, "install_code": 0}
    clone = _clone(tmp_path / "Vulnix")

    def git(args, cwd=None):
        state["git"].append(args[0])
        if args[0] == "rev-parse":
            return 0, state["upstream"] if args[-1] == "@{upstream}" else state["head"]
        if args[0] == "pull":
            if state["pull_code"] == 0:
                state["head"] = state["upstream"]
            return state["pull_code"], "" if state["pull_code"] == 0 else "fatal: Not possible to fast-forward"
        if args[0] == "ls-remote":
            return 0, f"{state['upstream']}\tHEAD"
        return 0, ""

    def run(steps):
        state["installed"].extend(steps)
        return state["install_code"]

    monkeypatch.setattr(up, "_git", git)
    monkeypatch.setattr(up, "_run_installer", run)
    state["install"] = up.Install("uv-tool", checkout=clone)
    monkeypatch.setattr(up, "detect", lambda: state["install"])
    return state


def _flat(result) -> str:
    return " ".join(result.output.split())


def test_check_reports_an_available_update_and_changes_nothing(fake):
    result = runner.invoke(app, ["update", "--check"])
    assert result.exit_code == 0 and "update available: aaaaaaa → bbbbbbb" in _flat(result)
    assert "pull" not in fake["git"] and fake["installed"] == []


def test_update_pulls_and_reinstalls(fake):
    result = runner.invoke(app, ["update"])
    assert result.exit_code == 0 and "updated aaaaaaa → bbbbbbb" in _flat(result)
    assert "pull" in fake["git"] and len(fake["installed"]) == 1


def test_up_to_date_does_nothing_unless_forced(fake):
    fake["upstream"] = OLD
    result = runner.invoke(app, ["update"])
    assert result.exit_code == 0 and "already up to date" in _flat(result)
    assert "pull" not in fake["git"] and fake["installed"] == []
    assert runner.invoke(app, ["update", "--force"]).exit_code == 0
    assert "pull" not in fake["git"] and len(fake["installed"]) == 1


def test_a_clone_that_cannot_fast_forward_is_reported_and_not_reinstalled(fake):
    fake["pull_code"] = 1
    result = runner.invoke(app, ["update"])
    assert result.exit_code == 3 and "local changes or commits" in _flat(result)
    assert fake["installed"] == []


def test_installer_failure_prints_the_manual_command(fake):
    fake["install_code"] = 2
    result = runner.invoke(app, ["update"])
    assert result.exit_code == 3 and "uv tool install --force" in _flat(result)


def test_git_install_compares_the_recorded_commit_with_the_remote(fake):
    fake["install"] = up.Install("uv-tool", git_url="https://example.test/v.git", commit=OLD)
    assert "update available: aaaaaaa → bbbbbbb" in _flat(runner.invoke(app, ["update", "--check"]))
    result = runner.invoke(app, ["update"])
    assert result.exit_code == 0 and "updated aaaaaaa → bbbbbbb" in _flat(result)
    assert "pull" not in fake["git"] and fake["installed"][0][-1] == "git+https://example.test/v.git"
