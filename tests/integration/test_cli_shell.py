"""The interactive shell: command dispatch, exit words, saving, history setup. No network, no real AI."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from vulnix.cli import main as cli
from vulnix.cli import shell

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "vulnerable_app"


@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNIX_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("COLUMNS", "160")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    project = tmp_path / "shop"
    shutil.copytree(FIXTURE, project)
    monkeypatch.chdir(project)
    monkeypatch.setattr(cli.state, "quiet", False)
    return shell.Shell()


@pytest.mark.parametrize("word", ["exit", "quit", "q", ":q", "EXIT", "/exit", "bye"])
def test_exit_words_end_the_session(session, word):
    assert session.handle(word) is False


def test_blank_line_help_and_pwd_keep_the_session_open(session, capsys):
    assert session.handle("") is True and session.handle("   ") is True
    assert session.handle("help") is True
    out = capsys.readouterr().out
    assert "scan live <url>" in out and "save on|off|ask" in out and "exit" in out
    assert session.handle("pwd") is True and str(session.cwd) in capsys.readouterr().out.replace("\n", "")


def test_commands_run_without_the_vulnix_prefix_and_never_end_the_session(session, capsys):
    assert session.handle("mode") is True
    assert "mode: classic" in capsys.readouterr().out
    assert session.handle("/doctor") is True  # a leading slash is accepted
    assert "scan modules" in capsys.readouterr().out
    assert session.handle("scan nonsense-subcommand") is True  # usage errors are shown, the shell stays open
    assert session.handle("report --format pdf") is True
    assert session.handle("mode banana") is True


def test_bare_scan_means_full_scan_and_the_report_can_be_saved_as_markdown(session, monkeypatch, capsys):
    shell.set_save_mode("off")
    assert session.handle("scan --no-network --fail-on never") is True
    assert session.last == {"kind": "scan", "run": 1}
    assert "finding(s)" in capsys.readouterr().out
    assert session.handle("save") is True
    saved = session.cwd / "vulnix-reports" / "scan-1.md"
    text = saved.read_text()
    assert text.startswith("#") and "SEC-00001" in text and "fixture-Pa55word-not-real" not in text
    assert session.handle("save notes/custom-name") is True and (session.cwd / "notes" / "custom-name.md").is_file()


def test_save_modes_ask_on_off(session, monkeypatch, capsys):
    assert shell.get_save_mode() == "ask"
    answers = iter(["n", "y"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    session.handle("scan secrets --fail-on never")
    assert not (session.cwd / "vulnix-reports").exists()  # answered no
    session.handle("scan secrets --fail-on never")
    assert (session.cwd / "vulnix-reports" / "scan-2.md").is_file()  # answered yes
    session.handle("save on")
    assert shell.get_save_mode() == "on"
    session.handle("scan secrets --fail-on never")
    assert (session.cwd / "vulnix-reports" / "scan-3.md").is_file()  # saved without asking
    session.handle("save off")
    session.handle("scan secrets --fail-on never")
    assert not (session.cwd / "vulnix-reports" / "scan-4.md").exists()
    assert "Nothing will be saved" in capsys.readouterr().out


def test_anything_else_is_a_question_and_answers_can_be_saved(session, monkeypatch, capsys):
    shell.set_save_mode("off")
    asked = []

    def fake_answer(settings, root, question, run=None):
        asked.append((root, question))
        cli.out.print("The most serious issue is SEC-00001.")
        return 0

    monkeypatch.setattr("vulnix.cli.ai.answer_question", fake_answer)
    assert session.handle("what is the most serious issue?") is True
    assert session.handle("ask why is SEC-00001 high") is True
    assert [q for _, q in asked] == ["what is the most serious issue?", "why is SEC-00001 high"] and asked[0][0] == session.cwd
    assert session.last["kind"] == "answer" and "SEC-00001" in session.last["text"]
    session.handle("save answer")
    text = (session.cwd / "answer.md").read_text()
    assert text.startswith("# why is SEC-00001 high") and "The most serious issue is SEC-00001." in text
    monkeypatch.setattr("vulnix.cli.ai.answer_question", lambda *a, **k: 3)  # AI unavailable: nothing worth saving
    session.handle("another question")
    assert session.last is None


def test_nothing_to_save_and_cd(session, tmp_path, capsys):
    session.handle("save")
    assert "Nothing to save yet" in capsys.readouterr().out
    session.handle("cd backend")
    assert session.cwd.name == "backend" and Path.cwd() == session.cwd
    session.handle("cd /definitely/not/here")
    assert session.cwd.name == "backend" and "not a directory" in capsys.readouterr().out


def test_history_file_and_completion(session, tmp_path):
    readline = pytest.importorskip("readline")
    history = shell.setup_readline()
    assert history == tmp_path / "home" / "shell_history"
    readline.add_history("scan secrets")
    shell.save_history(history)
    readline.clear_history()
    readline.read_history_file(history)  # GNU readline and libedit store the line differently; both read it back
    assert readline.get_history_item(readline.get_current_history_length()) == "scan secrets"
    assert (history.stat().st_mode & 0o777) == 0o600
    complete = readline.get_completer()
    assert [complete("sc", 0), complete("sc", 1)] == ["scan ", None]
    assert complete("ex", 0) == "exit "


def test_loop_survives_errors_ctrl_c_and_ends_on_eof(session, monkeypatch, capsys):
    lines = iter(["pwd", KeyboardInterrupt(), "mode", EOFError()])

    def fake_input(prompt=""):
        item = next(lines)
        if isinstance(item, BaseException):
            raise item
        return item

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr(shell, "setup_readline", lambda: None)
    session.loop()
    out = capsys.readouterr().out
    assert "mode: classic" in out and out.rstrip().endswith("bye")


def test_a_mistyped_command_is_suggested_and_never_sent_to_the_ai(session, monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(session, "_question", asked.append)
    assert session.handle("scna") is True and session.handle("docter") is True and session.handle("hlep") is True
    out = capsys.readouterr().out
    assert "Did you mean scan?" in out and "Did you mean doctor?" in out and "Did you mean help?" in out
    assert asked == []
    assert session.handle("which finding should I fix first") is True
    assert asked == ["which finding should I fix first"]  # a real question still goes to the AI
