"""Operating modes (ai / classic) and Groq key storage. No network: key verification is patched."""

from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vulnix.cli import setup
from vulnix.cli.main import app
from vulnix.core.config import Settings

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "vulnerable_app"
FAKE_KEY = "gsk_" + "test" + "Key" + "0123456789" * 4  # synthetic, assembled at run time
runner = CliRunner()


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNIX_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.setenv("GROQ_API_KEY", "")  # registered with monkeypatch so anything the code sets is undone afterwards
    monkeypatch.delenv("GROQ_API_KEY")
    monkeypatch.setenv("_VULNIX_KEY_FROM_STORE", "")
    monkeypatch.delenv("_VULNIX_KEY_FROM_STORE")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(setup, "verify_key", lambda key, timeout=15.0: (True, "accepted by Groq"))
    return tmp_path / "home"


def run(*args: str):
    return runner.invoke(app, list(args))


def test_default_mode_is_classic_and_no_key(isolated):
    result = run("mode")
    assert result.exit_code == 0 and "mode: classic" in result.output and "Groq API key: not set" in result.output
    assert "not set" in run("key", "status").output


def test_mode_ai_without_key_and_without_terminal_is_refused_and_mode_unchanged(isolated):
    result = run("mode", "ai")  # CliRunner has no terminal: no prompt is possible
    assert result.exit_code == 2 and "needs a Groq API key" in result.output.replace("\n", " ")
    assert setup.get_mode() == "classic" and not (isolated / "credentials.json").exists()
    assert run("mode", "banana").exit_code == 2


@pytest.mark.skipif(os.name == "nt", reason="file mode bits are a POSIX concept")
def test_key_is_stored_owner_only_and_never_displayed(isolated):
    path = setup.store_key(FAKE_KEY)
    assert path == isolated / "credentials.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    path.chmod(0o644)
    setup.store_key(FAKE_KEY)  # rewriting tightens a file that had been loosened
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    for args in (("key", "status"), ("mode",), ("doctor",)):
        output = run(*args).output
        assert FAKE_KEY not in output and FAKE_KEY[:12] not in output
    assert "stored in" in run("key", "status").output and "0o600" in run("key", "status").output
    assert FAKE_KEY not in (isolated / "audit.log").read_text()


def test_stored_key_enables_ai_mode_and_persists(isolated):
    setup.store_key(FAKE_KEY)
    result = run("mode", "ai")
    assert result.exit_code == 0 and "mode set to ai" in result.output
    assert json.loads((isolated / "user.json").read_text()) == {"mode": "ai"}
    assert "mode: ai" in run("mode").output and "available (stored)" in run("mode").output
    assert run("mode", "classic").exit_code == 0 and setup.get_mode() == "classic"


def test_environment_variable_takes_precedence_over_stored_key(isolated, monkeypatch):
    setup.store_key(FAKE_KEY)
    monkeypatch.setenv("GROQ_API_KEY", "gsk_from_environment_value_000000")
    settings = Settings(data_dir=isolated)
    setup.load_stored_key(settings)
    assert os.environ["GROQ_API_KEY"] == "gsk_from_environment_value_000000" and setup.key_source(settings) == "environment"
    assert "environment variable" in run("key", "status").output


def test_key_remove(isolated):
    setup.store_key(FAKE_KEY)
    setup.set_mode("ai")
    result = run("key", "remove")
    assert "stored key removed" in result.output and "ask for a key again" in result.output.replace("\n", " ")
    assert not (isolated / "credentials.json").exists() and "no stored key" in run("key", "remove").output


def test_first_use_prompt_verifies_and_stores(isolated, monkeypatch):
    answers = iter(["wrong-key", FAKE_KEY])
    monkeypatch.setattr(setup.typer, "prompt", lambda *a, **k: next(answers))
    monkeypatch.setattr(setup, "verify_key", lambda key, timeout=15.0: (key == FAKE_KEY, "accepted by Groq" if key == FAKE_KEY else "Groq rejected this key"))
    settings = Settings(data_dir=isolated)
    assert setup.ensure_key(settings, interactive=True) is True
    assert setup.stored_key() == FAKE_KEY and os.environ["GROQ_API_KEY"] == FAKE_KEY
    assert setup.ensure_key(settings, interactive=True) is True  # second call: no prompt (the iterator is exhausted)


def test_first_use_prompt_gives_up_after_three_rejections_and_stores_nothing(isolated, monkeypatch):
    monkeypatch.setattr(setup.typer, "prompt", lambda *a, **k: "bad")
    monkeypatch.setattr(setup, "verify_key", lambda key, timeout=15.0: (False, "Groq rejected this key"))
    assert setup.ensure_key(Settings(data_dir=isolated), interactive=True) is False
    assert setup.stored_key() is None and "GROQ_API_KEY" not in os.environ


def test_unverifiable_key_is_stored_only_with_explicit_consent(isolated, monkeypatch):
    monkeypatch.setattr(setup.typer, "prompt", lambda *a, **k: FAKE_KEY)
    monkeypatch.setattr(setup, "verify_key", lambda key, timeout=15.0: (None, "could not reach Groq (ConnectError)"))
    monkeypatch.setattr(setup.typer, "confirm", lambda *a, **k: False)
    assert setup.ensure_key(Settings(data_dir=isolated), interactive=True) is False and setup.stored_key() is None
    monkeypatch.setattr(setup.typer, "confirm", lambda *a, **k: True)
    assert setup.ensure_key(Settings(data_dir=isolated), interactive=True) is True and setup.stored_key() == FAKE_KEY


def test_empty_input_cancels_and_non_interactive_never_prompts(isolated, monkeypatch):
    monkeypatch.setattr(setup.typer, "prompt", lambda *a, **k: "")
    assert setup.ensure_key(Settings(data_dir=isolated), interactive=True) is False

    def boom(*a, **k):
        raise AssertionError("must not prompt without a terminal")

    monkeypatch.setattr(setup.typer, "prompt", boom)
    assert setup.ensure_key(Settings(data_dir=isolated), interactive=False) is False


def test_corrupt_user_files_fall_back_safely(isolated):
    isolated.mkdir(parents=True, exist_ok=True)
    (isolated / "user.json").write_text("{not json")
    (isolated / "credentials.json").write_text("[]")
    assert setup.get_mode() == "classic" and setup.stored_key() is None
    assert run("mode").exit_code == 0


def test_scan_all_follows_the_mode_and_flags_override_it(isolated, tmp_path, monkeypatch):
    project = tmp_path / "shop"
    shutil.copytree(FIXTURE, project)
    base = ("scan", "all", str(project), "--no-network", "--fail-on", "never")
    classic = run(*base)
    assert classic.exit_code == 0 and "AI brain" not in classic.output  # classic mode: the plain scan, no workflow
    setup.store_key(FAKE_KEY)
    setup.set_mode("ai")

    class Offline:  # stands in for Groq so no request leaves the machine
        name, model = "fake", "fake-model"

        def __init__(self):
            from vulnix.ai.provider import Usage

            self.usage = Usage()

        async def complete_json(self, system, user, *, schema, schema_name):
            from vulnix.ai.provider import AIUnavailableError

            raise AIUnavailableError("offline test provider")

    monkeypatch.setattr("vulnix.cli.ai.make_provider", lambda settings: Offline())
    in_ai_mode = run(*base)
    assert in_ai_mode.exit_code == 0 and "workflow #" in in_ai_mode.output and "AI brain: not used" in in_ai_mode.output
    assert "NOT performed" in in_ai_mode.output.replace("\n", " ")  # the provider failed and the report says so
    forced_classic = run(*base, "--no-ai")
    assert forced_classic.exit_code == 0 and "workflow #" not in forced_classic.output
    setup.set_mode("classic")
    one_off = run(*base, "--ai")
    assert one_off.exit_code == 0 and "workflow #" in one_off.output
    for output in (in_ai_mode.output, one_off.output, (isolated / "audit.log").read_text()):
        assert FAKE_KEY not in output


def test_bare_vulnix_shows_logo_status_and_every_command_without_prompting(isolated):
    result = run()  # no terminal attached: the welcome screen is printed and the command returns
    assert result.exit_code == 0
    out = result.output
    assert "██╗" in out and "Local-first security scanner" in out and "mode classic" in out and "Groq key not set" in out
    for command in ("vulnix scan all", "vulnix scan live <url>", "vulnix report", "vulnix analyze", "vulnix ask", "vulnix mode [ai|classic]",
                    "vulnix key set|status|remove", "vulnix intel update", "vulnix init", "vulnix doctor"):
        assert command in out, command
    setup.store_key(FAKE_KEY)
    setup.set_mode("ai")
    again = run().output
    assert "mode ai" in again and "Groq key ready" in again and FAKE_KEY not in again


def test_banner_fits_narrow_terminals():
    from io import StringIO

    from rich.console import Console

    from vulnix.cli.banner import show_banner

    for width in (40, 80, 200):
        buffer = StringIO()
        show_banner(Console(file=buffer, width=width, force_terminal=False), mode="classic", key_source=None, intel_ready=None)
        lines = buffer.getvalue().splitlines()
        assert lines and max(len(line) for line in lines) <= width, width
    assert "VULNIX" in buffer.getvalue() or "██╗" in buffer.getvalue()


@pytest.mark.skipif(os.name == "nt", reason="asserts the 0600 file mode")
def test_key_set_accepts_the_key_as_argument_or_stdin_and_never_echoes_it(isolated, monkeypatch):
    result = run("key", "set", FAKE_KEY)
    assert result.exit_code == 0 and "Key stored" in result.output and "shell history" in result.output.replace("\n", " ")
    assert FAKE_KEY not in result.output and setup.stored_key() == FAKE_KEY
    assert stat.S_IMODE((isolated / "credentials.json").stat().st_mode) == 0o600
    setup.remove_key()
    piped = runner.invoke(app, ["key", "set", "--stdin"], input=FAKE_KEY + "\n")
    assert piped.exit_code == 0 and setup.stored_key() == FAKE_KEY and FAKE_KEY not in piped.output
    setup.remove_key()
    monkeypatch.setattr(setup, "verify_key", lambda key, timeout=15.0: (False, "Groq rejected this key"))
    rejected = run("key", "set", "gsk_wrong")
    assert rejected.exit_code == 2 and "Nothing was stored" in rejected.output.replace("\n", " ") and setup.stored_key() is None
    assert "gsk_wrong" not in rejected.output
