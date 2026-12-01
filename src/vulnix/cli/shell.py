"""Interactive shell started by a bare `vulnix`.

* Up / Down recall earlier lines (history is kept between sessions); Tab completes commands.
* Every vulnix command works here without the `vulnix` prefix (`scan`, `scan live <url>`, `intel status`...).
* Anything that is not a command is sent to the AI as a question about the latest scan.
* Output is shown in place; after a scan, an analysis or an answer you are asked whether to keep it as
  a Markdown file (`save on` / `save off` / `save ask` changes that, `save [file]` saves the last output).
* `exit`, `quit`, `q` or Ctrl-D leave; Ctrl-C cancels the current line or the running command.
"""

from __future__ import annotations

import contextlib
import difflib
import json
import re
import shlex
import sys
from datetime import datetime
from pathlib import Path

import typer

from vulnix.cli import main as cli
from vulnix.core.config import default_data_dir

EXIT_WORDS = {"exit", "quit", "q", ":q", "bye"}
TOP_LEVEL = ["scan", "analyze", "ask", "status", "report", "mode", "key", "intel", "init", "doctor", "update"]
SCAN_SUB = ["all", "source", "frontend", "backend", "dependencies", "code", "secrets", "infra", "live", "headers", "cookies",
            "cors", "tls", "webserver", "server"]
SUBCOMMANDS = {"scan": SCAN_SUB, "intel": ["update", "status", "search", "cve", "exploits"], "key": ["set", "status", "remove"],
               "mode": ["ai", "classic"], "save": ["on", "off", "ask"], "report": ["--format", "--list", "--run"]}
BUILTINS = ["help", "save", "clear", "cd", "pwd", "history", "exit", "quit"]
SAVE_MODES = ("ask", "on", "off")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")

HELP = """[bold]Commands[/]  (the same as on the command line, without `vulnix`)
  [#60a5fa]scan[/]                      full scan of this directory (AI-directed in ai mode)
  [#60a5fa]scan secrets|code|dependencies|infra[/]   one kind of scan
  [#60a5fa]scan live <url>[/]           a running site you are authorized to test
  [#60a5fa]analyze[/]                   understand the project and show the plan
  [#60a5fa]report[/]                    HTML report of the latest scan
  [#60a5fa]status[/]  [#60a5fa]doctor[/]  [#60a5fa]mode ai|classic[/]  [#60a5fa]key set|status|remove[/]  [#60a5fa]intel update|status[/]
[bold]Questions[/]
  Type anything else to ask the AI about the latest scan, in any language.
[bold]Session[/]
  [#60a5fa]save[/] [file]               keep the last output as Markdown
  [#60a5fa]save on|off|ask[/]           always / never / ask before saving (now: {save_mode})
  [#60a5fa]cd <dir>[/]  [#60a5fa]pwd[/]  [#60a5fa]history[/]  [#60a5fa]clear[/]  [#60a5fa]help[/]
  [#60a5fa]exit[/]                      leave (also quit, q, Ctrl-D)
[dim]↑ ↓ previous / next line   ·   Tab completes   ·   Ctrl-C cancels[/]"""


# --------------------------------------------------------------------------------------------- preferences
def _prefs_path() -> Path:
    return default_data_dir() / "user.json"


def _prefs() -> dict:
    try:
        data = json.loads(_prefs_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def get_save_mode() -> str:
    mode = _prefs().get("save")
    return mode if mode in SAVE_MODES else "ask"


def set_save_mode(mode: str) -> None:
    path = _prefs_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({**_prefs(), "save": mode}) + "\n", encoding="utf-8")


# --------------------------------------------------------------------------------------------- line editing
def setup_readline() -> Path | None:
    """History with the arrow keys and Tab completion. Returns the history file (None when unavailable)."""
    try:
        import readline
    except ImportError:  # platforms without GNU readline: the shell still works, without history
        return None
    history = default_data_dir() / "shell_history"
    history.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        readline.read_history_file(history)
    readline.set_history_length(1000)

    def complete(text: str, state: int) -> str | None:
        words = readline.get_line_buffer()[: readline.get_begidx()].split()
        options = TOP_LEVEL + BUILTINS if not words else SUBCOMMANDS.get(words[0].lstrip("/"), [])
        matches = [o + " " for o in sorted(options) if o.startswith(text)]
        return matches[state] if state < len(matches) else None

    readline.set_completer(complete)
    readline.set_completer_delims(" \t")
    readline.parse_and_bind("tab: complete")
    return history


def save_history(history: Path | None) -> None:
    if history is None:
        return
    with contextlib.suppress(OSError, ImportError):
        import readline

        readline.write_history_file(history)
        history.chmod(0o600)


def prompt_text(mode: str) -> str:
    """Coloured prompt. The \\001/\\002 markers tell readline which bytes take no space on screen."""
    if not sys.stdout.isatty():
        return "vulnix> "
    colour = "\001\x1b[1;38;5;75m\002"
    dim, reset = "\001\x1b[2m\002", "\001\x1b[0m\002"
    return f"{colour}vulnix{reset}{dim} {mode}{reset} {colour}❯{reset} "


# --------------------------------------------------------------------------------------------- the shell
class Shell:
    def __init__(self) -> None:
        self.cwd = Path.cwd()
        self.last: dict | None = None  # the last output that can be saved

    # -- saving -------------------------------------------------------------------------------
    def _markdown(self) -> tuple[str, str] | None:
        """(default file name, Markdown text) of the last output."""
        if self.last is None:
            return None
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        if self.last["kind"] == "scan":
            from vulnix.database.repository import ScanRepository
            from vulnix.reporting import render

            settings = cli._settings()
            db = cli._open_db(settings)
            report = ScanRepository(db).load(self.last["run"])
            db.dispose()
            return (f"scan-{self.last['run']}.md", render(report, "markdown")) if report else None
        title = self.last["title"]
        body = self.last["text"].rstrip()
        text = f"# {title}\n\n_{datetime.now():%Y-%m-%d %H:%M} · {self.cwd}_\n\n```text\n{body}\n```\n"
        return f"{self.last['kind']}-{stamp}.md", text

    def save(self, target: str | None = None) -> None:
        produced = self._markdown()
        if produced is None:
            cli.out.print("[dim]Nothing to save yet. Run a scan, `analyze`, or ask a question first.[/]")
            return
        name, text = produced
        path = Path(target).expanduser() if target else self.cwd / "vulnix-reports" / name
        if not path.is_absolute():
            path = self.cwd / path
        if path.suffix.lower() != ".md":
            path = path.with_suffix(path.suffix + ".md") if path.suffix else path.with_suffix(".md")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        except OSError as exc:
            cli.out.print(f"[red]Could not save:[/] {exc}")
            return
        cli.out.print(f"[green]saved[/] {path}")

    def offer_save(self) -> None:
        mode = get_save_mode()
        if self.last is None or mode == "off":
            return
        if mode == "on":
            self.save()
            return
        try:
            answer = input("  Save this as a Markdown file? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            cli.out.print()
            return
        if answer in ("y", "yes", "ايوه", "اه", "نعم"):
            self.save()

    # -- running ------------------------------------------------------------------------------
    def _latest_run(self) -> int | None:
        from vulnix.database.repository import ScanRepository

        settings = cli._settings()
        db = cli._open_db(settings)
        try:
            return ScanRepository(db).latest_run_id()
        finally:
            db.dispose()

    def _invoke(self, args: list[str]) -> int:
        """Run a vulnix command in-process. Returns its exit code; never leaves the shell."""
        try:
            result = cli.app(args=args, prog_name="vulnix", standalone_mode=False)
            return int(result) if isinstance(result, int) else 0
        except typer.Exit as exc:
            return int(exc.exit_code or 0)
        except typer.Abort:
            cli.out.print("[yellow]cancelled[/]")
            return 130
        except typer.exceptions.TyperException as exc:  # usage errors: unknown command, bad option...
            message = exc.format_message() if hasattr(exc, "format_message") else str(exc)
            cli.out.print(f"[red]{message}[/]  [dim](try: help)[/]", highlight=False)
            return 2
        except SystemExit as exc:
            return int(exc.code or 0) if isinstance(exc.code, int) else 1

    def _captured(self, kind: str, title: str, run) -> None:
        """Run something while recording what it prints, so it can be saved afterwards."""
        cli.out.record = True
        try:
            run()
        finally:
            text = _ANSI.sub("", cli.out.export_text(clear=True))
            cli.out.record = False
        if text.strip():
            self.last = {"kind": kind, "title": title, "text": text}

    def handle(self, line: str) -> bool:
        """Process one line. Returns False when the shell should end."""
        line = line.strip()
        if not line:
            return True
        if line.lower() in EXIT_WORDS or line.lower().lstrip("/") in EXIT_WORDS:
            return False
        try:
            words = shlex.split(line)
        except ValueError:
            words = line.split()
        head = words[0].lower().lstrip("/")
        rest = words[1:]
        o = cli.out
        if head in ("help", "?", "h"):
            o.print(HELP.format(save_mode=get_save_mode()))
        elif head == "clear":
            o.clear()
        elif head == "pwd":
            o.print(str(self.cwd))
        elif head == "cd":
            self._cd(rest[0] if rest else "~")
        elif head == "history":
            self._history()
        elif head == "save":
            if rest and rest[0].lower() in SAVE_MODES:
                set_save_mode(rest[0].lower())
                o.print({"ask": "I will ask before saving.", "on": "Every result will be saved to vulnix-reports/.",
                         "off": "Nothing will be saved unless you type `save`."}[rest[0].lower()])
            else:
                self.save(rest[0] if rest else None)
        elif head in TOP_LEVEL:
            self._command(head, rest, line)
        else:
            near = difflib.get_close_matches(head, TOP_LEVEL + BUILTINS, n=1, cutoff=0.75) if len(words) <= 4 else []
            if near:  # a mistyped command is not a question for the AI: nothing is sent anywhere
                o.print(f"Unknown command `{head}`. Did you mean [bold]{near[0]}[/]? Type `help` for the list.")
            else:
                self._question(line)
        return True

    def _command(self, head: str, rest: list[str], line: str) -> None:
        args = [head, *rest]
        if head == "scan" and (not rest or rest[0].startswith("-")):
            args = ["scan", "all", *rest]  # bare `scan` means the full scan
        if head == "ask":
            self._question(" ".join(rest))
            return
        before = self._latest_run() if head == "scan" else None
        if head in ("analyze", "status", "doctor"):
            self._captured(head, f"vulnix {line}", lambda: self._invoke(args))
            if head == "analyze":
                self.offer_save()
            return
        self._invoke(args)
        if head == "scan":
            after = self._latest_run()
            if after is not None and after != before:
                self.last = {"kind": "scan", "run": after}
                self.offer_save()

    def _question(self, question: str) -> None:
        if not question.strip():
            cli.out.print("[dim]Type a question after `ask`, or just type it.[/]")
            return
        from vulnix.cli.ai import answer_question

        code: list[int] = []
        self._captured("answer", question, lambda: code.append(answer_question(cli._settings(), self.cwd, question)))
        if code and code[0] == 0:
            self.offer_save()
        elif self.last and self.last.get("kind") == "answer":
            self.last = None  # an error message is not worth saving

    def _cd(self, target: str) -> None:
        import os

        path = Path(target).expanduser()
        path = path if path.is_absolute() else self.cwd / path
        if not path.is_dir():
            cli.out.print(f"[red]not a directory:[/] {path}")
            return
        self.cwd = path.resolve()
        os.chdir(self.cwd)
        cli.out.print(f"[dim]{self.cwd}[/]")

    @staticmethod
    def _history() -> None:
        try:
            import readline
        except ImportError:
            cli.out.print("[dim]history is not available on this platform[/]")
            return
        total = readline.get_current_history_length()
        for i in range(max(1, total - 19), total + 1):
            cli.out.print(f"[dim]{i:>4}[/]  {readline.get_history_item(i)}", markup=True, highlight=False)

    def loop(self) -> None:
        from vulnix.cli.setup import get_mode

        history = setup_readline()
        cli.out.print("[dim]Type a command or a question.  help · ↑↓ history · Tab completes · exit[/]\n")
        try:
            while True:
                try:
                    line = input(prompt_text(get_mode()))
                except KeyboardInterrupt:  # Ctrl-C at the prompt clears the line, like a shell
                    cli.out.print()
                    continue
                except EOFError:  # Ctrl-D
                    cli.out.print()
                    break
                try:
                    if not self.handle(line):
                        break
                except KeyboardInterrupt:
                    cli.out.print("\n[yellow]cancelled[/]")
                except typer.Exit:
                    continue
                except Exception as exc:  # noqa: BLE001 - one failed command must not end the session
                    cli.out.print(f"[red]error:[/] {type(exc).__name__}: {exc}")
        finally:
            save_history(history)
        cli.out.print("[dim]bye[/]")


def run() -> None:
    Shell().loop()
