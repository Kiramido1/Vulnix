"""`vulnix update`: bring the installed tool up to date with the repository.

How Vulnix was installed decides what an update is:

* from a local clone (``uv tool install ./Vulnix``, also ``--editable``): the clone is fast-forwarded
  with ``git pull --ff-only`` and the tool is reinstalled from it;
* straight from Git, or from a folder that is gone or is not a clone: the tool is reinstalled from
  the repository URL.

The reinstall uses the installer that owns the environment (uv tool, pipx, or pip). Nothing here
takes part in scanning: the only programs started are ``git`` and that installer, with fixed
argument lists and never through a shell.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Annotated
from urllib.parse import unquote, urlsplit
from urllib.request import url2pathname

import typer

from vulnix import __version__
from vulnix.cli import main as cli

REPOSITORY = "https://github.com/Kiramido1/Vulnix.git"
GIT_TIMEOUT = 120
INSTALL_TIMEOUT = 900


@dataclass
class Install:
    """What is known about the running installation."""

    manager: str  # uv-tool | pipx | pip
    checkout: Path | None = None  # local clone the tool was installed from
    editable: bool = False
    git_url: str | None = None  # set when installed straight from a Git URL
    commit: str | None = None  # commit recorded at install time (Git installs only)


@dataclass
class Plan:
    source: str  # what the installer is pointed at
    pull: Path | None = None  # clone to fast-forward first
    install: list[list[str]] = field(default_factory=list)  # installer commands in order; empty = nothing to reinstall
    notes: list[str] = field(default_factory=list)


# ------------------------------------------------------------------------------------- detection
def _direct_url() -> dict:
    try:
        text = metadata.distribution("vulnix").read_text("direct_url.json")
    except metadata.PackageNotFoundError:
        return {}
    try:
        data = json.loads(text) if text else {}
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _file_url_path(url: str) -> Path | None:
    parts = urlsplit(url)
    if parts.scheme != "file":
        return None
    return Path(url2pathname(unquote(parts.path)))


def detect(prefix: Path | None = None, direct_url: dict | None = None) -> Install:
    prefix = prefix or Path(sys.prefix)
    info = _direct_url() if direct_url is None else direct_url
    if (prefix / "uv-receipt.toml").is_file():
        manager = "uv-tool"
    elif (prefix / "pipx_metadata.json").is_file():
        manager = "pipx"
    else:
        manager = "pip"
    install = Install(manager=manager)
    url = info.get("url") if isinstance(info.get("url"), str) else ""
    vcs = info.get("vcs_info") if isinstance(info.get("vcs_info"), dict) else None
    if vcs is not None and url:
        install.git_url, install.commit = url, vcs.get("commit_id")
    elif url:
        install.checkout = _file_url_path(url)
        dir_info = info.get("dir_info") if isinstance(info.get("dir_info"), dict) else {}
        install.editable = bool(dir_info.get("editable"))
    return install


def _is_clone(path: Path | None) -> bool:
    return path is not None and (path / ".git").exists() and (path / "pyproject.toml").is_file()


# ------------------------------------------------------------------------------------- planning
def _installer(manager: str, source: str, editable: bool, python: str) -> tuple[list[list[str]], str | None]:
    """Installer commands for ``source``; the second value explains why none could be built."""
    flag = ["--editable"] if editable else []
    if manager == "uv-tool":
        uv = shutil.which("uv")
        if uv is None:
            return [], "the `uv` program that installed Vulnix is not on PATH"
        return [[uv, "tool", "install", "--force", "--reinstall-package", "vulnix", *flag, source]], None
    if manager == "pipx":
        pipx = shutil.which("pipx")
        if pipx is None:
            return [], "the `pipx` program that installed Vulnix is not on PATH"
        return [[pipx, "install", "--force", *flag, source]], None
    try:
        metadata.distribution("pip")
    except metadata.PackageNotFoundError:
        uv = shutil.which("uv")
        if uv is None:
            return [], "this environment has no pip, and `uv` is not on PATH"
        return [[uv, "pip", "install", "--python", python, "--reinstall-package", "vulnix", *flag, source]], None
    pip = [python, "-m", "pip", "install", "--upgrade"]
    # First replace Vulnix itself, then let pip add whatever new dependencies it declares.
    return [[*pip, "--force-reinstall", "--no-deps", *flag, source], [*pip, *flag, source]], None


def plan(install: Install, source: str | None = None, python: str | None = None) -> Plan:
    """Decide what to pull and what to reinstall. ``source`` overrides where the code comes from."""
    python = python or sys.executable
    if source is None and _is_clone(install.checkout):
        checkout = install.checkout
        assert checkout is not None
        result = Plan(source=str(checkout), pull=checkout)
        if install.editable and install.manager == "pip":
            result.notes.append("Editable install: the pulled code is live. If dependencies changed, reinstall the project.")
            return result
        target, editable = str(checkout), install.editable
    else:
        target = source or install.git_url or REPOSITORY
        if not _looks_local(target) and not target.startswith("git+"):
            target = f"git+{target}"
        result, editable = Plan(source=target), False
        if source is None and install.checkout is not None:
            result.notes.append(f"{install.checkout} is not a Git clone (or no longer exists); installing from {REPOSITORY}.")
    argv, problem = _installer(install.manager, target, editable, python)
    if problem:
        result.notes.append(f"Cannot reinstall: {problem}.")
    result.install = argv
    return result


def _looks_local(source: str) -> bool:
    return "://" not in source and not source.startswith("git+")


def manual_command(source: str = f"git+{REPOSITORY}") -> str:
    return f"uv tool install --force {source}"


# ------------------------------------------------------------------------------------- execution
def _git(args: list[str], cwd: Path | None = None) -> tuple[int, str]:
    git = shutil.which("git")
    if git is None:
        return 127, "git is not installed"
    try:
        done = subprocess.run([git, *args], cwd=cwd, capture_output=True, text=True, timeout=GIT_TIMEOUT,
                              check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return done.returncode, (done.stdout + done.stderr).strip()


def _head(path: Path) -> str | None:
    code, text = _git(["rev-parse", "HEAD"], cwd=path)
    return text.splitlines()[-1].strip() if code == 0 and text else None


def remote_head(url: str) -> str | None:
    code, text = _git(["ls-remote", url.removeprefix("git+"), "HEAD"])
    if code != 0 or not text:
        return None
    return text.split()[0]


def _run_installer(steps: list[list[str]]) -> int:
    """Run the installer commands in order, showing their output; stops at the first failure."""
    for step in steps:
        cli.out.print(f"[dim]running: {' '.join(step)}[/]")
        try:
            code = subprocess.run(step, timeout=INSTALL_TIMEOUT, check=False).returncode
        except subprocess.TimeoutExpired:
            return 124
        except OSError as exc:
            cli.err.print(f"[red]error:[/] could not start {step[0]}: {exc}")
            return 127
        if code != 0:
            return code
    return 0


def _short(commit: str | None) -> str:
    return commit[:7] if commit else "unknown"


# ------------------------------------------------------------------------------------- command
@cli.app.command("update")
def update_cmd(
    check: Annotated[bool, typer.Option("--check", help="Only report whether an update is available; change nothing.")] = False,
    source: Annotated[str | None, typer.Option(
        "--source", metavar="<url-or-path>",
        help="Install from this Git URL or folder instead of where Vulnix came from.")] = None,
    force: Annotated[bool, typer.Option("--force", help="Reinstall even when already up to date.")] = False,
) -> None:
    """Update Vulnix to the latest version of the repository."""
    out, err = cli.out, cli.err
    install = detect()
    todo = plan(install, source)
    out.print(f"vulnix {__version__}  ·  installed with {install.manager}"
              + ("  ·  editable" if install.editable else ""))
    for note in todo.notes:
        err.print(f"  [yellow]note:[/] {note}")

    before: str | None
    latest: str | None
    if todo.pull is not None:
        before = _head(todo.pull)
        out.print(f"source           {todo.pull}  [dim](commit {_short(before)})[/]")
        code, text = _git(["fetch", "--quiet"], cwd=todo.pull)
        if code != 0:
            cli._die(f"could not reach the repository: {text or 'git fetch failed'}", cli.EXIT_SCAN_FAILED)
        code, upstream = _git(["rev-parse", "@{upstream}"], cwd=todo.pull)
        if code != 0:
            cli._die(f"the current branch of {todo.pull} does not track a remote branch; "
                     "switch to the main branch or use --source", cli.EXIT_USAGE)
        latest = upstream.splitlines()[-1].strip()
    else:
        before = install.commit if source is None else None
        out.print(f"source           {todo.source}" + (f"  [dim](installed commit {_short(before)})[/]" if before else ""))
        latest = None if _looks_local(todo.source) else remote_head(todo.source)
        if latest is None and not _looks_local(todo.source) and check:
            cli._die("could not read the latest commit of the repository (is git installed and the network up?)",
                     cli.EXIT_SCAN_FAILED)

    current = before is not None and before == latest
    if check:
        if current:
            out.print(f"[green]up to date[/] (commit {_short(before)})")
        elif latest is None:
            out.print("cannot compare versions for this kind of install; `vulnix update` reinstalls from the source")
        else:
            out.print(f"[yellow]update available:[/] {_short(before)} → {_short(latest)}  ·  run `vulnix update`")
        return
    if current and not force:
        out.print(f"[green]already up to date[/] (commit {_short(before)})")
        return

    if todo.pull is not None and not current:
        code, text = _git(["pull", "--ff-only", "--quiet"], cwd=todo.pull)
        if code != 0:
            cli._die(f"could not update {todo.pull}: {text or 'git pull failed'}\n"
                     "  The folder has local changes or commits that are not in the repository. "
                     "Resolve them, or install a clean copy with `vulnix update --source "
                     f"{REPOSITORY}`.", cli.EXIT_SCAN_FAILED)
    if todo.install:
        code = _run_installer(todo.install)
        if code != 0:
            cli._die(f"the installer failed (exit code {code}). To update by hand, run:\n"
                     f"  {manual_command(todo.source)}", cli.EXIT_SCAN_FAILED)
    elif any(n.startswith("Cannot reinstall") for n in todo.notes):
        cli._die(f"nothing was reinstalled. To update by hand, run:\n  {manual_command(todo.source)}", cli.EXIT_SCAN_FAILED)
    after = _head(todo.pull) if todo.pull is not None else latest
    if before and after and before != after:
        out.print(f"[green]updated[/] {_short(before)} → {_short(after)}")
    else:
        out.print("[green]updated[/]" + (f" (commit {_short(after)})" if after else ""))
