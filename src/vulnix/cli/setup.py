"""Operating mode (AI / classic) and Groq API key storage.

Two modes:

* ``classic``: deterministic scanning only. Nothing is sent to any AI provider.
* ``ai``: `vulnix scan all` is directed by the Groq brain. The first time AI is used on this
  machine the key is asked for once (hidden input), verified, and stored for later runs.

The key is stored in ``<data dir>/credentials.json`` with permissions 0600, outside every project
and outside the scan database. It is never printed, logged or written to a report. The
``GROQ_API_KEY`` environment variable, when set, always takes precedence over the stored key.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Annotated

import httpx
import typer

from vulnix.cli import main as cli
from vulnix.core.config import Settings, default_data_dir

MODES = ("ai", "classic")
MODELS_URL = "https://api.groq.com/openai/v1/models"  # documented endpoint; used only to check a key

key_app = typer.Typer(no_args_is_help=True, help="Manage the stored Groq API key.")
cli.app.add_typer(key_app, name="key")


def _user_file(name: str) -> Path:
    return default_data_dir() / name


# --------------------------------------------------------------------------------------------- mode
def get_mode() -> str:
    try:
        mode = json.loads(_user_file("user.json").read_text(encoding="utf-8")).get("mode")
    except (OSError, ValueError, AttributeError):
        return "classic"
    return mode if mode in MODES else "classic"


def set_mode(mode: str) -> None:
    path = _user_file("user.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"mode": mode}) + "\n", encoding="utf-8")


# --------------------------------------------------------------------------------------------- key storage
def _credentials_path() -> Path:
    return _user_file("credentials.json")


def stored_key() -> str | None:
    try:
        value = json.loads(_credentials_path().read_text(encoding="utf-8")).get("groq_api_key")
    except (OSError, ValueError, AttributeError):
        return None
    return value.strip() if isinstance(value, str) and value.strip() else None


def store_key(key: str) -> Path:
    """Write the key readable by the owner only (file 0600, directory 0700)."""
    path = _credentials_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass  # a directory we do not own (shared VULNIX_HOME): the file mode below still applies
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump({"groq_api_key": key}, handle)
    os.chmod(path, 0o600)  # also when the file already existed with wider permissions
    return path


def remove_key() -> bool:
    try:
        _credentials_path().unlink()
        return True
    except FileNotFoundError:
        return False


def key_source(settings: Settings) -> str | None:
    """Where the active key comes from: 'environment', 'stored' or None. Never returns the key."""
    if os.environ.get(settings.ai.api_key_env, "").strip():
        return "stored" if os.environ.get("_VULNIX_KEY_FROM_STORE") == "1" else "environment"
    return "stored" if stored_key() else None


def load_stored_key(settings: Settings) -> None:
    """Make a stored key available to this process unless the environment already provides one."""
    if os.environ.get(settings.ai.api_key_env, "").strip():
        return
    key = stored_key()
    if key:
        os.environ[settings.ai.api_key_env] = key
        os.environ["_VULNIX_KEY_FROM_STORE"] = "1"


def verify_key(key: str, timeout: float = 15.0) -> tuple[bool | None, str]:
    """(True, ...) valid, (False, reason) rejected, (None, reason) could not be checked."""
    try:
        resp = httpx.get(MODELS_URL, headers={"Authorization": f"Bearer {key}"}, timeout=timeout, trust_env=False)
    except httpx.HTTPError as exc:
        return None, f"could not reach Groq ({type(exc).__name__})"
    if resp.status_code == 200:
        return True, "accepted by Groq"
    if resp.status_code in (401, 403):
        return False, "Groq rejected this key"
    return None, f"unexpected answer from Groq (HTTP {resp.status_code})"


def ensure_key(settings: Settings, *, interactive: bool | None = None) -> bool:
    """Guarantee an API key for AI use. Asks once on first use when a terminal is attached.

    Returns True when a key is available afterwards. Never prints the key.
    """
    load_stored_key(settings)
    if os.environ.get(settings.ai.api_key_env, "").strip():
        return True
    if interactive is None:
        interactive = sys.stdin.isatty() and sys.stderr.isatty()
    if not interactive or cli.state.quiet:
        return False
    cli.err.print(
        "\n[bold]First use of AI mode[/]\n"
        "Vulnix needs a Groq API key. Create one (free) at https://console.groq.com/keys\n"
        f"It will be stored in {_credentials_path()} (readable only by you) and reused from now on.\n"
        "In AI mode, file names, package names and finding summaries of the scanned project are sent to Groq;\n"
        "file contents, code and secrets are not.\n"
    )
    for _ in range(3):
        key = typer.prompt("Groq API key (input hidden; leave empty to cancel)", hide_input=True, default="", show_default=False).strip()
        if not key:
            cli.err.print("[yellow]No key entered.[/] Continuing without AI.")
            return False
        valid, detail = verify_key(key)
        if valid is False:
            cli.err.print(f"[red]{detail}.[/] Check that you copied the whole key and try again.")
            continue
        if valid is None:
            cli.err.print(f"[yellow]The key could not be verified: {detail}.[/]")
            if not typer.confirm("Store it anyway?", default=False):
                return False
        store_key(key)
        os.environ[settings.ai.api_key_env] = key
        os.environ["_VULNIX_KEY_FROM_STORE"] = "1"
        cli.err.print(f"[green]Key stored[/] ({'verified' if valid else 'not verified'}). Remove it any time with `vulnix key remove`.\n")
        return True
    cli.err.print("[yellow]No valid key after three attempts.[/] Continuing without AI.")
    return False


# --------------------------------------------------------------------------------------------- commands
@cli.app.command("mode")
def mode_cmd(
    mode: Annotated[str | None, typer.Argument(help="ai or classic. Omit to show the current mode.")] = None,
) -> None:
    """Show or change the operating mode: `ai` (Groq-directed scans) or `classic` (deterministic only)."""
    settings = cli._settings()
    if mode is None:
        current = get_mode()
        source = key_source(settings)
        cli.out.print(f"mode: [bold]{current}[/]")
        cli.out.print("  ai       `vulnix scan all` is planned, supervised and reviewed by the Groq brain")
        cli.out.print("  classic  deterministic scanning only; nothing is sent to an AI provider")
        cli.out.print(f"Groq API key: {('available (' + source + ')') if source else 'not set'}")
        cli.out.print("\nChange with `vulnix mode ai` or `vulnix mode classic`. One run only: `--ai` / `--no-ai`.")
        return
    wanted = mode.strip().lower()
    if wanted in ("off", "normal", "no-ai", "noai"):
        wanted = "classic"
    if wanted not in MODES:
        cli._die("mode must be `ai` or `classic`", cli.EXIT_USAGE)
    if wanted == "ai" and not ensure_key(settings):
        cli._die(
            "AI mode needs a Groq API key. Run `vulnix key set` in a terminal, or export "
            f"{settings.ai.api_key_env}. The mode was not changed.", cli.EXIT_USAGE)
    set_mode(wanted)
    cli.out.print(f"mode set to [bold]{wanted}[/]" + ("  ·  `vulnix scan all` now uses the AI brain" if wanted == "ai"
                                                     else "  ·  scans are deterministic only"))


def _save_given_key(settings: Settings, key: str) -> None:
    """Store a key supplied on the command line or on stdin, after checking it with Groq."""
    key = key.strip()
    if not key:
        cli._die("no key given", cli.EXIT_USAGE)
    valid, detail = verify_key(key)
    if valid is False:
        cli._die(f"{detail}. Nothing was stored; check that you copied the whole key.", cli.EXIT_USAGE)
    store_key(key)
    os.environ[settings.ai.api_key_env] = key
    os.environ["_VULNIX_KEY_FROM_STORE"] = "1"
    cli.out.print(f"[green]Key stored[/] ({'verified' if valid else 'not verified: ' + detail}) in {_credentials_path()}")


@key_app.command("set")
def key_set(
    key: Annotated[str | None, typer.Argument(help="The key. Omit it to be asked with hidden input (safer).", show_default=False)] = None,
    from_stdin: Annotated[bool, typer.Option("--stdin", help="Read the key from standard input.")] = False,
) -> None:
    """Store the Groq API key (verified, file mode 0600). Without an argument the key is asked with hidden input."""
    settings = cli._settings()
    if from_stdin:
        _save_given_key(settings, sys.stdin.readline())
        return
    if key is not None:
        _save_given_key(settings, key)
        cli.err.print(
            "[yellow]Note:[/] a key typed on the command line stays in your shell history. Remove that line "
            "(`history -d <number>` in bash) or simply run `vulnix key set` with no argument next time."
        )
        return
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        cli._die(f"`vulnix key set` needs a terminal. In scripts use `--stdin` or export {settings.ai.api_key_env}.", cli.EXIT_USAGE)
    from_store = os.environ.get("_VULNIX_KEY_FROM_STORE") == "1"
    in_env = os.environ.pop(settings.ai.api_key_env, None)  # set aside so the prompt is shown
    previous = in_env if from_store else stored_key()
    remove_key()
    ok = ensure_key(settings, interactive=True)
    if not ok and previous:  # cancelled: keep the key that was there
        store_key(previous)
        cli.err.print("The previously stored key was kept.")
    if in_env and not from_store:
        os.environ[settings.ai.api_key_env] = in_env
        cli.err.print(f"[yellow]Note:[/] {settings.ai.api_key_env} is set in your environment and takes precedence over the stored key.")
    if not ok:
        raise typer.Exit(cli.EXIT_USAGE)


@key_app.command("remove")
def key_remove() -> None:
    """Delete the stored Groq API key from this machine."""
    cli._settings()
    removed = remove_key()
    cli.out.print("stored key removed" if removed else "no stored key to remove")
    if removed and get_mode() == "ai":
        cli.out.print("[yellow]Mode is still `ai`:[/] the next AI run will ask for a key again (or use `vulnix mode classic`).")


@key_app.command("status")
def key_status() -> None:
    """Say whether a key is available and where it comes from. The key itself is never shown."""
    settings = cli._settings()
    source = key_source(settings)
    path = _credentials_path()
    if source == "environment":
        cli.out.print(f"Groq API key: available from the {settings.ai.api_key_env} environment variable")
    elif source == "stored":
        if os.name == "nt":  # no permission bits: the file lives in the user's own profile folder
            cli.out.print(f"Groq API key: stored in {path} (inside your Windows user profile)")
        else:
            mode = oct(path.stat().st_mode & 0o777) if path.exists() else "?"
            cli.out.print(f"Groq API key: stored in {path} (permissions {mode})")
    else:
        cli.out.print("Groq API key: not set. Run `vulnix key set`.")
