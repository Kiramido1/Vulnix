"""vulnix command-line interface."""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

import typer
from rich.console import Console
from rich.table import Table

from vulnix import __version__
from vulnix.core.config import Settings, load_settings
from vulnix.core.errors import ConfigError, NetworkDisabledError, ScopeError, VulnixError
from vulnix.core.net import SafeHttpClient
from vulnix.core.orchestrator import ModuleResult, ScanReport, run_scan
from vulnix.core.scanner import ScanContext
from vulnix.database import Database
from vulnix.database.repository import ScanRepository
from vulnix.models import Severity
from vulnix.utils.logging import setup_logging

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_SCAN_FAILED, EXIT_SCOPE = 0, 1, 2, 3, 4

app = typer.Typer(
    name="vulnix", no_args_is_help=False, invoke_without_command=True, add_completion=True,
    help="Local-first web application security assessment. Only scan systems you are authorized to test.",
)
scan_app = typer.Typer(no_args_is_help=True, help="Run security scans.")
intel_app = typer.Typer(no_args_is_help=True, help="Manage the local vulnerability-intelligence cache.")
app.add_typer(scan_app, name="scan")
app.add_typer(intel_app, name="intel")


def _tolerant_streams() -> None:
    """Never crash on a character the terminal cannot show.

    Windows PowerShell pipes and redirects use a legacy code page; a report line with a box character or
    a non-Latin file name would otherwise end the scan with UnicodeEncodeError.
    """
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if encoding != "utf8" and hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")


_tolerant_streams()
out = Console()
err = Console(stderr=True)

SOURCE_MODULES = ["discovery", "dependencies", "code", "secrets", "infra", "server-config"]
LIVE_MODULES = ["fingerprint", "headers", "cookies", "cors", "tls", "webserver", "exposure"]


class State:
    verbose: bool = False
    quiet: bool = False
    config: Path | None = None
    profile: str | None = None


state = State()


def _version(value: bool) -> None:
    if value:
        out.print(f"vulnix {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging.")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Only errors; no progress or summary.")] = False,
    config: Annotated[Path | None, typer.Option("--config", "-c", help="YAML configuration file.")] = None,
    profile: Annotated[str | None, typer.Option("--profile", help="Scan profile: quick, standard, deep, ci.")] = None,
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")] = False,
) -> None:
    state.verbose, state.quiet, state.config, state.profile = verbose, quiet, config, profile
    if ctx.invoked_subcommand is None:
        import sys

        from vulnix.cli.banner import show_banner
        from vulnix.cli.setup import get_mode, key_source

        settings = _settings()
        try:  # freshness of the intelligence cache, when the database is readable
            from vulnix.intelligence.store import IntelStore

            db = Database(settings.db_path)
            intel_ready = all(row["last_success"] is not None for row in IntelStore(db).source_status()
                              if row["name"] in ("kev", "exploitdb"))
            db.dispose()
        except VulnixError:
            intel_ready = None
        show_banner(out, mode=get_mode(), key_source=key_source(settings), intel_ready=intel_ready)
        if sys.stdin.isatty() and sys.stdout.isatty():
            from vulnix.cli.shell import run as run_shell

            run_shell()  # history with the arrow keys, Tab completion, commands or questions
        raise typer.Exit()


# --------------------------------------------------------------------------------------------- shared
Output = Annotated[Path | None, typer.Option("--output", "-o", help="Write the report to this file.")]
Format = Annotated[str, typer.Option("--format", "-f", help="Report format: json, html, markdown, sarif.")]
Timeout = Annotated[float | None, typer.Option("--timeout", help="Per-request timeout in seconds.")]
Threads = Annotated[int | None, typer.Option("--threads", "--concurrency", help="Maximum concurrent operations.")]
Exclude = Annotated[list[str] | None, typer.Option("--exclude", help="Path or glob to exclude (repeatable).")]
SeverityOpt = Annotated[str | None, typer.Option("--severity", help="Minimum severity to report (INFO..CRITICAL).")]
NoNetwork = Annotated[bool, typer.Option("--no-network", help="Never touch the network (offline intelligence only).")]
FailOn = Annotated[str, typer.Option("--fail-on", help="Exit 1 when a finding at/above this severity exists (or 'never').")]
AllowHost = Annotated[list[str] | None, typer.Option("--allow-host", help="Additional in-scope host (repeatable, supports *.domain).")]
AllowPrivate = Annotated[bool, typer.Option("--allow-private", help="Permit loopback/private-network targets.")]
AllowActive = Annotated[bool, typer.Option("--allow-active", help="Permit potentially disruptive active checks.")]
IncludeIgnored = Annotated[bool, typer.Option("--include-ignored", help="Also scan .gitignore'd directories and virtual environments.")]
IncludeTests = Annotated[bool, typer.Option("--include-tests", help="Also list findings in tests, fixtures, examples and documentation.")]
# Accepted after the command as well as before it, so `vulnix scan all . --quiet` works as people expect.
Quiet = Annotated[bool, typer.Option("--quiet", "-q", help="Only errors; no progress or summary.")]
Verbose = Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging.")]


def _flags(verbose: bool, quiet: bool) -> None:
    state.verbose, state.quiet = state.verbose or verbose, state.quiet or quiet


def _settings(**cli: Any) -> Settings:
    overrides: dict[str, Any] = {}
    if cli.get("threads"):
        overrides["concurrency"] = cli["threads"]
    if cli.get("timeout"):
        overrides["timeout"] = cli["timeout"]
        overrides["http"] = {"timeout": cli["timeout"]}
    if cli.get("severity"):
        overrides["min_severity"] = cli["severity"].upper()
    if cli.get("no_network"):
        overrides["no_network"] = True
    if cli.get("include_ignored"):
        overrides["include_ignored"] = True
    if cli.get("include_tests"):
        overrides["include_tests"] = True
    try:
        settings = load_settings(state.config, state.profile, overrides)
        Severity(settings.min_severity.upper())
    except ValueError:
        _die(f"invalid severity '{cli.get('severity')}' (use INFO, LOW, MEDIUM, HIGH or CRITICAL)", EXIT_USAGE)
    except ConfigError as exc:
        _die(str(exc), EXIT_USAGE)
    if cli.get("exclude"):
        settings.excludes = settings.excludes + list(cli["exclude"])
    if cli.get("allow_private"):
        settings.scope.allow_private = True
    if cli.get("allow_active"):
        settings.scope.allow_active = True
    if cli.get("allow_host"):
        settings.scope.allowed_hosts = settings.scope.allowed_hosts + list(cli["allow_host"])
    setup_logging(state.verbose, state.quiet, settings.data_dir / "audit.log")
    from vulnix.cli.setup import get_mode, load_stored_key

    load_stored_key(settings)  # a key saved by `vulnix key set` / first AI use; the environment variable wins
    if get_mode() == "ai":
        settings.ai.enabled = True
    return settings


def _die(message: str, code: int) -> None:
    err.print(f"[bold red]error:[/] {message}")
    raise typer.Exit(code)


def _open_db(settings: Settings) -> Database:
    try:
        return Database(settings.db_path)
    except VulnixError as exc:
        _die(str(exc), EXIT_USAGE)
        raise


def _check_path(path: Path) -> Path:
    if not path.exists():
        _die(f"path does not exist: {path}", EXIT_USAGE)
    return path.resolve()


def _check_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        _die(f"not a valid http(s) URL: {url}", EXIT_USAGE)
    return url


def _progress(event: str, name: str, result: ModuleResult | None) -> None:
    if state.quiet:
        return
    if event == "start":
        err.print(f"[dim]  ▸ {name} …[/]")
    elif result is not None:
        colour = {"ok": "green", "failed": "red", "skipped": "yellow"}[result.status]
        detail = f"{result.findings} finding(s) in {result.duration:.1f}s" if result.status == "ok" else (result.reason or "")
        err.print(f"  [{colour}]{result.status:<7}[/] {name:<14} {detail}")


def _run(
    command: str,
    modules: list[str],
    settings: Settings,
    *,
    root: Path | None = None,
    url: str | None = None,
    host: object | None = None,
    component_hint: str | None = None,
    output: Path | None,
    fmt: str,
    fail_on: str,
) -> None:
    """Common scan driver: build context, run, persist, render, set exit code."""
    fmt = _norm_format(fmt)
    if fail_on.lower() != "never":
        try:
            Severity(fail_on.upper())
        except ValueError:
            _die(f"invalid --fail-on value '{fail_on}'", EXIT_USAGE)
    target = " + ".join(str(x) for x in (root, url, getattr(host, "label", None)) if x)
    db = _open_db(settings)

    async def _go() -> ScanReport:
        from vulnix.intelligence.store import IntelStore

        http = None
        if url:
            url_host = urlsplit(url).hostname or ""
            # The URL given on the command line is the operator's explicit scope declaration.
            if url_host not in settings.scope.allowed_hosts:
                settings.scope.allowed_hosts.append(url_host)
            http = SafeHttpClient(settings)
            await http.check_target(url)  # fail fast with a scope error before any module runs
        ctx = ScanContext(settings=settings, root=root, url=url, http=http, host=host,
                          store=IntelStore(db), component_hint=component_hint)
        try:
            return await run_scan(ctx, modules, command=command, target=target, progress=_progress)
        finally:
            if http:
                await http.aclose()

    if not state.quiet:
        err.print(f"[bold]vulnix[/] {command} → {target}  [dim](profile: {settings.profile})[/]")
    try:
        report = asyncio.run(_go())
    except (ScopeError, NetworkDisabledError) as exc:
        _die(str(exc), EXIT_SCOPE)
        return
    except VulnixError as exc:
        _die(str(exc), EXIT_SCAN_FAILED)
        return
    identifier = str(root) if root else (f"{urlsplit(url).scheme}://{urlsplit(url).netloc}" if url else target)
    name = root.name if root else (urlsplit(url).hostname if url else target)
    repo = ScanRepository(db)
    repo.assign_ids(report.findings, identifier)
    report.run_id = repo.save(
        report, project_identifier=identifier, project_name=name or target,
        asset_type="directory" if root else ("url" if url else "host"),
    )
    db.dispose()
    _emit(report, fmt, output)
    if report.status == "failed":
        raise typer.Exit(EXIT_SCAN_FAILED)
    if fail_on.lower() != "never":
        threshold = Severity(fail_on.upper()).rank
        if any(f.severity.rank >= threshold for f in report.findings):
            raise typer.Exit(EXIT_FINDINGS)


def _norm_format(fmt: str) -> str:
    fmt = {"md": "markdown", "htm": "html"}.get(fmt.lower(), fmt.lower())
    if fmt not in ("table", "json", "html", "markdown", "sarif"):
        _die(f"unknown format '{fmt}' (use json, html, markdown or sarif)", EXIT_USAGE)
    return fmt


def _emit(report: ScanReport, fmt: str, output: Path | None) -> None:
    if fmt == "table" and output is not None:
        fmt = {".html": "html", ".md": "markdown", ".sarif": "sarif"}.get(output.suffix.lower(), "json")
    if fmt != "table":
        from vulnix.reporting import render

        text = render(report, fmt)
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(text, encoding="utf-8")
            if not state.quiet:
                err.print(f"report written to [bold]{output}[/]")
        else:
            typer.echo(text)
            return
    if not state.quiet:
        _print_summary(report)


def _print_summary(report: ScanReport) -> None:
    s = report.summary
    colours = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "dim"}
    if report.findings:
        table = Table(title=f"Findings (scan #{report.run_id})", show_lines=False, expand=True)
        for col in ("ID", "Sev", "Risk", "Status", "Title", "Target"):
            table.add_column(col, overflow="fold", no_wrap=col in ("ID", "Sev", "Risk"))
        for f in report.findings[:60]:
            risk = f"{f.risk.score:.0f} {f.risk.priority}" if f.risk else "-"
            loc = f.target
            if f.evidence and f.evidence[0].file:
                loc = f.evidence[0].file + (f":{f.evidence[0].line}" if f.evidence[0].line else "")
            table.add_row(f.finding_id, f"[{colours[f.severity.value]}]{f.severity.value}[/]", risk,
                          f.status.value.replace("_", " ").title(), f.title, loc)
        out.print(table)
        if len(report.findings) > 60:
            out.print(f"[dim]… {len(report.findings) - 60} more; use `vulnix report --latest --format html` for all.[/]")
    sev = "  ".join(f"[{colours[k]}]{k}: {v}[/]" for k, v in s["by_severity"].items())
    out.print(f"\n[bold]{s['total']} finding(s)[/]  {sev}")
    out.print(
        f"modules: {s['modules_ok']} ok, {s['modules_failed']} failed, {s['modules_skipped']} skipped"
        f"  ·  technologies: {len(report.technologies)}  ·  dependencies: {len(report.dependencies)}"
        f"  ·  known-exploited: {s['known_exploited']}  ·  public exploit: {s['public_exploit']}"
    )
    for mod in report.modules:
        if mod.status == "failed":
            out.print(f"[red]  module {mod.name} failed:[/] {mod.reason}")
    for note in report.notes:
        out.print(f"[dim]  note: {note}[/]")
    if report.status == "partial":
        out.print("[yellow]assessment is PARTIAL: at least one module failed; results are incomplete.[/]")


# --------------------------------------------------------------------------------------------- scan commands
@scan_app.command("all")
def scan_all(
    target: Annotated[str, typer.Argument(help="Project directory (default: current directory), or a URL for a live-only assessment.")] = ".",
    url: Annotated[str | None, typer.Option("--url", help="Also assess this live URL.")] = None,
    output: Output = None, fmt: Format = "table", timeout: Timeout = None, threads: Threads = None,
    exclude: Exclude = None, severity: SeverityOpt = None, no_network: NoNetwork = False, fail_on: FailOn = "HIGH",
    allow_host: AllowHost = None, allow_private: AllowPrivate = False, allow_active: AllowActive = False,
    verbose: Verbose = False, quiet: Quiet = False, include_ignored: IncludeIgnored = False,
    include_tests: IncludeTests = False,
    ai: Annotated[bool, typer.Option("--ai", help="AI-directed workflow: the Groq brain plans, supervises and reviews the scan.")] = False,
    no_ai: Annotated[bool, typer.Option("--no-ai", help="Force the classic workflow even if AI is enabled in the configuration.")] = False,
    approve_live: Annotated[bool, typer.Option("--approve-live", help="Pre-approve live checks of the given --url (AI workflow).")] = False,
    resume: Annotated[bool, typer.Option("--resume", help="Resume this project's interrupted AI workflow.")] = False,
    request: Annotated[str | None, typer.Option("--request", help="What you want from the scan, in your own words (AI workflow).")] = None,
) -> None:
    """Complete assessment: discovers what is present and runs every applicable module."""
    _flags(verbose, quiet)
    settings = _settings(timeout=timeout, threads=threads, exclude=exclude, severity=severity, no_network=no_network,
                         include_ignored=include_ignored, include_tests=include_tests,
                         allow_host=allow_host, allow_private=allow_private, allow_active=allow_active)
    root: Path | None = None
    if target.startswith(("http://", "https://")):
        url = url or target
    else:
        root = _check_path(Path(target))
    if url:
        _check_url(url)
    if (ai or resume or settings.ai.enabled) and not no_ai:
        from vulnix.cli.setup import ensure_key

        ensure_key(settings)  # first AI use on this machine: ask for the Groq key once and store it
        if root is None or not root.is_dir():
            _die("the AI workflow needs a project directory (use `vulnix scan live <url>` for a URL on its own)", EXIT_USAGE)
        from vulnix.cli.ai import run_workflow, show_result

        fmt = _norm_format(fmt)
        try:
            result = run_workflow(settings, root, urls=[url] if url and not no_network else [], request=request,
                                  approve_live=approve_live, resume=resume)
        except VulnixError as exc:
            _die(str(exc), EXIT_SCAN_FAILED)
            return
        if fmt != "table" or output is not None:
            quiet_before, state.quiet = state.quiet, True  # the workflow view below replaces the plain summary
            _emit(result.report, fmt, output)
            state.quiet = quiet_before
        if fmt == "table" or output is not None:
            show_result(result)
        if result.report.status == "failed":
            raise typer.Exit(EXIT_SCAN_FAILED)
        if fail_on.lower() != "never" and any(f.severity.rank >= Severity(fail_on.upper()).rank for f in result.report.findings):
            raise typer.Exit(EXIT_FINDINGS)
        return
    modules = (SOURCE_MODULES if root else []) + (LIVE_MODULES if url and not no_network else [])
    _run("all", modules, settings, root=root, url=None if no_network else url, output=output, fmt=fmt, fail_on=fail_on)


def _source_command(name: str, modules: list[str], help_text: str, hint: str | None = None) -> None:
    @scan_app.command(name, help=help_text)
    def _cmd(
        path: Annotated[Path, typer.Argument(help="Directory or file to scan (default: current directory).")] = Path("."),
        output: Output = None, fmt: Format = "table", timeout: Timeout = None, threads: Threads = None,
        exclude: Exclude = None, severity: SeverityOpt = None, no_network: NoNetwork = False, fail_on: FailOn = "HIGH",
        verbose: Verbose = False, quiet: Quiet = False, include_ignored: IncludeIgnored = False,
        include_tests: IncludeTests = False,
    ) -> None:
        _flags(verbose, quiet)
        settings = _settings(timeout=timeout, threads=threads, exclude=exclude, severity=severity, no_network=no_network,
                             include_ignored=include_ignored, include_tests=include_tests)
        _run(name, modules, settings, root=_check_path(path), component_hint=hint, output=output, fmt=fmt, fail_on=fail_on)


_source_command("source", SOURCE_MODULES, "Full source repository assessment (code, dependencies, secrets, infra, configs).")
_source_command("frontend", ["discovery", "dependencies", "code", "secrets"], "Assess a frontend application directory.", "frontend")
_source_command("backend", ["discovery", "dependencies", "code", "secrets"], "Assess a backend application directory.", "backend")
_source_command("dependencies", ["discovery", "dependencies"], "Parse manifests/lockfiles and correlate with vulnerability intelligence.")
_source_command("code", ["discovery", "code"], "Static analysis of source code.")
_source_command("secrets", ["secrets"], "Detect hardcoded credentials and secrets (values are never printed).")
_source_command("infra", ["infra"], "Audit Dockerfiles, Compose, Kubernetes, Terraform and environment files.")


def _live_command(name: str, modules: list[str], help_text: str) -> None:
    @scan_app.command(name, help=help_text)
    def _cmd(
        url: Annotated[str, typer.Argument(help="Target URL (must be a system you are authorized to test).")],
        output: Output = None, fmt: Format = "table", timeout: Timeout = None, threads: Threads = None,
        severity: SeverityOpt = None, fail_on: FailOn = "HIGH",
        allow_host: AllowHost = None, allow_private: AllowPrivate = False, allow_active: AllowActive = False,
        verbose: Verbose = False, quiet: Quiet = False,
    ) -> None:
        _flags(verbose, quiet)
        settings = _settings(timeout=timeout, threads=threads, severity=severity, allow_host=allow_host,
                             allow_private=allow_private, allow_active=allow_active)
        _run(name, modules, settings, url=_check_url(url), output=output, fmt=fmt, fail_on=fail_on)


_live_command("live", LIVE_MODULES, "Live web assessment: headers, cookies, CORS, TLS, server misconfiguration.")
_live_command("headers", ["headers"], "HTTP security headers.")
_live_command("cookies", ["cookies"], "Cookie security attributes.")
_live_command("cors", ["cors"], "CORS policy behaviour (sends requests with probe Origin headers).")
_live_command("tls", ["tls"], "TLS certificate and protocol analysis.")
_live_command("webserver", ["fingerprint", "webserver", "exposure"], "Externally observable web-server misconfiguration.")


@scan_app.command("server")
def scan_server(
    config: Annotated[Path | None, typer.Option("--config", help="NGINX/Apache configuration file or directory.")] = None,
    url: Annotated[str | None, typer.Option("--url", help="Also check externally observable behaviour of this URL.")] = None,
    local: Annotated[bool, typer.Option("--local", help="Read-only audit of this machine.")] = False,
    ssh: Annotated[str | None, typer.Option("--ssh", help="Read-only audit over SSH: user@host[:port].")] = None,
    i_am_authorized: Annotated[bool, typer.Option("--i-am-authorized", help="Confirm you are authorized to audit the host.")] = False,
    output: Output = None, fmt: Format = "table", timeout: Timeout = None, severity: SeverityOpt = None,
    fail_on: FailOn = "HIGH", allow_host: AllowHost = None, allow_private: AllowPrivate = False,
    verbose: Verbose = False, quiet: Quiet = False,
) -> None:
    """Web-server configuration audit (files), external behaviour (--url) and host audit (--local / --ssh)."""
    _flags(verbose, quiet)
    if not (config or url or local or ssh):
        _die("nothing to scan: give --config, --url, --local or --ssh", EXIT_USAGE)
    if local and ssh:
        _die("--local and --ssh are mutually exclusive", EXIT_USAGE)
    settings = _settings(timeout=timeout, severity=severity, allow_host=allow_host, allow_private=allow_private)
    modules: list[str] = []
    root = None
    if config:
        root = _check_path(config)
        modules.append("server-config")
    if url:
        _check_url(url)
        modules += ["fingerprint", "webserver", "exposure"]
    host = None
    if local and os.name == "nt":
        _die("--local audits a Linux host and cannot run on Windows; use --ssh user@host to audit a Linux server from here",
             EXIT_USAGE)
    if local or ssh:
        from vulnix.scanners.host.runner import LocalRunner, SshRunner

        if ssh:
            if not i_am_authorized:
                _die("SSH audits require --i-am-authorized (explicit confirmation that you may audit this host)", EXIT_SCOPE)
            try:
                host = SshRunner.from_target(ssh, timeout=settings.timeout)
            except VulnixError as exc:
                _die(str(exc), EXIT_SCOPE)
            if not state.quiet:
                err.print(f"[yellow]read-only audit of {ssh}; host key must already be in known_hosts.[/]")
        else:
            host = LocalRunner(timeout=settings.timeout)
        modules.append("host")
        if "exposure" not in modules:
            modules.append("exposure")
    _run("server", modules, settings, root=root, url=url, host=host, output=output, fmt=fmt, fail_on=fail_on)


# --------------------------------------------------------------------------------------------- report
@app.command("report")
def report_cmd(
    latest: Annotated[bool, typer.Option("--latest", help="Use the most recent scan.")] = False,
    run: Annotated[int | None, typer.Option("--run", help="Scan run id.")] = None,
    fmt: Format = "html", output: Output = None,
    list_runs: Annotated[bool, typer.Option("--list", help="List stored scan runs.")] = False,
    verbose: Verbose = False, quiet: Quiet = False,
) -> None:
    """Render a stored scan as HTML, JSON, Markdown or SARIF (default: the latest scan as HTML)."""
    _flags(verbose, quiet)
    if run is None and not list_runs:
        latest = True  # the natural default: `vulnix report` renders the most recent scan
    settings = _settings()
    repo = ScanRepository(_open_db(settings))
    if list_runs:
        table = Table("Run", "Command", "Target", "Status", "Started", "Findings")
        for r in repo.list_runs():
            table.add_row(str(r["id"]), r["command"], r["target"], r["status"], f"{r['started_at']:%Y-%m-%d %H:%M}", str(r["total"]))
        out.print(table)
        return
    run_id = run if run is not None else (repo.latest_run_id() if latest else None)
    if run_id is None:
        _die("no scan selected: use --latest or --run N" if not latest else "no scans stored yet", EXIT_USAGE)
    report = repo.load(run_id)
    if report is None:
        _die(f"scan run {run_id} not found", EXIT_USAGE)
    fmt = _norm_format(fmt)
    if fmt == "table":
        _print_summary(report)
        return
    from vulnix.reporting import render

    text = render(report, fmt)
    if output is None and fmt == "html":
        output = Path("vulnix-reports") / f"scan-{run_id}.html"
    if output is None:
        typer.echo(text)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")
    if not state.quiet:
        err.print(f"report written to [bold]{output}[/]")


# --------------------------------------------------------------------------------------------- project setup
STARTER_CONFIG = """\
# Vulnix project configuration. Picked up automatically when you run vulnix from this directory.
profile: standard            # quick | standard | deep | ci
min_severity: LOW            # INFO | LOW | MEDIUM | HIGH | CRITICAL
business_criticality: normal # low | normal | high
excludes: []                 # extra paths or globs to skip, e.g. ["docs/*", "*.min.js"]
disabled_rules: []           # rule ids to silence, e.g. ["INFRA-DOCKER-NO-HEALTHCHECK"]
secrets_allowlist: []        # regexes for values that are known not to be secrets
scope:
  allowed_hosts: []          # hosts you are authorized to scan live, e.g. ["staging.example.com"]
  allow_private: false       # set true to scan localhost / private addresses
"""


@app.command("init")
def init_cmd(
    path: Annotated[Path, typer.Argument(help="Project directory (default: current directory).")] = Path("."),
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing vulnix.yaml.")] = False,
) -> None:
    """Set up a project: write a starter vulnix.yaml and keep generated reports out of Git."""
    root = _check_path(path)
    if not root.is_dir():
        _die(f"not a directory: {root}", EXIT_USAGE)
    config = root / "vulnix.yaml"
    if config.exists() and not force:
        out.print(f"[yellow]kept[/] {config} (already exists; use --force to overwrite)")
    else:
        config.write_text(STARTER_CONFIG, encoding="utf-8")
        out.print(f"[green]wrote[/] {config}")
    ignore = root / ".gitignore"
    if (root / ".git").exists():
        current = ignore.read_text(encoding="utf-8") if ignore.exists() else ""
        if "vulnix-reports/" not in current.splitlines():
            ignore.write_text(current + ("" if current.endswith("\n") or not current else "\n") + "vulnix-reports/\n", encoding="utf-8")
            out.print(f"[green]added[/] vulnix-reports/ to {ignore}")
    out.print("\nNext:  vulnix scan all        [dim]# scan this project[/]")
    out.print("       vulnix report --latest [dim]# HTML report in vulnix-reports/[/]")


@app.command("doctor")
def doctor_cmd() -> None:
    """Check the installation: version, data directory, intelligence freshness, optional API keys."""
    import os
    import platform

    from vulnix.core.scanner import LOAD_ERRORS, all_scanners
    from vulnix.intelligence.store import IntelStore

    settings = _settings()
    out.print(f"vulnix {__version__}  ·  Python {platform.python_version()}  ·  {platform.platform()}")
    out.print(f"data directory   {settings.data_dir}")
    cfg = next((p for p in (Path("vulnix.yaml"), Path(".vulnix.yaml")) if p.is_file()), None)
    out.print(f"project config   {cfg.resolve() if cfg else '[dim]none in this directory (run `vulnix init`)[/]'}")
    from vulnix.cli.setup import get_mode, key_source

    out.print(f"mode             {get_mode()}  ·  Groq API key: {key_source(settings) or 'not set'}")
    scanners = all_scanners()
    out.print(f"scan modules     {len(scanners)} loaded" + (f", [red]{len(LOAD_ERRORS)} failed to load[/]" if LOAD_ERRORS else ""))
    for module, reason in LOAD_ERRORS.items():
        out.print(f"  [red]{module}[/]: {reason}")
    problems = bool(LOAD_ERRORS)
    for env, why in ((settings.intel.nvd_api_key_env, "NVD: 50 instead of 5 requests per 30 s"),
                     (settings.intel.github_token_env, "GitHub advisories: 5000 instead of 60 requests per hour")):
        state_text = "[green]set[/]" if os.environ.get(env) else "[dim]not set[/] (optional)"
        out.print(f"{env:<16} {state_text}  [dim]{why}[/]")
    store = IntelStore(_open_db(settings))
    never = [s["name"] for s in store.source_status() if s["last_success"] is None]
    failed = [s["name"] for s in store.source_status() if s["status"] == "failed"]
    if never:
        out.print(f"intelligence     [yellow]never synchronized:[/] {', '.join(never)}  → run `vulnix intel update`")
    if failed:
        problems = True
        out.print(f"intelligence     [red]failing:[/] {', '.join(failed)}  → see `vulnix intel status`")
    if not never and not failed:
        oldest = min(s["last_success"] for s in store.source_status())
        out.print(f"intelligence     [green]all 7 sources synchronized[/] (oldest: {oldest:%Y-%m-%d %H:%M} UTC)")
    if problems:
        raise typer.Exit(EXIT_SCAN_FAILED)


# --------------------------------------------------------------------------------------------- intel
from vulnix.cli import ai as _ai  # noqa: F401  (registers analyze / ask / status)
from vulnix.cli import intel as _intel  # noqa: F401  (registers the intel commands)
from vulnix.cli import setup as _setup  # noqa: F401  (registers mode / key)
from vulnix.cli import update as _update  # noqa: F401  (registers update)

if __name__ == "__main__":
    app()
