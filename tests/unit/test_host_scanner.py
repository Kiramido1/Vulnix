"""Scanner-level tests of the host audit with a fake command runner."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnix.core.config import Settings
from vulnix.core.errors import ScannerError, ScopeError
from vulnix.core.scanner import ScanContext, ScanKind, all_scanners, get_scanner
from vulnix.models import Category, FindingStatus, Severity
from vulnix.scanners.host.collectors import COMMAND_IDS, FILES, collect
from vulnix.scanners.host.runner import COMMANDS, CommandResult, validate_read_path

FIX = Path(__file__).parent.parent / "fixtures" / "host"
NOT_INSTALLED = CommandResult(False, None, "", "", "not installed")
NEEDS_ROOT = CommandResult(False, 1, "", "ERROR: You need to be root to run this script\n", "needs root privileges")


class FakeRunner:
    """command id -> CommandResult or stdout text; anything not listed is 'not installed'."""

    def __init__(self, commands: dict[str, CommandResult | str | Exception], files: dict[str, str] | None = None,
                 label: str = "ssh://audit@web1:22") -> None:
        self.commands, self.files, self.label = commands, files or {}, label
        self.ran: list[str] = []
        self.read: list[str] = []

    async def run(self, command_id: str) -> CommandResult:
        self.ran.append(command_id)
        assert command_id in COMMANDS, f"scanner asked for a command outside the allowlist: {command_id}"
        value = self.commands.get(command_id, NOT_INSTALLED)
        if isinstance(value, Exception):
            raise value
        return CommandResult(True, 0, value, "", None) if isinstance(value, str) else value

    async def read_file(self, path: str) -> str | None:
        self.read.append(path)
        validate_read_path(path)
        return self.files.get(path)


def fixture_runner(kind: str, **override: CommandResult | str | Exception) -> FakeRunner:
    d = FIX / kind
    commands: dict[str, CommandResult | str | Exception] = {
        p.stem: p.read_text(encoding="utf-8") for p in d.glob("*.txt") if ".stderr" not in p.name
    }
    if (d / "nginx_version.stderr.txt").exists():
        commands["nginx_version"] = CommandResult(True, 0, "", (d / "nginx_version.stderr.txt").read_text(), None)
    commands.update(override)
    files = {"/etc/docker/daemon.json": (d / "daemon.json").read_text(), "/etc/ssh/sshd_config": (d / "sshd_config").read_text()}
    if (d / "nginx.conf").exists():
        files["/etc/nginx/nginx.conf"] = (d / "nginx.conf").read_text()
    return FakeRunner(commands, files)


def ctx_for(settings: Settings, runner: object) -> ScanContext:
    return ScanContext(settings=settings, host=runner)


def test_scanner_is_registered_as_host_kind() -> None:
    cls = all_scanners()["host"]
    assert cls.kind is ScanKind.HOST and cls.name == "host"
    scanner = get_scanner("host")
    assert not scanner.applicable(ScanContext(settings=Settings()))


async def test_insecure_host_findings_from_several_analyzers(settings: Settings) -> None:
    runner = fixture_runner("insecure")
    ctx = ctx_for(settings, runner)
    findings = await get_scanner("host").run(ctx)
    rules = {f.rule_id for f in findings}
    assert {
        "HOST-OS-EOL", "HOST-PENDING-SECURITY-UPDATES", "HOST-NO-UNATTENDED-UPGRADES", "HOST-SSH-ROOT-LOGIN",
        "HOST-SSH-PASSWORD-AUTH", "HOST-SSH-EMPTY-PASSWORDS", "HOST-SSH-WEAK-CIPHERS", "HOST-FIREWALL-INACTIVE",
        "HOST-SERVICE-EXPOSED", "HOST-INSECURE-SERVICE", "HOST-PERM-SHADOW", "HOST-PERM-PASSWD-WRITABLE",
        "HOST-DOCKER-TCP-SOCKET", "HOST-DOCKER-SOCKET-PERMS", "HOST-DOCKER-INSECURE-REGISTRY",
    } <= rules
    assert len(findings) == len({f.fingerprint for f in findings})  # nothing collapses in orchestrator dedupe
    for f in findings:
        assert f.target == runner.label == "ssh://audit@web1:22"
        assert f.rule_id.startswith("HOST-") and f.category is Category.HOST
        assert f.evidence and f.evidence[0].data["command"]
    sev = {f.rule_id: (f.severity, f.status) for f in findings}
    assert sev["HOST-SSH-EMPTY-PASSWORDS"] == (Severity.CRITICAL, FindingStatus.CONFIRMED)
    assert sev["HOST-DOCKER-TCP-SOCKET"] == (Severity.CRITICAL, FindingStatus.CONFIRMED)
    assert sev["HOST-FIREWALL-INACTIVE"] == (Severity.MEDIUM, FindingStatus.POTENTIAL)
    # sshd -T answered, so the file fallback was not needed
    assert "sshd_dropins" not in runner.ran and "/etc/ssh/sshd_config" not in runner.read
    techs = {t.name: t.version for t in ctx.inventory.technologies}
    assert techs == {"Linux kernel": "4.15.0-213-generic", "Ubuntu 18.04.6 LTS": "18.04", "Docker": "20.10.21",
                     "NGINX": "1.14.0"}
    notes = ctx.inventory.notes
    assert all(n.startswith("host ssh://audit@web1:22: ") for n in notes)
    assert not any("without root" in n for n in notes)  # the fixture ran as uid 0
    assert not any("rpm" in n and "could not be checked" in n for n in notes)  # dpkg answered


async def test_hardened_host_has_no_findings(settings: Settings) -> None:
    runner = fixture_runner("hardened")
    ctx = ctx_for(settings, runner)
    findings = await get_scanner("host").run(ctx)
    assert findings == []
    assert not any("could not be checked" in n for n in ctx.inventory.notes)


async def test_only_allowlisted_commands_and_files_are_requested(settings: Settings) -> None:
    runner = fixture_runner("hardened", sshd_effective=NEEDS_ROOT)
    await get_scanner("host").run(ctx_for(settings, runner))
    assert runner.ran[0] == "id"
    assert set(runner.ran) == {"id", *COMMAND_IDS, "sshd_dropins"} and set(runner.ran) <= set(COMMANDS)
    assert set(runner.read) == {*FILES, "/etc/ssh/sshd_config"}
    assert len(runner.ran) == len(set(runner.ran)) and len(runner.read) == len(set(runner.read))


async def test_failing_commands_become_notes_not_findings_or_exceptions(settings: Settings) -> None:
    runner = fixture_runner(
        "hardened",
        id="uid=1000(audit) gid=1000(audit) groups=1000(audit)\n",
        ufw_status=NEEDS_ROOT,
        nft_ruleset=CommandResult(False, 1, "", "Operation not permitted (you must be root)\n", "needs root privileges"),
        iptables_rules=CommandResult(False, 4, "", "Permission denied (you must be root)\n", "needs root privileges"),
        listening=RuntimeError("boom"),  # a runner that blows up must not abort the audit
        apt_upgradable=CommandResult(False, None, "", "", "timed out after 15s"),
        docker_info=CommandResult(False, 1, "", "permission denied while trying to connect\n", "needs root privileges"),
        sshd_effective=CommandResult(False, 1, "", "sshd: no hostkeys available -- exiting.\n",
                                     "exit code 1: sshd: no hostkeys available -- exiting."),
        rpm_list=CommandResult(False, 1, "", "error: Operation not permitted\n", "needs root privileges"),
    )
    ctx = ctx_for(settings, runner)
    findings = await get_scanner("host").run(ctx)
    assert findings == []  # hardened sshd_config + drop-ins were used instead of sshd -T; no firewall finding
    notes = "\n".join(ctx.inventory.notes)
    for expected in (
        "The audit ran without root privileges",
        "ufw firewall status could not be checked: needs root privileges",
        "nftables ruleset could not be checked: needs root privileges",
        "iptables rules could not be checked: needs root privileges",
        "Listening sockets could not be checked: RuntimeError",
        "Pending package updates could not be checked: timed out after 15s",
        "Docker daemon could not be checked: needs root privileges",
        "Firewall state could not be determined",
        "Effective SSH configuration (sshd -T) could not be read: exit code 1",
    ):
        assert expected in notes, expected
    assert "rpm" not in notes  # dpkg answered, so the rpm failure is not worth a note
    assert "sshd_dropins" in runner.ran and "/etc/ssh/sshd_config" in runner.read


async def test_minimal_host_without_optional_tools(settings: Settings) -> None:
    runner = FakeRunner({"id": "uid=0(root) gid=0(root)\n", "uname": "Linux 6.6.1 x86_64\n",
                         "os_release": 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.19.1\n',
                         "listening": "", "systemctl_units": NOT_INSTALLED, "stat_sensitive": NOT_INSTALLED}, label="local")
    ctx = ctx_for(settings, runner)
    assert await get_scanner("host").run(ctx) == []
    notes = [n.removeprefix("host local: ") for n in ctx.inventory.notes]
    assert "Running services could not be checked: not installed" in notes
    assert "Sensitive file permissions could not be checked: not installed" in notes
    assert any(n.startswith("OpenSSH server not found") for n in notes)
    assert any(n.startswith("Firewall state could not be determined") for n in notes)
    assert not any(("ufw" in n or "Docker" in n or "dpkg" in n) and "could not be checked" in n for n in notes)


async def test_sshd_file_fallback_reports_from_the_file(settings: Settings) -> None:
    runner = fixture_runner("insecure", sshd_effective=NEEDS_ROOT)
    findings = await get_scanner("host").run(ctx_for(settings, runner))
    root = next(f for f in findings if f.rule_id == "HOST-SSH-ROOT-LOGIN")
    assert root.evidence[0].data["command"] == "read_file /etc/ssh/sshd_config"
    assert "PermitRootLogin yes" in (root.evidence[0].snippet or "")
    assert "HOST-SSH-PROTOCOL-1" in {f.rule_id for f in findings}


async def test_partial_stat_output_is_still_analyzed(settings: Settings) -> None:
    stat = CommandResult(False, 1, "644 root root /etc/shadow\n", "stat: cannot statx '/etc/httpd': No such file\n", "exit code 1")
    runner = fixture_runner("hardened", stat_sensitive=stat)
    ctx = ctx_for(settings, runner)
    findings = await get_scanner("host").run(ctx)
    assert [f.rule_id for f in findings] == ["HOST-PERM-SHADOW"]
    assert not any("Sensitive file permissions could not be checked" in n for n in ctx.inventory.notes)


async def test_unreachable_ssh_host_is_a_scanner_error_and_stops_early(settings: Settings) -> None:
    runner = FakeRunner({"id": CommandResult(False, 255, "", "", "ssh connection failed: Connection refused")})
    with pytest.raises(ScannerError, match="Connection refused"):
        await get_scanner("host").run(ctx_for(settings, runner))
    assert runner.ran == ["id"] and runner.read == []


async def test_untrusted_host_key_propagates_as_scope_error(settings: Settings) -> None:
    runner = FakeRunner({"id": ScopeError("SSH host key of web1 is not trusted")})
    with pytest.raises(ScopeError):
        await collect(runner)
    assert runner.ran == ["id"]


async def test_missing_or_invalid_runner_is_a_scanner_error(settings: Settings) -> None:
    with pytest.raises(ScannerError):
        await get_scanner("host").run(ScanContext(settings=settings, host=object()))
