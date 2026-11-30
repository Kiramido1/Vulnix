"""What the host audit collects: allowlisted command ids and allowlisted files, gathered concurrently.

Collection never raises for a failing command (the result carries the reason); only ScopeError from the
runner (untrusted SSH host key, path outside the allowlist) propagates.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from vulnix.core.errors import ScopeError
from vulnix.scanners.host.analyzers.osinfo import WEB_CONFIG_FILES
from vulnix.scanners.host.runner import CommandResult, CommandRunner

COMMAND_IDS = [
    "os_release", "uname", "dpkg_list", "rpm_list", "apt_upgradable", "unattended", "systemctl_units",
    "listening", "sshd_effective", "ufw_status", "nft_ruleset", "iptables_rules", "docker_info", "docker_ps",
    "nginx_version", "apache_version", "httpd_version", "stat_sensitive", "stat_docker_sock",
]
FILES = ["/etc/docker/daemon.json", *WEB_CONFIG_FILES]
SSHD_CONFIG = "/etc/ssh/sshd_config"
_MISSING = CommandResult(False, None, "", "", "not collected")


@dataclass
class HostData:
    results: dict[str, CommandResult] = field(default_factory=dict)
    files: dict[str, str | None] = field(default_factory=dict)

    def result(self, command_id: str) -> CommandResult:
        return self.results.get(command_id, _MISSING)

    def out(self, command_id: str) -> str | None:
        """stdout of a command that succeeded, else None."""
        r = self.result(command_id)
        return r.stdout if r.ok else None

    def partial(self, command_id: str) -> str | None:
        """stdout even on a non-zero exit (stat/grep report per-file errors but still print the rest)."""
        r = self.result(command_id)
        return r.stdout if r.stdout.strip() else None

    def combined(self, command_id: str) -> str:
        r = self.result(command_id)
        return f"{r.stdout}\n{r.stderr}"


async def collect(runner: CommandRunner, concurrency: int = 4) -> HostData:
    data = HostData()
    gate = asyncio.Semaphore(max(1, concurrency))

    async def run(command_id: str) -> None:
        async with gate:
            try:
                data.results[command_id] = await runner.run(command_id)
            except ScopeError:
                raise
            except Exception as exc:  # noqa: BLE001 - a broken runner must not abort the audit
                data.results[command_id] = CommandResult(False, None, "", "", type(exc).__name__)

    async def read(path: str) -> None:
        async with gate:
            try:
                data.files[path] = await runner.read_file(path)
            except ScopeError:
                raise
            except Exception:  # noqa: BLE001 - same isolation for file reads
                data.files[path] = None

    await run("id")  # first, alone: fails fast on an unreachable or untrusted SSH host
    if data.result("id").exit_code == 255:
        return data
    await asyncio.gather(*(run(c) for c in COMMAND_IDS), *(read(p) for p in FILES))
    if not data.result("sshd_effective").ok:  # sshd -T usually needs root: fall back to the files
        await asyncio.gather(read(SSHD_CONFIG), run("sshd_dropins"))
    return data
