"""Read-only command runners for the host audit (local and over the system OpenSSH client).

Safety model: commands are never free-form. A caller passes a command *id*; the argv comes from the fixed
``COMMANDS`` allowlist below, which contains only read-only programs with fixed arguments. Files are read
only from a fixed path allowlist (``/etc/shadow`` and ``/etc/sudoers`` are never read). No operator- or
target-supplied text is ever placed in an argv, nothing is run through a shell locally, nothing uses sudo,
and nothing modifies the host. SSH is used purely as a transport: the host key must already be trusted
(a new key is never accepted) and passwords are never handled.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import shlex
from dataclasses import dataclass
from typing import Protocol

from vulnix.core.errors import ScopeError
from vulnix.utils.logging import audit
from vulnix.utils.redact import redact_text

MAX_OUTPUT_BYTES = 2 * 1024 * 1024
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

SYSCTL_KEYS = [
    "kernel.randomize_va_space", "net.ipv4.ip_forward", "net.ipv4.conf.all.accept_redirects",
    "net.ipv4.conf.all.accept_source_route", "net.ipv4.conf.all.rp_filter", "net.ipv4.tcp_syncookies",
]
STAT_SENSITIVE_PATHS = [
    "/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/group", "/etc/ssh/sshd_config",
    "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_ed25519_key",
    "/etc/ssh/ssh_host_dsa_key", "/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
    "/etc/cron.weekly", "/etc/cron.monthly", "/etc/nginx", "/etc/nginx/nginx.conf", "/etc/apache2",
    "/etc/apache2/apache2.conf", "/etc/httpd", "/etc/httpd/conf/httpd.conf",
]
_STAT = ["stat", "-c", "%a %U %G %n"]

# id -> fixed argv. Read-only programs only; never extended at runtime.
COMMANDS: dict[str, list[str]] = {
    "id": ["id"],
    "os_release": ["cat", "/etc/os-release"],
    "uname": ["uname", "-srm"],
    "dpkg_list": ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Status}\n"],
    "rpm_list": ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"],
    "apt_upgradable": ["apt", "list", "--upgradable"],
    "unattended": ["cat", "/etc/apt/apt.conf.d/20auto-upgrades"],
    "systemctl_units": [
        "systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--plain", "--no-legend",
    ],
    "listening": ["ss", "-tulnH"],
    "sshd_effective": ["sshd", "-T"],
    # every line of every drop-in, prefixed "path:" so the analyzer can order files like sshd does
    "sshd_dropins": ["grep", "-rHs", "--include=*.conf", "", "/etc/ssh/sshd_config.d"],
    "ufw_status": ["ufw", "status", "verbose"],
    "nft_ruleset": ["nft", "list", "ruleset"],
    "iptables_rules": ["iptables", "-S"],
    "docker_info": ["docker", "info", "--format", "{{json .}}"],
    "docker_ps": ["docker", "ps", "--format", "{{json .}}"],
    "sysctl_selected": ["sysctl", "-n", *SYSCTL_KEYS],
    "nginx_version": ["nginx", "-v"],
    "apache_version": ["apache2", "-v"],
    "httpd_version": ["httpd", "-v"],
    "stat_sensitive": [*_STAT, *STAT_SENSITIVE_PATHS],
    "stat_docker_sock": [*_STAT, "/var/run/docker.sock"],
}

READ_PREFIXES = ("/etc/ssh/", "/etc/nginx/", "/etc/apache2/", "/etc/httpd/")
READ_FILES = frozenset({"/etc/os-release", "/etc/docker/daemon.json", "/etc/login.defs"})
_NEVER_READ_NAMES = re.compile(r"(?:^|/)(?:ssh_host_[a-z0-9]+_key|[^/]*\.key|[^/]*\.pem|\.htpasswd)$")
_PATH_CHARS = re.compile(r"/[A-Za-z0-9._/+-]{1,255}")
_PRIVILEGE_RE = re.compile(
    r"permission denied|must be root|need to be root|requires? root|operation not permitted|"
    r"are you root|superuser|not permitted",
    re.IGNORECASE,
)
_USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
_HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


@dataclass(frozen=True)
class CommandResult:
    ok: bool
    exit_code: int | None
    stdout: str
    stderr: str
    error: str | None = None


class CommandRunner(Protocol):
    label: str

    async def run(self, command_id: str) -> CommandResult: ...

    async def read_file(self, path: str) -> str | None: ...


def command_argv(command_id: str) -> list[str] | None:
    argv = COMMANDS.get(command_id)
    return list(argv) if argv else None


def validate_read_path(path: str) -> str:
    """Return ``path`` if it is inside the read allowlist, else raise ScopeError."""
    if (
        not isinstance(path, str)
        or not _PATH_CHARS.fullmatch(path)
        or ".." in path.split("/")
        or "//" in path
        or not (path in READ_FILES or path.startswith(READ_PREFIXES))
        or _NEVER_READ_NAMES.search(path)
    ):
        raise ScopeError("host audit refused to read a path outside its fixed read allowlist")
    return path


def _first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return redact_text(line.strip())[:200]
    return ""


def _classify(exit_code: int | None, stdout: str, stderr: str) -> CommandResult:
    error: str | None = None
    if exit_code != 0:
        if exit_code == 127:
            error = "not installed"
        elif _PRIVILEGE_RE.search(stderr):
            error = "needs root privileges"
        else:
            error = f"exit code {exit_code}" + (f": {_first_line(stderr)}" if stderr.strip() else "")
    return CommandResult(ok=exit_code == 0, exit_code=exit_code, stdout=stdout, stderr=stderr, error=error)


async def _read_capped(stream: asyncio.StreamReader | None, cap: int) -> bytes:
    """Keep the first ``cap`` bytes and drain (discard) the rest so the child never blocks on a full pipe."""
    if stream is None:
        return b""
    kept = bytearray()
    while chunk := await stream.read(65536):
        if len(kept) < cap:
            kept += chunk[: cap - len(kept)]
    return bytes(kept)


async def _exec(argv: list[str], *, timeout: float, env: dict[str, str]) -> CommandResult:
    """Run one fixed argv without a shell, with stdin closed, a reduced environment, a cap and a timeout."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, env=env,
        )
    except FileNotFoundError:
        return CommandResult(False, None, "", "", "not installed")
    except PermissionError:
        return CommandResult(False, None, "", "", "permission denied")
    except OSError as exc:
        return CommandResult(False, None, "", "", f"could not start: {exc.strerror or type(exc).__name__}")
    cap = MAX_OUTPUT_BYTES
    try:
        out, err, _ = await asyncio.wait_for(
            asyncio.gather(_read_capped(proc.stdout, cap), _read_capped(proc.stderr, cap), proc.wait()), timeout
        )
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return CommandResult(False, None, "", "", f"timed out after {timeout:g}s")
    return _classify(proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))


def _read_local(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(MAX_OUTPUT_BYTES)


def _unknown(command_id: str) -> CommandResult:
    return CommandResult(False, None, "", "", f"unknown command id {command_id!r}")


class LocalRunner:
    """Runs allowlisted commands on this machine as the current user (never sudo)."""

    label = "local"

    def __init__(self, timeout: float = 15.0) -> None:
        self.timeout = timeout
        self._env = {"PATH": SAFE_PATH, "LANG": "C", "LC_ALL": "C"}

    async def run(self, command_id: str) -> CommandResult:
        argv = command_argv(command_id)
        if argv is None:
            return _unknown(command_id)
        audit("host_command", runner=self.label, command=command_id)
        return await _exec(argv, timeout=self.timeout, env=self._env)

    async def read_file(self, path: str) -> str | None:
        validate_read_path(path)
        audit("host_read_file", runner=self.label, path=path)
        try:
            raw = await asyncio.to_thread(_read_local, path)
        except OSError:
            return None
        return raw.decode("utf-8", "replace")


class SshRunner:
    """Runs the same allowlisted commands on a remote host through the system ``ssh`` client."""

    def __init__(self, user: str, host: str, port: int, timeout: float = 15.0) -> None:
        self.user, self.host, self.port, self.timeout = user, host, port, timeout
        shown = f"[{host}]" if ":" in host else host
        self.label = f"ssh://{user}@{shown}:{port}"
        self._env = {"PATH": SAFE_PATH, "LANG": "C", "LC_ALL": "C"}
        for key in ("HOME", "SSH_AUTH_SOCK"):  # key-based auth only: lets ssh find known_hosts and the agent
            if os.environ.get(key):
                self._env[key] = os.environ[key]

    @classmethod
    def from_target(cls, target: str, timeout: float = 15.0) -> SshRunner:
        """Parse ``user@host[:port]`` (IPv6 as ``user@[addr][:port]``) with strict validation."""
        bad = ScopeError("invalid SSH target: expected user@host[:port] with a plain user name, "
                         "a hostname or IP address, and a port between 1 and 65535")
        if not isinstance(target, str) or target.count("@") != 1:
            raise bad
        user, rest = target.split("@")
        if not _USER_RE.fullmatch(user):
            raise bad
        port_text = "22"
        if rest.startswith("["):
            host, sep, tail = rest[1:].partition("]")
            if not sep or (tail and not tail.startswith(":")):
                raise bad
            if tail:
                port_text = tail[1:]
            try:
                host = str(ipaddress.IPv6Address(host))
            except ValueError:
                raise bad from None
        else:
            host, sep, tail = rest.partition(":")
            if sep:
                port_text = tail
            host = host.lower()
            labels = host.split(".")
            if len(host) > 253 or not all(_HOST_LABEL_RE.fullmatch(label) for label in labels):
                raise bad
            if labels[-1].isdigit():  # looks numeric: must then be a real IPv4 literal
                try:
                    host = str(ipaddress.IPv4Address(host))
                except ValueError:
                    raise bad from None
        if not re.fullmatch(r"[0-9]{1,5}", port_text) or not 1 <= int(port_text) <= 65535:
            raise bad
        return cls(user, host, int(port_text), timeout)

    def ssh_argv(self, remote_argv: list[str]) -> list[str]:
        """Full ssh argv. The remote command is the fixed argv joined with shlex.quote, nothing else."""
        return [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "PasswordAuthentication=no",
            "-o", f"ConnectTimeout={max(1, int(self.timeout))}",
            "-o", "ForwardAgent=no",
            "-o", "ClearAllForwardings=yes",
            "-p", str(self.port),
            "--", f"{self.user}@{self.host}",
            " ".join(shlex.quote(part) for part in remote_argv),
        ]

    async def _remote(self, remote_argv: list[str]) -> CommandResult:
        result = await _exec(self.ssh_argv(remote_argv), timeout=self.timeout * 2 + 5, env=self._env)
        if result.exit_code == 255:  # the ssh client itself failed
            if "host key verification failed" in result.stderr.lower():
                raise ScopeError(
                    f"SSH host key of {self.host} is not trusted. Vulnix never accepts a new or changed host "
                    "key: verify the key fingerprint out of band and add it to known_hosts yourself "
                    "(for example by connecting once with ssh), then run the audit again."
                )
            reason = _first_line(result.stderr) or "no detail"
            return CommandResult(False, 255, "", result.stderr, f"ssh connection failed: {reason}")
        return result

    async def run(self, command_id: str) -> CommandResult:
        argv = command_argv(command_id)
        if argv is None:
            return _unknown(command_id)
        audit("host_command", runner=self.label, command=command_id)
        return await self._remote(argv)

    async def read_file(self, path: str) -> str | None:
        validate_read_path(path)
        audit("host_read_file", runner=self.label, path=path)
        result = await self._remote(["cat", "--", path])
        return result.stdout if result.ok else None
