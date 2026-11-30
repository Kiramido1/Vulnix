from __future__ import annotations

import ast
import logging
import os
import shlex
from pathlib import Path

import pytest

from vulnix.core.errors import ScopeError
from vulnix.scanners.host import runner as runner_mod
from vulnix.scanners.host.runner import COMMANDS, CommandResult, LocalRunner, SshRunner, validate_read_path

HOST_PKG = Path(runner_mod.__file__).parent


# -- SshRunner.from_target ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("target", "user", "host", "port", "label"),
    [
        ("deploy@web1.example.com", "deploy", "web1.example.com", 22, "ssh://deploy@web1.example.com:22"),
        ("root@10.0.0.5:2222", "root", "10.0.0.5", 2222, "ssh://root@10.0.0.5:2222"),
        ("_svc-audit@HOST-1", "_svc-audit", "host-1", 22, "ssh://_svc-audit@host-1:22"),
        ("ops@[2001:db8::1]:22022", "ops", "2001:db8::1", 22022, "ssh://ops@[2001:db8::1]:22022"),
        ("ops@[::1]", "ops", "::1", 22, "ssh://ops@[::1]:22"),
        ("a@b:65535", "a", "b", 65535, "ssh://a@b:65535"),
    ],
)
def test_from_target_valid(target: str, user: str, host: str, port: int, label: str) -> None:
    r = SshRunner.from_target(target, timeout=7)
    assert (r.user, r.host, r.port, r.label, r.timeout) == (user, host, port, label, 7)


@pytest.mark.parametrize(
    "target",
    [
        "-oProxyCommand=evil", "-oProxyCommand=evil@host", "user@-oProxyCommand=evil", "user@host;rm -rf /",
        "user@-host", "user@host:0", "user@host:65536", "user@host:-1", "user@host:22a", "user@host:",
        "user@host:999999", "user @host", "user@ho st", "user@host`id`", "user@$(id)", "user@host$(id)",
        "$(id)@host", "Root@host", "user@", "@host", "host", "", "user@host@other", "user@host/path",
        "user@host:22:22", "user@[::1", "user@[not-an-ip]", "user@[::1]x", "user@999.1.1.1", "user@1.2.3",
        "user@host\n", "user@ho\tst", "user@host,other", "user@host.-bad.com", "us'er@host", 'user@"host"',
        "user@host -oProxyCommand=x", "user@2001:db8::1", "a" * 33 + "@host", "user@" + "a" * 64,
    ],
)
def test_from_target_rejects(target: str) -> None:
    with pytest.raises(ScopeError):
        SshRunner.from_target(target, timeout=5)


def test_ssh_argv_is_exact() -> None:
    r = SshRunner.from_target("deploy@web1.example.com:2222", timeout=9)
    assert r.ssh_argv(COMMANDS["uname"]) == [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "ConnectTimeout=9",
        "-o", "ForwardAgent=no",
        "-o", "ClearAllForwardings=yes",
        "-p", "2222",
        "--", "deploy@web1.example.com",
        "uname -srm",
    ]


def test_ssh_remote_command_quotes_fixed_argv_only() -> None:
    r = SshRunner.from_target("deploy@web1", timeout=5)
    assert r.ssh_argv(COMMANDS["dpkg_list"])[-1] == "dpkg-query -W '-f=${Package}\t${Version}\t${Status}\n'"
    assert r.ssh_argv(COMMANDS["docker_info"])[-1] == "docker info --format '{{json .}}'"
    for command_id, argv in COMMANDS.items():
        full = r.ssh_argv(argv)
        assert full[:16] == r.ssh_argv(["x"])[:16], command_id  # options never depend on the command
        assert shlex.split(full[-1]) == argv, command_id  # the remote shell sees exactly the allowlisted argv


class _Recorder:
    def __init__(self, result: CommandResult) -> None:
        self.result, self.calls = result, []

    async def __call__(self, argv: list[str], *, timeout: float, env: dict[str, str]) -> CommandResult:
        self.calls.append((argv, env))
        return self.result


async def test_ssh_run_uses_allowlist_and_reduced_env(monkeypatch: pytest.MonkeyPatch) -> None:
    rec = _Recorder(CommandResult(True, 0, "Linux 6.1.0 x86_64\n", "", None))
    monkeypatch.setattr(runner_mod, "_exec", rec)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "do-not-forward")
    r = SshRunner.from_target("deploy@web1", timeout=5)
    assert (await r.run("uname")).stdout == "Linux 6.1.0 x86_64\n"
    argv, env = rec.calls[0]
    assert argv[0] == "ssh" and argv[-2:] == ["deploy@web1", "uname -srm"]
    assert set(env) <= {"PATH", "LANG", "LC_ALL", "HOME", "SSH_AUTH_SOCK"} and env["LANG"] == "C"
    unknown = await r.run("uname; rm -rf /")
    assert unknown.ok is False and "unknown command id" in (unknown.error or "")
    assert len(rec.calls) == 1  # nothing was executed for the unknown id


async def test_ssh_host_key_failure_is_scope_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner_mod, "_exec", _Recorder(CommandResult(False, 255, "", "Host key verification failed.\r\n", "x")))
    with pytest.raises(ScopeError, match="known_hosts"):
        await SshRunner.from_target("deploy@web1", timeout=5).run("id")


async def test_ssh_connection_failure_is_a_result(monkeypatch: pytest.MonkeyPatch) -> None:
    stderr = "ssh: connect to host web1 port 22: Connection refused\r\n"
    monkeypatch.setattr(runner_mod, "_exec", _Recorder(CommandResult(False, 255, "", stderr, "x")))
    result = await SshRunner.from_target("deploy@web1", timeout=5).run("id")
    assert (result.ok, result.exit_code) == (False, 255)
    assert result.error == "ssh connection failed: ssh: connect to host web1 port 22: Connection refused"


async def test_ssh_read_file_validates_before_running(monkeypatch: pytest.MonkeyPatch) -> None:
    rec = _Recorder(CommandResult(True, 0, "Port 22\n", "", None))
    monkeypatch.setattr(runner_mod, "_exec", rec)
    r = SshRunner.from_target("deploy@web1", timeout=5)
    assert await r.read_file("/etc/ssh/sshd_config") == "Port 22\n"
    assert rec.calls[0][0][-1] == "cat -- /etc/ssh/sshd_config"
    with pytest.raises(ScopeError):
        await r.read_file("/etc/shadow")
    assert len(rec.calls) == 1


# -- read allowlist ----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path",
    ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/10-x.conf", "/etc/nginx/nginx.conf", "/etc/os-release",
     "/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/etc/docker/daemon.json", "/etc/login.defs"],
)
def test_read_path_allowed(path: str) -> None:
    assert validate_read_path(path) == path


@pytest.mark.parametrize(
    "path",
    ["/etc/shadow", "/etc/sudoers", "/etc/ssh/../shadow", "../etc/ssh/sshd_config", "/etc/ssh/../../root/.ssh/id_rsa",
     "/etc/passwd", "/root/.ssh/id_rsa", "/etc/ssh", "/etc/sshd_config", "/etc/ssh/ssh_host_rsa_key",
     "/etc/nginx/ssl/site.key", "/etc/nginx/cert.pem", "/etc/ssh/a b", "/etc/ssh/$(id)", "/etc/ssh/x;id",
     "/etc/ssh/`id`", "etc/ssh/sshd_config", "/etc/ssh//x", "/etc/os-release/../shadow", "", "/etc/ssh/x\n",
     "/etc/docker/key.json", "/etc/apache2/.htpasswd"],
)
def test_read_path_rejected(path: str) -> None:
    with pytest.raises(ScopeError):
        validate_read_path(path)


async def test_local_read_file_rejects_and_handles_missing() -> None:
    r = LocalRunner(timeout=5)
    with pytest.raises(ScopeError):
        await r.read_file("/etc/shadow")
    with pytest.raises(ScopeError):
        await r.read_file("/etc/ssh/../shadow")
    assert await r.read_file("/etc/nginx/definitely-not-here-vulnix.conf") is None


# -- LocalRunner (real, harmless commands) ---------------------------------------------------------------
@pytest.mark.skipif(os.name == "nt", reason="the local runner executes Linux commands")
async def test_local_runs_allowlisted_command_and_audits(caplog: pytest.LogCaptureFixture) -> None:
    r = LocalRunner(timeout=10)
    assert r.label == "local"
    with caplog.at_level(logging.INFO, logger="vulnix.audit"):
        result = await r.run("uname")
    assert result.ok and result.exit_code == 0 and result.error is None
    assert result.stdout.startswith("Linux ")
    assert any("host_command" in m and "'uname'" in m and "'local'" in m for m in caplog.messages)


async def test_local_unknown_command_id_runs_nothing() -> None:
    for bad in ("nope", "uname -a", "", "cat /etc/shadow"):
        result = await LocalRunner(timeout=5).run(bad)
        assert (result.ok, result.exit_code, result.stdout) == (False, None, "")
        assert "unknown command id" in (result.error or "")


async def test_local_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(COMMANDS, "uname", ["vulnix-no-such-binary-xyz"])
    result = await LocalRunner(timeout=5).run("uname")
    assert result == CommandResult(False, None, "", "", "not installed")


async def test_local_timeout_kills(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(COMMANDS, "uname", ["sleep", "5"])
    result = await LocalRunner(timeout=0.2).run("uname")
    assert (result.ok, result.exit_code) == (False, None)
    assert result.error == "timed out after 0.2s"


async def test_local_output_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(COMMANDS, "uname", ["head", "-c", "3000000", "/dev/zero"])
    result = await LocalRunner(timeout=20).run("uname")
    assert result.ok and len(result.stdout) == 2 * 1024 * 1024


async def test_local_nonzero_exit_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VULNIX_TEST_SECRET", "leak-me")
    monkeypatch.setitem(COMMANDS, "uname", ["env"])
    env_out = (await LocalRunner(timeout=10).run("uname")).stdout
    assert "VULNIX_TEST_SECRET" not in env_out and "LANG=C" in env_out
    monkeypatch.setitem(COMMANDS, "uname", ["cat", "/nonexistent-vulnix-file"])
    result = await LocalRunner(timeout=10).run("uname")
    assert (result.ok, result.exit_code) == (False, 1) and (result.error or "").startswith("exit code 1")


# -- static guarantees -----------------------------------------------------------------------------------
def test_no_shell_execution_anywhere_in_host_package() -> None:
    banned_calls = {"system", "popen", "Popen", "create_subprocess_shell", "getoutput", "getstatusoutput",
                    "check_output", "check_call", "call", "eval", "exec"}
    exec_calls = 0
    for path in HOST_PKG.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                names = [a.name for a in node.names] + [getattr(node, "module", "") or ""]
                assert "subprocess" not in names and "os.system" not in names, path
            if not isinstance(node, ast.Call):
                continue
            assert not any(kw.arg == "shell" for kw in node.keywords), f"shell= used in {path}"
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            assert name not in banned_calls, f"{name}() used in {path}"
            if name == "create_subprocess_exec":
                exec_calls += 1
                assert path.name == "runner.py"
    assert exec_calls == 1  # the single process-spawning call site


def test_allowlist_contains_only_read_only_programs() -> None:
    programs = {argv[0] for argv in COMMANDS.values()}
    assert programs == {"id", "cat", "uname", "dpkg-query", "rpm", "apt", "systemctl", "ss", "sshd", "grep", "ufw",
                        "nft", "iptables", "docker", "sysctl", "nginx", "apache2", "httpd", "stat"}
    flat = [part for argv in COMMANDS.values() for part in argv]
    assert "sudo" not in flat and "/etc/shadow" not in COMMANDS["os_release"]
    assert COMMANDS["apt_upgradable"] == ["apt", "list", "--upgradable"]
    assert COMMANDS["systemctl_units"][:2] == ["systemctl", "list-units"]
    assert COMMANDS["ufw_status"] == ["ufw", "status", "verbose"]
    assert COMMANDS["nft_ruleset"] == ["nft", "list", "ruleset"]
    assert COMMANDS["iptables_rules"] == ["iptables", "-S"]
    assert COMMANDS["docker_ps"][:2] == ["docker", "ps"] and COMMANDS["docker_info"][:2] == ["docker", "info"]
    assert COMMANDS["sshd_effective"] == ["sshd", "-T"]
    for argv in COMMANDS.values():  # cat/grep only touch fixed, non-secret paths
        if argv[0] in ("cat", "grep"):
            assert argv[-1] in ("/etc/os-release", "/etc/apt/apt.conf.d/20auto-upgrades", "/etc/ssh/sshd_config.d")


# -- required literal cases (kept explicit so a regression is obvious) --------------------------------------
def test_from_target_accepts_the_documented_forms() -> None:
    assert SshRunner.from_target("user@host").label == "ssh://user@host:22"
    assert SshRunner.from_target("user@host:2222").port == 2222
    r = SshRunner.from_target("audit@192.0.2.10")
    assert (r.user, r.host, r.port) == ("audit", "192.0.2.10", 22)


@pytest.mark.parametrize(
    "target",
    ["-oProxyCommand=evil@host", "user@-host", "user@host;rm -rf /", "user name@host", "user@host name",
     "user@`id`", "`id`@host", "user@$(id)", "user@host:0", "user@host:70000", "user@host:22;id", "user@host|id",
     "user@host&id", "user@host>x", "user@host\\x", "user@host%0a", "user@host#x", "user@host?x", "user@*",
     "us/er@host", "user@host:２２", "user@hoſt"],
)
def test_from_target_rejects_injection_attempts(target: str) -> None:
    with pytest.raises(ScopeError):
        SshRunner.from_target(target)


def test_ssh_destination_can_never_be_parsed_as_an_option() -> None:
    r = SshRunner.from_target("deploy@web1.example.com")
    for argv in COMMANDS.values():
        full = r.ssh_argv(argv)
        sep = full.index("--")
        assert full[sep + 1] == "deploy@web1.example.com" and len(full) == sep + 3
        assert not full[sep + 1].startswith("-")
        assert {"BatchMode=yes", "StrictHostKeyChecking=yes", "PasswordAuthentication=no"} <= set(full[:sep])
        assert not any("StrictHostKeyChecking=no" in a or "accept-new" in a for a in full)


def test_shell_keyword_and_os_process_helpers_are_absent() -> None:
    for path in HOST_PKG.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell":
                        assert isinstance(kw.value, ast.Constant) and kw.value.value is False, path
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
                assert node.attr not in {"system", "popen", "execv", "execve", "execl", "spawnv", "spawnl"}, path
