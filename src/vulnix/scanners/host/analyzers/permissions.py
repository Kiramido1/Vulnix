"""Permissions of a fixed list of sensitive files, from ``stat -c '%a %U %G %n'`` output.

Detects: HOST-PERM-SHADOW, HOST-PERM-PASSWD-WRITABLE, HOST-PERM-SSH-HOST-KEY, HOST-PERM-SSHD-CONFIG,
HOST-PERM-CRON, HOST-PERM-WEB-CONFIG. Limits: only mode bits and owner of the listed paths are checked;
ACLs, parent directories and files below the listed directories are not.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from vulnix.models import Severity
from vulnix.scanners.host.analyzers.base import Analysis, host_finding

_STAT_RE = re.compile(r"^([0-7]{3,4}) (\S+) (\S+) (/.*)$")
_REF = "https://man7.org/linux/man-pages/man1/chmod.1.html"


@dataclass(frozen=True)
class StatEntry:
    mode: int
    user: str
    group: str
    path: str
    line: str


def parse_stat(text: str) -> list[StatEntry]:
    out = []
    for line in text.splitlines():
        if m := _STAT_RE.match(line.strip()):
            out.append(StatEntry(int(m.group(1), 8) & 0o777, m.group(2), m.group(3), m.group(4), line.strip()))
    return out


def _paths(*paths: str) -> Callable[[str], bool]:
    return lambda p: p in paths


# (rule, title, severity, path predicate, "is bad" predicate, impact, remediation)
_RULES: list[tuple[str, str, Severity, Callable[[str], bool], Callable[[StatEntry], bool], str, str]] = [
    ("HOST-PERM-SHADOW", "Password hash file is more permissive than 640", Severity.HIGH,
     _paths("/etc/shadow", "/etc/gshadow"), lambda e: bool(e.mode & ~0o640) or e.user != "root",
     "Users who can read the file can crack password hashes offline; users who can write it can take over accounts.",
     "chown root:shadow and chmod 640 (or stricter) the file."),
    ("HOST-PERM-PASSWD-WRITABLE", "Account database is writable by non-root users", Severity.CRITICAL,
     _paths("/etc/passwd", "/etc/group"), lambda e: bool(e.mode & 0o022) or e.user != "root",
     "Anyone who can write the file can add a UID 0 account or change group membership.",
     "chown root:root and chmod 644 the file."),
    ("HOST-PERM-SSH-HOST-KEY", "SSH host private key is readable by group or others", Severity.HIGH,
     lambda p: re.fullmatch(r"/etc/ssh/ssh_host_\w+_key", p) is not None,
     lambda e: bool(e.mode & 0o077) or e.user != "root",
     "A user who can read the host key can impersonate this server to SSH clients.",
     "chown root:root and chmod 600 the key, then consider regenerating it."),
    ("HOST-PERM-SSHD-CONFIG", "sshd_config is writable by group or others", Severity.HIGH,
     _paths("/etc/ssh/sshd_config"), lambda e: bool(e.mode & 0o022) or e.user != "root",
     "A non-root user can change the SSH server configuration, for example to allow root login.",
     "chown root:root and chmod 600 (or 644) /etc/ssh/sshd_config."),
    ("HOST-PERM-CRON", "System cron location is world-writable", Severity.HIGH,
     lambda p: p == "/etc/crontab" or p.startswith("/etc/cron."), lambda e: bool(e.mode & 0o002),
     "Any local user can schedule commands that run as root.",
     "Remove the world-writable bit (chmod o-w) and review the existing jobs."),
    ("HOST-PERM-WEB-CONFIG", "Web server configuration is world-writable", Severity.HIGH,
     lambda p: p.startswith(("/etc/nginx", "/etc/apache2", "/etc/httpd")), lambda e: bool(e.mode & 0o002),
     "Any local user can change the web server configuration, which is loaded by a root-started process.",
     "Remove the world-writable bit (chmod o-w) and review the configuration for changes."),
]


def analyze_permissions(target: str, stat_output: str | None, *, command: str = "stat_sensitive") -> Analysis:
    result = Analysis()
    entries = parse_stat(stat_output or "")
    for rule, title, severity, applies, bad, impact, remediation in _RULES:
        hits = [e for e in entries if applies(e.path) and bad(e)]
        if not hits:
            continue
        listing = ", ".join(f"{e.path} (mode {e.mode:o}, owner {e.user}:{e.group})" for e in hits)
        result.findings.append(host_finding(
            rule, title, severity, target, command=command, lines=[e.line for e in hits], cwe="CWE-732",
            refs=[_REF], data={"paths": [e.path for e in hits]},
            description=f"stat reports: {listing}.", impact=impact, remediation=remediation,
        ))
    return result
