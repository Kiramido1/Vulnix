"""OpenSSH server configuration audit from ``sshd -T`` output or the sshd_config file text.

Detects root/password/empty-password login, protocol 1, weak ciphers/MACs/key exchanges, X11/agent/TCP
forwarding, host-based authentication, user environment, high MaxAuthTries and a missing idle timeout.

File parsing follows sshd semantics: the first occurrence of a keyword wins; ``Include`` of the
sshd_config.d drop-ins is spliced in at the Include line (files in lexical order). Limits: ``Match`` blocks
are handled conservatively (an insecure value inside one is reported at lower confidence with its
condition, a hardening override inside one is ignored); other Include targets are not followed; when a
keyword is absent the current OpenSSH default is assumed, which may differ on very old or patched builds.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from vulnix.models import Confidence, Severity
from vulnix.scanners.host.analyzers.base import Analysis, host_finding

_MAN = "https://man.openbsd.org/sshd_config"
_LINE_RE = re.compile(r"^\s*([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*?)\s*$")
_WEAK_CIPHER = re.compile(r"cbc|arcfour|3des|blowfish|cast128|^none$")
_BROKEN_CIPHER = re.compile(r"arcfour|3des|blowfish|^none$")
_WEAK_MAC = re.compile(r"md5|sha1-96|ripemd|^none$")
_WEAK_KEX = re.compile(r"-sha1$")


@dataclass
class SshdConfig:
    """Parsed configuration: keyword -> (value, source line) for global and Match scope."""

    globals: dict[str, tuple[str, str]] = field(default_factory=dict)
    matches: list[tuple[str, str, str, str]] = field(default_factory=list)  # keyword, value, line, condition
    notes: list[str] = field(default_factory=list)
    effective: bool = False  # True when parsed from `sshd -T` (defaults already resolved)


def parse_dropins(text: str) -> list[tuple[str, list[str]]]:
    """``grep -rH`` output (``path:line``) -> [(path, lines)] in the lexical order sshd uses for globs."""
    files: dict[str, list[str]] = {}
    for line in text.splitlines():
        path, sep, content = line.partition(":")
        if sep and path.startswith("/etc/ssh/sshd_config.d/") and path.endswith(".conf"):
            files.setdefault(path, []).append(content)
    return sorted(files.items())


def parse_sshd_config(text: str, dropins: str | None = None, *, effective: bool = False) -> SshdConfig:
    cfg = SshdConfig(effective=effective)

    def feed(lines: list[str], origin: str, top: bool) -> None:
        condition: str | None = None
        for raw in lines:
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = _LINE_RE.match(stripped)
            if not m:
                continue
            key, value = m.group(1).lower(), m.group(2).strip().strip('"')
            shown = f"{origin}: {stripped}" if origin else stripped
            if key == "match":
                condition = None if value.lower() == "all" else value
            elif key == "include":
                if top and "sshd_config.d" in value:
                    if dropins is None:
                        cfg.notes.append(f"sshd Include {value} could not be read; drop-in settings are unknown.")
                    for path, content in parse_dropins(dropins or ""):
                        feed(content, path, top=False)
                else:
                    cfg.notes.append(f"sshd Include {value} was not followed.")
            elif condition is not None:
                cfg.matches.append((key, value, shown, condition))
            elif key not in cfg.globals:
                cfg.globals[key] = (value, shown)

    feed(text.splitlines(), "", top=True)
    return cfg


def _algorithms(value: str) -> list[str]:
    """Algorithm list of a Ciphers/MACs/KexAlgorithms value; a '-' prefixed list removes algorithms."""
    value = value.strip().lower()
    if value.startswith("-"):
        return []
    return [a.strip() for a in value.lstrip("+^").split(",") if a.strip()]


def _first(value: str) -> str:
    return value.split()[0].lower() if value.split() else ""


def _is(*bad: str) -> Callable[[str], bool]:
    return lambda v: _first(v) in bad


def _int_over(limit: int) -> Callable[[str], bool]:
    return lambda v: _first(v).isdigit() and int(_first(v)) > limit


@dataclass(frozen=True)
class _Rule:
    rule: str
    keyword: str  # as written in sshd_config
    default: str  # current OpenSSH default
    bad: Callable[[str], bool]
    severity: Severity
    title: str
    impact: str
    fix: str
    cwe: str | None = None


_RULES = [
    _Rule("HOST-SSH-ROOT-LOGIN", "PermitRootLogin", "prohibit-password", _is("yes"), Severity.HIGH,
          "SSH permits root login with a password",
          "Attackers can target the root account directly; a guessed or leaked password gives full control.",
          "Set PermitRootLogin no (or prohibit-password) and use sudo from a personal account.", "CWE-250"),
    _Rule("HOST-SSH-PASSWORD-AUTH", "PasswordAuthentication", "yes", _is("yes"), Severity.MEDIUM,
          "SSH accepts password authentication",
          "Accounts are exposed to password guessing and reuse of leaked passwords.",
          "Set PasswordAuthentication no and use public-key authentication.", "CWE-307"),
    _Rule("HOST-SSH-EMPTY-PASSWORDS", "PermitEmptyPasswords", "no", _is("yes"), Severity.CRITICAL,
          "SSH permits logins to accounts with an empty password",
          "Any account with an empty password can be used without credentials.",
          "Set PermitEmptyPasswords no.", "CWE-258"),
    _Rule("HOST-SSH-PROTOCOL-1", "Protocol", "2", lambda v: "1" in re.split(r"[,\s]+", v), Severity.HIGH,
          "SSH protocol version 1 is enabled",
          "Protocol 1 has known cryptographic weaknesses that allow session interception.",
          "Remove the Protocol directive or set Protocol 2.", "CWE-327"),
    _Rule("HOST-SSH-X11-FORWARDING", "X11Forwarding", "no", _is("yes"), Severity.LOW,
          "SSH X11 forwarding is enabled",
          "A compromised server account can attack the X display of connecting clients.",
          "Set X11Forwarding no unless it is required.", "CWE-16"),
    _Rule("HOST-SSH-MAX-AUTH-TRIES", "MaxAuthTries", "6", _int_over(6), Severity.INFO,
          "SSH MaxAuthTries is higher than the default",
          "More authentication attempts per connection make password guessing cheaper.",
          "Set MaxAuthTries to 4 or lower.", "CWE-307"),
    _Rule("HOST-SSH-NO-IDLE-TIMEOUT", "ClientAliveInterval", "0", _is("0"), Severity.INFO,
          "SSH has no idle session timeout",
          "Unattended sessions stay open indefinitely.",
          "Set ClientAliveInterval 300 and ClientAliveCountMax 2 (or similar).", "CWE-613"),
    _Rule("HOST-SSH-HOST-BASED-AUTH", "HostbasedAuthentication", "no", _is("yes"), Severity.MEDIUM,
          "SSH host-based authentication is enabled",
          "Trust is placed in the client host instead of the user; a compromised trusted host gives access.",
          "Set HostbasedAuthentication no.", "CWE-287"),
    _Rule("HOST-SSH-IGNORE-RHOSTS", "IgnoreRhosts", "yes", _is("no"), Severity.MEDIUM,
          "SSH honours per-user .rhosts and .shosts files",
          "Users can widen host-based trust on their own through files in their home directory.",
          "Set IgnoreRhosts yes.", "CWE-287"),
    _Rule("HOST-SSH-PERMIT-USER-ENV", "PermitUserEnvironment", "no", lambda v: _first(v) != "no", Severity.MEDIUM,
          "SSH lets users set environment variables for their sessions",
          "Variables such as LD_PRELOAD can be used to bypass forced commands and other access restrictions.",
          "Set PermitUserEnvironment no.", "CWE-454"),
    _Rule("HOST-SSH-AGENT-FORWARDING", "AllowAgentForwarding", "yes", _is("yes"), Severity.INFO,
          "SSH agent forwarding is allowed",
          "Informational: a forwarded agent can be used by anyone with root on this host while connected.",
          "Set AllowAgentForwarding no if users do not need it."),
    _Rule("HOST-SSH-TCP-FORWARDING", "AllowTcpForwarding", "yes", _is("yes", "all"), Severity.INFO,
          "SSH TCP forwarding is allowed",
          "Informational: users can tunnel connections through this host into networks it can reach.",
          "Set AllowTcpForwarding no (or local) if tunnels are not needed."),
]
_ALGO_RULES = [
    ("HOST-SSH-WEAK-CIPHERS", "Ciphers", _WEAK_CIPHER, "ciphers"),
    ("HOST-SSH-WEAK-MACS", "MACs", _WEAK_MAC, "MAC algorithms"),
    ("HOST-SSH-WEAK-KEX", "KexAlgorithms", _WEAK_KEX, "key exchange algorithms"),
]


def _algo_severity(rule: str, weak: list[str]) -> Severity:
    if rule == "HOST-SSH-WEAK-CIPHERS" and any(_BROKEN_CIPHER.search(a) for a in weak):
        return Severity.MEDIUM
    if rule == "HOST-SSH-WEAK-MACS" and any("md5" in a or a == "none" for a in weak):
        return Severity.MEDIUM
    if rule == "HOST-SSH-WEAK-KEX" and any("group1-" in a for a in weak):
        return Severity.MEDIUM
    return Severity.LOW


def analyze_sshd(target: str, cfg: SshdConfig, *, command: str) -> Analysis:
    """Evaluate a parsed configuration. ``command`` is the command id / file the text came from."""
    result = Analysis(notes=list(cfg.notes))
    source = "effective configuration (sshd -T)" if cfg.effective else "/etc/ssh/sshd_config"
    for r in _RULES:
        key = r.keyword.lower()
        confidence, where = Confidence.HIGH, ""
        if key in cfg.globals:
            value, line = cfg.globals[key]
            if not r.bad(value):
                value = ""
            stated = f"{r.keyword} is set to '{value}' in the {source}."
        elif not cfg.effective and r.bad(r.default):
            # assumed, not read: a patched build or an Include that was not followed may differ
            value, line, confidence = r.default, f"({r.keyword} is not set)", Confidence.MEDIUM
            stated = f"{r.keyword} is not set in {source}; the OpenSSH default is '{r.default}'."
        else:
            value, line = "", ""
        if not value:  # global scope is fine: look for an insecure value inside a Match block
            hit = next((m for m in cfg.matches if m[0] == key and r.bad(m[1])), None)
            if hit is None:
                continue
            value, line, confidence = hit[1], hit[2], Confidence.MEDIUM
            stated = f"{r.keyword} is set to '{value}' inside a 'Match {hit[3]}' block of {source}."
            where = " It applies only to connections that satisfy the Match condition."
        result.findings.append(host_finding(
            r.rule, r.title, r.severity, target, command=command, lines=[line], confidence=confidence,
            cwe=r.cwe, refs=[_MAN], description=stated + where, impact=r.impact, remediation=r.fix,
            data={"keyword": r.keyword, "value": value},
        ))
    for rule, keyword, pattern, noun in _ALGO_RULES:
        if keyword.lower() not in cfg.globals:
            continue  # the built-in defaults of supported OpenSSH releases are not reported
        value, line = cfg.globals[keyword.lower()]
        weak = [a for a in _algorithms(value) if pattern.search(a)]
        if not weak:
            continue
        result.findings.append(host_finding(
            rule, f"SSH offers weak {noun}", _algo_severity(rule, weak), target, command=command,
            lines=[f"{keyword}: weak entries: {', '.join(weak)}", line[:400]], cwe="CWE-327", refs=[_MAN],
            data={"keyword": keyword, "weak": weak},
            description=f"The {source} enables these weak {noun}: {', '.join(weak)}.",
            impact="A client that negotiates one of these algorithms gets weaker confidentiality or integrity "
                   "protection; whether any client does was not tested.",
            remediation=f"Remove the listed entries from {keyword} (keep AEAD/CTR ciphers, SHA-2 ETM MACs and "
                        "curve25519/ECDH/group16+ key exchanges).",
        ))
    return result
