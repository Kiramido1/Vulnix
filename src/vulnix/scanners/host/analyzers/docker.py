"""Docker daemon configuration from ``docker info`` JSON, /etc/docker/daemon.json and the socket mode.

Detects: HOST-DOCKER-TCP-SOCKET, HOST-DOCKER-INSECURE-REGISTRY, HOST-DOCKER-SOCKET-PERMS and the
informational HOST-DOCKER-NO-USERNS-REMAP, HOST-DOCKER-ICC-ENABLED, HOST-DOCKER-ROOTFUL.
Limits: daemon options given on the dockerd command line (systemd unit) are only visible through the
warnings ``docker info`` prints; privileged containers cannot be determined from ``docker ps`` and are not
reported; live-restore is not a finding.
"""

from __future__ import annotations

import json
import re

from vulnix.models import Confidence, Severity, TechEvidence, Technology
from vulnix.scanners.host.analyzers.base import Analysis, host_finding
from vulnix.scanners.host.analyzers.permissions import parse_stat

_REF = "https://docs.docker.com/engine/security/"
_REF_SOCKET = "https://docs.docker.com/engine/security/protect-access/"
_LOOPBACK_RE = re.compile(r"^tcp://(127\.|localhost|\[::1\])")
_LOCAL_CIDRS = {"127.0.0.0/8", "::1/128"}


def _load(text: str | None, what: str, notes: list[str]) -> dict[str, object] | None:
    if text is None or not text.strip():
        return None
    try:
        data = json.loads(text)
    except ValueError:
        notes.append(f"{what} could not be checked: not valid JSON.")
        return None
    if not isinstance(data, dict):
        notes.append(f"{what} could not be checked: unexpected JSON structure.")
        return None
    return data


def _strings(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def analyze_docker(
    target: str, *, info_json: str | None, daemon_json: str | None, sock_stat: str | None, ps_output: str | None = None,
) -> Analysis:
    result = Analysis()
    info = _load(info_json, "docker info output", result.notes)
    daemon = _load(daemon_json, "/etc/docker/daemon.json", result.notes)
    if info is not None and not info.get("ServerVersion"):
        errors = _strings(info.get("ServerErrors"))
        reason = "needs root privileges or docker group" if any("permission denied" in e.lower() for e in errors) \
            else "the daemon did not answer"
        result.notes.append(f"Docker daemon could not be checked: {reason}.")
        info = None

    if info is not None:
        version = info.get("ServerVersion")
        result.technologies.append(Technology(
            name="Docker", category="infrastructure", version=version if isinstance(version, str) else None,
            version_source="host command 'docker_info'", confidence=Confidence.HIGH,
            evidence=[TechEvidence(source="config", detail="docker info ServerVersion")],
        ))
        if ps_output is not None:
            running = sum(1 for ln in ps_output.splitlines() if ln.strip().startswith("{"))
            result.notes.append(f"{running} running Docker container(s); container settings are not audited by the host scan.")

    # -- TCP API socket ---------------------------------------------------------------------------
    hosts = _strings(daemon.get("hosts")) if daemon else []
    tcp_hosts = [h for h in hosts if h.startswith("tcp://")]
    warnings = [w for w in _strings(info.get("Warnings") if info else None)
                if "API is accessible on http://" in w and "without encryption" in w]
    if (tcp_hosts and not (daemon and daemon.get("tlsverify") is True)) or warnings:
        loopback_only = not warnings and all(_LOOPBACK_RE.match(h) for h in tcp_hosts)
        lines = [f'daemon.json "hosts": {json.dumps(tcp_hosts)}, "tlsverify": {json.dumps(daemon.get("tlsverify"))}'] \
            if tcp_hosts and daemon else []
        result.findings.append(host_finding(
            "HOST-DOCKER-TCP-SOCKET", "Docker API listens on TCP without TLS client verification",
            Severity.HIGH if loopback_only else Severity.CRITICAL, target,
            command="docker_info" if warnings else "read_file /etc/docker/daemon.json", lines=lines + warnings,
            cwe="CWE-306", refs=[_REF_SOCKET],
            description="The Docker daemon is configured to accept API connections over TCP without requiring "
                        "TLS client certificates (tlsverify)."
                        + (" The configured address is loopback only." if loopback_only else ""),
            impact="Anyone who can reach the port can start containers that mount the host filesystem, "
                   "which is equivalent to root access on the host.",
            remediation="Remove the tcp:// host, or enable tlsverify with tlscacert/tlscert/tlskey and "
                        "firewall the port.",
        ))

    # -- insecure registries ----------------------------------------------------------------------
    insecure = _strings(daemon.get("insecure-registries")) if daemon else []
    registry = info.get("RegistryConfig") if info else None
    if isinstance(registry, dict):
        index = registry.get("IndexConfigs")
        if isinstance(index, dict):
            insecure += [n for n, c in index.items() if isinstance(c, dict) and c.get("Secure") is False]
        insecure += [c for c in _strings(registry.get("InsecureRegistryCIDRs")) if c not in _LOCAL_CIDRS]
    insecure = sorted(set(insecure))
    if insecure:
        result.findings.append(host_finding(
            "HOST-DOCKER-INSECURE-REGISTRY", "Docker trusts registries without TLS verification", Severity.MEDIUM,
            target, command="docker_info" if info else "read_file /etc/docker/daemon.json",
            lines=[f"insecure registries: {', '.join(insecure)}"], cwe="CWE-319", refs=[_REF],
            data={"registries": insecure},
            description=f"Docker is configured with insecure registries: {', '.join(insecure)}. Images are "
                        "pulled from them over plain HTTP or without certificate validation.",
            impact="An attacker on the network path can replace images that are pulled from these registries.",
            remediation="Serve the registry over TLS with a trusted certificate and remove it from "
                        "insecure-registries.",
        ))

    # -- informational hardening state --------------------------------------------------------------
    if info is not None:
        options = _strings(info.get("SecurityOptions"))
        rootless = any("name=rootless" in o for o in options)
        if not rootless:
            result.findings.append(host_finding(
                "HOST-DOCKER-ROOTFUL", "Docker daemon runs as root (not rootless mode)", Severity.INFO, target,
                command="docker_info", lines=[f"SecurityOptions: {', '.join(options) or '(none)'}"], refs=[_REF],
                description="docker info does not list the rootless security option, so the daemon runs as "
                            "root. This is the default installation.",
                impact="Informational: a container escape or access to the Docker socket gives root on the host.",
                remediation="Consider rootless mode where the workload allows it; restrict access to the socket.",
            ))
            if not any("name=userns" in o for o in options):
                result.findings.append(host_finding(
                    "HOST-DOCKER-NO-USERNS-REMAP", "Docker user namespace remapping is not enabled", Severity.INFO,
                    target, command="docker_info", lines=[f"SecurityOptions: {', '.join(options) or '(none)'}"],
                    refs=["https://docs.docker.com/engine/security/userns-remap/"],
                    description="docker info does not list the userns security option: root inside a container "
                                "is UID 0 on the host.",
                    impact="Informational: container breakouts are more damaging without user namespace remapping.",
                    remediation='Set "userns-remap": "default" in /etc/docker/daemon.json where compatible.',
                ))
        if not (daemon and daemon.get("icc") is False):
            result.findings.append(host_finding(
                "HOST-DOCKER-ICC-ENABLED", "Docker inter-container communication is not disabled", Severity.INFO,
                target, command="read_file /etc/docker/daemon.json", refs=[_REF],
                lines=[f'daemon.json "icc": {json.dumps(daemon.get("icc"))}' if daemon and "icc" in daemon
                       else '("icc" is not set in /etc/docker/daemon.json; the Docker default is true)'],
                description='"icc": false is not set in /etc/docker/daemon.json, so all containers on the default '
                            "bridge can reach each other (the Docker default). A dockerd command-line flag "
                            "would not be visible here.",
                impact="Informational: a compromised container can attack its neighbours on the default bridge.",
                remediation='Set "icc": false and connect containers through user-defined networks.',
            ))

    # -- socket permissions -----------------------------------------------------------------------
    for entry in parse_stat(sock_stat or ""):
        if entry.path.endswith("docker.sock") and entry.mode & 0o002:
            result.findings.append(host_finding(
                "HOST-DOCKER-SOCKET-PERMS", "Docker socket is world-writable", Severity.HIGH, target,
                command="stat_docker_sock", lines=[entry.line], cwe="CWE-732", refs=[_REF_SOCKET],
                description=f"stat reports {entry.path} with mode {entry.mode:o} (owner {entry.user}:{entry.group}).",
                impact="Every local user can control the Docker daemon, which is equivalent to root access.",
                remediation="chmod 660 the socket (owner root:docker) and keep the docker group small.",
            ))
    return result
