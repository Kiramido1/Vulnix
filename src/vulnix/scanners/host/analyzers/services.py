"""Listening sockets (``ss -tulnH``) and running services (``systemctl list-units``).

Detects: HOST-SERVICE-EXPOSED (a sensitive service identified by its well-known port listens on all
interfaces) and HOST-INSECURE-SERVICE (telnet / FTP / rsh family running). Limits: services are identified
by port number only, the process is not inspected; "listening on all interfaces" is a fact about the
socket, whether it is reachable from outside depends on firewalls that are not evaluated here.
"""

from __future__ import annotations

import re

from vulnix.models import Severity
from vulnix.scanners.host.analyzers.base import Analysis, host_finding

# port -> (service, severity when bound to all interfaces)
SENSITIVE_PORTS: dict[int, tuple[str, Severity]] = {
    21: ("FTP", Severity.MEDIUM), 23: ("Telnet", Severity.HIGH), 111: ("rpcbind", Severity.MEDIUM),
    445: ("SMB", Severity.MEDIUM), 2375: ("Docker API (plaintext)", Severity.HIGH),
    2376: ("Docker API (TLS)", Severity.MEDIUM), 2379: ("etcd", Severity.HIGH), 3306: ("MySQL/MariaDB", Severity.MEDIUM),
    5432: ("PostgreSQL", Severity.MEDIUM), 5900: ("VNC", Severity.MEDIUM), 6379: ("Redis", Severity.HIGH),
    9200: ("Elasticsearch", Severity.HIGH), 10250: ("kubelet API", Severity.MEDIUM),
    11211: ("memcached", Severity.HIGH), 27017: ("MongoDB", Severity.HIGH),
}
INSECURE_PORTS = {21: "FTP", 23: "Telnet", 512: "rexec", 513: "rlogin", 514: "rsh"}  # TCP only
_INSECURE_UNITS = re.compile(r"^(vsftpd|proftpd|pure-ftpd|telnetd?|inetutils-telnetd|rsh|rshd|rlogin|rexec)[@.]")
_ALL_INTERFACES = {"0.0.0.0", "[::]", "::", "*"}
MAX_SERVICES_IN_NOTE = 60


def parse_listening(text: str) -> list[tuple[str, str, int, str]]:
    """``ss -tulnH`` -> [(proto, local address, port, raw line)]. Unparseable lines are skipped."""
    out = []
    for line in text.splitlines():
        cols = line.split()
        if len(cols) < 5 or cols[0] not in ("tcp", "udp"):
            continue
        addr, sep, port = cols[4].rpartition(":")
        if sep and port.isdigit():
            out.append((cols[0], addr.split("%")[0], int(port), " ".join(cols[:5])))
    return out


def parse_units(text: str) -> list[str]:
    return [cols[0] for line in text.splitlines() if (cols := line.split()) and cols[0].endswith(".service")]


def analyze_services(target: str, *, listening: str | None, units: str | None) -> Analysis:
    result = Analysis()
    sockets = parse_listening(listening or "")
    exposed: dict[tuple[int, str], str] = {}
    insecure: dict[str, str] = {}
    for proto, addr, port, raw in sockets:
        if port in SENSITIVE_PORTS and addr in _ALL_INTERFACES:
            exposed.setdefault((port, proto), raw)
        if proto == "tcp" and port in INSECURE_PORTS:
            insecure.setdefault(f"{INSECURE_PORTS[port]} (tcp/{port})", raw)
    unit_names = parse_units(units or "")
    for unit in unit_names:
        if _INSECURE_UNITS.match(unit):
            insecure.setdefault(f"unit {unit}", f"{unit} loaded active running")

    if exposed:
        names = [f"{SENSITIVE_PORTS[port][0]} ({proto}/{port})" for port, proto in sorted(exposed)]
        severity = max((SENSITIVE_PORTS[port][1] for port, _ in exposed), key=lambda s: s.rank)
        result.findings.append(host_finding(
            "HOST-SERVICE-EXPOSED", "Sensitive service listening on all interfaces: " + ", ".join(names), severity,
            target, command="listening", lines=[exposed[k] for k in sorted(exposed)], cwe="CWE-668",
            refs=["https://man7.org/linux/man-pages/man8/ss.8.html"], data={"services": names},
            description="These sockets are bound to all interfaces (0.0.0.0 / [::]) on ports normally used by: "
                        + ", ".join(names) + ". The service is identified by port number only. Whether the port "
                        "is reachable from outside the host still depends on host and network firewalls, which "
                        "this check does not evaluate.",
            impact="If no firewall blocks the port, the service is reachable from every network the host is "
                   "attached to; several of these services have weak or no authentication by default.",
            remediation="Bind the service to 127.0.0.1 or a private interface, or restrict the port with a "
                        "firewall, and require authentication.",
        ))
    if insecure:
        result.findings.append(host_finding(
            "HOST-INSECURE-SERVICE", "Cleartext legacy service running: " + ", ".join(sorted(insecure)),
            Severity.HIGH, target, command="listening", lines=[insecure[k] for k in sorted(insecure)],
            cwe="CWE-319", refs=["https://man7.org/linux/man-pages/man8/ss.8.html"],
            data={"services": sorted(insecure)},
            description="Legacy services that transmit credentials and data without encryption are running: "
                        + ", ".join(sorted(insecure)) + ". Port-based entries are identified by port number only.",
            impact="Credentials and session content can be read or modified by anyone on the network path.",
            remediation="Disable the service and use SSH/SFTP instead.",
        ))
    if unit_names:
        shown = ", ".join(unit_names[:MAX_SERVICES_IN_NOTE])
        more = f" (+{len(unit_names) - MAX_SERVICES_IN_NOTE} more)" if len(unit_names) > MAX_SERVICES_IN_NOTE else ""
        result.notes.append(f"Running services ({len(unit_names)}): {shown}{more}")
    if sockets:
        result.notes.append(f"{len(sockets)} listening TCP/UDP sockets found.")
    return result
