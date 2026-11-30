"""MODULE J - read-only host audit (scanner ``host``).

Gathers the output of allowlisted read-only commands through ``ctx.host`` (a CommandRunner: local or SSH)
and hands the text to the pure analyzers. A command that fails or needs privileges becomes an inventory
note ("X could not be checked: reason"), never a finding. Nothing on the host is modified.
"""

from __future__ import annotations

import re

from vulnix.core.errors import ScannerError
from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.models import Finding
from vulnix.scanners.host.analyzers.base import Analysis
from vulnix.scanners.host.analyzers.docker import analyze_docker
from vulnix.scanners.host.analyzers.firewall import analyze_firewall
from vulnix.scanners.host.analyzers.osinfo import analyze_os, analyze_web_servers
from vulnix.scanners.host.analyzers.packages import analyze_packages
from vulnix.scanners.host.analyzers.permissions import analyze_permissions
from vulnix.scanners.host.analyzers.services import analyze_services
from vulnix.scanners.host.analyzers.sshd import analyze_sshd, parse_sshd_config
from vulnix.scanners.host.collectors import SSHD_CONFIG, HostData, collect

# command id -> what could not be checked when it fails
_CHECKS = {
    "os_release": "Operating system release", "uname": "Kernel version", "dpkg_list": "Installed packages (dpkg)",
    "rpm_list": "Installed packages (rpm)", "apt_upgradable": "Pending package updates",
    "systemctl_units": "Running services", "listening": "Listening sockets", "ufw_status": "ufw firewall status",
    "nft_ruleset": "nftables ruleset", "iptables_rules": "iptables rules", "docker_info": "Docker daemon",
    "stat_sensitive": "Sensitive file permissions",
}
_PACKAGE_LISTS = {"dpkg_list", "rpm_list"}
_ALWAYS_EXPECTED = {"os_release", "uname", "listening", "systemctl_units", "stat_sensitive"}


def _failure_notes(data: HostData) -> list[str]:
    notes = []
    for command_id, what in _CHECKS.items():
        r = data.result(command_id)
        if r.ok or (command_id == "stat_sensitive" and r.stdout.strip()):
            continue
        if r.error == "not installed" and command_id not in _ALWAYS_EXPECTED:
            continue  # optional tool that this host simply does not have
        if command_id in _PACKAGE_LISTS and any(data.result(c).ok for c in _PACKAGE_LISTS - {command_id}):
            continue  # the other package manager answered: this one is just not the host's package manager
        notes.append(f"{what} could not be checked: {r.error or 'no output'}")
    return notes


def _analyze_ssh(target: str, data: HostData) -> Analysis:
    effective = data.out("sshd_effective")
    if effective is not None:
        return analyze_sshd(target, parse_sshd_config(effective, effective=True), command="sshd_effective")
    reason = data.result("sshd_effective").error or "no output"
    config = data.files.get(SSHD_CONFIG)
    if config is None:
        if reason == "not installed":
            return Analysis(notes=[("OpenSSH server not found (no sshd binary, no readable sshd_config); "
                                   "SSH checks skipped.")])
        return Analysis(notes=[(f"SSH server configuration could not be checked: sshd -T: {reason}; "
                               f"{SSHD_CONFIG} is not readable")])
    analysis = analyze_sshd(target, parse_sshd_config(config, data.partial("sshd_dropins")),
                            command=f"read_file {SSHD_CONFIG}")
    analysis.notes.append(f"Effective SSH configuration (sshd -T) could not be read: {reason}. {SSHD_CONFIG} was "
                          "parsed instead; values not set there are assumed to be the OpenSSH defaults.")
    return analysis


def analyze_host(target: str, data: HostData) -> Analysis:
    """Run every analyzer over collected data. Pure: no I/O."""
    result = Analysis()
    ident = data.out("id")
    if ident and (m := re.search(r"uid=(\d+)", ident)) and m.group(1) != "0":
        result.notes.append("The audit ran without root privileges; checks that need root are listed as "
                            "'could not be checked'.")
    result.notes += _failure_notes(data)
    result.merge(analyze_os(target, data.out("os_release"), data.out("uname")))
    result.merge(analyze_packages(
        target, dpkg_list=data.out("dpkg_list"), rpm_list=data.out("rpm_list"),
        apt_upgradable=data.out("apt_upgradable"), auto_upgrades=data.out("unattended"),
    ))
    result.merge(_analyze_ssh(target, data))
    result.merge(analyze_firewall(target, ufw=data.out("ufw_status"), nft=data.out("nft_ruleset"),
                                  iptables=data.out("iptables_rules")))
    result.merge(analyze_services(target, listening=data.out("listening"), units=data.out("systemctl_units")))
    result.merge(analyze_permissions(target, data.partial("stat_sensitive")))
    result.merge(analyze_docker(
        target, info_json=data.out("docker_info"), daemon_json=data.files.get("/etc/docker/daemon.json"),
        sock_stat=data.partial("stat_docker_sock"), ps_output=data.out("docker_ps"),
    ))
    result.merge(analyze_web_servers(
        {path for path, text in data.files.items() if text is not None},
        {cid: data.combined(cid) for cid in ("nginx_version", "apache_version", "httpd_version")},
    ))
    return result


@register
class HostScanner(Scanner):
    name = "host"
    title = "Host audit (read-only, local or SSH)"
    kind = ScanKind.HOST

    async def run(self, ctx: ScanContext) -> list[Finding]:
        runner = ctx.host
        if runner is None or not hasattr(runner, "run") or not hasattr(runner, "read_file"):
            raise ScannerError("host audit needs a command runner (--local or --ssh)")
        data = await collect(runner, concurrency=4)  # type: ignore[arg-type]
        label = str(getattr(runner, "label", "host"))
        first = data.result("id")
        if first.exit_code == 255:
            raise ScannerError(f"host audit of {label} failed: {first.error or 'ssh connection failed'}")
        analysis = analyze_host(label, data)
        for tech in analysis.technologies:
            ctx.inventory.add_tech(tech)
        ctx.inventory.notes.extend(f"host {label}: {note}" for note in analysis.notes)
        return analysis.findings
