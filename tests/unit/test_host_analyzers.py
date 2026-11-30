"""Pure analyzer tests for the host audit: insecure fixture fires, hardened fixture does not."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnix.models import Category, Component, Confidence, EvidenceType, Finding, FindingStatus, Severity
from vulnix.scanners.host.analyzers.base import Analysis
from vulnix.scanners.host.analyzers.docker import analyze_docker
from vulnix.scanners.host.analyzers.firewall import analyze_firewall, iptables_state, nft_state, ufw_state
from vulnix.scanners.host.analyzers.osinfo import analyze_os, analyze_web_servers, is_eol, parse_os_release
from vulnix.scanners.host.analyzers.packages import (
    analyze_packages,
    parse_apt_upgradable,
    parse_dpkg_list,
    parse_rpm_list,
)
from vulnix.scanners.host.analyzers.permissions import analyze_permissions, parse_stat
from vulnix.scanners.host.analyzers.services import analyze_services, parse_listening, parse_units
from vulnix.scanners.host.analyzers.sshd import analyze_sshd, parse_dropins, parse_sshd_config

FIX = Path(__file__).parent.parent / "fixtures" / "host"
T = "ssh://audit@web1:22"


def fx(kind: str, name: str) -> str:
    return (FIX / kind / name).read_text(encoding="utf-8")


def by_rule(analysis: Analysis) -> dict[str, Finding]:
    rules = [f.rule_id for f in analysis.findings]
    assert len(rules) == len(set(rules)), f"duplicate rule ids: {rules}"
    return {f.rule_id: f for f in analysis.findings}


def check(f: Finding, severity: Severity, status: FindingStatus, command: str, *needles: str) -> None:
    """Common assertions: severity, status, host category, evidence with command id and relevant lines."""
    assert (f.severity, f.status) == (severity, status), f.rule_id
    assert f.rule_id.startswith("HOST-") and f.category is Category.HOST and f.component is Component.HOST
    assert f.target == T
    assert f.description and f.impact and f.remediation
    ev = f.evidence[0]
    assert ev.type is EvidenceType.COMMAND_OUTPUT and ev.redacted is True
    assert ev.data["command"] == command
    assert command in ev.description
    for needle in needles:
        assert needle in (ev.snippet or ""), (f.rule_id, needle, ev.snippet)


C, P = FindingStatus.CONFIRMED, FindingStatus.POTENTIAL


# -- sshd ------------------------------------------------------------------------------------------
def ssh_effective(kind: str) -> dict[str, Finding]:
    cfg = parse_sshd_config(fx(kind, "sshd_effective.txt"), effective=True)
    return by_rule(analyze_sshd(T, cfg, command="sshd_effective"))


def test_sshd_effective_insecure_fires_every_rule() -> None:
    r = ssh_effective("insecure")
    assert set(r) == {
        "HOST-SSH-ROOT-LOGIN", "HOST-SSH-PASSWORD-AUTH", "HOST-SSH-EMPTY-PASSWORDS", "HOST-SSH-X11-FORWARDING",
        "HOST-SSH-MAX-AUTH-TRIES", "HOST-SSH-NO-IDLE-TIMEOUT", "HOST-SSH-HOST-BASED-AUTH", "HOST-SSH-IGNORE-RHOSTS",
        "HOST-SSH-PERMIT-USER-ENV", "HOST-SSH-AGENT-FORWARDING", "HOST-SSH-TCP-FORWARDING",
        "HOST-SSH-WEAK-CIPHERS", "HOST-SSH-WEAK-MACS", "HOST-SSH-WEAK-KEX",
    }
    check(r["HOST-SSH-ROOT-LOGIN"], Severity.HIGH, C, "sshd_effective", "permitrootlogin yes")
    check(r["HOST-SSH-PASSWORD-AUTH"], Severity.MEDIUM, C, "sshd_effective", "passwordauthentication yes")
    check(r["HOST-SSH-EMPTY-PASSWORDS"], Severity.CRITICAL, C, "sshd_effective", "permitemptypasswords yes")
    check(r["HOST-SSH-X11-FORWARDING"], Severity.LOW, C, "sshd_effective", "x11forwarding yes")
    check(r["HOST-SSH-MAX-AUTH-TRIES"], Severity.INFO, C, "sshd_effective", "maxauthtries 10")
    check(r["HOST-SSH-NO-IDLE-TIMEOUT"], Severity.INFO, C, "sshd_effective", "clientaliveinterval 0")
    check(r["HOST-SSH-HOST-BASED-AUTH"], Severity.MEDIUM, C, "sshd_effective", "hostbasedauthentication yes")
    check(r["HOST-SSH-IGNORE-RHOSTS"], Severity.MEDIUM, C, "sshd_effective", "ignorerhosts no")
    check(r["HOST-SSH-PERMIT-USER-ENV"], Severity.MEDIUM, C, "sshd_effective", "permituserenvironment yes")
    check(r["HOST-SSH-AGENT-FORWARDING"], Severity.INFO, C, "sshd_effective", "allowagentforwarding yes")
    check(r["HOST-SSH-TCP-FORWARDING"], Severity.INFO, C, "sshd_effective", "allowtcpforwarding yes")
    check(r["HOST-SSH-WEAK-CIPHERS"], Severity.MEDIUM, C, "sshd_effective", "aes128-cbc", "3des-cbc", "arcfour")
    assert r["HOST-SSH-WEAK-CIPHERS"].evidence[0].data["weak"] == ["aes128-cbc", "3des-cbc", "arcfour"]
    check(r["HOST-SSH-WEAK-MACS"], Severity.MEDIUM, C, "sshd_effective", "hmac-md5", "hmac-sha1-96")
    assert r["HOST-SSH-WEAK-MACS"].evidence[0].data["weak"] == ["hmac-md5", "hmac-sha1-96"]
    check(r["HOST-SSH-WEAK-KEX"], Severity.MEDIUM, C, "sshd_effective", "diffie-hellman-group1-sha1")
    assert r["HOST-SSH-WEAK-KEX"].evidence[0].data["weak"] == [
        "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"]
    assert r["HOST-SSH-ROOT-LOGIN"].evidence[0].data == {
        "command": "sshd_effective", "keyword": "PermitRootLogin", "value": "yes"}


def test_sshd_effective_hardened_is_clean() -> None:
    assert ssh_effective("hardened") == {}


@pytest.mark.parametrize(
    ("value", "fires"),
    [("yes", True), ("prohibit-password", False), ("without-password", False), ("no", False),
     ("forced-commands-only", False), ("YES", True)],
)
def test_permit_root_login_values(value: str, fires: bool) -> None:
    cfg = parse_sshd_config(f"permitrootlogin {value}\n", effective=True)
    assert ("HOST-SSH-ROOT-LOGIN" in by_rule(analyze_sshd(T, cfg, command="sshd_effective"))) is fires


def test_sshd_effective_missing_keyword_is_not_assumed() -> None:
    # sshd -T output already has the defaults resolved: an absent keyword must not fall back to a default
    cfg = parse_sshd_config("port 22\n", effective=True)
    assert by_rule(analyze_sshd(T, cfg, command="sshd_effective")) == {}


def test_weak_algorithm_severity_low_for_cbc_and_sha1_only() -> None:
    text = "ciphers aes256-ctr,aes256-cbc\nmacs hmac-sha2-256,hmac-sha1-96\nkexalgorithms diffie-hellman-group14-sha1\n"
    r = by_rule(analyze_sshd(T, parse_sshd_config(text, effective=True), command="sshd_effective"))
    assert {k: f.severity for k, f in r.items()} == {
        "HOST-SSH-WEAK-CIPHERS": Severity.LOW, "HOST-SSH-WEAK-MACS": Severity.LOW, "HOST-SSH-WEAK-KEX": Severity.LOW}


def test_sshd_file_insecure_first_occurrence_wins_and_defaults_apply() -> None:
    cfg = parse_sshd_config(fx("insecure", "sshd_config"), None)
    analysis = analyze_sshd(T, cfg, command="read_file /etc/ssh/sshd_config")
    r = by_rule(analysis)
    cmd = "read_file /etc/ssh/sshd_config"
    check(r["HOST-SSH-ROOT-LOGIN"], Severity.HIGH, C, cmd, "PermitRootLogin yes")  # the later 'no' is ignored
    check(r["HOST-SSH-EMPTY-PASSWORDS"], Severity.CRITICAL, C, cmd, "PermitEmptyPasswords yes")
    check(r["HOST-SSH-PROTOCOL-1"], Severity.HIGH, C, cmd, "Protocol 2,1")
    check(r["HOST-SSH-WEAK-CIPHERS"], Severity.LOW, C, cmd, "aes256-cbc")
    assert r["HOST-SSH-WEAK-CIPHERS"].evidence[0].data["weak"] == ["aes256-cbc"]
    check(r["HOST-SSH-WEAK-MACS"], Severity.MEDIUM, C, cmd, "hmac-md5")
    check(r["HOST-SSH-WEAK-KEX"], Severity.MEDIUM, C, cmd, "diffie-hellman-group1-sha1")
    # PasswordAuthentication is not in the file: the OpenSSH default (yes) is assumed, at lower confidence
    pw = r["HOST-SSH-PASSWORD-AUTH"]
    check(pw, Severity.MEDIUM, C, cmd, "PasswordAuthentication is not set")
    assert "default" in pw.description and pw.confidence is Confidence.MEDIUM
    assert r["HOST-SSH-ROOT-LOGIN"].confidence is Confidence.HIGH
    assert {"HOST-SSH-X11-FORWARDING", "HOST-SSH-MAX-AUTH-TRIES", "HOST-SSH-HOST-BASED-AUTH",
            "HOST-SSH-IGNORE-RHOSTS", "HOST-SSH-PERMIT-USER-ENV", "HOST-SSH-NO-IDLE-TIMEOUT"} <= set(r)
    assert any("could not be read" in n for n in analysis.notes)  # drop-ins were not available


def test_sshd_file_hardened_dropins_override_main_file() -> None:
    cfg = parse_sshd_config(fx("hardened", "sshd_config"), fx("hardened", "sshd_dropins.txt"))
    analysis = analyze_sshd(T, cfg, command="read_file /etc/ssh/sshd_config")
    # 10-hardening.conf (lexically first) says PasswordAuthentication no; 50-cloud and the main file say yes
    assert by_rule(analysis) == {} and analysis.notes == []
    assert cfg.globals["passwordauthentication"][0] == "no"
    assert "10-hardening.conf" in cfg.globals["passwordauthentication"][1]


def test_sshd_removal_list_and_commented_lines_are_not_weak_algorithms() -> None:
    text = "#Ciphers 3des-cbc\nCiphers -3des-cbc,aes128-cbc\nMACs ^hmac-sha2-512\nPasswordAuthentication no\n" \
           "ClientAliveInterval 60\nAllowTcpForwarding no\nAllowAgentForwarding no\n"
    assert by_rule(analyze_sshd(T, parse_sshd_config(text), command="x")) == {}


def test_sshd_match_block_insecure_value_reported_at_lower_confidence() -> None:
    text = ("PasswordAuthentication no\nClientAliveInterval 60\nAllowTcpForwarding no\nAllowAgentForwarding no\n"
            "Match User backup\n    PasswordAuthentication yes\n")
    r = by_rule(analyze_sshd(T, parse_sshd_config(text), command="read_file /etc/ssh/sshd_config"))
    assert set(r) == {"HOST-SSH-PASSWORD-AUTH"}
    f = r["HOST-SSH-PASSWORD-AUTH"]
    assert f.confidence is Confidence.MEDIUM and "Match User backup" in f.description
    # a hardening value inside a Match block must not hide an insecure global value
    text2 = "PermitRootLogin yes\nMatch Address 10.0.0.0/8\nPermitRootLogin no\n"
    assert "HOST-SSH-ROOT-LOGIN" in by_rule(analyze_sshd(T, parse_sshd_config(text2), command="x"))


def test_parse_dropins_orders_files_lexically_and_ignores_foreign_paths() -> None:
    parsed = parse_dropins("/etc/ssh/sshd_config.d/50-b.conf:X yes\n/etc/passwd:root:x\n"
                           "/etc/ssh/sshd_config.d/10-a.conf:Y no\nnonsense\n")
    assert parsed == [("/etc/ssh/sshd_config.d/10-a.conf", ["Y no"]), ("/etc/ssh/sshd_config.d/50-b.conf", ["X yes"])]


# -- firewall ----------------------------------------------------------------------------------------
def fw(kind: str) -> Analysis:
    return analyze_firewall(T, ufw=fx(kind, "ufw_status.txt"), nft=fx(kind, "nft_ruleset.txt"),
                            iptables=fx(kind, "iptables_rules.txt"))


def test_firewall_inactive_is_potential() -> None:
    analysis = fw("insecure")
    r = by_rule(analysis)
    assert set(r) == {"HOST-FIREWALL-INACTIVE"} and analysis.notes == []
    check(r["HOST-FIREWALL-INACTIVE"], Severity.MEDIUM, P, "ufw_status", "Status: inactive", "-P INPUT ACCEPT")
    assert "cannot be seen" in r["HOST-FIREWALL-INACTIVE"].description


def test_firewall_hardened_is_clean() -> None:
    analysis = fw("hardened")
    assert analysis.findings == [] and analysis.notes == []
    assert ufw_state(fx("hardened", "ufw_status.txt"))[0] == "active"
    assert nft_state(fx("hardened", "nft_ruleset.txt"))[0] == "active"
    assert iptables_state(fx("hardened", "iptables_rules.txt"))[0] == "active"


@pytest.mark.parametrize(
    ("ufw", "nft", "iptables"),
    [
        (None, None, None),  # nothing could be run (not root / not installed)
        ("Status: inactive\n", None, None),  # ufw is off but netfilter could not be listed
        ("ERROR: garbage\n", None, None),
    ],
)
def test_firewall_undetermined_is_a_note_not_a_finding(ufw: str | None, nft: str | None, iptables: str | None) -> None:
    analysis = analyze_firewall(T, ufw=ufw, nft=nft, iptables=iptables)
    assert analysis.findings == []
    assert len(analysis.notes) == 1 and "could not be determined" in analysis.notes[0]


def test_firewall_inactive_ufw_but_nft_or_iptables_default_drop_is_clean() -> None:
    off = fx("insecure", "ufw_status.txt")
    assert analyze_firewall(T, ufw=off, nft=fx("hardened", "nft_ruleset.txt"), iptables=None).findings == []
    assert analyze_firewall(T, ufw=off, nft="", iptables=fx("hardened", "iptables_rules.txt")).findings == []
    assert analyze_firewall(T, ufw=off, nft=None, iptables="-P INPUT ACCEPT\n-A INPUT -p tcp -j DROP\n").findings == []


def test_firewall_default_accept_variants() -> None:
    ufw_allow = "Status: active\nLogging: on (low)\nDefault: allow (incoming), allow (outgoing), disabled (routed)\n"
    r = by_rule(analyze_firewall(T, ufw=ufw_allow, nft=None, iptables=None))
    check(r["HOST-FIREWALL-DEFAULT-ACCEPT"], Severity.MEDIUM, C, "ufw_status", "Default: allow (incoming)")
    r = by_rule(analyze_firewall(T, ufw=None, nft=None, iptables=fx("insecure", "iptables_rules.txt")))
    check(r["HOST-FIREWALL-DEFAULT-ACCEPT"], Severity.MEDIUM, C, "iptables_rules", "-P INPUT ACCEPT")
    nft_accept = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t}\n}\n"
    r = by_rule(analyze_firewall(T, ufw=None, nft=nft_accept, iptables=None))
    check(r["HOST-FIREWALL-DEFAULT-ACCEPT"], Severity.MEDIUM, C, "nft_ruleset", "policy accept")
    nft_rules = nft_accept.replace("policy accept;\n", "policy accept;\n\t\ttcp dport 23 drop\n")
    assert analyze_firewall(T, ufw=None, nft=nft_rules, iptables=None).findings == []


# -- services ----------------------------------------------------------------------------------------
def test_services_insecure() -> None:
    analysis = analyze_services(T, listening=fx("insecure", "listening.txt"), units=fx("insecure", "systemctl_units.txt"))
    r = by_rule(analysis)
    assert set(r) == {"HOST-SERVICE-EXPOSED", "HOST-INSECURE-SERVICE"}
    exposed = r["HOST-SERVICE-EXPOSED"]
    check(exposed, Severity.HIGH, C, "listening", "0.0.0.0:3306", "[::]:27017", "*:2375", "0.0.0.0:111")
    assert exposed.evidence[0].data["services"] == [
        "FTP (tcp/21)", "Telnet (tcp/23)", "rpcbind (udp/111)", "Docker API (plaintext) (tcp/2375)",
        "MySQL/MariaDB (tcp/3306)", "MongoDB (tcp/27017)"]
    assert "6379" not in (exposed.evidence[0].snippet or "") and "Redis" not in exposed.title  # loopback only
    check(r["HOST-INSECURE-SERVICE"], Severity.HIGH, C, "listening", "*:21", "[::]:23", "vsftpd.service")
    assert any(n.startswith("Running services (6): cron.service") for n in analysis.notes)
    assert "10 listening TCP/UDP sockets found." in analysis.notes


def test_services_hardened_loopback_database_does_not_fire() -> None:
    analysis = analyze_services(T, listening=fx("hardened", "listening.txt"), units=fx("hardened", "systemctl_units.txt"))
    assert analysis.findings == []


def test_database_port_all_interfaces_vs_loopback() -> None:
    line = "tcp   LISTEN 0      244          {addr}:5432       0.0.0.0:*\n"
    for addr, fires in [("0.0.0.0", True), ("127.0.0.1", False), ("[::]", True), ("[::1]", False), ("*", True),
                        ("127.0.0.53%lo", False), ("10.0.0.5", False)]:
        r = by_rule(analyze_services(T, listening=line.format(addr=addr), units=None))
        assert ("HOST-SERVICE-EXPOSED" in r) is fires, addr
        if fires:
            check(r["HOST-SERVICE-EXPOSED"], Severity.MEDIUM, C, "listening", f"{addr}:5432")
            assert "PostgreSQL (tcp/5432)" in r["HOST-SERVICE-EXPOSED"].title


def test_parse_listening_and_units_skip_garbage() -> None:
    text = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\ngarbage\n" + fx("hardened", "listening.txt")
    socks = parse_listening(text)
    assert len(socks) == 7 and socks[0][:3] == ("udp", "127.0.0.1", 323) and socks[-1][:3] == ("tcp", "[::1]", 3306)
    assert parse_units(fx("hardened", "systemctl_units.txt")) == [
        "cron.service", "postgresql@15-main.service", "ssh.service"]
    assert analyze_services(T, listening=None, units=None).findings == []


# -- packages ----------------------------------------------------------------------------------------
def test_apt_upgradable_real_format_is_parsed() -> None:
    assert parse_apt_upgradable(fx("insecure", "apt_upgradable.txt")) == [
        ("openssl", "bionic-security", "1.1.1-1ubuntu2.1~18.04.23", "1.1.1-1ubuntu2.1~18.04.20"),
        ("libssl1.1", "bionic-updates,bionic-security", "1.1.1-1ubuntu2.1~18.04.23", "1.1.1-1ubuntu2.1~18.04.20"),
        ("vim", "bionic-updates", "2:8.0.1453-1ubuntu1.13", "2:8.0.1453-1ubuntu1.12"),
    ]
    assert parse_apt_upgradable(fx("hardened", "apt_upgradable.txt")) == []
    debian = ("\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\nListing...\n"
              "libc6/stable-security 2.36-9+deb12u7 amd64 [upgradable from: 2.36-9+deb12u4]\n"
              "curl/stable 7.88.1-10+deb12u6 amd64 [upgradable from: 7.88.1-10+deb12u5]\n")
    assert [p[:2] for p in parse_apt_upgradable(debian)] == [("libc6", "stable-security"), ("curl", "stable")]


def test_packages_insecure() -> None:
    analysis = analyze_packages(T, dpkg_list=fx("insecure", "dpkg_list.txt"), rpm_list=None,
                                apt_upgradable=fx("insecure", "apt_upgradable.txt"), auto_upgrades=None)
    r = by_rule(analysis)
    assert set(r) == {"HOST-PENDING-SECURITY-UPDATES", "HOST-PENDING-UPDATES", "HOST-NO-UNATTENDED-UPGRADES"}
    sec = r["HOST-PENDING-SECURITY-UPDATES"]
    check(sec, Severity.MEDIUM, C, "apt_upgradable", "openssl: 1.1.1-1ubuntu2.1~18.04.20 -> 1.1.1-1ubuntu2.1~18.04.23",
          "libssl1.1")
    assert sec.title == "2 security update(s) pending"
    assert sec.evidence[0].data == {"command": "apt_upgradable", "count": 2, "packages": ["openssl", "libssl1.1"]}
    assert "vim" not in (sec.evidence[0].snippet or "")
    check(r["HOST-PENDING-UPDATES"], Severity.INFO, C, "apt_upgradable", "vim: 2:8.0.1453-1ubuntu1.12")
    check(r["HOST-NO-UNATTENDED-UPGRADES"], Severity.LOW, C, "dpkg_list", "unattended-upgrades")
    assert any(n.startswith("4 dpkg packages installed") for n in analysis.notes)  # the deinstalled one is skipped
    assert sec.cve_ids == [] and "not evaluated" in sec.description  # no CVE matching of distro versions


def test_packages_hardened() -> None:
    analysis = analyze_packages(T, dpkg_list=fx("hardened", "dpkg_list.txt"), rpm_list=None,
                                apt_upgradable=fx("hardened", "apt_upgradable.txt"),
                                auto_upgrades=fx("hardened", "unattended.txt"))
    assert analysis.findings == []


def test_unattended_upgrades_installed_but_disabled_is_potential_info() -> None:
    dpkg = fx("hardened", "dpkg_list.txt")
    for conf in (None, 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "0";\n'):
        r = by_rule(analyze_packages(T, dpkg_list=dpkg, rpm_list=None, apt_upgradable=None, auto_upgrades=conf))
        check(r["HOST-NO-UNATTENDED-UPGRADES"], Severity.INFO, P, "unattended")


def test_package_list_parsers_and_no_data() -> None:
    assert parse_dpkg_list(fx("insecure", "dpkg_list.txt"))[:2] == [
        ("adduser", "3.116ubuntu1"), ("openssl", "1.1.1-1ubuntu2.1~18.04.20")]
    assert parse_rpm_list("bash\t5.1.8-9.el9\nopenssl\t3.0.7-27.el9\nbroken line\n") == [
        ("bash", "5.1.8-9.el9"), ("openssl", "3.0.7-27.el9")]
    analysis = analyze_packages(T, dpkg_list=None, rpm_list="bash\t5.1.8-9.el9\n", apt_upgradable=None,
                                auto_upgrades=None)
    assert analysis.findings == [] and analysis.notes[0].startswith("1 rpm packages installed")
    empty = analyze_packages(T, dpkg_list=None, rpm_list=None, apt_upgradable=None, auto_upgrades=None)
    assert empty.findings == [] and empty.notes == []


# -- permissions -------------------------------------------------------------------------------------
def test_permissions_insecure() -> None:
    r = by_rule(analyze_permissions(T, fx("insecure", "stat_sensitive.txt")))
    assert set(r) == {"HOST-PERM-SHADOW", "HOST-PERM-PASSWD-WRITABLE", "HOST-PERM-SSH-HOST-KEY",
                      "HOST-PERM-SSHD-CONFIG", "HOST-PERM-CRON", "HOST-PERM-WEB-CONFIG"}
    check(r["HOST-PERM-SHADOW"], Severity.HIGH, C, "stat_sensitive", "644 root root /etc/shadow")
    assert r["HOST-PERM-SHADOW"].evidence[0].data["paths"] == ["/etc/shadow"]
    check(r["HOST-PERM-PASSWD-WRITABLE"], Severity.CRITICAL, C, "stat_sensitive", "666 root root /etc/passwd")
    assert r["HOST-PERM-PASSWD-WRITABLE"].evidence[0].data["paths"] == ["/etc/passwd"]  # /etc/group 644 is fine
    check(r["HOST-PERM-SSH-HOST-KEY"], Severity.HIGH, C, "stat_sensitive", "644 root root /etc/ssh/ssh_host_rsa_key")
    assert "ed25519" not in (r["HOST-PERM-SSH-HOST-KEY"].evidence[0].snippet or "")
    check(r["HOST-PERM-SSHD-CONFIG"], Severity.HIGH, C, "stat_sensitive", "664 root admin /etc/ssh/sshd_config")
    check(r["HOST-PERM-CRON"], Severity.HIGH, C, "stat_sensitive", "777 root root /etc/cron.d")
    assert r["HOST-PERM-CRON"].evidence[0].data["paths"] == ["/etc/cron.d"]
    check(r["HOST-PERM-WEB-CONFIG"], Severity.HIGH, C, "stat_sensitive", "757 root root /etc/nginx")


def test_permissions_hardened() -> None:
    assert analyze_permissions(T, fx("hardened", "stat_sensitive.txt")).findings == []
    assert analyze_permissions(T, None).findings == []


@pytest.mark.parametrize(
    ("line", "fires"),
    [("644 root root /etc/shadow", True), ("640 root shadow /etc/shadow", False), ("600 root root /etc/shadow", False),
     ("0 root root /etc/shadow", False), ("000 root root /etc/shadow", False), ("660 root shadow /etc/shadow", True),
     ("640 alice shadow /etc/shadow", True), ("1640 root shadow /etc/gshadow", False),
     ("604 root root /etc/gshadow", True)],
)
def test_shadow_permissions(line: str, fires: bool) -> None:
    assert bool(analyze_permissions(T, line + "\n").findings) is fires


def test_parse_stat_ignores_error_lines() -> None:
    text = "stat: cannot statx '/etc/httpd': No such file or directory\n640 root shadow /etc/shadow\n\n"
    entries = parse_stat(text)
    assert [(e.mode, e.user, e.group, e.path) for e in entries] == [(0o640, "root", "shadow", "/etc/shadow")]


# -- docker ------------------------------------------------------------------------------------------
def docker(kind: str, *, ps: str | None = None) -> Analysis:
    return analyze_docker(T, info_json=fx(kind, "docker_info.txt"), daemon_json=fx(kind, "daemon.json"),
                          sock_stat=fx(kind, "stat_docker_sock.txt"), ps_output=ps)


def test_docker_insecure() -> None:
    analysis = docker("insecure", ps=fx("insecure", "docker_ps.txt"))
    r = by_rule(analysis)
    assert set(r) == {"HOST-DOCKER-TCP-SOCKET", "HOST-DOCKER-INSECURE-REGISTRY", "HOST-DOCKER-SOCKET-PERMS",
                      "HOST-DOCKER-ROOTFUL", "HOST-DOCKER-NO-USERNS-REMAP", "HOST-DOCKER-ICC-ENABLED"}
    check(r["HOST-DOCKER-TCP-SOCKET"], Severity.CRITICAL, C, "docker_info", "tcp://0.0.0.0:2375",
          "API is accessible on http://0.0.0.0:2375 without encryption")
    check(r["HOST-DOCKER-INSECURE-REGISTRY"], Severity.MEDIUM, C, "docker_info", "registry.internal:5000")
    assert r["HOST-DOCKER-INSECURE-REGISTRY"].evidence[0].data["registries"] == ["registry.internal:5000"]
    check(r["HOST-DOCKER-SOCKET-PERMS"], Severity.HIGH, C, "stat_docker_sock", "666 root docker /var/run/docker.sock")
    check(r["HOST-DOCKER-ROOTFUL"], Severity.INFO, C, "docker_info", "name=seccomp")
    check(r["HOST-DOCKER-NO-USERNS-REMAP"], Severity.INFO, C, "docker_info", "SecurityOptions")
    check(r["HOST-DOCKER-ICC-ENABLED"], Severity.INFO, C, "read_file /etc/docker/daemon.json", "icc")
    assert [(t.name, t.version) for t in analysis.technologies] == [("Docker", "20.10.21")]
    assert any(n.startswith("2 running Docker container(s)") for n in analysis.notes)


def test_docker_hardened_tcp_with_tlsverify_is_clean() -> None:
    analysis = docker("hardened")
    assert analysis.findings == [] and analysis.notes == []
    assert [(t.name, t.version) for t in analysis.technologies] == [("Docker", "27.3.1")]


def test_docker_tcp_without_tlsverify_from_daemon_json_only() -> None:
    def run(daemon: str) -> dict[str, Finding]:
        return by_rule(analyze_docker(T, info_json=None, daemon_json=daemon, sock_stat=None))

    r = run('{"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"]}')
    assert set(r) == {"HOST-DOCKER-TCP-SOCKET"}
    check(r["HOST-DOCKER-TCP-SOCKET"], Severity.CRITICAL, C, "read_file /etc/docker/daemon.json", "tcp://0.0.0.0:2375",
          '"tlsverify": null')
    assert run('{"hosts": ["tcp://0.0.0.0:2376"], "tls": true, "tlsverify": false}')[
        "HOST-DOCKER-TCP-SOCKET"].severity is Severity.CRITICAL
    assert run('{"hosts": ["tcp://127.0.0.1:2375"]}')["HOST-DOCKER-TCP-SOCKET"].severity is Severity.HIGH
    assert run('{"hosts": ["tcp://0.0.0.0:2376"], "tlsverify": true}') == {}
    assert run('{"hosts": ["unix:///var/run/docker.sock", "fd://"]}') == {}


def test_docker_absent_unreadable_or_broken_input() -> None:
    absent = analyze_docker(T, info_json=None, daemon_json=None, sock_stat=None)
    assert absent.findings == [] and absent.notes == [] and absent.technologies == []
    broken = analyze_docker(T, info_json="{not json", daemon_json="[1, 2]", sock_stat="garbage\n")
    assert broken.findings == [] and len(broken.notes) == 2
    denied = analyze_docker(
        T, info_json='{"ServerVersion":"","ServerErrors":["permission denied while trying to connect to the '
                     'Docker daemon socket at unix:///var/run/docker.sock"]}', daemon_json=None, sock_stat=None)
    assert denied.findings == [] and denied.technologies == []
    assert denied.notes == ["Docker daemon could not be checked: needs root privileges or docker group."]


# -- os / web server inventory ---------------------------------------------------------------------------
def test_os_eol_insecure_is_potential() -> None:
    analysis = analyze_os(T, fx("insecure", "os_release.txt"), fx("insecure", "uname.txt"))
    r = by_rule(analysis)
    check(r["HOST-OS-EOL"], Severity.HIGH, P, "os_release", "VERSION_ID=\"18.04\"", "ID=ubuntu")
    assert "Ubuntu 18.04.6 LTS" in r["HOST-OS-EOL"].title and "ESM" in r["HOST-OS-EOL"].description
    assert [(t.name, t.version) for t in analysis.technologies] == [
        ("Linux kernel", "4.15.0-213-generic"), ("Ubuntu 18.04.6 LTS", "18.04")]


def test_os_hardened_supported_release() -> None:
    analysis = analyze_os(T, fx("hardened", "os_release.txt"), fx("hardened", "uname.txt"))
    assert analysis.findings == [] and analysis.notes == []
    assert [(t.name, t.version) for t in analysis.technologies] == [
        ("Linux kernel", "6.1.0-18-amd64"), ("Debian GNU/Linux 12 (bookworm)", "12")]


def test_os_release_parsing_and_eol_table() -> None:
    assert parse_os_release("# c\nID=debian\nVERSION_ID='10'\nbad line\nlower=x\n") == {"ID": "debian", "VERSION_ID": "10"}
    assert is_eol("debian", "10") and is_eol("debian", "9") and not is_eol("debian", "11")
    assert is_eol("ubuntu", "16.04") and not is_eol("ubuntu", "22.04") and not is_eol("ubuntu", "24.04")
    assert is_eol("centos", "7") and is_eol("centos", "8") and not is_eol("rhel", "8.9")
    assert not is_eol("arch", "") and not is_eol("alpine", "3.5")
    unknown = analyze_os(T, "FOO=bar\n", None)
    assert unknown.findings == [] and unknown.technologies == [] and len(unknown.notes) == 1
    assert analyze_os(T, None, None).notes == []
    sid = analyze_os(T, 'PRETTY_NAME="Debian GNU/Linux forky/sid"\nID=debian\n', None)  # no VERSION_ID
    assert sid.findings == [] and sid.technologies[0].version is None


def test_web_server_inventory() -> None:
    analysis = analyze_web_servers(
        {"/etc/nginx/nginx.conf", "/etc/apache2/apache2.conf"},
        {"nginx_version": "\n" + fx("insecure", "nginx_version.stderr.txt"), "apache_version": "\n"},
    )
    assert [(t.name, t.version, t.confidence) for t in analysis.technologies] == [
        ("NGINX", "1.14.0", Confidence.HIGH), ("Apache HTTP Server", None, Confidence.MEDIUM)]
    assert analysis.findings == [] and len(analysis.notes) == 2
    assert "--config /etc/nginx`" in analysis.notes[0] and "--config /etc/apache2`" in analysis.notes[1]
    assert analyze_web_servers(set(), {"nginx_version": "nginx version: nginx/1.2.3"}).technologies == []
    httpd = analyze_web_servers({"/etc/httpd/conf/httpd.conf"}, {"httpd_version": "Server version: Apache/2.4.57 (Rocky)"})
    assert httpd.technologies[0].version == "2.4.57" and "--config /etc/httpd`" in httpd.notes[0]


# -- cross-cutting -------------------------------------------------------------------------------------
def test_evidence_snippets_are_redacted_and_bounded() -> None:
    lines = "\n".join(f"tcp   LISTEN 0      80             0.0.0.0:{p}       0.0.0.0:*" for p in
                      (21, 23, 111, 445, 2375, 2376, 2379, 3306, 5432, 5900, 6379, 9200, 10250, 11211, 27017))
    f = analyze_services(T, listening=lines, units=None).findings[0]
    assert len((f.evidence[0].snippet or "").splitlines()) <= 20
    info = '{"ServerVersion":"24.0","Warnings":["WARNING: API is accessible on http://0.0.0.0:2375 without encryption. password=hunter2hunter2"]}'
    dump = analyze_docker(T, info_json=info, daemon_json=None, sock_stat=None).findings[0].model_dump_json()
    assert "hunter2hunter2" not in dump and "[REDACTED]" in dump
