"""Operating system identification and end-of-life check, plus installed web server versions.

Detects: distribution and kernel (inventory), releases that are past upstream end of life according to a
small hand-maintained table (HOST-OS-EOL, POTENTIAL: the table is dated and paid extended support such as
Ubuntu ESM cannot be seen from here). Limits: only Debian, Ubuntu, CentOS and RHEL are in the table.
"""

from __future__ import annotations

import re

from vulnix.models import Confidence, FindingStatus, Severity, TechEvidence, Technology
from vulnix.scanners.host.analyzers.base import Analysis, host_finding

EOL_TABLE_DATE = "2026-11"
# distro id -> (highest end-of-life major release, or explicit versions), reference
_EOL_MAX_MAJOR = {"debian": 10, "centos": 8, "rhel": 6}
_EOL_EXACT = {"ubuntu": {"12.04", "14.04", "16.04", "18.04"}}
_REFS = {
    "debian": "https://www.debian.org/releases/",
    "ubuntu": "https://ubuntu.com/about/release-cycle",
    "centos": "https://www.centos.org/centos-linux-eol/",
    "rhel": "https://access.redhat.com/support/policy/updates/errata",
}


def parse_os_release(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and re.fullmatch(r"[A-Z0-9_]+", key):
            out[key] = value.strip().strip("\"'")
    return out


def is_eol(distro_id: str, version_id: str) -> bool:
    if version_id in _EOL_EXACT.get(distro_id, ()):
        return True
    major = re.match(r"\d+", version_id)
    return bool(major) and distro_id in _EOL_MAX_MAJOR and int(major.group()) <= _EOL_MAX_MAJOR[distro_id]


def analyze_os(target: str, os_release: str | None, uname: str | None) -> Analysis:
    result = Analysis()
    if uname and (m := re.match(r"Linux\s+(\S+)", uname.strip())):
        result.technologies.append(Technology(
            name="Linux kernel", category="server", version=m.group(1), version_source="uname -srm",
            confidence=Confidence.HIGH, evidence=[TechEvidence(source="config", detail=uname.strip()[:120])],
        ))
    info = parse_os_release(os_release or "")
    distro_id, version_id = info.get("ID", "").lower(), info.get("VERSION_ID", "")
    name = info.get("PRETTY_NAME") or info.get("NAME")
    if not name:
        if os_release is not None:
            result.notes.append("Host OS could not be identified: /etc/os-release has no NAME or PRETTY_NAME.")
        return result
    result.technologies.append(Technology(
        name=name, category="server", version=version_id or None,
        version_source="/etc/os-release" if version_id else None, confidence=Confidence.HIGH,
        evidence=[TechEvidence(source="config", detail=f"os-release ID={distro_id} VERSION_ID={version_id}",
                               file="/etc/os-release")],
    ))
    if is_eol(distro_id, version_id):
        lines = [ln for ln in (os_release or "").splitlines() if ln.startswith(("ID=", "VERSION_ID=", "PRETTY_NAME="))]
        result.findings.append(host_finding(
            "HOST-OS-EOL", f"Operating system release appears to be end-of-life: {name}", Severity.HIGH, target,
            command="os_release", lines=lines, status=FindingStatus.POTENTIAL, confidence=Confidence.MEDIUM,
            cwe="CWE-1104", refs=[_REFS[distro_id]],
            description=(
                f"/etc/os-release reports {name} (ID={distro_id}, VERSION_ID={version_id}). According to the "
                f"end-of-life table built into Vulnix (dated {EOL_TABLE_DATE}) this release no longer receives "
                "standard security updates. Paid extended support (for example Ubuntu ESM or an ELS contract) "
                "cannot be detected from here, so verify the support status."
            ),
            impact="Vulnerabilities published after end of life stay unpatched in the kernel and system packages.",
            remediation="Upgrade to a supported release, or confirm that an extended-support subscription is active.",
        ))
    return result


_WEB = [
    # (display name, config file, version command id, version regex)
    ("NGINX", "/etc/nginx/nginx.conf", "nginx_version", re.compile(r"nginx/(\d+(?:\.\d+)+)")),
    ("Apache HTTP Server", "/etc/apache2/apache2.conf", "apache_version", re.compile(r"Apache/(\d+(?:\.\d+)+)")),
    ("Apache HTTP Server", "/etc/httpd/conf/httpd.conf", "httpd_version", re.compile(r"Apache/(\d+(?:\.\d+)+)")),
]
WEB_CONFIG_FILES = [w[1] for w in _WEB]


def analyze_web_servers(readable_configs: set[str], version_outputs: dict[str, str]) -> Analysis:
    """Inventory installed web servers. ``version_outputs`` maps a version command id to its output text."""
    result = Analysis()
    for name, config, command, pattern in _WEB:
        if config not in readable_configs:
            continue
        m = pattern.search(version_outputs.get(command, ""))
        result.technologies.append(Technology(
            name=name, category="server", version=m.group(1) if m else None,
            version_source=f"host command '{command}'" if m else None,
            confidence=Confidence.HIGH if m else Confidence.MEDIUM,
            evidence=[TechEvidence(source="config", detail=f"{config} is present and readable", file=config)],
        ))
        directory = config.rsplit("/", 2)[0] if config.endswith("httpd.conf") else config.rsplit("/", 1)[0]
        result.notes.append(
            f"{name} configuration found at {config}; the host audit does not analyze it. "
            f"Run `vulnix scan server --config {directory}` on the host for the full configuration audit."
        )
    return result
