"""Installed-package inventory and pending updates as stated by the package manager.

Detects: HOST-PENDING-SECURITY-UPDATES (apt lists upgradable packages from a ``-security`` suite),
HOST-PENDING-UPDATES (other upgradable packages), HOST-NO-UNATTENDED-UPGRADES.

Limits, by design: distro package versions are NOT matched against upstream CVE version ranges.
Distributions backport security fixes without changing the upstream version, so such matching reports
patched packages as vulnerable. Only what the package manager itself states is reported. rpm systems get
an inventory count only (no pending-update check).
"""

from __future__ import annotations

import re

from vulnix.models import Confidence, FindingStatus, Severity
from vulnix.scanners.host.analyzers.base import Analysis, host_finding

MAX_LISTED = 30
_UPGRADABLE_RE = re.compile(r"^(\S+?)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: ([^\]]+)\]")
_PERIODIC_RE = re.compile(r'^\s*APT::Periodic::Unattended-Upgrade\s+"?(\d+)"?\s*;', re.MULTILINE)
_APT_REF = "https://wiki.debian.org/UnattendedUpgrades"
NO_CVE_MATCH_NOTE = (
    "inventory only: distro package versions are not matched against upstream CVE ranges because "
    "distributions backport fixes; pending updates are taken from the package manager instead"
)


def parse_dpkg_list(text: str) -> list[tuple[str, str]]:
    """``Package\\tVersion\\tStatus`` lines -> installed (name, version) pairs."""
    out = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[0] and parts[2].strip() == "install ok installed":
            out.append((parts[0], parts[1]))
    return out


def parse_rpm_list(text: str) -> list[tuple[str, str]]:
    return [(p[0], p[1]) for line in text.splitlines() if len(p := line.split("\t")) == 2 and p[0] and p[1]]


def parse_apt_upgradable(text: str) -> list[tuple[str, str, str, str]]:
    """``apt list --upgradable`` lines -> (name, suites, candidate, current)."""
    return [m.groups() for line in text.splitlines() if (m := _UPGRADABLE_RE.match(line.strip()))]  # type: ignore[misc]


def _listing(pkgs: list[tuple[str, str, str, str]]) -> list[str]:
    lines = [f"{name}: {current} -> {candidate} ({suites})" for name, suites, candidate, current in pkgs[:MAX_LISTED]]
    if len(pkgs) > MAX_LISTED:
        lines.append(f"... and {len(pkgs) - MAX_LISTED} more")
    return lines


def analyze_packages(
    target: str, *, dpkg_list: str | None, rpm_list: str | None, apt_upgradable: str | None,
    auto_upgrades: str | None,
) -> Analysis:
    result = Analysis()
    dpkg = parse_dpkg_list(dpkg_list or "")
    rpm = parse_rpm_list(rpm_list or "")
    if dpkg:
        result.notes.append(f"{len(dpkg)} dpkg packages installed ({NO_CVE_MATCH_NOTE}).")
    if rpm:
        result.notes.append(f"{len(rpm)} rpm packages installed ({NO_CVE_MATCH_NOTE}).")

    pending = parse_apt_upgradable(apt_upgradable or "")
    security = [p for p in pending if any(s.endswith("-security") for s in p[1].split(","))]
    other = [p for p in pending if p not in security]
    if security:
        listing = _listing(security)
        result.findings.append(host_finding(
            "HOST-PENDING-SECURITY-UPDATES", f"{len(security)} security update(s) pending", Severity.MEDIUM, target,
            command="apt_upgradable", lines=listing, cwe="CWE-1395", refs=["https://www.debian.org/security/"],
            data={"count": len(security), "packages": [p[0] for p in security[:MAX_LISTED]]},
            description=(
                f"The package manager lists {len(security)} upgradable package(s) from a security suite "
                "(current -> candidate): " + "; ".join(listing) + ". Which vulnerabilities these updates fix was "
                "not evaluated."
            ),
            impact="Security fixes already published by the distribution are not installed on this host.",
            remediation="Install the pending updates (apt update && apt upgrade) and restart affected services.",
        ))
    if other:
        listing = _listing(other)
        result.findings.append(host_finding(
            "HOST-PENDING-UPDATES", f"{len(other)} package update(s) pending", Severity.INFO, target,
            command="apt_upgradable", lines=listing, data={"count": len(other)},
            description=f"The package manager lists {len(other)} upgradable package(s) outside the security suites.",
            impact="Informational: bug-fix updates are available.",
            remediation="Apply the updates in the next maintenance window.",
        ))

    if dpkg:  # unattended-upgrades only exists on dpkg/apt systems
        if not any(name == "unattended-upgrades" for name, _ in dpkg):
            result.findings.append(host_finding(
                "HOST-NO-UNATTENDED-UPGRADES", "Automatic security updates are not installed", Severity.LOW, target,
                command="dpkg_list", lines=["(package unattended-upgrades is not in the installed package list)"],
                refs=[_APT_REF],
                description="The unattended-upgrades package is not installed, so security updates are applied "
                            "only when someone installs them by hand (unless another mechanism is in place).",
                impact="Security fixes may stay uninstalled for long periods.",
                remediation="Install and enable unattended-upgrades, or document the alternative patch process.",
            ))
        elif auto_upgrades is None or not (m := _PERIODIC_RE.search(auto_upgrades)) or m.group(1) == "0":
            shown = [ln for ln in (auto_upgrades or "").splitlines() if "Periodic" in ln]
            result.findings.append(host_finding(
                "HOST-NO-UNATTENDED-UPGRADES", "Automatic security updates do not appear to be enabled",
                Severity.INFO, target, command="unattended", refs=[_APT_REF],
                lines=shown or ["(/etc/apt/apt.conf.d/20auto-upgrades is absent or unreadable)"],
                status=FindingStatus.POTENTIAL, confidence=Confidence.MEDIUM,
                description="unattended-upgrades is installed, but /etc/apt/apt.conf.d/20auto-upgrades does not "
                            'set APT::Periodic::Unattended-Upgrade to a non-zero value. Another apt.conf.d file '
                            "may enable it; only this file was read.",
                impact="Security fixes may stay uninstalled for long periods.",
                remediation='Set APT::Periodic::Unattended-Upgrade "1"; (dpkg-reconfigure unattended-upgrades).',
            ))
    return result
