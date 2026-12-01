"""File permission rules (INFRA-PERM-*), POSIX only. Pure: takes a path and its mode bits.

Limits: modes are those of the scanned checkout (git only preserves the executable bit), so findings
describe this copy of the files, not a deployed server; ACLs and ownership are not considered.
"""

from __future__ import annotations

import re
import stat

from vulnix.models import EvidenceType, Finding, Severity
from vulnix.scanners.infrastructure.common import make_finding

_REF = "https://cwe.mitre.org/data/definitions/732.html"
_CONFIG_SUFFIXES = (".sh", ".bash", ".py", ".rb", ".pl", ".php", ".js", ".yml", ".yaml", ".json", ".toml", ".ini",
                    ".conf", ".cfg", ".env", ".tf", ".tfvars")
_CONFIG_NAMES = {"dockerfile", "containerfile", "makefile", "jenkinsfile"}
_KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
_ENV_EXAMPLE = re.compile(r"(?i)\.(example|sample|template|dist|defaults?)$")


def is_env_file(name: str) -> bool:
    low = name.lower()
    return low == ".env" or low.startswith(".env.") or low.endswith(".env")


def is_config_or_script(name: str) -> bool:
    low = name.lower()
    return low in _CONFIG_NAMES or low.startswith("dockerfile.") or low.endswith(_CONFIG_SUFFIXES) or is_env_file(low)


def is_key_material(name: str) -> bool:
    """Files that hold credentials by name alone (.pem/.key files need a content check by the caller)."""
    low = name.lower()
    return low in _KEY_NAMES or (is_env_file(low) and not _ENV_EXAMPLE.search(low))


# Filesystems whose mode bits are synthesised by the driver (everything shows as 0777): judging them is noise.
_NON_POSIX_FS = ("fuseblk", "ntfs", "ntfs3", "vfat", "exfat", "msdos", "cifs", "smb3", "smbfs", "9p", "drvfs", "hfsplus", "iso9660")


def filesystem_type(path: str) -> str | None:
    """Filesystem type of the mount holding ``path`` (Linux), or None when it cannot be determined."""
    import os

    try:
        real = os.path.realpath(path)
        best, fstype = "", None
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                left, _, right = line.partition(" - ")
                fields = left.split()
                if len(fields) < 5 or not right:
                    continue
                mount = fields[4].replace("\\040", " ")
                if (real == mount or real.startswith(mount.rstrip("/") + "/")) and len(mount) >= len(best):
                    best, fstype = mount, right.split()[0]
        return fstype
    except OSError:
        return None


def modes_are_meaningful(path: str) -> bool:
    fstype = filesystem_type(path)
    return fstype is None or fstype.split(".")[0] not in _NON_POSIX_FS


def analyze_permissions(rel: str, mode: int) -> list[Finding]:
    """Check the permission bits of one regular file. ``mode`` is ``st_mode``."""
    name = rel.rsplit("/", 1)[-1]
    octal = f"{stat.S_IMODE(mode):04o}"
    findings: list[Finding] = []

    def add(rule: str, title: str, severity: Severity, description: str, remediation: str, impact: str) -> None:
        findings.append(make_finding(
            f"INFRA-PERM-{rule}", title, severity, rel, 1, "", description=description, impact=impact,
            remediation=remediation, cwe=("CWE-732",), refs=(_REF,), snippet=f"mode {octal}",
            data={"mode": octal}, evidence_type=EvidenceType.FILE,
        ))

    if mode & stat.S_IWOTH and is_config_or_script(name):
        add("WORLD-WRITABLE", f"{name} is world-writable (mode {octal})", Severity.MEDIUM,
            f"The configuration/script file has mode {octal}: any local user can modify it.",
            "Remove the write bit for others, for example chmod o-w (typically 644 or 640).",
            "A local user or a compromised low-privilege process can alter configuration or code that other "
            "users execute.")
    # Only SSH private keys: OpenSSH itself refuses a key that others can read, so this is a real
    # misconfiguration wherever the file sits. For .env and PEM files, group/other-readable is simply the
    # mode every checkout gets from git and the umask; it says nothing about a deployed server, and the
    # secret itself is reported by the secrets module.
    if name.lower() in _KEY_NAMES and mode & (stat.S_IRGRP | stat.S_IROTH):
        world = bool(mode & stat.S_IROTH)
        add("KEY-READABLE", f"{name} is readable by " + ("other users" if world else "its group")
            + f" (mode {octal})", Severity.MEDIUM if world else Severity.LOW,
            f"The file is an SSH private key and has mode {octal}.",
            "Restrict it to the owner: chmod 600.",
            "Other local accounts can read the key.")
    return findings
