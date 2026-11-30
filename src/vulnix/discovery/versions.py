"""Version evidence helpers for discovery: exact-pin recognition and single-package lockfile lookups.

Deliberately minimal and independent of the dependency scanner: each ``*_version`` function finds ONE
package's resolved version in one lockfile format and returns None when it is absent or the file is
malformed. Nothing here ever guesses a version; ranges are reported as constraints by the callers.
"""

from __future__ import annotations

import json
import re
import tomllib

_NUMERIC = re.compile(
    r"^v?(\d+(?:\.\d+)*)((?:[-+]|\.?(?:a|b|rc|post|dev|RELEASE|Final|GA))[0-9A-Za-z.+-]*)?$"
)


def exact_version(spec: str | None, *, min_parts: int = 2) -> str | None:
    """The version when ``spec`` is a plain version literal (no range operator, no wildcard), else None."""
    if not spec:
        return None
    spec = spec.strip()
    m = _NUMERIC.match(spec)
    if not m or len(m.group(1).split(".")) < min_parts:
        return None
    return spec.lstrip("v")


def python_pin(spec: str | None) -> str | None:
    """'==4.2.0' / '===4.2.0' -> '4.2.0'. Ranges, wildcards and multi-clause specifiers -> None."""
    if not spec:
        return None
    m = re.fullmatch(r"={2,3}\s*([0-9][0-9A-Za-z.!+_-]*)", spec.strip())
    return m.group(1) if m else None


def norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _json(text: str) -> dict:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise TypeError("not a JSON object")
    return data


def npm_lock_version(text: str, name: str) -> str | None:
    """package-lock.json / npm-shrinkwrap.json (v1 'dependencies' and v2/v3 'packages')."""
    data = _json(text)
    for section, key in (("packages", f"node_modules/{name}"), ("dependencies", name)):
        entry = (data.get(section) or {}).get(key)
        if isinstance(entry, dict) and isinstance(entry.get("version"), str):
            return entry["version"]
    return None


def yarn_lock_version(text: str, name: str) -> str | None:
    """yarn.lock v1 ('version "1.2.3"') and Berry ('version: 1.2.3'). First matching block wins."""
    header = re.compile(rf'^"?{re.escape(name)}@[^\n]*:\s*$')
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line[:1] in (" ", "\t", "#") or not header.match(line):
            continue
        for body in lines[i + 1 : i + 12]:
            if body and body[0] not in " \t":
                break
            m = re.match(r'\s+version:?\s+"?([^"\s]+)"?\s*$', body)
            if m:
                return m.group(1)
    return None


def pnpm_lock_version(text: str, name: str) -> str | None:
    """pnpm-lock.yaml: importer entry ('name:' + 'version: 1.2.3') or package key '/name@1.2.3'."""
    esc = re.escape(name)
    m = re.search(rf"^\s+'?{esc}'?:\s*\n\s+specifier:[^\n]*\n\s+version:\s*'?(\d[^\s'(]*)", text, re.MULTILINE)
    if not m:
        m = re.search(rf"^\s+'?/?{esc}[@/](\d[^\s:'(_]*)", text, re.MULTILINE)
    if not m:
        m = re.search(rf"^\s+'?{esc}'?:\s*'?(\d+\.[^\s'(_]*)", text, re.MULTILINE)  # lockfile v5 importers
    return m.group(1) if m else None


def toml_package_version(text: str, name: str) -> str | None:
    """poetry.lock, uv.lock and Cargo.lock share the '[[package]] name/version' layout."""
    wanted = norm_py(name)
    for pkg in tomllib.loads(text).get("package", []):
        if isinstance(pkg, dict) and norm_py(str(pkg.get("name", ""))) == wanted:
            version = pkg.get("version")
            return version if isinstance(version, str) else None
    return None


def pipfile_lock_version(text: str, name: str) -> str | None:
    data = _json(text)
    wanted = norm_py(name)
    for section in ("default", "develop"):
        for pkg, entry in (data.get(section) or {}).items():
            if norm_py(pkg) == wanted and isinstance(entry, dict):
                return python_pin(entry.get("version"))
    return None


def composer_lock_version(text: str, name: str) -> str | None:
    data = _json(text)
    for section in ("packages", "packages-dev"):
        for pkg in data.get(section) or []:
            if isinstance(pkg, dict) and str(pkg.get("name", "")).lower() == name.lower():
                version = pkg.get("version")
                return exact_version(version, min_parts=1) if isinstance(version, str) else None
    return None


def gemfile_lock_version(text: str, name: str) -> str | None:
    m = re.search(rf"^ {{4}}{re.escape(name)} \(([0-9][^)\s]*)\)\s*$", text, re.MULTILINE)
    return m.group(1) if m else None


def go_mod_info(text: str) -> tuple[str | None, str | None, dict[str, str]]:
    """(module path, 'go' directive, {required module: version without the leading 'v'})."""
    module = go = None
    requires: dict[str, str] = {}
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if in_block:
            if line == ")":
                in_block = False
                continue
            parts = line.split()
        elif line.startswith("module "):
            module = line.split(None, 1)[1].strip('"')
            continue
        elif re.match(r"go\s+\d", line):
            go = line.split()[1]
            continue
        elif re.match(r"require\s*\($", line):
            in_block = True
            continue
        elif line.startswith("require "):
            parts = line.split()[1:]
        else:
            continue
        if len(parts) >= 2 and parts[1].startswith("v"):
            requires[parts[0]] = parts[1][1:]
    return module, go, requires
