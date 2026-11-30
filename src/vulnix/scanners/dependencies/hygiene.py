"""Dependency hygiene: supply-chain weaknesses visible in manifests, lockfiles and package-manager config.

Pure analysis: ``analyze_hygiene`` takes the parsed inventory and the text of the manifest, lockfile
and configuration files (scan-root-relative path -> text) and returns findings. Nothing is fetched
and no package manager is run.

Rules
* DEP-NO-LOCKFILE       a manifest declares dependencies but no lockfile of its ecosystem sits next to it
* DEP-UNPINNED          requirements entries without ``==``; ``*`` / ``latest`` / empty constraints elsewhere
* DEP-INSECURE-SOURCE   a package, registry or VCS URL uses ``http://`` or ``git://``
* DEP-VCS-OR-URL-SOURCE a dependency comes from git, a URL or a local path instead of a registry
* DEP-CONFUSION-RISK    configuration that mixes a private source with the public registry
* DEP-MISSING-INTEGRITY package-lock entries resolved from a registry without ``integrity``

Limits: DEP-CONFUSION-RISK is raised from configuration evidence only (never from package names) and
is POTENTIAL, because whether a private registry proxies the public one is not visible in a
repository. Only project-level configuration that was passed in ``files`` is seen (no user-level
``~/.npmrc`` or environment variables such as ``PIP_EXTRA_INDEX_URL``). pyproject index tables
(``[[tool.uv.index]]``, ``[[tool.poetry.source]]``) are not evaluated. Maven has no lockfile
convention, so pom.xml is exempt from DEP-NO-LOCKFILE; go.mod and packages.config pin exact versions
themselves. A lockfile format the parsers do not read (for example ``bun.lockb``) only counts when it
is present in ``files``.
"""

from __future__ import annotations

import fnmatch
import json
import posixpath
import re
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlsplit

from vulnix.models import (
    Category,
    Component,
    Confidence,
    Dependency,
    Ecosystem,
    Evidence,
    EvidenceType,
    Finding,
    FindingStatus,
    Severity,
)
from vulnix.scanners.dependencies import parsers
from vulnix.scanners.dependencies.parsers.common import VCS_PREFIXES, clean_url

# Extra (non-manifest) file names the scanner should read into ``files``.
HYGIENE_CONFIG_FILES: tuple[str, ...] = (".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", "pip.ini")

MAX_LISTED = 20
_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
_PY_LOCKS = ("poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock")
# manifest name or glob -> (label, lockfile names, lockfile may sit in a parent directory (workspaces))
_MANIFEST_LOCKS: tuple[tuple[str, str, tuple[str, ...], bool], ...] = (
    ("package.json", "npm", _NPM_LOCKS, True),
    ("pyproject.toml", "Python", _PY_LOCKS, True),
    ("composer.json", "Composer", ("composer.lock",), False),
    ("cargo.toml", "Cargo", ("cargo.lock",), True),
    ("build.gradle", "Gradle", ("gradle.lockfile",), False),
    ("build.gradle.kts", "Gradle", ("gradle.lockfile",), False),
    ("*.csproj", "NuGet", ("packages.lock.json",), False),
    ("*.fsproj", "NuGet", ("packages.lock.json",), False),
    ("*.vbproj", "NuGet", ("packages.lock.json",), False),
)
_FLOATING = {"", "*", "x", "latest", "latest.release", "latest.integration", "release", "+", ">=0", ">=0.0.0"}
_EMPTY_IS_FLOATING = {Ecosystem.NPM, Ecosystem.PYPI, Ecosystem.PACKAGIST, Ecosystem.CRATES}
_PLAINTEXT = re.compile(r"^(?:[a-z]+\+)?(?:http|git)://", re.IGNORECASE)
_URL = re.compile(r"""(?:[a-z]+\+)?[a-z][a-z0-9+.-]*://[^\s"'<>]+""", re.IGNORECASE)
_GIT_URL = re.compile(r"\.git(?:[#?@]|$)")
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}
_NPM_DEFAULT_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com"}
_PIP_OPTION = re.compile(r"^\s*(--extra-index-url|--index-url|-i|--find-links|-f)(?:\s+|=)\s*(\S+)")
_INI_KEY = re.compile(r"^([A-Za-z][A-Za-z-]*)\s*[=:]\s*(.*)$")
_NPMRC = re.compile(r"^\s*((?:@[^:=\s]+:)?registry)\s*=\s*(\S+)\s*$")
_YARNRC = re.compile(r"""^\s*(npmRegistryServer|registry)\s*:?\s+["']?([^"'\s]+)""")
_QUERY = re.compile(r"\?[^\s\"'#]*")

_REF_LOCK = "https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-03-Dependency-Chain-Abuse"
_REF_CONFUSION = "https://cwe.mitre.org/data/definitions/427.html"
_REF_PIP = "https://pip.pypa.io/en/stable/cli/pip_install/#cmdoption-extra-index-url"
_REF_NPM_LOCK = "https://docs.npmjs.com/cli/configuring-npm/package-lock-json"


# ----------------------------------------------------------------------------------------- helpers

def _dir(path: str) -> str:
    return posixpath.dirname(path)


def _base(path: str) -> str:
    return posixpath.basename(path).lower()


def _within(path: str, directory: str) -> bool:
    """True when ``path`` lies in ``directory`` or below it (``""`` is the scan root)."""
    return not directory or _dir(path) == directory or _dir(path).startswith(directory + "/")


def _safe(text: str) -> str:
    """A config line / URL fit for evidence: URL credentials and query strings removed."""
    return _QUERY.sub("", clean_url(text.strip()) or "")[:300]


def _host(url: str) -> str:
    target = url.split("+", 1)[1] if re.match(r"^[a-z]+\+", url, re.IGNORECASE) else url
    if target.startswith("//"):  # .npmrc style //host/path
        target = "https:" + target
    try:
        return (urlsplit(target).hostname or "").lower()
    except ValueError:
        return ""


def _is_plaintext(url: str | None) -> bool:
    return bool(url) and bool(_PLAINTEXT.match(url)) and _host(url) not in _LOOPBACK


def _listed(names: Iterable[str]) -> dict[str, Any]:
    ordered = list(dict.fromkeys(names))
    return {"count": len(ordered), "packages": ordered[:MAX_LISTED], "truncated": len(ordered) > MAX_LISTED}


def _names(names: list[str]) -> str:
    shown = ", ".join(names[:5])
    return shown + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def _lines(text: str) -> Iterable[tuple[int, str]]:
    return enumerate(text.splitlines(), 1)


def _finding(
    rule: str, title: str, severity: Severity, path: str, line: int | None, description: str, impact: str,
    remediation: str, *, evidence: str, data: dict[str, Any], status: FindingStatus = FindingStatus.CONFIRMED,
    cwe: str | None = None, ecosystem: str | None = None, snippet: str | None = None, references: tuple[str, ...] = (),
) -> Finding:
    return Finding(
        rule_id=rule, title=title, category=Category.DEPENDENCY, component=Component.DEPENDENCY, severity=severity,
        confidence=Confidence.HIGH if status is FindingStatus.CONFIRMED else Confidence.MEDIUM, status=status,
        target=path, cwe_ids=[cwe] if cwe else [], ecosystem=ecosystem, description=description, impact=impact,
        remediation=remediation, references=list(references),
        evidence=[Evidence(
            type=EvidenceType.MANIFEST, description=evidence, file=path, line=line, snippet=snippet,
            redacted=snippet is not None, data=data,
        )],
    )


def _by_file(deps: Iterable[Dependency]) -> dict[str, list[Dependency]]:
    grouped: dict[str, list[Dependency]] = {}
    for dep in deps:
        grouped.setdefault(dep.source_file, []).append(dep)
    return grouped


def _first_line(deps: Iterable[Dependency]) -> int | None:
    return min((d.line for d in deps if d.line), default=None)


def _is_requirements(path: str) -> bool:
    return parsers.is_requirements_file(posixpath.basename(path), path)


def _source_of(dep: Dependency) -> str | None:
    """The git / URL / path source of a dependency that does not come from a package registry."""
    for value in (dep.registry, dep.constraint):
        if value and (value.startswith(VCS_PREFIXES) or _GIT_URL.search(value)):
            return value
    if dep.version is None and dep.constraint and "://" in dep.constraint:
        return dep.constraint
    return None


# ------------------------------------------------------------------------------------------- rules

def _no_lockfile(deps: list[Dependency], files: dict[str, str]) -> list[Finding]:
    grouped = _by_file(deps)
    present = {path.lower() for path in (*files, *grouped)}
    pinned_requirements = {
        _dir(path) for path, entries in grouped.items()
        if _is_requirements(path) and entries and all(d.version for d in entries)
    }
    out: list[Finding] = []
    for path in sorted(grouped):
        declared = [d for d in grouped[path] if not d.locked]
        spec = next((s for s in _MANIFEST_LOCKS if fnmatch.fnmatchcase(_base(path), s[0])), None)
        if spec is None or not declared:
            continue
        _, label, locks, parents_ok = spec
        directory = _dir(path)
        candidates = [directory]
        while parents_ok and candidates[-1]:
            candidates.append(_dir(candidates[-1]))
        if any(posixpath.join(d, lock).lower() in present for d in candidates for lock in locks):
            continue
        if label == "Python" and directory in pinned_requirements:
            continue  # pip-compile style: a fully pinned requirements file plays the lockfile role
        out.append(_finding(
            "DEP-NO-LOCKFILE", f"{label} manifest without a lockfile", Severity.LOW, path, _first_line(declared),
            f"{path} declares {len(declared)} dependencies but no {label} lockfile "
            f"({', '.join(locks[:4])}) was found in the same directory"
            + (" or a parent directory" if parents_ok else "")
            + ". The versions that would actually be installed cannot be determined or verified from the source tree.",
            "Every install resolves versions afresh, so builds are not reproducible, a newly published (possibly "
            "malicious or vulnerable) release can be picked up without any change in the repository, and "
            "vulnerability matching for this project is limited to declared ranges.",
            f"Generate the {label} lockfile, commit it, and install from it in CI and production "
            "(for example `npm ci`, `composer install`, `cargo build --locked`).",
            evidence=f"manifest with {len(declared)} declared dependencies and no lockfile",
            data={"dependencies": len(declared), "expected_lockfiles": list(locks)},
            ecosystem=declared[0].ecosystem.value, references=(_REF_LOCK,),
        ))
    return out


def _is_unpinned(dep: Dependency, requirements: bool) -> bool:
    if dep.locked or dep.version or _source_of(dep):
        return False
    if requirements:
        return True  # no '==' pin
    if dep.constraint is None:
        return dep.ecosystem in _EMPTY_IS_FLOATING
    return dep.constraint.strip().lower() in _FLOATING


def _unpinned(deps: list[Dependency]) -> list[Finding]:
    out: list[Finding] = []
    for path, entries in sorted(_by_file(deps).items()):
        requirements = _is_requirements(path)
        loose = [d for d in entries if _is_unpinned(d, requirements)]
        if not loose:
            continue
        names = [d.name for d in loose]
        what = "are not pinned with '=='" if requirements else "accept any version ('*', 'latest' or no constraint)"
        out.append(_finding(
            "DEP-UNPINNED", "Dependencies without a pinned version", Severity.LOW, path, _first_line(loose),
            f"{len(names)} dependencies in {path} {what}: {_names(names)}.",
            "The installed version depends on when the install runs. A compromised or vulnerable new release is "
            "pulled in automatically, and the version in use cannot be matched against advisories.",
            "Pin exact versions (`name==1.2.3`, ideally with `--hash`) or keep ranges in the manifest and commit a "
            "lockfile that records the resolved versions.",
            evidence="unpinned dependency declarations",
            data={**_listed(names), "constraints": {d.name: d.constraint or "" for d in loose[:MAX_LISTED]}},
            ecosystem=loose[0].ecosystem.value, references=(_REF_LOCK,),
        ))
    return out


def _config_urls(path: str, text: str) -> list[tuple[int, str, str]]:
    """(line, setting, url) for every package-source URL configured in a config / requirements file."""
    base = _base(path)
    found: list[tuple[int, str, str]] = []
    if _is_requirements(path):
        for number, line in _lines(text):
            match = _PIP_OPTION.match(line)
            if match:
                found.append((number, match.group(1), match.group(2)))
    elif base in ("pip.conf", "pip.ini"):
        key = ""
        for number, line in _lines(text):
            match = _INI_KEY.match(line)
            if match:
                key, value = match.group(1).lower(), match.group(2)
            elif line[:1] in (" ", "\t") and key:
                value = line  # continuation line of a multi-value option
            else:
                key, value = "", ""
            if key in ("index-url", "extra-index-url", "find-links"):
                found.extend((number, key, url) for url in _URL.findall(value))
    elif base == ".npmrc":
        for number, line in _lines(text):
            match = _NPMRC.match(line)
            if match:
                found.append((number, match.group(1), match.group(2).strip("\"'")))
    elif base in (".yarnrc", ".yarnrc.yml"):
        for number, line in _lines(text):
            match = _YARNRC.match(line)
            if match:
                found.append((number, match.group(1), match.group(2)))
    elif base == "composer.json":
        for number, line in _lines(text):
            match = re.match(r'^\s*"url"\s*:\s*"([^"]+)"', line)
            if match:
                found.append((number, "repositories.url", match.group(1)))
    return found


def _insecure_sources(deps: list[Dependency], files: dict[str, str]) -> list[Finding]:
    entries: dict[str, list[dict[str, Any]]] = {}
    for dep in deps:
        url = next((u for u in (dep.registry, dep.constraint) if _is_plaintext(u)), None)
        if url:
            entries.setdefault(dep.source_file, []).append({"package": dep.name, "url": _safe(url), "line": dep.line})
    for path, text in files.items():
        for line, setting, url in _config_urls(path, text):
            if _is_plaintext(url):
                entries.setdefault(path, []).append({"setting": setting, "url": _safe(url), "line": line})
    out: list[Finding] = []
    for path in sorted(entries):
        found = sorted(entries[path], key=lambda e: e["line"] or 0)
        hosts = sorted({_host(e["url"]) for e in found if _host(e["url"])})
        out.append(_finding(
            "DEP-INSECURE-SOURCE", "Packages fetched over a plaintext transport", Severity.MEDIUM, path,
            found[0]["line"],
            f"{len(found)} package source URL(s) in {path} use http:// or git://, which provide neither "
            f"encryption nor server authentication (hosts: {', '.join(hosts[:5]) or 'unknown'}).",
            "Anyone on the network path between the build and the package source can replace the downloaded code "
            "(where no integrity hash is enforced) and can observe which packages are fetched.",
            "Use https:// (or ssh:// for git) for every registry, index and repository URL and regenerate the "
            "lockfile so the resolved URLs are updated.",
            evidence="plaintext package source URLs", cwe="CWE-319",
            data={"count": len(found), "entries": found[:MAX_LISTED], "truncated": len(found) > MAX_LISTED},
        ))
    return out


def _vcs_sources(deps: list[Dependency]) -> list[Finding]:
    out: list[Finding] = []
    for path, entries in sorted(_by_file(deps).items()):
        found = [(d, source) for d in entries if (source := _source_of(d))]
        if not found:
            continue
        names = [d.name for d, _ in found]
        out.append(_finding(
            "DEP-VCS-OR-URL-SOURCE", "Dependencies installed from git, a URL or a local path", Severity.INFO, path,
            _first_line(d for d, _ in found),
            f"{len(found)} dependencies in {path} are fetched from a git repository, a direct URL or a local path "
            f"instead of a package registry: {_names(names)}.",
            "These packages are outside registry advisory coverage, so known-vulnerability matching does not apply "
            "to them, and a branch or tag reference can change content without a version change.",
            "Prefer registry releases. Where a git or URL source is needed, pin an immutable commit hash or a "
            "checksum and review updates manually.",
            evidence="non-registry dependency sources",
            data={**_listed(names), "sources": {d.name: _safe(source) for d, source in found[:MAX_LISTED]}},
            ecosystem=found[0][0].ecosystem.value,
        ))
    return out


def _confusion_finding(path: str, line: int, snippet: str, description: str, remediation: str,
                       data: dict[str, Any], ecosystem: str, reference: str) -> Finding:
    return _finding(
        "DEP-CONFUSION-RISK", "Package source configuration allows dependency confusion", Severity.MEDIUM, path, line,
        description,
        "If a package name that is meant to come from the private source can also be registered on the public "
        "registry, the package manager may install the public (attacker-controlled) package, which runs code "
        "during install or import.",
        remediation, evidence="package source configuration", data=data, status=FindingStatus.POTENTIAL,
        cwe="CWE-427", ecosystem=ecosystem, snippet=_safe(snippet), references=(_REF_CONFUSION, reference),
    )


def _pip_confusion(files: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    for path in sorted(files):
        if not (_is_requirements(path) or _base(path) in ("pip.conf", "pip.ini")):
            continue
        source_lines = files[path].splitlines()
        for line, setting, url in _config_urls(path, files[path]):
            if setting.lstrip("-") != "extra-index-url":
                continue
            out.append(_confusion_finding(
                path, line, source_lines[line - 1],
                f"{path} line {line} sets `{setting}` ({_safe(url)}). pip treats an extra index as equal to the "
                "primary index (PyPI unless replaced) and installs the highest version found on any of them, so a "
                "public package with the same name as a private one can win.",
                "Use a single `--index-url` that serves both private and vetted public packages, or pin every "
                "requirement with `--hash` (`--require-hashes`).",
                {"setting": setting, "url": _safe(url)}, Ecosystem.PYPI.value, _REF_PIP,
            ))
    return out


def _npm_confusion(deps: list[Dependency], files: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    for path in sorted(files):
        if _base(path) != ".npmrc":
            continue
        settings = [(line, key, url) for line, key, url in _config_urls(path, files[path]) if _host(url)]
        override = next(((ln, url) for ln, key, url in settings
                         if key == "registry" and _host(url) not in _NPM_DEFAULT_HOSTS), None)
        scoped = [(ln, key, url) for ln, key, url in settings
                  if key != "registry" and _host(url) not in _NPM_DEFAULT_HOSTS]
        in_scope = [d for d in deps if d.ecosystem is Ecosystem.NPM and _within(d.source_file, _dir(path))]
        unscoped = [d for d in in_scope if not d.name.startswith("@")]
        resolved = [d for d in unscoped if d.locked and d.registry and "://" in d.registry]
        source_lines = files[path].splitlines()
        fix = ("Publish internal packages under a scope that is mapped to the private registry "
               "(`@scope:registry=`), keep a committed lockfile with `resolved` and `integrity` for every package, "
               "and install with `npm ci`.")
        if override:
            line, url = override
            pinned = {d.name for d in resolved}
            unpinned = list(dict.fromkeys(d.name for d in unscoped if d.name not in pinned))
            public = list(dict.fromkeys(d.name for d in resolved if _host(d.registry or "") in _NPM_DEFAULT_HOSTS))
            if not (unpinned or public):
                continue
            reason = (
                f"{len(public)} unscoped package(s) are nevertheless resolved from the public registry in the "
                f"lockfile ({_names(public)})" if public else
                f"{len(unpinned)} unscoped package(s) have no lockfile `resolved` URL pinning where they come from "
                f"({_names(unpinned)})"
            )
            out.append(_confusion_finding(
                path, line, source_lines[line - 1],
                f"{path} line {line} sets `registry={_safe(url)}` (not the default npm registry) and {reason}. "
                "Unscoped names are therefore served by more than one source, or by a source whose upstream "
                "behaviour is not visible here.",
                fix, {"setting": "registry", "url": _safe(url), "registry_host": _host(url),
                      "unpinned": _listed(unpinned), "resolved_from_public_registry": _listed(public)},
                Ecosystem.NPM.value, _REF_NPM_LOCK,
            ))
            continue
        for line, key, url in scoped:
            private = [d for d in resolved if _host(d.registry or "") == _host(url)]
            if not private:
                continue  # scoped packages go to the private registry, everything else to the default: fine
            names = list(dict.fromkeys(d.name for d in private))
            out.append(_confusion_finding(
                path, line, source_lines[line - 1],
                f"{path} line {line} maps only `{key.split(':')[0]}` to {_host(url)}, yet the lockfile "
                f"{private[0].source_file} resolves {len(names)} unscoped package(s) from that same private host "
                f"({_names(names)}). No project configuration routes these unscoped names to the private registry, "
                "so an install that re-resolves them asks the default public registry.",
                fix, {"setting": key, "url": _safe(url), "registry_host": _host(url), **_listed(names),
                      "lockfile": private[0].source_file, "lockfile_line": private[0].line},
                Ecosystem.NPM.value, _REF_NPM_LOCK,
            ))
            break
    return out


def _composer_confusion(files: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    for path in sorted(files):
        if _base(path) != "composer.json":
            continue
        try:
            data = json.loads(files[path])
        except (ValueError, RecursionError):
            continue
        repositories = data.get("repositories") if isinstance(data, dict) else None
        if isinstance(repositories, dict):
            items: list[Any] = [{key: value} if not isinstance(value, dict) else value for key, value in repositories.items()]
        elif isinstance(repositories, list):
            items = repositories
        else:
            continue
        entries = [item for item in items if isinstance(item, dict)]
        if any(item.get(key) is False for item in entries for key in ("packagist.org", "packagist")):
            continue
        custom = [item for item in entries if isinstance(item.get("type"), str) and item["type"] != "path"]
        if not custom:
            continue
        line = next((n for n, raw in _lines(files[path]) if re.match(r'^\s*"repositories"\s*:', raw)), None)
        types = sorted({item["type"] for item in custom})
        out.append(_confusion_finding(
            path, line or 1, f'"repositories": {len(custom)} custom ({", ".join(types)}), packagist.org enabled',
            f"{path} line {line or 1} defines {len(custom)} custom `repositories` entr"
            f"{'y' if len(custom) == 1 else 'ies'} (type: {', '.join(types)}) and does not disable packagist.org. "
            "A package that is expected from the custom repository is looked up on the public Packagist whenever "
            "the custom repository does not provide the requested name or version.",
            'Add `{"packagist.org": false}` to `repositories` and serve vetted public packages through the '
            "private repository, or restrict each repository with `only` / `exclude` filters.",
            {"custom_repositories": [{"type": item["type"], "url": _safe(str(item.get("url") or ""))} for item in custom[:MAX_LISTED]],
             "packagist_disabled": False},
            Ecosystem.PACKAGIST.value, "https://getcomposer.org/doc/articles/repository-priorities.md",
        ))
    return out


def _missing_integrity(deps: list[Dependency]) -> list[Finding]:
    out: list[Finding] = []
    for path, entries in sorted(_by_file(deps).items()):
        if _base(path) not in ("package-lock.json", "npm-shrinkwrap.json"):
            continue
        missing = [
            d for d in entries
            if d.locked and d.version and not d.integrity and d.registry and re.match(r"^https?://", d.registry)
        ]
        if not missing:
            continue
        names = [f"{d.name}@{d.version}" for d in missing]
        out.append(_finding(
            "DEP-MISSING-INTEGRITY", "Lockfile entries without an integrity hash", Severity.LOW, path,
            _first_line(missing),
            f"{len(names)} of {len(entries)} entries in {path} are resolved from a registry URL but carry no "
            f"`integrity` field: {_names(names)}.",
            "npm cannot verify that the downloaded tarball is the one that was locked, so a tampered or replaced "
            "artifact on the registry, a mirror or the network path is installed without detection.",
            "Regenerate the lockfile with a current npm (`npm install --package-lock-only`) so every entry records "
            "a sha512 `integrity` value, and install with `npm ci`.",
            evidence="lockfile entries without integrity", cwe="CWE-353", data=_listed(names),
            ecosystem=Ecosystem.NPM.value, references=(_REF_NPM_LOCK,),
        ))
    return out


_RULES: tuple[Callable[[list[Dependency], dict[str, str]], list[Finding]], ...] = (
    _no_lockfile,
    lambda deps, files: _unpinned(deps),
    _insecure_sources,
    lambda deps, files: _vcs_sources(deps),
    lambda deps, files: _pip_confusion(files),
    _npm_confusion,
    lambda deps, files: _composer_confusion(files),
    lambda deps, files: _missing_integrity(deps),
)


def analyze_hygiene(deps: list[Dependency], files: dict[str, str]) -> list[Finding]:
    """Supply-chain hygiene findings for an inventory and its manifest / lockfile / config texts."""
    findings: list[Finding] = []
    for rule in _RULES:
        findings.extend(rule(deps, files))
    return findings
