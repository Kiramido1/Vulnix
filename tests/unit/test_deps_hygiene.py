"""Dependency hygiene rules: every rule firing on a small project and staying silent on its safe counterpart."""

from __future__ import annotations

import json

from vulnix.models import Category, Component, Confidence, EvidenceType, Finding, FindingStatus, Severity
from vulnix.scanners.dependencies import hygiene, parsers
from vulnix.scanners.dependencies.hygiene import HYGIENE_CONFIG_FILES, analyze_hygiene

NPMJS = "https://registry.npmjs.org"


def analyze(files: dict[str, str]) -> list[Finding]:
    """Parse every manifest / lockfile in ``files`` like the scanner does, then run the hygiene rules."""
    deps = []
    for path, text in files.items():
        deps.extend(parsers.parse_file(path.rsplit("/", 1)[-1], text, path, files.get))
    return analyze_hygiene(parsers.dedupe(deps), files)


def by_rule(findings: list[Finding], rule: str) -> list[Finding]:
    return [f for f in findings if f.rule_id == rule]


def one(findings: list[Finding], rule: str) -> Finding:
    found = by_rule(findings, rule)
    assert len(found) == 1, [f.rule_id for f in findings]
    return found[0]


def package_json(deps: dict[str, str]) -> str:
    return json.dumps({"name": "app", "dependencies": deps}, indent=2)


def package_lock(entries: dict[str, dict], root: dict[str, str] | None = None) -> str:
    packages: dict[str, dict] = {"": {"name": "app", "dependencies": root or {}}}
    for name, entry in entries.items():
        packages[f"node_modules/{name}"] = entry
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": packages}, indent=2)


def locked(name: str, version: str = "1.0.0", host: str = NPMJS, integrity: bool = True) -> dict:
    entry = {"version": version, "resolved": f"{host}/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"}
    if integrity:
        entry["integrity"] = "sha512-abc"
    return entry


def assert_common(finding: Finding, severity: Severity, status: FindingStatus, path: str, line: int | None) -> None:
    assert finding.category is Category.DEPENDENCY
    assert finding.component is Component.DEPENDENCY
    assert finding.severity is severity
    assert finding.status is status
    assert finding.confidence is (Confidence.HIGH if status is FindingStatus.CONFIRMED else Confidence.MEDIUM)
    assert finding.target == path
    assert finding.description and finding.impact and finding.remediation
    assert len(finding.evidence) == 1
    evidence = finding.evidence[0]
    assert evidence.type is EvidenceType.MANIFEST
    assert (evidence.file, evidence.line) == (path, line)


def test_public_interface():
    assert set(HYGIENE_CONFIG_FILES) >= {".npmrc", "pip.conf", ".yarnrc.yml"}
    assert analyze_hygiene([], {}) == []


# --------------------------------------------------------------------------------- DEP-NO-LOCKFILE

def test_no_lockfile_fires_for_manifest_without_lock():
    findings = analyze({"web/package.json": package_json({"express": "^4.18.2", "lodash": "^4.17.21"})})
    finding = one(findings, "DEP-NO-LOCKFILE")
    assert_common(finding, Severity.LOW, FindingStatus.CONFIRMED, "web/package.json", 4)
    assert finding.cwe_ids == []
    assert finding.ecosystem == "npm"
    assert finding.evidence[0].data["dependencies"] == 2
    assert "package-lock.json" in finding.evidence[0].data["expected_lockfiles"]
    assert "web/package.json declares 2 dependencies" in finding.description


def test_no_lockfile_silent_when_lockfile_is_next_to_manifest():
    files = {
        "web/package.json": package_json({"express": "^4.18.2"}),
        "web/package-lock.json": package_lock({"express": locked("express", "4.18.2")}, {"express": "^4.18.2"}),
    }
    assert by_rule(analyze(files), "DEP-NO-LOCKFILE") == []


def test_no_lockfile_accepts_any_lock_of_the_ecosystem_and_workspace_root_locks():
    yarn = 'express@^4.18.2:\n  version "4.18.2"\n  resolved "https://registry.yarnpkg.com/express/-/express-4.18.2.tgz#a"\n'
    files = {
        "package.json": package_json({"express": "^4.18.2"}),
        "packages/api/package.json": package_json({"express": "^4.18.2"}),  # workspace member: lock is at the root
        "yarn.lock": yarn,
    }
    assert by_rule(analyze(files), "DEP-NO-LOCKFILE") == []


def test_no_lockfile_is_per_directory_and_per_ecosystem():
    files = {
        "a/composer.json": json.dumps({"require": {"monolog/monolog": "^3.0"}}, indent=2),
        "a/package-lock.json": package_lock({"express": locked("express")}),  # wrong ecosystem for composer.json
        "b/composer.lock": json.dumps({"packages": [{"name": "monolog/monolog", "version": "3.5.0"}]}),
        "c/Cargo.toml": '[dependencies]\nserde = "1.0"\n',
        "d/pyproject.toml": '[project]\nname = "x"\ndependencies = ["flask>=2"]\n',
    }
    found = by_rule(analyze(files), "DEP-NO-LOCKFILE")
    assert [f.target for f in found] == ["a/composer.json", "c/Cargo.toml", "d/pyproject.toml"]
    assert [f.ecosystem for f in found] == ["Packagist", "crates.io", "PyPI"]


def test_no_lockfile_silent_for_manifest_without_dependencies_and_for_self_pinning_formats():
    files = {
        "package.json": json.dumps({"name": "empty", "scripts": {"build": "tsc"}}),
        "go.mod": "module example.com/x\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
        "pom.xml": "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
                   "<version>1.0</version></dependency></dependencies></project>",
        "requirements.txt": "flask==2.3.3\n",
    }
    assert by_rule(analyze(files), "DEP-NO-LOCKFILE") == []


def test_no_lockfile_pyproject_with_fully_pinned_requirements_counts_as_locked():
    pyproject = '[project]\nname = "x"\ndependencies = ["flask>=2"]\n'
    assert by_rule(analyze({"pyproject.toml": pyproject, "requirements.txt": "flask==2.3.3\n"}), "DEP-NO-LOCKFILE") == []
    assert len(by_rule(analyze({"pyproject.toml": pyproject, "requirements.txt": "flask>=2\n"}), "DEP-NO-LOCKFILE")) == 1


# ------------------------------------------------------------------------------------ DEP-UNPINNED

def test_unpinned_requirements_one_finding_per_file():
    files = {
        "requirements.txt": "# deps\nDjango==4.2.7\nrequests>=2.0\nnumpy\ncelery~=5.3\n",
        "requirements-dev.txt": "pytest\n",
    }
    found = by_rule(analyze(files), "DEP-UNPINNED")
    assert [f.target for f in found] == ["requirements-dev.txt", "requirements.txt"]
    finding = found[1]
    assert_common(finding, Severity.LOW, FindingStatus.CONFIRMED, "requirements.txt", 3)
    data = finding.evidence[0].data
    assert data["packages"] == ["requests", "numpy", "celery"]
    assert data["count"] == 3 and data["truncated"] is False
    assert data["constraints"] == {"requests": ">=2.0", "numpy": "", "celery": "~=5.3"}
    assert "django" not in finding.description


def test_unpinned_lists_at_most_twenty_names():
    text = "".join(f"pkg{i}>=1.0\n" for i in range(25))
    data = one(analyze({"requirements.txt": text}), "DEP-UNPINNED").evidence[0].data
    assert data["count"] == 25 and data["truncated"] is True
    assert data["packages"] == [f"pkg{i}" for i in range(20)]


def test_unpinned_silent_for_fully_pinned_requirements_and_vcs_lines():
    text = "Django==4.2.7\nrequests==2.31.0 --hash=sha256:abc\ngit+https://github.com/acme/tool.git@v1#egg=tool\n"
    assert by_rule(analyze({"requirements.txt": text}), "DEP-UNPINNED") == []


def test_unpinned_wildcard_latest_and_empty_constraints_in_manifests():
    files = {
        "package.json": package_json({"a": "*", "b": "latest", "c": "", "d": "^1.2.3", "e": "1.2.3"}),
        "composer.json": json.dumps({"require": {"acme/any": "*", "acme/ok": "^1.0"}}, indent=2),
    }
    found = {f.target: f for f in by_rule(analyze(files), "DEP-UNPINNED")}
    assert found["package.json"].evidence[0].data["packages"] == ["a", "b", "c"]
    assert found["package.json"].evidence[0].line == 4
    assert found["composer.json"].evidence[0].data["packages"] == ["acme/any"]


def test_unpinned_silent_for_ranges_and_for_versions_managed_elsewhere():
    files = {
        "package.json": package_json({"d": "^1.2.3", "e": "~2.0.0", "f": ">=1 <2"}),
        "pom.xml": "<project><dependencies><dependency><groupId>g</groupId><artifactId>managed-by-parent</artifactId>"
                   "</dependency></dependencies></project>",
    }
    assert by_rule(analyze(files), "DEP-UNPINNED") == []


# ----------------------------------------------------------------------------- DEP-INSECURE-SOURCE

def test_insecure_source_http_resolved_url_in_lockfile():
    files = {
        "package.json": package_json({"ms": "^2.0.0", "ok": "^1.0.0"}),
        "package-lock.json": package_lock(
            {"ms": locked("ms", "2.0.0", host="http://registry.npmjs.org"), "ok": locked("ok")}, {"ms": "^2.0.0", "ok": "^1.0.0"}),
    }
    finding = one(analyze(files), "DEP-INSECURE-SOURCE")
    lock_line = files["package-lock.json"].splitlines().index('    "node_modules/ms": {') + 1
    assert_common(finding, Severity.MEDIUM, FindingStatus.CONFIRMED, "package-lock.json", lock_line)
    assert finding.cwe_ids == ["CWE-319"]
    assert finding.evidence[0].data["entries"] == [
        {"package": "ms", "url": "http://registry.npmjs.org/ms/-/ms-2.0.0.tgz", "line": lock_line},
    ]
    assert "registry.npmjs.org" in finding.description


def test_insecure_source_git_protocol_and_http_index_and_registry_settings():
    files = {
        "requirements.txt": "--index-url http://pypi.internal.example/simple\nflask==2.3.3\n"
                            "git+git://github.com/acme/tool.git@v1#egg=tool\n",
        ".npmrc": "registry=http://npm.internal.example/\n",
        "pip.conf": "[global]\nindex-url = http://pypi.internal.example/simple\n",
        ".yarnrc.yml": 'npmRegistryServer: "http://npm.internal.example"\n',
    }
    found = {f.target: f for f in by_rule(analyze(files), "DEP-INSECURE-SOURCE")}
    assert set(found) == {"requirements.txt", ".npmrc", "pip.conf", ".yarnrc.yml"}
    assert found["requirements.txt"].evidence[0].line == 1
    assert found["requirements.txt"].evidence[0].data["entries"] == [
        {"setting": "--index-url", "url": "http://pypi.internal.example/simple", "line": 1},
        {"package": "tool", "url": "git+git://github.com/acme/tool.git@v1#egg=tool", "line": 3},
    ]
    assert found[".npmrc"].evidence[0].line == 1
    assert found["pip.conf"].evidence[0].line == 2


def test_insecure_source_silent_for_https_ssh_and_loopback():
    files = {
        "package.json": package_json({"ok": "^1.0.0", "fork": "git+ssh://git@github.com/acme/fork.git#abc"}),
        "package-lock.json": package_lock({"ok": locked("ok")}, {"ok": "^1.0.0"}),
        "requirements.txt": "--index-url https://pypi.org/simple\nflask==2.3.3\n"
                            "git+https://github.com/acme/tool.git@v1#egg=tool\n",
        ".npmrc": "registry=https://registry.npmjs.org/\n@acme:registry=http://localhost:4873/\n",
    }
    assert by_rule(analyze(files), "DEP-INSECURE-SOURCE") == []


def test_insecure_source_evidence_never_contains_url_credentials():
    files = {"requirements.txt": "--index-url http://ci:s3cr3t-T0ken@pypi.internal.example/simple?token=s3cr3t-T0ken\nflask==2.3.3\n"}
    findings = analyze(files)
    assert one(findings, "DEP-INSECURE-SOURCE").evidence[0].data["entries"][0]["url"] == "http://pypi.internal.example/simple"
    assert all("s3cr3t-T0ken" not in f.model_dump_json() for f in findings)


# --------------------------------------------------------------------------- DEP-VCS-OR-URL-SOURCE

def test_vcs_or_url_source_fires_for_git_url_and_path_dependencies():
    files = {
        "requirements.txt": "flask==2.3.3\ngit+https://github.com/acme/tool.git@v1#egg=tool\n"
                            "https://files.example.com/legacy-1.0.2.tar.gz\n./vendor/localpkg\n",
        "package.json": package_json({"fork": "github:acme/fork#main", "local": "file:../local", "ok": "^1.0.0"}),
        "package-lock.json": package_lock({"ok": locked("ok")}, {"ok": "^1.0.0"}),
    }
    found = {f.target: f for f in by_rule(analyze(files), "DEP-VCS-OR-URL-SOURCE")}
    assert set(found) == {"requirements.txt", "package.json"}
    finding = found["requirements.txt"]
    assert_common(finding, Severity.INFO, FindingStatus.CONFIRMED, "requirements.txt", 2)
    assert finding.cwe_ids == []
    assert finding.evidence[0].data["packages"] == ["tool", "legacy", "localpkg"]
    assert finding.evidence[0].data["sources"] == {
        "tool": "git+https://github.com/acme/tool.git@v1#egg=tool",
        "legacy": "https://files.example.com/legacy-1.0.2.tar.gz",
        "localpkg": "file:./vendor/localpkg",
    }
    assert found["package.json"].evidence[0].data["packages"] == ["fork", "local"]


def test_vcs_or_url_source_silent_for_registry_packages():
    files = {
        "requirements.txt": "flask==2.3.3\nrequests>=2\n",
        "package.json": package_json({"ok": "^1.0.0"}),
        "package-lock.json": package_lock({"ok": locked("ok")}, {"ok": "^1.0.0"}),
        "Cargo.lock": '[[package]]\nname = "serde"\nversion = "1.0.193"\n'
                      'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "x"\n',
        "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n\nDEPENDENCIES\n  rack\n",
        "composer.lock": json.dumps({"packages": [{"name": "a/b", "version": "1.0.0", "dist": {
            "type": "zip", "url": "https://api.github.com/repos/a/b/zipball/abc"},
            "source": {"type": "git", "url": "https://github.com/a/b.git"}}]}),
    }
    assert by_rule(analyze(files), "DEP-VCS-OR-URL-SOURCE") == []


# ------------------------------------------------------------------------------ DEP-CONFUSION-RISK

def test_confusion_pip_extra_index_url_in_requirements():
    files = {"backend/requirements.txt": "flask==2.3.3\n--extra-index-url https://user:pw@pypi.acme.example/simple\nacme-utils==1.0.0\n"}
    finding = one(analyze(files), "DEP-CONFUSION-RISK")
    assert_common(finding, Severity.MEDIUM, FindingStatus.POTENTIAL, "backend/requirements.txt", 2)
    assert finding.cwe_ids == ["CWE-427"]
    assert "backend/requirements.txt line 2" in finding.description
    assert "--extra-index-url" in finding.description
    assert finding.evidence[0].snippet == "--extra-index-url https://pypi.acme.example/simple"
    assert "pw@" not in finding.model_dump_json()


def test_confusion_pip_conf_extra_index_url():
    files = {"pip.conf": "[global]\nindex-url = https://pypi.org/simple\nextra-index-url = https://pypi.acme.example/simple\n"}
    finding = one(analyze(files), "DEP-CONFUSION-RISK")
    assert_common(finding, Severity.MEDIUM, FindingStatus.POTENTIAL, "pip.conf", 3)
    assert "pip.conf line 3" in finding.description


def test_confusion_silent_for_index_url_alone():
    files = {
        "requirements.txt": "--index-url https://pypi.acme.example/simple\nacme-utils==1.0.0\ninternal-private-lib==2.0\n",
        "pip.conf": "[global]\nindex-url = https://pypi.acme.example/simple\n",
    }
    assert by_rule(analyze(files), "DEP-CONFUSION-RISK") == []


def test_confusion_is_never_raised_from_package_names_alone():
    files = {
        "requirements.txt": "acme-internal-utils==1.0.0\ncorp-private-sdk==2.0.0\n",
        "package.json": package_json({"acme-internal-ui": "^1.0.0", "@acme/private": "^2.0.0"}),
        "composer.json": json.dumps({"require": {"acme/internal": "^1.0"}}, indent=2),
    }
    assert by_rule(analyze(files), "DEP-CONFUSION-RISK") == []


def test_confusion_npmrc_registry_override_without_resolved_pinning():
    files = {
        "web/.npmrc": "# company registry\nregistry=https://npm.acme.example/\n//npm.acme.example/:_authToken=s3cr3t-T0ken\n",
        "web/package.json": package_json({"internal-utils": "^1.0.0", "@acme/ui": "^2.0.0"}),
    }
    findings = analyze(files)
    finding = one(findings, "DEP-CONFUSION-RISK")
    assert_common(finding, Severity.MEDIUM, FindingStatus.POTENTIAL, "web/.npmrc", 2)
    assert finding.cwe_ids == ["CWE-427"]
    assert "web/.npmrc line 2" in finding.description
    assert finding.evidence[0].snippet == "registry=https://npm.acme.example/"
    assert finding.evidence[0].data["unpinned"]["packages"] == ["internal-utils"]  # scoped packages are not listed
    assert all("s3cr3t-T0ken" not in f.model_dump_json() for f in findings)


def test_confusion_npmrc_registry_override_with_unscoped_packages_from_public_registry():
    files = {
        ".npmrc": "registry=https://npm.acme.example/\n",
        "package.json": package_json({"internal-utils": "^1.0.0", "lodash": "^4.17.21"}),
        "package-lock.json": package_lock({
            "internal-utils": locked("internal-utils", host="https://npm.acme.example"),
            "lodash": locked("lodash", "4.17.21"),
        }, {"internal-utils": "^1.0.0", "lodash": "^4.17.21"}),
    }
    finding = one(analyze(files), "DEP-CONFUSION-RISK")
    assert finding.evidence[0].line == 1
    assert finding.evidence[0].data["resolved_from_public_registry"]["packages"] == ["lodash"]
    assert finding.evidence[0].data["unpinned"]["count"] == 0


def test_confusion_silent_for_registry_override_with_everything_pinned_to_it():
    files = {
        ".npmrc": "registry=https://npm.acme.example/\n",
        "package.json": package_json({"internal-utils": "^1.0.0", "lodash": "^4.17.21"}),
        "package-lock.json": package_lock({
            "internal-utils": locked("internal-utils", host="https://npm.acme.example"),
            "lodash": locked("lodash", "4.17.21", host="https://npm.acme.example"),
        }, {"internal-utils": "^1.0.0", "lodash": "^4.17.21"}),
    }
    assert by_rule(analyze(files), "DEP-CONFUSION-RISK") == []


def test_confusion_silent_for_scoped_registry_only():
    files = {
        ".npmrc": "@acme:registry=https://npm.acme.example/\n//npm.acme.example/:_authToken=${NPM_TOKEN}\n",
        "package.json": package_json({"@acme/ui": "^2.0.0", "lodash": "^4.17.21", "acme-internal-looking-name": "^1.0.0"}),
        "package-lock.json": package_lock({
            "@acme/ui": locked("@acme/ui", "2.0.0", host="https://npm.acme.example"),
            "lodash": locked("lodash", "4.17.21"),
            "acme-internal-looking-name": locked("acme-internal-looking-name"),
        }, {"@acme/ui": "^2.0.0", "lodash": "^4.17.21", "acme-internal-looking-name": "^1.0.0"}),
    }
    assert by_rule(analyze(files), "DEP-CONFUSION-RISK") == []
    # also silent without any lockfile, and with the default registry stated explicitly
    del files["package-lock.json"]
    files[".npmrc"] += "registry=https://registry.npmjs.org/\n"
    assert by_rule(analyze(files), "DEP-CONFUSION-RISK") == []


def test_confusion_scoped_registry_with_unscoped_package_resolved_from_the_private_host():
    files = {
        ".npmrc": "@acme:registry=https://npm.acme.example/\n",
        "package.json": package_json({"@acme/ui": "^2.0.0", "internal-utils": "^1.0.0", "lodash": "^4.17.21"}),
        "package-lock.json": package_lock({
            "@acme/ui": locked("@acme/ui", "2.0.0", host="https://npm.acme.example"),
            "internal-utils": locked("internal-utils", host="https://npm.acme.example"),
            "lodash": locked("lodash", "4.17.21"),
        }, {"@acme/ui": "^2.0.0", "internal-utils": "^1.0.0", "lodash": "^4.17.21"}),
    }
    finding = one(analyze(files), "DEP-CONFUSION-RISK")
    assert_common(finding, Severity.MEDIUM, FindingStatus.POTENTIAL, ".npmrc", 1)
    assert ".npmrc line 1" in finding.description and "package-lock.json" in finding.description
    assert finding.evidence[0].data["packages"] == ["internal-utils"]


def test_confusion_composer_repositories_with_packagist_enabled():
    composer = {
        "name": "acme/shop",
        "repositories": [{"type": "composer", "url": "https://repo.acme.example"}],
        "require": {"acme/internal": "^1.0"},
    }
    files = {"composer.json": json.dumps(composer, indent=4), "composer.lock": json.dumps({"packages": []})}
    finding = one(analyze(files), "DEP-CONFUSION-RISK")
    assert_common(finding, Severity.MEDIUM, FindingStatus.POTENTIAL, "composer.json", 3)
    assert "composer.json line 3" in finding.description
    assert finding.ecosystem == "Packagist"
    assert finding.evidence[0].data["custom_repositories"] == [{"type": "composer", "url": "https://repo.acme.example"}]


def test_confusion_silent_for_composer_with_packagist_disabled_or_only_path_repositories():
    disabled = {"repositories": [{"type": "composer", "url": "https://repo.acme.example"}, {"packagist.org": False}],
                "require": {"acme/internal": "^1.0"}}
    disabled_map = {"repositories": {"private": {"type": "vcs", "url": "https://git.acme.example/x.git"}, "packagist.org": False},
                    "require": {"acme/internal": "^1.0"}}
    path_only = {"repositories": [{"type": "path", "url": "../packages/*"}], "require": {"acme/internal": "*@dev"}}
    plain = {"require": {"monolog/monolog": "^3.0"}}
    for composer in (disabled, disabled_map, path_only, plain):
        assert by_rule(analyze({"composer.json": json.dumps(composer, indent=4)}), "DEP-CONFUSION-RISK") == []


# --------------------------------------------------------------------------- DEP-MISSING-INTEGRITY

def test_missing_integrity_one_finding_per_lockfile_with_count_and_names():
    files = {
        "package.json": package_json({"a": "^1.0.0"}),
        "package-lock.json": package_lock({
            "a": locked("a", integrity=False),
            "b": locked("b", "2.0.0", integrity=False),
            "c": locked("c"),
            "bundled": {"version": "1.0.0", "inBundle": True},  # not resolved from a registry
            "fork": {"version": "git+ssh://git@github.com/acme/fork.git#abc", "resolved": "git+ssh://git@github.com/acme/fork.git#abc"},
        }, {"a": "^1.0.0"}),
    }
    finding = one(analyze(files), "DEP-MISSING-INTEGRITY")
    line = files["package-lock.json"].splitlines().index('    "node_modules/a": {') + 1
    assert_common(finding, Severity.LOW, FindingStatus.CONFIRMED, "package-lock.json", line)
    assert finding.cwe_ids == ["CWE-353"]
    assert finding.evidence[0].data == {"count": 2, "packages": ["a@1.0.0", "b@2.0.0"], "truncated": False}
    assert "2 of 5 entries" in finding.description


def test_missing_integrity_caps_names_at_twenty():
    entries = {f"p{i}": locked(f"p{i}", integrity=False) for i in range(30)}
    data = one(analyze({"package-lock.json": package_lock(entries)}), "DEP-MISSING-INTEGRITY").evidence[0].data
    assert data["count"] == 30 and len(data["packages"]) == 20 and data["truncated"] is True


def test_missing_integrity_silent_when_every_registry_entry_has_integrity():
    files = {"package-lock.json": package_lock({"a": locked("a"), "b": locked("b", "2.0.0")})}
    assert by_rule(analyze(files), "DEP-MISSING-INTEGRITY") == []


# ------------------------------------------------------------------------------------- whole tree

def test_clean_project_has_no_hygiene_findings():
    files = {
        "package.json": package_json({"express": "^4.18.2", "@acme/ui": "^2.0.0"}),
        "package-lock.json": package_lock({
            "express": locked("express", "4.18.2"),
            "@acme/ui": locked("@acme/ui", "2.0.0", host="https://npm.acme.example"),
        }, {"express": "^4.18.2", "@acme/ui": "^2.0.0"}),
        ".npmrc": "@acme:registry=https://npm.acme.example/\n",
        "requirements.txt": "--index-url https://pypi.org/simple\nflask==2.3.3 --hash=sha256:abc\n",
        "go.mod": "module example.com/x\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
    }
    assert analyze(files) == []


def test_fixture_tree_rules(fixtures):
    """The parser fixtures double as a hygiene corpus: the npm lock has one http and one integrity-less entry."""
    root = fixtures / "dependencies" / "npm"
    files = {name: (root / name).read_text(encoding="utf-8") for name in ("package.json", "package-lock.json")}
    findings = analyze(files)
    assert sorted(f.rule_id for f in findings) == [
        "DEP-INSECURE-SOURCE", "DEP-MISSING-INTEGRITY", "DEP-UNPINNED", "DEP-VCS-OR-URL-SOURCE",
    ]
    assert one(findings, "DEP-MISSING-INTEGRITY").evidence[0].data["packages"] == ["ms@2.0.0"]
    assert one(findings, "DEP-MISSING-INTEGRITY").evidence[0].line == 61
    assert one(findings, "DEP-INSECURE-SOURCE").evidence[0].line == 61
    assert one(findings, "DEP-UNPINNED").evidence[0].data["packages"] == ["fsevents"]
    assert one(findings, "DEP-VCS-OR-URL-SOURCE").evidence[0].data["packages"] == ["private-fork"]
    assert hygiene.MAX_LISTED == 20
