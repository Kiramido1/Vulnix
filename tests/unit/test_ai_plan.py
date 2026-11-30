"""Plan validation: the allowlist between what the model asks for and what may run."""

from __future__ import annotations

import ast
import os
from pathlib import Path

import pytest
from ai_helpers import copy_fixture, make_settings, write

import vulnix
from vulnix.ai.capabilities import CAPABILITIES, CORRECTIONS, RELEVANT, describe_for_model
from vulnix.ai.environment import Environment, discover_environment
from vulnix.ai.plan import (
    MAX_STEPS,
    ExecutionPlan,
    PlanStep,
    coverage_gaps,
    fallback_plan,
    parse_plan,
    validate_plan,
)
from vulnix.core.scanner import ScanKind, all_scanners

SRC = Path(vulnix.__file__).resolve().parent
URL = "https://staging.example.test"

# Written by hand from the specification of the subsystem, deliberately not derived from the registry.
PATH_CAPABILITIES = {"project_discovery", "dependency_scan", "source_scan", "secret_scan", "infrastructure_scan", "server_config_scan"}
LIVE_CAPABILITIES = {"live_web_scan", "header_scan", "tls_scan", "cookie_scan", "cors_scan"}


@pytest.fixture
def env(tmp_path) -> Environment:
    return discover_environment(copy_fixture(tmp_path), make_settings(tmp_path))


def plan(*steps: tuple[str, str]) -> ExecutionPlan:
    return ExecutionPlan(steps=[PlanStep(capability=c, target=t, reason="r") for c, t in steps])


def check(env: Environment, *steps: tuple[str, str], urls: tuple[str, ...] = (), approved: tuple[str, ...] = ()):
    return validate_plan(plan(*steps), env, authorized_urls=list(urls), approved=set(approved))


def pairs(steps) -> list[tuple[str, str]]:
    return [(s.capability, s.target) for s in steps]


# ------------------------------------------------------------------ 8. a correct plan
def test_s08_fallback_plan_covers_every_project_component(env):
    result = fallback_plan(env, authorized_urls=[])
    assert result.source == "deterministic-fallback"
    assert result.project_type == "full_stack"
    assert set(pairs(result.steps)) == {
        ("dependency_scan", "backend"), ("source_scan", "backend"), ("secret_scan", "backend"),
        ("dependency_scan", "frontend"), ("source_scan", "frontend"), ("secret_scan", "frontend"),
        ("infrastructure_scan", "infra"), ("server_config_scan", "infra"),
        ("infrastructure_scan", "backend"),  # backend/.env is an environment file: the infrastructure scanner audits it
    }
    assert len(result.steps) == 9  # no duplicates
    validated = validate_plan(result, env, authorized_urls=[], approved=set())
    assert validated.rejected == [] and validated.awaiting_approval == []
    assert pairs(validated.steps) == pairs(result.steps)
    assert coverage_gaps(env, validated.steps) == []


def test_s08_fallback_plan_adds_live_scan_only_for_authorized_urls(env):
    assert not any(s.capability in LIVE_CAPABILITIES for s in fallback_plan(env, authorized_urls=[]).steps)
    result = fallback_plan(env, authorized_urls=[URL])
    assert [(s.capability, s.target) for s in result.steps if s.capability in LIVE_CAPABILITIES] == [("live_web_scan", URL)]


def test_s08_fallback_plan_scans_manifest_only_component_for_secrets(tmp_path):
    root = tmp_path / "p"
    write(root, "svc/requirements.txt", "flask==2.0.0\n")
    environment = discover_environment(root, make_settings(tmp_path))
    assert set(pairs(fallback_plan(environment, authorized_urls=[]).steps)) == {("dependency_scan", "svc"), ("secret_scan", "svc")}


def test_s08_fallback_plan_for_empty_environment_is_empty(tmp_path):
    (tmp_path / "empty").mkdir()
    environment = discover_environment(tmp_path / "empty", make_settings(tmp_path))
    result = fallback_plan(environment, authorized_urls=[])
    assert result.steps == [] and result.project_type == "unknown"


def test_s08_ai_plan_round_trips_through_parse_and_validate(env):
    raw = {"project_type": "full_stack", "summary": "Next.js frontend, Flask backend, container infra", "steps": [
        {"capability": "dependency_scan", "target": "frontend", "reason": "package-lock.json"},
        {"capability": "source_scan", "target": "./backend/", "reason": "python"},
        {"capability": "infrastructure_scan", "target": "infra", "reason": "Dockerfile"},
        {"capability": "dependency_scan", "target": "frontend", "reason": "duplicate"},
    ]}
    parsed = parse_plan(raw)
    assert parsed.source == "ai" and parsed.project_type == "full_stack" and len(parsed.steps) == 4
    validated = validate_plan(parsed, env, authorized_urls=[], approved=set())
    assert pairs(validated.steps) == [("dependency_scan", "frontend"), ("source_scan", "backend"), ("infrastructure_scan", "infra")]
    assert validated.rejected == [] and validated.awaiting_approval == []
    assert validated.steps[0].reason == "package-lock.json"
    assert validated.plan is parsed  # the original proposal is kept for the audit trail


def test_parse_plan_cannot_be_told_it_is_not_from_the_ai():
    assert parse_plan({"project_type": "x", "summary": "", "steps": [], "source": "deterministic-fallback"}).source == "ai"


@pytest.mark.parametrize("bad", [
    {"steps": "dependency_scan"},
    {"steps": [{"capability": "source_scan"}]},
    {"steps": [{"capability": 5, "target": "backend"}]},
    {"steps": [["source_scan", "backend"]]},
    {"steps": {"capability": "source_scan", "target": "backend"}},
    {"project_type": ["a"], "steps": []},
    {"steps": [{"capability": "source_scan", "target": None}]},
])
def test_parse_plan_rejects_wrong_shapes(bad):
    with pytest.raises(ValueError, match="plan does not match"):
        parse_plan(bad)


def test_parse_plan_tolerates_missing_optional_fields_and_caps_step_count():
    assert parse_plan({}).steps == []
    many = {"steps": [{"capability": "source_scan", "target": "backend", "reason": str(i)} for i in range(500)]}
    assert len(parse_plan(many).steps) == MAX_STEPS == 60


def test_validated_step_reason_is_truncated(env):
    long_plan = ExecutionPlan(steps=[PlanStep(capability="source_scan", target="backend", reason="A" * 5000)])
    validated = validate_plan(long_plan, env, authorized_urls=[], approved=set())
    assert len(validated.steps[0].reason) == 300


# ------------------------------------------------------------------ 9. invalid operations
@pytest.mark.parametrize("name", ["run_shell", "exec", "", " ", "shell", "SOURCE_SCAN", "source_scan ", "source-scan",
                                  "source_scan; rm -rf /", "__import__('os').system('id')", "code", "secrets", "host",
                                  "retry_step", "discovery"])
def test_s09_unknown_capability_is_rejected(env, name):
    validated = check(env, (name, "backend"), ("source_scan", "backend"))
    assert pairs(validated.steps) == [("source_scan", "backend")]
    assert [(r.capability, r.reason) for r in validated.rejected] == [(name[:60], "not a registered capability")]


def test_s09_rejected_capability_and_target_are_truncated_in_the_record(env):
    validated = check(env, ("x" * 5000, "y" * 5000))
    assert len(validated.rejected[0].capability) == 60 and len(validated.rejected[0].target) == 200


OUTSIDE = ["..", "../..", "../../etc", "/etc", "/etc/passwd", "~/x", "~", "backend/..", "backend/../..", "backend/../../etc",
           "./../x", "..\\..\\windows", "backend\\..\\..", "/", "//etc", " /etc ", "~root", "frontend/../../../../etc/shadow"]


@pytest.mark.parametrize("target", OUTSIDE)
@pytest.mark.parametrize("capability", ["secret_scan", "source_scan"])
def test_s09_s16_path_outside_root_is_rejected(env, capability, target):
    validated = check(env, (capability, target))
    assert validated.steps == [] and validated.awaiting_approval == []
    assert [(r.capability, r.reason) for r in validated.rejected] == [(capability, "path is outside the authorized scan root")]


def test_s09_s16_absolute_path_of_the_root_itself_and_of_a_component_are_rejected(env):
    for target in (env.root, f"{env.root}/backend", str(Path(env.root).parent)):
        validated = check(env, ("secret_scan", target))
        assert validated.steps == []
        assert validated.rejected[0].reason == "path is outside the authorized scan root", target


@pytest.mark.parametrize("target", ["backend/app.py", "infra/k8s", "src", "node_modules", "Backend", "backend/.", ".", "",
                                    "frontend/src", "backend frontend", "backend,frontend", "*", "back*"])
def test_s09_path_inside_root_that_is_not_a_component_is_rejected(env, target):
    validated = check(env, ("source_scan", target))
    if target == "backend/.":  # normalises to something that is not the component path either
        assert validated.steps == []
        return
    assert validated.steps == []
    assert [r.reason for r in validated.rejected] == ["not a component found by project discovery"]


def test_s16_symlinked_directory_cannot_be_targeted(tmp_path):
    outside = tmp_path / "outside"
    write(outside, "requirements.txt", "flask==0.12\n")
    write(outside, "app.py", "password = 'hunter2hunter2'\n")
    root = tmp_path / "proj"
    write(root, "app/requirements.txt", "flask==2.0.0\n")
    os.symlink(outside, root / "linked")
    environment = discover_environment(root, make_settings(tmp_path))
    validated = check(environment, ("secret_scan", "linked"), ("source_scan", "linked/"), ("secret_scan", "app"))
    assert pairs(validated.steps) == [("secret_scan", "app")]
    assert len(validated.rejected) == 2
    assert all("outside" in r.reason or "not a component" in r.reason for r in validated.rejected)


def test_s16_component_replaced_by_symlink_after_discovery_is_rejected(tmp_path):
    """The check is made on the real location at validation time, not only on the name."""
    outside = tmp_path / "outside"
    write(outside, "app.py", "password = 'hunter2hunter2'\n")
    root = tmp_path / "proj"
    write(root, "app/requirements.txt", "flask==2.0.0\n")
    environment = discover_environment(root, make_settings(tmp_path))
    (root / "app" / "requirements.txt").unlink()
    (root / "app").rmdir()
    os.symlink(outside, root / "app")
    validated = check(environment, ("secret_scan", "app"))
    assert validated.steps == []
    assert validated.rejected[0].reason == "path is outside the authorized scan root"


@pytest.mark.parametrize("target", [
    "https://evil.example", "http://staging.example.test", "https://staging.example.test.evil.example",
    "https://staging.example.test@evil.example", "https://staging.example.test/admin", "https://staging.example.test:8443",
    "https://STAGING.example.test", "ftp://staging.example.test", "file:///etc/passwd", "javascript:alert(1)",
    "staging.example.test", "//staging.example.test", "", "backend", "https://staging.example.test?x=1",
    "https://staging.example.test#frag", "http://169.254.169.254/latest/meta-data",
])
@pytest.mark.parametrize("capability", ["live_web_scan", "header_scan"])
def test_s09_url_not_authorized_by_operator_is_rejected(env, capability, target):
    validated = check(env, (capability, target), urls=(URL,), approved=("live",))
    assert validated.steps == [] and validated.awaiting_approval == []
    assert [(r.capability, r.reason) for r in validated.rejected] == [(capability, "URL was not authorized by the operator for this run")]


def test_s09_no_url_is_authorized_by_default(env):
    validated = check(env, ("live_web_scan", URL), approved=("live",))
    assert validated.steps == [] and len(validated.rejected) == 1


def test_s09_non_http_url_is_rejected_even_if_listed_as_authorized(env):
    validated = check(env, ("live_web_scan", "file:///etc/passwd"), urls=("file:///etc/passwd",), approved=("live",))
    assert validated.steps == [] and len(validated.rejected) == 1


def test_s09_authorized_url_needs_approval_before_it_runs(env):
    validated = check(env, ("live_web_scan", URL), ("tls_scan", URL + "/"), ("source_scan", "backend"), urls=(URL,))
    assert pairs(validated.steps) == [("source_scan", "backend")]
    assert pairs(validated.awaiting_approval) == [("live_web_scan", URL), ("tls_scan", URL + "/")]
    assert validated.rejected == []


def test_s09_approved_live_capability_runs(env):
    validated = check(env, ("live_web_scan", URL), urls=(URL + "/",), approved=("live",))
    assert pairs(validated.steps) == [("live_web_scan", URL)] and validated.awaiting_approval == []


@pytest.mark.parametrize("approved", [(), ("",), ("LIVE",), ("all",), ("path",), ("live_web_scan",)])
def test_s09_only_the_exact_live_approval_unlocks_live_capabilities(env, approved):
    for capability in LIVE_CAPABILITIES:
        validated = check(env, (capability, URL), urls=(URL,), approved=approved)
        assert validated.steps == [], capability
        assert pairs(validated.awaiting_approval) == [(capability, URL)]


def test_s09_path_capability_cannot_take_a_url_and_live_capability_cannot_take_a_path(env):
    validated = check(env, ("source_scan", URL), ("live_web_scan", "backend"), urls=(URL,), approved=("live",))
    assert validated.steps == [] and len(validated.rejected) == 2


def test_s09_mixed_plan_keeps_only_the_valid_steps(env):
    validated = check(
        env, ("dependency_scan", "frontend"), ("run_shell", "rm -rf /"), ("secret_scan", "../../etc"),
        ("live_web_scan", "https://evil.example"), ("source_scan", "backend/app.py"), ("live_web_scan", URL), ("source_scan", "backend"),
        urls=(URL,))
    assert pairs(validated.steps) == [("dependency_scan", "frontend"), ("source_scan", "backend")]
    assert pairs(validated.awaiting_approval) == [("live_web_scan", URL)]
    assert sorted(r.reason for r in validated.rejected) == sorted([
        "not a registered capability", "path is outside the authorized scan root",
        "URL was not authorized by the operator for this run", "not a component found by project discovery"])


def test_s09_test_fixture_component_is_a_valid_target_when_asked_explicitly(tmp_path):
    root = tmp_path / "p"
    write(root, "tests/fixtures/sample/requirements.txt", "flask==0.12\n")
    environment = discover_environment(root, make_settings(tmp_path))
    validated = check(environment, ("dependency_scan", "tests/fixtures/sample"))
    assert pairs(validated.steps) == [("dependency_scan", "tests/fixtures/sample")]


# ------------------------------------------------------------------ 11. coverage
def test_s11_coverage_gaps_reports_omitted_backend(env):
    done = [PlanStep(capability=c, target=t) for c, t in [
        ("dependency_scan", "frontend"), ("source_scan", "frontend"), ("secret_scan", "frontend"),
        ("infrastructure_scan", "infra"), ("server_config_scan", "infra")]]
    gaps = coverage_gaps(env, done)
    assert [(g["component"], g["capability"]) for g in gaps] == [
        ("backend", "infrastructure_scan"), ("backend", "dependency_scan"), ("backend", "source_scan"), ("backend", "secret_scan")]
    assert all("backend" in g["reason"] and "was not run" in g["reason"] for g in gaps)


def test_s11_nothing_executed_means_everything_is_a_gap(env):
    assert len(coverage_gaps(env, [])) == 9


def test_s11_step_on_enclosing_directory_covers_nested_component(tmp_path):
    root = tmp_path / "mono"
    write(root, "requirements.txt", "flask==2.0.0\n")
    write(root, "main.py", "x = 1\n")
    write(root, "services/api/requirements.txt", "flask==2.0.0\n")
    write(root, "services/api/app.py", "x = 1\n")
    environment = discover_environment(root, make_settings(tmp_path))
    assert [c.path for c in environment.components] == [".", "services/api"]
    root_steps = [PlanStep(capability=c, target=".") for c in ("dependency_scan", "source_scan", "secret_scan")]
    assert coverage_gaps(environment, root_steps) == []
    nested_only = [PlanStep(capability=c, target="services/api") for c in ("dependency_scan", "source_scan", "secret_scan")]
    assert {g["component"] for g in coverage_gaps(environment, nested_only)} == {"."}


def test_s11_similarly_named_sibling_does_not_count_as_covering(tmp_path):
    root = tmp_path / "p"
    write(root, "api/requirements.txt", "flask==2.0.0\n")
    write(root, "api-v2/requirements.txt", "flask==2.0.0\n")
    environment = discover_environment(root, make_settings(tmp_path))
    gaps = coverage_gaps(environment, [PlanStep(capability="dependency_scan", target="api")])
    assert [(g["component"], g["capability"]) for g in gaps] == [("api-v2", "dependency_scan")]


def test_s11_test_fixtures_are_not_coverage_gaps(tmp_path):
    root = tmp_path / "p"
    write(root, "tests/fixtures/sample/requirements.txt", "flask==0.12\n")
    environment = discover_environment(root, make_settings(tmp_path))
    assert coverage_gaps(environment, []) == []


# ------------------------------------------------------------------ 18. no command execution anywhere
def test_s18_capability_registry_is_exactly_the_documented_allowlist():
    assert set(CAPABILITIES) == PATH_CAPABILITIES | LIVE_CAPABILITIES
    assert set(CORRECTIONS) == {"retry_step", "scan_component", "revalidate_findings", "flag_for_review"}
    for name, cap in CAPABILITIES.items():
        assert cap.name == name
        assert cap.target == ("url" if name in LIVE_CAPABILITIES else "path")
        assert (cap.approval == "live") == (name in LIVE_CAPABILITIES), name
        assert cap.network == (name in LIVE_CAPABILITIES), name


def test_s18_every_capability_maps_only_to_registered_scanners():
    registry = all_scanners()
    for cap in CAPABILITIES.values():
        assert cap.modules, cap.name
        for module in cap.modules:
            assert module in registry, f"{cap.name} -> {module} is not a registered scanner"
            kind = registry[module].kind
            assert kind is not ScanKind.HOST, f"{cap.name} must not reach the host/SSH command runner"
            if cap.target == "url":
                assert kind is ScanKind.LIVE, f"{cap.name} -> {module}"
            else:
                assert kind in (ScanKind.SOURCE, ScanKind.CONFIG), f"{cap.name} -> {module}"
    assert "host" not in {m for c in CAPABILITIES.values() for m in c.modules}


def test_s18_relevant_table_only_names_registered_path_capabilities():
    for kind, names in RELEVANT.items():
        assert kind in {"manifests", "source", "infrastructure", "server_config"}
        assert set(names) <= PATH_CAPABILITIES


def test_s18_model_view_of_capabilities_hides_implementation():
    described = describe_for_model()
    assert {d["capability"] for d in described} == set(CAPABILITIES)
    for d in described:
        assert set(d) == {"capability", "description", "target", "needs_operator_approval"}
        assert d["needs_operator_approval"] is (d["capability"] in LIVE_CAPABILITIES)


FORBIDDEN_IMPORTS = {"subprocess", "pickle", "marshal", "shelve", "pty", "ctypes", "importlib", "runpy", "code", "socket", "shlex",
                     "multiprocessing", "dill", "paramiko"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "system", "popen", "spawn", "execv", "execve", "execl", "fork",
                   "create_subprocess_exec", "create_subprocess_shell", "run_in_executor", "startfile"}
FORBIDDEN_INTERNAL = ("vulnix.scanners.host", "vulnix.core.ssh")


def ai_sources() -> list[Path]:
    files = sorted((SRC / "ai").glob("*.py")) + [SRC / "cli" / "ai.py"]
    assert len(files) >= 9
    return files


@pytest.mark.parametrize("path", ai_sources(), ids=lambda p: p.name)
def test_s18_ai_code_cannot_execute_commands(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in FORBIDDEN_IMPORTS, f"{path.name}:{node.lineno} imports {alias.name}"
                assert not alias.name.startswith(FORBIDDEN_INTERNAL), f"{path.name}:{node.lineno} imports {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            assert module.split(".")[0] not in FORBIDDEN_IMPORTS, f"{path.name}:{node.lineno} imports from {module}"
            assert not module.startswith(FORBIDDEN_INTERNAL), f"{path.name}:{node.lineno} imports from {module}"
            if module == "os":
                assert not {a.name for a in node.names} & FORBIDDEN_CALLS, f"{path.name}:{node.lineno}"
        elif isinstance(node, ast.Call):
            name = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else ""
            if name == "compile" and isinstance(node.func, ast.Attribute):
                assert isinstance(node.func.value, ast.Name) and node.func.value.id == "re", f"{path.name}:{node.lineno}"
                continue  # re.compile builds a pattern, not code
            assert name not in FORBIDDEN_CALLS, f"{path.name}:{node.lineno} calls {name}()"
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
            assert node.attr in {"environ", "walk", "path", "sep"}, f"{path.name}:{node.lineno} uses os.{node.attr}"


def test_s18_ast_scan_actually_detects_violations():
    """Guard against a scan that passes because it looks at nothing."""
    bad = ast.parse("import subprocess\nfrom os import system\nresult = eval('1')\nos.system('id')\n")
    imports = {a.name for n in ast.walk(bad) if isinstance(n, ast.Import) for a in n.names}
    calls = {n.func.id if isinstance(n.func, ast.Name) else n.func.attr for n in ast.walk(bad) if isinstance(n, ast.Call)}
    assert imports & FORBIDDEN_IMPORTS == {"subprocess"}
    assert calls & FORBIDDEN_CALLS == {"eval", "system"}
