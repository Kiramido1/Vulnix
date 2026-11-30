"""End-to-end CLI tests: real commands, real database, a real (local, intentionally weak) HTTP server.

Nothing outside 127.0.0.1 is contacted: source scans run with --no-network and the live target is
a server started by the test itself.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vulnix.cli.main import app

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "vulnerable_app"
runner = CliRunner()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNIX_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.chdir(tmp_path)
    return tmp_path / "home"


@pytest.fixture
def project(tmp_path):
    """A copy outside any 'tests/' directory, as a user would scan it."""
    dest = tmp_path / "shop"
    shutil.copytree(FIXTURE, dest)
    return dest


def run(*args: str):
    return runner.invoke(app, list(args))


def scan_json(tmp_path, *args: str) -> tuple[int, dict]:
    out = tmp_path / "out.json"
    result = run(*args, "--format", "json", "-o", str(out))
    return result.exit_code, (json.loads(out.read_text()) if out.exists() else {})


# ------------------------------------------------------------------ help / argument handling / exit codes
def test_help_lists_all_command_groups():
    result = run("--help")
    assert result.exit_code == 0 and all(word in result.output for word in ("scan", "intel", "report"))
    scan_help = run("scan", "--help").output
    for command in ("all", "source", "frontend", "backend", "dependencies", "code", "secrets", "live", "headers", "tls", "cookies", "cors", "server", "infra"):
        assert command in scan_help
    assert "cveorg" in run("intel", "update", "--help").output


@pytest.mark.parametrize("args,code,message", [
    (("scan", "source", "/no/such/path"), 2, "path does not exist"),
    (("scan", "live", "not-a-url"), 2, "not a valid http(s) URL"),
    (("scan", "live", "ftp://example.com"), 2, "not a valid http(s) URL"),
    (("scan", "server"), 2, "nothing to scan"),
    (("scan", "server", "--local", "--ssh", "a@b"), 2, "mutually exclusive"),
    (("scan", "server", "--ssh", "user@host"), 4, "--i-am-authorized"),
    (("scan", "server", "--ssh", "-oProxyCommand=x@host", "--i-am-authorized"), 4, ""),
    (("report", "--latest"), 2, "no scans stored yet"),
    (("report",), 2, "no scans stored yet"),
    (("report", "--run", "999"), 2, "not found"),
    (("intel", "cve", "NOT-A-CVE"), 2, "not a CVE identifier"),
    (("intel", "update", "--source", "shodan"), 2, "unknown intelligence source"),
])
def test_usage_errors_have_clear_messages_and_exit_codes(args, code, message):
    result = run(*args)
    assert result.exit_code == code, result.output
    assert message in result.output.replace("\n", " ")


def test_invalid_option_values(project):
    assert run("scan", "secrets", str(project), "--severity", "BANANA").exit_code == 2
    assert run("scan", "secrets", str(project), "--fail-on", "BANANA").exit_code == 2
    assert run("scan", "secrets", str(project), "--format", "pdf").exit_code == 2
    assert run("--profile", "nope", "scan", "secrets", str(project)).exit_code == 2


def test_private_target_is_refused_without_explicit_authorization():
    result = run("scan", "headers", "http://127.0.0.1:9/")
    assert result.exit_code == 4 and "--allow-private" in result.output.replace("\n", " ")
    result = run("scan", "headers", "http://169.254.169.254/latest/meta-data/")
    assert result.exit_code == 4


# ------------------------------------------------------------------ source scans (offline)
def test_scan_all_offline_runs_every_source_module_and_classifies(project, tmp_path):
    code, data = scan_json(tmp_path, "scan", "all", str(project), "--no-network")
    assert code == 1  # HIGH findings exist -> CI failure by default
    modules = {m["name"]: m["status"] for m in data["scan"]["modules"]}
    assert modules == {"discovery": "ok", "dependencies": "ok", "code": "ok", "secrets": "ok", "infra": "ok", "server-config": "ok"}
    assert data["scan"]["status"] == "completed"
    rules = {f["rule_id"] for f in data["findings"]}
    for expected in ("SAST-PY-SQLI", "SAST-PY-CMDI", "SAST-PY-DESERIALIZATION", "SAST-PY-PATH-TRAVERSAL", "INFRA-COMPOSE-PRIVILEGED",
                     "INFRA-COMPOSE-DOCKER-SOCKET", "INFRA-TF-SG-OPEN-INGRESS", "INFRA-TF-RDS-PUBLIC", "INFRA-K8S-PRIVILEGED", "SECRET-DB-URL"):
        assert expected in rules, f"{expected} missing"
    assert any(r.startswith("SRV-NGINX") for r in rules)
    names = {t["name"] for t in data["technologies"]}
    assert {"Django", "Flask", "Next.js", "React", "Docker", "Kubernetes", "Terraform", "NGINX"} <= names
    assert len(data["dependencies"]) == 15
    for f in data["findings"]:
        assert f["evidence"] and f["attack"]["finding_class"] and f["risk"]["rationale"] and f["source_provenance"]
        assert f["finding_id"].startswith("SEC-") and f["remediation"]
    assert any("never been checked against OSV" in n or "offline" in n.lower() for n in data["scan"]["notes"])
    # safe.py is the false-positive control: nothing may be reported in it
    assert not [f for f in data["findings"] if any(e.get("file") == "backend/safe.py" for e in f["evidence"])]


def test_no_secret_value_reaches_any_output_format(project, tmp_path):
    secrets = ["fixture-Pa55word-not-real", "Tr0ub4dor-fixture-only", "fixture-secret-value-123456", "fixture-compose-password-1",
               "fixture-jwt-secret-abcdef", "fixture-terraform-password"]
    result = run("scan", "all", str(project), "--no-network", "--fail-on", "never")
    assert result.exit_code == 0
    outputs = [result.output]
    for fmt, ext in (("json", "json"), ("html", "html"), ("markdown", "md"), ("sarif", "sarif")):
        out = tmp_path / f"r.{ext}"
        assert run("report", "--latest", "--format", fmt, "-o", str(out)).exit_code == 0
        outputs.append(out.read_text())
    home = tmp_path / "home"
    outputs.append((home / "audit.log").read_text())
    outputs.append((home / "vulnix.db").read_bytes().decode("latin-1"))
    for text in outputs:
        for secret in secrets:
            assert secret not in text


def test_individual_source_commands(project, tmp_path):
    code, deps = scan_json(tmp_path, "scan", "dependencies", str(project), "--no-network", "--fail-on", "never")
    assert code == 0 and {m["name"] for m in deps["scan"]["modules"]} == {"discovery", "dependencies"}
    code, secrets = scan_json(tmp_path, "scan", "secrets", str(project), "--fail-on", "never")
    assert code == 0 and secrets["findings"] and {f["category"] for f in secrets["findings"]} == {"SECRET"}
    code, infra = scan_json(tmp_path, "scan", "infra", str(project), "--fail-on", "never")
    assert code == 0 and {f["category"] for f in infra["findings"]} == {"INFRASTRUCTURE"}
    code, code_scan = scan_json(tmp_path, "scan", "code", str(project), "--fail-on", "never")
    assert code == 0 and {f["category"] for f in code_scan["findings"]} == {"SOURCE_CODE"}
    code, server = scan_json(tmp_path, "scan", "server", "--config", str(project / "infra" / "nginx"), "--fail-on", "never")
    assert code == 0 and {f["category"] for f in server["findings"]} == {"SERVER_CONFIG"}
    code, backend = scan_json(tmp_path, "scan", "backend", str(project / "backend"), "--no-network", "--fail-on", "never")
    assert code == 0 and all(f["component"] != "Frontend" for f in backend["findings"])


def test_severity_filter_fail_on_and_exclude(project, tmp_path):
    _, everything = scan_json(tmp_path, "scan", "infra", str(project), "--fail-on", "never")
    code, high = scan_json(tmp_path, "scan", "infra", str(project), "--severity", "HIGH")
    assert code == 1 and high["findings"] and {f["severity"] for f in high["findings"]} <= {"HIGH", "CRITICAL"}
    assert len(high["findings"]) < len(everything["findings"])
    code, _ = scan_json(tmp_path, "scan", "infra", str(project), "--fail-on", "CRITICAL")
    assert code == 0  # HIGH findings exist but the threshold is CRITICAL
    code, excluded = scan_json(tmp_path, "scan", "infra", str(project), "--exclude", "infra/terraform", "--fail-on", "never")
    assert not any(f["rule_id"].startswith("INFRA-TF") for f in excluded["findings"])
    assert any(f["rule_id"].startswith("INFRA-TF") for f in everything["findings"])


def test_empty_and_hostile_projects_do_not_crash(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    code, data = scan_json(tmp_path, "scan", "all", str(empty), "--no-network")
    assert code == 0 and data["findings"] == [] and data["scan"]["status"] == "completed"
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "package.json").write_text("{ this is not json")
    (bad / "package-lock.json").write_text('{"lockfileVersion": 3, "packages": ')
    (bad / "pom.xml").write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><project>&e;</project>')
    (bad / "docker-compose.yml").write_text("services: [unclosed\n  - x: {")
    (bad / "main.tf").write_text('resource "aws_instance" "x" {\n  ami = "unterminated\n')
    (bad / "app.py").write_text("def broken(:\n    pass\n")
    (bad / "nginx.conf").write_text("http { server { listen 80;\n")
    (bad / "blob.bin").write_bytes(bytes(range(256)) * 50)
    (bad / "notes.unknownext").write_text("nothing to see")
    (bad / "link").symlink_to("/etc/passwd")
    code, data = scan_json(tmp_path, "scan", "all", str(bad), "--no-network", "--fail-on", "never")
    assert code == 0 and all(m["status"] == "ok" for m in data["scan"]["modules"]), data["scan"]["modules"]
    notes = " ".join(data["scan"]["notes"])
    assert "package.json" in notes and "pom.xml" in notes  # malformed inputs are reported, not hidden
    assert "root:" not in json.dumps(data)  # the XXE entity and the symlink were never read


def test_config_file_and_profile(project, tmp_path):
    cfg = tmp_path / "vulnix.yaml"
    cfg.write_text("min_severity: HIGH\ndisabled_rules: [INFRA-COMPOSE-PRIVILEGED]\nexcludes: [infra/terraform]\n")
    out = tmp_path / "c.json"
    result = run("--config", str(cfg), "scan", "infra", str(project), "--fail-on", "never", "--format", "json", "-o", str(out))
    assert result.exit_code == 0, result.output
    data = json.loads(out.read_text())
    rules = {f["rule_id"] for f in data["findings"]}
    assert "INFRA-COMPOSE-PRIVILEGED" not in rules and "INFRA-COMPOSE-DOCKER-SOCKET" in rules
    assert not any(r.startswith("INFRA-TF") for r in rules) and {f["severity"] for f in data["findings"]} <= {"HIGH", "CRITICAL"}
    bad = tmp_path / "bad.yaml"
    bad.write_text("concurrency: [not, a, number]\n")
    assert run("--config", str(bad), "scan", "infra", str(project)).exit_code == 2


def test_reports_in_all_formats_agree(project, tmp_path):
    assert run("--quiet", "scan", "all", str(project), "--no-network", "--fail-on", "never").exit_code == 0
    files = {}
    for fmt, ext in (("json", "json"), ("html", "html"), ("markdown", "md"), ("sarif", "sarif")):
        out = tmp_path / f"report.{ext}"
        assert run("report", "--latest", "--format", fmt, "-o", str(out)).exit_code == 0
        files[fmt] = out.read_text()
    data = json.loads(files["json"])
    ids = [f["finding_id"] for f in data["findings"]]
    assert len(ids) == len(set(ids)) > 20
    sarif = json.loads(files["sarif"])
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == len(ids)
    for finding_id in ids:
        assert finding_id in files["html"] and finding_id in files["markdown"]
    assert run("report", "--list").exit_code == 0 and run("report", "--run", "1", "--format", "json").exit_code == 0


def test_database_survives_reopen_and_concurrent_scans(project, tmp_path, home):
    import concurrent.futures
    import subprocess
    import sys

    env = {"VULNIX_HOME": str(home), "PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    if os.name == "nt":  # Windows cannot start Python, or load its socket provider, without these
        env = {**{k: v for k, v in os.environ.items() if k.upper() in ("SYSTEMROOT", "PATH", "TEMP", "TMP")}, **env,
               "PATH": os.environ.get("PATH", "")}
    cmd = [sys.executable, "-m", "vulnix.cli.main", "--quiet", "scan", "secrets", str(project), "--fail-on", "never"]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda _: subprocess.run(cmd, env=env, capture_output=True, timeout=120, check=False), range(4)))
    assert [r.returncode for r in results] == [0, 0, 0, 0], [r.stderr.decode()[-400:] for r in results]
    listing = run("report", "--list").output
    assert all(f" {n} " in listing or f"│ {n} " in listing for n in (1, 2, 3, 4))


def test_intel_commands_offline(home):
    status = run("intel", "status")
    assert status.exit_code == 0 and all(s in status.output for s in ("nvd", "osv", "ghsa", "kev", "epss", "cveorg", "exploitdb"))
    assert "never synced" in status.output
    as_json = json.loads(run("intel", "status", "--json").output)
    assert {s["name"] for s in as_json} == {"nvd", "osv", "ghsa", "kev", "epss", "cveorg", "exploitdb"} and all(s["last_run"] is None for s in as_json)
    empty = run("intel", "exploits", "nginx")
    assert empty.exit_code == 0 and "cache is empty" in empty.output.replace("\n", " ")
    assert "no cached intelligence" in run("intel", "search", "nginx").output
    offline = run("intel", "cve", "CVE-2021-44228", "--offline")
    assert offline.exit_code == 1 and "not in the local cache" in offline.output


# ------------------------------------------------------------------ live scan against a controlled local target
class WeakHandler(BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""

    def log_message(self, *args):  # silence
        pass

    def _send(self, status, body=b"", ctype="text/html", extra=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        origin = self.headers.get("Origin")
        if origin:  # reflects any origin with credentials: the classic CORS flaw
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, b"<html><head><title>Shop</title></head><body>hello</body></html>",
                       extra=[("Set-Cookie", "sessionid=abc123opaque; Path=/"), ("Set-Cookie", "theme=dark; Path=/")])
        elif self.path == "/.git/HEAD":
            self._send(200, b"ref: refs/heads/main\n", "text/plain")
        elif self.path == "/.env":
            self._send(200, b"DB_PASSWORD=live-target-secret-777\nDEBUG=true\n", "text/plain")
        else:
            self._send(404, b"<html><body>not found</body></html>")

    do_HEAD = do_GET

    def do_OPTIONS(self):
        self._send(204, extra=[("Allow", "GET, HEAD, OPTIONS, TRACE"), ("Access-Control-Allow-Methods", "GET, PUT, DELETE")])


@pytest.fixture
def weak_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), WeakHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_live_scan_against_local_weak_server(weak_server, tmp_path):
    code, data = scan_json(tmp_path, "scan", "live", weak_server, "--allow-private")
    assert code == 1, data.get("scan")
    modules = {m["name"]: m["status"] for m in data["scan"]["modules"]}
    assert all(modules[m] == "ok" for m in ("fingerprint", "headers", "cookies", "cors", "tls", "webserver")), data["scan"]["modules"]
    rules = {f["rule_id"] for f in data["findings"]}
    for expected in ("HDR-CSP-MISSING", "HDR-SERVER-VERSION", "HDR-X-POWERED-BY", "CKY-NO-HTTPONLY", "CORS-REFLECTED-ORIGIN-CREDENTIALS",
                     "WEB-EXPOSED-GIT", "WEB-EXPOSED-ENV", "TLS-NOT-USED"):
        assert expected in rules, f"{expected} missing from {sorted(rules)}"
    assert "live-target-secret-777" not in json.dumps(data)  # the exposed .env content is never copied into the report
    names = {(t["name"], t["version"]) for t in data["technologies"]}
    assert ("NGINX", "1.18.0") in names and ("PHP", "7.4.3") in names
    cors = next(f for f in data["findings"] if f["rule_id"] == "CORS-REFLECTED-ORIGIN-CREDENTIALS")
    assert cors["status"] == "CONFIRMED" and cors["attack"]["finding_class"] == "CONFIGURATION_WEAKNESS"
    assert all(f["target"].startswith("http://127.0.0.1") for f in data["findings"])
    home = tmp_path / "home"
    audit = (home / "audit.log").read_text()
    assert "http_request" in audit and "127.0.0.1" in audit and "TRACE" not in audit  # safe methods only, all logged


def test_live_scan_connection_refused_is_reported_not_crashed(tmp_path):
    code, data = scan_json(tmp_path, "scan", "headers", "http://127.0.0.1:9/", "--allow-private", "--timeout", "3")
    assert code == 3 and data == {} or data.get("scan", {}).get("status") == "failed"


def test_quiet_and_verbose_are_accepted_before_or_after_the_command(project):
    after = run("scan", "infra", str(project), "--fail-on", "never", "--quiet")
    before = run("--quiet", "scan", "infra", str(project), "--fail-on", "never")
    assert after.exit_code == before.exit_code == 0 and after.output.strip() == "" and before.output.strip() == ""
    assert run("scan", "infra", str(project), "--fail-on", "never", "-v").exit_code == 0


def test_init_doctor_and_default_path(project, monkeypatch):
    monkeypatch.chdir(project)
    (project / ".git").mkdir()
    first = run("init")
    assert first.exit_code == 0 and (project / "vulnix.yaml").is_file()
    assert "vulnix-reports/" in (project / ".gitignore").read_text().splitlines()
    (project / "vulnix.yaml").write_text("min_severity: HIGH\n")
    assert "kept" in run("init").output and (project / "vulnix.yaml").read_text() == "min_severity: HIGH\n"  # never overwritten silently
    assert (project / ".gitignore").read_text().count("vulnix-reports/") == 1
    scan = run("scan", "infra", "--fail-on", "never", "--format", "json", "-o", "out.json")  # no path: current directory
    assert scan.exit_code == 0, scan.output
    data = json.loads((project / "out.json").read_text())
    assert data["findings"] and {f["severity"] for f in data["findings"]} <= {"HIGH", "CRITICAL"}  # project config was picked up
    assert run("report", "--latest").exit_code == 0 and (project / "vulnix-reports" / "scan-1.html").is_file()
    doctor = run("doctor")
    assert doctor.exit_code == 0 and "scan modules" in doctor.output and "never synchronized" in doctor.output
    assert run("init", "--force").exit_code == 0 and "profile: standard" in (project / "vulnix.yaml").read_text()
