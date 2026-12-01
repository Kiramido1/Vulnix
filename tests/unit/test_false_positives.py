"""Things that look like a finding and are not. Each case has a counterpart that must still be reported."""

from __future__ import annotations

from vulnix.core.orchestrator import finalize_findings
from vulnix.core.scanner import ScanContext
from vulnix.scanners.secrets.analyzer import analyze_text
from vulnix.scanners.source_code import analyze_python, analyze_source

SHA = "0123456789abcdef0123456789abcdef01234567"
TOKEN = "q7Lk2ZpX9vB4nT8mR1cW6yH3dF5gJ0sA"


def secrets(text: str, path: str = "config/settings.py") -> list[str]:
    return [f.rule_id for f in analyze_text(text, path, [])]


def js(code: str) -> list[str]:
    return [f.rule_id for f in analyze_source("javascript", code, "src/app.js")]


def py(code: str) -> list[str]:
    return [f.rule_id for f in analyze_python(code, "app/views.py")]


# -- secrets -----------------------------------------------------------------------------------
def test_pinned_commit_and_digest_are_not_high_entropy_secrets():
    assert secrets(f"      uses: actions/checkout@{SHA} # v4\n", ".github/workflows/ci.yml") == []
    assert secrets(f"image: nginx@sha256:{SHA}{SHA[:24]}\n", "deploy/compose.yaml") == []
    assert secrets(f"api_token: {SHA}\n", "deploy/app.yaml") != []  # the same value as a token is reported


def test_a_name_stored_under_a_key_like_name_is_not_an_api_key():
    assert secrets('const AuthProxyUserKey = "proxy_user"\n', "auth.go") == []
    assert secrets('const authHeaderKey = "x-forwarded-user"\n', "auth.go") == []
    assert secrets(f'const AuthKey = "{TOKEN}"\n', "auth.go") != []


def test_assignment_inside_a_docstring_is_documentation():
    code = f'def configure():\n    """Example::\n\n        SECRET_KEY = \'{TOKEN}\'\n    """\n    return None\n'
    assert secrets(code) == []
    assert secrets(f"SECRET_KEY = '{TOKEN}'\n") != []


def test_stored_password_hash_is_not_a_credential():
    assert secrets('hashed_password = "fakehashedsecret-of-johndoe"\n') == []
    assert "SAST-PY-HARDCODED-CREDENTIAL" not in py('user = {"hashed_password": "$argon2id$v=19$m=65536$abc$def"}\n')
    assert "SAST-PY-HARDCODED-CREDENTIAL" in py('db_password = "Tr0ub4dor-fixture"\n')


# -- python ------------------------------------------------------------------------------------
def test_password_equality_in_dunder_eq_is_not_a_login_check():
    eq = "class Auth:\n    def __eq__(self, other):\n        return self.password == getattr(other, 'password', None)\n"
    assert "SAST-PY-AUTH-WEAK" not in py(eq)
    login = "def login(user, password):\n    return user.password == password\n"
    assert "SAST-PY-AUTH-WEAK" in py(login)


# -- javascript --------------------------------------------------------------------------------
def test_redirect_to_a_path_on_this_site_is_not_an_open_redirect():
    assert "SAST-JS-OPEN-REDIRECT" not in js("app.get('/u', (req, res) => { res.redirect('/user/' + req.params.id); });\n")
    assert "SAST-JS-OPEN-REDIRECT" in js("app.get('/u', (req, res) => { res.redirect(req.query.next); });\n")
    assert "SAST-JS-OPEN-REDIRECT" in js("app.get('/u', (req, res) => { res.redirect('/' + req.query.next); });\n")  # //evil.example


def test_send_file_with_root_is_not_path_traversal():
    safe = "app.get('/f', (req, res) => { res.sendFile(req.params.name, { root: FILES_DIR }); });\n"
    unsafe = "app.get('/f', (req, res) => { res.sendFile(req.params.name); });\n"
    assert "SAST-JS-PATH-TRAVERSAL" not in js(safe)
    assert "SAST-JS-PATH-TRAVERSAL" in js(unsafe)


def test_error_parameter_of_a_render_callback_is_not_a_leak():
    assert "SAST-JS-INFO-LEAK" not in js("app.get('/', (req, res) => { res.render('user', function (err, html) { done(); }); });\n")
    assert "SAST-JS-INFO-LEAK" in js("app.use((err, req, res, next) => { res.render('500', { error: err }); });\n")


# -- infrastructure and server configuration ---------------------------------------------------
def test_path_of_a_mounted_secret_is_not_a_plaintext_secret():
    from vulnix.scanners.infrastructure.common import is_literal_secret

    assert not is_literal_secret("/run/secrets/db-password")
    assert is_literal_secret("mysecretpassword")


def test_catch_all_server_that_only_returns_needs_no_content_headers():
    from vulnix.scanners.server_config.nginx_parser import parse_nginx
    from vulnix.scanners.server_config.nginx_rules import analyze_nginx

    def rules(conf: str) -> set[str]:
        return {f.rule_id for f in analyze_nginx(parse_nginx(conf, "nginx.conf", None), "nginx.conf")}

    sink = "http { server_tokens off; server { listen 80 default_server; server_name _; return 444; } }\n"
    site = "http { server_tokens off; server { listen 80; root /srv/www; location / { index index.html; } } }\n"
    assert "SRV-NGINX-MISSING-SECURITY-HEADERS" not in rules(sink)
    assert "SRV-NGINX-MISSING-SECURITY-HEADERS" in rules(site)


async def test_template_fragment_beside_a_main_config_is_not_judged_for_inherited_settings(tmp_path, settings):
    from vulnix.scanners.server_config.scanner import ServerConfigScanner

    hardened = ("http {\n  server_tokens off;\n  add_header X-Frame-Options DENY always;\n"
                "  add_header X-Content-Type-Options nosniff always;\n"
                "  add_header Content-Security-Policy \"default-src 'self'\" always;\n  include conf.d/*.conf;\n}\n")
    site = "server {\n  listen 80;\n  root /srv/www;\n  location / { index index.html; }\n}\n"
    (tmp_path / "conf.d" / "templates").mkdir(parents=True)
    (tmp_path / "nginx.conf").write_text("events {}\n" + hardened)
    (tmp_path / "conf.d" / "site.conf").write_text(site)
    (tmp_path / "conf.d" / "templates" / "example.conf").write_text(site)  # not included by nginx.conf
    findings = await ServerConfigScanner().run(ScanContext(settings=settings, root=tmp_path))
    absent = {"SRV-NGINX-SERVER-TOKENS", "SRV-NGINX-MISSING-SECURITY-HEADERS", "SRV-NGINX-NO-HSTS"}
    assert [f.rule_id for f in findings if f.rule_id in absent] == []
    # the same fragment on its own (no main configuration in the project) is still judged
    (tmp_path / "nginx.conf").unlink()
    (tmp_path / "conf.d" / "site.conf").unlink()
    alone = await ServerConfigScanner().run(ScanContext(settings=settings, root=tmp_path))
    assert "SRV-NGINX-MISSING-SECURITY-HEADERS" in {f.rule_id for f in alone}


# -- tests, examples and documentation ---------------------------------------------------------
VULN = "import os\nfrom flask import request\n\ndef run():\n    os.system('ping ' + request.args['host'])\n"


def _scan_paths(settings, paths: list[str]) -> tuple[list[str], list[str]]:
    ctx = ScanContext(settings=settings)
    raw = [f for path in paths for f in analyze_python(VULN, path)]
    return [f.target for f in finalize_findings(raw, ctx)], ctx.inventory.notes


def test_findings_in_tests_examples_and_docs_are_hidden_by_default(settings):
    paths = ["app/views.py", "tests/test_views.py", "examples/demo/app.py", "docs_src/tutorial001.py", "app/test_ping.py"]
    shown, notes = _scan_paths(settings, paths)
    assert shown == ["app/views.py"]
    assert len(notes) == 1 and notes[0].startswith("4 finding(s) in tests") and "--include-tests" in notes[0]
    settings.include_tests = True
    shown, notes = _scan_paths(settings, paths)
    assert sorted(shown) == sorted(paths) and notes == []


def test_provider_format_secret_in_a_test_file_is_still_reported(settings):
    aws = 'AWS_ACCESS_KEY_ID = "AKIAQ3EGUZ7XJ2LMNB5T"\n'
    generic = f'api_token = "{TOKEN}"\n'
    raw = analyze_text(aws + generic, "tests/test_upload.py", [])
    assert len(raw) == 2
    kept = finalize_findings(raw, ScanContext(settings=settings))
    assert [f.rule_id for f in kept] == ["SECRET-AWS-ACCESS-KEY"]
