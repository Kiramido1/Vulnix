"""Python SAST engine: every rule fires on vulnerable.py at a known line and stays quiet on safe.py."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from vulnix.models import Category, Component, Confidence, EvidenceType, FindingStatus, Severity
from vulnix.scanners.source_code import LANGUAGES, analyze_python, analyze_source

FIXTURES = Path(__file__).parent.parent / "fixtures" / "sast" / "python"
SECRET_TOKEN = "fixture-token-9f8e7d6c5b4a"
SECRET_PASSWORD = "fixture-pass-1a2b3c4d"

# (rule id, line in vulnerable.py) - written by hand next to the fixture
EXPECTED = [
    ("SAST-PY-HARDCODED-CREDENTIAL", 26),
    ("SAST-PY-AUTH-WEAK", 27),
    ("SAST-PY-AUTH-WEAK", 28),
    ("SAST-PY-SQLI", 36),
    ("SAST-PY-SQLI", 37),
    ("SAST-PY-SQLI", 42),
    ("SAST-PY-CMDI", 48),
    ("SAST-PY-CMDI", 49),
    ("SAST-PY-ARG-INJECTION", 50),  # list argv without a shell: argument injection (CWE-88), not CWE-78
    ("SAST-PY-PATH-TRAVERSAL", 57),
    ("SAST-PY-PATH-TRAVERSAL", 58),
    ("SAST-PY-PATH-TRAVERSAL", 59),
    ("SAST-PY-DESERIALIZATION", 64),
    ("SAST-PY-DESERIALIZATION", 65),
    ("SAST-PY-EVAL", 72),
    ("SAST-PY-EVAL", 73),
    ("SAST-PY-EVAL", 78),
    ("SAST-PY-WEAK-HASH", 82),
    ("SAST-PY-WEAK-CIPHER", 86),
    ("SAST-PY-WEAK-CIPHER", 87),
    ("SAST-PY-WEAK-RANDOM", 92),
    ("SAST-PY-TLS-VERIFY", 97),
    ("SAST-PY-TLS-VERIFY", 98),
    ("SAST-PY-TEMPFILE", 102),
    ("SAST-PY-TEMPFILE", 103),
    ("SAST-PY-HARDCODED-CREDENTIAL", 108),
    ("SAST-PY-JWT-NOVERIFY", 112),
    ("SAST-PY-UPLOAD", 118),
    ("SAST-PY-SSRF", 125),
    ("SAST-PY-XSS", 131),
    ("SAST-PY-XSS", 132),
    ("SAST-PY-XSS", 136),
    ("SAST-PY-AUTHZ-MISSING", 140),
    ("SAST-PY-AUTH-WEAK", 145),
    ("SAST-PY-AUTH-WEAK", 147),
    ("SAST-PY-AUTH-WEAK", 150),
    ("SAST-PY-INFO-LEAK", 160),
    ("SAST-PY-INFO-LEAK", 165),
    ("SAST-PY-DEBUG", 169),
    ("SAST-PY-CMDI", 170),
]
CWES = {
    "SAST-PY-SQLI": "CWE-89", "SAST-PY-CMDI": "CWE-78", "SAST-PY-ARG-INJECTION": "CWE-88", "SAST-PY-PATH-TRAVERSAL": "CWE-22",
    "SAST-PY-DESERIALIZATION": "CWE-502", "SAST-PY-EVAL": "CWE-95", "SAST-PY-WEAK-HASH": "CWE-328",
    "SAST-PY-WEAK-CIPHER": "CWE-327", "SAST-PY-WEAK-RANDOM": "CWE-330", "SAST-PY-TLS-VERIFY": "CWE-295",
    "SAST-PY-TEMPFILE": "CWE-377", "SAST-PY-DEBUG": "CWE-489", "SAST-PY-HARDCODED-CREDENTIAL": "CWE-798",
    "SAST-PY-JWT-NOVERIFY": "CWE-347", "SAST-PY-UPLOAD": "CWE-434", "SAST-PY-SSRF": "CWE-918",
    "SAST-PY-XSS": "CWE-79", "SAST-PY-AUTHZ-MISSING": "CWE-862", "SAST-PY-AUTH-WEAK": "CWE-287",
    "SAST-PY-INFO-LEAK": "CWE-209",
}


def scan(code: str, path: str = "app/views.py"):
    return analyze_python(code, path)


def hits(code: str, path: str = "app/views.py") -> list[tuple[str, int]]:
    return [(f.rule_id, f.evidence[0].line) for f in scan(code, path)]


@pytest.fixture(scope="module")
def vulnerable():
    return analyze_python((FIXTURES / "vulnerable.py").read_text(), "app/vulnerable.py")


def at(findings, rule_id: str, line: int):
    return next(f for f in findings if f.rule_id == rule_id and f.evidence[0].line == line)


# -- fixtures ----------------------------------------------------------------------------------
def test_vulnerable_fixture_reports_every_rule_at_its_line(vulnerable):
    assert [(f.rule_id, f.evidence[0].line) for f in vulnerable] == EXPECTED


def test_all_nineteen_rules_are_covered():
    assert {rule for rule, _ in EXPECTED} == set(CWES)
    assert len(CWES) == 20


def test_safe_fixture_reports_nothing():
    assert analyze_python((FIXTURES / "safe.py").read_text(), "app/safe.py") == []


def test_finding_shape(vulnerable):
    for f in vulnerable:
        assert f.status is FindingStatus.POTENTIAL
        assert f.category is Category.SOURCE_CODE
        assert f.component is Component.BACKEND
        assert f.cwe_ids == [CWES[f.rule_id]]
        assert f.target == "app/vulnerable.py"
        ev = f.evidence[0]
        assert ev.type is EvidenceType.CODE and ev.file == "app/vulnerable.py"
        assert ev.snippet and len(ev.snippet) <= 200
        text = f.model_dump_json().lower()
        assert "exploitable" not in text
        assert "test-code" not in f.tags


def test_severity_and_confidence_grades(vulnerable):
    tainted = at(vulnerable, "SAST-PY-SQLI", 36)
    assert (tainted.severity, tainted.confidence) == (Severity.HIGH, Confidence.HIGH)
    dynamic = at(vulnerable, "SAST-PY-SQLI", 42)
    assert (dynamic.severity, dynamic.confidence) == (Severity.MEDIUM, Confidence.LOW)
    assert "source" not in dynamic.evidence[0].data
    assert at(vulnerable, "SAST-PY-WEAK-HASH", 82).severity is Severity.LOW
    authz = at(vulnerable, "SAST-PY-AUTHZ-MISSING", 140)
    assert (authz.severity, authz.confidence) == (Severity.LOW, Confidence.LOW)
    assert "no authorization check detected in this handler (heuristic)" in authz.description
    assert at(vulnerable, "SAST-PY-EVAL", 78).confidence is Confidence.LOW


def test_taint_through_two_assignments_and_fstring(vulnerable):
    data = at(vulnerable, "SAST-PY-SQLI", 36).evidence[0].data
    assert data == {
        "source": {"line": 33, "expr": "rq.args"},
        "sink": {"line": 36, "call": "db.execute"},
        "flow": ["raw", "customer", "query"],
    }


def test_alias_imports_resolve_to_qualified_names(vulnerable):
    assert at(vulnerable, "SAST-PY-CMDI", 48).evidence[0].data["sink"]["call"] == "os.system"
    assert at(vulnerable, "SAST-PY-CMDI", 49).evidence[0].data["sink"]["call"] == "subprocess.run"
    assert at(vulnerable, "SAST-PY-CMDI", 170).evidence[0].data["source"] == {"line": 170, "expr": "sys.argv"}


def test_hardcoded_credential_value_is_redacted(vulnerable):
    for line in (26, 108):
        f = at(vulnerable, "SAST-PY-HARDCODED-CREDENTIAL", line)
        assert "[REDACTED]" in f.evidence[0].snippet
        assert f.evidence[0].redacted is True
    assert at(vulnerable, "SAST-PY-HARDCODED-CREDENTIAL", 26).evidence[0].snippet == 'API_TOKEN = "[REDACTED]"'
    for f in vulnerable:
        dumped = f.model_dump_json()
        assert SECRET_TOKEN not in dumped and SECRET_PASSWORD not in dumped
    plain = at(vulnerable, "SAST-PY-SQLI", 36).evidence[0]
    assert plain.snippet == "db.execute(query)" and plain.redacted is False


# -- engine behaviour --------------------------------------------------------------------------
def test_sanitizer_clears_taint():
    code = (
        "from flask import request\n"
        "def view(cur):\n"
        "    uid = int(request.args['id'])\n"
        "    cur.execute(f'SELECT * FROM t WHERE id = {uid}')\n"
        "    raw = request.args['id']\n"
        "    cur.execute(f'SELECT * FROM t WHERE id = {raw}')\n"
    )
    found = scan(code)
    assert [(f.rule_id, f.evidence[0].line, f.severity) for f in found] == [("SAST-PY-SQLI", 6, Severity.HIGH)]


def test_parameterized_query_and_constant_argv_do_not_fire():
    code = (
        "import subprocess\n"
        "def view(cur, user_id):\n"
        "    cur.execute('SELECT * FROM t WHERE id = ?', (user_id,))\n"
        "    subprocess.run(['ls', '-l'])\n"
    )
    assert hits(code) == []


def test_sink_inside_comment_or_string_does_not_fire():
    code = (
        "# os.system(cmd); eval(data); pickle.loads(blob)\n"
        "HELP = 'run eval(expr) or yaml.load(text) at your own risk'\n"
        "def doc():\n"
        "    \"\"\"hashlib.md5(x) and subprocess.run(cmd, shell=True)\"\"\"\n"
        "    return HELP\n"
    )
    assert hits(code) == []


def test_syntax_error_returns_empty_list():
    assert scan("def broken(:\n    eval(x)\n") == []


def test_suppression_comment_same_and_previous_line():
    code = (
        "import hashlib, pickle\n"
        "def f(blob):\n"
        "    a = hashlib.md5(blob)  # vulnix:ignore\n"
        "    # vulnix:ignore[SAST-PY-DESERIALIZATION]\n"
        "    b = pickle.loads(blob)\n"
        "    c = hashlib.sha1(blob)  # vulnix:ignore[SAST-PY-SQLI]\n"
        "    return a, b, c\n"
    )
    assert hits(code) == [("SAST-PY-WEAK-HASH", 6)]


def test_findings_in_test_files_are_informational():
    code = "import pickle\ndef test_roundtrip(blob):\n    return pickle.loads(blob)\n"
    for path in ("tests/test_store.py", "pkg/test/helpers.py", "pkg/store_test.py", "conftest.py"):
        (f,) = scan(code, path)
        assert f.severity is Severity.INFO and "test-code" in f.tags
    (f,) = scan(code, "pkg/store.py")
    assert f.severity is Severity.HIGH and "test-code" not in f.tags


def test_request_sources_input_and_get_json():
    code = (
        "import os\n"
        "from flask import request\n"
        "def a():\n"
        "    os.system('echo ' + input())\n"
        "def b():\n"
        "    body = request.get_json()\n"
        "    os.system('echo ' + body['cmd'].strip().lower())\n"
        "def c():\n"
        "    os.system('echo ' + os.environ['HOME'])\n"
    )
    found = scan(code)
    assert [(f.rule_id, f.evidence[0].line, f.severity, f.confidence) for f in found] == [
        ("SAST-PY-CMDI", 4, Severity.HIGH, Confidence.HIGH),
        ("SAST-PY-CMDI", 7, Severity.HIGH, Confidence.HIGH),
        ("SAST-PY-CMDI", 9, Severity.MEDIUM, Confidence.LOW),  # os.environ is not a source
    ]
    assert found[1].evidence[0].data["source"] == {"line": 6, "expr": "request.get_json"}


def test_fastapi_handler_parameters_are_sources():
    code = (
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.get('/items/{name}')\n"
        "async def item(name: str, limit: int, db):\n"
        "    db.execute(f\"SELECT * FROM items WHERE name = '{name}' LIMIT {limit}\")\n"
        "def helper(name, db):\n"
        "    db.execute('SELECT * FROM items WHERE name = %s', (name,))\n"
    )
    (f,) = scan(code)
    assert (f.rule_id, f.evidence[0].line, f.severity) == ("SAST-PY-SQLI", 5, Severity.HIGH)
    assert f.evidence[0].data["source"] == {"line": 4, "expr": "parameter name"}


def test_django_view_request_attributes_are_sources():
    code = (
        "from django.db import connection\n"
        "def search(request):\n"
        "    term = request.GET.get('q')\n"
        "    sql = 'SELECT * FROM docs WHERE title = \"{}\"'.format(term)\n"
        "    with connection.cursor() as cur:\n"
        "        cur.execute(sql)\n"
    )
    (f,) = scan(code)
    assert (f.rule_id, f.evidence[0].line, f.confidence) == ("SAST-PY-SQLI", 6, Confidence.HIGH)
    assert f.evidence[0].data["flow"] == ["term", "sql"]


def test_tuple_unpacking_and_augmented_assignment_propagate():
    code = (
        "import os\n"
        "from flask import request\n"
        "def view():\n"
        "    a, b = request.args['a'], 'fixed'\n"
        "    cmd = 'ls '\n"
        "    cmd += a\n"
        "    os.system(cmd)\n"
        "    os.system('ls ' + b)\n"
    )
    assert hits(code) == [("SAST-PY-CMDI", 7)]


def test_settings_module_debug_and_allowed_hosts():
    code = "DEBUG = True\nALLOWED_HOSTS = ['*']\nSESSION_COOKIE_SECURE = False\n"
    assert hits(code, "project/settings.py") == [
        ("SAST-PY-DEBUG", 1), ("SAST-PY-DEBUG", 2), ("SAST-PY-AUTH-WEAK", 3),
    ]
    assert hits(code, "project/settings_dev.py")[:2] == [("SAST-PY-DEBUG", 1), ("SAST-PY-DEBUG", 2)]
    assert hits(code, "project/constants.py") == [("SAST-PY-AUTH-WEAK", 3)]
    assert hits("DEBUG = False\nALLOWED_HOSTS = ['example.org']\n", "project/settings.py") == []


def test_yaml_and_deserializer_variants():
    code = (
        "import marshal, shelve, yaml, jsonpickle, dill\n"
        "def f(x):\n"
        "    yaml.load(x)\n"
        "    yaml.unsafe_load(x)\n"
        "    yaml.safe_load(x)\n"
        "    yaml.load(x, Loader=yaml.SafeLoader)\n"
        "    marshal.loads(x)\n"
        "    shelve.open(x)\n"
        "    jsonpickle.decode(x)\n"
        "    dill.loads(x)\n"
    )
    assert hits(code) == [("SAST-PY-DESERIALIZATION", n) for n in (3, 4, 7, 8, 9, 10)]


def test_jwt_variants():
    code = (
        "import jwt\n"
        "def f(t, k):\n"
        "    jwt.decode(t, k, verify=False)\n"
        "    jwt.decode(t, k, algorithms=['HS256', 'none'])\n"
        "    jwt.decode(t, k, algorithms=['HS256'])\n"
    )
    assert hits(code) == [("SAST-PY-JWT-NOVERIFY", 3), ("SAST-PY-JWT-NOVERIFY", 4)]


def test_tls_and_weak_random_variants():
    code = (
        "import random, secrets, ssl, urllib3, httpx\n"
        "urllib3.disable_warnings()\n"
        "def f(url):\n"
        "    mode = ssl.CERT_NONE\n"
        "    httpx.get(url, verify=False)\n"
        "    otp = random.randint(100000, 999999)\n"
        "    session_key = secrets.token_hex(16)\n"
        "    colour = random.choice(['red', 'blue'])\n"
        "    return mode, otp, session_key, colour\n"
    )
    assert hits(code) == [
        ("SAST-PY-TLS-VERIFY", 2), ("SAST-PY-TLS-VERIFY", 4), ("SAST-PY-TLS-VERIFY", 5),
        ("SAST-PY-WEAK-RANDOM", 6),
    ]


def test_credential_placeholders_and_dict_keys():
    code = (
        "import os\n"
        "password = 'changeme'\n"
        "secret = '<your-secret>'\n"
        "token = ''\n"
        "api_key = os.environ['API_KEY']\n"
        "api_key_example = 'xxxxxxxx'\n"
        "TOKEN_URL = 'https://auth.example.org/token'\n"
        "conf = {'secret_key': 'k3y-material-0011223344'}\n"
    )
    found = scan(code)
    assert [(f.rule_id, f.evidence[0].line) for f in found] == [("SAST-PY-HARDCODED-CREDENTIAL", 8)]
    assert "k3y-material-0011223344" not in found[0].model_dump_json()


def test_authz_heuristic_recognises_dependencies_and_decorators():
    code = (
        "from fastapi import APIRouter, Depends\n"
        "from app.security import get_current_user\n"
        "router = APIRouter()\n"
        "@router.delete('/users/{user_id}')\n"
        "def remove(user_id: int, user=Depends(get_current_user)):\n"
        "    return {}\n"
        "@router.delete('/users/{user_id}/keys')\n"
        "def remove_keys(user_id: int):\n"
        "    return {}\n"
        "@router.get('/status')\n"
        "def status():\n"
        "    return {}\n"
    )
    assert hits(code) == [("SAST-PY-AUTHZ-MISSING", 8)]


def test_generated_3000_line_file_is_fast():
    block = (
        "@app.route('/r{i}')\n"
        "def handler_{i}(db):\n"
        "    value = request.args.get('v{i}')\n"
        "    text = value.strip()\n"
        "    db.execute(f\"SELECT * FROM t WHERE c = '{{text}}'\")\n"
        "    return 'ok'\n"
    )
    code = "from flask import Flask, request\napp = Flask(__name__)\n" + "".join(
        block.format(i=i) for i in range(500)
    )
    assert code.count("\n") == 3002
    start = time.perf_counter()
    found = scan(code)
    elapsed = time.perf_counter() - start
    assert len(found) == 500
    assert found[0].evidence[0].line == 7 and found[-1].evidence[0].line == 3001
    assert elapsed < 3.0


# -- package entry points ----------------------------------------------------------------------
def test_languages_map_and_dispatch():
    assert LANGUAGES[".py"] == "python" and LANGUAGES[".tsx"] == "typescript"
    assert LANGUAGES[".vue"] == "javascript" and LANGUAGES[".go"] == "go"
    assert set(LANGUAGES) == {
        ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte", ".php", ".java", ".go",
    }
    (f,) = analyze_source("python", "import pickle\nx = pickle.loads(b'')\n", "a.py")
    assert f.rule_id == "SAST-PY-DESERIALIZATION"
    assert analyze_source("cobol", "DISPLAY 'x'.", "a.cbl") == []


def test_auth_dependency_is_not_an_endpoint_and_migrations_are_low():
    dependency = (
        "from fastapi import Depends, Request\n\n"
        "def get_current_user(request: Request, db=Depends(get_db)):\n"
        "    return load(request)\n\n"
        "@router.delete('/users/{uid}')\n"
        "def delete_user(uid: int, db=Depends(get_db)):\n"
        "    return remove(uid)\n"
    )
    found = [(f.rule_id, f.evidence[0].line) for f in analyze_python(dependency, "app/api/deps.py")]
    assert found == [("SAST-PY-AUTHZ-MISSING", 7)]  # the real endpoint is still flagged; the dependency is not
    migration = "from alembic import op\n\ndef upgrade():\n    for t, idx in PAIRS:\n        op.execute(f'DROP INDEX IF EXISTS {idx}')\n"
    in_migration = analyze_python(migration, "backend/migrations/versions/a1_x.py")
    in_app = analyze_python(migration, "backend/app/service.py")
    assert [(f.rule_id, f.severity) for f in in_migration] == [("SAST-PY-SQLI", Severity.LOW)]
    assert "schema-migration script" in in_migration[0].description
    assert [(f.rule_id, f.severity) for f in in_app] == [("SAST-PY-SQLI", Severity.MEDIUM)]


# -- path containment checks -------------------------------------------------------------------
_PT = "SAST-PY-PATH-TRAVERSAL"
_HEAD = "import os\nfrom pathlib import Path\nfrom flask import abort, request\nROOT = '/srv/data'\n\n"


def _path_hits(body: str) -> list[int]:
    return [line for rule, line in hits(_HEAD + body) if rule == _PT]


@pytest.mark.parametrize("body", [
    # negated prefix test that leaves the function
    ("def f():\n    p = os.path.realpath(os.path.join(ROOT, request.args['p']))\n"
    "    if not p.startswith(ROOT + os.sep):\n        abort(403)\n    return open(p).read()\n"),
    ("def f():\n    p = os.path.abspath(os.path.join(ROOT, request.args['p']))\n"
    "    if os.path.commonpath([ROOT, p]) != ROOT:\n        raise ValueError('outside')\n    return open(p).read()\n"),
    ("def f():\n    p = (Path(ROOT) / request.args['p']).resolve()\n"
    "    if not p.is_relative_to(ROOT):\n        return 'no', 403\n    return open(p).read()\n"),
    ("def f():\n    p = (Path(ROOT) / request.args['p']).resolve()\n"
    "    if Path(ROOT) not in p.parents:\n        abort(403)\n    return open(p).read()\n"),
    # positive test protecting its own body
    ("def f():\n    p = os.path.realpath(os.path.join(ROOT, request.args['p']))\n"
    "    if p.startswith(ROOT + os.sep):\n        return open(p).read()\n    abort(403)\n"),
])
def test_containment_checked_path_is_not_reported(body):
    assert _path_hits(body) == []


@pytest.mark.parametrize("body, line", [
    # prefix test on a path that was never normalised: '..' walks out
    (("def f():\n    p = os.path.join(ROOT, request.args['p'])\n"
     "    if not p.startswith(ROOT):\n        abort(403)\n    return open(p).read()\n"), 10),
    # the failing branch does not leave the function
    (("def f():\n    p = os.path.realpath(os.path.join(ROOT, request.args['p']))\n"
     "    if not p.startswith(ROOT):\n        print('outside')\n    return open(p).read()\n"), 10),
    # checked, then rebound to unchecked data
    (("def f():\n    p = os.path.realpath(os.path.join(ROOT, request.args['p']))\n"
     "    if not p.startswith(ROOT):\n        abort(403)\n    p = request.args['q']\n    return open(p).read()\n"), 11),
    # a positive test protects only its body
    (("def f():\n    p = os.path.realpath(os.path.join(ROOT, request.args['p']))\n"
     "    if p.startswith(ROOT):\n        pass\n    return open(p).read()\n"), 10),
    # a different variable was checked
    (("def f():\n    p = os.path.realpath(request.args['p'])\n    q = os.path.realpath(request.args['q'])\n"
     "    if not p.startswith(ROOT):\n        abort(403)\n    return open(q).read()\n"), 11),
])
def test_incomplete_containment_check_is_still_reported(body, line):
    assert _path_hits(body) == [line]


def test_containment_check_clears_only_the_path_sink():
    body = ("def f():\n    p = os.path.realpath(os.path.join(ROOT, request.args['p']))\n"
            "    if not p.startswith(ROOT):\n        abort(403)\n    os.system('cat ' + p)\n")
    assert [rule for rule, _ in hits(_HEAD + body)] == ["SAST-PY-CMDI"]
