"""Environment-file INFRA-ENV-* rules and file-permission INFRA-PERM-* rules. Expected values are hand-written."""

from pathlib import Path

import pytest

from vulnix.models import Category, EvidenceType, FindingStatus, Severity
from vulnix.scanners.infrastructure.envfiles import analyze_env, is_production_name, parse_env
from vulnix.scanners.infrastructure.permissions import (
    analyze_permissions,
    is_config_or_script,
    is_env_file,
    is_key_material,
)

FIX = Path(__file__).parent.parent / "fixtures" / "infra" / "env"
C = FindingStatus.CONFIRMED
PROD = "deploy/.env.production"


def ids(text, rel=PROD):
    return [f.rule_id for f in analyze_env(text, rel)]


def one(text, rule, rel=PROD):
    hits = [f for f in analyze_env(text, rel) if f.rule_id == rule]
    assert len(hits) == 1, ids(text, rel)
    return hits[0]


# rule, file text, file name, expected line, severity
FIRING = [
    ("INFRA-ENV-DEBUG-ENABLED", "APP_NAME=shop\nDEBUG=true\n", PROD, 2, Severity.MEDIUM),
    ("INFRA-ENV-DEBUG-ENABLED", "# c\n\nexport APP_DEBUG = \"1\"  # on\n", ".env.prod", 3, Severity.MEDIUM),
    ("INFRA-ENV-DEBUG-ENABLED", "FLASK_DEBUG=on\n", "production.env", 1, Severity.MEDIUM),
    ("INFRA-ENV-DEBUG-ENABLED", "NODE_ENV=development\n", ".env.production.local", 1, Severity.MEDIUM),
    ("INFRA-ENV-INSECURE-SETTING", "A=1\nNODE_TLS_REJECT_UNAUTHORIZED=0\n", ".env", 2, Severity.MEDIUM),
    ("INFRA-ENV-INSECURE-SETTING", "PYTHONHTTPSVERIFY=0\n", ".env", 1, Severity.MEDIUM),
    ("INFRA-ENV-INSECURE-SETTING", "SSL_VERIFY=false\n", ".env", 1, Severity.MEDIUM),
    ("INFRA-ENV-INSECURE-SETTING", "DB_TLS_CERT_VERIFICATION='off'\n", ".env", 1, Severity.MEDIUM),
    ("INFRA-ENV-INSECURE-SETTING", "VERIFY_SSL=no\n", ".env", 1, Severity.MEDIUM),
    ("INFRA-ENV-INSECURE-SETTING", "GIT_SSL_NO_VERIFY=true\n", ".env", 1, Severity.MEDIUM),
    ("INFRA-ENV-INSECURE-SETTING", "DJANGO_ALLOWED_HOSTS=*\n", ".env", 1, Severity.LOW),
    ("INFRA-ENV-INSECURE-SETTING", "CORS_ALLOWED_ORIGINS=*\n", ".env", 1, Severity.LOW),
    ("INFRA-ENV-INSECURE-SETTING", "CORS_ALLOW_ALL_ORIGINS=True\n", ".env", 1, Severity.LOW),
    ("INFRA-ENV-INSECURE-SETTING", "X=1\nY=2\nSESSION_COOKIE_SECURE=False\n", PROD, 3, Severity.LOW),
]

SAFE = [
    ("INFRA-ENV-DEBUG-ENABLED", "DEBUG=true\nNODE_ENV=development\n", ".env"),  # not a production-named file
    ("INFRA-ENV-DEBUG-ENABLED", "DEBUG=true\n", ".env.development"),
    ("INFRA-ENV-DEBUG-ENABLED", "DEBUG=true\n", ".env.productivity-tool"),
    ("INFRA-ENV-DEBUG-ENABLED", "DEBUG=false\nAPP_DEBUG=0\nNODE_ENV=production\n#DEBUG=true\n", PROD),
    ("INFRA-ENV-DEBUG-ENABLED", "DEBUG_TOOLBAR_COLOR=true\nLOG_LEVEL=debug\nDEBUG=${DEBUG}\n", PROD),
    ("INFRA-ENV-INSECURE-SETTING", "NODE_TLS_REJECT_UNAUTHORIZED=1\nPYTHONHTTPSVERIFY=1\n", PROD),
    ("INFRA-ENV-INSECURE-SETTING", "SSL_VERIFY=true\nVERIFY_SSL=1\nGIT_SSL_NO_VERIFY=false\n", PROD),
    ("INFRA-ENV-INSECURE-SETTING", "SSL_ENABLED=false\nVERIFY_EMAIL=false\nSSL_CERT_FILE=/etc/ssl/ca.pem\n", PROD),
    ("INFRA-ENV-INSECURE-SETTING", "ALLOWED_HOSTS=shop.example.com\nALLOWED_HOSTS_NOTE=*\n", PROD),
    ("INFRA-ENV-INSECURE-SETTING", "CORS_ALLOWED_ORIGINS=https://shop.example.com\nCORS_MAX_AGE=*\n", PROD),
    ("INFRA-ENV-INSECURE-SETTING", "CORS_ALLOW_ALL_ORIGINS=false\n", PROD),
    ("INFRA-ENV-INSECURE-SETTING", "SESSION_COOKIE_SECURE=true\nCSRF_COOKIE_SECURE=1\n", PROD),
    ("INFRA-ENV-INSECURE-SETTING", "SESSION_COOKIE_SECURE=false\n", ".env.local"),  # plain HTTP in development
]


@pytest.mark.parametrize(("rule", "text", "rel", "line", "severity"), FIRING)
def test_rule_fires(rule, text, rel, line, severity):
    f = one(text, rule, rel)
    assert (f.evidence[0].line, f.severity, f.status) == (line, severity, C)
    assert f.evidence[0].file == rel and f.target == rel


@pytest.mark.parametrize(("rule", "text", "rel"), SAFE)
def test_similar_safe_input_does_not_fire(rule, text, rel):
    assert rule not in ids(text, rel)


def test_every_rule_has_a_firing_and_a_safe_case():
    expected = {"INFRA-ENV-DEBUG-ENABLED", "INFRA-ENV-INSECURE-SETTING"}
    assert {r[0] for r in FIRING} == expected == {r[0] for r in SAFE}


def test_parse_env_forms():
    text = "# c\nA=1\nexport B = 'two words' # tail\nC=\"x#y\"\nD=plain # tail\n=bad\nnot an assignment\nE=\n  F=v\n"
    assert parse_env(text) == [("A", "1", 2), ("B", "two words", 3), ("C", "x#y", 4), ("D", "plain", 5), ("E", "", 8),
                               ("F", "v", 9)]


def test_production_file_names():
    assert [is_production_name(n) for n in (".env.production", "a/.env.prod", "prod.env", "app-production.env",
                                           ".env.live")] == [True] * 5
    assert [is_production_name(n) for n in (".env", ".env.dev", ".env.reproduction", "production/.env",
                                           ".env.products")] == [False] * 5


def test_env_secrets_are_not_reported_here_and_never_leak():
    text = (FIX / "insecure.production.env").read_text()
    findings = analyze_env(text, "insecure.production.env")
    got = sorted((f.evidence[0].line, f.rule_id.removeprefix("INFRA-ENV-"), f.severity.value) for f in findings)
    assert got == [
        (3, "DEBUG-ENABLED", "MEDIUM"),
        (4, "DEBUG-ENABLED", "MEDIUM"),
        (5, "INSECURE-SETTING", "MEDIUM"),
        (6, "INSECURE-SETTING", "MEDIUM"),
        (7, "INSECURE-SETTING", "LOW"),
        (8, "INSECURE-SETTING", "LOW"),
        (9, "INSECURE-SETTING", "LOW"),
    ]
    for f in findings:
        assert f.rule_id.startswith("INFRA-ENV-") and f.category is Category.INFRASTRUCTURE
        assert f.status is C and f.description and f.impact and f.remediation
        assert len(f.evidence) == 1 and f.evidence[0].file == "insecure.production.env"
        dumped = f.model_dump_json()
        assert "fixture-env-password" not in dumped and "fixture-env-api-key-1" not in dumped


def test_hardened_fixture_has_no_findings():
    assert analyze_env((FIX / "hardened.production.env").read_text(), "hardened.production.env") == []


@pytest.mark.parametrize("text", ["", "\n\n", "=\n==\n", "\x00\x01\n", "A" * 5000 + "=1\n", "DEBUG\n", "DEBUG=\n"])
def test_garbage_env_does_not_crash(text):
    assert analyze_env(text, PROD) == []


# -- permissions ---------------------------------------------------------------------------------
def perm(rel, mode, **kw):
    return [(f.rule_id, f.severity, f.status) for f in analyze_permissions(rel, mode, **kw)]


def test_world_writable_config_or_script():
    assert perm("deploy/run.sh", 0o100777) == [("INFRA-PERM-WORLD-WRITABLE", Severity.MEDIUM, C)]
    assert perm("docker-compose.yml", 0o100666) == [("INFRA-PERM-WORLD-WRITABLE", Severity.MEDIUM, C)]
    assert perm("Dockerfile", 0o100646) == [("INFRA-PERM-WORLD-WRITABLE", Severity.MEDIUM, C)]
    f = analyze_permissions("deploy/run.sh", 0o100777)[0]
    e = f.evidence[0]
    assert (e.file, e.line, e.snippet, e.data, e.type) == ("deploy/run.sh", 1, "mode 0777", {"mode": "0777"},
                                                          EvidenceType.FILE)
    assert f.category is Category.INFRASTRUCTURE and f.description and f.impact and f.remediation


def test_world_writable_safe_cases():
    assert perm("deploy/run.sh", 0o100775) == []  # group-writable only
    assert perm("deploy/run.sh", 0o100755) == []
    assert perm("notes.txt", 0o100666) == []  # not a config or script file
    assert perm("photo.png", 0o100777) == []


def test_key_material_readable_by_others():
    # SSH refuses a private key that others can read: a real misconfiguration wherever the file is
    assert perm("keys/id_ed25519", 0o100604) == [("INFRA-PERM-KEY-READABLE", Severity.MEDIUM, C)]
    assert perm("keys/id_rsa", 0o100640) == [("INFRA-PERM-KEY-READABLE", Severity.LOW, C)]
    # .env and PEM files with the mode every checkout gets are not findings
    assert perm(".env", 0o100644) == []
    assert perm("a/.env.production", 0o100640) == []
    assert perm("tls/server.key", 0o100644) == []
    assert [r for r, _, _ in perm(".env", 0o100666)] == ["INFRA-PERM-WORLD-WRITABLE"]


def test_key_material_safe_cases():
    assert perm(".env", 0o100600) == []
    assert perm("keys/id_ed25519", 0o100400) == []
    assert perm(".env.example", 0o100644) == []  # templates hold no credentials
    assert perm("tls/server.key", 0o100644) == []  # no private key inside (caller checks the content)
    assert perm("keys/id_ed25519.pub", 0o100644) == []


def test_file_name_classifiers():
    assert all(is_env_file(n) for n in (".env", ".ENV", ".env.local", "prod.env"))
    assert not any(is_env_file(n) for n in ("env", "environment.yml", ".envrc"))
    assert all(is_config_or_script(n) for n in ("Dockerfile", "dockerfile.prod", "a.tf", "x.yaml", ".env", "run.sh"))
    assert not any(is_config_or_script(n) for n in ("README.md", "a.png", "LICENSE"))
    assert is_key_material("id_rsa") and is_key_material(".env.production")
    assert not is_key_material(".env.sample") and not is_key_material("server.key")
