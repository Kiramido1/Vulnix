"""Secrets analyzer: one firing and one safe case per detector, plus the false-positive guards.

Every secret-looking value is assembled at runtime from obviously synthetic parts so that no
realistic token literal is stored in this repository.
"""

import base64
import json
import re

import pytest

from vulnix.models import Category, Confidence, FindingStatus, Severity
from vulnix.scanners.secrets import context as cx
from vulnix.scanners.secrets.analyzer import analyze_text
from vulnix.scanners.secrets.entropy import high_entropy_tokens, is_high_entropy, shannon_entropy
from vulnix.utils.redact import MASK

C, H, M, L, I = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO
CH, CM, CL = Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW

B = "A1b2C3d4"  # 8-character filler block
HEX = "0123456789abcdef"
PW = "Sup3r" + "S3cr3t" + "Pw"  # synthetic password
WEAK = "q7Rz2Lm9" + "Xc4Vb8Nt"  # 16 chars: below the entropy threshold length
STRONG = WEAK + "K5Jh3Gf6" + "Ds1Ap0Zo"  # 32 distinct characters: 5.0 bits/char
GH_TOKEN = "ghp_" + B * 4 + "Zz9x"
PEM_BODY = "\n".join([
    "MIIEfake" + "Qw3Zx9Lk2Pq8Rt5Yv1Bn4Mc7Hd0Jf6Gs3Ae9Ui2Ow5Tz8Xp1Cr4Vb7Nm0Kl3Jh6G",
    "f9Ds2Ap5Zo8Yi1Xu4Wt7Vr0Eq3Cn6Bm9Al2Sk5Dj8Fh1Gg4Hf7Je0Kd3Lc6Mb9Na",
])


def b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def scan(text: str, path: str = "app.py", allowlist: list[re.Pattern[str]] | None = None):
    return analyze_text(text, path, allowlist or [])


# (case id, file name, text, rule_id, line, severity, confidence)
FIRES = [
    ("aws-key-alone", "a.py", 'key = "AKIA' + "QRSTUVWX2345YZAB" + '"\n', "SECRET-AWS-ACCESS-KEY", 1, H, CM),
    ("aws-key-with-secret", "a.py",
     'key = "ASIA' + "QRSTUVWX2345YZAB" + '"\nother = "' + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5oQ7s" + '"\n',
     "SECRET-AWS-ACCESS-KEY", 1, C, CH),
    ("aws-secret", "a.py", 'aws_secret_access_key = "' + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5oQ7s" + '"\n',
     "SECRET-AWS-SECRET-KEY", 1, C, CH),
    ("github-classic", "a.py", f'x = "{GH_TOKEN}"\n', "SECRET-GITHUB-TOKEN", 1, C, CH),
    ("github-fine-grained", "a.py", 'x = "github_pat_' + "A1b2C3d4E5f6G7h8I9j0Kl" + "_" + (B * 8)[:59] + '"\n',
     "SECRET-GITHUB-TOKEN", 1, C, CH),
    ("gitlab", "a.py", 'x = "glpat-' + "Q1w2E3r4T5y6U7i8O9p0" + '"\n', "SECRET-GITLAB-TOKEN", 1, C, CH),
    ("slack-token", "a.py", 'x = "xoxb-' + "123456789012-123456789012-" + "aBcDeFgHiJkLmNoPqRsTuVwX" + '"\n',
     "SECRET-SLACK-TOKEN", 1, C, CH),
    ("slack-webhook", "a.py", 'u = "https://hooks.slack.com/services/T' + "01ABCDEF/B" + "02GHIJKL/" + B * 3 + '"\n',
     "SECRET-SLACK-WEBHOOK", 1, H, CH),
    ("stripe-live", "a.py", 'x = "sk_live_' + B * 3 + '"\n', "SECRET-STRIPE-KEY", 1, C, CH),
    ("stripe-test", "a.py", 'x = "sk_test_' + B * 3 + '"\n', "SECRET-STRIPE-TEST-KEY", 1, L, CH),
    ("google-api-key", "a.py", 'x = "AIza' + "Sy" + B * 4 + "e" + '"\n', "SECRET-GOOGLE-API-KEY", 1, H, CH),
    ("google-oauth-secret", "a.py", 'x = "GOCSPX-' + B * 3 + "e5F6" + '"\n', "SECRET-GOOGLE-OAUTH-SECRET", 1, C, CH),
    ("azure-storage", "conn.txt",
     "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=" + B * 10 + "abcdef==" + ";EndpointSuffix=x\n",
     "SECRET-AZURE-STORAGE-KEY", 1, C, CH),
    ("sendgrid", "a.py", 'x = "SG.' + (B * 3)[:22] + "." + (B * 6)[:43] + '"\n', "SECRET-SENDGRID-KEY", 1, C, CH),
    ("twilio", "a.py", 'TWILIO_SID = "AC' + HEX * 2 + '"\nauth_token = "' + "9f8e7d6c5b4a3210" * 2 + '"\n',
     "SECRET-TWILIO-AUTH-TOKEN", 2, C, CH),
    ("mailgun", "a.py", 'x = "key-' + HEX * 2 + '"\n', "SECRET-MAILGUN-KEY", 1, H, CH),
    ("npm-token", "a.py", 'x = "npm_' + B * 4 + "Zz9x" + '"\n', "SECRET-NPM-TOKEN", 1, C, CH),
    ("pypi-token", "a.py", 'x = "pypi-AgEI' + B * 7 + '"\n', "SECRET-PYPI-TOKEN", 1, C, CH),
    ("anthropic", "a.py", 'x = "sk-ant-api03-' + B * 6 + '"\n', "SECRET-ANTHROPIC-KEY", 1, C, CH),
    ("openai", "a.py", 'x = "sk-proj-' + B * 5 + '"\n', "SECRET-OPENAI-KEY", 1, H, CH),
    ("telegram", "a.py", 'x = "123456789:AA' + (B * 5)[:33] + '"\n', "SECRET-TELEGRAM-BOT-TOKEN", 1, H, CH),
    ("heroku", "a.py", 'HEROKU_API_KEY = "' + "01234567-89ab-cdef-0123-456789abcdef" + '"\n',
     "SECRET-HEROKU-API-KEY", 1, H, CH),
    ("jwt", "a.py",
     'x = "' + b64url({"alg": "HS256", "typ": "JWT"}) + "." + b64url({"sub": "1234567890"}) + "." + B * 5 + '"\n',
     "SECRET-JWT-TOKEN", 1, M, CH),
    ("db-url", "a.py", f'u = "postgresql://app:{PW}@db.internal:5432/app"\n', "SECRET-DB-URL", 1, H, CH),
    ("mssql-connection-string", "a.cs", f'var c = "Server=db.internal;Database=app;User Id=sa;Password={PW};";\n',
     "SECRET-DB-URL", 1, H, CH),
    ("url-basic-auth", "a.py", f'u = "https://deploy:{PW}@git.internal/repo.git"\n', "SECRET-URL-BASIC-AUTH", 1, H, CH),
    ("npmrc", ".npmrc", "//registry.npmjs.org/:_authToken=" + "0a1b2c3d-4e5f-6789-abcd-ef0123456789" + "\n",
     "SECRET-NPMRC-AUTH", 1, H, CH),
    ("pypirc", ".pypirc", f"[pypi]\nusername = bob\npassword = {PW}\n", "SECRET-PYPIRC-PASSWORD", 3, H, CH),
    ("netrc", ".netrc", f"machine example.com login bob password {PW}\n", "SECRET-NETRC-PASSWORD", 1, H, CH),
    ("docker-auth", "config.json",
     '{"auths": {"registry.example.com": {"auth": "' + base64.b64encode(f"bob:{PW}".encode()).decode() + '"}}}\n',
     "SECRET-DOCKER-AUTH", 1, H, CH),
    ("htpasswd", ".htpasswd", "bob:$apr1$" + "Qw3rTy12$" + "aBcDeFgHiJkLmNoPqRsTu/" + "\n",
     "SECRET-HTPASSWD-HASH", 1, L, CH),
    ("private-key", "id_rsa", "-----BEGIN RSA PRIVATE KEY-----\n" + PEM_BODY + "\n-----END RSA PRIVATE KEY-----\n",
     "SECRET-PRIVATE-KEY", 1, C, CH),
    ("private-key-encrypted", "id_rsa",
     "# key\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + PEM_BODY + "\n-----END ENCRYPTED PRIVATE KEY-----\n",
     "SECRET-PRIVATE-KEY", 2, M, CH),
    ("gcp-service-account", "sa.json",
     '{"type": "service_account",\n "private_key": "-----BEGIN PRIVATE KEY-----\\n' + PEM_BODY.replace("\n", "\\n")
     + '\\n-----END PRIVATE KEY-----\\n"}\n', "SECRET-GCP-SERVICE-ACCOUNT", 2, C, CH),
    # generic assignments (assignments.py)
    ("generic-password", "a.py", f'DB_PASSWORD = "{PW}"\n', "SECRET-GENERIC-PASSWORD", 1, M, CM),
    ("generic-api-key", "a.py", f'api_key = "{WEAK}"\n', "SECRET-GENERIC-API-KEY", 1, M, CM),
    ("generic-api-key-high-entropy", "a.py", f'api_key = "{STRONG}"\n', "SECRET-GENERIC-API-KEY", 1, H, CM),
    ("jwt-secret", "a.py", f'JWT_SECRET = "{WEAK}"\n', "SECRET-JWT-SECRET", 1, M, CM),
    ("crypto-key", "a.py", f'ENCRYPTION_KEY = "{WEAK}"\n', "SECRET-CRYPTO-KEY", 1, M, CM),
    ("yaml-unquoted", "c.yaml", f"name: app\ndb_password: {PW}\n", "SECRET-GENERIC-PASSWORD", 2, M, CM),
    ("xml-element", "c.xml", f"<password>{PW}</password>\n", "SECRET-GENERIC-PASSWORD", 1, M, CM),
    ("xml-key-value", "web.config", f'<add key="ApiKey" value="{WEAK}" />\n', "SECRET-GENERIC-API-KEY", 1, M, CM),
    ("bearer-header", "a.py", 'headers = {"Authorization": "Bearer ' + STRONG + '"}\n',
     "SECRET-GENERIC-API-KEY", 1, H, CM),
    # gated entropy
    ("entropy-env-file", "app.env", f"SESSION_BLOB={STRONG}\n", "SECRET-HIGH-ENTROPY", 1, M, CL),
    ("entropy-near-secret-name", "a.py", f'client.login(token, "{STRONG}")\n', "SECRET-HIGH-ENTROPY", 1, M, CL),
]


@pytest.mark.parametrize(("name", "text", "rule_id", "line", "severity", "confidence"),
                         [c[1:] for c in FIRES], ids=[c[0] for c in FIRES])
def test_detector_fires(name, text, rule_id, line, severity, confidence):
    findings = scan(text, name)
    assert [f.rule_id for f in findings] == [rule_id]
    f = findings[0]
    assert f.severity is severity
    assert f.confidence is confidence
    assert f.status is FindingStatus.POTENTIAL
    assert f.category is Category.SECRET
    assert f.target == name
    ev = f.evidence[0]
    assert (ev.file, ev.line) == (name, line)
    assert ev.redacted is True
    assert MASK in ev.snippet


SAFE = [
    ("aws-key-too-short", "a.py", 'key = "AKIA' + "QRSTUVWX2345" + '"\n'),
    ("aws-secret-from-env", "a.py", 'aws_secret_access_key = os.environ["AWS_SECRET_ACCESS_KEY"]\n'),
    ("github-too-short", "a.py", 'x = "ghp_' + B * 2 + '"\n'),
    ("github-pat-too-short", "a.py", 'x = "github_pat_' + B * 2 + '"\n'),
    ("gitlab-too-short", "a.py", 'x = "glpat-' + "Q1w2E3r4" + '"\n'),
    ("slack-no-numeric-part", "a.py", 'x = "xoxb-' + "abcdefghijklmnop" + '"\n'),
    ("slack-webhook-template", "a.py", 'u = "https://hooks.slack.com/services/TXXXX/BXXXX/short"\n'),
    ("stripe-publishable-live", "a.py", 'x = "pk_live_' + B * 3 + '"\n'),
    ("stripe-publishable-test", "a.py", 'x = "pk_test_' + B * 3 + '"\n'),
    ("google-key-too-short", "a.py", 'x = "AIza' + B * 2 + '"\n'),
    ("google-oauth-too-short", "a.py", 'x = "GOCSPX-' + B + '"\n'),
    ("azure-key-too-short", "conn.txt", "AccountName=acct;AccountKey=" + B * 2 + ";\n"),
    ("sendgrid-too-short", "a.py", 'x = "SG.' + B + "." + B + '"\n'),
    ("twilio-token-from-env", "a.py", 'TWILIO_SID = "AC' + HEX * 2 + '"\nauth_token = os.getenv("TWILIO_AUTH_TOKEN")\n'),
    ("mailgun-too-short", "a.py", 'x = "key-' + HEX + '"\n'),
    ("npm-too-short", "a.py", 'x = "npm_' + B + '"\n'),
    ("pypi-too-short", "a.py", 'x = "pypi-AgEI' + B + '"\n'),
    ("anthropic-too-short", "a.py", 'x = "sk-ant-api03-' + B + '"\n'),
    ("openai-css-class", "a.css", ".sk-toolbar-button-primary-large-hover-state { color: red; }\n"),
    ("telegram-short-bot-id", "a.py", 'x = "12345:AA' + (B * 5)[:33] + '"\n'),
    ("uuid-without-heroku-name", "a.py", 'request_id = "01234567-89ab-cdef-0123-456789abcdef"\n'),
    ("jwt-header-not-json", "a.py", 'x = "eyJ' + "notbase64json" + "." + B * 2 + "." + B * 2 + '"\n'),
    ("db-url-without-password", "a.py", 'u = "postgresql://app@db.internal:5432/app"\n'),
    ("db-url-placeholder-password", "a.py", 'u = "postgresql://user:password@localhost:5432/app"\n'),
    ("mssql-integrated-security", "a.cs", 'var c = "Server=db.internal;Database=app;Integrated Security=true;";\n'),
    ("url-without-credentials", "a.py", 'u = "https://example.com/login?user=bob@example.com"\n'),
    ("npmrc-env-reference", ".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"),
    ("pypirc-env-reference", ".pypirc", "[pypi]\nusername = bob\npassword = ${PYPI_PASSWORD}\n"),
    ("netrc-placeholder", ".netrc", "machine example.com login bob password <password>\n"),
    ("docker-auth-reference", "config.json", '{"auths": {"registry.example.com": {"auth": "${DOCKER_AUTH}"}}}\n'),
    ("htpasswd-not-a-hash", ".htpasswd", "bob:plaintextnotahash\n"),
    ("public-key", "key.pem", "-----BEGIN PUBLIC KEY-----\n" + PEM_BODY + "\n-----END PUBLIC KEY-----\n"),
    ("private-key-elided", "key.pem", "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----\n"),
    ("gcp-key-placeholder", "sa.json",
     '{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----\\nREPLACE_ME\\n-----END PRIVATE KEY-----\\n"}\n'),
    ("generic-password-changeme", "a.py", 'DB_PASSWORD = "changeme"\n'),
    ("generic-api-key-your-key-here", "a.py", 'api_key = "your_api_key_here"\n'),
    ("jwt-secret-from-env", "a.js", 'const JWT_SECRET = process.env.JWT_SECRET;\nconst jwtSecret = "${JWT_SECRET}";\n'),
    ("crypto-key-template", "a.py", 'ENCRYPTION_KEY = "{{ encryption_key }}"\n'),
    ("hex-digest-in-code", "a.py", 'checksum = "' + HEX * 2 + '"\n'),
    ("commit-id-in-env-file", "app.env", "GIT_COMMIT=" + (HEX * 3)[:40] + "\n"),
    ("high-entropy-without-secret-name", "a.py", f'client.send(payload, "{STRONG}")\n'),
]


@pytest.mark.parametrize(("name", "text"), [c[1:] for c in SAFE], ids=[c[0] for c in SAFE])
def test_similar_looking_safe_case_does_not_fire(name, text):
    assert scan(text, name) == []


# -- false-positive guards ----------------------------------------------------------------------
@pytest.mark.parametrize("value", [
    "changeme", "your_api_key_here", "xxxxxxxxxxxx", "<your-password>", "${DB_PASSWORD}", "{{ db_password }}",
    "abc", "true", "false", "https://example.com/oauth/token",
])
def test_placeholder_and_non_secret_values_are_ignored(value):
    assert scan(f'password = "{value}"\napi_key = "{value}"\n') == []
    assert scan(f"PASSWORD={value}\nAPI_KEY={value}\n", ".env") == []


@pytest.mark.parametrize("line", [
    "const password = process.env.DB_PASSWORD;",
    'password = os.environ["DB_PASSWORD"]',
    'password = os.environ.get("DB_PASSWORD", "")',
    'token = os.getenv("API_TOKEN")',
    "secret_enabled = True",
    'password_field = "user_password_input"',
    'api_token_url = "https://example.com/oauth/token"',
])
def test_environment_lookups_and_non_secret_names_are_ignored(line):
    assert scan(line + "\n") == []


def test_placeholder_helpers():
    for value in ("changeme", "your_api_key_here", "xxxx", "<token>", "${VAR}", "{{ var }}", "process.env.X",
                  'os.environ["X"]', ""):
        assert cx.is_placeholder(value) is True, value
    assert cx.is_placeholder(PW) is False
    assert cx.is_non_secret_value("short") is True
    assert cx.is_non_secret_value("true") is True
    assert cx.is_non_secret_value(PW) is False


def test_key_name_classification():
    assert cx.secret_key_kind("DB_PASSWORD") == "password"
    assert cx.secret_key_kind("apiKey") == "api-key"
    assert cx.secret_key_kind("JWT_SECRET") == "jwt"
    assert cx.secret_key_kind("ENCRYPTION_KEY") == "crypto"
    assert cx.secret_key_kind("password_hint") is None
    assert cx.secret_key_kind("public_key") is None
    assert cx.secret_key_kind("username") is None


def test_documented_aws_example_key_is_info_and_tagged():
    findings = scan('key = "AKIA' + "IOSFODNN7" + "EXAMPLE" + '"\n')
    assert [(f.rule_id, f.severity) for f in findings] == [("SECRET-AWS-ACCESS-KEY", I)]
    assert "documented-example" in findings[0].tags
    assert "EXAMPLE marker" in findings[0].description


def test_lockfile_integrity_hashes_and_lockfiles_are_ignored():
    integrity = '{"integrity": "sha512-' + B * 10 + "abcdef==" + '"}\n'
    assert scan(integrity, "meta.json") == []
    for name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "go.sum",
                 "uv.lock", "composer.lock", "Gemfile.lock", "app.min.js", "app.js.map"):
        assert scan(f'x = "{GH_TOKEN}"\n', f"sub/{name}") == [], name


def test_inline_suppression_same_line_and_previous_comment_line():
    text = (
        f'DB_PASSWORD = "{PW}"  # vulnix:ignore\n'
        "# nosecret\n"
        f'api_key = "{WEAK}"\n'
        f'JWT_SECRET = "{WEAK}"  # nosecret\n'
        f'ENCRYPTION_KEY = "{WEAK}"\n'
    )
    findings = scan(text)
    assert [(f.rule_id, f.evidence[0].line) for f in findings] == [("SECRET-CRYPTO-KEY", 5)]


def test_allowlist_regex_matches_value_or_line():
    text = f'DB_PASSWORD = "{PW}"\nx = "{GH_TOKEN}"  # fixture-token\n'
    assert len(scan(text)) == 2
    assert [f.rule_id for f in scan(text, allowlist=[re.compile(r"^Sup3r")])] == ["SECRET-GITHUB-TOKEN"]
    assert [f.rule_id for f in scan(text, allowlist=[re.compile(r"fixture-token")])] == ["SECRET-GENERIC-PASSWORD"]
    assert scan(text, allowlist=[re.compile(r"^Sup3r"), re.compile(r"fixture-token")]) == []


@pytest.mark.parametrize("path", ["tests/test_login.py", "docs/setup.md", "src/api/client.test.ts", "examples/run.py"])
def test_test_and_docs_paths_lower_severity_one_level(path):
    findings = scan(f'DB_PASSWORD = "{PW}"\nx = "{GH_TOKEN}"\n', path)
    assert [(f.rule_id, f.severity) for f in findings] == [
        ("SECRET-GENERIC-PASSWORD", L),  # MEDIUM -> LOW
        ("SECRET-GITHUB-TOKEN", H),  # CRITICAL -> HIGH
    ]
    assert all(f.tags == ["test-or-docs"] for f in findings)
    assert "severity was lowered one level" in findings[0].description


def test_production_path_keeps_severity_and_has_no_tag():
    findings = scan(f'DB_PASSWORD = "{PW}"\nx = "{GH_TOKEN}"\n', "src/settings.py")
    assert [(f.severity, f.tags) for f in findings] == [(M, []), (C, [])]


def test_env_example_reports_only_real_provider_formats():
    text = f"DB_PASSWORD={PW}\nSESSION_BLOB={STRONG}\nGITHUB_TOKEN={GH_TOKEN}\n"
    for name in (".env.example", ".env.sample", ".env.template"):
        findings = scan(text, name)
        assert [(f.rule_id, f.evidence[0].line, f.severity) for f in findings] == [("SECRET-GITHUB-TOKEN", 3, C)], name
    real = scan(text, ".env")
    assert [f.rule_id for f in real] == ["SECRET-GENERIC-PASSWORD", "SECRET-HIGH-ENTROPY", "SECRET-GITHUB-TOKEN"]


def test_line_numbers_duplicates_and_evidence_data():
    text = f'# config\n\nx = "{GH_TOKEN}"\ny = 1\nz = "{GH_TOKEN}"\nDB_PASSWORD = "{PW}"\n'
    findings = scan(text, "src/conf.py")
    assert [(f.rule_id, f.evidence[0].line) for f in findings] == [
        ("SECRET-GITHUB-TOKEN", 3), ("SECRET-GENERIC-PASSWORD", 6),
    ]
    token, password = findings
    assert token.evidence[0].data == {
        "kind": "github-token", "detector": "pattern", "format_prefix": "ghp_/gho_/ghu_/ghs_/ghr_", "other_lines": [5],
    }
    assert token.evidence[0].snippet == f'x = "{MASK}"'
    assert password.evidence[0].data == {"kind": "generic-password", "detector": "assignment", "key_name": "DB_PASSWORD"}
    assert password.evidence[0].snippet == f'DB_PASSWORD = "{MASK}"'
    assert password.cwe_ids == ["CWE-798", "CWE-259"]


def test_aws_pair_is_flagged_as_paired_and_both_values_masked():
    secret = "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5oQ7s"
    findings = scan('creds = ("AKIA' + "QRSTUVWX2345YZAB" + f'", "{secret}")\n')
    assert [f.rule_id for f in findings] == ["SECRET-AWS-ACCESS-KEY"]
    assert findings[0].evidence[0].data["paired_secret_key"] is True
    assert findings[0].evidence[0].snippet == f'creds = ("{MASK}", "{MASK}")'


def test_url_password_containing_at_sign_is_fully_masked():
    findings = scan('u = "postgresql://app:' + "Sup3r@S3cr3t:Pw" + '@db.internal:5432/app"\n')
    assert [f.rule_id for f in findings] == ["SECRET-DB-URL"]
    assert findings[0].evidence[0].snippet == f'u = "postgresql://app:{MASK}@db.internal:5432/app"'


def test_empty_and_plain_text_have_no_findings():
    assert scan("") == []
    assert scan("def add(a, b):\n    return a + b\n") == []


# -- entropy ------------------------------------------------------------------------------------
def test_shannon_entropy_hand_computed_values():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0
    assert shannon_entropy("aabb") == 1.0
    assert shannon_entropy("abcdefgh") == 3.0
    assert shannon_entropy("aaab") == pytest.approx(0.8112781, abs=1e-6)  # -(3/4*log2(3/4) + 1/4*log2(1/4))


def test_entropy_thresholds():
    assert is_high_entropy(HEX * 2) is True  # 32 hex chars, 4.0 bits/char (hex needs >= 3.0)
    assert is_high_entropy(HEX + HEX[:15]) is False  # 31 hex chars: too short for hex, 4.0 < 4.5 for base64
    assert is_high_entropy("a" * 40) is False  # 0 bits/char
    assert is_high_entropy(STRONG) is True  # 32 distinct chars = 5.0 bits/char
    assert is_high_entropy("abcdefghijklmnopqrst") is False  # 20 distinct chars = 4.32 bits/char < 4.5
    assert is_high_entropy(STRONG * 20) is False  # longer than 512 chars: embedded blob
    assert high_entropy_tokens(f"x = '{STRONG}' # note") == [(5, 37, 5.0)]
    assert high_entropy_tokens("nothing to see here") == []


def test_documentation_shorthand_and_local_service_urls():
    from vulnix.models import Severity
    from vulnix.scanners.secrets.analyzer import analyze_text

    doc = "#   postgresql+psycopg://user:pass@host:5432/app\n"
    assert analyze_text(doc, "backend/.env.example", []) == []  # user:pass@host is shorthand, not a credential
    real = "DATABASE_URL=postgresql://app:" + "Zq7" + "pass" + "Kd92xW" + "@db.internal:5432/app\n"
    found = analyze_text(real, "backend/.env", [])
    assert [f.rule_id for f in found] == ["SECRET-DB-URL"] and found[0].severity is Severity.HIGH  # "pass" inside a real value is not a placeholder
    local = "PG_URL: postgresql+psycopg2://postgres:" + "ci" + "Only" + "Pw77x" + "@localhost:5432/ci\n"
    found = analyze_text(local, ".github/workflows/ci.yml", [])
    assert [(f.rule_id, f.severity, "local-service" in f.tags) for f in found] == [("SECRET-DB-URL", Severity.LOW, True)]
    remote = local.replace("@localhost", "@db.example.com")
    assert analyze_text(remote, ".github/workflows/ci.yml", [])[0].severity is Severity.HIGH
