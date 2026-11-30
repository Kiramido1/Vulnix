"""Redaction contract: no finding field may carry a secret value or anything derived from it.

Each synthetic secret is (public fixed prefix, private body). The serialized findings must not
contain the full value nor any 6-character window of the private body.
"""

import base64
import json

from vulnix.scanners.secrets.analyzer import analyze_text
from vulnix.scanners.secrets.findings import masked_snippet
from vulnix.utils.redact import MASK

HEXA, HEXB = "0f1e2d3c4b5a6978", "8796a5b4c3d2e1f0"


def b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


PEM_LINES = [
    "MIIEfake" + "Tq3Zx9Lk2Pq8Rt5Yv1Bn4Mc7Hd0Jf6Gs3Ae9Ui2Ow5Tz8Xp1Cr4Vb7Nm0Kl3Jh6G",
    "u9Ds2Ap5Zo8Yi1Xu4Wt7Vr0Eq3Cn6Bm9Al2Sk5Dj8Fh1Gg4Hf7Je0Kd3Lc6Mb9Na",
]
JWT_PARTS = [b64url({"alg": "HS256", "typ": "JWT"}), b64url({"sub": "1234567890", "name": "nobody"}), "Zk9Xw8Vu7Ts6Rq5P" * 2]

# kind -> (public prefix, private body); every body is unique so a leak is attributable
SECRETS: dict[str, tuple[str, str]] = {
    "aws_key_id": ("AKIA", "QRSTUVWX2345YZAB"),
    "aws_secret": ("", "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5oQ7s"),
    "github": ("ghp_", "Gh1Jk2Lm3No4Pq5Rs6Tu7Vw8Xy9Za0Bc1De2"),
    "gitlab": ("glpat-", "Gl1Ab2Cd3Ef4Gh5Ij6Kl"),
    "slack": ("xoxb-", "123456789012-210987654321-" + "sLaCkBoDyAbCdEfGhIjKlMnO"),
    "stripe": ("sk_live_", "St1Rp2Ek3Ey4Bo5Dy6Zz7Yy8"),
    "google": ("AIza", "Sy" + "Go1Og2Le3Ap4Ik5Ey6Bo7Dy8Zz9Yy0Xx" + "w"),
    "sendgrid": ("SG.", "Se1Nd2Gr3Id4Ke5Yb6Od7Y" + "." + "Qa1Ws2Ed3Rf4Tg5Yh6Uj7Ik8Ol9Pz0Xc1Vb2Nm3Qw4E"),
    "npm": ("npm_", "Np1Mt2Ok3En4Bo5Dy6Zz7Yy8Xx9Ww0Vv1Uu2"),
    "anthropic": ("sk-ant-", "api03-" + "An1Th2Ro3Pi4Ck5Ey6Bo7Dy8Zz9Yy0Xx1Ww2Vv3Uu4Tt5Ss6"),
    "telegram": ("", "987654321:AA" + "Te1Le2Gr3Am4Bo5Tt6Ok7En8Zz9Yy0Xx1"),
    "jwt": ("", ".".join(JWT_PARTS)),
    "db_password": ("", "Db9Pass" + "w0rdZxQ"),
    "basic_auth_password": ("", "Ba5icAu" + "thPw7Kq"),
    "generic_password": ("", "Tr0ub4d" + "or&3xyzW"),
    "generic_api_key": ("", "q7Rz2Lm9" + "Xc4Vb8Nt"),
    "entropy_blob": ("", "h7Rz2Lm9Xc4Vb8Nt" + "K5Jh3Gf6Ds1Ap0Zo"),
    "twilio_token": ("", HEXA + HEXB),
    "heroku": ("", "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d"),
    "mailgun": ("key-", HEXB + HEXA),
    "pem_line_1": ("", PEM_LINES[0]),
    "pem_line_2": ("", PEM_LINES[1]),
}


def value(kind: str) -> str:
    prefix, body = SECRETS[kind]
    return prefix + body


def source_text() -> str:
    v = value
    return "\n".join([
        "import os",
        f'AWS_ACCESS_KEY_ID = "{v("aws_key_id")}"',
        f'AWS_SECRET_ACCESS_KEY = "{v("aws_secret")}"',
        f'GITHUB = "{v("github")}"  # deploy bot',
        f'gitlab = "{v("gitlab")}"',
        f'slack = "{v("slack")}"',
        f'stripe = "{v("stripe")}"; google = "{v("google")}"',
        f'sendgrid = "{v("sendgrid")}"',
        f'npm = "{v("npm")}"',
        f'anthropic = "{v("anthropic")}"',
        f'telegram = "{v("telegram")}"',
        f'session = "{v("jwt")}"',
        f'DATABASE_URL = "postgresql://app:{v("db_password")}@db.internal:5432/app"',
        f'mirror = "https://deploy:{v("basic_auth_password")}@git.internal/repo.git"',
        f'DB_PASSWORD = "{v("generic_password")}"',
        f'api_key = "{v("generic_api_key")}"',
        f'client.login(token, "{v("entropy_blob")}")',
        'TWILIO_ACCOUNT_SID = "AC' + "ab" * 16 + '"',
        f'auth_token = "{v("twilio_token")}"',
        f'HEROKU_API_KEY = "{v("heroku")}"',
        f'mailgun = "{v("mailgun")}"',
        'PRIVATE = """-----BEGIN RSA PRIVATE KEY-----',
        *PEM_LINES,
        '-----END RSA PRIVATE KEY-----"""',
        "",
    ])


EXPECTED_RULES = {
    "SECRET-AWS-ACCESS-KEY", "SECRET-AWS-SECRET-KEY", "SECRET-GITHUB-TOKEN", "SECRET-GITLAB-TOKEN",
    "SECRET-SLACK-TOKEN", "SECRET-STRIPE-KEY", "SECRET-GOOGLE-API-KEY", "SECRET-SENDGRID-KEY", "SECRET-NPM-TOKEN",
    "SECRET-ANTHROPIC-KEY", "SECRET-TELEGRAM-BOT-TOKEN", "SECRET-JWT-TOKEN", "SECRET-DB-URL",
    "SECRET-URL-BASIC-AUTH", "SECRET-GENERIC-PASSWORD", "SECRET-GENERIC-API-KEY", "SECRET-HIGH-ENTROPY",
    "SECRET-TWILIO-AUTH-TOKEN", "SECRET-HEROKU-API-KEY", "SECRET-MAILGUN-KEY", "SECRET-PRIVATE-KEY",
}


def leaks(serialized: str) -> list[str]:
    found: list[str] = []
    for kind, (prefix, body) in SECRETS.items():
        if prefix + body in serialized:
            found.append(f"{kind}: full value")
        if any(body[i : i + 6] in serialized for i in range(len(body) - 5)):
            found.append(f"{kind}: 6-character window of the body")
    return found


def test_leak_checker_detects_a_planted_leak():
    assert leaks('{"snippet": "x = ' + value("github")[:12] + '"}') == ["github: 6-character window of the body"]
    assert leaks('{"snippet": "x = [REDACTED]"}') == []


def test_no_secret_material_in_any_serialized_finding():
    findings = analyze_text(source_text(), "src/settings.py", [])
    assert {f.rule_id for f in findings} == EXPECTED_RULES
    assert len(findings) == 21
    serialized = "\n".join(f.model_dump_json() for f in findings)
    assert leaks(serialized) == []
    for f in findings:
        (ev,) = f.evidence
        assert ev.redacted is True
        assert MASK in ev.snippet


def test_serialized_findings_carry_no_value_derived_figures():
    findings = analyze_text(source_text(), "src/settings.py", [])
    allowed_keys = {"kind", "detector", "format_prefix", "key_name", "paired_secret_key", "key_type", "other_lines"}
    for f in findings:
        data = f.evidence[0].data
        assert set(data) <= allowed_keys, (f.rule_id, data)
        assert not any(k in data for k in ("entropy", "length", "hash", "prefix", "suffix", "jwt_alg"))


def test_snippets_are_the_source_line_with_the_value_masked():
    findings = {f.rule_id: f for f in analyze_text(source_text(), "src/settings.py", [])}
    assert findings["SECRET-GITHUB-TOKEN"].evidence[0].snippet == f'GITHUB = "{MASK}"  # deploy bot'
    assert findings["SECRET-DB-URL"].evidence[0].snippet == f'DATABASE_URL = "postgresql://app:{MASK}@db.internal:5432/app"'
    assert findings["SECRET-STRIPE-KEY"].evidence[0].snippet == f'stripe = "{MASK}"; google = "{MASK}"'
    assert findings["SECRET-GOOGLE-API-KEY"].evidence[0].snippet == f'stripe = "{MASK}"; google = "{MASK}"'
    assert findings["SECRET-HIGH-ENTROPY"].evidence[0].snippet == f'client.login(token, "{MASK}")'
    pem = findings["SECRET-PRIVATE-KEY"].evidence[0]
    assert pem.line == 22
    assert pem.snippet.endswith(MASK)


def test_file_specific_credential_stores_are_redacted():
    pw = SECRETS["generic_password"][1]
    cases = {
        ".npmrc": f"//registry.npmjs.org/:_authToken={value('heroku')}\n",
        ".pypirc": f"[pypi]\nusername = bob\npassword = {pw}\n",
        ".netrc": f"machine example.com login bob password {pw}\n",
        ".htpasswd": "bob:$apr1$" + "Qw3rTy12$" + SECRETS["entropy_blob"][1][:22] + "\n",
        "config.json": '{"auths": {"r.example.com": {"auth": "' + SECRETS["aws_secret"][1] + '"}}}\n',
        "sa.json": '{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----\\n'
                   + "\\n".join(PEM_LINES) + '\\n-----END PRIVATE KEY-----\\n"}\n',
        ".env": f"DB_PASSWORD={pw}\nSESSION={value('entropy_blob')}\nexport API_KEY='{value('generic_api_key')}'\n",
        "app.yaml": f"db:\n  password: {pw}\n  api_key: \"{value('generic_api_key')}\"\n",
        "pom.xml": f"<password>{pw}</password>\n",
    }
    for name, text in cases.items():
        findings = analyze_text(text, name, [])
        assert findings, name
        assert leaks("\n".join(f.model_dump_json() for f in findings)) == [], name


def test_secret_on_a_minified_line_is_masked_together_with_its_neighbours():
    line = "var a=1;" * 300 + f'var t="{value("github")}";var password="{value("generic_password")}";' + "var b=2;" * 300
    findings = analyze_text(line + "\n", "bundle.js", [])
    assert [f.rule_id for f in findings] == ["SECRET-GITHUB-TOKEN"]
    snippet = findings[0].evidence[0].snippet
    assert len(snippet) < 300
    assert leaks(findings[0].model_dump_json()) == []
    assert f'var t="{MASK}"' in snippet


def test_suppressed_and_duplicate_values_on_a_reported_line_are_still_masked():
    text = f'a = "{value("github")}"; b = "{value("npm")}"\nc = "{value("github")}"; d = "{value("stripe")}"\n'
    findings = analyze_text(text, "x.py", [])
    assert [(f.rule_id, f.evidence[0].line) for f in findings] == [
        ("SECRET-GITHUB-TOKEN", 1), ("SECRET-NPM-TOKEN", 1), ("SECRET-STRIPE-KEY", 2),
    ]
    assert findings[2].evidence[0].snippet == f'c = "{MASK}"; d = "{MASK}"'
    assert leaks("\n".join(f.model_dump_json() for f in findings)) == []


def test_masked_snippet_replaces_every_span_and_marks_continuation():
    line = "key = abcdefgh and ijklmnop"
    assert masked_snippet(line, 100, [(106, 114), (119, 127)], 106, runs_on=False) == f"key = {MASK} and {MASK}"
    assert masked_snippet("-----BEGIN X-----", 0, [(17, 400)], 17, runs_on=True) == f"-----BEGIN X----- {MASK}"
