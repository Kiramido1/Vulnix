"""Environment file rules (INFRA-ENV-*): debug mode in production-named files and insecure switches.

Pure. Secret values in .env files are deliberately NOT inspected here: the secrets engine owns that.
Limits: only literal ``KEY=value`` lines are read; whether the file is actually deployed is unknown.
"""

from __future__ import annotations

import re

from vulnix.models import Finding, Severity
from vulnix.scanners.infrastructure.common import make_finding

_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$")
_PRODUCTION = re.compile(r"(?i)(^|[._-])(prod|production|live)([._-]|$)")
_TRUE = {"true", "1", "yes", "on"}
_FALSE = {"false", "0", "no", "off"}
_DEBUG_KEYS = re.compile(r"(?i)^(debug|app_debug|flask_debug|django_debug|wp_debug|symfony_debug)$")
_DEV_ENV_KEYS = {"NODE_ENV", "APP_ENV", "FLASK_ENV", "RAILS_ENV", "DJANGO_ENV", "ENVIRONMENT"}
_DEV_VALUES = {"development", "dev", "local", "debug"}
_TLS_OFF = re.compile(r"(?i)(ssl|tls|cert|https).*(verify|verification|validat)|verify.*(ssl|tls|cert)")
_CORS = re.compile(r"(?i)cors.*origin|access_control_allow_origin")
_REF_12F = "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration"
_REF_TLS = "https://cwe.mitre.org/data/definitions/295.html"


def parse_env(text: str) -> list[tuple[str, str, int]]:
    """Return (key, value, line) for each assignment; quotes and trailing comments are stripped."""
    out: list[tuple[str, str, int]] = []
    for number, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith("#"):
            continue
        m = _LINE.match(raw)
        if not m:
            continue
        value = m.group(2).strip()
        if value[:1] in "\"'" and value[:1]:
            end = value.find(value[0], 1)
            value = value[1:end] if end > 0 else value[1:]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        out.append((m.group(1), value, number))
    return out


def is_production_name(rel: str) -> bool:
    return bool(_PRODUCTION.search(rel.rsplit("/", 1)[-1]))


def analyze_env(text: str, rel: str) -> list[Finding]:
    """Audit one env file. Debug rules only apply to files named like production (.env.production...)."""
    findings: list[Finding] = []
    production = is_production_name(rel)

    def add(rule: str, title: str, severity: Severity, line: int, description: str, remediation: str,
            impact: str, cwe: str, ref: str = _REF_12F) -> None:
        findings.append(make_finding(f"INFRA-ENV-{rule}", title, severity, rel, line, text, description=description,
                                     impact=impact, remediation=remediation, cwe=(cwe,), refs=(ref,)))

    for key, value, line in parse_env(text):
        low, upper = value.lower(), key.upper()
        if production and (
            (_DEBUG_KEYS.match(key) and low in _TRUE) or (upper in _DEV_ENV_KEYS and low in _DEV_VALUES)
        ):
            add("DEBUG-ENABLED", f"{key}={value} in a production environment file", Severity.MEDIUM, line,
                f"The production-named file sets {key}={value}, enabling debug/development behaviour.",
                "Disable debug mode and set the environment to production in production files.",
                "Debug mode commonly exposes stack traces, configuration and interactive consoles.", "CWE-489")
        elif upper in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY") and low == "0" or (
            _TLS_OFF.search(key) and "no_verify" not in key.lower() and low in _FALSE
        ) or (upper in ("GIT_SSL_NO_VERIFY", "CURL_INSECURE") and low in _TRUE):
            add("INSECURE-SETTING", f"{key} disables TLS certificate verification", Severity.MEDIUM, line,
                f"{key}={value} turns off certificate validation for outgoing connections.",
                "Remove the setting and trust the proper CA (for example via NODE_EXTRA_CA_CERTS).",
                "Outgoing HTTPS connections can be intercepted without detection.", "CWE-295", _REF_TLS)
        elif upper.endswith("ALLOWED_HOSTS") and value.strip() in ("*", "['*']", '["*"]'):
            add("INSECURE-SETTING", f"{key} accepts any Host header", Severity.LOW, line,
                f"{key}=* disables Host header validation.", "List the exact host names the application serves.",
                "Host header attacks (cache poisoning, password-reset poisoning) become possible.", "CWE-20")
        elif (_CORS.search(key) and value.strip() == "*") or (
            upper in ("CORS_ORIGIN_ALLOW_ALL", "CORS_ALLOW_ALL_ORIGINS") and low in _TRUE
        ):
            add("INSECURE-SETTING", f"{key} allows every origin", Severity.LOW, line,
                f"{key}={value} lets any website read cross-origin responses (subject to credentials rules).",
                "List the trusted origins explicitly.",
                "Other sites can read API responses that are not otherwise protected.", "CWE-942")
        elif upper in ("SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE") and low in _FALSE and production:
            add("INSECURE-SETTING", f"{key} is disabled in a production environment file", Severity.LOW, line,
                f"{key}={value} lets the cookie travel over plain HTTP.", "Set the flag to true in production.",
                "Session or CSRF cookies can be captured on unencrypted connections.", "CWE-614")
    return findings
