"""Provider credential formats (layer 1).

Each rule pairs a regular expression with an optional structural check from ``validators``.
Rules are ordered by priority: when two matches overlap, the earlier rule wins. Limits: these
are format matches only; nothing is ever sent to a provider to check whether a key is live.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from vulnix.models import Confidence, Severity
from vulnix.scanners.secrets import validators as v
from vulnix.scanners.secrets.context import is_documented_example, is_low_diversity
from vulnix.scanners.secrets.hits import Hit

C, H, M, L = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW
_CRED = r"[^\s:@/\"'<>`\\]"  # characters allowed in URL userinfo parts
_PASS = r"[^\s/\"'<>`\\]"  # password part: an unencoded ':' or '@' still belongs to the secret (greedy to the last '@')


@dataclass(frozen=True)
class Rule:
    rule_id: str
    kind: str
    title: str
    regex: re.Pattern[str]
    severity: Severity
    confidence: Confidence = Confidence.HIGH
    cwe: tuple[str, ...] = ("CWE-798",)
    check: v.Check | None = None
    files: tuple[str, ...] = ()  # restrict to these lower-case basenames
    prefix: str = ""  # public fixed prefix that defines the format (never more than this is reported)
    filler_check: bool = True  # reject low-diversity bodies and downgrade documented EXAMPLE keys


def _r(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


RULES: tuple[Rule, ...] = (
    Rule("SECRET-GCP-SERVICE-ACCOUNT", "gcp-service-account-key", "Google Cloud service-account key file",
         _r(r'"private_key"\s*:\s*"(-----BEGIN [A-Z ]*PRIVATE KEY-----[^"]{64,})"'), C,
         check=v.gcp_service_account, cwe=("CWE-798", "CWE-321"), filler_check=False),
    Rule("SECRET-PRIVATE-KEY", "private-key", "Private key committed to source",
         _r(r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----"), C,
         check=v.private_key, cwe=("CWE-321", "CWE-798"), filler_check=False),
    Rule("SECRET-AWS-ACCESS-KEY", "aws-access-key-id", "AWS access key ID",
         _r(r"(?<![A-Z0-9])((?:AKIA|ASIA)[A-Z2-7]{16})(?![A-Z0-9])"), H, check=v.aws_access_key, prefix="AKIA/ASIA"),
    Rule("SECRET-AWS-SECRET-KEY", "aws-secret-access-key", "AWS secret access key",
         _r(r"(?i:(?:aws)?[\w.-]{0,20}secret[_-]?(?:access)?[_-]?key)[\"']?\s*(?:=>|[:=])\s*[\"']?"
            r"([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"), C),
    Rule("SECRET-GITHUB-TOKEN", "github-token", "GitHub token",
         _r(r"\b(gh[pousr]_[A-Za-z0-9]{36})(?![A-Za-z0-9])"), C, prefix="ghp_/gho_/ghu_/ghs_/ghr_"),
    Rule("SECRET-GITHUB-TOKEN", "github-fine-grained-pat", "GitHub fine-grained personal access token",
         _r(r"\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})(?![A-Za-z0-9])"), C, prefix="github_pat_"),
    Rule("SECRET-GITLAB-TOKEN", "gitlab-pat", "GitLab personal access token",
         _r(r"\b(glpat-[A-Za-z0-9_-]{20,})"), C, prefix="glpat-"),
    Rule("SECRET-SLACK-TOKEN", "slack-token", "Slack token",
         _r(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})"), C, check=v.slack_token, prefix="xox?-"),
    Rule("SECRET-SLACK-WEBHOOK", "slack-webhook-url", "Slack incoming webhook URL",
         _r(r"https://hooks\.slack\.com/services/(T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})"), H,
         prefix="https://hooks.slack.com/services/"),
    Rule("SECRET-STRIPE-KEY", "stripe-live-key", "Stripe live secret key",
         _r(r"\b([sr]k_live_[A-Za-z0-9]{20,})"), C, prefix="sk_live_/rk_live_"),
    Rule("SECRET-STRIPE-TEST-KEY", "stripe-test-key", "Stripe test-mode secret key",
         _r(r"\b(sk_test_[A-Za-z0-9]{20,})"), L, prefix="sk_test_"),
    Rule("SECRET-GOOGLE-API-KEY", "google-api-key", "Google API key",
         _r(r"\b(AIza[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])"), H, prefix="AIza"),
    Rule("SECRET-GOOGLE-OAUTH-SECRET", "google-oauth-client-secret", "Google OAuth client secret",
         _r(r"\b(GOCSPX-[A-Za-z0-9_-]{28})(?![A-Za-z0-9_-])"), C, prefix="GOCSPX-"),
    Rule("SECRET-AZURE-STORAGE-KEY", "azure-storage-account-key", "Azure storage/shared access key in a connection string",
         _r(r"(?i:AccountKey|SharedAccessKey)=([A-Za-z0-9+/]{43,}={0,2})"), C, prefix="AccountKey="),
    Rule("SECRET-SENDGRID-KEY", "sendgrid-api-key", "SendGrid API key",
         _r(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])"), C, prefix="SG."),
    Rule("SECRET-TWILIO-AUTH-TOKEN", "twilio-auth-token", "Twilio auth token or API key secret",
         _r(r"(?i:auth[_-]?token|api[_-]?(?:key[_-]?)?secret)[\"']?\s*(?:=>|[:=])\s*[\"']?([0-9a-zA-Z]{32})(?![0-9a-zA-Z])"),
         C, check=v.twilio_context),
    Rule("SECRET-MAILGUN-KEY", "mailgun-api-key", "Mailgun API key",
         _r(r"(?<![A-Za-z0-9-])(key-[0-9a-f]{32})(?![0-9a-f])"), H, prefix="key-"),
    Rule("SECRET-NPM-TOKEN", "npm-access-token", "npm access token",
         _r(r"\b(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])"), C, prefix="npm_"),
    Rule("SECRET-PYPI-TOKEN", "pypi-upload-token", "PyPI API token",
         _r(r"\b(pypi-AgEI[A-Za-z0-9_-]{50,})"), C, prefix="pypi-AgEI"),
    Rule("SECRET-ANTHROPIC-KEY", "anthropic-api-key", "Anthropic API key",
         _r(r"\b(sk-ant-[a-z]+\d{2}-[A-Za-z0-9_-]{40,})"), C, prefix="sk-ant-"),
    Rule("SECRET-OPENAI-KEY", "openai-style-api-key", "OpenAI-style API key (sk-...)",
         _r(r"(?<![A-Za-z0-9_-])(sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,})"), H,
         check=v.mixed_charset, prefix="sk-"),
    Rule("SECRET-TELEGRAM-BOT-TOKEN", "telegram-bot-token", "Telegram bot token",
         _r(r"(?<![0-9A-Za-z])(\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])"), H),
    Rule("SECRET-HEROKU-API-KEY", "heroku-api-key", "Heroku API key",
         _r(r"(?i:heroku[\w.-]{0,30})[\"']?\s*(?:=>|[:=])\s*[\"']?"
            r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b"), H),
    Rule("SECRET-JWT-TOKEN", "json-web-token", "JSON Web Token in source",
         _r(r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*)"), M,
         check=v.jwt_token, cwe=("CWE-798", "CWE-312"), prefix="eyJ"),
    Rule("SECRET-DB-URL", "database-url-password", "Database or broker URL with embedded password",
         _r(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver)(?:\+\w+)?://"
            rf"{_CRED}*:(?P<secret>{_PASS}+)@[\w.\-\[\]]"), H, check=v.credential_not_placeholder, filler_check=False),
    Rule("SECRET-DB-URL", "mssql-connection-string-password", "SQL Server connection string with embedded password",
         _r(r"(?i:\b(?:Server|Data Source)\s*=[^;\n]{1,200};[^\n]{0,300}?\b(?:Password|Pwd)\s*=\s*)(?P<secret>[^;\"'\s]+)"),
         H, check=v.credential_not_placeholder, filler_check=False),
    Rule("SECRET-URL-BASIC-AUTH", "url-basic-auth", "URL with embedded username and password",
         _r(rf"\b(?:https?|ftps?|sftp|ssh|git|smtps?|ldaps?)://{_CRED}+:(?P<secret>{_PASS}+)@[\w.\-\[\]]"), H,
         check=v.credential_not_placeholder, cwe=("CWE-798", "CWE-522"), filler_check=False),
    Rule("SECRET-NPMRC-AUTH", "npmrc-auth-token", "Registry credential in .npmrc",
         _r(r"(?im)^\s*(?://[^\s=]+:)?(?:_authToken|_auth|_password)\s*=\s*\"?(?P<secret>[^\s\"]+)"), H,
         check=v.credential_not_placeholder, files=(".npmrc", ".yarnrc"), cwe=("CWE-798", "CWE-312"), filler_check=False),
    Rule("SECRET-PYPIRC-PASSWORD", "pypirc-password", "Package index password in .pypirc",
         _r(r"(?im)^\s*password\s*[:=]\s*(?P<secret>\S+)"), H,
         check=v.credential_not_placeholder, files=(".pypirc",), cwe=("CWE-798", "CWE-312"), filler_check=False),
    Rule("SECRET-NETRC-PASSWORD", "netrc-password", "Password in .netrc",
         _r(r"(?i)\bpassword\s+(?P<secret>\S+)"), H,
         check=v.credential_not_placeholder, files=(".netrc", "_netrc"), cwe=("CWE-798", "CWE-312"), filler_check=False),
    Rule("SECRET-DOCKER-AUTH", "docker-registry-auth", "Registry credential in Docker client configuration",
         _r(r'"auth"\s*:\s*"([A-Za-z0-9+/]{8,}={0,2})"'), H, check=v.docker_auths, cwe=("CWE-798", "CWE-312")),
    Rule("SECRET-HTPASSWD-HASH", "htpasswd-hash", "Password hash in an htpasswd-style entry",
         _r(r"(?m)^[\w.@-]{1,64}:(\$apr1\$[^\s:]{10,}|\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}|\{SHA\}[A-Za-z0-9+/=]{28}"
            r"|\$[156]\$[^\s:]{20,})[ \t]*$"), L, cwe=("CWE-538",), filler_check=False),
)


def _secret_span(m: re.Match[str]) -> tuple[int, int]:
    return m.span("secret") if "secret" in m.re.groupindex else m.span(1)


def provider_hits(text: str, rel_path: str) -> list[Hit]:
    """All provider-format matches in ``text``; overlapping matches are resolved by rule priority."""
    name = PurePosixPath(rel_path).name.lower()
    hits: list[Hit] = []
    for rule in RULES:
        if rule.files and name not in rule.files:
            continue
        for m in rule.regex.finditer(text):
            adjust = rule.check(m, text) if rule.check else v.Adjust()
            if adjust is None:
                continue
            start, end = adjust.span or _secret_span(m)
            if any(start < h.end and h.start < end for h in hits):
                continue
            value = text[start:end]
            severity, tags = adjust.severity or rule.severity, list(adjust.tags)
            if rule.filler_check:
                body = value.split("_", 1)[-1] if "_" in value[:12] else value[4:]
                if is_low_diversity(body):
                    continue
                if is_documented_example(value):
                    severity = Severity.INFO
                    tags.append("documented-example")
            data = dict(adjust.data)
            if rule.prefix:
                data["format_prefix"] = rule.prefix
            hits.append(Hit(
                rule_id=rule.rule_id, kind=rule.kind, title=rule.title, severity=severity,
                confidence=adjust.confidence or rule.confidence, detector="pattern", start=start, end=end,
                value=value, cwe=rule.cwe, tags=tags, data=data, extra_spans=list(adjust.extra_spans),
            ))
    return hits
