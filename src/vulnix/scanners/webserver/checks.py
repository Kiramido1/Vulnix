"""Curated sensitive-path list, content validators and the soft-404 baseline. Pure data and predicates.

A path is only ever reported when its response passes a *content validator* specific to that file type
(e.g. ``/.git/HEAD`` must look like a git HEAD file), so servers that answer 200 for everything do not
produce findings. The list is deliberately small: this is a misconfiguration check, not a brute-forcer.
"""

from __future__ import annotations

import difflib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

import yaml

from vulnix.core.net import HttpResponse
from vulnix.models import Severity

Validator = Callable[[HttpResponse], bool]

_HTML_RE = re.compile(rb"<\s*(?:!doctype|html|head|body|title)\b", re.IGNORECASE)
_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")


def _text(resp: HttpResponse) -> str:
    return resp.body[:200_000].decode("utf-8", errors="replace")


def _is_html(resp: HttpResponse) -> bool:
    return bool(_HTML_RE.search(resp.body[:2048]))


def _json_dict(resp: HttpResponse) -> dict[str, object]:
    if resp.truncated:
        return {}
    try:
        data = json.loads(resp.body)
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _yaml_dict(resp: HttpResponse) -> dict[object, object]:
    if _is_html(resp) or len(resp.body) > 200_000:
        return {}
    try:
        data = yaml.safe_load(resp.body)
    except (yaml.YAMLError, RecursionError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def env_key_names(body: bytes) -> list[str]:
    """Names (never values) of KEY=VALUE lines in a dotenv-style body; empty when it is not one."""
    if _HTML_RE.search(body[:2048]):
        return []
    lines = [ln.strip() for ln in body[:200_000].decode("utf-8", errors="replace").splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith("#")]
    keys = [m.group(1) for ln in lines if (m := _ENV_LINE.match(ln))]
    if not keys or len(keys) * 2 < len(lines):  # mostly something else
        return []
    return list(dict.fromkeys(keys))


def _contains(*needles: str) -> Validator:
    return lambda resp: all(n in _text(resp) for n in needles)


def _regex(pattern: str, *, html_ok: bool = True) -> Validator:
    rx = re.compile(pattern, re.MULTILINE)
    return lambda resp: (html_ok or not _is_html(resp)) and bool(rx.search(_text(resp)))


def _magic(*prefixes: bytes) -> Validator:
    return lambda resp: resp.body.startswith(prefixes)


def _json_keys(*any_of: str) -> Validator:
    return lambda resp: any(k in _json_dict(resp) for k in any_of)


def _htpasswd(resp: HttpResponse) -> bool:
    lines = [ln.strip() for ln in _text(resp).splitlines() if ln.strip()]
    rx = re.compile(r"^[^:\s<>]+:(?:\$apr1\$|\$2[aby]\$|\$[156]\$|\{SHA\}|[A-Za-z0-9./]{13}$)")
    return bool(lines) and all(rx.match(ln) for ln in lines[:50])


def _hg_requires(resp: HttpResponse) -> bool:
    lines = [ln.strip() for ln in _text(resp).splitlines() if ln.strip()]
    return bool(lines) and len(lines) < 30 and all(re.fullmatch(r"[a-z0-9.-]+", ln) for ln in lines) and (
        "revlogv1" in lines or "store" in lines
    )


def _package_json(resp: HttpResponse) -> bool:
    data = _json_dict(resp)
    return "name" in data and any(k in data for k in ("dependencies", "devDependencies", "scripts", "version"))


_YAML_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")


def _yaml_config(resp: HttpResponse) -> bool:
    """A YAML mapping that looks like configuration: identifier keys and more than one setting.

    A single ``Some words: value`` line is valid YAML too, so prose such as "Not found: /config.yml" must
    not count: keys must be identifiers and there must be two keys or one nested mapping.
    """
    data = _yaml_dict(resp)
    if not data or _json_dict(resp) or not all(isinstance(k, str) and _YAML_KEY.fullmatch(k) for k in data):
        return False
    return len(data) >= 2 or any(isinstance(v, dict) and v for v in data.values())


def _compose(resp: HttpResponse) -> bool:
    return isinstance(_yaml_dict(resp).get("services"), dict)


def _heapdump_head(resp: HttpResponse) -> bool:
    return "octet-stream" in resp.headers.get("content-type", "").lower()


def _tomcat_manager(resp: HttpResponse) -> bool:
    if resp.status == 401:
        return "tomcat manager" in resp.headers.get("www-authenticate", "").lower()
    return "Tomcat Web Application Manager" in _text(resp)


@dataclass(frozen=True)
class PathCheck:
    path: str
    group: str  # vcs | env | config | backup | diagnostic | metadata | admin | policy
    rule: str
    severity: Severity
    validator_name: str
    validator: Validator
    what: str  # human description of the resource
    method: str = "GET"
    quick: bool = False  # included in the 'quick' profile
    snippet: bool = False  # a short redacted excerpt is safe to keep as evidence
    statuses: tuple[int, ...] = (200,)
    confirmed: bool = True  # False when the content itself was not inspected (HEAD-only checks)


_H, _M, _L, _I, _C = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO, Severity.CRITICAL
_ZIP = _magic(b"PK\x03\x04", b"PK\x05\x06")
_GZIP = _magic(b"\x1f\x8b")
_SQL = _regex(r"(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump|DROP TABLE", html_ok=False)


def _ENV(resp: HttpResponse) -> bool:
    return bool(env_key_names(resp.body))


def _c(path: str, group: str, rule: str, sev: Severity, name: str, val: Validator, what: str, **kw: object) -> PathCheck:
    return PathCheck(path, group, rule, sev, name, val, what, **kw)  # type: ignore[arg-type]


PATH_CHECKS: tuple[PathCheck, ...] = (
    # -- version control ----------------------------------------------------------------------
    _c("/.git/HEAD", "vcs", "WEB-EXPOSED-GIT", _H, "git_head",
       _regex(r"\A\s*(?:ref: refs/\S+|[0-9a-f]{40})\s*\Z", html_ok=False), "git repository metadata (HEAD)",
       quick=True, snippet=True),
    _c("/.git/config", "vcs", "WEB-EXPOSED-GIT", _H, "git_config", _regex(r"^\[core\]", html_ok=False),
       "git repository configuration", quick=True),
    _c("/.svn/entries", "vcs", "WEB-EXPOSED-GIT", _H, "svn_entries", _regex(r"\A\d{1,2}\r?\n[\s\S]*\bdir\b", html_ok=False),
       "Subversion working-copy metadata"),
    _c("/.hg/requires", "vcs", "WEB-EXPOSED-GIT", _H, "hg_requires", _hg_requires, "Mercurial repository metadata"),
    # -- environment / configuration ----------------------------------------------------------
    _c("/.env", "env", "WEB-EXPOSED-ENV", _C, "dotenv_key_value", _ENV, "environment file", quick=True),
    _c("/.env.local", "env", "WEB-EXPOSED-ENV", _C, "dotenv_key_value", _ENV, "environment file"),
    _c("/.env.production", "env", "WEB-EXPOSED-ENV", _C, "dotenv_key_value", _ENV, "environment file", quick=True),
    _c("/config.php.bak", "config", "WEB-EXPOSED-CONFIG", _H, "php_source", _contains("<?php"),
       "PHP configuration backup served as source"),
    _c("/wp-config.php.bak", "config", "WEB-EXPOSED-CONFIG", _H, "wp_config", _contains("DB_PASSWORD"),
       "WordPress configuration backup", quick=True),
    _c("/web.config", "config", "WEB-EXPOSED-CONFIG", _M, "iis_web_config", _regex(r"<configuration[\s>]"),
       "IIS / ASP.NET configuration file"),
    _c("/.htaccess", "config", "WEB-EXPOSED-CONFIG", _L, "htaccess_directives",
       _regex(r"(?i)^\s*(?:RewriteEngine|RewriteRule|RewriteCond|AuthType|AuthUserFile|Require |Deny from|"
              r"Order (?:allow|deny)|<IfModule|<Files|ErrorDocument|DirectoryIndex|Options [+-]?\w)", html_ok=False),
       "Apache per-directory configuration"),
    _c("/.htpasswd", "config", "WEB-EXPOSED-CONFIG", _H, "htpasswd_entries", _htpasswd, "Apache password file"),
    _c("/config.yml", "config", "WEB-EXPOSED-CONFIG", _M, "yaml_mapping", _yaml_config, "YAML configuration file"),
    _c("/application.properties", "config", "WEB-EXPOSED-CONFIG", _M, "java_properties",
       _regex(r"^[a-z][\w-]*(?:\.[\w-]+)+\s*[=:]", html_ok=False), "Spring application properties"),
    _c("/appsettings.json", "config", "WEB-EXPOSED-CONFIG", _M, "aspnet_appsettings",
       _json_keys("ConnectionStrings", "Logging", "AllowedHosts"), "ASP.NET Core settings file"),
    # -- backups ------------------------------------------------------------------------------
    _c("/backup.zip", "backup", "WEB-EXPOSED-BACKUP", _H, "zip_magic", _ZIP, "ZIP archive", quick=True),
    _c("/backup.sql", "backup", "WEB-EXPOSED-BACKUP", _H, "sql_dump", _SQL, "SQL dump", quick=True),
    _c("/db.sql", "backup", "WEB-EXPOSED-BACKUP", _H, "sql_dump", _SQL, "SQL dump"),
    _c("/dump.sql", "backup", "WEB-EXPOSED-BACKUP", _H, "sql_dump", _SQL, "SQL dump"),
    _c("/site.tar.gz", "backup", "WEB-EXPOSED-BACKUP", _H, "gzip_magic", _GZIP, "gzip archive"),
    # -- diagnostics --------------------------------------------------------------------------
    _c("/phpinfo.php", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _M, "phpinfo", _contains("PHP Version", "<table"),
       "phpinfo() output", quick=True),
    _c("/info.php", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _M, "phpinfo", _contains("PHP Version", "<table"),
       "phpinfo() output"),
    _c("/server-status", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _M, "apache_server_status",
       _contains("Apache Server Status"), "Apache mod_status page", quick=True),
    _c("/server-info", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _M, "apache_server_info",
       _contains("Apache Server Information"), "Apache mod_info page"),
    _c("/nginx_status", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _L, "nginx_stub_status",
       _regex(r"\AActive connections: \d+"), "nginx stub_status page"),
    _c("/actuator", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _L, "actuator_index", _json_keys("_links"),
       "Spring Boot Actuator index"),
    _c("/actuator/env", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _H, "actuator_env", _json_keys("propertySources"),
       "Spring Boot Actuator environment endpoint", quick=True),
    _c("/actuator/heapdump", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _H, "binary_content_type_on_head",
       _heapdump_head, "Spring Boot Actuator heap dump endpoint (HEAD only, content not downloaded)",
       method="HEAD", confirmed=False),
    _c("/debug/pprof/", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _M, "go_pprof_index",
       _regex(r"(?i)/debug/pprof/[\s\S]*goroutine|goroutine[\s\S]*heap"), "Go pprof profiling index"),
    _c("/_profiler", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _M, "symfony_profiler", _contains("Symfony Profiler"),
       "Symfony web profiler"),
    _c("/elmah.axd", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _H, "elmah_log", _contains("Error Log for"),
       "ELMAH error log"),
    _c("/trace.axd", "diagnostic", "WEB-EXPOSED-DIAGNOSTIC", _M, "aspnet_trace", _contains("Application Trace"),
       "ASP.NET trace viewer"),
    _c("/.well-known/security.txt", "policy", "WEB-SECURITY-TXT-MISSING", _I, "security_txt_contact",
       _regex(r"(?i)^Contact:\s*\S+", html_ok=False), "security.txt contact file"),
    # -- metadata -----------------------------------------------------------------------------
    _c("/.DS_Store", "metadata", "WEB-EXPOSED-METADATA", _L, "ds_store_magic", _magic(b"\x00\x00\x00\x01Bud1"),
       "macOS Finder metadata (lists file names)", quick=True),
    _c("/package.json", "metadata", "WEB-EXPOSED-METADATA", _L, "package_json", _package_json, "npm manifest"),
    _c("/composer.json", "metadata", "WEB-EXPOSED-METADATA", _L, "composer_json",
       _json_keys("require", "require-dev", "autoload"), "Composer manifest"),
    _c("/composer.lock", "metadata", "WEB-EXPOSED-METADATA", _L, "composer_lock",
       lambda resp: {"packages", "content-hash"} <= set(_json_dict(resp)), "Composer lockfile (exact versions)"),
    _c("/Dockerfile", "metadata", "WEB-EXPOSED-METADATA", _L, "dockerfile_from",
       _regex(r"(?i)^FROM\s+\S+", html_ok=False), "Dockerfile"),
    _c("/docker-compose.yml", "metadata", "WEB-EXPOSED-METADATA", _L, "compose_services", _compose,
       "Docker Compose file"),
    # -- admin consoles -----------------------------------------------------------------------
    _c("/phpmyadmin/", "admin", "WEB-ADMIN-CONSOLE", _L, "phpmyadmin_login",
       _regex(r"(?i)phpMyAdmin[\s\S]*(?:pma_username|pma_password|phpmyadmin\.css)|pma_username[\s\S]*phpMyAdmin"),
       "phpMyAdmin login page"),
    _c("/adminer.php", "admin", "WEB-ADMIN-CONSOLE", _L, "adminer_login", _regex(r"(?i)<title>[^<]*Adminer"),
       "Adminer database console"),
    _c("/manager/html", "admin", "WEB-ADMIN-CONSOLE", _I, "tomcat_manager", _tomcat_manager,
       "Tomcat Manager application", statuses=(200, 401)),
)


def checks_for(host: str, *, quick: bool = False) -> list[PathCheck]:
    """The path list for one target (adds the ``/<host>.zip`` backup guess)."""
    checks = list(PATH_CHECKS)
    if re.fullmatch(r"[A-Za-z0-9.-]+", host):
        checks.append(_c(f"/{host}.zip", "backup", "WEB-EXPOSED-BACKUP", _H, "zip_magic", _ZIP, "ZIP archive"))
    return [c for c in checks if c.quick] if quick else checks


def _without_path(body: bytes, url: str) -> bytes:
    """``body`` with echoes of the requested path removed, so "Not found: /x" pages compare equal."""
    path = urlsplit(url).path
    for needle in (path, path.lstrip("/"), path.rsplit("/", 1)[-1]):
        if len(needle) >= 3:
            body = body.replace(needle.encode("utf-8", "replace"), b"")
    return body


@dataclass(frozen=True)
class Baseline:
    """How the server answers paths that certainly do not exist (soft-404 calibration)."""

    samples: tuple[tuple[int, bytes], ...]  # (status, body without the requested path) of the random-path probes

    @classmethod
    def from_responses(cls, responses: list[HttpResponse]) -> Baseline:
        return cls(tuple((r.status, _without_path(r.body[:4096], r.url)) for r in responses))

    @property
    def soft_404(self) -> bool:
        return any(status == 200 for status, _ in self.samples)

    def resembles(self, resp: HttpResponse) -> bool:
        """True when ``resp`` looks like the server's answer for a non-existent path."""
        body = _without_path(resp.body[:4096], resp.url)
        for status, sample in self.samples:
            if status != resp.status:
                continue
            if body == sample:
                return True
            longest = max(len(body), len(sample))
            if longest and abs(len(body) - len(sample)) / longest <= 0.15:
                ratio = difflib.SequenceMatcher(None, body[:1500], sample[:1500], autojunk=False).ratio()
                if ratio >= 0.9:
                    return True
        return False


def is_exposed(check: PathCheck, resp: HttpResponse, baseline: Baseline) -> bool:
    """Status matches, body is not the soft-404 page, and the type-specific validator accepts it."""
    if resp.status not in check.statuses:
        return False
    if check.method == "HEAD":
        return not baseline.soft_404 and check.validator(resp)
    if resp.status == 200 and (not resp.body or baseline.resembles(resp)):
        return False
    return check.validator(resp)
