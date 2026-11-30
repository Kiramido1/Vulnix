"""Pure analysis of a parsed NGINX configuration tree: ``analyze_nginx(tree, rel) -> list[Finding]``.

Detects information disclosure, directory listing, weak TLS, header inheritance mistakes, off-by-slash
alias traversal, request-controlled proxy targets, $uri CRLF injection, unprotected status/DAV endpoints
and related settings (see nginx_tls.py and nginx_proxy.py for the TLS/header and routing rules).

Limits: only what the scanned files state is evaluated. Compiled-in defaults that vary by nginx version,
modules that are not built in, and headers or access control applied by an upstream application are not
visible; such findings are POTENTIAL. A fragment without an ``http`` block is analysed without knowing
what the including file sets.
"""

from __future__ import annotations

import re

from vulnix.models import Confidence, Finding, Severity
from vulnix.scanners.server_config.common import POTENTIAL, Report
from vulnix.scanners.server_config.nginx_parser import Directive, NginxTree, effective, effective_any
from vulnix.scanners.server_config.nginx_proxy import (
    check_alias,
    check_crlf,
    check_php,
    check_proxy_hygiene,
    check_proxy_target,
)
from vulnix.scanners.server_config.nginx_tls import check_headers, check_redirect, check_tls
from vulnix.scanners.server_config.nginx_util import (
    DOCS,
    is_regex,
    location_path,
    locations,
    restricted,
    servers,
)

_CORE = DOCS + "ngx_http_core_module.html"
_ADMIN_PATH = re.compile(
    r"(?i)(^|/)(admin\w*|phpmyadmin|pma|adminer|manage(ment|r)?|server-status|nginx_status|status|actuator|"
    r"metrics|debug|console)(/|$|\b)"
)
_DAV_WRITE = {"PUT", "DELETE", "MKCOL", "COPY", "MOVE"}


def _server_tokens(tree: NginxTree, rep: Report) -> None:
    fix = "Set 'server_tokens off;' in the http block."
    impact = "The exact nginx version in the Server header and error pages helps an attacker pick known exploits."
    explicit = tree.find("server_tokens")
    for d in explicit:
        if d.args[:1] != ["off"] and not (d.args and d.args[0].startswith("$")):
            rep.add(
                "SRV-NGINX-SERVER-TOKENS", "NGINX version disclosure is enabled (server_tokens)", Severity.LOW, d,
                f"The configuration file states 'server_tokens {' '.join(d.args)}'.", impact=impact, fix=fix,
                cwe=("CWE-200",), refs=(_CORE + "#server_tokens",),
            )
    http = next((d for d in tree.directives if d.name == "http" and d.block is not None), None)
    all_servers = servers(tree)
    if http is not None:
        uncovered = [s for s in all_servers if not effective(s, "server_tokens")]
        if not http.find("server_tokens") and (uncovered or not all_servers):
            rep.add(
                "SRV-NGINX-SERVER-TOKENS", "NGINX version disclosure is not disabled (server_tokens)",
                Severity.LOW, http,
                "The configuration file states no server_tokens directive for the http block: directive not "
                "set; default is 'on'." + (" Some include files could not be read, so it may be set there."
                                           if tree.unresolved_includes else ""), impact=impact, fix=fix,
                status=POTENTIAL, cwe=("CWE-200",),
                refs=(_CORE + "#server_tokens",), missing=True,
            )
    elif all_servers and not explicit:
        rep.add(
            "SRV-NGINX-SERVER-TOKENS", "NGINX version disclosure may not be disabled (server_tokens)",
            Severity.LOW, all_servers[0],
            "The configuration file states no server_tokens directive: directive not set; default is "
            "'on'. This file has no http block, so the file that includes it may set it.",
            impact=impact, fix=fix, status=POTENTIAL, confidence=Confidence.LOW, cwe=("CWE-200",),
            refs=(_CORE + "#server_tokens",), missing=True,
        )


def _simple_values(tree: NginxTree, rep: Report) -> None:
    for d in tree.find("autoindex"):
        if d.args[:1] == ["on"]:
            rep.add(
                "SRV-NGINX-AUTOINDEX", "Directory listing is enabled (autoindex on)", Severity.MEDIUM, d,
                "The configuration file states 'autoindex on'.",
                impact="Visitors can browse directory contents and find files that were never meant to be linked "
                       "(backups, exports, configuration).",
                fix="Remove the directive or set 'autoindex off;'.", cwe=("CWE-548",),
                refs=(DOCS + "ngx_http_autoindex_module.html",),
            )
    for d in tree.find("merge_slashes"):
        if d.args[:1] == ["off"]:
            rep.add(
                "SRV-NGINX-MERGE-SLASHES-OFF", "merge_slashes is off", Severity.INFO, d,
                "The configuration file states 'merge_slashes off'.",
                impact="Prefix and regex locations can be bypassed with doubled slashes when access rules rely "
                       "on path matching.",
                fix="Keep the default 'merge_slashes on;' unless an upstream needs raw paths.",
                refs=(_CORE + "#merge_slashes",),
            )
    for d in tree.find("client_max_body_size"):
        if d.args[:1] == ["0"]:
            rep.add(
                "SRV-NGINX-CLIENT-BODY-UNLIMITED", "Request body size is unlimited (client_max_body_size 0)",
                Severity.LOW, d, "The configuration file states 'client_max_body_size 0', which disables the check.",
                impact="Very large uploads can exhaust disk space or upstream memory.",
                fix="Set an explicit limit that fits the application, for example 'client_max_body_size 10m;'.",
                cwe=("CWE-770",), refs=(_CORE + "#client_max_body_size",),
            )
    for d in tree.directives:
        if d.name == "user" and d.args[:1] == ["root"]:
            rep.add(
                "SRV-NGINX-RUN-AS-ROOT", "NGINX worker processes run as root", Severity.MEDIUM, d,
                "The configuration file states 'user root'.",
                impact="Any flaw in request handling runs with full system privileges.",
                fix="Run workers as an unprivileged account, for example 'user www-data;'.", cwe=("CWE-250",),
                refs=("https://nginx.org/en/docs/ngx_core_module.html#user",),
            )


def _hidden_files(tree: NginxTree, rep: Report) -> None:
    for server in servers(tree):
        roots = [d for d in server.walk() if d.name == "root"]
        if not roots:
            continue
        protected = False
        for loc in locations(server):
            _, path = location_path(loc)
            denies = any(d.name == "deny" and d.args[:1] == ["all"] for d in loc.find("deny")) or any(
                r.args[:1] and r.args[0] in ("403", "404", "444") for r in loc.find("return")
            )
            if is_regex(loc) and re.search(r"/\\\.|\^\\\.", path) and denies:
                protected = True
        if not protected:
            rep.add(
                "SRV-NGINX-HIDDEN-FILES-SERVED", "No rule blocks dot-files under the served root", Severity.LOW,
                roots[0],
                f"The configuration file states 'root {' '.join(roots[0].args)}' and the server has no "
                "'location ~ /\\.' block that denies access. Whether hidden files exist there is not known.",
                impact="Files such as .git, .env or .htpasswd would be served if present in the root.",
                fix="Add 'location ~ /\\.(?!well-known) { deny all; }' to the server.",
                status=POTENTIAL, confidence=Confidence.MEDIUM, cwe=("CWE-538",), refs=(_CORE + "#location",),
                missing=True,
            )


def _endpoints(tree: NginxTree, rep: Report) -> None:
    for d in tree.find("stub_status"):
        if d.parent is not None and d.args[:1] != ["off"] and not restricted(d.parent):
            rep.add(
                "SRV-NGINX-STUB-STATUS-OPEN", "stub_status endpoint has no access restriction", Severity.LOW, d,
                "The configuration file states stub_status in a block with no allow/deny rules, authentication "
                "or loopback-only listener.",
                impact="Connection and request counters are readable by anyone who can reach the server.",
                fix="Restrict the location: 'allow 127.0.0.1; deny all;'.", cwe=("CWE-200",),
                refs=(DOCS + "ngx_http_stub_status_module.html",),
            )
    for d in tree.find("dav_methods"):
        methods = sorted(_DAV_WRITE & {a.upper() for a in d.args})
        if not methods or d.parent is None or restricted(d.parent):
            continue
        limited = any(
            any(c.name in ("deny", "auth_basic") for c in le.block or []) for le in d.parent.find("limit_except")
        )
        if not limited:
            rep.add(
                "SRV-NGINX-DAV-METHODS", f"WebDAV write methods enabled without access control: {', '.join(methods)}",
                Severity.HIGH, d,
                f"The configuration file states 'dav_methods {' '.join(d.args)}' in a block with no allow/deny "
                "rules or authentication.",
                impact="Anyone who can reach the location can upload, overwrite or delete files on the server.",
                fix="Remove dav_methods, or require authentication and restrict clients with allow/deny.",
                cwe=("CWE-284", "CWE-434"), refs=(DOCS + "ngx_http_dav_module.html",), data={"methods": methods},
            )


def _own_restriction(loc: Directive) -> bool:
    return any(d.name == "deny" for d in loc.find("deny")) or any(
        d.args[:1] != ["off"] for d in loc.find("auth_basic") + loc.find("auth_request")
    )


def _admin_locations(tree: NginxTree, rep: Report) -> None:
    for server in servers(tree):
        direct = server.find("location")
        for loc in direct:
            _, path = location_path(loc)
            if loc.block is None or not _ADMIN_PATH.search(path) or loc.find("stub_status"):
                continue
            access = effective_any(loc, ("allow", "deny"))
            allow_all = any(d.name == "allow" and d.args[:1] == ["all"] for d in access) and not any(
                d.name == "deny" for d in access
            )
            siblings_restrict = any(_own_restriction(s) for s in direct if s is not loc and s.block is not None)
            if restricted(loc) and not allow_all:
                continue
            if allow_all or siblings_restrict:
                why = "states 'allow all'" if allow_all else "has no restriction while sibling locations are restricted"
                rep.add(
                    "SRV-NGINX-ALLOW-ALL-ADMIN", f"Administrative path '{path}' is not access-restricted",
                    Severity.LOW, loc,
                    f"The configuration file states 'location {' '.join(loc.args)}', which {why}. Whether the "
                    "application behind it enforces its own authentication is not visible in the file.",
                    impact="An administrative or status interface may be reachable by any client.",
                    fix="Restrict the location with allow/deny or authentication.", status=POTENTIAL,
                    confidence=Confidence.LOW, cwe=("CWE-284",), refs=(DOCS + "ngx_http_access_module.html",),
                )


def analyze_nginx(tree: NginxTree, rel: str) -> list[Finding]:
    """All NGINX findings for one parsed tree; ``rel`` is the analysed file relative to the scan root."""
    rep = Report(rel)
    _server_tokens(tree, rep)
    _simple_values(tree, rep)
    check_tls(tree, rep)
    check_headers(tree, rep)
    check_redirect(tree, rep)
    check_alias(tree, rep)
    check_proxy_target(tree, rep)
    check_crlf(tree, rep)
    check_php(tree, rep)
    check_proxy_hygiene(tree, rep)
    _hidden_files(tree, rep)
    _endpoints(tree, rep)
    _admin_locations(tree, rep)
    return rep.findings
