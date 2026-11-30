"""Pure analysis of a parsed Apache httpd configuration: ``analyze_apache(tree, rel, modules)``.

Detects version disclosure, TRACE, directory listing and other risky Options, filesystem-wide access
grants, weak mod_ssl settings, exposed status handlers, open forward proxies, risky modules and PHP
flags (see apache_access.py and apache_tls.py for the access-control and TLS/header rules).

Limits: only the scanned files are known. Where a directive is absent the compiled-in Apache default is
reported as such ('directive not set; default is ...') and is always POTENTIAL, because the value in
force depends on the build and on files that may not have been scanned. Absent-directive findings are produced for a main configuration only, never for a vhost fragment
or a .htaccess file. Conditional sections are assumed active.
"""

from __future__ import annotations

from vulnix.models import Finding, Severity
from vulnix.scanners.server_config.apache_access import (
    check_access,
    check_access_file,
    check_handlers,
    check_options,
)
from vulnix.scanners.server_config.apache_parser import ApacheNode, ApacheTree
from vulnix.scanners.server_config.apache_tls import check_headers, check_redirect, check_ssl
from vulnix.scanners.server_config.apache_util import DOCS
from vulnix.scanners.server_config.common import POTENTIAL, Report

_CORE = DOCS + "core.html"
RISKY_MODULES: dict[str, str] = {
    "userdir": "per-user web directories", "info": "server-info handler", "status": "server-status handler",
    "autoindex": "directory listings", "dav": "WebDAV", "dav_fs": "WebDAV file storage", "cgi": "CGI execution",
    "cgid": "CGI execution", "include": "server-side includes",
}
_VERSION_IMPACT = "The exact server version and modules help an attacker pick known exploits."
# (directive, value test, rule id, title, severity, impact, fix)
_PHP_RULES: tuple[tuple[str, tuple[str, ...], str, str, Severity, str], ...] = (
    ("expose_php", ("on", "1"), "SRV-APACHE-PHP-EXPOSE", "PHP version disclosure enabled (expose_php)",
     Severity.LOW, "The PHP version is sent in the X-Powered-By header."),
    ("display_errors", ("on", "1", "stdout"), "SRV-APACHE-PHP-DISPLAY-ERRORS",
     "PHP errors are displayed to visitors (display_errors)", Severity.LOW,
     "Error messages reveal file paths, queries and other internals to visitors."),
    ("open_basedir", ("none", ""), "SRV-APACHE-PHP-OPEN-BASEDIR-NONE", "PHP open_basedir restriction removed",
     Severity.LOW, "PHP scripts in this scope may read any file the server process can read."),
    ("allow_url_include", ("on", "1"), "SRV-APACHE-PHP-ALLOW-URL-INCLUDE",
     "PHP remote file inclusion enabled (allow_url_include)", Severity.MEDIUM,
     "An include() of attacker-influenced input can load and execute remote code."),
)


def _disclosure(tree: ApacheTree, rep: Report) -> None:
    tokens = tree.find("ServerTokens")
    for d in tokens:
        if d.args[:1] and d.args[0].lower() not in ("prod", "productonly"):
            rep.add(
                "SRV-APACHE-SERVER-TOKENS", "Apache version disclosure (ServerTokens)", Severity.LOW, d,
                f"The configuration file states '{d.text}'.", impact=_VERSION_IMPACT,
                fix="Set 'ServerTokens Prod'.", cwe=("CWE-200",), refs=(_CORE + "#servertokens",),
            )
    if not tokens and tree.kind == "main":
        rep.add(
            "SRV-APACHE-SERVER-TOKENS", "Apache version disclosure is not disabled (ServerTokens)", Severity.LOW,
            tree.root, "The configuration file states no ServerTokens; directive not set; default is Full."
            + _partial(tree), impact=_VERSION_IMPACT, fix="Set 'ServerTokens Prod'.",
            status=POTENTIAL, cwe=("CWE-200",), refs=(_CORE + "#servertokens",), missing=True,
        )
    for d in tree.find("ServerSignature"):
        if d.args[:1] and d.args[0].lower() in ("on", "email"):
            rep.add(
                "SRV-APACHE-SERVER-SIGNATURE", "Apache adds a version footer to generated pages (ServerSignature)",
                Severity.LOW, d, f"The configuration file states '{d.text}'.", impact=_VERSION_IMPACT,
                fix="Set 'ServerSignature Off'.", cwe=("CWE-200",), refs=(_CORE + "#serversignature",),
            )
    trace = tree.find("TraceEnable")
    trace_impact = "TRACE echoes request headers back and is of no use in production."
    for d in trace:
        if d.args[:1] and d.args[0].lower() != "off":
            rep.add(
                "SRV-APACHE-TRACE-ENABLED", "HTTP TRACE method is enabled", Severity.LOW, d,
                f"The configuration file states '{d.text}'.", impact=trace_impact, fix="Set 'TraceEnable off'.",
                cwe=("CWE-16",), refs=(_CORE + "#traceenable",),
            )
    if not trace and tree.kind == "main":
        rep.add(
            "SRV-APACHE-TRACE-ENABLED", "HTTP TRACE method is not disabled", Severity.LOW, tree.root,
            "The configuration file states no TraceEnable; directive not set; default is on."
            + _partial(tree), impact=trace_impact, fix="Set 'TraceEnable off'.", status=POTENTIAL,
            cwe=("CWE-16",), refs=(_CORE + "#traceenable",), missing=True,
        )


def _partial(tree: ApacheTree) -> str:
    return " Some Include files could not be read, so it may be set elsewhere." if tree.unresolved else ""


def _modules(tree: ApacheTree, rep: Report, modules: dict[str, int]) -> None:
    loaded = sorted(m for m in modules if m in RISKY_MODULES)
    if not loaded:
        return
    first = next((d for d in tree.find("LoadModule")), None)
    node: ApacheNode = first if first is not None else tree.root
    rep.add(
        "SRV-APACHE-DANGEROUS-MODULES", f"Modules that widen the attack surface are loaded: {', '.join(loaded)}",
        Severity.INFO, node,
        "The configuration file states LoadModule lines for: "
        + ", ".join(f"mod_{m} ({RISKY_MODULES[m]})" for m in loaded)
        + ". Loading alone exposes nothing; each needs an enabling directive, which is reported separately.",
        impact="Unused modules add code paths and features that can be enabled by mistake.",
        fix="Remove LoadModule lines of modules the site does not use.", refs=(DOCS,), data={"modules": loaded},
    )


def _misc(tree: ApacheTree, rep: Report) -> None:
    for d in tree.find("UserDir"):
        if d.args[:1] and d.args[0].lower() != "disabled":
            rep.add(
                "SRV-APACHE-USERDIR-ENABLED", "Per-user web directories are enabled (UserDir)", Severity.LOW, d,
                f"The configuration file states '{d.text}'.",
                impact="/~user/ URLs confirm account names and publish whatever users place in that directory.",
                fix="Set 'UserDir disabled' or unload mod_userdir.", cwe=("CWE-200",),
                refs=(DOCS + "mod_userdir.html",),
            )
    for d in tree.find("User"):
        if d.args[:1] and d.args[0].lower() in ("root", "#0"):
            rep.add(
                "SRV-APACHE-RUN-AS-ROOT", "Apache child processes are configured to run as root", Severity.MEDIUM, d,
                f"The configuration file states '{d.text}'.",
                impact="Any flaw in request handling would run with full system privileges.",
                fix="Run as a dedicated unprivileged account (www-data, apache).", cwe=("CWE-250",),
                refs=(DOCS + "mod_unixd.html#user",),
            )
    for d in tree.find("FileETag"):
        words = {a.lstrip("+").lower() for a in d.args if not a.startswith("-")}
        if words & {"inode", "all"}:
            rep.add(
                "SRV-APACHE-FILE-ETAG-INODE", "ETag includes the file inode number", Severity.INFO, d,
                f"The configuration file states '{d.text}'.",
                impact="Inode numbers leak minor filesystem details and break caching across servers.",
                fix="Use 'FileETag MTime Size'.", cwe=("CWE-200",), refs=(_CORE + "#fileetag",),
            )
    for d in tree.find("LimitRequestBody"):
        if d.args[:1] == ["0"]:
            rep.add(
                "SRV-APACHE-LIMITREQUESTBODY-UNLIMITED", "Request body size is unlimited (LimitRequestBody 0)",
                Severity.INFO, d, f"The configuration file states '{d.text}'.",
                impact="Very large request bodies can exhaust disk space or backend memory.",
                fix="Set a limit that fits the application.", cwe=("CWE-770",), refs=(_CORE + "#limitrequestbody",),
            )
    for name in ("php_flag", "php_admin_flag", "php_value", "php_admin_value"):
        for d in tree.find(name):
            setting = d.args[0].lower() if d.args else ""
            value = d.args[1].lower() if len(d.args) > 1 else ""
            for key, bad, rule, title, severity, impact in _PHP_RULES:
                if setting == key and value in bad:
                    rep.add(rule, title, severity, d, f"The configuration file states '{d.text}'.", impact=impact,
                            fix=f"Remove the override or set a safe value for {key}.", cwe=("CWE-16",),
                            refs=("https://www.php.net/manual/en/ini.core.php",))


def analyze_apache(tree: ApacheTree, rel: str, modules: dict[str, int] | None = None) -> list[Finding]:
    """All Apache findings for one parsed tree. ``modules``: loaded module names (default: the tree's)."""
    rep = Report(rel)
    _disclosure(tree, rep)
    check_options(tree, rep)
    check_access(tree, rep)
    check_handlers(tree, rep)
    check_access_file(tree, rep)
    check_ssl(tree, rep)
    check_headers(tree, rep)
    check_redirect(tree, rep)
    _modules(tree, rep, tree.modules if modules is None else modules)
    _misc(tree, rep)
    return rep.findings
