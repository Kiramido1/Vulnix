"""Apache rules about Options, overrides and access control of directories, handlers and proxies.

``Options`` is evaluated with Apache's merge semantics: a directive whose words all carry '+' or '-' is
merged into the options of the enclosing scope, otherwise it replaces them. '-Indexes' never fires.

Limits: merging across separate ``<Directory>`` sections by path prefix is not modelled, and .htaccess
files are evaluated on their own (the AllowOverride that would enable them is not correlated).
"""

from __future__ import annotations

import re

from vulnix.models import Severity
from vulnix.scanners.server_config.apache_parser import ApacheNode, ApacheTree
from vulnix.scanners.server_config.apache_util import DOCS, access, conditional_note, is_on
from vulnix.scanners.server_config.common import CONFIRMED, POTENTIAL, Report

_CORE = DOCS + "core.html"
_ALL = {"indexes", "includes", "followsymlinks", "symlinksifownermatch", "execcgi"}
_DEFAULT_OPTIONS = {"followsymlinks"}


def _expand(word: str) -> set[str]:
    low = word.lower()
    if low == "all":
        return set(_ALL)
    return set() if low == "none" else {low}


def apply_options(current: set[str], args: list[str]) -> set[str]:
    """Options in force after one ``Options`` directive, given the options of the enclosing scope."""
    if args and all(a[:1] in ("+", "-") for a in args):
        out = set(current)
        for a in args:
            out = out | _expand(a[1:]) if a[0] == "+" else out - _expand(a[1:])
        return out
    out = set()
    for a in args:
        if not a.startswith("-"):
            out |= _expand(a.lstrip("+"))
    return out


def effective_options(directive: ApacheNode) -> set[str]:
    """Options in force right after ``directive``, merging root -> vhost -> section scopes in order."""
    chain = [directive.scope]
    while chain[-1].parent is not None:
        chain.append(chain[-1].scope)
    current = set(_DEFAULT_OPTIONS)
    for scope in reversed(chain):
        for opt in scope.directives("Options"):
            current = apply_options(current, opt.args)
            if opt is directive:
                return current
    return current


def _added(args: list[str]) -> set[str]:
    return {a.lstrip("+").lower() for a in args if not a.startswith("-")}


def check_options(tree: ApacheTree, rep: Report) -> None:
    for d in tree.find("Options"):
        added = _added(d.args)
        scope = d.scope
        where = scope.text if scope.parent is not None else "server level"
        effective = sorted(effective_options(d))
        note = conditional_note(d)
        data = {"effective_options": effective, "scope": where}
        if added & {"indexes", "all"} and "indexes" in effective:
            rep.add(
                "SRV-APACHE-INDEXES", "Directory listing is enabled (Options Indexes)", Severity.MEDIUM, d,
                f"The configuration file states 'Options {' '.join(d.args)}' at {where}, which leaves Indexes "
                f"enabled.{note} A listing is produced when mod_autoindex is loaded and no index file exists.",
                impact="Visitors can browse directory contents and find files that were never meant to be linked.",
                fix="Use 'Options -Indexes' (or drop Indexes from the list).", cwe=("CWE-548",),
                refs=(_CORE + "#options",), data=data,
            )
        if (scope.lname == "directory" and added & {"followsymlinks", "all"}
                and "symlinksifownermatch" not in effective and "followsymlinks" in effective):
            rep.add(
                "SRV-APACHE-FOLLOWSYMLINKS", "FollowSymLinks without SymLinksIfOwnerMatch", Severity.INFO, d,
                f"The configuration file states 'Options {' '.join(d.args)}' at {where}.{note}",
                impact="A symbolic link inside the directory can expose files outside it when users can create "
                       "links there.",
                fix="Prefer 'Options SymLinksIfOwnerMatch' where untrusted users can write.", cwe=("CWE-59",),
                refs=(_CORE + "#options",), data=data,
            )
        cgi_dir = any("cgi-bin" in a for a in scope.args)
        if "execcgi" in added and not cgi_dir:
            rep.add(
                "SRV-APACHE-EXECCGI", "CGI execution enabled outside a cgi-bin directory (Options ExecCGI)",
                Severity.LOW, d, f"The configuration file states 'Options {' '.join(d.args)}' at {where}.{note}",
                impact="Any file with a CGI handler in this location is executed, including uploaded ones.",
                fix="Remove ExecCGI or confine scripts to a dedicated ScriptAlias directory.", cwe=("CWE-732",),
                refs=(_CORE + "#options",), data=data,
            )
        if "includes" in added:
            rep.add(
                "SRV-APACHE-INCLUDES", "Server-side includes with exec enabled (Options Includes)", Severity.LOW, d,
                f"The configuration file states 'Options {' '.join(d.args)}' at {where}.{note}",
                impact="SSI pages may run commands through '#exec' when mod_include is active.",
                fix="Use IncludesNOEXEC or remove Includes.", cwe=("CWE-97",), refs=(_CORE + "#options",), data=data,
            )


def _is_root_dir(section: ApacheNode) -> bool:
    return section.lname == "directory" and section.args[:1] == ["/"]


def _is_legacy(d: ApacheNode) -> bool:
    if d.is_section:
        return False
    if d.lname in ("order", "satisfy"):
        return True
    return d.lname in ("allow", "deny") and bool(d.args) and d.args[0].lower() == "from"


def check_access(tree: ApacheTree, rep: Report) -> None:
    for d in tree.find("AllowOverride"):
        if d.args[:1] and d.args[0].lower() == "all":
            root_dir = _is_root_dir(d.scope)
            rep.add(
                "SRV-APACHE-ALLOWOVERRIDE-ALL", "AllowOverride All lets .htaccess files change any setting",
                Severity.LOW if root_dir else Severity.INFO, d,
                f"The configuration file states 'AllowOverride All' in {d.scope.text}.",
                impact="Anyone who can write a .htaccess file there can change access control, handlers and "
                       "options.",
                fix="Use 'AllowOverride None' and move the needed directives into the server configuration.",
                refs=(_CORE + "#allowoverride",),
            )
    for section in tree.find_sections("Directory"):
        if not _is_root_dir(section):
            continue
        for d in section.items():
            args = [a.lower() for a in d.args]
            if (d.lname == "require" and args == ["all", "granted"]) or (d.lname == "allow" and args == ["from", "all"]):
                rep.add(
                    "SRV-APACHE-ROOT-ACCESS-GRANTED", "Access to the whole filesystem is granted (<Directory />)",
                    Severity.HIGH, d,
                    f"The configuration file states '{d.text}' inside <Directory />, so every path is "
                    "accessible unless a more specific section denies it.",
                    impact="Any file the server process can read is servable once a path maps to it (aliases, "
                           "symlinks, misrouted requests).",
                    fix="Use 'Require all denied' in <Directory /> and grant access only to document roots.",
                    cwe=("CWE-284",), refs=(_CORE + "#directory", DOCS + "mod_authz_core.html#require"),
                )
    for scope in [tree.root, *tree.find_sections("Directory", "Location", "Files", "FilesMatch", "VirtualHost",
                                                   "DirectoryMatch", "LocationMatch", "Proxy")]:
        legacy = [d for d in scope.items() if _is_legacy(d)]
        if legacy and scope.directives("Require"):
            rep.add(
                "SRV-APACHE-LEGACY-ACCESS-CONTROL", "Apache 2.2 Order/Allow/Deny mixed with Require",
                Severity.INFO, legacy[0],
                f"The configuration file states both legacy access directives ('{legacy[0].text}') and Require "
                "in the same section.",
                impact="mod_access_compat and mod_authz_core are evaluated together and the result is easy to "
                       "get wrong.",
                fix="Use only Require (mod_authz_core).", refs=("https://httpd.apache.org/docs/2.4/upgrading.html",),
            )


def check_handlers(tree: ApacheTree, rep: Report) -> None:
    for section in tree.find_sections("Location", "LocationMatch"):
        handlers = {a.lower() for d in section.directives("SetHandler") for a in d.args}
        hit = handlers & {"server-status", "server-info"}
        if not hit:
            continue
        restricted, granted = access(section)
        if restricted:
            continue
        rep.add(
            "SRV-APACHE-STATUS-OPEN", f"{min(hit)} handler is exposed without access restriction",
            Severity.MEDIUM, section,
            f"The configuration file states {section.text} with SetHandler {min(hit)} and "
            + ("'Require all granted'." if granted else "no Require restriction inside the section."),
            impact="Server internals (requests in progress, client addresses, loaded modules and configuration) "
                   "are readable by any client that can reach the path.",
            fix="Add 'Require local' or 'Require ip <admin network>' to the section.", cwe=("CWE-200",),
            status=CONFIRMED if granted else POTENTIAL, refs=(DOCS + "mod_status.html", DOCS + "mod_info.html"),
        )
    for d in tree.find("ProxyRequests"):
        if not is_on(d):
            continue
        controlled = any(access(p)[0] for p in tree.find_sections("Proxy", "ProxyMatch"))
        if not controlled:
            rep.add(
                "SRV-APACHE-PROXY-OPEN", "Forward proxy enabled without access control (ProxyRequests On)",
                Severity.HIGH, d,
                "The configuration file states 'ProxyRequests On' and no <Proxy> section restricts who may "
                "use the proxy.",
                impact="The server can be used as an open proxy to reach internal hosts or to relay abuse.",
                fix="Set 'ProxyRequests Off' (reverse proxies do not need it) or restrict <Proxy *> with Require.",
                cwe=("CWE-441",), refs=(DOCS + "mod_proxy.html#access",),
            )


def check_access_file(tree: ApacheTree, rep: Report) -> None:
    for d in tree.find("AccessFileName"):
        custom = [a for a in d.args if not a.lower().startswith(".ht")]
        if not custom:
            continue
        unprotected = []
        for name in custom:
            covered = False
            for section in tree.find_sections("Files", "FilesMatch"):
                pattern = section.args[-1] if section.args else ""
                try:
                    regex = section.lname == "filesmatch" or section.args[:1] == ["~"]
                    match = bool(re.search(pattern, name)) if regex else pattern == name
                except re.error:
                    match = False
                if match and access(section)[0]:
                    covered = True
            if not covered:
                unprotected.append(name)
        if unprotected:
            rep.add(
                "SRV-APACHE-HTACCESS-EXPOSED-FILES", "Renamed per-directory config files are not protected",
                Severity.LOW, d,
                f"The configuration file states 'AccessFileName {' '.join(d.args)}' and no <Files>/<FilesMatch> "
                f"section denies access to: {', '.join(unprotected)}. The stock '^\\.ht' rule does not cover them.",
                impact="Per-directory configuration files (which may hold access rules or credentials paths) can "
                       "be downloaded.",
                fix="Add a <FilesMatch> section with 'Require all denied' that matches the new file name.",
                cwe=("CWE-538",), refs=(_CORE + "#accessfilename",), data={"unprotected": unprotected},
            )
