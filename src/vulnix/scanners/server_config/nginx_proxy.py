"""NGINX rules about request routing: alias traversal, proxy_pass targets, $uri injection, PHP handlers.

Limits: variables assigned through ``map`` or by modules are not traced; only built-in request
variables, regex captures and ``set`` chains are considered request-controlled.
"""

from __future__ import annotations

import re

from vulnix.models import Confidence, Severity
from vulnix.scanners.server_config.common import CONFIRMED, POTENTIAL, Report
from vulnix.scanners.server_config.nginx_parser import Directive, NginxTree, effective, effective_value
from vulnix.scanners.server_config.nginx_util import (
    DOCS,
    NORMALIZED_URI,
    TAINTED_VAR,
    has_unresolved_include,
    is_regex,
    location_path,
    locations,
    tainted_user_vars,
    variables,
)

_PROXY_DOC = DOCS + "ngx_http_proxy_module.html"
_HOST_VARS = {"host", "http_host"}
_URI_VARS = {"uri", "request_uri", "document_uri"}
_NAMED_CAPTURE = re.compile(r"\(\?P?<(\w+)>")
_LEADING_VAR = re.compile(r"\$\{?(\w+)\}?")
_FORWARD_HEADERS = ("Host", "X-Forwarded-For", "X-Forwarded-Proto")


def check_alias(tree: NginxTree, rep: Report) -> None:
    for loc in locations(tree.root):
        modifier, path = location_path(loc)
        alias = loc.first("alias")
        if modifier in ("~", "~*", "=") or path.startswith("@") or alias is None or not alias.args:
            continue
        if not path.endswith("/") and alias.args[0].endswith("/"):
            rep.add(
                "SRV-NGINX-ALIAS-TRAVERSAL", "Off-by-slash alias allows path traversal out of the aliased directory",
                Severity.HIGH, alias,
                f"The configuration file states 'location {path}' (no trailing slash) with 'alias {alias.args[0]}' "
                f"(trailing slash). A request for '{path}../' maps to the parent of the aliased directory.",
                impact="Files one directory above the alias target (source code, configuration, backups) can be "
                       "requested through this location.",
                fix=f"Use matching slashes: 'location {path}/' with 'alias {alias.args[0]}'.",
                cwe=("CWE-22",), refs=(DOCS + "ngx_http_core_module.html#alias",),
                data={"location": path, "alias": alias.args[0]},
            )


def _host_part(target: str) -> str:
    rest = target.split("://", 1)[1] if "://" in target else target
    return rest.split("/", 1)[0]


def _captures(block: Directive) -> set[str]:
    names: set[str] = set()
    for node in (block, *block.ancestors()):
        if node.name in ("location", "server_name", "if"):
            names.update(n for a in node.args for n in _NAMED_CAPTURE.findall(a))
    return names


def check_proxy_target(tree: NginxTree, rep: Report) -> None:
    tainted_sets = tainted_user_vars(tree)
    for d in tree.find("proxy_pass"):
        if not d.args or d.parent is None:
            continue
        host = _host_part(d.args[0])
        names = variables(host)
        if not names:
            continue
        lead = _LEADING_VAR.match(host.split("@")[-1])
        leading = [lead.group(1)] if lead else []
        controlled = [
            n for n in names
            if (TAINTED_VAR.fullmatch("$" + n) and n not in _HOST_VARS and n not in _URI_VARS)
            or n in tainted_sets or n in _captures(d.parent)
        ]
        controlled += [n for n in leading if n in _URI_VARS and n not in controlled]
        resolver = bool(effective(d.parent, "resolver"))
        if controlled:
            rep.add(
                "SRV-NGINX-SSRF-PROXY", "proxy_pass host is built from request-controlled variables",
                Severity.HIGH, d,
                f"The configuration file states 'proxy_pass {d.args[0]}', whose host part contains "
                f"{', '.join('$' + n for n in controlled)}; the client chooses these values."
                + (" A resolver is configured, so arbitrary host names can be resolved at request time."
                   if resolver else ""),
                impact="A client may be able to make the server send requests to hosts of its choosing, "
                       "including internal services (server-side request forgery).",
                fix="Proxy only to fixed upstreams; if the target must vary, select it with a 'map' that has an "
                    "explicit allow-list and a safe default.",
                cwe=("CWE-918",), refs=(_PROXY_DOC + "#proxy_pass",),
                data={"variables": controlled, "resolver": resolver},
            )
        elif any(n in _HOST_VARS for n in names):
            rep.add(
                "SRV-NGINX-PROXY-PASS-HOST-INJECTION", "proxy_pass upstream host is taken from the Host header",
                Severity.MEDIUM, d,
                f"The configuration file states 'proxy_pass {d.args[0]}': the upstream host comes from the "
                "request's Host header.",
                impact="A client that sends a crafted Host header may steer the proxied request to another host.",
                fix="Use a fixed upstream name and pass the original host with 'proxy_set_header Host $host;'.",
                status=POTENTIAL, cwe=("CWE-918",), refs=(_PROXY_DOC + "#proxy_pass",),
                data={"resolver": resolver},
            )


def _uri_args(d: Directive) -> list[str]:
    if d.name == "return":
        return d.args
    if d.name == "rewrite":
        return d.args[1:2]
    if d.name in ("add_header", "proxy_set_header"):
        return d.args[1:2]
    return []


def check_crlf(tree: NginxTree, rep: Report) -> None:
    for d in tree.root.walk():
        hit = next((a for a in _uri_args(d) if NORMALIZED_URI.search(a)), None)
        if hit is None:
            continue
        rep.add(
            "SRV-NGINX-CRLF-URI", f"{d.name} uses the decoded $uri variable (CRLF injection risk)",
            Severity.MEDIUM, d,
            f"The configuration file states a {d.name} directive built from $uri / $document_uri. These "
            "variables hold the normalized, percent-decoded path, so an encoded CR LF (%0d%0a) in the request "
            "becomes a real line break in the generated header or request line.",
            impact="A crafted link can inject response headers or split the proxied request.",
            fix="Use $request_uri (raw, still encoded) instead of $uri in redirects and header values.",
            cwe=("CWE-93", "CWE-113"), refs=(DOCS + "ngx_http_core_module.html#var_uri",), data={"value": hit},
        )


def check_php(tree: NginxTree, rep: Report) -> None:
    for loc in locations(tree.root):
        _, path = location_path(loc)
        fastcgi = loc.first("fastcgi_pass")
        if not is_regex(loc) or "php" not in path.lower() or fastcgi is None:
            continue
        guarded = (
            loc.find("try_files") or loc.find("fastcgi_split_path_info")
            or any("-f" in i.args or "!-f" in i.args or "!-e" in i.args for i in loc.find("if"))
        )
        if guarded or has_unresolved_include(loc, ignore=("fastcgi_params", "fastcgi.conf")):
            continue
        anchored = path.endswith("$")
        rep.add(
            "SRV-NGINX-PHP-PATHINFO", "PHP location passes any matching URI to FastCGI without an existence check",
            Severity.LOW if anchored else Severity.MEDIUM, fastcgi,
            f"The configuration file states 'location {' '.join(loc.args)}' with fastcgi_pass and neither "
            "'try_files $uri =404' nor fastcgi_split_path_info. With PHP's cgi.fix_pathinfo enabled, a request "
            "such as /upload/image.jpg/x.php can make PHP execute the non-PHP file.",
            impact="If users can upload files, an uploaded file may be executed as PHP on setups with "
                   "cgi.fix_pathinfo=1.",
            fix="Add 'try_files $uri =404;' (or fastcgi_split_path_info with a file check) to the PHP location "
                "and set cgi.fix_pathinfo=0.",
            status=POTENTIAL, confidence=Confidence.MEDIUM, cwe=("CWE-434",),
            refs=(DOCS + "ngx_http_fastcgi_module.html#fastcgi_split_path_info",),
        )


def check_proxy_hygiene(tree: NginxTree, rep: Report) -> None:
    for d in tree.find("proxy_pass"):
        if not d.args or d.parent is None:
            continue
        verify = effective_value(d.parent, "proxy_ssl_verify")
        if d.args[0].lower().startswith("https://") and verify != "on":
            stated = ("together with 'proxy_ssl_verify off'" if verify is not None
                      else "and no proxy_ssl_verify (directive not set; default is off)")
            rep.add(
                "SRV-NGINX-PROXY-NO-TLS-VERIFY", "Upstream TLS certificate is not verified", Severity.LOW, d,
                f"The configuration file states 'proxy_pass {d.args[0]}' {stated}.",
                impact="The connection to the upstream is encrypted but not authenticated, so it can be "
                       "intercepted inside the network.",
                fix="Set 'proxy_ssl_verify on;' with proxy_ssl_trusted_certificate and proxy_ssl_name.",
                status=CONFIRMED if verify is not None else POTENTIAL,
                cwe=("CWE-295",), refs=(_PROXY_DOC + "#proxy_ssl_verify",), missing=verify is None,
            )
        if has_unresolved_include(d.parent):
            continue  # an include that could not be read may set the headers
        present = {h.args[0].lower() for h in effective(d.parent, "proxy_set_header") if h.args}
        missing = [h for h in _FORWARD_HEADERS if h.lower() not in present]
        if missing:
            rep.add(
                "SRV-NGINX-PROXY-MISSING-HEADERS", "proxy_pass without forwarding headers", Severity.INFO, d,
                f"The configuration file states 'proxy_pass {d.args[0]}' with no proxy_set_header in force for: "
                f"{', '.join(missing)}.",
                impact="The upstream cannot see the original host, client address or scheme, which weakens "
                       "logging, rate limiting and secure-cookie or redirect decisions.",
                fix="Set 'proxy_set_header Host $host;', 'X-Forwarded-For $proxy_add_x_forwarded_for;' and "
                    "'X-Forwarded-Proto $scheme;'.",
                refs=(_PROXY_DOC + "#proxy_set_header",), data={"missing": missing},
            )
