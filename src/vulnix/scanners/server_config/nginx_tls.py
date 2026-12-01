"""NGINX rules about TLS settings, response security headers and HTTP-to-HTTPS redirection.

Implements the real ``add_header`` inheritance rule: a level that defines any ``add_header`` inherits
none from the level above (unless ``add_header_inherit merge`` is in force, nginx 1.29.3+).

Limits: headers set by a proxied application are invisible here, so header findings on proxying
servers are POTENTIAL; protocol defaults depend on the nginx/OpenSSL version, which a file does not state.
"""

from __future__ import annotations

from vulnix.models import Confidence, Severity
from vulnix.scanners.server_config.common import (
    CONFIRMED,
    OWASP_HEADERS,
    POTENTIAL,
    SECURITY_HEADERS,
    Report,
    missing_frame_csp_xcto,
)
from vulnix.scanners.server_config.nginx_parser import Directive, NginxTree, effective, effective_value
from vulnix.scanners.server_config.nginx_util import (
    DOCS,
    is_ssl,
    listen_port,
    plain_http_ports,
    server_names,
    servers,
)
from vulnix.scanners.server_config.tlsconf import SEVERE, weak_cipher_classes

_SSL_DOC = DOCS + "ngx_http_ssl_module.html"
_HEADERS_DOC = DOCS + "ngx_http_headers_module.html#add_header"
_WEAK_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
_UPSTREAM = ("proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass")


def _header_names(directives: list[Directive]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for d in directives:
        if d.args:
            out.setdefault(d.args[0].lower(), []).append(d.args[1] if len(d.args) > 1 else "")
    return out


def _proxies(block: Directive) -> bool:
    return any(d.name in _UPSTREAM for d in block.walk())


def check_tls(tree: NginxTree, rep: Report) -> None:
    for d in tree.find("ssl_protocols"):
        weak = [p for p in _WEAK_PROTOCOLS if p in d.args]
        if weak:
            rep.add(
                "SRV-NGINX-WEAK-TLS-PROTOCOLS", f"NGINX enables obsolete TLS protocols: {', '.join(weak)}",
                Severity.HIGH if {"SSLv2", "SSLv3"} & set(weak) else Severity.MEDIUM, d,
                f"The configuration file states 'ssl_protocols {' '.join(d.args)}', which enables {', '.join(weak)}.",
                impact="Obsolete protocol versions have known cryptographic weaknesses (POODLE, BEAST) and "
                       "are deprecated by RFC 8996.",
                fix="Set 'ssl_protocols TLSv1.2 TLSv1.3;'.", cwe=("CWE-326", "CWE-327"),
                refs=(_SSL_DOC + "#ssl_protocols", "https://www.rfc-editor.org/rfc/rfc8996"),
                data={"protocols": list(d.args), "weak": weak},
            )
    for d in tree.find("ssl_ciphers"):
        weak = weak_cipher_classes(d.args[0]) if d.args else []
        if weak:
            rep.add(
                "SRV-NGINX-WEAK-CIPHERS", f"NGINX cipher string allows weak cipher classes: {', '.join(weak)}",
                Severity.MEDIUM if SEVERE & set(weak) else Severity.LOW, d,
                "The configuration file states an ssl_ciphers string that enables and does not remove these "
                f"cipher classes: {', '.join(weak)}. Which exact suites result depends on the OpenSSL build.",
                impact="Weak or unauthenticated cipher suites can let an attacker in the network path decrypt "
                       "or tamper with traffic.",
                fix="Use a modern cipher string (for example the Mozilla 'intermediate' profile) and exclude "
                    "weak classes with '!aNULL:!eNULL:!EXPORT:!DES:!3DES:!RC4:!MD5'.",
                cwe=("CWE-327",), refs=(_SSL_DOC + "#ssl_ciphers", "https://ssl-config.mozilla.org/"),
                data={"weak_classes": weak},
            )
    for server in servers(tree):
        if is_ssl(server) and not effective(server, "ssl_protocols"):
            rep.add(
                "SRV-NGINX-TLS-PROTOCOLS-DEFAULT", "TLS server relies on the built-in ssl_protocols default",
                Severity.INFO, server,
                "The configuration file states a TLS server without any ssl_protocols directive; directive not "
                "set, so the nginx default applies. The default depends on the nginx version (older releases "
                "include TLSv1 and TLSv1.1).",
                impact="On an old nginx version the default enables deprecated protocol versions.",
                fix="State the protocols explicitly: 'ssl_protocols TLSv1.2 TLSv1.3;'.", status=POTENTIAL,
                confidence=Confidence.MEDIUM, refs=(_SSL_DOC + "#ssl_protocols",), missing=True,
            )


def check_headers(tree: NginxTree, rep: Report) -> None:
    all_servers = servers(tree)
    for server in all_servers:
        if not is_ssl(server):
            continue
        names = _header_names(effective(server, "add_header"))
        if "strict-transport-security" not in names:
            proxied = _proxies(server)
            rep.add(
                "SRV-NGINX-NO-HSTS", "TLS server does not send Strict-Transport-Security", Severity.LOW, server,
                "The configuration file states a TLS server with no 'add_header Strict-Transport-Security' in "
                "force at server level (add_header is not inherited once a level defines its own add_header)."
                + (" The server proxies to an application that may set the header itself." if proxied else ""),
                impact="Without HSTS a browser can be downgraded to plain HTTP by an attacker in the network path.",
                fix="Add 'add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;' "
                    "in the TLS server block.",
                status=POTENTIAL if proxied else CONFIRMED, cwe=("CWE-319",),
                refs=(_HEADERS_DOC, "https://www.rfc-editor.org/rfc/rfc6797"), missing=True,
            )
    for block in tree.root.walk():
        own = block.find("add_header") if block.block is not None else []
        if not own or block.parent is None:
            continue
        if effective_value(block, "add_header_inherit") == "merge":
            continue
        inherited = _header_names(effective(block.parent, "add_header"))
        mine = _header_names(own)
        dropped = [h for h in SECURITY_HEADERS if h in inherited and h not in mine]
        if dropped:
            rep.add(
                "SRV-NGINX-HEADERS-NOT-INHERITED",
                f"add_header in '{block.name}' block silently drops inherited security headers", Severity.MEDIUM,
                own[0],
                f"The configuration file states add_header inside this '{block.name}' block. NGINX inherits "
                "add_header directives from the outer level only when the current level defines none, so these "
                f"headers defined above are not sent for this block: {', '.join(dropped)}.",
                impact="Responses served from this block lack security headers the administrator believes are "
                       "applied everywhere.",
                fix="Repeat the security headers in this block (for example through a shared include), or use "
                    "'add_header_inherit merge;' on nginx 1.29.3 or later.",
                cwe=("CWE-693",), refs=(_HEADERS_DOC,), data={"dropped": dropped, "block": block.text},
            )
    # A server that only answers with `return` (a catch-all that drops or redirects requests) sends no
    # document a browser would render, so content headers do not apply to it.
    content_servers = [s for s in all_servers if not (s.find("return") and not s.find("location"))]
    if content_servers:
        values = _header_names(tree.find("add_header"))
        missing = missing_frame_csp_xcto(values)
        if missing:
            rep.add(
                "SRV-NGINX-MISSING-SECURITY-HEADERS", "NGINX configuration sets no baseline security headers",
                Severity.LOW if len(missing) == 3 else Severity.INFO, content_servers[0],
                f"The configuration file states no add_header for: {', '.join(missing)}. "
                "An application behind the server may still send them.",
                impact="Missing headers leave MIME sniffing, clickjacking or script injection defences to the "
                       "application alone.",
                fix="Add the headers with 'add_header ... always;' at server level and repeat them in every "
                    "block that defines its own add_header.",
                status=POTENTIAL, confidence=Confidence.MEDIUM, cwe=("CWE-693",), refs=(_HEADERS_DOC, OWASP_HEADERS),
                data={"missing": missing}, missing=True,
            )


def _redirects_to_https(server: Directive) -> bool:
    for d in server.walk():
        if d.name in ("return", "rewrite") and any(a.startswith("https://") for a in d.args):
            return True
    return False


def check_redirect(tree: NginxTree, rep: Report) -> None:
    all_servers = servers(tree)
    tls_names: set[str] = set()
    for server in all_servers:
        if is_ssl(server):
            tls_names |= server_names(server)
    for server in all_servers:
        plain = [d for d in plain_http_ports(server) if listen_port(d) == 80]
        shared = sorted(server_names(server) & tls_names)
        if not plain or not shared or _redirects_to_https(server):
            continue
        rep.add(
            "SRV-NGINX-HTTP-NO-REDIRECT", "Port 80 server serves content instead of redirecting to HTTPS",
            Severity.LOW, plain[0],
            f"The configuration file states a plain-HTTP listener on port 80 for {', '.join(shared)}, a name that "
            "also has a TLS server, and no 'return 301 https://...' in that server.",
            impact="Users who arrive over HTTP stay on an unencrypted connection.",
            fix="Make the port 80 server only redirect: 'return 301 https://$host$request_uri;'.",
            cwe=("CWE-319",), refs=(DOCS + "ngx_http_rewrite_module.html#return",), data={"names": shared},
        )
