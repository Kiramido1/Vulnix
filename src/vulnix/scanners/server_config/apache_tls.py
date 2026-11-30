"""Apache rules about mod_ssl settings, response security headers and HTTP-to-HTTPS redirection.

``SSLProtocol`` is evaluated as the +/- list it is: 'all' expands to every protocol the OpenSSL build
offers and each '-X' removes one.

Limits: what 'all' contains (SSLv3 in particular) depends on the OpenSSL build, which a configuration
file does not state; headers set by the application are not visible.
"""

from __future__ import annotations

from vulnix.models import Confidence, Severity
from vulnix.scanners.server_config.apache_parser import ApacheNode, ApacheTree
from vulnix.scanners.server_config.apache_util import (
    DOCS,
    conditional_note,
    in_scope,
    is_on,
    vhost_names,
    vhost_ports,
    vhost_ssl,
    vhosts,
)
from vulnix.scanners.server_config.common import OWASP_HEADERS, POTENTIAL, Report, missing_frame_csp_xcto
from vulnix.scanners.server_config.tlsconf import SEVERE, weak_cipher_classes

_SSL = DOCS + "mod_ssl.html"
_ALL_PROTOCOLS = ("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
_WEAK = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
_CANON = {p.lower(): p for p in ("SSLv2", *_ALL_PROTOCOLS)}


def enabled_protocols(args: list[str]) -> tuple[list[str], list[str]]:
    """(enabled protocols, protocols named explicitly) for an SSLProtocol argument list."""
    enabled: set[str] = set()
    explicit: set[str] = set()
    for raw in args:
        sign = raw[0] if raw[:1] in ("+", "-") else "+"
        word = raw.lstrip("+-").lower()
        names = set(_ALL_PROTOCOLS) if word == "all" else {_CANON[word]} if word in _CANON else set()
        if sign == "-":
            enabled -= names
        else:
            enabled |= names
            if word != "all":
                explicit |= names
    order = ("SSLv2", *_ALL_PROTOCOLS)
    return [p for p in order if p in enabled], [p for p in order if p in explicit & enabled]


def check_ssl(tree: ApacheTree, rep: Report) -> None:
    for d in tree.find("SSLProtocol"):
        enabled, explicit = enabled_protocols(d.args)
        weak = [p for p in _WEAK if p in enabled]
        if not weak:
            continue
        rep.add(
            "SRV-APACHE-WEAK-TLS-PROTOCOLS", f"Apache enables obsolete TLS protocols: {', '.join(weak)}",
            Severity.HIGH if {"SSLv2", "SSLv3"} & set(explicit) else Severity.MEDIUM, d,
            f"The configuration file states 'SSLProtocol {' '.join(d.args)}', which evaluates to "
            f"{', '.join(enabled)}.{conditional_note(d)} Protocols that come from 'all' are enabled only if the "
            "OpenSSL build still offers them.",
            impact="Obsolete protocol versions have known cryptographic weaknesses and are deprecated by RFC 8996.",
            fix="Set 'SSLProtocol -all +TLSv1.2 +TLSv1.3'.", cwe=("CWE-326", "CWE-327"),
            refs=(_SSL + "#sslprotocol", "https://www.rfc-editor.org/rfc/rfc8996"),
            data={"enabled": enabled, "weak": weak},
        )
    for d in tree.find("SSLCipherSuite"):
        spec = d.args[-1] if d.args else ""
        if len(d.args) == 2 and d.args[0].lower() == "tlsv1.3":
            continue  # TLS 1.3 suite list: no weak classes exist there
        weak = weak_cipher_classes(spec)
        if weak:
            rep.add(
                "SRV-APACHE-WEAK-CIPHERS", f"Apache cipher string allows weak cipher classes: {', '.join(weak)}",
                Severity.MEDIUM if SEVERE & set(weak) else Severity.LOW, d,
                "The configuration file states an SSLCipherSuite string that enables and does not remove these "
                f"cipher classes: {', '.join(weak)}.{conditional_note(d)}",
                impact="Weak or unauthenticated cipher suites can let an attacker in the network path decrypt "
                       "or tamper with traffic.",
                fix="Use a modern cipher string (for example the Mozilla 'intermediate' profile).",
                cwe=("CWE-327",), refs=(_SSL + "#sslciphersuite", "https://ssl-config.mozilla.org/"),
                data={"weak_classes": weak},
            )
    for name, rule, title, why in (
        ("SSLCompression", "SRV-APACHE-SSL-COMPRESSION", "TLS compression is enabled (CRIME)",
         ("TLS-level compression lets an attacker who can inject requests recover secrets such as session "
         "cookies (CRIME).")),
        ("SSLInsecureRenegotiation", "SRV-APACHE-SSL-INSECURE-RENEG", "Insecure TLS renegotiation is allowed",
         ("Legacy renegotiation allows a man-in-the-middle to prefix data to a victim's TLS session "
         "(CVE-2009-3555).")),
    ):
        for d in tree.find(name):
            if is_on(d):
                rep.add(rule, title, Severity.MEDIUM, d, f"The configuration file states '{d.text}'.", impact=why,
                        fix=f"Set '{name} off' (the default).", cwe=("CWE-310",), refs=(_SSL + f"#{name.lower()}",))
    for d in tree.find("SSLProxyVerify"):
        if d.args[:1] and d.args[0].lower() == "none":
            _proxy_verify(rep, d, Severity.LOW)
    for name in ("SSLProxyCheckPeerName", "SSLProxyCheckPeerCN", "SSLProxyCheckPeerExpire"):
        for d in tree.find(name):
            if d.args[:1] and d.args[0].lower() == "off":
                _proxy_verify(rep, d, Severity.MEDIUM)


def _proxy_verify(rep: Report, d: ApacheNode, severity: Severity) -> None:
    rep.add(
        "SRV-APACHE-PROXY-SSL-NO-VERIFY", "Backend TLS certificate verification is disabled", severity, d,
        f"The configuration file states '{d.text}'.",
        impact="Connections to the proxied backend are encrypted but not authenticated, so they can be "
               "intercepted inside the network.",
        fix="Use 'SSLProxyVerify require' with SSLProxyCACertificateFile and keep the SSLProxyCheckPeer* "
            "checks on.",
        cwe=("CWE-295",), refs=(_SSL + "#sslproxyverify",),
    )


def _headers(nodes: list[ApacheNode]) -> dict[str, list[str]]:
    """Lower-case header name -> values for Header directives that set (not unset) a response header."""
    out: dict[str, list[str]] = {}
    for d in nodes:
        args = d.args[1:] if d.args[:1] and d.args[0].lower() in ("always", "onsuccess") else d.args
        if len(args) >= 2 and args[0].lower() in ("set", "append", "add", "merge", "setifempty", "edit", "edit*"):
            out.setdefault(args[1].lower(), []).append(args[2] if len(args) > 2 else "")
    return out


def check_headers(tree: ApacheTree, rep: Report) -> None:
    global_headers = _headers(tree.root.directives("Header"))
    for vhost in vhosts(tree):
        if not vhost_ssl(vhost):
            continue
        if "strict-transport-security" in global_headers or "strict-transport-security" in _headers(
            in_scope(vhost, "Header")
        ):
            continue
        rep.add(
            "SRV-APACHE-NO-HSTS", "TLS virtual host does not send Strict-Transport-Security", Severity.LOW, vhost,
            f"The configuration file states {vhost.text} with SSLEngine on and no 'Header ... "
            "Strict-Transport-Security'. An application behind the server may still send it.",
            impact="Without HSTS a browser can be downgraded to plain HTTP by an attacker in the network path.",
            fix="Add 'Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"'.",
            status=POTENTIAL, cwe=("CWE-319",),
            refs=(DOCS + "mod_headers.html#header", "https://www.rfc-editor.org/rfc/rfc6797"), missing=True,
        )
    all_vhosts = vhosts(tree)
    if tree.kind != "htaccess" and (all_vhosts or tree.kind == "main"):
        missing = missing_frame_csp_xcto(_headers(tree.find("Header")))
        if missing:
            rep.add(
                "SRV-APACHE-MISSING-SECURITY-HEADERS", "Apache configuration sets no baseline security headers",
                Severity.LOW if len(missing) == 3 else Severity.INFO, all_vhosts[0] if all_vhosts else tree.root,
                f"The configuration file states no Header directive for: {', '.join(missing)}. An application "
                "behind the server may still send them.",
                impact="Missing headers leave MIME sniffing, clickjacking or script injection defences to the "
                       "application alone.",
                fix="Set the headers with 'Header always set ...' (mod_headers).", status=POTENTIAL,
                confidence=Confidence.MEDIUM, cwe=("CWE-693",), refs=(DOCS + "mod_headers.html#header", OWASP_HEADERS),
                data={"missing": missing}, missing=True,
            )


def _redirects(vhost: ApacheNode) -> bool:
    for node in vhost.walk():
        if node.is_section:
            continue
        if node.lname in ("redirect", "redirectpermanent", "redirectmatch", "redirecttemp", "rewriterule") and any(
            a.lower().startswith("https://") for a in node.args
        ):
            return True
    return False


def check_redirect(tree: ApacheTree, rep: Report) -> None:
    all_vhosts = vhosts(tree)
    tls_names: set[str] = set()
    for vhost in all_vhosts:
        if 443 in vhost_ports(vhost) or vhost_ssl(vhost):
            tls_names |= vhost_names(vhost)
    for vhost in all_vhosts:
        shared = sorted(vhost_names(vhost) & tls_names)
        if 80 not in vhost_ports(vhost) or vhost_ssl(vhost) or not shared or _redirects(vhost):
            continue
        rep.add(
            "SRV-APACHE-HTTP-NO-REDIRECT", "Port 80 virtual host serves content instead of redirecting to HTTPS",
            Severity.LOW, vhost,
            f"The configuration file states {vhost.text} for {', '.join(shared)}, a name that also has a TLS "
            "virtual host, without a Redirect or RewriteRule to https://.",
            impact="Users who arrive over HTTP stay on an unencrypted connection.",
            fix=f"Add 'Redirect permanent / https://{shared[0]}/' to the port 80 virtual host.",
            cwe=("CWE-319",), refs=(DOCS + "mod_alias.html#redirect",), data={"names": shared},
        )
