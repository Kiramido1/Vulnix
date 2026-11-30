"""Apache rules: one firing case and one similar safe case per rule, with hand-written expectations."""

from __future__ import annotations

from pathlib import Path

from vulnix.models import Category, Component, EvidenceType, Finding, FindingStatus, Severity
from vulnix.scanners.server_config.apache_access import apply_options
from vulnix.scanners.server_config.apache_parser import parse_apache
from vulnix.scanners.server_config.apache_rules import analyze_apache
from vulnix.scanners.server_config.apache_tls import enabled_protocols

FIXTURES = Path(__file__).parent.parent / "fixtures" / "server_config" / "apache"
CONFIRMED, POTENTIAL = FindingStatus.CONFIRMED, FindingStatus.POTENTIAL
REL = "apache2/apache2.conf"


def analyze(text: str, kind: str = "fragment") -> list[Finding]:
    return analyze_apache(parse_apache(text, REL, kind=kind), REL)


def hits(text: str, rule: str, kind: str = "fragment") -> list[Finding]:
    return [f for f in analyze(text, kind) if f.rule_id == rule]


def one(text: str, rule: str, kind: str = "fragment") -> Finding:
    found = hits(text, rule, kind)
    assert len(found) == 1, [f.rule_id for f in analyze(text, kind)]
    return found[0]


def facts(f: Finding) -> tuple[str, int | None, Severity, FindingStatus]:
    return (f.evidence[0].file, f.evidence[0].line, f.severity, f.status)


def directory(body: str, path: str = "/var/www/html") -> str:
    """A <Directory> section whose body starts on line 2."""
    return f"<Directory {path}>\n{body}\n</Directory>\n"


def test_every_finding_has_the_common_shape():
    findings = analyze((FIXTURES / "insecure.conf").read_text())
    assert findings
    for f in findings:
        assert f.rule_id.startswith("SRV-APACHE-")
        assert f.category is Category.SERVER_CONFIG and f.component is Component.SERVER
        assert f.target == REL
        assert "configuration file states" in f.description
        assert f.impact and f.remediation
        (ev,) = f.evidence
        assert ev.type is EvidenceType.CONFIG and ev.file == REL and ev.line and ev.snippet


# -- Options ---------------------------------------------------------------------------------------
def test_options_indexes_followsymlinks_fires():
    text = directory("    Options Indexes FollowSymLinks")
    f = one(text, "SRV-APACHE-INDEXES")
    assert facts(f) == (REL, 2, Severity.MEDIUM, CONFIRMED)
    assert f.evidence[0].snippet == "Options Indexes FollowSymLinks"
    assert f.evidence[0].data == {"effective_options": ["followsymlinks", "indexes"], "scope": "<Directory /var/www/html>"}
    assert f.description.startswith("The configuration file states 'Options Indexes FollowSymLinks' at <Directory")
    assert facts(one(text, "SRV-APACHE-FOLLOWSYMLINKS")) == (REL, 2, Severity.INFO, CONFIRMED)


def test_options_minus_indexes_plus_followsymlinks_does_not_fire():
    text = directory("    Options -Indexes +FollowSymLinks")
    assert hits(text, "SRV-APACHE-INDEXES") == []
    assert [f.rule_id for f in analyze(text)] == ["SRV-APACHE-FOLLOWSYMLINKS"]


def test_options_merge_semantics():
    assert apply_options({"followsymlinks"}, ["Indexes"]) == {"indexes"}  # no sign: replaces
    assert apply_options({"followsymlinks"}, ["+Indexes"]) == {"followsymlinks", "indexes"}
    assert apply_options({"followsymlinks", "indexes"}, ["-Indexes"]) == {"followsymlinks"}
    assert apply_options({"indexes"}, ["None"]) == set()
    assert apply_options(set(), ["All"]) == {"indexes", "includes", "followsymlinks", "symlinksifownermatch", "execcgi"}
    assert apply_options({"indexes"}, ["+ExecCGI", "-Indexes"]) == {"execcgi"}


def test_options_all_and_plus_indexes_fire_and_none_is_clean():
    assert facts(one(directory("    Options All"), "SRV-APACHE-INDEXES")) == (REL, 2, Severity.MEDIUM, CONFIRMED)
    assert one("Options +Indexes\n", "SRV-APACHE-INDEXES", kind="htaccess").evidence[0].line == 1
    assert hits(directory("    Options None"), "SRV-APACHE-INDEXES") == []
    assert hits(directory("    Options SymLinksIfOwnerMatch"), "SRV-APACHE-FOLLOWSYMLINKS") == []


def test_options_inside_ifmodule_is_reported_with_the_condition():
    text = directory("    <IfModule mod_autoindex.c>\n        Options +Indexes\n    </IfModule>")
    f = one(text, "SRV-APACHE-INDEXES")
    assert f.evidence[0].line == 3
    assert "conditional section (IfModule mod_autoindex.c)" in f.description


def test_execcgi_and_includes():
    text = directory("    Options +ExecCGI +Includes")
    assert facts(one(text, "SRV-APACHE-EXECCGI")) == (REL, 2, Severity.LOW, CONFIRMED)
    assert facts(one(text, "SRV-APACHE-INCLUDES")) == (REL, 2, Severity.LOW, CONFIRMED)
    safe = directory("    Options +ExecCGI +IncludesNOEXEC", "/usr/lib/cgi-bin")
    assert hits(safe, "SRV-APACHE-EXECCGI") == [] and hits(safe, "SRV-APACHE-INCLUDES") == []


# -- TLS -------------------------------------------------------------------------------------------
def test_enabled_protocols_evaluation():
    assert enabled_protocols(["all"]) == (["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"], [])
    assert enabled_protocols(["all", "-SSLv3", "-TLSv1", "-TLSv1.1"]) == (["TLSv1.2", "TLSv1.3"], [])
    assert enabled_protocols(["-all", "+TLSv1.2"]) == (["TLSv1.2"], ["TLSv1.2"])
    assert enabled_protocols(["TLSv1.2", "+tlsv1.3"]) == (["TLSv1.2", "TLSv1.3"], ["TLSv1.2", "TLSv1.3"])
    assert enabled_protocols(["all", "-TLSv1", "+SSLv3"])[1] == ["SSLv3"]


def test_sslprotocol_all_fires():
    f = one("SSLEngine on\nSSLProtocol all\n", "SRV-APACHE-WEAK-TLS-PROTOCOLS")
    assert facts(f) == (REL, 2, Severity.MEDIUM, CONFIRMED)
    assert f.evidence[0].snippet == "SSLProtocol all"
    assert f.evidence[0].data == {
        "enabled": ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"], "weak": ["SSLv3", "TLSv1", "TLSv1.1"],
    }
    assert f.description.startswith("The configuration file states 'SSLProtocol all', which evaluates to SSLv3, ")


def test_sslprotocol_all_minus_old_versions_does_not_fire():
    for value in ("all -SSLv3 -TLSv1 -TLSv1.1", "-all +TLSv1.2 +TLSv1.3", "TLSv1.2", "All -SSLv3 -TLSv1 -TLSv1.1"):
        assert hits(f"SSLProtocol {value}\n", "SRV-APACHE-WEAK-TLS-PROTOCOLS") == [], value


def test_sslprotocol_partial_removal_and_explicit_sslv3():
    partial = one("SSLProtocol all -SSLv3\n", "SRV-APACHE-WEAK-TLS-PROTOCOLS")
    assert partial.severity is Severity.MEDIUM and partial.evidence[0].data["weak"] == ["TLSv1", "TLSv1.1"]
    explicit = one("SSLProtocol +SSLv3 +TLSv1.2\n", "SRV-APACHE-WEAK-TLS-PROTOCOLS")
    assert explicit.severity is Severity.HIGH and explicit.evidence[0].data["weak"] == ["SSLv3"]


def test_sslciphersuite_negation_handling():
    f = one("SSLCipherSuite ALL:!ADH:RC4+RSA:+HIGH:+MEDIUM:+LOW:+EXP\n", "SRV-APACHE-WEAK-CIPHERS")
    assert facts(f) == (REL, 1, Severity.MEDIUM, CONFIRMED)
    assert f.evidence[0].data["weak_classes"] == ["3DES", "DES", "EXPORT", "MD5", "RC4"]  # aNULL removed by !ADH
    only_3des = one("SSLCipherSuite HIGH:DES-CBC3-SHA:!aNULL\n", "SRV-APACHE-WEAK-CIPHERS")
    assert only_3des.severity is Severity.LOW and only_3des.evidence[0].data["weak_classes"] == ["3DES"]
    for safe in ("HIGH:!aNULL:!MD5", "ALL:!aNULL:!eNULL:!EXPORT:!DES:!3DES:!RC4:!MD5", "HIGH:RC4-SHA:!RC4",
                 "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384"):
        assert hits(f"SSLCipherSuite {safe}\n", "SRV-APACHE-WEAK-CIPHERS") == [], safe
    assert hits("SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384\n", "SRV-APACHE-WEAK-CIPHERS") == []
    per_protocol = one("SSLCipherSuite SSL RC4-SHA\n", "SRV-APACHE-WEAK-CIPHERS")
    assert per_protocol.evidence[0].data["weak_classes"] == ["RC4"]


def test_ssl_compression_renegotiation_and_proxy_verification():
    text = "SSLCompression on\nSSLInsecureRenegotiation on\nSSLProxyVerify none\nSSLProxyCheckPeerName off\n"
    assert facts(one(text, "SRV-APACHE-SSL-COMPRESSION")) == (REL, 1, Severity.MEDIUM, CONFIRMED)
    assert facts(one(text, "SRV-APACHE-SSL-INSECURE-RENEG")) == (REL, 2, Severity.MEDIUM, CONFIRMED)
    assert [facts(f) for f in hits(text, "SRV-APACHE-PROXY-SSL-NO-VERIFY")] == [
        (REL, 3, Severity.LOW, CONFIRMED), (REL, 4, Severity.MEDIUM, CONFIRMED),
    ]
    safe = "SSLCompression off\nSSLInsecureRenegotiation off\nSSLProxyVerify require\nSSLProxyCheckPeerName on\n"
    assert analyze(safe) == []


# -- disclosure ------------------------------------------------------------------------------------
def test_servertokens_and_serversignature():
    text = "ServerTokens OS\nServerSignature On\n"
    tokens = one(text, "SRV-APACHE-SERVER-TOKENS")
    assert facts(tokens) == (REL, 1, Severity.LOW, CONFIRMED)
    assert tokens.description == "The configuration file states 'ServerTokens OS'."
    assert tokens.evidence[0].snippet == "ServerTokens OS"
    assert facts(one(text, "SRV-APACHE-SERVER-SIGNATURE")) == (REL, 2, Severity.LOW, CONFIRMED)
    assert one("ServerSignature EMail\n", "SRV-APACHE-SERVER-SIGNATURE").evidence[0].line == 1
    assert analyze("ServerTokens Prod\nServerSignature Off\n") == []
    assert hits("servertokens productonly\n", "SRV-APACHE-SERVER-TOKENS") == []


def test_traceenable():
    f = one("TraceEnable On\n", "SRV-APACHE-TRACE-ENABLED")
    assert facts(f) == (REL, 1, Severity.LOW, CONFIRMED)
    assert one("TraceEnable extended\n", "SRV-APACHE-TRACE-ENABLED").evidence[0].snippet == "TraceEnable extended"
    assert hits("TraceEnable off\n", "SRV-APACHE-TRACE-ENABLED") == []
    assert hits("TraceEnable Off\n", "SRV-APACHE-TRACE-ENABLED", kind="main") == []


def test_absent_directives_are_potential_in_a_main_config_only():
    text = "ServerRoot /etc/apache2\nListen 80\n"
    tokens = one(text, "SRV-APACHE-SERVER-TOKENS", kind="main")
    assert facts(tokens) == (REL, 1, Severity.LOW, POTENTIAL)
    assert "directive not set; default is Full" in tokens.description
    assert tokens.evidence[0].description == "Configuration file: enclosing block of the missing directive"
    assert tokens.evidence[0].snippet == "(server-level configuration)"
    trace = one(text, "SRV-APACHE-TRACE-ENABLED", kind="main")
    assert facts(trace) == (REL, 1, Severity.LOW, POTENTIAL)
    assert "directive not set; default is on" in trace.description
    assert analyze(text, kind="fragment") == []
    assert analyze("RewriteEngine On\n", kind="htaccess") == []


# -- access control --------------------------------------------------------------------------------
def test_root_directory_require_all_granted_fires():
    f = one(directory("    Require all granted", "/"), "SRV-APACHE-ROOT-ACCESS-GRANTED")
    assert facts(f) == (REL, 2, Severity.HIGH, CONFIRMED)
    assert f.evidence[0].snippet == "Require all granted"
    assert f.cwe_ids == ["CWE-284"]
    legacy = one(directory("    Order allow,deny\n    Allow from all", "/"), "SRV-APACHE-ROOT-ACCESS-GRANTED")
    assert legacy.evidence[0].line == 3


def test_root_directory_denied_or_other_directory_granted_is_clean():
    assert hits(directory("    Require all denied", "/"), "SRV-APACHE-ROOT-ACCESS-GRANTED") == []
    assert hits(directory("    Require all granted", "/var/www/html"), "SRV-APACHE-ROOT-ACCESS-GRANTED") == []
    assert hits(directory("    Require all granted", '"/var/www/"'), "SRV-APACHE-ROOT-ACCESS-GRANTED") == []


def test_allowoverride_all():
    root = one(directory("    AllowOverride All", "/"), "SRV-APACHE-ALLOWOVERRIDE-ALL")
    assert facts(root) == (REL, 2, Severity.LOW, CONFIRMED)
    assert one(directory("    AllowOverride All"), "SRV-APACHE-ALLOWOVERRIDE-ALL").severity is Severity.INFO
    assert hits(directory("    AllowOverride None"), "SRV-APACHE-ALLOWOVERRIDE-ALL") == []
    assert hits(directory("    AllowOverride AuthConfig"), "SRV-APACHE-ALLOWOVERRIDE-ALL") == []


def test_legacy_access_control_mixed_with_require():
    f = one(directory("    Order deny,allow\n    Deny from all\n    Require all granted"), "SRV-APACHE-LEGACY-ACCESS-CONTROL")
    assert facts(f) == (REL, 2, Severity.INFO, CONFIRMED)
    assert hits(directory("    Require ip 10.0.0.0/8"), "SRV-APACHE-LEGACY-ACCESS-CONTROL") == []


def status(body: str) -> str:
    return f"<Location /server-status>\n    SetHandler server-status\n{body}</Location>\n"


def test_open_server_status():
    granted = one(status("    Require all granted\n"), "SRV-APACHE-STATUS-OPEN")
    assert facts(granted) == (REL, 1, Severity.MEDIUM, CONFIRMED)
    assert granted.evidence[0].snippet == "<Location /server-status>"
    unstated = one(status(""), "SRV-APACHE-STATUS-OPEN")
    assert facts(unstated) == (REL, 1, Severity.MEDIUM, POTENTIAL)  # access may be limited by an outer scope
    info = one("<Location /info>\n    SetHandler server-info\n</Location>\n", "SRV-APACHE-STATUS-OPEN")
    assert info.title == "server-info handler is exposed without access restriction"


def test_restricted_server_status_is_clean():
    for rule in ("    Require local\n", "    Require ip 10.0.0.0/8\n", "    Require all denied\n",
                 "    Order deny,allow\n    Deny from all\n    Allow from 127.0.0.1\n",
                 "    AuthType Basic\n    Require valid-user\n"):
        assert hits(status(rule), "SRV-APACHE-STATUS-OPEN") == [], rule
    assert hits("<Location /app>\n    SetHandler application/x-httpd-php\n</Location>\n", "SRV-APACHE-STATUS-OPEN") == []


def test_proxyrequests_on_fires():
    f = one("ProxyRequests On\n", "SRV-APACHE-PROXY-OPEN")
    assert facts(f) == (REL, 1, Severity.HIGH, CONFIRMED)
    assert f.evidence[0].snippet == "ProxyRequests On"
    assert f.description.startswith("The configuration file states 'ProxyRequests On'")


def test_proxyrequests_off_or_restricted_proxy_is_clean():
    assert hits("ProxyRequests Off\nProxyPass / http://127.0.0.1:8080/\n", "SRV-APACHE-PROXY-OPEN") == []
    restricted = "ProxyRequests On\n<Proxy *>\n    Require ip 10.0.0.0/8\n</Proxy>\n"
    assert hits(restricted, "SRV-APACHE-PROXY-OPEN") == []
    still_open = "ProxyRequests On\n<Proxy *>\n    Require all granted\n</Proxy>\n"
    assert one(still_open, "SRV-APACHE-PROXY-OPEN").evidence[0].line == 1


def test_renamed_access_file_must_be_protected():
    f = one("AccessFileName .acl\n", "SRV-APACHE-HTACCESS-EXPOSED-FILES")
    assert facts(f) == (REL, 1, Severity.LOW, CONFIRMED)
    assert f.evidence[0].data["unprotected"] == [".acl"]
    safe = 'AccessFileName .acl\n<FilesMatch "^\\.acl">\n    Require all denied\n</FilesMatch>\n'
    assert hits(safe, "SRV-APACHE-HTACCESS-EXPOSED-FILES") == []
    assert hits("AccessFileName .htaccess\n", "SRV-APACHE-HTACCESS-EXPOSED-FILES") == []


# -- headers / redirect ----------------------------------------------------------------------------
TLS_VHOST = "<VirtualHost *:443>\n    ServerName a.example\n    SSLEngine on\n%s</VirtualHost>\n"


def test_hsts_on_tls_vhost():
    f = one(TLS_VHOST % "", "SRV-APACHE-NO-HSTS")
    assert facts(f) == (REL, 1, Severity.LOW, POTENTIAL)
    assert f.evidence[0].snippet == "<VirtualHost *:443>"
    safe = TLS_VHOST % '    Header always set Strict-Transport-Security "max-age=31536000"\n'
    assert hits(safe, "SRV-APACHE-NO-HSTS") == []
    unset = TLS_VHOST % "    Header unset Strict-Transport-Security\n"
    assert len(hits(unset, "SRV-APACHE-NO-HSTS")) == 1
    assert hits("<VirtualHost *:80>\n    ServerName a.example\n</VirtualHost>\n", "SRV-APACHE-NO-HSTS") == []


def test_baseline_security_headers():
    f = one(TLS_VHOST % "", "SRV-APACHE-MISSING-SECURITY-HEADERS")
    assert facts(f) == (REL, 1, Severity.LOW, POTENTIAL)
    assert f.evidence[0].data["missing"] == [
        "X-Content-Type-Options", "X-Frame-Options or CSP frame-ancestors", "Content-Security-Policy",
    ]
    full = TLS_VHOST % (
        '    Header always set X-Content-Type-Options "nosniff"\n'
        '    Header set X-Frame-Options "DENY"\n'
        "    Header always set Content-Security-Policy \"default-src 'self'\"\n"
    )
    assert hits(full, "SRV-APACHE-MISSING-SECURITY-HEADERS") == []
    assert hits("Options -Indexes\n", "SRV-APACHE-MISSING-SECURITY-HEADERS", kind="htaccess") == []


def test_port_80_vhost_without_redirect():
    plain = "<VirtualHost *:80>\n    ServerName a.example\n%s</VirtualHost>\n"
    f = one(TLS_VHOST % "" + plain % "    DocumentRoot /var/www\n", "SRV-APACHE-HTTP-NO-REDIRECT")
    assert facts(f) == (REL, 5, Severity.LOW, CONFIRMED)
    assert f.evidence[0].data["names"] == ["a.example"]
    safe = TLS_VHOST % "" + plain % "    Redirect permanent / https://a.example/\n"
    assert hits(safe, "SRV-APACHE-HTTP-NO-REDIRECT") == []
    assert hits(plain % "    DocumentRoot /var/www\n", "SRV-APACHE-HTTP-NO-REDIRECT") == []  # no TLS twin in the file


# -- modules / misc --------------------------------------------------------------------------------
def test_risky_modules_are_listed_once():
    text = "LoadModule ssl_module modules/mod_ssl.so\nLoadModule status_module modules/mod_status.so\nLoadModule userdir_module modules/mod_userdir.so\n"
    f = one(text, "SRV-APACHE-DANGEROUS-MODULES")
    assert facts(f) == (REL, 1, Severity.INFO, CONFIRMED)
    assert f.evidence[0].data["modules"] == ["status", "userdir"]
    assert hits("LoadModule ssl_module modules/mod_ssl.so\n", "SRV-APACHE-DANGEROUS-MODULES") == []


def test_userdir_user_root_etag_and_body_limit():
    text = "UserDir public_html\nUser root\nFileETag INode MTime Size\nLimitRequestBody 0\n"
    assert facts(one(text, "SRV-APACHE-USERDIR-ENABLED")) == (REL, 1, Severity.LOW, CONFIRMED)
    assert facts(one(text, "SRV-APACHE-RUN-AS-ROOT")) == (REL, 2, Severity.MEDIUM, CONFIRMED)
    assert facts(one(text, "SRV-APACHE-FILE-ETAG-INODE")) == (REL, 3, Severity.INFO, CONFIRMED)
    assert facts(one(text, "SRV-APACHE-LIMITREQUESTBODY-UNLIMITED")) == (REL, 4, Severity.INFO, CONFIRMED)
    assert analyze("UserDir disabled\nUser www-data\nFileETag MTime Size\nLimitRequestBody 1048576\n") == []


def test_php_overrides():
    text = (
        "php_flag display_errors on\nphp_admin_flag expose_php On\nphp_admin_value open_basedir none\n"
        "php_flag allow_url_include 1\n"
    )
    assert facts(one(text, "SRV-APACHE-PHP-DISPLAY-ERRORS")) == (REL, 1, Severity.LOW, CONFIRMED)
    assert facts(one(text, "SRV-APACHE-PHP-EXPOSE")) == (REL, 2, Severity.LOW, CONFIRMED)
    assert facts(one(text, "SRV-APACHE-PHP-OPEN-BASEDIR-NONE")) == (REL, 3, Severity.LOW, CONFIRMED)
    assert facts(one(text, "SRV-APACHE-PHP-ALLOW-URL-INCLUDE")) == (REL, 4, Severity.MEDIUM, CONFIRMED)
    safe = "php_flag display_errors off\nphp_admin_flag expose_php Off\nphp_admin_value open_basedir /var/www\n"
    assert analyze(safe) == []


# -- fixtures --------------------------------------------------------------------------------------
def test_insecure_fixture_reports_every_rule_at_the_right_line():
    findings = analyze((FIXTURES / "insecure.conf").read_text())
    got = sorted((f.rule_id, f.evidence[0].line, f.severity.value, f.status.value) for f in findings)
    assert got == sorted([
        ("SRV-APACHE-DANGEROUS-MODULES", 3, "INFO", "CONFIRMED"),
        ("SRV-APACHE-RUN-AS-ROOT", 5, "MEDIUM", "CONFIRMED"),
        ("SRV-APACHE-SERVER-TOKENS", 6, "LOW", "CONFIRMED"),
        ("SRV-APACHE-SERVER-SIGNATURE", 7, "LOW", "CONFIRMED"),
        ("SRV-APACHE-TRACE-ENABLED", 8, "LOW", "CONFIRMED"),
        ("SRV-APACHE-PROXY-OPEN", 9, "HIGH", "CONFIRMED"),
        ("SRV-APACHE-USERDIR-ENABLED", 10, "LOW", "CONFIRMED"),
        ("SRV-APACHE-FILE-ETAG-INODE", 11, "INFO", "CONFIRMED"),
        ("SRV-APACHE-INDEXES", 14, "MEDIUM", "CONFIRMED"),
        ("SRV-APACHE-FOLLOWSYMLINKS", 14, "INFO", "CONFIRMED"),
        ("SRV-APACHE-ALLOWOVERRIDE-ALL", 15, "LOW", "CONFIRMED"),
        ("SRV-APACHE-ROOT-ACCESS-GRANTED", 16, "HIGH", "CONFIRMED"),
        ("SRV-APACHE-STATUS-OPEN", 19, "MEDIUM", "CONFIRMED"),
        ("SRV-APACHE-HTTP-NO-REDIRECT", 24, "LOW", "CONFIRMED"),
        ("SRV-APACHE-MISSING-SECURITY-HEADERS", 24, "LOW", "POTENTIAL"),
        ("SRV-APACHE-NO-HSTS", 29, "LOW", "POTENTIAL"),
        ("SRV-APACHE-WEAK-TLS-PROTOCOLS", 33, "MEDIUM", "CONFIRMED"),
        ("SRV-APACHE-WEAK-CIPHERS", 34, "MEDIUM", "CONFIRMED"),
        ("SRV-APACHE-SSL-COMPRESSION", 35, "MEDIUM", "CONFIRMED"),
        ("SRV-APACHE-PHP-DISPLAY-ERRORS", 37, "LOW", "CONFIRMED"),
    ])
    php = next(f for f in findings if f.rule_id == "SRV-APACHE-PHP-DISPLAY-ERRORS")
    assert php.evidence[0].snippet == "php_flag display_errors on"  # continuation line joined
    assert "conditional section" not in php.description


def test_hardened_fixture_has_nothing_above_info():
    for kind in ("fragment", "main"):
        findings = analyze((FIXTURES / "hardened.conf").read_text(), kind)
        assert [(f.rule_id, f.evidence[0].line, f.severity) for f in findings] == [
            ("SRV-APACHE-FOLLOWSYMLINKS", 23, Severity.INFO),
        ]
