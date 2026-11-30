"""NGINX rules: one firing case and one similar safe case per rule, with hand-written expectations."""

from __future__ import annotations

from pathlib import Path

from vulnix.models import Category, Component, Confidence, EvidenceType, Finding, FindingStatus, Severity
from vulnix.scanners.server_config.nginx_parser import parse_nginx
from vulnix.scanners.server_config.nginx_rules import analyze_nginx
from vulnix.scanners.server_config.tlsconf import weak_cipher_classes

FIXTURES = Path(__file__).parent.parent / "fixtures" / "server_config" / "nginx"
CONFIRMED, POTENTIAL = FindingStatus.CONFIRMED, FindingStatus.POTENTIAL
REL = "nginx/nginx.conf"


def analyze(text: str) -> list[Finding]:
    return analyze_nginx(parse_nginx(text, REL), REL)


def hits(text: str, rule: str) -> list[Finding]:
    return [f for f in analyze(text) if f.rule_id == rule]


def one(text: str, rule: str) -> Finding:
    found = hits(text, rule)
    assert len(found) == 1, [f.rule_id for f in analyze(text)]
    return found[0]


def facts(f: Finding) -> tuple[str, int | None, Severity, FindingStatus]:
    return (f.evidence[0].file, f.evidence[0].line, f.severity, f.status)


def server(body: str, head: str = "listen 80;") -> str:
    """A complete config whose server block body starts on line 5."""
    return f"http {{\n    server_tokens off;\n    server {{\n        {head}\n{body}\n    }}\n}}\n"


# -- finding shape ---------------------------------------------------------------------------------
def test_every_finding_has_the_common_shape():
    findings = analyze((FIXTURES / "insecure.conf").read_text())
    assert findings
    for f in findings:
        assert f.rule_id.startswith("SRV-NGINX-")
        assert f.category is Category.SERVER_CONFIG and f.component is Component.SERVER
        assert f.target == REL
        assert "configuration file states" in f.description
        assert f.impact and f.remediation
        (ev,) = f.evidence
        assert ev.type is EvidenceType.CONFIG and ev.file == REL and ev.line and ev.snippet


# -- user / server_tokens / simple values -----------------------------------------------------------
def test_user_root_fires_and_unprivileged_user_does_not():
    f = one("user root;\nevents {}\n", "SRV-NGINX-RUN-AS-ROOT")
    assert facts(f) == (REL, 1, Severity.MEDIUM, CONFIRMED)
    assert f.evidence[0].snippet == "user root;"
    assert f.description == "The configuration file states 'user root'."
    assert hits("user www-data;\nevents {}\n", "SRV-NGINX-RUN-AS-ROOT") == []
    assert hits("user nginx root;\n", "SRV-NGINX-RUN-AS-ROOT") == []  # 'root' here is the group


def test_server_tokens_on_is_confirmed():
    f = one("http {\n    server_tokens on;\n    server { listen 80; }\n}\n", "SRV-NGINX-SERVER-TOKENS")
    assert facts(f) == (REL, 2, Severity.LOW, CONFIRMED)
    assert f.evidence[0].snippet == "server_tokens on;"
    assert f.description == "The configuration file states 'server_tokens on'."


def test_server_tokens_off_is_clean():
    assert hits("http {\n    server_tokens off;\n    server { listen 80; }\n}\n", "SRV-NGINX-SERVER-TOKENS") == []


def test_server_tokens_absent_is_potential_and_names_the_default():
    f = one("events {}\nhttp {\n    server { listen 80; }\n}\n", "SRV-NGINX-SERVER-TOKENS")
    assert facts(f) == (REL, 2, Severity.LOW, POTENTIAL)
    assert "directive not set; default is 'on'" in f.description
    assert f.evidence[0].snippet == "http { ... }"
    assert f.evidence[0].description == "Configuration file: enclosing block of the missing directive"


def test_server_tokens_absent_in_fragment_is_low_confidence():
    f = one("server {\n    listen 80;\n}\n", "SRV-NGINX-SERVER-TOKENS")
    assert facts(f) == (REL, 1, Severity.LOW, POTENTIAL)
    assert f.confidence is Confidence.LOW
    assert "directive not set; default is 'on'" in f.description


def test_server_tokens_set_per_server_covers_the_http_default():
    text = "http {\n    server {\n        server_tokens off;\n    }\n}\n"
    assert hits(text, "SRV-NGINX-SERVER-TOKENS") == []


def test_autoindex():
    f = one(server("        autoindex on;"), "SRV-NGINX-AUTOINDEX")
    assert facts(f) == (REL, 5, Severity.MEDIUM, CONFIRMED)
    assert f.evidence[0].snippet == "autoindex on;"
    assert hits(server("        autoindex off;"), "SRV-NGINX-AUTOINDEX") == []


def test_client_max_body_size_and_merge_slashes():
    text = server("        client_max_body_size 0;\n        merge_slashes off;")
    assert facts(one(text, "SRV-NGINX-CLIENT-BODY-UNLIMITED")) == (REL, 5, Severity.LOW, CONFIRMED)
    assert facts(one(text, "SRV-NGINX-MERGE-SLASHES-OFF")) == (REL, 6, Severity.INFO, CONFIRMED)
    safe = server("        client_max_body_size 10m;\n        merge_slashes on;")
    assert hits(safe, "SRV-NGINX-CLIENT-BODY-UNLIMITED") == [] and hits(safe, "SRV-NGINX-MERGE-SLASHES-OFF") == []


# -- TLS -------------------------------------------------------------------------------------------
def test_ssl_protocols_with_tls10_and_tls11_fires():
    f = one(server("        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", "listen 443 ssl;"), "SRV-NGINX-WEAK-TLS-PROTOCOLS")
    assert facts(f) == (REL, 5, Severity.MEDIUM, CONFIRMED)
    assert f.evidence[0].data["weak"] == ["TLSv1", "TLSv1.1"]
    assert f.evidence[0].snippet == "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;"
    assert f.title == "NGINX enables obsolete TLS protocols: TLSv1, TLSv1.1"


def test_ssl_protocols_sslv3_is_high():
    f = one(server("        ssl_protocols SSLv3 TLSv1.2;", "listen 443 ssl;"), "SRV-NGINX-WEAK-TLS-PROTOCOLS")
    assert f.severity is Severity.HIGH and f.evidence[0].data["weak"] == ["SSLv3"]


def test_ssl_protocols_modern_only_is_clean():
    text = server("        ssl_protocols TLSv1.2 TLSv1.3;", "listen 443 ssl;")
    assert hits(text, "SRV-NGINX-WEAK-TLS-PROTOCOLS") == []
    assert hits(text, "SRV-NGINX-TLS-PROTOCOLS-DEFAULT") == []


def test_tls_server_without_ssl_protocols_is_info_potential():
    f = one(server("        server_name a.example;", "listen 443 ssl;"), "SRV-NGINX-TLS-PROTOCOLS-DEFAULT")
    assert facts(f) == (REL, 3, Severity.INFO, POTENTIAL)
    assert "directive not set" in f.description
    assert hits(server("        server_name a.example;"), "SRV-NGINX-TLS-PROTOCOLS-DEFAULT") == []  # not a TLS server


def test_weak_cipher_classes_honour_negation():
    assert weak_cipher_classes("HIGH:!aNULL:!MD5") == []
    assert weak_cipher_classes("ALL:!aNULL:!eNULL:!EXPORT:!DES:!3DES:!RC4:!MD5") == []
    assert weak_cipher_classes("RC4-SHA:HIGH:!RC4") == []  # '!' removes permanently, wherever it stands
    assert weak_cipher_classes("!RC4:RC4-SHA") == []
    assert weak_cipher_classes("RC4-SHA:-RC4") == []
    assert weak_cipher_classes("-RC4:RC4-SHA") == ["RC4"]  # '-' only removes what is enabled so far
    assert weak_cipher_classes("HIGH:+RC4") == []  # '+' reorders, it does not enable
    assert weak_cipher_classes("HIGH:RC4-MD5") == ["MD5", "RC4"]
    assert weak_cipher_classes("ALL:!aNULL") == ["3DES", "DES", "EXPORT", "MD5", "RC4"]
    assert weak_cipher_classes("ECDHE-RSA-DES-CBC3-SHA") == ["3DES"]
    assert weak_cipher_classes("DES-CBC3-SHA:!3DES") == []
    assert weak_cipher_classes("eNULL:aNULL") == ["NULL", "aNULL"]
    assert weak_cipher_classes("EXP-RC4-MD5 ADH-AES128-SHA") == ["EXPORT", "MD5", "RC4", "aNULL"]
    assert weak_cipher_classes("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305") == []


def test_ssl_ciphers_weak_fires():
    f = one(server("        ssl_ciphers HIGH:RC4-SHA:!aNULL;", "listen 443 ssl;"), "SRV-NGINX-WEAK-CIPHERS")
    assert facts(f) == (REL, 5, Severity.MEDIUM, CONFIRMED)
    assert f.evidence[0].data["weak_classes"] == ["RC4"]
    assert f.evidence[0].snippet == "ssl_ciphers HIGH:RC4-SHA:!aNULL;"


def test_ssl_ciphers_3des_only_is_low():
    f = one(server("        ssl_ciphers HIGH:DES-CBC3-SHA;", "listen 443 ssl;"), "SRV-NGINX-WEAK-CIPHERS")
    assert f.severity is Severity.LOW and f.evidence[0].data["weak_classes"] == ["3DES"]


def test_ssl_ciphers_negated_weak_classes_are_clean():
    text = server("        ssl_ciphers 'HIGH:RC4-SHA:!aNULL:!MD5:!RC4';", "listen 443 ssl;")
    assert hits(text, "SRV-NGINX-WEAK-CIPHERS") == []


# -- headers ---------------------------------------------------------------------------------------
HSTS = '        add_header Strict-Transport-Security "max-age=31536000" always;'


def test_add_header_in_location_drops_inherited_hsts():
    text = server(
        HSTS + "\n        add_header X-Frame-Options DENY;\n"
        "        location /a {\n            add_header Cache-Control no-store;\n        }",
        "listen 443 ssl;",
    )
    f = one(text, "SRV-NGINX-HEADERS-NOT-INHERITED")
    assert facts(f) == (REL, 8, Severity.MEDIUM, CONFIRMED)
    assert f.evidence[0].snippet == "add_header Cache-Control no-store;"
    assert f.evidence[0].data["dropped"] == ["strict-transport-security", "x-frame-options"]
    assert "strict-transport-security, x-frame-options" in f.description
    assert f.title == "add_header in 'location' block silently drops inherited security headers"


def test_location_without_add_header_inherits():
    text = server(HSTS + "\n        location /a {\n            expires 1h;\n        }", "listen 443 ssl;")
    assert hits(text, "SRV-NGINX-HEADERS-NOT-INHERITED") == []


def test_location_repeating_the_header_or_merging_is_clean():
    repeat = server(
        HSTS + "\n        location /a {\n" + "    " + HSTS + "\n            add_header Cache-Control no-store;\n        }",
        "listen 443 ssl;",
    )
    assert hits(repeat, "SRV-NGINX-HEADERS-NOT-INHERITED") == []
    merge = server(
        HSTS + "\n        location /a {\n            add_header_inherit merge;\n"
        "            add_header Cache-Control no-store;\n        }",
        "listen 443 ssl;",
    )
    assert hits(merge, "SRV-NGINX-HEADERS-NOT-INHERITED") == []


def test_add_header_inside_if_block_drops_headers_too():
    text = server(
        HSTS + "\n        location /a {\n            if ($request_method = OPTIONS) {\n"
        "                add_header Access-Control-Max-Age 600;\n            }\n        }",
        "listen 443 ssl;",
    )
    f = one(text, "SRV-NGINX-HEADERS-NOT-INHERITED")
    assert f.evidence[0].line == 8 and f.evidence[0].data["dropped"] == ["strict-transport-security"]
    assert "'if' block" in f.title


def test_hsts_missing_on_tls_server():
    f = one(server("        root /srv;", "listen 443 ssl;"), "SRV-NGINX-NO-HSTS")
    assert facts(f) == (REL, 3, Severity.LOW, CONFIRMED)
    proxied = one(server("        location / { proxy_pass http://app; }", "listen 443 ssl;"), "SRV-NGINX-NO-HSTS")
    assert proxied.status is POTENTIAL  # the application may send the header itself
    assert hits(server(HSTS, "listen 443 ssl;"), "SRV-NGINX-NO-HSTS") == []
    assert hits(server("        root /srv;"), "SRV-NGINX-NO-HSTS") == []  # plain HTTP server


def test_baseline_security_headers():
    f = one(server("        root /srv;"), "SRV-NGINX-MISSING-SECURITY-HEADERS")
    assert facts(f) == (REL, 3, Severity.LOW, POTENTIAL)
    assert f.evidence[0].data["missing"] == [
        "X-Content-Type-Options", "X-Frame-Options or CSP frame-ancestors", "Content-Security-Policy",
    ]
    partial = one(server("        add_header X-Content-Type-Options nosniff;"), "SRV-NGINX-MISSING-SECURITY-HEADERS")
    assert partial.severity is Severity.INFO
    full = server(
        "        add_header X-Content-Type-Options nosniff;\n"
        "        add_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none'\";"
    )
    assert hits(full, "SRV-NGINX-MISSING-SECURITY-HEADERS") == []


def test_port_80_server_without_redirect():
    tls = "    server {\n        listen 443 ssl;\n        server_name a.example;\n    }\n"
    plain = "    server {\n        listen 80;\n        server_name a.example;\n        %s\n    }\n"
    text = "http {\n" + tls + plain % "root /srv;" + "}\n"
    f = one(text, "SRV-NGINX-HTTP-NO-REDIRECT")
    assert facts(f) == (REL, 7, Severity.LOW, CONFIRMED)
    assert f.evidence[0].data["names"] == ["a.example"]
    safe = "http {\n" + tls + plain % "return 301 https://$host$request_uri;" + "}\n"
    assert hits(safe, "SRV-NGINX-HTTP-NO-REDIRECT") == []
    other_name = text.replace("server_name a.example;\n        root", "server_name b.example;\n        root")
    assert hits(other_name, "SRV-NGINX-HTTP-NO-REDIRECT") == []


# -- alias -----------------------------------------------------------------------------------------
def test_alias_off_by_slash_fires():
    f = one(server("        location /static {\n            alias /var/www/static/;\n        }"),
            "SRV-NGINX-ALIAS-TRAVERSAL")
    assert facts(f) == (REL, 6, Severity.HIGH, CONFIRMED)
    assert f.evidence[0].snippet == "alias /var/www/static/;"
    assert f.evidence[0].data == {"location": "/static", "alias": "/var/www/static/"}
    assert f.cwe_ids == ["CWE-22"]


def test_alias_with_matching_slashes_is_clean():
    for loc, alias in (("/static/", "/var/www/static/"), ("/static", "/var/www/static"),
                       ("= /favicon.ico", "/var/www/icons/"), ("~ ^/img/(.*)$", "/var/www/img/")):
        text = server(f"        location {loc} {{\n            alias {alias};\n        }}")
        assert hits(text, "SRV-NGINX-ALIAS-TRAVERSAL") == [], loc


# -- proxy_pass ------------------------------------------------------------------------------------
def proxy(target: str, extra: str = "") -> str:
    return server(f"        location /p/ {{\n            proxy_pass {target};\n{extra}        }}")


def test_proxy_pass_host_from_request_argument_fires():
    f = one(proxy("http://$arg_backend/"), "SRV-NGINX-SSRF-PROXY")
    assert facts(f) == (REL, 6, Severity.HIGH, CONFIRMED)
    assert f.evidence[0].data["variables"] == ["arg_backend"]
    assert f.evidence[0].snippet == "proxy_pass http://$arg_backend/;"
    assert f.cwe_ids == ["CWE-918"]


def test_proxy_pass_host_from_header_set_variable_or_capture_fires():
    assert one(proxy("http://$http_x_backend"), "SRV-NGINX-SSRF-PROXY").evidence[0].data["variables"] == [
        "http_x_backend"]
    via_set = server("        set $target $arg_to;\n        location /p/ {\n            proxy_pass http://$target;\n        }")
    assert one(via_set, "SRV-NGINX-SSRF-PROXY").evidence[0].line == 7
    capture = server("        location ~ ^/go/(?<dest>[^/]+)/ {\n            proxy_pass http://$dest;\n        }")
    assert one(capture, "SRV-NGINX-SSRF-PROXY").evidence[0].data["variables"] == ["dest"]
    numbered = server("        location ~ ^/go/([^/]+)/ {\n            proxy_pass http://$1/;\n        }")
    assert one(numbered, "SRV-NGINX-SSRF-PROXY").evidence[0].data["variables"] == ["1"]


def test_proxy_pass_fixed_host_is_clean_even_with_variable_path():
    for target in ("http://backend", "http://127.0.0.1:8000/", "http://backend$request_uri",
                   "http://backend/$arg_page", "http://backend/?u=$arg_u", "$scheme://backend"):
        found = {f.rule_id for f in analyze(proxy(target))}
        assert "SRV-NGINX-SSRF-PROXY" not in found, target
        assert "SRV-NGINX-PROXY-PASS-HOST-INJECTION" not in found, target


def test_proxy_pass_host_header_is_potential():
    f = one(proxy("http://$host$request_uri"), "SRV-NGINX-PROXY-PASS-HOST-INJECTION")
    assert facts(f) == (REL, 6, Severity.MEDIUM, POTENTIAL)
    assert hits(proxy("http://$host$request_uri"), "SRV-NGINX-SSRF-PROXY") == []


def test_proxy_forwarding_headers():
    f = one(proxy("http://backend", "            proxy_set_header Host $host;\n"), "SRV-NGINX-PROXY-MISSING-HEADERS")
    assert facts(f) == (REL, 6, Severity.INFO, CONFIRMED)
    assert f.evidence[0].data["missing"] == ["X-Forwarded-For", "X-Forwarded-Proto"]
    full = proxy(
        "http://backend",
        "            proxy_set_header Host $host;\n"
        "            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "            proxy_set_header X-Forwarded-Proto $scheme;\n",
    )
    assert hits(full, "SRV-NGINX-PROXY-MISSING-HEADERS") == []


def test_proxy_upstream_tls_verification():
    absent = one(proxy("https://backend.internal"), "SRV-NGINX-PROXY-NO-TLS-VERIFY")
    assert facts(absent) == (REL, 6, Severity.LOW, POTENTIAL)
    assert "directive not set; default is off" in absent.description
    explicit = one(proxy("https://backend.internal", "            proxy_ssl_verify off;\n"),
                   "SRV-NGINX-PROXY-NO-TLS-VERIFY")
    assert facts(explicit) == (REL, 6, Severity.LOW, CONFIRMED)
    assert hits(proxy("https://backend.internal", "            proxy_ssl_verify on;\n"),
                "SRV-NGINX-PROXY-NO-TLS-VERIFY") == []
    assert hits(proxy("http://backend.internal"), "SRV-NGINX-PROXY-NO-TLS-VERIFY") == []


# -- $uri ------------------------------------------------------------------------------------------
def test_uri_in_return_and_rewrite_fires():
    f = one(server("        return 301 https://example.com$uri;"), "SRV-NGINX-CRLF-URI")
    assert facts(f) == (REL, 5, Severity.MEDIUM, CONFIRMED)
    assert f.evidence[0].snippet == "return 301 https://example.com$uri;"
    assert f.cwe_ids == ["CWE-93", "CWE-113"]
    rewrite = one(server("        rewrite ^/old/(.*)$ https://example.com$document_uri permanent;"), "SRV-NGINX-CRLF-URI")
    assert rewrite.evidence[0].line == 5 and rewrite.title.startswith("rewrite uses")
    braces = one(server("        return 302 https://example.com${uri}?x=1;"), "SRV-NGINX-CRLF-URI")
    assert braces.evidence[0].data["value"] == "https://example.com${uri}?x=1"


def test_request_uri_and_lookalike_variables_are_clean():
    for line in ("return 301 https://example.com$request_uri;", "rewrite ^ https://example.com$request_uri permanent;",
                 "return 301 https://example.com/$uri_prefix;", "rewrite ^/$uri/(.*)$ /new/$1 last;",
                 "try_files $uri $uri/ =404;"):
        assert hits(server("        " + line), "SRV-NGINX-CRLF-URI") == [], line


# -- PHP / hidden files / endpoints ----------------------------------------------------------------
def test_php_location_without_existence_check():
    f = one(server("        location ~ \\.php {\n            fastcgi_pass 127.0.0.1:9000;\n        }"),
            "SRV-NGINX-PHP-PATHINFO")
    assert facts(f) == (REL, 6, Severity.MEDIUM, POTENTIAL)
    anchored = one(server("        location ~* \\.(php|php5)$ {\n            fastcgi_pass 127.0.0.1:9000;\n        }"),
                   "SRV-NGINX-PHP-PATHINFO")
    assert anchored.severity is Severity.LOW
    safe = server("        location ~ \\.php$ {\n            try_files $uri =404;\n"
                  "            fastcgi_pass 127.0.0.1:9000;\n        }")
    assert hits(safe, "SRV-NGINX-PHP-PATHINFO") == []


def test_hidden_files_rule():
    f = one(server("        root /var/www/site;"), "SRV-NGINX-HIDDEN-FILES-SERVED")
    assert facts(f) == (REL, 5, Severity.LOW, POTENTIAL)
    assert f.evidence[0].snippet == "root /var/www/site;"
    safe = server("        root /var/www/site;\n        location ~ /\\. {\n            deny all;\n        }")
    assert hits(safe, "SRV-NGINX-HIDDEN-FILES-SERVED") == []
    assert hits(server("        return 204;"), "SRV-NGINX-HIDDEN-FILES-SERVED") == []  # nothing served from disk


def test_stub_status():
    f = one(server("        location /nginx_status {\n            stub_status;\n        }"), "SRV-NGINX-STUB-STATUS-OPEN")
    assert facts(f) == (REL, 6, Severity.LOW, CONFIRMED)
    safe = server("        location /nginx_status {\n            stub_status;\n            allow 127.0.0.1;\n"
                  "            deny all;\n        }")
    assert hits(safe, "SRV-NGINX-STUB-STATUS-OPEN") == []
    loopback = server("        location /nginx_status {\n            stub_status;\n        }", "listen 127.0.0.1:8080;")
    assert hits(loopback, "SRV-NGINX-STUB-STATUS-OPEN") == []


def test_dav_methods():
    f = one(server("        location /up/ {\n            dav_methods PUT DELETE;\n        }"), "SRV-NGINX-DAV-METHODS")
    assert facts(f) == (REL, 6, Severity.HIGH, CONFIRMED)
    assert f.evidence[0].data["methods"] == ["DELETE", "PUT"]
    safe = server("        location /up/ {\n            dav_methods PUT DELETE;\n            auth_basic \"dav\";\n        }")
    assert hits(safe, "SRV-NGINX-DAV-METHODS") == []
    assert hits(server("        location /up/ {\n            dav_methods off;\n        }"), "SRV-NGINX-DAV-METHODS") == []


def test_admin_location_left_open_next_to_restricted_siblings():
    text = server(
        "        location /internal/ {\n            deny all;\n        }\n"
        "        location /admin/ {\n            proxy_pass http://app;\n        }"
    )
    f = one(text, "SRV-NGINX-ALLOW-ALL-ADMIN")
    assert facts(f) == (REL, 8, Severity.LOW, POTENTIAL)
    assert f.confidence is Confidence.LOW
    safe = text.replace("proxy_pass http://app;", "proxy_pass http://app;\n            allow 10.0.0.0/8;\n            deny all;")
    assert hits(safe, "SRV-NGINX-ALLOW-ALL-ADMIN") == []
    lone = server("        location /admin/ {\n            proxy_pass http://app;\n        }")
    assert hits(lone, "SRV-NGINX-ALLOW-ALL-ADMIN") == []  # nothing in the file suggests it should be restricted


# -- fixtures --------------------------------------------------------------------------------------
def test_insecure_fixture_reports_every_rule_at_the_right_line():
    findings = analyze((FIXTURES / "insecure.conf").read_text())
    got = sorted((f.rule_id, f.evidence[0].line, f.severity.value, f.status.value) for f in findings)
    assert got == sorted([
        ("SRV-NGINX-RUN-AS-ROOT", 2, "MEDIUM", "CONFIRMED"),
        ("SRV-NGINX-SERVER-TOKENS", 7, "LOW", "CONFIRMED"),
        ("SRV-NGINX-CLIENT-BODY-UNLIMITED", 8, "LOW", "CONFIRMED"),
        ("SRV-NGINX-MERGE-SLASHES-OFF", 9, "INFO", "CONFIRMED"),
        ("SRV-NGINX-MISSING-SECURITY-HEADERS", 11, "INFO", "POTENTIAL"),
        ("SRV-NGINX-HTTP-NO-REDIRECT", 12, "LOW", "CONFIRMED"),
        ("SRV-NGINX-HIDDEN-FILES-SERVED", 14, "LOW", "POTENTIAL"),
        ("SRV-NGINX-WEAK-TLS-PROTOCOLS", 20, "MEDIUM", "CONFIRMED"),
        ("SRV-NGINX-WEAK-CIPHERS", 21, "MEDIUM", "CONFIRMED"),
        ("SRV-NGINX-HIDDEN-FILES-SERVED", 22, "LOW", "POTENTIAL"),
        ("SRV-NGINX-AUTOINDEX", 23, "MEDIUM", "CONFIRMED"),
        ("SRV-NGINX-ALIAS-TRAVERSAL", 28, "HIGH", "CONFIRMED"),
        ("SRV-NGINX-HEADERS-NOT-INHERITED", 29, "MEDIUM", "CONFIRMED"),
        ("SRV-NGINX-CRLF-URI", 33, "MEDIUM", "CONFIRMED"),
        ("SRV-NGINX-SSRF-PROXY", 37, "HIGH", "CONFIRMED"),
        ("SRV-NGINX-PROXY-MISSING-HEADERS", 37, "INFO", "CONFIRMED"),
        ("SRV-NGINX-PROXY-PASS-HOST-INJECTION", 41, "MEDIUM", "POTENTIAL"),
        ("SRV-NGINX-PROXY-NO-TLS-VERIFY", 41, "LOW", "POTENTIAL"),
        ("SRV-NGINX-PROXY-MISSING-HEADERS", 41, "INFO", "CONFIRMED"),
        ("SRV-NGINX-STUB-STATUS-OPEN", 45, "LOW", "CONFIRMED"),
        ("SRV-NGINX-DAV-METHODS", 49, "HIGH", "CONFIRMED"),
        ("SRV-NGINX-PHP-PATHINFO", 53, "MEDIUM", "POTENTIAL"),
    ])
    dropped = next(f for f in findings if f.rule_id == "SRV-NGINX-HEADERS-NOT-INHERITED")
    assert dropped.evidence[0].data["dropped"] == ["strict-transport-security", "x-content-type-options"]
    ciphers = next(f for f in findings if f.rule_id == "SRV-NGINX-WEAK-CIPHERS")
    assert ciphers.evidence[0].data["weak_classes"] == ["3DES", "DES", "EXPORT", "MD5", "RC4"]


def test_hardened_fixture_has_no_findings():
    findings = analyze((FIXTURES / "hardened.conf").read_text())
    assert [(f.rule_id, f.evidence[0].line) for f in findings] == []
