"""ServerConfigScanner: file detection, include merging without duplicates, root confinement, notes."""

from __future__ import annotations

from pathlib import Path

from vulnix.core.scanner import ScanKind, get_scanner
from vulnix.models import Category, Component, Finding, Severity
from vulnix.scanners.server_config.scanner import ServerConfigScanner, classify

FIXTURES = Path(__file__).parent.parent / "fixtures"


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def located(findings: list[Finding]) -> list[tuple[str, str, int | None]]:
    return sorted((f.rule_id, f.evidence[0].file, f.evidence[0].line) for f in findings)


def techs(ctx) -> dict[str, list[str | None]]:
    return {t.name: [e.file for e in t.evidence] for t in ctx.inventory.technologies}


def test_scanner_is_registered():
    scanner = get_scanner("server-config")
    assert isinstance(scanner, ServerConfigScanner)
    assert (scanner.name, scanner.title, scanner.kind) == (
        "server-config", "Web server configuration audit", ScanKind.CONFIG,
    )


def test_classify():
    nginx_server = "server {\n    listen 80;\n}\n"
    assert classify("nginx.conf", "user www-data;\n") == ("nginx", "main")
    assert classify("deploy/site.conf", nginx_server) == ("nginx", "fragment")
    assert classify("deploy/full.conf", "events {}\nhttp {\n}\n") == ("nginx", "main")
    assert classify("etc/nginx/sites-available/default", nginx_server) == ("nginx", "fragment")
    assert classify("sites-enabled/shop", nginx_server) == ("nginx", "fragment")
    assert classify("conf.d/gzip.conf", "gzip on;\n") is None  # no server/http block: only useful when included
    assert classify("docs/notes.txt", nginx_server) is None
    assert classify("httpd.conf", "ServerRoot /etc/httpd\n") == ("apache", "main")
    assert classify("etc/apache2/apache2.conf", "") == ("apache", "main")
    assert classify("www/.htaccess", "Options -Indexes\n") == ("apache", "htaccess")
    assert classify("vhost.conf", "<VirtualHost *:80>\n</VirtualHost>\n") == ("apache", "fragment")
    assert classify("mods.conf", "LoadModule ssl_module modules/mod_ssl.so\n") == ("apache", "fragment")
    assert classify("dirs.conf", "  <Directory />\n  </Directory>\n") == ("apache", "fragment")
    assert classify("apache2/conf-enabled/security.conf", "ServerTokens OS\n") == ("apache", "fragment")
    assert classify("httpd/conf.d/ssl.conf", "SSLProtocol all\n") == ("apache", "fragment")
    assert classify("apache2/sites-available/000-default", "ServerName a\n") == ("apache", "fragment")
    assert classify("apache2/magic", "0 string x\n") is None
    assert classify("app/settings.conf", "[section]\nkey = value\n") is None
    assert classify("redis.conf", "bind 127.0.0.1\n") is None


async def test_nginx_tree_is_merged_once_without_duplicates(tmp_path, source_ctx):
    write(tmp_path, "nginx/nginx.conf",
          "user www-data;\nevents {}\nhttp {\n    server_tokens off;\n    include conf.d/*.conf;\n"
          "    include /etc/nginx/sites-enabled/*;\n}\n")
    write(tmp_path, "nginx/conf.d/tls.conf", "ssl_protocols TLSv1 TLSv1.2;\n")
    write(tmp_path, "nginx/sites-enabled/shop",
          "server {\n    listen 80;\n    autoindex on;\n    location /static {\n        alias /srv/static/;\n    }\n}\n")
    ctx = source_ctx(tmp_path)
    findings = await ServerConfigScanner().run(ctx)
    assert located(findings) == [
        ("SRV-NGINX-ALIAS-TRAVERSAL", "nginx/sites-enabled/shop", 5),
        ("SRV-NGINX-AUTOINDEX", "nginx/sites-enabled/shop", 3),
        ("SRV-NGINX-MISSING-SECURITY-HEADERS", "nginx/sites-enabled/shop", 1),
        ("SRV-NGINX-WEAK-TLS-PROTOCOLS", "nginx/conf.d/tls.conf", 1),
    ]
    # every finding belongs to the merged tree of the main file; nothing was analysed standalone as well
    assert {f.target for f in findings} == {"nginx/nginx.conf"}
    assert all(f.category is Category.SERVER_CONFIG and f.component is Component.SERVER for f in findings)
    assert techs(ctx) == {"NGINX": ["nginx/nginx.conf"]}
    tech = ctx.inventory.technologies[0]
    assert (tech.category, tech.version, tech.evidence[0].source) == ("server", None, "config")
    assert ctx.inventory.notes == []


async def test_fragment_that_no_main_file_includes_is_analysed_on_its_own(tmp_path, source_ctx):
    write(tmp_path, "nginx/nginx.conf", "events {}\nhttp {\n    server_tokens off;\n    include sites-enabled/*;\n}\n")
    write(tmp_path, "nginx/sites-enabled/on", "server {\n    listen 80;\n    autoindex on;\n}\n")
    write(tmp_path, "nginx/sites-available/off", "server {\n    listen 81;\n    autoindex on;\n}\n")
    ctx = source_ctx(tmp_path)
    findings = [f for f in await ServerConfigScanner().run(ctx) if f.rule_id == "SRV-NGINX-AUTOINDEX"]
    assert sorted((f.target, f.evidence[0].file, f.evidence[0].line) for f in findings) == [
        ("nginx/nginx.conf", "nginx/sites-enabled/on", 3),
        ("nginx/sites-available/off", "nginx/sites-available/off", 3),
    ]
    assert techs(ctx) == {"NGINX": ["nginx/nginx.conf", "nginx/sites-available/off"]}


async def test_fragment_includes_resolve_against_the_main_config_directory(tmp_path, source_ctx):
    write(tmp_path, "nginx/nginx.conf", "events {}\nhttp {\n    server_tokens off;\n}\n")
    write(tmp_path, "nginx/snippets/tls.conf", "ssl_protocols TLSv1;\n")
    write(tmp_path, "nginx/sites-available/shop", "server {\n    listen 443 ssl;\n    include snippets/tls.conf;\n}\n")
    findings = await ServerConfigScanner().run(source_ctx(tmp_path))
    weak = [f for f in findings if f.rule_id == "SRV-NGINX-WEAK-TLS-PROTOCOLS"]
    assert [(f.target, f.evidence[0].file, f.evidence[0].line) for f in weak] == [
        ("nginx/sites-available/shop", "nginx/snippets/tls.conf", 1),
    ]


async def test_include_never_reads_outside_the_scan_root(tmp_path, source_ctx):
    root = tmp_path / "root"
    write(tmp_path, "outside.conf", "server {\n    autoindex on;\n}\n")
    write(tmp_path, "etc/nginx/conf.d/outside2.conf", "server {\n    autoindex on;\n}\n")
    write(root, "nginx.conf",
          f"events {{}}\nhttp {{\n    server_tokens off;\n    include ../outside.conf;\n"
          f"    include {tmp_path}/etc/nginx/conf.d/*.conf;\n}}\n")
    (root / "link.conf").symlink_to(tmp_path / "outside.conf")
    ctx = source_ctx(root)
    findings = await ServerConfigScanner().run(ctx)
    assert findings == []
    assert ctx.inventory.notes == [
        "server-config: nginx.conf: include '../outside.conf' points outside the scan root and was not read",
        (f"server-config: nginx.conf: include '{tmp_path}/etc/nginx/conf.d/*.conf' is an absolute path outside "
        "the scan root; no matching file was found under the configuration directory"),
    ]


async def test_unparsable_file_adds_a_note_and_the_scan_continues(tmp_path, source_ctx):
    write(tmp_path, "a/nginx.conf", "http {\n    server {\n        listen 80;\n")
    write(tmp_path, "b/nginx.conf", "user root;\nevents {}\n")
    write(tmp_path, "c/httpd.conf", "<VirtualHost *:80>\n</Directory>\n")
    ctx = source_ctx(tmp_path)
    findings = await ServerConfigScanner().run(ctx)
    assert located(findings) == [("SRV-NGINX-RUN-AS-ROOT", "b/nginx.conf", 1)]
    assert ctx.inventory.notes == [
        ("server-config: skipped a/nginx.conf (could not parse: a/nginx.conf:2: unbalanced braces: block opened "
        "here is never closed)"),
        ("server-config: skipped c/httpd.conf (could not parse: c/httpd.conf:2: mismatched closing tag "
        "</Directory>; <VirtualHost> opened on line 1 is still open)"),
    ]
    assert techs(ctx) == {"NGINX": ["b/nginx.conf"]}  # only files that were actually analysed count


async def test_apache_main_config_with_includes_and_htaccess(tmp_path, source_ctx):
    write(tmp_path, "apache2/apache2.conf",
          "ServerTokens Prod\nTraceEnable off\nIncludeOptional conf-enabled/*.conf\n"
          "IncludeOptional sites-enabled/*.conf\n")
    write(tmp_path, "apache2/conf-enabled/security.conf", "ServerSignature On\n")
    write(tmp_path, "apache2/sites-enabled/000-default.conf",
          "<VirtualHost *:80>\n    <Directory /var/www/html>\n        Options Indexes FollowSymLinks\n"
          "    </Directory>\n</VirtualHost>\n")
    write(tmp_path, "www/.htaccess", "Options +Indexes\n")
    ctx = source_ctx(tmp_path)
    findings = await ServerConfigScanner().run(ctx)
    assert located(findings) == [
        ("SRV-APACHE-FOLLOWSYMLINKS", "apache2/sites-enabled/000-default.conf", 3),
        ("SRV-APACHE-INDEXES", "apache2/sites-enabled/000-default.conf", 3),
        ("SRV-APACHE-INDEXES", "www/.htaccess", 1),
        ("SRV-APACHE-MISSING-SECURITY-HEADERS", "apache2/sites-enabled/000-default.conf", 1),
        ("SRV-APACHE-SERVER-SIGNATURE", "apache2/conf-enabled/security.conf", 1),
    ]
    by_file = {f.evidence[0].file: f.target for f in findings}
    assert by_file == {
        "apache2/sites-enabled/000-default.conf": "apache2/apache2.conf",
        "apache2/conf-enabled/security.conf": "apache2/apache2.conf",
        "www/.htaccess": "www/.htaccess",
    }
    assert techs(ctx) == {"Apache HTTP Server": ["apache2/apache2.conf", "www/.htaccess"]}
    assert ctx.inventory.notes == []


async def test_httpd_conf_in_conf_directory_resolves_includes_from_the_server_root(tmp_path, source_ctx):
    write(tmp_path, "httpd/conf/httpd.conf", "ServerTokens Prod\nTraceEnable off\nInclude conf.d/*.conf\n")
    write(tmp_path, "httpd/conf.d/ssl.conf", "SSLProtocol all\n")
    findings = await ServerConfigScanner().run(source_ctx(tmp_path))
    assert sorted((f.rule_id, f.target, f.evidence[0].file, f.evidence[0].line) for f in findings) == [
        ("SRV-APACHE-MISSING-SECURITY-HEADERS", "httpd/conf/httpd.conf", "httpd/conf/httpd.conf", 1),
        ("SRV-APACHE-WEAK-TLS-PROTOCOLS", "httpd/conf/httpd.conf", "httpd/conf.d/ssl.conf", 1),
    ]


async def test_single_file_root(tmp_path, source_ctx):
    write(tmp_path, "sibling.conf", "autoindex on;\n")
    path = write(tmp_path, "edge.conf",
                 "events {}\nhttp {\n    server_tokens on;\n    include sibling.conf;\n    server { listen 80; }\n}\n")
    ctx = source_ctx(path)
    findings = await ServerConfigScanner().run(ctx)
    assert located(findings) == [
        ("SRV-NGINX-MISSING-SECURITY-HEADERS", "edge.conf", 5),
        ("SRV-NGINX-SERVER-TOKENS", "edge.conf", 3),
    ]
    assert {f.target for f in findings} == {"edge.conf"}
    assert len(ctx.inventory.notes) == 1
    assert ctx.inventory.notes[0].startswith("server-config: edge.conf: include 'sibling.conf' not read")
    assert techs(ctx) == {"NGINX": ["edge.conf"]}


async def test_single_apache_file_with_unusual_name(tmp_path, source_ctx):
    path = write(tmp_path, "vhost.txt", "<VirtualHost *:443>\n    SSLEngine on\n    SSLProtocol all\n</VirtualHost>\n")
    ctx = source_ctx(path)
    findings = await ServerConfigScanner().run(ctx)
    assert ("SRV-APACHE-WEAK-TLS-PROTOCOLS", "vhost.txt", 3) in located(findings)
    assert techs(ctx) == {"Apache HTTP Server": ["vhost.txt"]}


async def test_unrelated_and_excluded_files_are_ignored(tmp_path, source_ctx, settings):
    write(tmp_path, "app/settings.conf", "[server]\nautoindex = on\n")
    write(tmp_path, "README.md", "server {\n    autoindex on;\n}\n")
    write(tmp_path, "node_modules/pkg/nginx.conf", "user root;\n")
    assert "node_modules" in settings.excludes
    ctx = source_ctx(tmp_path)
    assert await ServerConfigScanner().run(ctx) == []
    assert ctx.inventory.technologies == [] and ctx.inventory.notes == []


async def test_fixture_directory_hardened_files_have_nothing_above_info(source_ctx):
    ctx = source_ctx(FIXTURES / "server_config")
    findings = await ServerConfigScanner().run(ctx)
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        by_file.setdefault(f.evidence[0].file, []).append(f)
    assert sorted(by_file) == ["apache/hardened.conf", "apache/insecure.conf", "nginx/insecure.conf"]
    assert [(f.rule_id, f.severity) for f in by_file["apache/hardened.conf"]] == [
        ("SRV-APACHE-FOLLOWSYMLINKS", Severity.INFO),
    ]
    assert len(by_file["nginx/insecure.conf"]) == 22
    assert len(by_file["apache/insecure.conf"]) == 20
    assert techs(ctx) == {
        "Apache HTTP Server": ["apache/hardened.conf", "apache/insecure.conf"],
        "NGINX": ["nginx/hardened.conf", "nginx/insecure.conf"],
    }


async def test_vulnerable_app_nginx_fixture(source_ctx):
    ctx = source_ctx(FIXTURES / "vulnerable_app" / "infra" / "nginx")
    findings = await ServerConfigScanner().run(ctx)
    got = {(f.rule_id, f.evidence[0].line, f.severity) for f in findings}
    assert {
        ("SRV-NGINX-RUN-AS-ROOT", 1, Severity.MEDIUM),
        ("SRV-NGINX-SERVER-TOKENS", 4, Severity.LOW),
        ("SRV-NGINX-WEAK-TLS-PROTOCOLS", 8, Severity.MEDIUM),
        ("SRV-NGINX-AUTOINDEX", 10, Severity.MEDIUM),
        ("SRV-NGINX-ALIAS-TRAVERSAL", 13, Severity.HIGH),
    } <= got
    assert {f.evidence[0].file for f in findings} == {"nginx.conf"}
