"""Apache httpd configuration parser: sections, continuation lines, quoting, includes and syntax errors."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnix.scanners.server_config.apache_parser import ParseError, module_name, parse_apache
from vulnix.scanners.server_config.includes import FsIncludeLoader


def _loader(root: Path, config_dir: Path | None = None) -> FsIncludeLoader:
    return FsIncludeLoader(root, config_dir or root, lambda p: p.read_text(encoding="utf-8"))


NESTED = """\
ServerRoot "/etc/apache2"
# <VirtualHost *:1> in a comment is ignored
<VirtualHost *:443>
    ServerName shop.example.com
    <IfModule mod_ssl.c>
        SSLEngine on
        <IfDefine STRICT>
            SSLProtocol -all +TLSv1.3
        </IfDefine>
    </IfModule>
    <Directory "/var/www/my site">
        Options -Indexes
        <FilesMatch "\\.(env|ini)$">
            Require all denied
        </FilesMatch>
    </Directory>
</VirtualHost>
"""


def test_nested_sections_and_line_numbers():
    tree = parse_apache(NESTED, "apache2.conf", kind="main")
    assert tree.kind == "main" and tree.file == "apache2.conf"
    root_items = tree.root.children
    assert [(n.name, n.is_section, n.line) for n in root_items] == [
        ("ServerRoot", False, 1), ("VirtualHost", True, 3),
    ]
    assert root_items[0].args == ["/etc/apache2"]
    vhost = root_items[1]
    assert vhost.args == ["*:443"] and vhost.text == "<VirtualHost *:443>"
    assert [(n.name, n.line) for n in vhost.children] == [("ServerName", 4), ("IfModule", 5), ("Directory", 11)]
    directory = vhost.children[2]
    assert directory.args == ["/var/www/my site"]
    assert directory.text == '<Directory "/var/www/my site">'
    files = directory.children[1]
    assert (files.name, files.args, files.line, files.parent) == ("FilesMatch", ["\\.(env|ini)$"], 13, directory)
    assert [(n.name, n.args, n.line) for n in files.children] == [("Require", ["all", "denied"], 14)]


def test_conditional_sections_are_transparent_but_recorded():
    tree = parse_apache(NESTED, "apache2.conf")
    vhost = tree.find_sections("VirtualHost")[0]
    # SSLEngine sits inside <IfModule>, SSLProtocol inside <IfModule><IfDefine>: both count as vhost directives
    assert [d.line for d in vhost.directives("SSLEngine")] == [6]
    (protocol,) = vhost.directives("sslprotocol")  # names are case-insensitive
    assert protocol.args == ["-all", "+TLSv1.3"] and protocol.line == 8
    assert protocol.conditions == ["IfModule mod_ssl.c", "IfDefine STRICT"]
    assert protocol.scope is vhost
    assert [s.name for s in vhost.sections("Directory")] == ["Directory"]
    assert tree.find("Require")[0].scope.name == "FilesMatch"
    assert [n.name for n in tree.find_sections("IfModule", "IfDefine")] == ["IfModule", "IfDefine"]


def test_backslash_continuation_joins_lines_and_keeps_the_first_line_number():
    text = (
        "SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256:\\\n"
        "ECDHE-RSA-AES256-GCM-SHA384\n"
        "Options \\\n"
        "    -Indexes \\\n"
        "    +FollowSymLinks\n"
        "ServerTokens Prod\n"
    )
    tree = parse_apache(text)
    assert [(n.name, n.args, n.line) for n in tree.root.children] == [
        ("SSLCipherSuite", ["ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384"], 1),
        ("Options", ["-Indexes", "+FollowSymLinks"], 3),
        ("ServerTokens", ["Prod"], 6),
    ]


def test_quoted_arguments():
    text = (
        'Header always set Content-Security-Policy "default-src \'self\'; img-src *"\n'
        "ErrorDocument 404 'not found # here'\n"
        'CustomLog "logs/access log" "%h \\"%r\\" %>s"\n'
        'SetEnv EMPTY ""\n'
        '<If "%{HTTP_HOST} == \'a.example\'">\n'
        "    Require all denied\n"
        "</If>\n"
    )
    tree = parse_apache(text)
    header, error_doc, log, env, cond = tree.root.children
    assert header.args == ["always", "set", "Content-Security-Policy", "default-src 'self'; img-src *"]
    assert error_doc.args == ["404", "not found # here"]
    assert log.args == ["logs/access log", '%h "%r" %>s']
    assert env.args == ["EMPTY", ""]
    assert env.text == 'SetEnv EMPTY ""'
    assert cond.args == ["%{HTTP_HOST} == 'a.example'"] and cond.is_section
    assert header.text == 'Header always set Content-Security-Policy "default-src \'self\'; img-src *"'


def test_htaccess_is_parsed_as_a_flat_fragment():
    text = "# per-directory rules\nOptions +Indexes\nRewriteEngine On\n<Files \"secret.txt\">\n  Require all denied\n</Files>\n"
    tree = parse_apache(text, "site/.htaccess", kind="htaccess")
    assert tree.kind == "htaccess"
    assert [(n.name, n.line, n.file) for n in tree.root.children] == [
        ("Options", 2, "site/.htaccess"), ("RewriteEngine", 3, "site/.htaccess"), ("Files", 4, "site/.htaccess"),
    ]
    assert tree.root.directives("Options")[0].scope is tree.root


def test_loadmodule_lines_are_tracked():
    text = "LoadModule status_module modules/mod_status.so\n<IfModule !mpm_netware_module>\nLoadModule userdir_module modules/mod_userdir.so\n</IfModule>\n"
    tree = parse_apache(text)
    assert tree.modules == {"status": 1, "userdir": 3}
    assert module_name("mod_userdir.c") == "userdir" and module_name("modules/mod_dav_fs.so") == "dav_fs"


@pytest.mark.parametrize(
    ("text", "line", "fragment"),
    [
        ("<VirtualHost *:80>\n  <Directory />\n  </VirtualHost>\n</Directory>\n", 3, "mismatched closing tag </VirtualHost>"),
        ("ServerTokens Prod\n</Directory>\n", 2, "without an open section"),
        ("ServerTokens Prod\n\n<VirtualHost *:80>\n  ServerName a\n", 3, "never closed"),
        ("<VirtualHost *:80\n</VirtualHost>\n", 1, "missing '>'"),
        ("ServerAdmin \"root@example.com\n", 1, "unterminated quoted argument"),
        ("<>\n", 1, "empty section tag"),
    ],
)
def test_syntax_errors_carry_the_line_number(text, line, fragment):
    with pytest.raises(ParseError) as err:
        parse_apache(text, "httpd.conf")
    assert err.value.line == line and err.value.file == "httpd.conf"
    assert fragment in err.value.message


def test_mismatched_closing_tag_names_the_open_section():
    with pytest.raises(ParseError) as err:
        parse_apache("<Directory />\n    Require all denied\n</Location>\n", "httpd.conf")
    assert str(err.value) == (
        "httpd.conf:3: mismatched closing tag </Location>; <Directory> opened on line 1 is still open"
    )


# -- includes --------------------------------------------------------------------------------------
def test_include_glob_is_merged_inside_the_current_section(tmp_path: Path):
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "conf.d" / "10-ssl.conf").write_text("SSLProtocol all\nLoadModule ssl_module modules/mod_ssl.so\n")
    (tmp_path / "conf.d" / "20-sec.conf").write_text("ServerTokens Prod\n")
    text = "<VirtualHost *:443>\n    Include conf.d/*.conf\n</VirtualHost>\nIncludeOptional missing.d/*.conf\n"
    tree = parse_apache(text, "httpd.conf", _loader(tmp_path), kind="main")
    assert tree.included == ["conf.d/10-ssl.conf", "conf.d/20-sec.conf"]
    vhost = tree.find_sections("VirtualHost")[0]
    assert [(n.name, n.file, n.line) for n in vhost.children] == [
        ("SSLProtocol", "conf.d/10-ssl.conf", 1), ("LoadModule", "conf.d/10-ssl.conf", 2),
        ("ServerTokens", "conf.d/20-sec.conf", 1),
    ]
    assert tree.modules == {"ssl": 2}
    assert [n.args for n in tree.unresolved] == [["missing.d/*.conf"]]
    assert tree.notes == []  # an optional wildcard that matches nothing is normal


def test_include_outside_the_scan_root_is_refused(tmp_path: Path):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "secret.conf").write_text("ServerTokens Full\n")
    tree = parse_apache("Include ../secret.conf\nServerSignature Off\n", "httpd.conf", _loader(root))
    assert tree.find("ServerTokens") == [] and tree.included == []
    assert [n.args for n in tree.unresolved] == [["../secret.conf"]]
    assert tree.notes == ["httpd.conf: include '../secret.conf' points outside the scan root and was not read"]
    assert [n.name for n in tree.root.children] == ["Include", "ServerSignature"]


def test_include_cycle_and_broken_include(tmp_path: Path):
    (tmp_path / "httpd.conf").write_text("Include a.conf\n")
    (tmp_path / "a.conf").write_text("TraceEnable off\nInclude httpd.conf\nInclude bad.conf\n")
    (tmp_path / "bad.conf").write_text("ServerTokens Full\n<Directory />\n")
    tree = parse_apache("Include a.conf\n", "httpd.conf", _loader(tmp_path))
    assert [n.name for n in tree.root.children] == ["TraceEnable"]
    assert tree.notes == [
        "a.conf:2: include cycle through 'httpd.conf' skipped",
        "included file skipped, syntax error: bad.conf:2: section <Directory> is never closed",
    ]


def test_include_without_loader_is_unresolved():
    tree = parse_apache("Include conf.d/*.conf\n", "httpd.conf")
    assert [n.args for n in tree.unresolved] == [["conf.d/*.conf"]]
    assert tree.notes == ["httpd.conf:1: Include 'conf.d/*.conf' not resolved"]
