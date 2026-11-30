"""NGINX configuration parser: tokenizer edge cases, blocks, includes and syntax errors."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnix.scanners.server_config.includes import FsIncludeLoader
from vulnix.scanners.server_config.nginx_parser import ParseError, effective, effective_value, parse_nginx


def _read(path: Path) -> str | None:
    return path.read_text(encoding="utf-8")


def _loader(root: Path, config_dir: Path | None = None) -> FsIncludeLoader:
    return FsIncludeLoader(root, config_dir or root, _read)


def test_directives_blocks_and_line_numbers():
    tree = parse_nginx("user www-data;\nevents {}\nhttp {\n    server {\n        listen 443 ssl;\n    }\n}\n", "nginx.conf")
    assert [d.name for d in tree.directives] == ["user", "events", "http"]
    user, events, http = tree.directives
    assert (user.args, user.block, user.line, user.file) == (["www-data"], None, 1, "nginx.conf")
    assert (events.block, events.line) == ([], 2)
    server = http.block[0]
    assert (server.name, server.line, server.parent) == ("server", 4, http)
    listen = server.block[0]
    assert (listen.name, listen.args, listen.line) == ("listen", ["443", "ssl"], 5)
    assert listen.text == "listen 443 ssl;"
    assert server.text == "server { ... }"
    assert listen.enclosing("http") is http


def test_block_brace_glued_to_the_name():
    tree = parse_nginx("events{}\nhttp{server{listen 80;}}\n")
    assert [d.name for d in tree.directives] == ["events", "http"]
    assert tree.directives[0].block == []
    assert tree.find("listen")[0].args == ["80"]


def test_regex_location_with_alternation_group():
    tree = parse_nginx("location ~* \\.(php|php5)$ {\n    fastcgi_pass unix:/run/php.sock;\n}\n")
    loc = tree.directives[0]
    assert loc.args == ["~*", "\\.(php|php5)$"]
    assert [d.name for d in loc.block] == ["fastcgi_pass"]
    assert loc.block[0].line == 2


def test_regex_location_with_brace_quantifier():
    tree = parse_nginx("location ~ ^/a{2,3}$ {\n    return 204;\n}\nlocation ~ ^/\\d{4}/x{2,}$ { return 200; }\n")
    first, second = tree.directives
    assert first.args == ["~", "^/a{2,3}$"]
    assert [(d.name, d.args) for d in first.block] == [("return", ["204"])]
    assert second.args == ["~", "^/\\d{4}/x{2,}$"]
    assert second.block[0].args == ["200"]


def test_quoted_semicolons_and_braces_stay_inside_the_argument():
    text = (
        'add_header X-Test "a; b { c }" always;\n'
        "add_header X-Other 'it''s; }';\n"
        'return 200 "say \\"hi\\"; {ok}";\n'
        'location ~ "^/v\\d{1,2}/(a|b)$" { return 204; }\n'
    )
    tree = parse_nginx(text)
    a, b, c, loc = tree.directives
    assert a.args == ["X-Test", "a; b { c }", "always"]
    assert b.args == ["X-Other", "it", "s; }"]
    assert c.args == ["200", 'say "hi"; {ok}']
    assert loc.args == ["~", "^/v\\d{1,2}/(a|b)$"]
    assert loc.block[0].line == 4
    assert a.text == 'add_header X-Test "a; b { c }" always;'


def test_comments_containing_braces_and_semicolons_are_ignored():
    text = (
        "# server { listen 80; }\n"
        "server {   # opening { brace in a comment\n"
        "    listen 80; # } not a closing brace\n"
        "    # }\n"
        "    server_name a#b.example;\n"
        "}\n"
    )
    tree = parse_nginx(text)
    assert len(tree.directives) == 1
    server = tree.directives[0]
    assert [(d.name, d.args, d.line) for d in server.block] == [
        ("listen", ["80"], 3), ("server_name", ["a#b.example"], 5),
    ]


def test_map_block_is_a_table_and_if_block_holds_directives():
    text = (
        "map $http_upgrade $connection_upgrade {\n"
        "    default upgrade;\n"
        "    ''      close;\n"
        "    ~^(?<v>\\d+)$ $v;\n"
        "}\n"
        "server {\n"
        "    if ($request_method = POST) {\n"
        "        return 405;\n"
        "    }\n"
        "    if ($http_user_agent ~* \"bot{1,2}\") { return 403; }\n"
        "}\n"
    )
    tree = parse_nginx(text)
    table = tree.directives[0]
    assert table.args == ["$http_upgrade", "$connection_upgrade"]
    assert [(e.name, e.args) for e in table.block] == [
        ("default", ["upgrade"]), ("", ["close"]), ("~^(?<v>\\d+)$", ["$v"]),
    ]
    assert tree.find("default") == []  # table entries are not walked as directives
    first_if, second_if = tree.directives[1].find("if")
    assert first_if.args == ["($request_method", "=", "POST)"]
    assert [(d.name, d.args, d.line) for d in first_if.block] == [("return", ["405"], 8)]
    assert second_if.args == ["($http_user_agent", "~*", "bot{1,2}", ")"]
    assert [r.args for r in tree.find("return")] == [["405"], ["403"]]


def test_variable_in_braces_and_lua_block():
    text = (
        "set $target ${scheme}://backend;\n"
        "location /lua {\n"
        "    content_by_lua_block {\n"
        "        local t = { a = \"}\" } -- } comment\n"
        "        ngx.say(t.a)\n"
        "    }\n"
        "    return 204;\n"
        "}\n"
    )
    tree = parse_nginx(text)
    assert tree.directives[0].args == ["$target", "${scheme}://backend"]
    loc = tree.directives[1]
    assert [(d.name, d.line) for d in loc.block] == [("content_by_lua_block", 3), ("return", 7)]


def test_effective_follows_nginx_inheritance():
    text = (
        "http {\n"
        "    add_header X-A 1;\n"
        "    server_tokens off;\n"
        "    server {\n"
        "        location /a { add_header X-B 2; }\n"
        "        location /b { }\n"
        "    }\n"
        "}\n"
    )
    tree = parse_nginx(text)
    loc_a, loc_b = tree.find("location")
    assert [d.args for d in effective(loc_a, "add_header")] == [["X-B", "2"]]
    assert [d.args for d in effective(loc_b, "add_header")] == [["X-A", "1"]]
    assert effective_value(loc_b, "server_tokens") == "off"
    assert effective_value(loc_b, "autoindex", "off") == "off"


@pytest.mark.parametrize(
    ("text", "line", "fragment"),
    [
        ("http {\n    server {\n        listen 80;\n", 2, "never closed"),
        ("http {\n}\n}\n", 3, "unexpected '}'"),
        ("server {\n    listen 80\n}\n", 2, "not terminated"),
        ("events {}\nuser www-data\n", 2, "unexpected end of file"),
        ("server {\n    add_header X \"abc;\n}\n", 2, "unterminated quoted string"),
        ("\n\n{\n}\n", 3, "without a directive name"),
    ],
)
def test_syntax_errors_carry_the_line_number(text, line, fragment):
    with pytest.raises(ParseError) as err:
        parse_nginx(text, "broken.conf")
    assert err.value.line == line
    assert err.value.file == "broken.conf"
    assert fragment in err.value.message
    assert str(err.value).startswith(f"broken.conf:{line}: ")


# -- includes --------------------------------------------------------------------------------------
def test_include_glob_is_merged_in_sorted_order(tmp_path: Path):
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "conf.d" / "b.conf").write_text("server {\n    listen 8082;\n}\n")
    (tmp_path / "conf.d" / "a.conf").write_text("server {\n    listen 8081;\n}\n")
    (tmp_path / "conf.d" / "ignored.txt").write_text("server { listen 9; }\n")
    main = "http {\n    server_tokens off;\n    include conf.d/*.conf;\n}\n"
    tree = parse_nginx(main, "nginx.conf", _loader(tmp_path))
    assert tree.included == ["conf.d/a.conf", "conf.d/b.conf"]
    assert tree.notes == [] and tree.unresolved_includes == []
    listens = tree.find("listen")
    assert [(d.args, d.file, d.line) for d in listens] == [
        (["8081"], "conf.d/a.conf", 2), (["8082"], "conf.d/b.conf", 2),
    ]
    http = tree.directives[0]
    assert listens[0].enclosing("http") is http  # included directives hang below the including block


def test_absolute_include_is_matched_below_the_config_directory_only(tmp_path: Path):
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "conf.d" / "site.conf").write_text("server { listen 8080; }\n")
    (tmp_path / "other.conf").write_text("server { listen 1; }\n")
    tree = parse_nginx(
        "http {\n    include /etc/nginx/conf.d/*.conf;\n    include /etc/nginx/*.conf;\n}\n", "nginx.conf",
        _loader(tmp_path),
    )
    assert tree.included == ["conf.d/site.conf"]
    assert [d.args for d in tree.find("listen")] == [["8080"]]
    # a bare '*.conf' is not guessed: it would pull in unrelated files of the directory
    assert [d.args for d in tree.unresolved_includes] == [["/etc/nginx/*.conf"]]
    assert len(tree.notes) == 1 and "absolute path outside the scan root" in tree.notes[0]


def test_include_outside_the_scan_root_is_refused(tmp_path: Path):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "secret.conf").write_text("server_tokens on;\n")
    (root / "link.conf").symlink_to(tmp_path / "secret.conf")
    text = (
        "include ../secret.conf;\n"
        f"include {tmp_path / 'secret.conf'};\n"
        "include link.conf;\n"
        "include sub/../../secret.conf;\n"
    )
    opened: list[Path] = []

    def read(path: Path) -> str | None:
        opened.append(path)
        return path.read_text()

    tree = parse_nginx(text, "nginx.conf", FsIncludeLoader(root, root, read))
    assert opened == []  # nothing outside (or linking outside) the root was opened
    assert tree.included == []
    assert tree.find("server_tokens") == []
    assert len(tree.unresolved_includes) == 4
    assert "include '../secret.conf' points outside the scan root and was not read" in tree.notes[0]
    assert len(tree.notes) == 4


def test_include_cycle_is_broken(tmp_path: Path):
    (tmp_path / "a.conf").write_text("server_tokens off;\ninclude b.conf;\n")
    (tmp_path / "b.conf").write_text("autoindex off;\ninclude a.conf;\ninclude nginx.conf;\n")
    (tmp_path / "nginx.conf").write_text("include a.conf;\n")
    tree = parse_nginx("include a.conf;\n", "nginx.conf", _loader(tmp_path))
    assert [d.name for d in tree.directives] == ["server_tokens", "autoindex"]
    assert tree.included == ["a.conf", "b.conf"]
    assert [n for n in tree.notes if "include cycle" in n] == [
        "b.conf:2: include cycle through 'a.conf' skipped",
        "b.conf:3: include cycle through 'nginx.conf' skipped",
    ]


def test_syntax_error_in_included_file_is_a_note(tmp_path: Path):
    (tmp_path / "bad.conf").write_text("server {\n    listen 80;\n")
    tree = parse_nginx("include bad.conf;\nserver_tokens off;\n", "nginx.conf", _loader(tmp_path))
    assert [d.name for d in tree.directives] == ["server_tokens"]
    assert tree.notes == [
        "included file skipped, syntax error: bad.conf:1: unbalanced braces: block opened here is never closed"
    ]


def test_include_without_loader_stays_unresolved():
    tree = parse_nginx("include mime.types;\n", "nginx.conf")
    assert [d.args for d in tree.unresolved_includes] == [["mime.types"]]
    assert tree.notes == ["nginx.conf:1: include 'mime.types' not resolved (no loader)"]
