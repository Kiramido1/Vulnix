"""The built-in HCL parser. Expected values are hand-written."""

import json

import pytest

from vulnix.scanners.infrastructure.hcl import Block, Expr, ParseError, parse_hcl


def only(text) -> Block:
    blocks = parse_hcl(text)
    assert len(blocks) == 1
    return blocks[0]


def test_block_labels_attributes_and_lines():
    text = (
        'resource "aws_instance" "web" {\n'
        '  ami           = "ami-123"\n'
        "  count         = 2\n"
        "  ratio         = 0.5\n"
        "  big           = 1e3\n"
        "  offset        = -4\n"
        "  monitoring    = true\n"
        "  ebs_optimized = false\n"
        "  key_name      = null\n"
        "}\n"
    )
    b = only(text)
    assert (b.type, b.labels, b.line) == ("resource", ["aws_instance", "web"], 1)
    assert b.attrs == {"ami": "ami-123", "count": 2, "ratio": 0.5, "big": 1000.0, "offset": -4,
                       "monitoring": True, "ebs_optimized": False, "key_name": None}
    assert b.attr_lines == {"ami": 2, "count": 3, "ratio": 4, "big": 5, "offset": 6, "monitoring": 7,
                            "ebs_optimized": 8, "key_name": 9}
    assert b.blocks == []


def test_nested_blocks():
    text = (
        'resource "aws_security_group" "web" {\n'
        '  name = "web"\n'
        "\n"
        "  ingress {\n"
        "    from_port = 22\n"
        "    to_port   = 22\n"
        "  }\n"
        "  ingress { from_port = 443 }\n"
        "  lifecycle {\n"
        "    precondition {\n"
        '      error_message = "x"\n'
        "    }\n"
        "  }\n"
        "}\n"
        "\n"
        "terraform {\n"
        '  backend "s3" {\n'
        '    bucket = "state"\n'
        "  }\n"
        "}\n"
    )
    sg, tf = parse_hcl(text)
    assert [(c.type, c.labels, c.line) for c in sg.blocks] == [("ingress", [], 4), ("ingress", [], 8), ("lifecycle", [], 9)]
    assert sg.blocks[0].attrs == {"from_port": 22, "to_port": 22} and sg.blocks[0].attr_lines == {"from_port": 5, "to_port": 6}
    assert sg.blocks[1].attrs == {"from_port": 443}
    inner = sg.blocks[2].blocks[0]
    assert (inner.type, inner.line, inner.attrs) == ("precondition", 10, {"error_message": "x"})
    assert (tf.type, tf.line) == ("terraform", 16)
    assert (tf.blocks[0].type, tf.blocks[0].labels, tf.blocks[0].attrs, tf.blocks[0].line) == (
        "backend", ["s3"], {"bucket": "state"}, 17)


def test_heredoc_plain_and_indented():
    text = (
        'resource "x" "y" {\n'
        "  plain = <<EOF\n"
        "line one\n"
        "  indented two\n"
        "EOF\n"
        "  after_plain = 1\n"
        "  stripped = <<-EOT\n"
        "    first\n"
        "      second\n"
        "    EOT\n"
        "  after_stripped = 2\n"
        "}\n"
    )
    b = only(text)
    assert b.attrs["plain"] == "line one\n  indented two\n"
    assert b.attrs["stripped"] == "first\n  second\n"
    assert b.attr_lines == {"plain": 2, "after_plain": 6, "stripped": 7, "after_stripped": 11}


def test_heredoc_keeps_interpolation_quotes_and_comment_markers():
    text = 'x = <<EOF\n# not a comment "quoted ${var.name}\n// neither /* nor this\nEOF\ny = 1\n'
    root = only(text)
    assert root.type == ""
    assert root.attrs == {"x": '# not a comment "quoted ${var.name}\n// neither /* nor this\n', "y": 1}
    assert root.attr_lines == {"x": 1, "y": 5}


def test_json_iam_policy_inside_heredoc():
    text = (
        'resource "aws_iam_policy" "admin" {\n'
        '  name   = "admin"\n'
        "  policy = <<POLICY\n"
        "{\n"
        '  "Version": "2012-10-17",\n'
        '  "Statement": [\n'
        '    {"Effect": "Allow", "Action": "*", "Resource": "*"}\n'
        "  ]\n"
        "}\n"
        "POLICY\n"
        '  path = "/"\n'
        "}\n"
    )
    b = only(text)
    policy = json.loads(b.attrs["policy"])
    assert policy == {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    assert b.attr_lines == {"name": 2, "policy": 3, "path": 11}


def test_string_interpolation_is_kept_verbatim():
    text = (
        'a = "${var.prefix}-web"\n'
        'b = "plain"\n'
        'c = "${lookup(var.tags, "Name", "none")}-x"\n'
        'd = "%{ if var.on }yes%{ endif }"\n'
        'e = "cost: $${literal} 100%"\n'
        'f = "esc \\"q\\" \\\\ tab\\there"\n'
        'g = "${var.map["key"]}}"\n'
    )
    root = only(text)
    assert root.attrs == {
        "a": "${var.prefix}-web",
        "b": "plain",
        "c": '${lookup(var.tags, "Name", "none")}-x',
        "d": "%{ if var.on }yes%{ endif }",
        "e": "cost: $${literal} 100%",
        "f": 'esc "q" \\ tab\there',
        "g": '${var.map["key"]}}',
    }


def test_references_and_expressions_are_opaque():
    text = (
        "a = var.db_password\n"
        "b = aws_vpc.main.id\n"
        "c = var.enabled ? 1 : 0\n"
        "d = [for s in var.list : upper(s)]\n"
        "e = local.a + 2\n"
        "f = module.x.out[0]\n"
        "g = !var.flag\n"
    )
    root = only(text)
    assert {k: (type(v), v.raw, v.func) for k, v in root.attrs.items()} == {
        "a": (Expr, "var.db_password", None),
        "b": (Expr, "aws_vpc.main.id", None),
        "c": (Expr, "var.enabled ? 1 : 0", None),
        "d": (Expr, "[for s in var.list : upper(s)]", None),
        "e": (Expr, "local.a + 2", None),
        "f": (Expr, "module.x.out[0]", None),
        "g": (Expr, "!var.flag", None),
    }


def test_function_call_keeps_name_and_parsed_arguments():
    text = (
        "policy = jsonencode({\n"
        '  Version = "2012-10-17"\n'
        "  Statement = [{\n"
        '    Effect   = "Allow"\n'
        '    Action   = ["s3:GetObject", "*"]\n'
        '    Resource = "*"\n'
        "  }]\n"
        "})\n"
        'name = format("%s-%d", var.name, 3)\n'
        'body = file("${path.module}/x.json")\n'
    )
    root = only(text)
    policy = root.attrs["policy"]
    assert isinstance(policy, Expr) and policy.func == "jsonencode"
    assert policy.args == [{"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": "*"}]}]
    name = root.attrs["name"]
    assert name.func == "format" and name.args[0] == "%s-%d" and name.args[2] == 3
    assert isinstance(name.args[1], Expr) and name.args[1].raw == "var.name"
    assert root.attrs["body"].func == "file" and root.attrs["body"].args == ["${path.module}/x.json"]
    assert root.attr_lines == {"policy": 1, "name": 9, "body": 10}


def test_lists_and_maps():
    text = (
        'cidrs = ["10.0.0.0/8", "0.0.0.0/0"]\n'
        "ports = [\n"
        "  22,\n"
        "  443,\n"
        "]\n"
        "empty = []\n"
        "tags = {\n"
        '  Name = "web"\n'
        '  "quoted-key" = 1\n'
        "  nested = { a = true, b = [1, 2] }\n"
        '  colon : "ok"\n'
        "  ref = var.x\n"
        "}\n"
        "none = {}\n"
        'mixed = [{ a = 1 }, "s", var.y, [1]]\n'
    )
    root = only(text)
    a = root.attrs
    assert a["cidrs"] == ["10.0.0.0/8", "0.0.0.0/0"]
    assert a["ports"] == [22, 443] and a["empty"] == [] and a["none"] == {}
    assert {k: v for k, v in a["tags"].items() if k != "ref"} == {
        "Name": "web", "quoted-key": 1, "nested": {"a": True, "b": [1, 2]}, "colon": "ok"}
    assert isinstance(a["tags"]["ref"], Expr) and a["tags"]["ref"].raw == "var.x"
    assert a["mixed"][0] == {"a": 1} and a["mixed"][1] == "s" and a["mixed"][3] == [1]
    assert isinstance(a["mixed"][2], Expr)
    assert root.attr_lines == {"cidrs": 1, "ports": 2, "empty": 6, "tags": 7, "none": 14, "mixed": 15}


def test_comments_in_odd_places():
    text = (
        "# leading hash comment\n"
        "// leading slash comment\n"
        "/* block\n"
        "   comment over\n"
        "   three lines */\n"
        'resource "aws_s3_bucket" "b" { # trailing after brace\n'
        '  bucket = "name" // trailing after value\n'
        '  acl = /* inline */ "private"\n'
        "  /* between attributes */\n"
        "  tags = {\n"
        "    # inside a map\n"
        '    Name = "x" # after map entry\n'
        "  }\n"
        "  list = [\n"
        "    1, // after item\n"
        "    /* before item */ 2,\n"
        "    # only a comment line\n"
        "  ]\n"
        '  url = "http://example.com/#frag" # the // and # inside the string are not comments\n'
        "  nested { /* empty */ }\n"
        "} // after closing brace\n"
        "# trailing comment without newline"
    )
    b = only(text)
    assert (b.type, b.labels, b.line) == ("resource", ["aws_s3_bucket", "b"], 6)
    assert b.attrs == {"bucket": "name", "acl": "private", "tags": {"Name": "x"}, "list": [1, 2],
                       "url": "http://example.com/#frag"}
    assert b.attr_lines == {"bucket": 7, "acl": 8, "tags": 10, "list": 14, "url": 19}
    assert [(c.type, c.line, c.attrs) for c in b.blocks] == [("nested", 20, {})]


def test_top_level_attributes_form_a_synthetic_block():
    blocks = parse_hcl('region = "eu-west-1"\n\nvariable "x" {}\ncount = 3\n')
    assert [(b.type, b.labels) for b in blocks] == [("", []), ("variable", ["x"])]
    assert blocks[0].attrs == {"region": "eu-west-1", "count": 3} and blocks[0].attr_lines == {"region": 1, "count": 4}


def test_empty_and_comment_only_input():
    assert parse_hcl("") == []
    assert parse_hcl("\n\n# nothing\n/* at all */\n") == []


def test_crlf_line_endings():
    b = only('resource "a" "b" {\r\n  x = 1\r\n  y = <<EOF\r\nbody\r\nEOF\r\n  z = 2\r\n}\r\n')
    assert b.attrs["x"] == 1 and b.attrs["z"] == 2 and b.attrs["y"].replace("\r", "") == "body\n"
    assert b.attr_lines == {"x": 2, "y": 3, "z": 6}


@pytest.mark.parametrize(("text", "message"), [
    ('a = "unterminated\nb = 1\n', "unterminated string starting on line 1"),
    ('x = 1\nresource "a" "b" {\n  name = "oops\n}\n', "unterminated string starting on line 3"),
    ('a = "${var.x"\n', "unterminated"),
    ("a = <<EOF\nnever closed\n", "unterminated heredoc starting on line 1"),
    ("a = 1\n/* never closed\n", "unterminated comment starting on line 2"),
    ('resource "a" "b" {\n  x = 1\n', "unclosed block 'resource' opened on line 1"),
    ("a = [1, 2\n", "unclosed '['"),
    ("a = {\n  b = 1\n", "unclosed '{'"),
    ("a = [1, 2}\n", "mismatched '}' on line 1"),
    ("a =\n", "missing value on line 1"),
    ('resource "a" "b"\n', "expected '{' on line 1"),
    ("}\n", "line 1"),
    ("a = 1\n@\n", "unexpected character on line 2"),
    ("= 5\n", "line 1"),
])
def test_syntax_errors_raise_parse_error(text, message):
    with pytest.raises(ParseError) as err:
        parse_hcl(text)
    assert message in str(err.value)


def test_parse_error_message_never_contains_file_content():
    with pytest.raises(ParseError) as err:
        parse_hcl('password = "fixture-hcl-secret-value\n')
    assert "fixture-hcl-secret-value" not in str(err.value) and "password" not in str(err.value)


@pytest.mark.parametrize("text", ["{" * 5000, "a = " + "[" * 5000, 'a = "' + "${" * 3000, "\x00\x01", "a = <<", "a = 1 ? ",
                                  'a "b" "c"', "a = (", "a = f(", "a = {b}", "a = {b = }", "a = [,]", "a.b = 1"])
def test_garbage_raises_only_parse_error_or_recursion_error(text):
    try:
        parse_hcl(text)
    except (ParseError, RecursionError):
        pass


def test_unparseable_expression_stays_opaque_instead_of_guessing():
    root = only("a = 1 b = 2\n")
    assert isinstance(root.attrs["a"], Expr) and root.attrs["a"].raw == "1 b = 2"
