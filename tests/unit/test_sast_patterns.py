"""Pattern engine: lexer, cross-cutting behaviour and the JavaScript / TypeScript rules."""

import time
from pathlib import Path

import pytest

from vulnix.models import Category, Component, Confidence, EvidenceType, FindingStatus, Severity
from vulnix.scanners.source_code.patterns import analyze_source
from vulnix.scanners.source_code.patterns.lexer import CODE, COMMENT, FILL, STRING, lex

ROOT = Path(__file__).resolve().parents[1] / "fixtures"
FIXTURES = ROOT / "sast"


def hits(language, text, path="src/app.js"):
    return [(f.rule_id, f.evidence[0].line) for f in analyze_source(language, text, path)]


def fixture(language, name, path):
    return analyze_source(language, (FIXTURES / language / name).read_text(encoding="utf-8"), path)


# -- lexer -------------------------------------------------------------------------------------
def test_lexer_classifies_comments_strings_and_code():
    text = 'a = "x//y"; // eval(z)\nb = 1; /* q\n r */ c()'
    lexed = lex(text, "javascript")
    assert len(lexed.skel) == len(text) == len(lexed.kinds)
    assert lexed.skel == 'a = "' + FILL * 4 + '";' + " " * 11 + "\nb = 1;" + " " * 5 + "\n" + " " * 5 + " c()"
    assert lexed.kinds[0] == CODE
    assert lexed.kinds[text.index('"x')] == STRING
    assert lexed.kinds[text.index("x//y")] == STRING
    assert lexed.kinds[text.index("// eval")] == COMMENT
    assert lexed.kinds[text.index("r */")] == COMMENT
    assert lexed.kinds[text.index("c()")] == CODE


def test_lexer_template_literal_keeps_interpolation_as_code():
    text = "q = `SELECT ${id} AND ${`n${x}`}`;"
    lexed = lex(text, "javascript")
    assert lexed.skel == "q = `" + FILL * 7 + "${id}" + FILL * 5 + "${`" + FILL + "${x}`}`;"
    assert lexed.kinds[text.index("id")] == CODE
    assert lexed.kinds[text.index("x}")] == CODE
    assert lexed.kinds[text.index("SELECT")] == STRING


def test_lexer_escaped_quotes_do_not_end_the_literal():
    text = r'''a = "he said \"eval(x)\" twice"; b = 'it\'s'; c()'''
    lexed = lex(text, "javascript")
    assert "eval" not in lexed.skel
    assert lexed.skel.endswith("; c()")
    assert lexed.skel.count('"') == 2 and lexed.skel.count("'") == 2


def test_lexer_go_raw_string_and_rune():
    text = 'q := `raw "eval(x)" \\` + "a\\"b" + string(\'"\') // tail'
    lexed = lex(text, "go")
    assert lexed.skel == 'q := `' + FILL * 15 + '` + "' + FILL * 4 + "\" + string('" + FILL + "')" + " " * 8


def test_lexer_java_text_block_and_char():
    text = 'String s = """\n  eval("x")\n  """; char c = \'"\'; // x'
    lexed = lex(text, "java")
    assert "eval" not in lexed.skel
    assert lexed.skel.count("\n") == 2
    assert lexed.skel.rstrip().endswith("char c = '" + FILL + "';")


def test_lexer_php_modes_comments_interpolation_and_heredoc():
    text = "<b>eval($x)</b><?php # eval($a)\n$q = \"id = $id {$row['k']}\";\n$h = <<<EOT\nhi $name eval\nEOT;\n?> eval($y)"
    lexed = lex(text, "php")
    assert len(lexed.skel) == len(text)
    assert "eval" not in lexed.skel
    assert "$id" in lexed.skel and "{$row['" in lexed.skel and "$name" in lexed.skel
    assert lexed.kinds[text.index("$id")] == CODE
    assert lexed.kinds[text.index("# eval")] == COMMENT
    assert lexed.kinds[text.index("<b>")] == STRING


@pytest.mark.parametrize(
    ("language", "text"),
    [
        ("javascript", 'const a = "unterminated\nconst b = `open ${x + "'),
        ("javascript", "x = `${ `${ `"),
        ("javascript", "/* never closed"),
        ("php", '<?php $a = "open $x {$y'),
        ("php", "<?php $a = <<<EOT\nnever closed"),
        ("php", "<?php $a = 'open"),
        ("java", 'String s = """ open'),
        ("java", "char c = '"),
        ("go", "q := `open"),
        ("go", 'q := "open\\'),
    ],
)
def test_lexer_unterminated_input_does_not_crash(language, text):
    lexed = lex(text, language)
    assert len(lexed.skel) == len(text)
    assert isinstance(analyze_source(language, text, "src/x"), list)


def test_unterminated_string_ends_at_line_end_in_javascript():
    text = 'const a = "unterminated\neval(userInput);\n'
    assert hits("javascript", text) == [("SAST-JS-EVAL", 2)]


# -- rules never match comments or plain literals ----------------------------------------------
@pytest.mark.parametrize(
    ("language", "text"),
    [
        ("javascript", "// eval(req.body.x); el.innerHTML = y;\n"),
        ("javascript", "/* db.query('SELECT * FROM t WHERE id = ' + id);\n   res.redirect(req.query.u) */\n"),
        ("javascript", "const s = \"eval(req.body.x)\"; const t = 'el.innerHTML = y'; const u = `exec(cmd)`;\n"),
        ("php", "<?php\n# system($_GET['c']);\n// eval($_POST['x']);\n/* echo $_GET['a']; */\n"),
        ("php", "<?php $s = 'system($_GET[c])'; $t = \"call eval(\\$x) later\";\n"),
        ("php", "<p>system($_GET['c']) echo $_GET['x']</p>\n<?php $a = 1; ?>\n<i>eval($b)</i>\n"),
        ("java", "// Runtime.getRuntime().exec(cmd + x);\n/* cookie.setSecure(false); */\n"),
        ("java", 'String s = "cookie.setSecure(false); e.printStackTrace();";\n'),
        ("go", "// InsecureSkipVerify: true\n/* exec.Command(\"sh\", \"-c\", x) */\n"),
        ("go", 'var s = "InsecureSkipVerify: true"\nvar t = `exec.Command("sh", "-c", x)`\n'),
    ],
)
def test_sink_text_in_comments_and_literals_does_not_fire(language, text):
    assert hits(language, text) == []


def test_template_literal_with_interpolation_is_dynamic_and_plain_template_is_constant():
    text = (
        "function f(db, id) {\n"
        "  db.query(`SELECT * FROM users WHERE id = ${id}`);\n"
        "  db.query(`SELECT * FROM users WHERE id = 1`);\n"
        "}\n"
    )
    assert hits("javascript", text) == [("SAST-JS-SQLI", 2)]


def test_taint_raises_confidence_and_untraced_dynamic_stays_lower():
    text = (
        "app.get('/a', (req, res) => {\n"
        "  const id = req.query.id;\n"
        "  const where = ' WHERE id = ' + id;\n"
        "  db.query('SELECT * FROM t' + where);\n"
        "});\n"
        "function other(db, id) {\n"
        "  db.query('SELECT * FROM t WHERE id = ' + id);\n"
        "}\n"
    )
    found = analyze_source("javascript", text, "src/app.js")
    assert [(f.rule_id, f.evidence[0].line, f.confidence) for f in found] == [
        ("SAST-JS-SQLI", 4, Confidence.HIGH),
        ("SAST-JS-SQLI", 7, Confidence.MEDIUM),
    ]


def test_taint_is_scoped_to_the_function():
    text = (
        "function a(req) {\n"
        "  const target = req.query.url;\n"
        "  return target;\n"
        "}\n"
        "function b(target) {\n"
        "  return axios.get(target);\n"
        "}\n"
    )
    assert hits("javascript", text) == []


def test_sanitized_value_is_not_tainted():
    text = "app.get('/f', (req, res) => {\n  const n = parseInt(req.query.n, 10);\n  res.redirect('/page/' + n);\n});\n"
    assert hits("javascript", text) == []


# -- finding shape -----------------------------------------------------------------------------
def test_finding_shape():
    text = "app.get('/a', (req, res) => {\n  db.query('SELECT * FROM t WHERE id = ' + req.query.id);\n});\n"
    (f,) = analyze_source("javascript", text, "server/routes.js")
    assert f.rule_id == "SAST-JS-SQLI"
    assert f.category is Category.SOURCE_CODE
    assert f.status is FindingStatus.POTENTIAL
    assert f.component is Component.UNKNOWN
    assert f.severity is Severity.HIGH
    assert f.confidence is Confidence.HIGH
    assert f.cwe_ids == ["CWE-89"]
    assert f.target == "server/routes.js"
    ev = f.evidence[0]
    assert ev.type is EvidenceType.CODE
    assert (ev.file, ev.line) == ("server/routes.js", 2)
    assert ev.snippet == "db.query('SELECT * FROM t WHERE id = ' + req.query.id);"


def test_snippet_is_trimmed_to_200_characters():
    text = "function f(el, v) {\n  el.innerHTML = v + '" + "a" * 400 + "';\n}\n"
    (f,) = analyze_source("javascript", text, "src/a.js")
    assert len(f.evidence[0].snippet) == 200


ALL_FIXTURES = [
    ("javascript", "vulnerable.js"), ("typescript", "vulnerable.ts"), ("php", "vulnerable.php"),
    ("java", "vulnerable.java"), ("go", "vulnerable.go"),
]


@pytest.mark.parametrize(("language", "name"), ALL_FIXTURES)
def test_every_finding_is_potential_source_code_with_cwe_and_code_evidence(language, name):
    found = fixture(language, name, "src/" + name)
    assert found
    for f in found:
        assert f.status is FindingStatus.POTENTIAL
        assert f.category is Category.SOURCE_CODE
        assert len(f.cwe_ids) == 1 and f.cwe_ids[0].startswith("CWE-")
        assert f.evidence[0].type is EvidenceType.CODE
        assert f.evidence[0].file == "src/" + name
        assert len(f.evidence[0].snippet) <= 200
        assert "exploitable" not in f.model_dump_json().lower()


@pytest.mark.parametrize(("language", "name"), ALL_FIXTURES)
def test_truncated_input_never_crashes(language, name):
    text = (FIXTURES / language / name).read_text(encoding="utf-8")
    for cut in range(0, len(text), 37):
        assert isinstance(analyze_source(language, text[:cut], "src/" + name), list)


def test_unknown_language_and_empty_text():
    assert analyze_source("ruby", "eval(params[:x])", "a.rb") == []
    assert analyze_source("javascript", "", "a.js") == []
    assert analyze_source("javascript", "   \n", "a.js") == []


def test_minified_file_is_skipped():
    line = "eval(req.body.x);" + "a=1;" * 600
    assert len(line) > 2000
    assert analyze_source("javascript", "var ok = 1;\n" + line + "\n", "dist/app.min.js") == []
    assert hits("javascript", "eval(req.body.x);\n") == [("SAST-JS-EVAL", 1)]


# -- suppression, redaction, test code ---------------------------------------------------------
def test_inline_suppression_same_line_previous_line_and_rule_specific():
    text = (
        "function f(el, v, w) {\n"
        "  el.innerHTML = v; // vulnix:ignore\n"
        "  // vulnix:ignore[SAST-JS-XSS]\n"
        "  el.innerHTML = w;\n"
        "  el.innerHTML = v; // vulnix:ignore[SAST-JS-SQLI]\n"
        "  eval(v); // vulnix:ignore[SAST-JS-XSS, SAST-JS-EVAL]\n"
        "\n"
        "  el.outerHTML = w;\n"
        "}\n"
    )
    assert hits("javascript", text) == [("SAST-JS-XSS", 5), ("SAST-JS-XSS", 8)]


def test_suppression_comments_in_php_hash_style():
    text = "<?php\n# vulnix:ignore\neval($code);\neval($code);\n"
    assert hits("php", text, "src/a.php") == [("SAST-PHP-EVAL", 4)]


@pytest.mark.parametrize(
    ("language", "path", "text", "rule_id"),
    [
        ("javascript", "src/db.js", 'const dbPassword = "Zx9!kLm2#Qw7vB";\n', "SAST-JS-HARDCODED-CREDENTIAL"),
        ("javascript", "src/db.js", "const cfg = {\n  apiKey: 'Zx9!kLm2#Qw7vB',\n};\n", "SAST-JS-HARDCODED-CREDENTIAL"),
        ("typescript", "src/db.ts", "class A {\n  private secret: string = 'Zx9!kLm2#Qw7vB';\n}\n", "SAST-JS-HARDCODED-CREDENTIAL"),
        ("php", "src/db.php", "<?php\n$db_password = 'Zx9!kLm2#Qw7vB';\n", "SAST-PHP-HARDCODED-CREDENTIAL"),
        ("php", "src/db.php", "<?php\n$c = ['api_key' => 'Zx9!kLm2#Qw7vB'];\n", "SAST-PHP-HARDCODED-CREDENTIAL"),
        ("java", "src/Db.java", 'class A {\n  String password = "Zx9!kLm2#Qw7vB";\n}\n', "SAST-JAVA-HARDCODED-CREDENTIAL"),
        ("go", "src/db.go", 'package a\n\nvar authToken = "Zx9!kLm2#Qw7vB"\n', "SAST-GO-HARDCODED-CREDENTIAL"),
        ("go", "src/db.go", 'package a\n\nvar c = Config{\n\tPassword: "Zx9!kLm2#Qw7vB",\n}\n', "SAST-GO-HARDCODED-CREDENTIAL"),
    ],
)
def test_hardcoded_credential_value_is_redacted(language, path, text, rule_id):
    (f,) = analyze_source(language, text, path)
    assert f.rule_id == rule_id
    assert f.cwe_ids == ["CWE-798"]
    dumped = f.model_dump_json()
    assert "Zx9!kLm2#Qw7vB" not in dumped
    assert "Zx9" not in dumped and "Qw7vB" not in dumped
    assert "[REDACTED]" in f.evidence[0].snippet


@pytest.mark.parametrize(
    "text",
    [
        "const password = '';\n",
        "const password = 'changeme';\n",
        "const apiKey = 'example-key';\n",
        "const apiKey = 'xxxxxxxx';\n",
        "const secret = '<your-secret-here>';\n",
        "const token = `${prefix}-token`;\n",
        "const token = process.env.API_TOKEN;\n",
        "const password = process.env.PW || '';\n",
        "const tokenUrl = 'https://idp.example.com/token';\n",
        "const passwordPlaceholder = 'Enter password';\n",
        "const label = isToken ? token : 'none-selected';\n",
        "if (password === undefined) { fail(); }\n",
    ],
)
def test_placeholders_and_non_credentials_are_not_hardcoded_credentials(text):
    assert hits("javascript", text) == []


@pytest.mark.parametrize(
    ("language", "path"),
    [
        ("javascript", "src/test/helper.js"),
        ("javascript", "app/tests/helper.js"),
        ("javascript", "src/__tests__/helper.js"),
        ("javascript", "src/api.test.js"),
        ("typescript", "src/api.spec.ts"),
        ("go", "pkg/api_test.go"),
        ("java", "src/main/ApiTest.java"),
        ("php", "src/ApiTest.php"),
    ],
)
def test_findings_in_test_files_are_info_and_tagged(language, path):
    text = {
        "javascript": "eval(input);\n",
        "typescript": "eval(input);\n",
        "go": 'package a\n\nvar c = tls.Config{InsecureSkipVerify: true}\n',
        "java": "class T { void f(Cookie c) { c.setSecure(false); } }\n",
        "php": "<?php eval($code);\n",
    }[language]
    (f,) = analyze_source(language, text, path)
    assert f.severity is Severity.INFO
    assert "test-code" in f.tags
    (g,) = analyze_source(language, text, "src/main/api." + path.rsplit(".", 1)[1])
    assert g.severity is not Severity.INFO
    assert "test-code" not in g.tags


# -- performance -------------------------------------------------------------------------------
def test_three_thousand_line_file_is_analyzed_quickly():
    block = (
        "app.get('/r{n}', async (req, res) => {{\n"
        "  const id = req.query.id; // comment with eval(x)\n"
        "  const rows = await db.query('SELECT * FROM t{n} WHERE id = ?', [id]);\n"
        "  const label = `row-${{rows.length}}`;\n"
        "  res.json({{ label, rows }});\n"
        "}});\n"
    )
    text = "".join(block.format(n=n) for n in range(500)) + "el.innerHTML = userValue;\n"
    assert text.count("\n") == 3001
    start = time.perf_counter()
    found = analyze_source("javascript", text, "src/big.js")
    elapsed = time.perf_counter() - start
    assert [(f.rule_id, f.evidence[0].line) for f in found] == [("SAST-JS-XSS", 3001)]
    assert elapsed < 3.0


# -- JavaScript fixtures -----------------------------------------------------------------------
JS_EXPECTED = [
    ("SAST-JS-SQLI", 15), ("SAST-JS-SQLI", 16),
    ("SAST-JS-CMDI", 20), ("SAST-JS-CMDI", 22),
    ("SAST-JS-PATH-TRAVERSAL", 27), ("SAST-JS-PATH-TRAVERSAL", 28),
    ("SAST-JS-DESERIALIZATION", 32), ("SAST-JS-DESERIALIZATION", 33),
    ("SAST-JS-EVAL", 37), ("SAST-JS-EVAL", 38), ("SAST-JS-EVAL", 39), ("SAST-JS-EVAL", 40),
    ("SAST-JS-WEAK-CRYPTO", 43), ("SAST-JS-WEAK-CRYPTO", 44),
    ("SAST-JS-WEAK-RANDOM", 47), ("SAST-JS-WEAK-RANDOM", 49),
    ("SAST-JS-TLS-VERIFY", 51), ("SAST-JS-TLS-VERIFY", 52),
    ("SAST-JS-XSS", 55), ("SAST-JS-XSS", 56), ("SAST-JS-XSS", 57), ("SAST-JS-XSS", 58), ("SAST-JS-XSS", 59),
    ("SAST-JS-OPEN-REDIRECT", 63),
    ("SAST-JS-HARDCODED-CREDENTIAL", 66), ("SAST-JS-HARDCODED-CREDENTIAL", 67),
    ("SAST-JS-JWT", 70), ("SAST-JS-JWT", 71), ("SAST-JS-JWT", 72),
    ("SAST-JS-COOKIE", 76), ("SAST-JS-COOKIE", 77),
    ("SAST-JS-CORS", 80), ("SAST-JS-CORS", 82),
    ("SAST-JS-UPLOAD", 87),
    ("SAST-JS-INFO-LEAK", 90), ("SAST-JS-INFO-LEAK", 91),
    ("SAST-JS-AUTH-WEAK", 95), ("SAST-JS-AUTHZ-MISSING", 97),
    ("SAST-JS-TEMPFILE", 101),
    ("SAST-JS-SSRF", 105), ("SAST-JS-SSRF", 106),
]
JS_CWE = {
    "SAST-JS-SQLI": "CWE-89", "SAST-JS-CMDI": "CWE-78", "SAST-JS-PATH-TRAVERSAL": "CWE-22",
    "SAST-JS-DESERIALIZATION": "CWE-502", "SAST-JS-EVAL": "CWE-95", "SAST-JS-WEAK-CRYPTO": "CWE-327",
    "SAST-JS-WEAK-RANDOM": "CWE-330", "SAST-JS-TLS-VERIFY": "CWE-295", "SAST-JS-XSS": "CWE-79",
    "SAST-JS-OPEN-REDIRECT": "CWE-601", "SAST-JS-HARDCODED-CREDENTIAL": "CWE-798", "SAST-JS-JWT": "CWE-347",
    "SAST-JS-CORS": "CWE-942", "SAST-JS-UPLOAD": "CWE-434", "SAST-JS-INFO-LEAK": "CWE-209",
    "SAST-JS-AUTH-WEAK": "CWE-287", "SAST-JS-AUTHZ-MISSING": "CWE-862", "SAST-JS-TEMPFILE": "CWE-377",
    "SAST-JS-SSRF": "CWE-918",
}


def test_javascript_vulnerable_fixture_rules_and_lines():
    found = fixture("javascript", "vulnerable.js", "src/server.js")
    assert [(f.rule_id, f.evidence[0].line) for f in found] == JS_EXPECTED
    by_line = {f.evidence[0].line: f for f in found}
    for f in found:
        if f.rule_id != "SAST-JS-COOKIE":
            assert f.cwe_ids == [JS_CWE[f.rule_id]]
    assert by_line[76].cwe_ids == ["CWE-1004"]
    assert by_line[77].cwe_ids == ["CWE-614"]
    # traced request data -> HIGH confidence; dynamic but untraced -> lower
    assert by_line[15].confidence is Confidence.HIGH
    assert by_line[16].confidence is Confidence.MEDIUM
    assert by_line[20].confidence is Confidence.HIGH
    assert by_line[22].confidence is Confidence.LOW
    assert by_line[27].confidence is Confidence.HIGH
    assert by_line[105].confidence is Confidence.HIGH
    assert by_line[56].confidence is Confidence.HIGH
    assert by_line[55].confidence is Confidence.LOW  # innerHTML = <parameter>: non-literal, origin unknown


def test_javascript_heuristic_rules_are_low_and_worded_as_heuristics():
    by_line = {f.evidence[0].line: f for f in fixture("javascript", "vulnerable.js", "src/server.js")}
    decode = by_line[72]
    assert (decode.severity, decode.confidence) == (Severity.LOW, Confidence.LOW)
    assert "jwt.decode() does not verify the signature" in decode.description
    assert "verify is expected" in decode.description
    authz = by_line[97]
    assert (authz.severity, authz.confidence) == (Severity.LOW, Confidence.LOW)
    assert "no authorization middleware detected (heuristic)" in authz.description
    upload = by_line[87]
    assert (upload.severity, upload.confidence) == (Severity.LOW, Confidence.LOW)


def test_javascript_credential_fixture_values_are_redacted():
    found = fixture("javascript", "vulnerable.js", "src/server.js")
    dumped = "".join(f.model_dump_json() for f in found)
    assert "Sup3rS3cretValue" not in dumped
    assert "AKIA1234567890ABCD" not in dumped
    by_line = {f.evidence[0].line: f for f in found}
    assert by_line[66].evidence[0].snippet == 'const dbPassword = "[REDACTED]";'


def test_javascript_safe_fixture_has_no_findings():
    assert fixture("javascript", "safe.js", "src/server.js") == []


def test_typescript_vulnerable_fixture_rules_and_lines():
    found = fixture("typescript", "vulnerable.ts", "src/api.ts")
    assert [(f.rule_id, f.evidence[0].line) for f in found] == [
        ("SAST-JS-SQLI", 10),
        ("SAST-JS-CMDI", 16),
        ("SAST-JS-HARDCODED-CREDENTIAL", 20),
        ("SAST-JS-XSS", 25),
        ("SAST-JS-XSS", 29),
        ("SAST-JS-WEAK-RANDOM", 34),
        ("SAST-JS-OPEN-REDIRECT", 40),
    ]
    assert found[0].confidence is Confidence.HIGH  # typed assignment from req.query is traced
    assert "sk_live_51Habcdefghij" not in "".join(f.model_dump_json() for f in found)


def test_typescript_with_type_annotations_has_no_false_positives():
    assert fixture("typescript", "safe.ts", "src/service.ts") == []


def test_react_fixture_reports_xss_on_lines_4_and_8():
    path = "tests/fixtures/vulnerable_app/frontend/src/Comment.jsx"
    text = (ROOT / "vulnerable_app" / "frontend" / "src" / "Comment.jsx").read_text(encoding="utf-8")
    found = analyze_source("javascript", text, path)
    assert [(f.rule_id, f.evidence[0].line) for f in found] == [("SAST-JS-XSS", 4), ("SAST-JS-XSS", 8)]
    assert found[0].evidence[0].snippet == "return <div dangerouslySetInnerHTML={{ __html: html }} />;"


# -- JavaScript rule variants not covered by the fixture ---------------------------------------
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('<template>\n  <div v-html="comment.body"></div>\n</template>\n', [("SAST-JS-XSS", 2)]),
        ("<script>\n  export let body;\n</script>\n<article>{@html body}</article>\n", [("SAST-JS-XSS", 4)]),
        ("const m = <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;\n", []),
        ("const m = <div dangerouslySetInnerHTML={{ __html: '<b>static</b>' }} />;\n", []),
        ('<template>\n  <div v-text="comment.body"></div>\n</template>\n', []),
        ("<article>{@html DOMPurify.sanitize(body)}</article>\n", []),
        ("el.outerHTML = `<li>${item.name}</li>`;\n", [("SAST-JS-XSS", 1)]),
        ("el.innerHTML = `<li>static</li>`;\n", []),
        ("const url = sanitizer.bypassSecurityTrustUrl(link);\n", [("SAST-JS-XSS", 1)]),
        ("document.write(location.search);\n", [("SAST-JS-XSS", 1)]),
        ("document.write('<hr>');\n", []),
    ],
)
def test_frontend_xss_variants(text, expected):
    assert hits("javascript", text, "web/src/view.js") == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            ("res.setHeader('Access-Control-Allow-Origin', '*');\n"
            "res.setHeader('Access-Control-Allow-Credentials', 'true');\n"),
            [("SAST-JS-CORS", 1)],
        ),
        ("res.setHeader('Access-Control-Allow-Origin', '*');\n", []),
        ("app.use(cors({ origin: '*', credentials: true }));\n", [("SAST-JS-CORS", 1)]),
        ("app.use(cors({ origin: true }));\n", []),
        ("process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0';\n", [("SAST-JS-TLS-VERIFY", 1)]),
        ("// process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n", []),
        ("const s = \"NODE_TLS_REJECT_UNAUTHORIZED = '0'\";\n", []),
        ("const upload = multer();\n", [("SAST-JS-UPLOAD", 1)]),
        ("app.use(session({ secret: s, cookie: { secure: false } }));\n", [("SAST-JS-COOKIE", 1)]),
        ("app.post('/admin/purge', (req, res) => { purge(); });\n", [("SAST-JS-AUTHZ-MISSING", 1)]),
        ("app.post('/admin/purge', requireAdmin, (req, res) => { purge(); });\n", []),
        ("app.get('/health', (req, res) => { res.end('ok'); });\n", []),
        ("const { id } = req.params;\nfs.createReadStream(id);\n", [("SAST-JS-PATH-TRAVERSAL", 2)]),
        ("const doc = yaml.unsafeLoad(text);\n", [("SAST-JS-DESERIALIZATION", 1)]),
        ("const h = md5(user.password);\n", [("SAST-JS-WEAK-CRYPTO", 1)]),
        ("const csrfToken = String(Math.random());\n", [("SAST-JS-WEAK-RANDOM", 1)]),
        ("const x = Math.random();\n", []),
        ("window.location = location.hash.slice(1);\n", [("SAST-JS-OPEN-REDIRECT", 1)]),
        ("const m = /['\"]/.test(a); eval(b);\n", [("SAST-JS-EVAL", 1)]),
        ("setTimeout(Lib.Callback(['done', x, 'a.js']), 0);\nsetTimeout(tick, 10);\n", []),
        ("const o = { strictSsl: secure ? !!opts.rejectUnauthorized : false };\n", []),
        ("const page = { NextToken: 'maxResults', token: 'SSSS' };\n", []),
        ("const sel = { password: '[type=password]' };\n", []),
    ],
)
def test_javascript_rule_variants(text, expected):
    assert hits("javascript", text) == expected


def test_exec_is_only_a_command_sink_when_child_process_is_used():
    assert hits("javascript", "const m = pattern.exec(input);\nexec(cmd + arg);\n") == []
    text = "const { exec } = require('child_process');\nconst m = pattern.exec(input);\nexec(cmd + arg);\n"
    assert hits("javascript", text) == [("SAST-JS-CMDI", 3)]
