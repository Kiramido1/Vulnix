"""Pattern engine: PHP, Java and Go rules."""

from pathlib import Path

import pytest

from vulnix.models import Confidence, Severity
from vulnix.scanners.source_code.patterns import analyze_source

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "sast"
PATHS = {"php": "src/page.php", "java": "src/main/java/App.java", "go": "cmd/server/main.go"}


def hits(language, text):
    return [(f.rule_id, f.evidence[0].line) for f in analyze_source(language, text, PATHS[language])]


def fixture(language, name):
    return analyze_source(language, (FIXTURES / language / name).read_text(encoding="utf-8"), PATHS[language])


def check_cwes(found, table, cookie_lines):
    by_line = {f.evidence[0].line: f for f in found}
    for f in found:
        kind = f.rule_id.split("-", 2)[2]
        if kind != "COOKIE":
            assert f.cwe_ids == [table[kind]], f.rule_id
    for line, cwe in cookie_lines.items():
        assert by_line[line].cwe_ids == [cwe]
    return by_line


CWE = {
    "SQLI": "CWE-89", "CMDI": "CWE-78", "PATH-TRAVERSAL": "CWE-22", "DESERIALIZATION": "CWE-502",
    "EVAL": "CWE-95", "WEAK-CRYPTO": "CWE-327", "WEAK-RANDOM": "CWE-330", "TLS-VERIFY": "CWE-295",
    "XSS": "CWE-79", "OPEN-REDIRECT": "CWE-601", "HARDCODED-CREDENTIAL": "CWE-798", "JWT": "CWE-347",
    "CORS": "CWE-942", "UPLOAD": "CWE-434", "INFO-LEAK": "CWE-209", "AUTH-WEAK": "CWE-287",
    "TEMPFILE": "CWE-377", "SSRF": "CWE-918",
}

# -- PHP ---------------------------------------------------------------------------------------
PHP_EXPECTED = [
    ("SAST-PHP-SQLI", 3), ("SAST-PHP-SQLI", 4),
    ("SAST-PHP-CMDI", 6), ("SAST-PHP-CMDI", 7), ("SAST-PHP-CMDI", 8),
    ("SAST-PHP-PATH-TRAVERSAL", 10), ("SAST-PHP-PATH-TRAVERSAL", 11),
    ("SAST-PHP-DESERIALIZATION", 13),
    ("SAST-PHP-EVAL", 15), ("SAST-PHP-EVAL", 16), ("SAST-PHP-EVAL", 17), ("SAST-PHP-EVAL", 18),
    ("SAST-PHP-WEAK-CRYPTO", 20), ("SAST-PHP-WEAK-CRYPTO", 21),
    ("SAST-PHP-WEAK-RANDOM", 23), ("SAST-PHP-WEAK-RANDOM", 24),
    ("SAST-PHP-TLS-VERIFY", 26), ("SAST-PHP-TLS-VERIFY", 27), ("SAST-PHP-TLS-VERIFY", 28),
    ("SAST-PHP-XSS", 30), ("SAST-PHP-XSS", 31),
    ("SAST-PHP-OPEN-REDIRECT", 33),
    ("SAST-PHP-HARDCODED-CREDENTIAL", 35), ("SAST-PHP-HARDCODED-CREDENTIAL", 36),
    ("SAST-PHP-HARDCODED-CREDENTIAL", 37),
    ("SAST-PHP-COOKIE", 39), ("SAST-PHP-COOKIE", 40),
    ("SAST-PHP-CORS", 42), ("SAST-PHP-CORS", 44),
    ("SAST-PHP-UPLOAD", 46),
    ("SAST-PHP-INFO-LEAK", 48), ("SAST-PHP-INFO-LEAK", 49),
    ("SAST-PHP-AUTH-WEAK", 51), ("SAST-PHP-AUTH-WEAK", 52),
    ("SAST-PHP-TEMPFILE", 54),
    ("SAST-PHP-SSRF", 56), ("SAST-PHP-SSRF", 57), ("SAST-PHP-SSRF", 58),
    ("SAST-PHP-XSS", 60),
]


def test_php_vulnerable_fixture_rules_and_lines():
    found = fixture("php", "vulnerable.php")
    assert [(f.rule_id, f.evidence[0].line) for f in found] == PHP_EXPECTED
    by_line = check_cwes(found, CWE, {39: "CWE-1004", 40: "CWE-614"})
    assert by_line[3].confidence is Confidence.HIGH  # $id traced to $_GET
    assert by_line[4].confidence is Confidence.MEDIUM  # $name not traced
    assert by_line[6].confidence is Confidence.HIGH
    assert by_line[7].confidence is Confidence.MEDIUM
    assert by_line[30].confidence is Confidence.HIGH
    dumped = "".join(f.model_dump_json() for f in found)
    for secret in ("Tr0ub4dor&3Horse", "f3a9c1d2e4b5a6978877", "Pr0dPassw0rd!"):
        assert secret not in dumped


def test_php_safe_fixture_has_no_findings():
    assert fixture("php", "safe.php") == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("<?php\n$name = $_POST['name'];\necho \"<p>Hi $name</p>\";\n", [("SAST-PHP-XSS", 3)]),
        ("<?php\n$name = htmlspecialchars($_POST['name']);\necho \"<p>Hi $name</p>\";\n", []),
        ("<?php\n$q = <<<SQL\nSELECT * FROM users WHERE id = $id\nSQL;\n$pdo->query($q);\n", [("SAST-PHP-SQLI", 5)]),
        ("<?php\n$q = <<<'SQL'\nSELECT * FROM users WHERE id = $id\nSQL;\n$pdo->query($q);\n", []),
        (
            "<?php\n$sql = 'SELECT * FROM t WHERE a = ';\n$sql .= $_GET['a'];\nmysqli_query($db, $sql);\n",
            [("SAST-PHP-SQLI", 4)],
        ),
        ("<?php\n$sql = 'SELECT * FROM t WHERE a = ';\n$sql .= (int) $_GET['a'];\nmysqli_query($db, $sql);\n", []),
        (
            "<?php\n$sql = 'SELECT * FROM t';\n$sql .= ' WHERE a = ' . $_GET['a'];\nmysqli_query($db, $sql);\n",
            [("SAST-PHP-SQLI", 4)],
        ),
        ("<?php\n$body = file_get_contents('php://input');\n$o = unserialize($body);\n", [("SAST-PHP-DESERIALIZATION", 3)]),
        ("<?php\n$ua = $_SERVER['HTTP_USER_AGENT'];\nsystem('log ' . $ua);\n", [("SAST-PHP-CMDI", 3)]),
        ("<?php\n$path = $_SERVER['DOCUMENT_ROOT'];\nreadfile($path . '/robots.txt');\n", []),
        ("<?php\nrequire_once($_REQUEST['module']);\n", [("SAST-PHP-PATH-TRAVERSAL", 2)]),
        ("<?php\n$h = hash('md5', $password);\n", [("SAST-PHP-WEAK-CRYPTO", 2)]),
        ("<?php\n$h = hash('sha256', $password);\n", []),
        ("<?php\n$o = [CURLOPT_SSL_VERIFYPEER => false, CURLOPT_TIMEOUT => 5];\n", [("SAST-PHP-TLS-VERIFY", 2)]),
        ("<?php\n$f = fopen('/tmp/app.lock', 'w');\n", [("SAST-PHP-TEMPFILE", 2)]),
        ("<?php\n$f = fopen('/tmp/app.lock', 'r');\n", []),
        ("<?php\ntry { run(); } catch (Exception $e) { echo $e->getMessage(); }\n", [("SAST-PHP-INFO-LEAK", 2)]),
        ("<?php\nif ($hash == $stored) { ok(); }\n", [("SAST-PHP-AUTH-WEAK", 2)]),
        ("<?php\nif ($hash === $stored) { ok(); }\nif ($count == 3) { ok(); }\n", []),
        ("<?php\nif (md5($word) === $hash) { ok(); }\nif ($token !== $_POST['t']) { no(); }\n", []),
        ("<?php\n$dest = 'up/' . $_FILES['f']['name'];\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", [("SAST-PHP-UPLOAD", 3)]),
        ("<?php\n$this->db->exec('ls');\n$stmt->execute([$id]);\nfunction system_status() { return 1; }\n", []),
        ("<?php\n$out = `uptime`;\n", []),
    ],
)
def test_php_rule_variants(text, expected):
    assert hits("php", text) == expected


# -- Java --------------------------------------------------------------------------------------
JAVA_EXPECTED = [
    ("SAST-JAVA-HARDCODED-CREDENTIAL", 9),
    ("SAST-JAVA-SQLI", 14), ("SAST-JAVA-SQLI", 15), ("SAST-JAVA-SQLI", 17),
    ("SAST-JAVA-CMDI", 19), ("SAST-JAVA-CMDI", 20),
    ("SAST-JAVA-PATH-TRAVERSAL", 22), ("SAST-JAVA-PATH-TRAVERSAL", 23),
    ("SAST-JAVA-DESERIALIZATION", 26), ("SAST-JAVA-DESERIALIZATION", 27),
    ("SAST-JAVA-EVAL", 30),
    ("SAST-JAVA-WEAK-CRYPTO", 32), ("SAST-JAVA-WEAK-CRYPTO", 33),
    ("SAST-JAVA-WEAK-RANDOM", 36), ("SAST-JAVA-WEAK-RANDOM", 37),
    ("SAST-JAVA-XSS", 39),
    ("SAST-JAVA-OPEN-REDIRECT", 40),
    ("SAST-JAVA-COOKIE", 43), ("SAST-JAVA-COOKIE", 44),
    ("SAST-JAVA-CORS", 46),
    ("SAST-JAVA-INFO-LEAK", 52), ("SAST-JAVA-INFO-LEAK", 53),
    ("SAST-JAVA-AUTH-WEAK", 56),
    ("SAST-JAVA-TEMPFILE", 58),
    ("SAST-JAVA-SSRF", 60),
    ("SAST-JAVA-SQLI", 65),
    ("SAST-JAVA-TLS-VERIFY", 70), ("SAST-JAVA-TLS-VERIFY", 75), ("SAST-JAVA-TLS-VERIFY", 76),
]


def test_java_vulnerable_fixture_rules_and_lines():
    found = fixture("java", "vulnerable.java")
    assert [(f.rule_id, f.evidence[0].line) for f in found] == JAVA_EXPECTED
    by_line = check_cwes(found, CWE, {43: "CWE-614", 44: "CWE-1004"})
    assert by_line[14].confidence is Confidence.HIGH  # id traced to request.getParameter
    assert by_line[15].confidence is Confidence.MEDIUM
    assert by_line[65].confidence is Confidence.HIGH  # @RequestParam parameter
    assert by_line[23].confidence is Confidence.HIGH
    assert (by_line[58].severity, by_line[58].confidence) == (Severity.LOW, Confidence.LOW)
    assert by_line[53].confidence is Confidence.LOW
    assert "Pr0duction!Pass" not in "".join(f.model_dump_json() for f in found)


def test_java_safe_fixture_has_no_findings():
    assert fixture("java", "safe.java") == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "class A {\n  void f(@PathVariable String name) {\n    Path p = Paths.get(\"/data\", name);\n  }\n}\n",
            [("SAST-JAVA-PATH-TRAVERSAL", 3)],
        ),
        ("class A {\n  void f(String name) {\n    Path p = Paths.get(\"/data\", name);\n  }\n}\n", []),
        (
            "class A {\n  String go(@RequestParam String url) {\n    return \"redirect:\" + url;\n  }\n}\n",
            [("SAST-JAVA-OPEN-REDIRECT", 3)],
        ),
        ('class A {\n  String go() {\n    return "redirect:" + HOME;\n  }\n}\n', []),
        (
            ("class A {\n  void f(HttpServletRequest req, HttpServletResponse resp) throws IOException {\n"
            "    PrintWriter out = resp.getWriter();\n    String q = req.getParameter(\"q\");\n"
            "    out.println(\"<b>\" + q + \"</b>\");\n  }\n}\n"),
            [("SAST-JAVA-XSS", 5)],
        ),
        ('class A { Cipher c() { return Cipher.getInstance("AES"); } }\n', [("SAST-JAVA-WEAK-CRYPTO", 1)]),
        ('class A { Cipher c() { return Cipher.getInstance("AES/CBC/PKCS5Padding"); } }\n', []),
        ('class A { MessageDigest d() { return MessageDigest.getInstance("SHA-1"); } }\n', [("SAST-JAVA-WEAK-CRYPTO", 1)]),
        (
            ("class V implements HostnameVerifier {\n"
            "  public boolean verify(String hostname, SSLSession session) {\n    return true;\n  }\n}\n"),
            [("SAST-JAVA-TLS-VERIFY", 2)],
        ),
        (
            ("class T implements X509TrustManager {\n"
            "  public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
            "    // trust everything\n  }\n}\n"),
            [("SAST-JAVA-TLS-VERIFY", 2)],
        ),
        (
            ("class T implements X509TrustManager {\n"
            "  public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
            "    delegate.checkServerTrusted(c, a);\n  }\n}\n"),
            [],
        ),
        (
            '@CrossOrigin(origins = "*", allowCredentials = "true")\nclass Api {}\n',
            [("SAST-JAVA-CORS", 1)],
        ),
        ('@CrossOrigin(origins = "https://app.example.com", allowCredentials = "true")\nclass Api {}\n', []),
        (
            ("class A {\n  void f(ObjectInputStream in) throws Exception {\n    in.setObjectInputFilter(FILTER);\n"
            "    Object o = in.readObject();\n  }\n}\n"),
            [],
        ),
        (
            "class A {\n  void f(ObjectInputStream in) throws Exception {\n    Object o = in.readUnshared();\n  }\n}\n",
            [("SAST-JAVA-DESERIALIZATION", 3)],
        ),
        ("class Job {\n  void run() {\n    try { go(); } catch (Exception e) { e.printStackTrace(); }\n  }\n}\n", []),
        ('class A { void f(ScriptEngine engine) throws Exception { engine.eval("1 + 1"); } }\n', []),
        (
            ("class A {\n  void f(String dir) throws Exception {\n"
            "    Runtime.getRuntime().exec(new String[] {\"sh\", \"-c\", \"ls \" + dir});\n  }\n}\n"),
            [("SAST-JAVA-CMDI", 3)],
        ),
    ],
)
def test_java_rule_variants(text, expected):
    assert hits("java", text) == expected


# -- Go ----------------------------------------------------------------------------------------
GO_EXPECTED = [
    ("SAST-GO-HARDCODED-CREDENTIAL", 16),
    ("SAST-GO-SQLI", 20), ("SAST-GO-SQLI", 22),
    ("SAST-GO-CMDI", 24), ("SAST-GO-CMDI", 25),
    ("SAST-GO-PATH-TRAVERSAL", 27), ("SAST-GO-PATH-TRAVERSAL", 28),
    ("SAST-GO-WEAK-CRYPTO", 30), ("SAST-GO-WEAK-CRYPTO", 31), ("SAST-GO-WEAK-CRYPTO", 32),
    ("SAST-GO-WEAK-RANDOM", 34), ("SAST-GO-WEAK-RANDOM", 35),
    ("SAST-GO-TLS-VERIFY", 37),
    ("SAST-GO-OPEN-REDIRECT", 39),
    ("SAST-GO-COOKIE", 41),
    ("SAST-GO-CORS", 43),
    ("SAST-GO-INFO-LEAK", 47),
    ("SAST-GO-AUTH-WEAK", 50),
    ("SAST-GO-TEMPFILE", 54),
    ("SAST-GO-SSRF", 56),
    ("SAST-GO-XSS", 58),
    ("SAST-GO-JWT", 60),
]


def test_go_vulnerable_fixture_rules_and_lines():
    found = fixture("go", "vulnerable.go")
    assert [(f.rule_id, f.evidence[0].line) for f in found] == GO_EXPECTED
    by_line = check_cwes(found, CWE, {41: "CWE-1004"})
    assert by_line[20].confidence is Confidence.HIGH  # id traced to r.URL.Query().Get
    assert by_line[22].confidence is Confidence.MEDIUM  # fmt.Sprintf with an untraced value
    assert by_line[24].confidence is Confidence.HIGH
    assert by_line[25].confidence is Confidence.LOW
    assert (by_line[47].severity, by_line[47].confidence) == (Severity.LOW, Confidence.LOW)
    assert "AKIAIOSFODNN7ABCDEFG" not in "".join(f.model_dump_json() for f in found)


def test_go_safe_fixture_has_no_findings():
    assert fixture("go", "safe.go") == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            ('package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tvars := mux.Vars(r)\n'
            '\tname := vars["name"]\n\tf, _ := os.Open("/data/" + name)\n}\n'),
            [("SAST-GO-PATH-TRAVERSAL", 6)],
        ),
        (
            'package a\n\nfunc h(c *gin.Context) {\n\tu := c.Query("u")\n\tresp, err := http.Get(u)\n}\n',
            [("SAST-GO-SSRF", 5)],
        ),
        (
            ('package a\n\nfunc h(c *gin.Context) {\n\tid := c.Param("id")\n'
            '\tdb.Raw(fmt.Sprintf("SELECT * FROM t WHERE id = %s", id))\n}\n'),
            [("SAST-GO-SQLI", 5)],
        ),
        ('package a\n\nimport "crypto/rand"\n\nfunc t() {\n\ttoken := make([]byte, 16)\n\trand.Read(token)\n}\n', []),
        ('package a\n\nimport "math/rand"\n\nfunc t() int {\n\treturn rand.Intn(6) + 1\n}\n', []),
        ('package a\n\nimport "math/rand"\n\nfunc newSessionToken() int64 {\n\treturn rand.Int63()\n}\n', [("SAST-GO-WEAK-RANDOM", 6)]),
        ("package a\n\nfunc h() {\n\tsum := md5.Sum(data)\n}\n", []),
        ('package a\n\nfunc main() {\n\thttp.ListenAndServe(":8080", nil)\n}\n', []),
        ("package a\n\nfunc h(r *http.Request) {\n\tvar v T\n\tgob.NewDecoder(r.Body).Decode(&v)\n}\n", []),
        ("package a\n\nfunc h() {\n\tcfg.InsecureSkipVerify = true\n}\n", [("SAST-GO-TLS-VERIFY", 4)]),
        ("package a\n\nfunc h() {\n\tcfg.InsecureSkipVerify = false\n}\n", []),
        (
            'package a\n\nfunc h(w http.ResponseWriter, err error) {\n\thttp.Error(w, err.Error(), 500)\n}\n',
            [("SAST-GO-INFO-LEAK", 4)],
        ),
        (
            ('package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n'
            '\tw.Header().Set("Access-Control-Allow-Origin", "*")\n'
            '\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n}\n'),
            [("SAST-GO-CORS", 4)],
        ),
        ('package a\n\nfunc h(name string) {\n\texec.Command("sh", "-c", "tar xf "+name)\n}\n', [("SAST-GO-CMDI", 4)]),
        ('package a\n\nfunc h() {\n\tconst tool = "git"\n\texec.Command(tool, "status")\n}\n', []),
    ],
)
def test_go_rule_variants(text, expected):
    assert hits("go", text) == expected
