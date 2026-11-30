# Pattern engine coverage (JavaScript/TypeScript, PHP, Java, Go)

Rule id = `SAST-<LANG>-<KIND>`; TypeScript shares the `JS` ids. `x` = implemented and tested (a firing
case with rule id and exact line, plus a similar-looking safe case); `-` = not applicable / not
implemented for that language. Fixtures: `<lang>/vulnerable.<ext>` (expected lines are literals in the
tests) and `<lang>/safe.<ext>` (must yield zero findings). Tests: `tests/unit/test_sast_patterns.py`
(lexer, engine, JS/TS) and `tests/unit/test_sast_patterns_backend.py` (PHP, Java, Go).

| Kind | CWE | JS/TS | PHP | Java | Go | Notes |
|---|---|---|---|---|---|---|
| SQLI | CWE-89 | x | x | x | x | concat / template / interpolation / sprintf into a query call; constant SQL + bound params is silent |
| CMDI | CWE-78 | x | x | x | x | JS only when `child_process` is used; PHP includes backticks; Go `sh -c` or dynamic program |
| PATH-TRAVERSAL | CWE-22 | x | x | x | x | only with traced request data |
| DESERIALIZATION | CWE-502 | x | x | x | - | Go `gob` deliberately not flagged |
| EVAL | CWE-95 | x | x | x | - | PHP: eval, assert(string), create_function, preg_replace /e; Java: ScriptEngine.eval |
| WEAK-CRYPTO | CWE-327 | x | x | x | x | Go: use of imported crypto/md5, sha1, des, rc4 |
| WEAK-RANDOM | CWE-330 | x | x | x | x | only when the line, assigned name or function name suggests a security value |
| TLS-VERIFY | CWE-295 | x | x | x | x | |
| XSS | CWE-79 | x | x | x | x | JS: DOM sinks, React, Vue `v-html`, Svelte `{@html}`, Angular bypass, jQuery `.html()`; Go is an extra |
| OPEN-REDIRECT | CWE-601 | x | x | x | x | |
| HARDCODED-CREDENTIAL | CWE-798 | x | x | x | x | value always redacted in the evidence |
| JWT | CWE-347 | x | - | - | x | Go (`ParseUnverified`, `UnsafeAllowNoneSignatureType`) is an extra; Java not required |
| COOKIE | CWE-614 / CWE-1004 | x | x | x | x | the task text calls this kind INSECURE-COOKIE; the shared catalogue id is `COOKIE`; Go is an extra |
| CORS | CWE-942 | x | x | x | x | `*` + credentials in the same file, or reflected Origin |
| UPLOAD | CWE-434 | x | x | - | - | multer without limits/fileFilter is LOW / LOW confidence |
| INFO-LEAK | CWE-209 | x | x | x | x | |
| AUTH-WEAK | CWE-287 | x | x | x | x | PHP loose comparison of secrets; elsewhere password compared with a literal |
| AUTHZ-MISSING | CWE-862 | x | - | - | - | Express admin/delete route with a single handler; LOW, Confidence.LOW, heuristic wording |
| TEMPFILE | CWE-377 | x | x | x | x | fixed file name under `/tmp/` |
| SSRF | CWE-918 | x | x | x | x | only with traced request data |

Cross-cutting behaviour covered by tests: comment / string-literal immunity (`//`, `/* */`, `#`, quotes,
template literals, heredoc/nowdoc, Go raw strings, Java text blocks, PHP inline HTML), unterminated
literals, taint scoping and sanitizers, `vulnix:ignore` and `vulnix:ignore[RULE-ID]`, redaction of
credential values in `model_dump_json()`, test-file downgrade to INFO + `test-code`, minified-file
skip (line > 2000 chars), TypeScript annotations without false positives, 3,000 lines in < 3 s,
truncated-input robustness, and `vulnerable_app/frontend/src/Comment.jsx` (XSS on lines 4 and 8).
