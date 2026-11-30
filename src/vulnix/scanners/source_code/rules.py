"""Rule catalogue of the static analysis engine.

One template per weakness kind; ``rule(lang, kind)`` binds it to a language and yields the stable
id ``SAST-<LANG>-<KIND>``. Texts describe what the pattern means, never that it is reachable.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache

from vulnix.models import Severity

_CS = "https://cheatsheetseries.owasp.org/cheatsheets/"
_H, _M, _L = Severity.HIGH, Severity.MEDIUM, Severity.LOW


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    cwe: str
    description: str
    remediation: str
    references: tuple[str, ...] = ()
    impact: str = ""


# kind -> (title, severity, cwe, description, impact, remediation, reference)
_TEMPLATES: dict[str, tuple[str, Severity, str, str, str, str, str]] = {
    "SQLI": (
        "SQL statement built from dynamic data", _H, "CWE-89",
        "A SQL statement is assembled with string formatting or concatenation instead of bound parameters.",
        "If attacker-controlled data reaches the statement, it can change the query (read or modify data).",
        "Use parameterized queries / prepared statements and pass values as bound parameters.",
        _CS + "SQL_Injection_Prevention_Cheat_Sheet.html",
    ),
    "CMDI": (
        "Operating system command built from dynamic data", _H, "CWE-78",
        "A shell command or process argument list is built from non-constant data.",
        "If attacker-controlled data reaches the command, arbitrary commands may run on the server.",
        "Avoid the shell; pass a fixed argument list and validate or quote every dynamic argument.",
        _CS + "OS_Command_Injection_Defense_Cheat_Sheet.html",
    ),
    "ARG-INJECTION": (
        "Request data passed as a process argument", Severity.LOW, "CWE-88",
        "Request-controlled data is passed as an argument to a program started without a shell.",
        ("This is not shell command injection, but a value beginning with '-' may be read by the program as an "
        "option and change its behaviour."),
        ("Validate the value against an allow-list or pattern, and place '--' before it so it cannot be parsed "
        "as an option."),
        "https://cwe.mitre.org/data/definitions/88.html",
    ),
    "PATH-TRAVERSAL": (
        "File path derived from request data", _H, "CWE-22",
        "A filesystem path is derived from request-controlled data without a recognised sanitizer.",
        "Sequences such as ../ may reach files outside the intended directory.",
        ("Resolve the path against a fixed base directory and reject results outside it; use basename/"
        "allow-lists for file names."),
        "https://owasp.org/www-community/attacks/Path_Traversal",
    ),
    "DESERIALIZATION": (
        "Unsafe deserialization API", _H, "CWE-502",
        "A deserializer that can instantiate arbitrary objects is used.",
        "Deserializing untrusted data with this API may lead to code execution.",
        "Use a data-only format (JSON) or a safe loader; never deserialize untrusted input with this API.",
        _CS + "Deserialization_Cheat_Sheet.html",
    ),
    "EVAL": (
        "Dynamic code execution with non-constant input", _H, "CWE-95",
        "Code is evaluated at runtime from a non-constant value.",
        "If attacker-controlled data reaches the evaluated string, arbitrary code may run.",
        "Remove dynamic evaluation; use a parser for data (e.g. JSON, literal_eval) or a dispatch table.",
        "https://owasp.org/www-community/attacks/Code_Injection",
    ),
    "WEAK-HASH": (
        "Weak hash algorithm (MD5/SHA-1)", _L, "CWE-328",
        "MD5 or SHA-1 is used. Both are broken for collision resistance.",
        "Integrity or signature checks relying on this hash can be defeated.",
        "Use SHA-256 or stronger; for passwords use a KDF (argon2, bcrypt, scrypt, PBKDF2).",
        _CS + "Cryptographic_Storage_Cheat_Sheet.html",
    ),
    "WEAK-CIPHER": (
        "Weak cipher or cipher mode", _M, "CWE-327",
        "A broken cipher (DES, RC4, Blowfish) or the ECB mode is used.",
        "Encrypted data may be recovered or manipulated.",
        "Use AES-GCM or ChaCha20-Poly1305 with random nonces.",
        _CS + "Cryptographic_Storage_Cheat_Sheet.html",
    ),
    "WEAK-CRYPTO": (
        "Weak cryptographic algorithm", _M, "CWE-327",
        "A weak hash (MD5/SHA-1) or cipher (DES, RC4, ECB mode) is used in a security context.",
        "Protected data or password hashes may be recovered.",
        "Use SHA-256+, a password KDF (argon2/bcrypt) for passwords and AES-GCM for encryption.",
        _CS + "Cryptographic_Storage_Cheat_Sheet.html",
    ),
    "WEAK-RANDOM": (
        "Non-cryptographic random generator used for a security value", _M, "CWE-338",
        "A predictable pseudo random generator produces a value that looks like a token, key or password.",
        "Tokens generated this way may be predicted.",
        "Use a CSPRNG (secrets, crypto.randomBytes, random_bytes, SecureRandom, crypto/rand).",
        _CS + "Cryptographic_Storage_Cheat_Sheet.html",
    ),
    "TLS-VERIFY": (
        "TLS certificate verification disabled", _M, "CWE-295",
        "Certificate or hostname verification is switched off in code.",
        "Connections made with this setting can be intercepted without detection.",
        "Keep verification enabled; trust a private CA explicitly instead of disabling checks.",
        _CS + "Transport_Layer_Security_Cheat_Sheet.html",
    ),
    "TEMPFILE": (
        "Insecure temporary file", _L, "CWE-377",
        "A temporary file is created with a predictable name in a shared directory.",
        "Another local user may pre-create or replace the file (symlink race).",
        ("Use the platform API that creates the file atomically with a random name (mkstemp, "
        "NamedTemporaryFile, os.CreateTemp, Files.createTempFile)."),
        "https://cwe.mitre.org/data/definitions/377.html",
    ),
    "DEBUG": (
        "Debug mode or permissive host setting enabled in code", _M, "CWE-489",
        "A debug feature or permissive setting is enabled in source code.",
        "If deployed like this, detailed errors or an interactive debugger may be exposed.",
        "Drive debug settings from the environment and keep them off in production.",
        "https://cwe.mitre.org/data/definitions/489.html",
    ),
    "HARDCODED-CREDENTIAL": (
        "Hardcoded credential", _H, "CWE-798",
        "A credential-like name is assigned a string literal in source code (value redacted).",
        "Anyone with access to the code or its history obtains the credential.",
        "Load the secret from the environment or a secret manager and rotate the exposed value.",
        _CS + "Secrets_Management_Cheat_Sheet.html",
    ),
    "JWT-NOVERIFY": (
        "JWT signature verification disabled", _H, "CWE-347",
        "A JWT is decoded with signature verification disabled or with the 'none' algorithm allowed.",
        "Forged tokens would be accepted.",
        "Always verify the signature with an explicit allow-list of algorithms.",
        "https://www.rfc-editor.org/rfc/rfc8725",
    ),
    "JWT": (
        "JWT handled without full verification", _M, "CWE-347",
        "A JWT is decoded without verification, the 'none' algorithm is allowed, or expiry is ignored.",
        "Forged or expired tokens may be accepted.",
        "Verify the signature with an explicit algorithm allow-list and keep expiry validation on.",
        "https://www.rfc-editor.org/rfc/rfc8725",
    ),
    "UPLOAD": (
        "Uploaded file stored under a client-supplied name", _M, "CWE-434",
        "An uploaded file is stored using the client-supplied file name or without upload restrictions.",
        "Files may be written outside the upload directory or with an executable extension.",
        "Generate the stored name server-side, validate type and size, store outside the web root.",
        _CS + "File_Upload_Cheat_Sheet.html",
    ),
    "SSRF": (
        "Outbound request to a request-controlled URL", _H, "CWE-918",
        "The URL of a server-side HTTP request is derived from request data.",
        "The server may be made to reach internal services.",
        "Validate the destination against an allow-list and block internal address ranges.",
        _CS + "Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
    ),
    "XSS": (
        "HTML output built from unescaped dynamic data", _M, "CWE-79",
        "Dynamic data is written into HTML without the framework's escaping.",
        "If attacker-controlled data reaches this output, script may run in the victim's browser.",
        "Use auto-escaping templates / textContent; sanitize HTML with a vetted sanitizer when needed.",
        _CS + "Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    ),
    "OPEN-REDIRECT": (
        "Redirect target taken from request data", _M, "CWE-601",
        "A redirect destination is derived from request data.",
        "Users may be redirected to an attacker-chosen site from a trusted link.",
        "Redirect only to relative paths or an allow-list of destinations.",
        _CS + "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
    ),
    "COOKIE": (
        "Cookie set without security attributes", _L, "CWE-614",
        "A cookie is created in code with HttpOnly or Secure disabled or missing.",
        "The cookie may be read by scripts or sent over plain HTTP.",
        "Set HttpOnly, Secure and SameSite on session and authentication cookies.",
        _CS + "Session_Management_Cheat_Sheet.html",
    ),
    "CORS": (
        "Permissive CORS policy with credentials", _M, "CWE-942",
        "Code allows any (or the reflected) origin together with credentials.",
        "Other sites may read authenticated responses.",
        "Allow-list trusted origins; never combine credentials with a wildcard or reflected origin.",
        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS",
    ),
    "AUTHZ-MISSING": (
        "No authorization check detected in this handler (heuristic)", _M, "CWE-862",
        ("No authorization check detected in this handler: its route or name suggests a privileged "
        "operation but no auth decorator, dependency or middleware was recognised. This is a heuristic; "
        "authorization may be enforced elsewhere (global middleware, gateway)."),
        "If no check exists elsewhere, the operation may be callable without authorization.",
        "Confirm that authentication and authorization are enforced for this route.",
        _CS + "Authorization_Cheat_Sheet.html",
    ),
    "AUTH-WEAK": (
        "Weak authentication or session handling", _M, "CWE-287",
        "Authentication-related code uses a weak construct.",
        "Credentials or sessions may be easier to compromise.",
        ("Hash passwords with a KDF, compare in constant time, keep CSRF and cookie protections enabled, "
        "and load secret keys from the environment."),
        _CS + "Authentication_Cheat_Sheet.html",
    ),
    "INFO-LEAK": (
        "Internal error detail or secret written to output or logs", _L, "CWE-209",
        "Exception details, stack traces or secret-named variables are sent to the client or logged.",
        "Internal details help an attacker; logged secrets spread to log storage.",
        "Return generic error messages, log details server-side only, and never log secrets.",
        _CS + "Error_Handling_Cheat_Sheet.html",
    ),
}

KINDS = tuple(_TEMPLATES)


@cache
def rule(lang: str, kind: str) -> Rule:
    title, severity, cwe, description, impact, remediation, ref = _TEMPLATES[kind]
    cwe_url = f"https://cwe.mitre.org/data/definitions/{cwe.removeprefix('CWE-')}.html"
    refs = (ref,) if ref == cwe_url else (ref, cwe_url)
    return Rule(f"SAST-{lang}-{kind}", title, severity, cwe, description, remediation, refs, impact)
