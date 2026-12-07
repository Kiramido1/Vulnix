"""Context-aware false-positive reduction: placeholders, non-secret values, key names and paths.

Everything here is a heuristic over a single value, key name or path. It decides whether a
candidate is worth reporting; it cannot tell whether a credential is live.
"""

from __future__ import annotations

import re
from itertools import pairwise
from pathlib import PurePosixPath

# -- paths ------------------------------------------------------------------------------------
_LOCK_NAMES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "cargo.lock",
    "go.sum", "composer.lock", "gemfile.lock", "pipfile.lock", "uv.lock", "packages.lock.json", "bun.lock",
}
_SKIP_SUFFIXES = (".min.js", ".min.css", ".map")
_ENV_EXAMPLE_RE = re.compile(r"(?i)(?:^|[.\-_])(?:example|sample|template|dist|defaults?|tpl)$")
_CONFIG_SUFFIXES = (".env", ".envrc", ".properties", ".ini", ".cfg", ".conf", ".toml", ".yml", ".yaml", ".tfvars")
_CONFIG_JSON_RE = re.compile(r"(?i)^(?:app)?(?:settings|config|secrets?|credentials?)[\w.-]*\.json$")
_TEST_DOC_DIRS = {
    "test", "tests", "__tests__", "testing", "spec", "specs", "fixtures", "fixture", "testdata", "mocks", "__mocks__",
    "docs", "doc", "documentation", "docs_src", "examples", "example", "samples", "sample", "demo", "demos", "e2e",
}
_TEST_DOC_NAME_RE = re.compile(
    r"(?i)(?:^test_.*\.py$|_test\.(?:py|go|rb)$|\.(?:test|spec)\.[cm]?[jt]sx?$|tests?\.(?:java|cs|php)$"
    r"|\.(?:md|mdx|rst|adoc)$|^conftest\.py$)"
)


def is_lockfile_or_generated(rel_path: str) -> bool:
    """Lockfiles, minified bundles and source maps: full of integrity hashes, never scanned."""
    name = PurePosixPath(rel_path).name.lower()
    return name in _LOCK_NAMES or name.endswith(_SKIP_SUFFIXES)


def is_env_file(rel_path: str) -> bool:
    name = PurePosixPath(rel_path).name.lower()
    return name == ".env" or name.startswith(".env.") or name.endswith(".env") or name == ".envrc"


def is_env_example(rel_path: str) -> bool:
    """``.env.example`` / ``.env.sample`` / ``.env.template`` style files (documentation of variables)."""
    name = PurePosixPath(rel_path).name.lower()
    return is_env_file(rel_path) and bool(_ENV_EXAMPLE_RE.search(name) or name.startswith(("example", "sample")))


def is_config_file(rel_path: str) -> bool:
    """Files whose content is key/value configuration (unquoted values and entropy checks apply)."""
    name = PurePosixPath(rel_path).name.lower()
    if is_env_file(rel_path) or name.endswith(_CONFIG_SUFFIXES) or name.startswith("dockerfile"):
        return True
    return bool(_CONFIG_JSON_RE.match(name))


def is_test_or_docs(rel_path: str) -> bool:
    path = PurePosixPath(rel_path)
    if any(part.lower() in _TEST_DOC_DIRS for part in path.parts[:-1]):
        return True
    return bool(_TEST_DOC_NAME_RE.search(path.name))


# -- inline suppression -----------------------------------------------------------------------
_SUPPRESS_RE = re.compile(r"(?i)vulnix:ignore|gitleaks:allow|(?:#|//|--|/\*|<!--|;)\s*nosecret\b")
# keys whose value is sample data shown in API documentation (pydantic / FastAPI / OpenAPI)
EXAMPLE_KEYS = frozenset({"example", "examples", "openapi_examples", "json_schema_extra", "schema_extra"})


def is_suppressed(line: str) -> bool:
    return bool(_SUPPRESS_RE.search(line))


# -- key names --------------------------------------------------------------------------------
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_SECRET_WORDS = {
    "password", "passwd", "pwd", "pass", "passphrase", "secret", "secrets", "token", "apikey", "auth",
    "authtoken", "authorization", "credential", "credentials", "privatekey", "secretkey", "accesskey",
}
_SECRET_PAIRS = {
    ("api", "key"), ("private", "key"), ("access", "key"), ("secret", "key"), ("client", "secret"),
    ("encryption", "key"), ("signing", "key"), ("master", "key"), ("auth", "key"), ("app", "key"),
}
_PASSWORD_WORDS = {"password", "passwd", "pwd", "pass", "passphrase"}
_CRYPTO_PAIRS = {("encryption", "key"), ("signing", "key"), ("master", "key"), ("secret", "key"), ("private", "key")}
_NON_SECRET_LAST = {
    "url", "uri", "endpoint", "type", "method", "name", "id", "file", "filename", "path", "dir", "header",
    "field", "param", "expiry", "expires", "expiration", "ttl", "length", "len", "min", "max", "policy",
    "regex", "pattern", "prefix", "suffix", "label", "placeholder", "hint", "enabled", "required", "timeout",
    "algorithm", "alg", "env", "var", "variable", "prompt", "message", "msg", "error", "count", "size", "format",
    "mode", "scope", "scopes", "provider", "strategy", "check", "validator", "validation", "input", "form",
    "page", "view", "class", "handler", "callback", "backend", "backends", "hashers", "model", "user", "username",
    "host", "domain", "port", "location", "version", "help", "description", "title", "text", "source", "ref",
    "hash", "digest", "lifetime", "age", "duration", "rounds", "cost", "arn", "bucket", "issuer", "audience",
}
_HASHISH_WORDS = {
    "hash", "sha", "sha1", "sha256", "sha512", "md5", "checksum", "digest", "integrity", "commit", "revision",
    "rev", "fingerprint", "uuid", "guid", "id", "etag", "nonce",
}


def key_words(key: str) -> list[str]:
    """Split ``DB_PASSWORD`` / ``dbPassword`` / ``db.password`` into lower-case words."""
    return [w.lower() for w in _WORD_RE.findall(key)]


def secret_key_kind(key: str) -> str | None:
    """Classify a key/variable name: 'password', 'jwt', 'crypto', 'api-key' or None (not secret-like)."""
    words = key_words(key)
    if not words or words[-1] in _NON_SECRET_LAST or "public" in words or "hashed" in words:
        return None
    pairs = set(pairwise(words))
    if not (_SECRET_WORDS & set(words) or _SECRET_PAIRS & pairs):
        return None
    if "jwt" in words:
        return "jwt"
    if _PASSWORD_WORDS & set(words):
        return "password"
    if _CRYPTO_PAIRS & pairs or {"secretkey", "privatekey"} & set(words):
        return "crypto"
    return "api-key"


def key_is_hashish(key: str) -> bool:
    """Key names that announce a digest, commit id or identifier rather than a credential."""
    return bool(_HASHISH_WORDS & set(key_words(key)))


# -- values -----------------------------------------------------------------------------------
_PLACEHOLDER_WORDS = {
    "changeme", "changeit", "change", "example", "examples", "dummy", "sample", "test", "testing", "placeholder",
    "todo", "fixme", "redacted", "replace", "replaceme", "insert", "none", "null", "nil", "undefined",
    "password", "passwd", "secret", "foobar", "fake", "mock", "your", "yourpassword", "mypassword", "xxx",
    "notset", "unset", "tbd", "default", "hidden", "masked", "removed", "empty",
}
_WHOLE_VALUE_PLACEHOLDERS = {"pass", "passw", "pwd", "pw", "pswd", "p4ssw0rd"}
_REFERENCE_RE = re.compile(
    r"""(?ix)
      \$\{ | \$\( | \{\{ | \}\} | %\( | <% | \{[\w.\[\]'"]*\} | ^%[sd]$ | ^[A-Za-z_][\w.]*\(.*\)$ | \#\{ | ^\$[A-Za-z_] | ^%[A-Za-z_]\w*%$ | ^<[^>]*>$ | ^\[[^\]]*\]$
    | process\.env | os\.environ | getenv\s*\( | \bENV\[ | import\.meta\.env | \bsecrets\. | \bvar\. | \blocal\.
    | \bvault: | secretsmanager | \bssm: | keyvault | \bsops: | !Ref\b | !GetAtt\b | \bfile: | ^ENC\[ | ^ref\+
    """
)
_FILLER_RE = re.compile(r"^(?:(.)\1+|[xX*.\-_#0]+|(?:1234567890?)+|(?:abc)+(?:def)?(?:123)?)$")
_NON_SECRET_LITERALS = {"true", "false", "yes", "no", "on", "off", "enabled", "disabled", "required", "optional"}
_PATH_RE = re.compile(r"^(?:~|\.{1,2})?[/\\]|^[A-Za-z]:[/\\]|\.(?:pem|key|crt|cer|p12|pfx|jks|json|txt|ya?ml|conf|ini)$")
_UUID_RE = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_CSS_COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3,4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_INTEGRITY_RE = re.compile(r"^sha(?:1|256|384|512)[-:]")


_PHRASE_RE = re.compile(r"^[a-z]+(?:[-_. ][a-z]+){2,}$")
_DEV_ONLY_WORDS = {"dev", "development", "insecure", "unsafe", "nonprod", "notsecret"}


def is_dev_only_phrase(value: str) -> bool:
    """A readable phrase that says what it is (``dev-only-key-not-for-production``), not a generated key."""
    low = value.strip().lower()
    return bool(_PHRASE_RE.match(low)) and bool(_DEV_ONLY_WORDS & set(re.split(r"[-_. ]", low)))


def is_placeholder(value: str) -> bool:
    """Template variables, environment/secret-store references and obvious filler values."""
    v = value.strip()
    if not v or _REFERENCE_RE.search(v) or _FILLER_RE.match(v) or is_dev_only_phrase(v):
        return True
    low = v.lower()
    if low in _WHOLE_VALUE_PLACEHOLDERS:  # documentation shorthand such as user:pass@host
        return True
    if "your" in low and re.search(r"your[_\- ]?\w+", low):
        return True
    return any(part in _PLACEHOLDER_WORDS for part in re.split(r"[^a-z]+", low) if part)


def is_low_diversity(value: str) -> bool:
    """Provider-format bodies made of <= 3 distinct characters (``xxxx...``, ``0000...``) are filler."""
    return len(set(value)) <= 3


def is_documented_example(value: str) -> bool:
    """Vendor documentation keys carry the literal word EXAMPLE (e.g. the AWS docs access key)."""
    return "EXAMPLE" in value.upper()


def is_non_secret_value(value: str, key: str = "") -> bool:
    """Values that are obviously not credentials for a generic (non provider-format) rule."""
    v = value.strip()
    if len(v) < 8 or v.lower() in _NON_SECRET_LITERALS:
        return True
    if v.isdigit() or v.count(" ") >= 2 or "://" in v or v.startswith("data:"):
        return True
    if _PATH_RE.search(v) or _CSS_COLOR_RE.match(v) or _INTEGRITY_RE.match(v):
        return True
    hashish = key_is_hashish(key)
    return bool((_UUID_RE.match(v) or _GIT_SHA_RE.match(v)) and hashish)


_IDENTIFIER_RE = re.compile(r"^[a-z]+(?:[_.-][a-z]+)+$")
_HEX_ONLY_RE = re.compile(r"^[0-9a-f]+$")


_LABEL_RE = re.compile(r"^[A-Z]+(?:_[A-Z]+)+$")


def looks_like_label(value: str) -> bool:
    """CONSTANT_CASE words (``TOKEN_REUSE``, ``LOGIN_FAILED``): an enum member or event name, not a secret."""
    return bool(_LABEL_RE.match(value))


def looks_like_identifier(value: str) -> bool:
    """Lower-case words joined by ``_``, ``-`` or ``.`` (``proxy_user``, ``x-api-key``): a name, not a key."""
    return bool(_IDENTIFIER_RE.match(value))


_PIN_SUFFIX_RE = re.compile(r"@(?:sha(?:1|256|512):)?[0-9a-f]{40,}$")


def ends_with_pin(value: str) -> bool:
    """``actions/checkout@<commit>`` or ``image@sha256:<digest>`` taken as one value."""
    return bool(_PIN_SUFFIX_RE.search(value))


def is_pinned_reference(line: str, start: int, end: int) -> bool:
    """A commit or digest pin: ``owner/action@<sha>`` in a workflow, ``image@sha256:<digest>``."""
    token = line[start:end]
    if not _HEX_ONLY_RE.match(token):
        return False
    before = line[max(0, start - 8) : start].lower()
    return before.endswith(("@", "sha256:", "sha512:", "sha1:"))


def looks_like_plain_word(value: str) -> bool:
    """Purely alphabetic values (UI labels, enum names) are not reported by generic rules."""
    return value.isalpha()
