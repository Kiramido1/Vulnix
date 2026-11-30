"""Heuristics about what a cookie value *is* (never what it contains).

Only a type label leaves this module: 'jwt', 'email', 'password-parameter', 'user-parameter'.
The JWT header (not the payload, not the signature) is decoded solely to confirm the structure
and to read the algorithm name, which is reported only when it is a registered JOSE algorithm.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import unquote

_JWT = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*$")
_JOSE_ALGS = {
    "none", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384",
    "PS512", "EdDSA", "ES256K",
}
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_PASSWORD = re.compile(r"(?i)(?:^|[&;,{\s\"'])(?:password|passwd|pwd)[\"']?\s*[=:]")
_USER = re.compile(r"(?i)(?:^|[&;,{\s\"'])(?:user|username|login|email)[\"']?\s*[=:]")


def jwt_algorithm(value: str) -> str | None:
    """Return the JWT 'alg' ('other' when unregistered) if ``value`` is structurally a JWT, else None."""
    value = value.strip('"')
    if value.lower().startswith("bearer%20"):
        value = value[9:]
    if not _JWT.match(value):
        return None
    head = value.split(".", 1)[0]
    try:
        decoded = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    if not isinstance(decoded, dict) or not isinstance(decoded.get("alg"), str):
        return None
    alg = decoded["alg"]
    return alg if alg in _JOSE_ALGS else "other"


def embedded_data_types(value: str) -> list[str]:
    """Type labels of readable data embedded in a cookie value after URL-decoding (possibly twice)."""
    decoded = unquote(unquote(value))
    types: list[str] = []
    if _PASSWORD.search(decoded):
        types.append("password-parameter")
    if _EMAIL.search(decoded):
        types.append("email")
    if _USER.search(decoded):
        types.append("user-parameter")
    return types
