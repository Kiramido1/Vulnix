"""Cookie classification by name: session/authentication, CSRF token, or ordinary.

Name based only (the value is never inspected here), so an application using an unusual
session cookie name is classified as ordinary and gets the lower severities.
"""

from __future__ import annotations

import re
from enum import StrEnum


class CookieKind(StrEnum):
    SESSION = "session"
    CSRF = "csrf"
    ORDINARY = "ordinary"


_SESSION_NAMES = {
    "sessionid", "session", "sid", "phpsessid", "jsessionid", "asp.net_sessionid", "connect.sid",
    "laravel_session", "auth", "token", "jwt", "access_token", "refresh_token", "id_token", "remember",
    "remember_me", "remember_token", "ci_session", "rack.session", "sessid", "ssid",
}
_SESSION_HINT = re.compile(r"sess|auth|jwt|token|remember|login|\.aspnetcore\.(?:identity|cookies)|(?:^|[_.-])sid$")
_CSRF_HINT = re.compile(r"csrf|xsrf")
_PREFIXES = ("__host-", "__secure-")


def strip_prefix(name: str) -> str:
    low = name.lower()
    for prefix in _PREFIXES:
        if low.startswith(prefix):
            return name[len(prefix):]
    return name


def classify(name: str) -> CookieKind:
    low = name.lower()
    base = strip_prefix(low)
    if _CSRF_HINT.search(base):
        return CookieKind.CSRF
    if base in _SESSION_NAMES or _SESSION_HINT.search(base):
        return CookieKind.SESSION
    if low != base:
        # A developer who opted into a __Host-/__Secure- prefix is protecting something: treat as sensitive.
        return CookieKind.SESSION
    return CookieKind.ORDINARY
