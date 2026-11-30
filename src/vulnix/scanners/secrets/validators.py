"""Structural validation of provider-pattern matches (beyond the regular expression).

Each check receives the regex match and the full text and returns ``None`` to reject the match
or an ``Adjust`` describing severity/confidence changes, public data and companion spans.
No check contacts any service: a format match never proves that a credential is live.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from vulnix.models import Confidence, Severity
from vulnix.scanners.secrets.context import is_low_diversity, is_placeholder


@dataclass
class Adjust:
    severity: Severity | None = None
    confidence: Confidence | None = None
    tags: list[str] = field(default_factory=list)
    data: dict[str, object] = field(default_factory=dict)
    extra_spans: list[tuple[int, int]] = field(default_factory=list)
    span: tuple[int, int] | None = None  # overrides the regex group as the secret span


Check = Callable[[re.Match[str], str], Adjust | None]

_WINDOW = 400
_AWS_SECRET_RE = re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])")
_TWILIO_CONTEXT_RE = re.compile(r"\b(?:AC|SK)[0-9a-f]{32}\b|(?i:twilio)")
_PEM_NOISE_RE = re.compile(r"(?m)^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset):.*$")
_B64_CHARS_RE = re.compile(r"[A-Za-z0-9+/=]")
_PEM_BODY_RE = re.compile(r"(?:[A-Za-z0-9+/=,:\- \t\r\n]|\\[nr])*")
MAX_PEM_BODY = 20_000


def _window(m: re.Match[str], text: str) -> tuple[int, str]:
    start = max(0, m.start() - _WINDOW)
    return start, text[start : m.end() + _WINDOW]


def _mixed(value: str) -> bool:
    return any(c.isdigit() for c in value) and any(c.islower() for c in value) and any(c.isupper() for c in value)


def aws_access_key(m: re.Match[str], text: str) -> Adjust | None:
    """An access key id is an identifier; a 40-char secret key nearby makes the pair usable."""
    offset, window = _window(m, text)
    for sm in _AWS_SECRET_RE.finditer(window):
        if _mixed(sm.group(0)) and not is_low_diversity(sm.group(0)):
            span = (offset + sm.start(), offset + sm.end())
            return Adjust(severity=Severity.CRITICAL, data={"paired_secret_key": True}, extra_spans=[span])
    return Adjust(severity=Severity.HIGH, confidence=Confidence.MEDIUM, data={"paired_secret_key": False})


def mixed_charset(m: re.Match[str], text: str) -> Adjust | None:
    """Reject bodies without digits and both letter cases (CSS classes, slugs, prose)."""
    return Adjust() if _mixed(m.group(1)) else None


def twilio_context(m: re.Match[str], text: str) -> Adjust | None:
    """A 32-char auth token only counts next to a Twilio account/API-key SID or the word twilio."""
    _, window = _window(m, text)
    return Adjust() if _TWILIO_CONTEXT_RE.search(window) else None


def slack_token(m: re.Match[str], text: str) -> Adjust | None:
    parts = m.group(1).split("-")[1:]
    return Adjust() if len(parts) >= 2 and any(p.isdigit() for p in parts) else None


def _b64url_json(segment: str) -> object:
    raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    return json.loads(raw.decode("utf-8"))


def jwt_token(m: re.Match[str], text: str) -> Adjust | None:
    """Three base64url segments whose header is JSON with 'alg'. Only the header is decoded, in memory."""
    header_seg = m.group(1).split(".")[0]
    try:
        header = _b64url_json(header_seg)
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or "alg" not in header:
        return None
    return Adjust()  # nothing decoded from the token is reported


def _openssh_encrypted(body: str) -> bool | None:
    """Read the cipher name of an openssh-key-v1 blob ('none' = unencrypted). None = unreadable."""
    compact = "".join(_B64_CHARS_RE.findall(body))[:128]
    try:
        raw = base64.b64decode(compact[: len(compact) // 4 * 4])
    except (ValueError, binascii.Error):
        return None
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic) or len(raw) < len(magic) + 8:
        return None
    n = int.from_bytes(raw[len(magic) : len(magic) + 4], "big")
    cipher = raw[len(magic) + 4 : len(magic) + 4 + n]
    return cipher != b"none"


def private_key(m: re.Match[str], text: str) -> Adjust | None:
    """PEM private key block with real key material (placeholders and elided docs are rejected)."""
    label = m.group(1)
    body_start = m.end()
    end_marker = text.find("-----END", body_start, body_start + MAX_PEM_BODY)
    if end_marker == -1:  # truncated block: take the base64-looking run that follows the header
        run = _PEM_BODY_RE.match(text, body_start, body_start + MAX_PEM_BODY)
        end_marker = run.end() if run else body_start
    body = text[body_start:end_marker]
    material = _PEM_NOISE_RE.sub("", body.replace("\\n", "\n").replace("\\r", ""))
    compact = "".join(_B64_CHARS_RE.findall(material))
    if len(compact) < 64 or is_low_diversity(compact) or len(material.strip()) > len(compact) * 1.5:
        return None
    encrypted = "ENCRYPTED" in label or "Proc-Type: 4,ENCRYPTED" in body
    data: dict[str, object] = {"key_type": label.replace(" BLOCK", "")}
    severity = Severity.CRITICAL
    if "OPENSSH" in label:
        encrypted = bool(_openssh_encrypted(material))
    if "PGP" in label:
        severity = Severity.HIGH  # protection of the secret packets cannot be told without parsing them
    if encrypted:
        severity = Severity.MEDIUM
        data["encrypted"] = True
    return Adjust(severity=severity, data=data, span=(body_start, end_marker))


def gcp_service_account(m: re.Match[str], text: str) -> Adjust | None:
    if not re.search(r'"type"\s*:\s*"service_account"', text):
        return None
    return Adjust()


def docker_auths(m: re.Match[str], text: str) -> Adjust | None:
    return Adjust() if '"auths"' in text else None


_LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]", "0.0.0.0", "host.docker.internal")


def credential_not_placeholder(m: re.Match[str], text: str) -> Adjust | None:
    """Embedded URL/file credentials: drop empty, templated and well-known filler passwords.

    A credential for a service on the local machine (a dev database, a CI service container) is
    still reported, but as LOW: it cannot be used from anywhere else.
    """
    if is_placeholder(m.group(m.re.groupindex.get("secret", 1))):
        return None
    at = m.group(0).rfind("@")
    if at != -1:
        host = re.match(r"[\w.\-\[\]:]*", text[m.start() + at + 1: m.start() + at + 80])
        name = (host.group(0) if host else "").lower()
        name = name if name.startswith("[") else name.split(":")[0]
        if name.startswith("[") and "]" in name:
            name = name[: name.index("]") + 1]
        if name in _LOCAL_HOSTS:
            return Adjust(severity=Severity.LOW, tags=["local-service"])
    return Adjust()
