"""Shannon entropy and high-entropy token candidates.

Entropy alone never proves a secret: callers must gate these candidates on a secret-like key
name or a configuration/env file. Thresholds: base64-charset tokens >= 20 chars need >= 4.5
bits/char, hexadecimal tokens >= 32 chars need >= 3.0 bits/char.
"""

from __future__ import annotations

import math
import re
from collections import Counter

BASE64_MIN_LEN = 20
BASE64_MIN_ENTROPY = 4.5
HEX_MIN_LEN = 32
HEX_MIN_ENTROPY = 3.0
MAX_TOKEN_LEN = 512  # longer runs are embedded blobs (images, bundles), not credentials

_HEX_RE = re.compile(r"[0-9a-fA-F]+")
_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")


def shannon_entropy(s: str) -> float:
    """Bits per character of ``s`` (0.0 for an empty string)."""
    if not s:
        return 0.0
    total = len(s)
    return -sum(n / total * math.log2(n / total) for n in Counter(s).values())


def is_high_entropy(token: str) -> bool:
    """True when the token passes the hex or base64 length+entropy threshold."""
    if len(token) > MAX_TOKEN_LEN:
        return False
    if _HEX_RE.fullmatch(token):
        return len(token) >= HEX_MIN_LEN and shannon_entropy(token) >= HEX_MIN_ENTROPY
    return len(token) >= BASE64_MIN_LEN and shannon_entropy(token) >= BASE64_MIN_ENTROPY


def high_entropy_tokens(line: str) -> list[tuple[int, int, float]]:
    """(start, end, entropy) of every base64/hex-charset token in ``line`` above the thresholds."""
    out: list[tuple[int, int, float]] = []
    for m in _CANDIDATE_RE.finditer(line):
        token = m.group(0)
        if is_high_entropy(token):
            out.append((m.start(), m.end(), shannon_entropy(token)))
    return out
