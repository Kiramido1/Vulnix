"""Evaluation of OpenSSL cipher strings as used by ``ssl_ciphers`` (NGINX) and ``SSLCipherSuite`` (Apache).

Limits: this is a class-level evaluation of the cipher *string* (which weak classes it adds and does not
remove again); the real cipher list also depends on the OpenSSL build, which a config file does not state.
"""

from __future__ import annotations

import re

# Cipher classes brought in by the catch-all keywords (OpenSSL ``ALL`` excludes eNULL).
_ALL = {"RC4", "DES", "3DES", "MD5", "aNULL", "EXPORT"}
_SPLIT = re.compile(r"[-+]")
SEVERE = {"NULL", "aNULL", "EXPORT", "DES", "RC4"}


def _classes(token: str) -> set[str]:
    """Weak classes named by one cipher-string element (keyword or full cipher name), prefix removed."""
    up = token.upper()
    if up in ("ALL", "COMPLEMENTOFALL"):
        return set(_ALL) if up == "ALL" else {"NULL"}
    if up == "LOW":
        return {"DES"}
    parts = set(_SPLIT.split(up))
    found: set[str] = set()
    if "RC4" in parts:
        found.add("RC4")
    if "3DES" in parts or "CBC3" in parts:
        found.add("3DES")
    elif "DES" in parts:
        found.add("DES")
    if "MD5" in parts:
        found.add("MD5")
    if parts & {"ANULL", "ADH", "AECDH"}:
        found.add("aNULL")
    if parts & {"NULL", "ENULL"}:
        found.add("NULL")
    if parts & {"EXP", "EXPORT", "EXPORT40", "EXPORT56"}:
        found.add("EXPORT")
    return found


def weak_cipher_classes(spec: str) -> list[str]:
    """Weak cipher classes a cipher string enables and never removes, sorted. '!' and '-' are honoured."""
    enabled: set[str] = set()
    killed: set[str] = set()
    for raw in re.split(r"[:,\s]+", spec.strip()):
        if not raw:
            continue
        if raw[0] == "!":
            killed |= _classes(raw[1:])
        elif raw[0] == "-":
            enabled -= _classes(raw[1:])
        elif raw[0] == "+":
            continue  # '+X' only reorders ciphers that are already enabled
        else:
            enabled |= _classes(raw)
    return sorted(enabled - killed)
