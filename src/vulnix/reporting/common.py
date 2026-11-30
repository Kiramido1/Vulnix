"""Small helpers shared by every report renderer.

Covers: finding display references, link allow-listing (only http/https become hyperlinks),
UTC timestamp formatting and defensive masking of sensitive ``Evidence.data`` keys.
Limits: masking is key-name based; it is a second line of defence, scanners must redact first.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from vulnix.attack.classifier import finding_class as _derive_class
from vulnix.models import Finding, FindingClass, FindingStatus
from vulnix.utils.redact import MASK

STATUS_LABELS: dict[FindingStatus, str] = {
    FindingStatus.CONFIRMED: "Confirmed",
    FindingStatus.POTENTIAL: "Potential",
    FindingStatus.UNVERIFIED_ADVISORY: "Unverified advisory",
    FindingStatus.RUNTIME_EXPOSURE_CONFIRMED: "Runtime exposure confirmed",
    FindingStatus.NOT_AFFECTED: "Not affected",
}

# Human wording of the finding class (card badge) and of the five report groups, in the mandatory order.
CLASS_LABELS: dict[FindingClass, str] = {
    FindingClass.CONFIRMED_VULNERABILITY: "Confirmed vulnerability",
    FindingClass.POTENTIAL_VULNERABILITY: "Potential vulnerability",
    FindingClass.CONFIGURATION_WEAKNESS: "Configuration weakness",
    FindingClass.INFORMATIONAL: "Informational observation",
    FindingClass.INTELLIGENCE_ONLY: "Intelligence-only indicator",
}
CLASS_GROUPS: tuple[tuple[FindingClass, str], ...] = (
    (FindingClass.CONFIRMED_VULNERABILITY, "Confirmed vulnerabilities"),
    (FindingClass.POTENTIAL_VULNERABILITY, "Potential vulnerabilities"),
    (FindingClass.CONFIGURATION_WEAKNESS, "Configuration weaknesses"),
    (FindingClass.INFORMATIONAL, "Informational findings"),
    (FindingClass.INTELLIGENCE_ONLY, "Intelligence-only indicators"),
)
NOT_AVAILABLE = "not available"
NO_MAPPING = "no verified mapping"

_GHSA_RE = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$", re.IGNORECASE)
_OSV_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(-[A-Za-z0-9._]+)+$")
_ATTACK_RE = re.compile(r"^(T\d{4})(?:\.(\d{3}))?(?=$|[:\s])")
_CAPEC_RE = re.compile(r"^CAPEC-(\d{1,5})(?=$|[:\s])", re.IGNORECASE)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_SENSITIVE_WORDS = {
    "value", "secret", "secrets", "password", "passwd", "pwd", "passphrase", "token", "tokens",
    "apikey", "credential", "credentials", "privatekey", "authorization",
}
_SENSITIVE_PARTS = ("secret", "password", "passwd", "token", "apikey", "privatekey", "credential")


@dataclass(frozen=True)
class Link:
    """Text plus an optional URL; ``url`` is None when the text must not be rendered as a hyperlink."""

    text: str
    url: str | None = None


def http_url(value: str) -> str | None:
    """Return ``value`` when it is a plain http(s) URL, else None (never link javascript:, data:, ...)."""
    v = value.strip()
    if v.lower().startswith(("http://", "https://")) and not re.search(r"[\s<>\"'`]", v):
        return v
    return None


def cve_link(cve: str) -> Link:
    c = cve.strip().upper()
    return Link(cve, f"https://nvd.nist.gov/vuln/detail/{c}" if _CVE_RE.match(c) else None)


def cwe_link(cwe: str) -> Link:
    m = re.fullmatch(r"(?i)\s*(?:CWE-)?(\d{1,6})\s*", cwe)
    return Link(cwe, f"https://cwe.mitre.org/data/definitions/{int(m.group(1))}.html" if m else None)


def class_of(f: Finding) -> FindingClass:
    """The stored finding class; for findings stored before attack classification existed it is derived
    from status / severity / category with the classifier's own rule (never from report-side guessing)."""
    return f.attack.finding_class if f.attack is not None else _derive_class(f)


def is_ghsa(advisory: str) -> bool:
    return advisory.strip().upper().startswith("GHSA-")


def split_advisories(ids: list[str]) -> tuple[list[str], list[str]]:
    """(GHSA ids, every other advisory id), order preserved, duplicates dropped."""
    unique = list(dict.fromkeys(ids))
    return [a for a in unique if is_ghsa(a)], [a for a in unique if not is_ghsa(a)]


def advisory_link(advisory: str) -> Link:
    """CVE -> NVD, GHSA -> GitHub Advisory Database, anything else that looks like an id -> osv.dev."""
    a = advisory.strip()
    if a.upper().startswith("CVE-"):
        return cve_link(advisory)
    if is_ghsa(a):
        return Link(advisory, f"https://github.com/advisories/{a}" if _GHSA_RE.match(a) else None)
    return Link(advisory, f"https://osv.dev/vulnerability/{a}" if _OSV_RE.match(a) and len(a) <= 80 else None)


def attack_link(technique: str) -> Link:
    """'T1552.001: name' -> https://attack.mitre.org/techniques/T1552/001/ (text kept verbatim)."""
    m = _ATTACK_RE.match(technique.strip())
    if not m:
        return Link(technique, None)
    path = m.group(1) + (f"/{m.group(2)}" if m.group(2) else "")
    return Link(technique, f"https://attack.mitre.org/techniques/{path}/")


def capec_link(capec: str) -> Link:
    m = _CAPEC_RE.match(capec.strip())
    return Link(capec, f"https://capec.mitre.org/data/definitions/{int(m.group(1))}.html" if m else None)


def edb_url(edb_id: object) -> str | None:
    edb = str(edb_id if edb_id is not None else "").strip()
    return f"https://www.exploit-db.com/exploits/{edb}" if edb.isdigit() else None


def iso_z(dt: datetime | None) -> str | None:
    """ISO 8601 UTC with a 'Z' suffix; naive datetimes are stored as UTC by vulnix."""
    if dt is None:
        return None
    dt = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def finding_refs(findings: list[Finding]) -> dict[int, str]:
    """Display reference per finding (by ``id()``): the orchestrator id, else a positional one."""
    return {id(f): f.finding_id or f"F-{i:05d}" for i, f in enumerate(findings, 1)}


def anchor_for(ref: str) -> str:
    return "finding-" + re.sub(r"[^A-Za-z0-9_-]", "-", ref)


def is_sensitive_key(key: str) -> bool:
    low = key.lower()
    words = [w for w in re.split(r"[^a-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower()) if w]
    squashed = re.sub(r"[^a-z0-9]", "", low)
    return any(w in _SENSITIVE_WORDS for w in words) or any(p in squashed for p in _SENSITIVE_PARTS)


def mask_sensitive(data: Any) -> Any:
    """Recursively replace values stored under secret-looking keys with the redaction mask."""
    if isinstance(data, dict):
        out: dict[str, Any] = {}
        for k, v in data.items():
            key = str(k)
            if is_sensitive_key(key) and v is not None and not isinstance(v, bool):
                out[key] = MASK
            else:
                out[key] = mask_sensitive(v)
        return out
    if isinstance(data, (list, tuple)):
        return [mask_sensitive(v) for v in data]
    return data


def data_fields(data: dict[str, Any], limit: int = 300) -> list[tuple[str, str]]:
    """Masked, sorted, display-ready key/value pairs of an Evidence.data mapping."""
    rows: list[tuple[str, str]] = []
    for key, value in sorted(mask_sensitive(data).items()):
        text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
        rows.append((key, text if len(text) <= limit else text[:limit] + " ... (truncated)"))
    return rows


def plural(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"
