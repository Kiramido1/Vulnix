"""Per-finding detail view shared by the HTML and Markdown renderers.

``build_groups`` turns one Finding into ordered groups of labelled fields, so both human-readable formats
print exactly the same statements. Every required item always gets a row: when the data is missing the
row says "not available" (or "no verified mapping" for framework mappings) instead of disappearing.

Limits: nothing is inferred beyond what the finding stores. The only derived values are the CVSS version
read from the vector prefix, EPSS shown additionally as a percentage, and the reproduction line, which
restates the request data recorded in ``Evidence.data`` (already redacted by the scanner, masked again here).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from vulnix.models import Category, Evidence, EvidenceType, Finding
from vulnix.reporting.common import (
    CLASS_LABELS,
    NO_MAPPING,
    NOT_AVAILABLE,
    STATUS_LABELS,
    Link,
    advisory_link,
    attack_link,
    capec_link,
    class_of,
    cve_link,
    cwe_link,
    data_fields,
    edb_url,
    http_url,
    mask_sensitive,
)

EPSS_MEANING = "estimated probability of exploitation in the next 30 days"
EXPLOIT_CARD_CAVEAT = (
    "A public exploit reference means exploit code or a write-up exists for the vulnerability. It does not "
    "prove that this target is exploitable."
)
LIVE_LIMITATION = (
    "Observed once, at scan time, from the scanner's network location. Other paths, hosts, clients, "
    "authenticated states or later configurations were not observed."
)
NOT_CLASSIFIED = (
    "No attack classification was stored with this finding (scan stored before classification existed). "
    "The finding class was derived from its status, severity and category at report time; framework "
    "mappings, attack scenario and impact were not derived."
)
NO_INTEL = "not available (no vulnerability intelligence is attached to this finding)"
_LIVE_TYPES = (EvidenceType.HTTP_RESPONSE, EvidenceType.HTTP_EXCHANGE, EvidenceType.TLS_HANDSHAKE)
_CIA = ("confidentiality", "integrity", "availability")


@dataclass(frozen=True)
class Field:
    """One labelled row. ``kind``: inline (comma separated) | list (one value per line) | prose | small."""

    label: str
    values: tuple[Link, ...]
    kind: str = "inline"
    note: str = ""


@dataclass(frozen=True)
class Group:
    key: str
    title: str
    fields: tuple[Field, ...]


@dataclass(frozen=True)
class ProvenanceRow:
    source: str
    contributed: str
    reference: Link


def _text(label: str, value: object, kind: str = "inline", note: str = "", missing: str = NOT_AVAILABLE) -> Field:
    text = "" if value is None else str(value).strip()
    return Field(label, (Link(text or missing),), kind, note)


def _many(label: str, links: list[Link], kind: str = "inline", note: str = "", missing: str = NOT_AVAILABLE) -> Field:
    return Field(label, tuple(links) or (Link(missing),), kind, note)


def _plain(label: str, values: list[str], kind: str = "list", note: str = "", missing: str = NOT_AVAILABLE) -> Field:
    return _many(label, [Link(v) for v in values if str(v).strip()], kind, note, missing)


def is_dependency_finding(f: Finding) -> bool:
    return f.category is Category.DEPENDENCY or bool(f.package)


def is_live_finding(f: Finding) -> bool:
    return http_url(f.target) is not None or any(e.type in _LIVE_TYPES for e in f.evidence)


def component_label(f: Finding) -> str:
    """Component, plus package@version for dependencies."""
    if not f.package:
        return f.component.value
    package = f"{f.package}@{f.package_version}" if f.package_version else f"{f.package} (version unknown)"
    return f"{f.component.value}: {package}" + (f" [{f.ecosystem}]" if f.ecosystem else "")


def cvss_version(f: Finding) -> str | None:
    i = f.intel
    if i is None:
        return None
    if i.cvss_version:
        return i.cvss_version
    m = re.match(r"CVSS:(\d+\.\d+)/", i.cvss_vector or "")
    return m.group(1) if m else None


def cvss_text(f: Finding) -> str:
    """Score, version, vector and source in one line; each missing part is named as missing."""
    i = f.intel
    if i is None or (i.cvss_score is None and not i.cvss_vector):
        return NOT_AVAILABLE
    score = f"{i.cvss_score:.1f}" if i.cvss_score is not None else "score not available"
    return (
        f"{score} (CVSS version: {cvss_version(f) or NOT_AVAILABLE}; vector: {i.cvss_vector or NOT_AVAILABLE}; "
        f"source: {i.cvss_source or NOT_AVAILABLE})"
    )


def _percent(p: float) -> str:
    return f"{p * 100 if p <= 1 else p:.2f}%"


def epss_text(f: Finding) -> str:
    i = f.intel
    if i is None or i.epss_score is None:
        return NOT_AVAILABLE
    percentile = f"percentile {_percent(i.epss_percentile)}" if i.epss_percentile is not None else "percentile not available"
    return (
        f"{i.epss_score:.5f} ({_percent(i.epss_score)} {EPSS_MEANING}); {percentile}; "
        f"EPSS date: {i.epss_date or NOT_AVAILABLE}"
    )


def kev_text(f: Finding) -> str:
    i = f.intel
    if i is None:
        return NO_INTEL if f.cve_ids else "not applicable (the finding references no CVE)"
    if not i.known_exploited:
        return "not listed"
    return (
        f"Listed in the CISA Known Exploited Vulnerabilities catalogue; date added: {i.kev_date_added or NOT_AVAILABLE}; "
        f"due date: {i.kev_due_date or NOT_AVAILABLE}; required action: {i.kev_required_action or NOT_AVAILABLE}; "
        f"known ransomware campaign use: {i.kev_ransomware or NOT_AVAILABLE}"
    )


def exploit_links(f: Finding) -> list[Link]:
    out: list[Link] = []
    for e in f.intel.public_exploits if f.intel else []:
        edb = str(e.get("edb_id", "") if e.get("edb_id") is not None else "").strip()
        verified = e.get("verified")
        facts = [str(e[k]) for k in ("type", "platform") if e.get(k)]
        facts.append("verified by Exploit-DB" if verified else "verification unknown" if verified is None else "not verified")
        title = str(e.get("title") or "title not available")
        out.append(Link(f"EDB-{edb or 'unknown'}: {title} ({', '.join(facts)})", edb_url(edb)))
    return out


def identifier_links(f: Finding) -> list[Link]:
    """CVE ids, then advisory ids (GHSA / OSV), then rejected CVE aliases marked as rejected."""
    seen: dict[str, Link] = {}
    for cve in f.cve_ids:
        seen.setdefault(cve, cve_link(cve))
    if f.intel:
        for advisory in f.intel.advisory_ids:
            seen.setdefault(advisory, advisory_link(advisory))
        for cve in f.intel.rejected_cves:
            link = cve_link(cve)
            seen[cve] = Link(f"{cve} (rejected: withdrawn by CVE.org / NVD)", link.url)
    return list(seen.values())


def manifest_data(f: Finding) -> tuple[Evidence | None, dict[str, Any]]:
    for e in f.evidence:
        if e.type is EvidenceType.MANIFEST:
            return e, mask_sensitive(e.data)
    return None, {}


def _dependency_group(f: Finding) -> Group:
    ev, data = manifest_data(f)
    i = f.intel
    constraint = data.get("constraint")
    installed = f.package_version or f"unknown: declared range {constraint or NOT_AVAILABLE}"
    direct = data.get("direct")
    relation = NOT_AVAILABLE if direct is None else "direct" if direct else "transitive"
    parents = [str(p) for p in data.get("parents") or []]
    where = f" (declared in {ev.file})" if ev and ev.file else ""
    if parents:
        path = [f"required by {p}" for p in parents]
    elif direct:
        path = [f"direct dependency of the project{where}"]
    else:
        path = []
    locked = data.get("locked")
    return Group("dependency", "Dependency details", (
        _text("Ecosystem", f.ecosystem),
        _text("Package name", f.package),
        _text("Installed version", installed),
        _text("Affected version range", i.affected_range if i else None),
        _plain("Fixed version(s)", list(i.fixed_versions) if i else [], "inline"),
        _text("Direct or transitive", relation),
        _plain("Dependency path", path, missing="not available (the manifest evidence records no parent packages)"),
        _text("Version resolved from a lockfile", None if locked is None else "yes" if locked else "no (declared only)"),
    ))


def _join(value: object) -> str:
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value)
    return str(value)


def reproduction(f: Finding, e: Evidence) -> str:
    """How the observation was made, restated from the recorded (masked) request data only."""
    d = mask_sensitive(e.data)
    request = d.get("request") if isinstance(d.get("request"), dict) else {}
    url = d.get("url") or d.get("set_by") or f.target
    method = d.get("method") or request.get("method")
    if e.type is EvidenceType.TLS_HANDSHAKE:
        head = f"TLS handshake with {f.target}"
    else:
        head = f"{method} {url}" if method else f"Request to {url} (HTTP method not recorded)"
    if d.get("status") is not None:
        head += f" returned HTTP status {d['status']}"
    parts = [head]
    origin = d.get("origin") or request.get("origin")
    if origin:
        parts.append(f"request Origin: {origin}")
    if d.get("header"):
        values = d.get("values")
        parts.append(f"response header {d['header']}: {_join(values) if values else 'no value recorded'}")
    if d.get("redirect_chain"):
        chain = d["redirect_chain"]
        parts.append("redirect chain: " + (" -> ".join(str(c) for c in chain) if isinstance(chain, (list, tuple)) else str(chain)))
    parts.append(f"observation: {e.description}")
    return "; ".join(parts)


def _live_group(f: Finding) -> Group:
    live = [e for e in f.evidence if e.type in _LIVE_TYPES]
    url = next((str(e.data[k]) for e in live for k in ("url", "set_by") if e.data.get(k)), f.target)
    exchange = [f"{key}: {value}" for e in live for key, value in data_fields(e.data)]
    return Group("live", "Live observation", (
        _text("Affected URL", url),
        _plain("Response headers / request-response evidence", exchange,
               missing="not available (the scanner recorded no request or response data)"),
        _plain("Reproduction conditions", [reproduction(f, e) for e in live],
               missing="not available (no live evidence record is attached)"),
        _text("Limitations and confidence", f"Confidence {f.confidence.value}. {LIVE_LIMITATION}"),
    ))


def build_groups(f: Finding, ref: str, location: str) -> tuple[Group, ...]:
    a, i, cls = f.attack, f.intel, class_of(f)
    derived = " (derived at report time)" if a is None else ""
    overview = Group("overview", "Overview", (
        _text("Finding ID", ref),
        _text("Title", f.title),
        _text("Severity", f.severity.value),
        _text("Confidence", f.confidence.value),
        _text("Status", STATUS_LABELS[f.status]),
        _text("Finding class", CLASS_LABELS[cls] + derived),
        _text("Vulnerability category", a.vulnerability_type if a else None),
        _text("Affected asset", f.target),
        _text("Affected component", component_label(f)),
        _text("Location", location, missing="not available (no file location recorded)"),
        _text("Rule", f"{f.rule_id} (scanner category {f.category.value}; module {f.scanner or 'not recorded'})"),
    ))
    exploits = exploit_links(f)
    unmapped = NO_MAPPING if a is not None else NOT_AVAILABLE  # without a stored profile no mapping was attempted
    classification = Group("classification", "Classification and identifiers", (
        _many("CWE", [cwe_link(c) for c in f.cwe_ids]),
        _plain("OWASP Top 10", list(a.owasp) if a else [], "inline", missing=unmapped),
        _plain("OWASP API Security Top 10", list(a.owasp_api) if a else [], "inline", missing=unmapped),
        _many("MITRE ATT&CK", [attack_link(t) for t in a.mitre_attack] if a else [], missing=unmapped),
        _many("CAPEC", [capec_link(c) for c in a.capec] if a else [], missing=unmapped),
        _many("Related CVE / GHSA / OSV identifiers", identifier_links(f), missing="none recorded"),
        _plain("Mapping basis", list(a.mapping_basis) if a else [], "small",
               missing=NOT_CLASSIFIED if a is None else "not recorded"),
        _plain("Not mapped", list(a.unmapped) if a else [], "small",
               missing=NOT_AVAILABLE if a is None else "none recorded"),
    ))
    intel = [
        _text("CVSS", cvss_text(f)),
        _text("EPSS", epss_text(f)),
        _text("CISA KEV", kev_text(f)),
        _many("Public exploit availability", exploits, "list",
              note=f"{len(exploits)} public exploit reference{'s' if len(exploits) != 1 else ''}. {EXPLOIT_CARD_CAVEAT}" if exploits else "",
              missing="none recorded" if i is not None else NO_INTEL),
    ]
    if i is not None:
        if i.original_severity:
            intel.append(_text("Advisory severity", i.original_severity.value))
        if i.cna:
            intel.append(_text("Assigning CNA", i.cna))
        if not is_dependency_finding(f):
            if i.affected_range:
                intel.append(_text("Affected range", i.affected_range))
            if i.fixed_versions:
                intel.append(_plain("Fixed versions", list(i.fixed_versions), "inline"))
        if i.sources:
            intel.append(_plain("Intelligence sources", list(i.sources), "inline"))
    cia = a.cia if a else {}
    cia_text = "; ".join(f"{k.capitalize()}: {cia.get(k) or 'UNKNOWN'}" for k in _CIA) if cia else NOT_AVAILABLE
    attack = Group("attack", "Attack and impact", (
        _text("Attack scenario", a.attack_scenario if a else None, "prose"),
        _text("Potential attack type", a.attack_type if a else None),
        _plain("Prerequisites", list(a.prerequisites) if a else []),
        _text("Impact on confidentiality / integrity / availability", cia_text,
              note=f"Basis: {a.cia_basis}" if a and a.cia_basis else "Basis: not recorded" if cia else ""),
        _plain("Potential impact", list(a.potential_impact) if a else []),
        _text("Business impact", a.business_impact if a else None, "prose"),
        _text("Impact stated by the scanner", f.impact, "prose"),
    ))
    groups = [overview, classification, Group("intel", "Vulnerability intelligence", tuple(intel)), attack]
    if is_dependency_finding(f):
        groups.append(_dependency_group(f))
    if is_live_finding(f):
        groups.append(_live_group(f))
    return tuple(groups)


def risk_fields(f: Finding) -> tuple[Field, ...]:
    r = f.risk
    if r is None:
        return (_text("Risk score", "not scored"), _text("Priority", "not scored"))
    return (
        _text("Risk score", f"{r.score:.1f} of 100 (custom prioritisation score; original severity {f.severity.value})"),
        _text("Priority", r.priority),
        _plain("Rationale", list(r.rationale), missing="none recorded"),
        *((_plain("Not known", list(r.unknowns)),) if r.unknowns else ()),
    )


def provenance_rows(f: Finding) -> tuple[ProvenanceRow, ...]:
    rows = []
    for p in f.source_provenance:
        ref = str(p.get("reference") or "").strip()
        rows.append(ProvenanceRow(
            source=str(p.get("source") or NOT_AVAILABLE),
            contributed=str(p.get("contributed") or NOT_AVAILABLE),
            reference=Link(ref or NOT_AVAILABLE, http_url(ref)),
        ))
    return tuple(rows)
