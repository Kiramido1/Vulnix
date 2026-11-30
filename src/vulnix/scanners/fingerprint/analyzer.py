"""Pure technology fingerprinting from one HTTP response: headers, cookie names and HTML.

Produces ``Technology`` inventory entries, never findings. A version is recorded only when
the response literally contains it, and ``version_source`` names where it was read. Everything
here is what the server chose to announce: headers can be removed or faked, so the absence of
a technology proves nothing and LOW/MEDIUM confidence entries are hints.
"""

from __future__ import annotations

import re

from vulnix.models import Confidence, TechEvidence, Technology
from vulnix.scanners.fingerprint import signatures as sig
from vulnix.scanners.fingerprint.html import fingerprint_html

_COMMENT = re.compile(r"\([^)]*\)")
_VERSION = re.compile(r"\d[\w.\-+~]*")
_GENERATOR = re.compile(r"^\s*([A-Za-z][A-Za-z0-9.!]*(?: [A-Za-z]+)*?)(?:[ /]v?(\d[\w.\-]*))?\s*(?:\(|-|$)")
_PRODUCT_HEADERS = ("server", "x-powered-by")
_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


class TechSet:
    """Collects technologies, merging repeated sightings of the same name."""

    def __init__(self) -> None:
        self._by_name: dict[str, Technology] = {}

    def add(
        self, name: str, category: str, detail: str, *, version: str | None = None,
        version_source: str | None = None, confidence: Confidence | str = Confidence.HIGH,
    ) -> None:
        confidence = Confidence(confidence)
        tech = self._by_name.get(name)
        if tech is None:
            tech = self._by_name[name] = Technology(name=name, category=category, confidence=confidence)
        elif _RANK[confidence] > _RANK[tech.confidence]:
            tech.confidence = confidence
        tech.evidence.append(TechEvidence(source="http", detail=detail))
        if version and not tech.version:
            tech.version, tech.version_source = version, version_source
        for implied, implied_category in sig.IMPLIES.get(name, []):
            if implied not in self._by_name:
                self.add(implied, implied_category, f"implied by {name}",
                         confidence=min(confidence, Confidence.MEDIUM, key=_RANK.__getitem__))

    def result(self) -> list[Technology]:
        return list(self._by_name.values())


def parse_products(value: str) -> list[tuple[str, str | None]]:
    """Split a product header ('Apache/2.4.49 (Unix) OpenSSL/1.1.1k') into (name, version|None) tokens."""
    products: list[tuple[str, str | None]] = []
    for token in _COMMENT.sub(" ", value).replace(",", " ").split():
        name, _, version = token.partition("/")
        if name:
            products.append((name, version if _VERSION.fullmatch(version) else None))
    return products


def _product_header(techs: TechSet, header: str, value: str) -> None:
    matched_special: set[str] = set()
    for pattern, name, category in sig.HEADER_PATTERNS:
        if m := pattern.search(value):
            techs.add(name, category, f"{header}: {value}", version=m.group(1) or None, version_source=f"{header} header")
            matched_special.add(name)
    for token, version in parse_products(value):
        known = sig.PRODUCTS.get(token.lower())
        if known is None:
            if version and header.lower() == "server" and re.fullmatch(r"[A-Za-z][\w.\-]{1,39}", token):
                techs.add(token, "server", f"{header}: {value}", version=version, version_source=f"{header} header",
                          confidence=Confidence.MEDIUM)
            continue
        if known[0] in matched_special:
            continue
        techs.add(known[0], known[1], f"{header}: {value}", version=version,
                  version_source=f"{header} header" if version else None)


def parse_generator(value: str) -> tuple[str, str, str | None] | None:
    """('WordPress 6.4.2') -> (canonical, category, version|None); None for unknown generators."""
    m = _GENERATOR.match(value)
    if not m:
        return None
    known = sig.GENERATORS.get(m.group(1).strip().lower())
    return (known[0], known[1], m.group(2)) if known else None


def _headers(techs: TechSet, headers: list[tuple[str, str]]) -> None:
    for header, raw in headers:
        low, value = header.lower(), raw.strip()
        if not value:
            continue
        if low in _PRODUCT_HEADERS:
            _product_header(techs, header, value)
        elif low == "via":
            for pattern, name, category in sig.HEADER_PATTERNS:
                if m := pattern.search(value):
                    techs.add(name, category, f"{header}: {value}", version=m.group(1) or None,
                              version_source=f"{header} header")
        elif low in ("x-aspnet-version", "x-aspnetmvc-version"):
            name = "ASP.NET" if low == "x-aspnet-version" else "ASP.NET MVC"
            version = value if _VERSION.fullmatch(value) else None
            techs.add(name, "backend", f"{header}: {value}", version=version,
                      version_source=f"{header} header" if version else None)
        elif low == "x-generator":
            if parsed := parse_generator(value):
                techs.add(parsed[0], parsed[1], f"{header}: {value}", version=parsed[2],
                          version_source=f"{header} header" if parsed[2] else None)
        elif low in ("x-drupal-cache", "x-drupal-dynamic-cache"):
            techs.add("Drupal", "backend", f"{header} header present")
        elif low == "x-runtime" and re.fullmatch(r"\d+\.\d+", value):
            techs.add("Ruby on Rails", "backend", f"{header} header present (Rack::Runtime, enabled by default in Rails)",
                      confidence=Confidence.LOW)


def _cookies(techs: TechSet, cookie_names: list[str]) -> None:
    lowered = {n.lower() for n in cookie_names}
    for name in cookie_names:
        if known := sig.COOKIES.get(name.lower()):
            techs.add(known[0], known[1], f"cookie name {name}", confidence=known[2])
        for pattern, tech, category, confidence in sig.COOKIE_PATTERNS:
            if pattern.search(name):
                techs.add(tech, category, f"cookie name {name}", confidence=confidence)
    if "csrftoken" in lowered:
        both = "sessionid" in lowered
        techs.add("Django", "backend", "cookie names csrftoken" + (" and sessionid" if both else ""),
                  confidence=Confidence.MEDIUM if both else Confidence.LOW)
    if "xsrf-token" in lowered and "laravel_session" in lowered:
        techs.add("Laravel", "backend", "cookie names XSRF-TOKEN and laravel_session")


def _error_pages(techs: TechSet, body: str) -> None:
    for pattern, name, category, confidence in sig.ERROR_PAGES:
        if m := pattern.search(body):
            version = m.group(1) or None
            techs.add(name, category, f"default error/debug page signature for {name}", version=version,
                      version_source="error page body" if version else None, confidence=confidence)


def fingerprint(headers: list[tuple[str, str]], body: str, cookie_names: list[str]) -> list[Technology]:
    """Identify technologies announced by one response. Never raises on malformed input."""
    techs = TechSet()
    _headers(techs, headers)
    _cookies(techs, cookie_names)
    if body:
        _error_pages(techs, body)
        fingerprint_html(techs, body, parse_generator)
    return techs.result()
