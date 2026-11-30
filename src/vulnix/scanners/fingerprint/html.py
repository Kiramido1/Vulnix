"""HTML markers of frontend frameworks and CMSs, read with BeautifulSoup (markup is parsed, never executed).

Limits: only the markup of the fetched page is inspected; bundled/minified frameworks that
leave no marker in the HTML are not detected, and versions come only from explicit markers
(ng-version, generator meta, versioned asset URLs).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import TYPE_CHECKING

from bs4 import BeautifulSoup

from vulnix.models import Confidence

if TYPE_CHECKING:
    from vulnix.scanners.fingerprint.analyzer import TechSet

MAX_HTML_CHARS = 2_000_000
_TAIL = r"(?:[@/\-](\d+\.\d+\.\d+))?(?:\.[a-z][a-z\-]*)*\.js(?:$|\?)"
_REACT_SCRIPT = re.compile(rf"(?i)(?:^|/)react(?:-dom)?{_TAIL}|/react(?:-dom)?@(\d+\.\d+\.\d+)/")
_VUE_SCRIPT = re.compile(rf"(?i)(?:^|/)vue{_TAIL}|/vue@(\d+\.\d+\.\d+)/")
_JQUERY_SCRIPT = re.compile(rf"(?i)(?:^|/)jquery{_TAIL}|/jquery@(\d+\.\d+\.\d+)/")
_ANGULARJS_SCRIPT = re.compile(r"(?i)(?:^|/)angular(?:js)?(?:[@/\-](1\.\d+\.\d+))?(?:\.min)?\.js(?:$|\?)|/angularjs/(1\.\d+\.\d+)/")
_VUE_SCOPED = re.compile(r"^data-v-[0-9a-f]{6,10}$")
_SVELTE_CLASS = re.compile(r"^svelte-[a-z0-9]{5,}$")
GeneratorParser = Callable[[str], tuple[str, str, str | None] | None]


def _version(match: re.Match[str]) -> str | None:
    return next((g for g in match.groups() if g), None)


def fingerprint_html(techs: TechSet, body: str, parse_generator: GeneratorParser) -> None:
    if "<" not in body:
        return
    try:
        soup = BeautifulSoup(body[:MAX_HTML_CHARS], "html.parser")
    except Exception:  # noqa: BLE001 - hostile markup must never abort a scan
        return
    urls = [str(v) for tag in soup.find_all(["script", "link", "img", "a"]) for v in (tag.get("src"), tag.get("href")) if v]
    _generator(techs, soup, parse_generator)
    _asset_urls(techs, urls)
    _dom_markers(techs, soup)


def _generator(techs: TechSet, soup: BeautifulSoup, parse_generator: GeneratorParser) -> None:
    for meta in soup.find_all("meta"):
        if str(meta.get("name", "")).lower() != "generator":
            continue
        content = str(meta.get("content", ""))
        if parsed := parse_generator(content):
            techs.add(parsed[0], parsed[1], f'<meta name="generator" content="{content[:80]}">', version=parsed[2],
                      version_source="meta generator tag" if parsed[2] else None)


def _asset_urls(techs: TechSet, urls: list[str]) -> None:
    def any_url(needle: str) -> str | None:
        return next((u for u in urls if needle in u), None)

    if u := any_url("/_next/static"):
        techs.add("Next.js", "frontend", f"asset URL {u[:120]}")
    if u := any_url("/_nuxt/"):
        techs.add("Nuxt", "frontend", f"asset URL {u[:120]}")
    if u := any_url("/@vite/client"):
        techs.add("Vite", "frontend", f"script {u[:120]} (Vite development server)")
    if u := any_url("/_app/immutable/"):
        techs.add("SvelteKit", "frontend", f"asset URL {u[:120]}")
    if u := any_url("/wp-content/") or any_url("/wp-includes/"):
        techs.add("WordPress", "backend", f"asset URL {u[:120]}")
    if u := any_url("/sites/default/files/") or any_url("/core/misc/drupal"):
        techs.add("Drupal", "backend", f"asset URL {u[:120]}")
    if u := any_url("/static/admin/css/"):
        techs.add("Django", "backend", f"Django admin asset URL {u[:120]}")
    for pattern, name in ((_REACT_SCRIPT, "React"), (_VUE_SCRIPT, "Vue"), (_JQUERY_SCRIPT, "jQuery"),
                          (_ANGULARJS_SCRIPT, "AngularJS")):
        for u in urls:
            if m := pattern.search(u):
                version = _version(m)
                techs.add(name, "frontend", f"script URL {u[:120]}", version=version,
                          version_source="script URL" if version else None, confidence=Confidence.MEDIUM)
                break


def _dom_markers(techs: TechSet, soup: BeautifulSoup) -> None:
    if soup.find("script", id="__NEXT_DATA__") is not None:
        techs.add("Next.js", "frontend", '<script id="__NEXT_DATA__">')
    if soup.find(id="__nuxt") is not None:
        techs.add("Nuxt", "frontend", 'element with id="__nuxt"')
    if soup.find(attrs={"data-reactroot": True}) is not None:
        techs.add("React", "frontend", "data-reactroot attribute")
    if (tag := soup.find(attrs={"ng-version": True})) is not None:
        version = str(tag.get("ng-version", "")).strip()
        ok = bool(re.fullmatch(r"\d+(?:\.\d+)*[\w.\-]*", version))
        techs.add("Angular", "frontend", f'ng-version="{version[:40]}" attribute', version=version if ok else None,
                  version_source="ng-version attribute" if ok else None)
    elif soup.find(attrs={"ng-app": True}) is not None:
        techs.add("AngularJS", "frontend", "ng-app attribute", confidence=Confidence.MEDIUM)
    if soup.find(attrs={"data-v-app": True}) is not None:
        techs.add("Vue", "frontend", "data-v-app attribute")
    else:
        scoped = next((a for tag in soup.find_all(True) for a in tag.attrs if _VUE_SCOPED.match(a)), None)
        if scoped:
            techs.add("Vue", "frontend", f"scoped-style attribute {scoped}", confidence=Confidence.MEDIUM)
    for tag in soup.find_all(class_=True):
        classes = tag.get("class") or []
        if hit := next((c for c in classes if _SVELTE_CLASS.match(c)), None):
            techs.add("Svelte", "frontend", f"scoped class {hit}", confidence=Confidence.MEDIUM)
            break
    if soup.find("script", attrs={"data-drupal-selector": "drupal-settings-json"}) is not None:
        techs.add("Drupal", "backend", "drupalSettings JSON script element")
    if soup.find("input", attrs={"name": "csrfmiddlewaretoken"}) is not None:
        techs.add("Django", "backend", "csrfmiddlewaretoken form field", confidence=Confidence.MEDIUM)
    if soup.find("meta", attrs={"name": "csrf-param"}) is not None and soup.find("meta", attrs={"name": "csrf-token"}):
        techs.add("Ruby on Rails", "backend", "csrf-param and csrf-token meta tags", confidence=Confidence.MEDIUM)
    title = soup.title.get_text(strip=True) if soup.title else ""
    if title.endswith("| Django site admin"):
        techs.add("Django", "backend", "Django admin page title")
