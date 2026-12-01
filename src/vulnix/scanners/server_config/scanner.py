"""MODULE E (files) - NGINX / Apache httpd configuration auditor. I/O only: finds the configuration
files under the scan root, resolves includes inside the root and feeds the parsers and analyzers.

Detection
* NGINX: ``nginx.conf``; ``*.conf`` files and files below a directory named ``nginx``, ``conf.d``,
  ``sites-available`` or ``sites-enabled`` that contain a ``server {`` or ``http {`` block.
* Apache: ``httpd.conf``, ``apache2.conf``, ``.htaccess``; ``*.conf`` files that contain ``<VirtualHost``,
  ``LoadModule`` or ``<Directory``; ``*.conf`` / ``*.load`` files and vhost files below ``apache2/`` or
  ``httpd/``.

A main configuration is analysed once together with everything it includes; files that were merged into
a main configuration are not analysed again on their own. Include patterns are resolved strictly inside
the scan root (see includes.py). When the scan root is a single file, no include is read at all.

Limits: symbolic links are never followed (Debian ``sites-enabled`` links are skipped; the real files in
``sites-available`` are analysed instead). Relative includes are resolved against the directory of the
main configuration file (and its parent, for ``conf/httpd.conf`` layouts), which is the usual but not
the only possible server root.
"""

from __future__ import annotations

import re
from pathlib import Path

from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.models import Confidence, Finding, TechEvidence, Technology
from vulnix.scanners.server_config.apache_parser import parse_apache
from vulnix.scanners.server_config.apache_rules import analyze_apache
from vulnix.scanners.server_config.includes import FsIncludeLoader, IncludeLoader, IncludeResult
from vulnix.scanners.server_config.nginx_parser import ParseError, parse_nginx
from vulnix.scanners.server_config.nginx_rules import analyze_nginx

NGINX = "NGINX"
APACHE = "Apache HTTP Server"

_NGINX_BLOCK = re.compile(r"(?m)(?:^|[;{}])[ \t]*(?:server|http)\s*\{")
_NGINX_HTTP = re.compile(r"(?m)^[ \t]*http\s*\{")
_APACHE_HINT = re.compile(r"(?mi)^[ \t]*(?:<VirtualHost\b|LoadModule[ \t]|<Directory\b)")
_NGINX_DIRS = frozenset({"nginx", "conf.d", "sites-available", "sites-enabled"})
_APACHE_DIRS = frozenset({"apache2", "httpd"})
_APACHE_VHOST_DIRS = frozenset({"sites-available", "sites-enabled", "conf-available", "conf-enabled", "conf.d"})
_APACHE_MAIN = frozenset({"httpd.conf", "apache2.conf"})
_FRAGMENT_DIRS = _NGINX_DIRS | _APACHE_VHOST_DIRS | {"conf", "mods-enabled", "mods-available", "extra"}


def classify(rel: str, text: str | None) -> tuple[str, str] | None:
    """('nginx' | 'apache', 'main' | 'fragment' | 'htaccess') for a file, or None when it is neither.

    ``rel`` is the path relative to the scan root (posix); ``text`` may be None for an unreadable file.
    """
    parts = rel.lower().split("/")
    name, dirs = parts[-1], set(parts[:-1])
    if name == ".htaccess":
        return ("apache", "htaccess")
    if name in _APACHE_MAIN:
        return ("apache", "main")
    if text is None:
        return None
    if name == "nginx.conf":
        return ("nginx", "main")
    is_conf = name.endswith(".conf")
    looks_nginx = bool(_NGINX_BLOCK.search(text))
    looks_apache = bool(_APACHE_HINT.search(text))
    if is_conf or dirs & (_NGINX_DIRS | _APACHE_DIRS):
        if looks_apache and not looks_nginx:
            return ("apache", "fragment")
        if looks_nginx and (is_conf or dirs & _NGINX_DIRS):
            return ("nginx", "main" if _NGINX_HTTP.search(text) else "fragment")
    if dirs & _APACHE_DIRS and not looks_nginx and (
        name.endswith((".conf", ".load")) or parts[-2] in _APACHE_VHOST_DIRS
    ):
        return ("apache", "fragment")
    return None


def _is_candidate(rel: str) -> bool:
    """Cheap pre-filter on the path so that only plausible files are read."""
    parts = rel.lower().split("/")
    name = parts[-1]
    return (
        name.endswith((".conf", ".load")) or name == ".htaccess"
        or bool(set(parts[:-1]) & (_NGINX_DIRS | _APACHE_DIRS))
    )


# Rules that report something *missing*; an http block the file is included from could supply it.
_INHERITED_ABSENCE_RULES = {"SRV-NGINX-SERVER-TOKENS", "SRV-NGINX-MISSING-SECURITY-HEADERS", "SRV-NGINX-NO-HSTS"}


class _ChainLoader:
    """Tries several include loaders (different base directories) and keeps the first that finds files."""

    def __init__(self, loaders: list[FsIncludeLoader]) -> None:
        self.loaders = loaders

    def __call__(self, pattern: str, current_file: str) -> IncludeResult:
        first: IncludeResult | None = None
        for loader in self.loaders:
            result = loader(pattern, current_file)
            if result.files:
                return result
            first = first or result
        return first or IncludeResult(note=f"{current_file}: include '{pattern}' was not read")

    @property
    def loaded(self) -> set[str]:
        return set().union(*(loader.loaded for loader in self.loaders))


def _single_file_loader(pattern: str, current_file: str) -> IncludeResult:
    return IncludeResult(
        note=f"{current_file}: include '{pattern}' not read (the scan target is a single file; scan the "
             "configuration directory to analyse included files)"
    )


@register
class ServerConfigScanner(Scanner):
    name = "server-config"
    title = "Web server configuration audit"
    kind = ScanKind.CONFIG

    async def run(self, ctx: ScanContext) -> list[Finding]:
        assert ctx.root is not None
        root = ctx.root
        single = root.is_file()
        files: dict[str, tuple[Path, str, str, str | None]] = {}  # rel -> (path, server, kind, text)
        for path in ctx.iter_files():
            rel = path.name if single else ctx.rel(path)
            if not single and not _is_candidate(rel):
                continue
            text = ctx.read_text(path)
            found = classify(rel, text)
            if found is None and single and text is not None:
                found = self._classify_single(text)
            if found is None:
                continue
            if text is None:
                ctx.inventory.notes.append(f"server-config: skipped {rel} (unreadable, binary or too large)")
                continue
            files[rel] = (path, found[0], found[1], text)

        findings: list[Finding] = []
        merged: set[str] = set()  # files analysed as part of a main configuration
        order = sorted(files, key=lambda r: (files[r][2] != "main", r))  # main configurations first
        main_dirs: dict[str, Path] = {}
        for rel in order:
            path, server, kind, text = files[rel]
            if rel in merged:
                continue
            assert text is not None
            loader = self._loader(ctx, path, server, kind, main_dirs, single)
            try:
                if server == "nginx":
                    tree = parse_nginx(text, rel, loader)
                    found_now = analyze_nginx(tree, rel)
                    notes = tree.notes
                else:
                    atree = parse_apache(text, rel, loader, kind=kind)
                    found_now = analyze_apache(atree, rel)
                    notes = atree.notes
            except ParseError as exc:
                ctx.inventory.notes.append(f"server-config: skipped {rel} (could not parse: {exc})")
                continue
            except RecursionError:
                ctx.inventory.notes.append(f"server-config: skipped {rel} (could not parse: nesting too deep)")
                continue
            if kind == "main":
                main_dirs.setdefault(server, path.parent)
            elif server == "nginx" and kind == "fragment" and self._is_orphan(path, main_dirs.get("nginx")):
                # The main configuration of this server root was analysed with everything it includes and
                # this file was not part of it (a template, a disabled site). Whether it inherits
                # server_tokens or headers from an http block cannot be known, so only what the file
                # itself says is reported.
                found_now = [f for f in found_now if f.rule_id not in _INHERITED_ABSENCE_RULES]
            if isinstance(loader, _ChainLoader):
                # A file merged into a tree is never analysed again on its own, and the tree itself
                # is not re-analysed when a later main configuration happens to include it.
                merged |= loader.loaded
            findings.extend(found_now)
            ctx.inventory.notes.extend(f"server-config: {note}" for note in notes)
            self._add_tech(ctx, server, kind, rel)
        return findings

    @staticmethod
    def _is_orphan(path: Path, main_dir: Path | None) -> bool:
        if main_dir is None:
            return False
        here, base = path.resolve(), main_dir.resolve()
        return base in here.parents

    @staticmethod
    def _classify_single(text: str) -> tuple[str, str] | None:
        """Content-only classification for a file given directly on the command line."""
        if _APACHE_HINT.search(text) and not _NGINX_BLOCK.search(text):
            return ("apache", "fragment")
        if _NGINX_BLOCK.search(text):
            return ("nginx", "main" if _NGINX_HTTP.search(text) else "fragment")
        return None

    @staticmethod
    def _loader(ctx: ScanContext, path: Path, server: str, kind: str, main_dirs: dict[str, Path],
                single: bool) -> IncludeLoader:
        if single:
            return _single_file_loader
        assert ctx.root is not None
        root = ctx.root.resolve()
        bases: list[Path] = []
        if kind != "main" and server in main_dirs:
            bases.append(main_dirs[server])  # includes are relative to the server root, not to the fragment
        here = path.resolve().parent
        bases.append(here)
        if here != root and (kind == "main" or here.name.lower() in _FRAGMENT_DIRS):
            bases.append(here.parent)
        seen: list[Path] = []
        for base in bases:
            base = base.resolve()
            if base not in seen and (base == root or root in base.parents):
                seen.append(base)
        return _ChainLoader([FsIncludeLoader(root, base, ctx.read_text, ctx.is_excluded) for base in seen])

    @staticmethod
    def _add_tech(ctx: ScanContext, server: str, kind: str, rel: str) -> None:
        name = NGINX if server == "nginx" else APACHE
        what = {"main": "main configuration file", "fragment": "configuration fragment",
                "htaccess": "per-directory configuration file (.htaccess)"}[kind]
        ctx.inventory.add_tech(Technology(
            name=name, category="server", version=None,
            confidence=Confidence.HIGH if kind == "main" else Confidence.MEDIUM,
            evidence=[TechEvidence(source="config", detail=f"{name} {what}", file=rel)],
        ))
