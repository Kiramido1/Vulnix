"""Shared plumbing of the discovery engine: a lazy file-tree view and the technology collector.

``Tree`` wraps the ``files`` / ``read`` pair handed to ``discover`` so detectors never touch the disk.
``Collector`` merges every signal into one ``Technology`` per (name, root), keeps the strongest
confidence and the most trusted version (lockfile beats manifest pin; nothing else sets a version).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from vulnix.models import Confidence, TechEvidence, Technology

READ_CAP = 64 * 1024  # characters of a source/config file inspected for signatures
MAX_EVIDENCE = 8  # per technology; further signals still raise confidence but are not listed
_SKIP_PARTS = frozenset({"node_modules", ".git"})
_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}
_VERSION_RANK = {"lockfile": 2, "manifest": 1}


def parent(path: str) -> str:
    """Directory of a relative posix path ('.' for the top level)."""
    return path.rsplit("/", 1)[0] if "/" in path else "."


def basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def join(root: str, name: str) -> str:
    return name if root in (".", "") else f"{root}/{name}"


def ancestors(root: str) -> list[str]:
    """``root`` followed by each parent directory up to '.'."""
    out = [root]
    while out[-1] != ".":
        out.append(parent(out[-1]))
    return out


class Tree:
    """Read-only view of the scanned files (relative posix paths)."""

    def __init__(self, files: dict[str, str | None], read: Callable[[str], str | None]) -> None:
        self._given = files
        self._read = read
        self._cache: dict[str, str | None] = {}
        self.paths: list[str] = sorted(p for p in files if not _SKIP_PARTS.intersection(p.split("/")))
        self._set = set(self.paths)
        self.dirs: set[str] = set()
        self._by_name: dict[str, list[str]] = {}
        for p in self.paths:
            self._by_name.setdefault(basename(p).lower(), []).append(p)
            self.dirs.update(ancestors(parent(p)))

    def exists(self, path: str) -> bool:
        return path in self._set

    def has_dir(self, path: str) -> bool:
        return path in self.dirs

    def named(self, *names: str) -> list[str]:
        """Paths whose basename equals one of ``names`` (case-insensitive), sorted."""
        return sorted(p for n in names for p in self._by_name.get(n.lower(), []))

    def with_suffix(self, *suffixes: str) -> list[str]:
        return [p for p in self.paths if p.lower().endswith(suffixes)]

    def text(self, path: str) -> str | None:
        """Full content (cached). Use for manifests and lockfiles, which must be parsed whole."""
        if path not in self._cache:
            self._cache[path] = self._load(path)
        return self._cache[path]

    def head(self, path: str) -> str | None:
        """At most the first READ_CAP characters; not cached (used for sampled source/config files)."""
        text = self._cache[path] if path in self._cache else self._load(path)
        return None if text is None else text[:READ_CAP]

    def _load(self, path: str) -> str | None:
        given = self._given.get(path)
        if given is not None:
            return given
        try:
            return self._read(path)
        except (OSError, ValueError):
            return None

    def locked(
        self, root: str, lookups: Iterable[tuple[str, Callable[[str, str], str | None]]], name: str
    ) -> tuple[str, str] | None:
        """(version, lockfile path) of ``name`` from the nearest lockfile at ``root`` or above it."""
        lookups = list(lookups)
        for directory in ancestors(root):
            for filename, lookup in lookups:
                path = join(directory, filename)
                if not self.exists(path):
                    continue
                text = self.text(path)
                if text is None:
                    continue
                try:
                    version = lookup(text, name)
                except (ValueError, TypeError, KeyError, AttributeError):
                    version = None
                if version:
                    return version, path
        return None


class Collector:
    """Accumulates technologies, merged per (name, root)."""

    def __init__(self, notes: list[str] | None = None) -> None:
        self.notes: list[str] = notes if notes is not None else []
        self._techs: dict[tuple[str, str], Technology] = {}
        self._version_rank: dict[tuple[str, str], int] = {}

    def note(self, message: str) -> None:
        if message not in self.notes:
            self.notes.append(message)

    def has(self, name: str, root: str) -> bool:
        return (name, root) in self._techs

    def add(
        self,
        name: str,
        category: str,
        root: str,
        *,
        source: str,
        detail: str,
        file: str | None,
        confidence: Confidence,
        version: str | None = None,
        version_source: str | None = None,
    ) -> None:
        """Record one signal. ``version`` is honoured only for 'lockfile' and 'manifest' sources."""
        key = (name, root)
        tech = self._techs.get(key)
        if tech is None:
            tech = self._techs[key] = Technology(name=name, category=category, confidence=confidence, root=root)
        elif _RANK[confidence] > _RANK[tech.confidence]:
            tech.confidence = confidence
        if len(tech.evidence) < MAX_EVIDENCE:
            tech.evidence.append(TechEvidence(source=source, detail=detail, file=file))
        rank = _VERSION_RANK.get(source, 0)
        if version and rank > self._version_rank.get(key, 0):
            tech.version, tech.version_source = version, version_source or (basename(file) if file else source)
            self._version_rank[key] = rank

    def add_dependency(
        self,
        name: str,
        category: str,
        root: str,
        *,
        package: str,
        manifest: str,
        spec: str | None,
        pinned: str | None,
        locked: tuple[str, str] | None,
    ) -> None:
        """Record a framework found as a declared dependency, applying the version trust rules."""
        if pinned:
            detail = f"dependency '{package}' pinned to {pinned}"
        elif spec:
            detail = f"dependency '{package}', declared constraint {spec} (not a resolved version)"
        else:
            detail = f"dependency '{package}' declared without a version"
        self.add(name, category, root, source="manifest", detail=detail, file=manifest,
                 confidence=Confidence.HIGH, version=pinned, version_source=basename(manifest))
        if locked:
            version, lockfile = locked
            self.add(name, category, root, source="lockfile", detail=f"'{package}' resolved to {version}",
                     file=lockfile, confidence=Confidence.HIGH, version=version,
                     version_source=basename(lockfile))

    def technologies(self) -> list[Technology]:
        return sorted(self._techs.values(), key=lambda t: (t.root or "", t.category, t.name))
