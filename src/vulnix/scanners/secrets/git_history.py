"""Secrets in Git history: file versions recorded by commits that differ from the working tree.

Reads the object database directly (``git_objects``; stdlib only, git is never executed).
Commits reachable from HEAD and every ref are walked newest first (at most ``MAX_COMMITS``), and
within that window each file version a commit introduced is scanned once, oldest commit first,
so a secret is attributed to the earliest commit in the window that recorded it.

Not scanned: versions identical to the current working-tree file (the working-tree scan covers
them), secrets that are still present in the working-tree file at the same path, binary or
oversized blobs, symlinks, submodules, excluded paths, stashes/reflog-only and unreachable
objects. Limits are reported as notes.
"""

from __future__ import annotations

import hashlib
import heapq
import re
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from vulnix.core.config import Settings
from vulnix.core.scanner import ScanContext
from vulnix.models import Finding
from vulnix.scanners.secrets import context as cx
from vulnix.scanners.secrets.analyzer import analyze_hits
from vulnix.scanners.secrets.findings import build_finding, to_history_finding
from vulnix.scanners.secrets.git_objects import GitFormatError, GitRepo, parse_commit, parse_tree

MAX_COMMITS = 200
TIME_BUDGET_SECONDS = 20.0
MAX_TREE_DEPTH = 64
MAX_TAG_PEEL = 5
_TREE_CACHE_LIMIT = 4000
_TREE_MODE, _LINK_MODE, _SUBMODULE_MODE = "40000", "120000", "160000"
_TAG_OBJECT_RE = re.compile(rb"^object ([0-9a-f]{40})$", re.MULTILINE)


class _Budget:
    def __init__(self, seconds: float) -> None:
        self.deadline = time.monotonic() + seconds
        self.exceeded = False

    def spent(self) -> bool:
        if not self.exceeded and time.monotonic() > self.deadline:
            self.exceeded = True
        return self.exceeded


class _WorkTree:
    """Current files under the scan root, for 'is this version still what is on disk?' checks."""

    def __init__(self, root: Path, settings: Settings, allowlist: list[re.Pattern[str]]) -> None:
        self.root = root.resolve()
        self.max_bytes = settings.max_file_bytes
        self.allowlist = allowlist
        self._cache: dict[str, tuple[str | None, frozenset[tuple[str, str]]]] = {}

    def _read(self, path: str) -> bytes | None:
        parts = path.split("/")
        if any(part in ("", ".", "..") for part in parts) or parts[0] == ".git":
            return None
        target = self.root.joinpath(*parts)
        try:
            if target.is_symlink() or not target.is_file() or not target.resolve().is_relative_to(self.root):
                return None
            if target.stat().st_size > self.max_bytes:
                return None
            return target.read_bytes()
        except OSError:
            return None

    def _load(self, path: str) -> tuple[str | None, frozenset[tuple[str, str]]]:
        if path not in self._cache:
            raw = self._read(path)
            if raw is None:
                self._cache[path] = (None, frozenset())
            else:
                blob_id = hashlib.sha1(b"blob %d\x00" % len(raw) + raw, usedforsecurity=False).hexdigest()
                present: frozenset[tuple[str, str]] = frozenset()
                if b"\x00" not in raw[:4096]:
                    hits = analyze_hits(raw.decode("utf-8", errors="replace"), path, self.allowlist)
                    present = frozenset((h.rule_id, h.value) for h in hits)
                self._cache[path] = (blob_id, present)
        return self._cache[path]

    def blob_id(self, path: str) -> str | None:
        """Git blob id of the file currently at ``path`` (None when absent or unreadable)."""
        return self._load(path)[0]

    def has_secret(self, path: str, rule_id: str, value: str) -> bool:
        """True when the working-tree scan already reports this exact secret for ``path``."""
        return (rule_id, value) in self._load(path)[1]


class _Walker:
    def __init__(self, repo: GitRepo, budget: _Budget) -> None:
        self.repo = repo
        self.budget = budget
        self.truncated = False
        self._trees: dict[str, dict[str, tuple[str, str]]] = {}

    def _commit(self, sha: str) -> tuple[str, str, list[str], int] | None:
        """(commit id, tree id, parent ids, committer time); annotated tags are peeled to their commit."""
        obj = self.repo.read(sha)
        for _ in range(MAX_TAG_PEEL):  # annotated tags point to the commit through "object <id>"
            if obj is None or obj[0] != "tag":
                break
            m = _TAG_OBJECT_RE.search(obj[1])
            sha = m.group(1).decode("ascii") if m else ""
            obj = self.repo.read(sha) if m else None
        if obj is None or obj[0] != "commit":
            return None
        try:
            return (sha, *parse_commit(obj[1]))
        except GitFormatError:
            self.repo.unreadable += 1
            return None

    def commits(self, tips: list[str]) -> list[tuple[str, str, list[str]]]:
        """(commit id, tree id, parent ids) newest first, at most MAX_COMMITS."""
        out: list[tuple[str, str, list[str]]] = []
        seen: set[str] = set()
        heap: list[tuple[int, str, str, list[str]]] = []

        def push(sha: str) -> None:
            if sha in seen:
                return
            seen.add(sha)
            parsed = self._commit(sha)
            if parsed is not None and (parsed[0] == sha or parsed[0] not in seen):
                commit, tree, parents, when = parsed
                seen.add(commit)
                heapq.heappush(heap, (-when, commit, tree, parents))

        for tip in tips:
            push(tip)
        while heap:
            if len(out) >= MAX_COMMITS or self.budget.spent():
                self.truncated = True
                break
            _, sha, tree, parents = heapq.heappop(heap)
            out.append((sha, tree, parents))
            for parent in parents:
                push(parent)
        return out

    def tree_of(self, commit_sha: str) -> str | None:
        parsed = self._commit(commit_sha)
        return parsed[1] if parsed else None

    def _entries(self, tree_sha: str | None) -> dict[str, tuple[str, str]]:
        """name -> (mode, object id) of one tree ({} when unreadable)."""
        if tree_sha is None:
            return {}
        cached = self._trees.get(tree_sha)
        if cached is not None:
            return cached
        entries: dict[str, tuple[str, str]] = {}
        obj = self.repo.read(tree_sha)
        if obj is not None and obj[0] == "tree":
            try:
                entries = {name: (mode, sha) for mode, name, sha in parse_tree(obj[1])}
            except (GitFormatError, ValueError):
                self.repo.unreadable += 1
        if len(self._trees) >= _TREE_CACHE_LIMIT:
            self._trees.clear()
        self._trees[tree_sha] = entries
        return entries

    def introduced(self, tree: str, parent_trees: list[str | None], prefix: str = "", depth: int = 0
                   ) -> Iterator[tuple[str, str]]:
        """(path, blob id) of every file version in ``tree`` that no parent tree has at that path."""
        if tree in parent_trees or depth > MAX_TREE_DEPTH or self.budget.spent():
            return
        parents = [self._entries(p) for p in parent_trees]
        for name, (mode, sha) in self._entries(tree).items():
            if mode in (_LINK_MODE, _SUBMODULE_MODE) or "/" in name or name in ("", ".", ".."):
                continue
            path = f"{prefix}{name}"
            theirs = [p.get(name) for p in parents]
            if mode == _TREE_MODE:
                subtrees = [t[1] if t and t[0] == _TREE_MODE else None for t in theirs]
                yield from self.introduced(sha, subtrees, f"{path}/", depth + 1)
            elif not any(t and t[1] == sha for t in theirs):
                yield path, sha


def _tips(repo: GitRepo) -> list[str]:
    tips: list[str] = []
    head = repo.head()
    refs = repo.refs()
    ordered = sorted(refs.items(), key=lambda kv: (not kv[0].startswith("refs/heads/"), kv[0]))
    for sha in [head, *(sha for _, sha in ordered)]:
        if sha and sha not in tips:
            tips.append(sha)
    return tips


def _watched_in_tips(walker: _Walker, tips: list[str], coverage: HistoryCoverage) -> bool:
    """Record watched paths present in the tree of any tip. False when a tip could not be read."""
    readable = True
    for tip in tips:
        root = walker.tree_of(tip)
        if root is None:
            readable = False
            continue
        for path in coverage.watch - coverage.paths:
            tree: str | None = root
            parts = path.split("/")
            for depth, name in enumerate(parts):
                entry = walker._entries(tree).get(name)
                if entry is None or (entry[0] == _TREE_MODE) != (depth < len(parts) - 1):
                    break
                tree = entry[1]
            else:
                coverage.paths.add(path)
    return readable


@dataclass
class HistoryCoverage:
    """Answers "is this path in the repository?" for the paths in ``watch``.

    ``paths`` receives every watched path found in the tree of HEAD or of any ref, plus every
    path a walked commit introduced. ``reliable`` is False when the trees could not be read
    (unsupported repository, ``.git`` pointer file, unreadable commit). Without a repository
    nothing can have been committed, so the empty answer is reliable. A file that old history
    recorded and every branch has since deleted is found only if the walk reached that commit.
    """

    watch: set[str] = field(default_factory=set)
    paths: set[str] = field(default_factory=set)
    reliable: bool = True


def scan_git_history(
    root: Path, settings: Settings, allowlist: list[re.Pattern[str]], coverage: HistoryCoverage | None = None
) -> tuple[list[Finding], list[str]]:
    """(findings, notes) for secrets in file versions recorded by Git history but not on disk now."""
    coverage = coverage if coverage is not None else HistoryCoverage()
    git_dir = root / ".git"
    if not root.is_dir() or git_dir.is_symlink() or not git_dir.exists():
        return [], []
    coverage.reliable = False  # until the trees of every tip have been read below
    if not git_dir.is_dir():
        return [], ["secrets: Git history not scanned (.git is a pointer file of a worktree or submodule)."]
    budget = _Budget(TIME_BUDGET_SECONDS)
    scope = ScanContext(settings=settings, root=root)  # only for the exclude rules
    worktree = _WorkTree(root, settings, allowlist)
    findings: list[Finding] = []
    notes: list[str] = []
    with GitRepo(git_dir, settings.max_file_bytes) as repo:
        if not repo.supported:
            return [], list(repo.notes)
        walker = _Walker(repo, budget)
        tips = _tips(repo)
        coverage.reliable = _watched_in_tips(walker, tips, coverage)
        commits = walker.commits(tips)
        tree_by_commit = {sha: tree for sha, tree, _ in commits}
        seen_versions: set[tuple[str, str]] = set()
        seen_secrets: set[tuple[str, str, str]] = set()
        for sha, tree, parents in reversed(commits):  # oldest first
            if budget.spent():
                break
            parent_trees = [tree_by_commit.get(p) or walker.tree_of(p) for p in parents]
            for path, blob_id in walker.introduced(tree, parent_trees):
                if budget.spent():
                    break
                coverage.paths.add(path)
                if (path, blob_id) in seen_versions:
                    continue
                seen_versions.add((path, blob_id))
                if scope.is_excluded(path) or cx.is_lockfile_or_generated(path) or worktree.blob_id(path) == blob_id:
                    continue
                obj = repo.read(blob_id)
                if obj is None or obj[0] != "blob" or b"\x00" in obj[1][:4096]:
                    continue
                for hit in analyze_hits(obj[1].decode("utf-8", errors="replace"), path, allowlist):
                    key = (hit.rule_id, hit.value, path)
                    if key in seen_secrets or worktree.has_secret(path, hit.rule_id, hit.value):
                        continue
                    seen_secrets.add(key)
                    findings.append(to_history_finding(build_finding(hit, path), sha, path))
        notes.extend(repo.notes)
        if walker.truncated and not budget.exceeded:
            notes.append(
                f"secrets: Git history scan covered the newest {MAX_COMMITS} commits; older history was not scanned."
            )
        if budget.exceeded:
            notes.append(
                f"secrets: Git history scan stopped after its {TIME_BUDGET_SECONDS:.0f} s time budget; "
                "part of the history was not scanned."
            )
        if repo.unreadable:
            notes.append(
                f"secrets: {repo.unreadable} Git object(s) were not scanned (missing, larger than the file size "
                "limit, malformed or stored in an unsupported pack)."
            )
    return findings, notes
