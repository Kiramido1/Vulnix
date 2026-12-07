"""MODULE H - secrets detection scanner (source).

Gathers input for the pure analyzer: every text file under the scan root (lockfiles, minified
bundles and source maps are skipped), the ``.gitignore`` coverage of ``.env`` files, and file
versions recorded in Git history (``git_history``). Limits: ``.gitignore`` handling is a simple
matcher (no global excludes file, no ``.git/info/exclude``). An ignored environment file counts as
local-only when no branch tip and no walked commit holds it; the Git index is not read, so a
file that was force-added but never committed is not noticed.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path, PurePosixPath

from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.models import Category, Confidence, Evidence, EvidenceType, Finding, FindingStatus, Severity
from vulnix.scanners.secrets import context as cx
from vulnix.scanners.secrets.analyzer import analyze_hits, analyze_text
from vulnix.scanners.secrets.defaults import CODE_SUFFIXES, find_default_secrets_in_use
from vulnix.scanners.secrets.git_history import HistoryCoverage, scan_git_history

_ENV_KEY_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*?)\s*$")
MAX_REPORTED_KEYS = 20


def compile_allowlist(patterns: list[str]) -> tuple[list[re.Pattern[str]], list[str]]:
    """(compiled regexes, notes about entries that are not valid regular expressions)."""
    compiled: list[re.Pattern[str]] = []
    notes: list[str] = []
    for index, pattern in enumerate(patterns, start=1):
        try:
            compiled.append(re.compile(pattern))
        except re.error as exc:
            notes.append(f"secrets: allowlist entry #{index} is not a valid regular expression and was ignored ({exc.msg}).")
    return compiled, notes


# -- .gitignore (simplified) --------------------------------------------------------------------
def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif ch == "*":
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[" and "]" in pattern[i + 2 :]:
            end = pattern.index("]", i + 2)
            body = pattern[i + 1 : end]
            body = "^" + body[1:] if body.startswith("!") else body
            out.append("[" + body.replace("\\", "\\\\") + "]")
            i = end + 1
        else:
            out.append(re.escape(ch))
            i += 1
    return re.compile("".join(out))


class GitIgnore:
    """Rules of one ``.gitignore`` file, relative to the directory that holds it (``base``)."""

    def __init__(self, text: str, base: str = "") -> None:
        self.base = base.strip("/")
        self.rules: list[tuple[bool, bool, bool, re.Pattern[str]]] = []  # negated, dir-only, anchored, regex
        for raw in text.splitlines():
            line = raw.rstrip()
            if not line or line.startswith("#"):
                continue
            negated = line.startswith("!")
            line = line[1:] if negated or line.startswith("\\") else line
            dir_only = line.endswith("/")
            line = line.rstrip("/")
            anchored = "/" in line
            line = line.lstrip("/")
            if not line:
                continue
            try:
                self.rules.append((negated, dir_only, anchored, _glob_to_regex(line)))
            except re.error:
                continue

    def decision(self, rel_path: str) -> bool | None:
        """True = ignored, False = re-included by a ``!`` rule, None = no rule of this file matches."""
        if self.base:
            if not rel_path.startswith(self.base + "/"):
                return None
            rel_path = rel_path[len(self.base) + 1 :]
        parts = rel_path.split("/")
        # (path, is_directory) for the file itself and each ancestor: an ignored directory ignores its content
        candidates = [("/".join(parts[:n]), n < len(parts)) for n in range(1, len(parts) + 1)]
        result: bool | None = None
        for negated, dir_only, anchored, regex in self.rules:
            for path, is_dir in candidates:
                if dir_only and not is_dir:
                    continue
                subject = path if anchored else path.rsplit("/", 1)[-1]
                if regex.fullmatch(subject):
                    result = not negated
                    break
        return result


def is_git_ignored(rel_path: str, ignore_files: list[GitIgnore]) -> bool:
    """Outer files first; the last file with a matching rule decides (like nested .gitignore files)."""
    ignored = False
    for gitignore in ignore_files:
        decision = gitignore.decision(rel_path)
        if decision is not None:
            ignored = decision
    return ignored


def env_secret_keys(text: str, rel_path: str, allowlist: list[re.Pattern[str]]) -> list[str]:
    """Names of variables in an env file that hold a secret-like, non-placeholder value (names only)."""
    keys = [h.key_name or h.kind for h in analyze_hits(text, rel_path, allowlist)]
    for line in text.splitlines():
        m = _ENV_KEY_RE.match(line)
        if not m or cx.is_suppressed(line):
            continue
        key, value = m.group(1), m.group(2).strip("\"'")
        if cx.secret_key_kind(key) and value and not cx.is_placeholder(value) and key not in keys:
            keys.append(key)
    return list(dict.fromkeys(keys))


def env_file_finding(rel_path: str, keys: list[str], gitignore_present: bool) -> Finding:
    reason = (
        "no .gitignore rule covers it" if gitignore_present else "the scanned directory has no .gitignore"
    )
    return Finding(
        rule_id="SECRET-ENV-FILE-TRACKED", title="Environment file with secrets is not ignored by Git",
        category=Category.SECRET, severity=Severity.LOW, confidence=Confidence.MEDIUM,
        status=FindingStatus.POTENTIAL, target=rel_path, cwe_ids=["CWE-538", "CWE-312"],
        description=(
            f"{rel_path} holds {len(keys)} secret-like variable(s) and {reason}, so the file can be committed "
            "(or already is). Whether it is in the Git index was not checked."
        ),
        impact="A committed environment file exposes every credential in it to anyone who can read the repository.",
        remediation=(
            "Add the file to .gitignore, keep a .env.example with empty values in the repository instead, and if "
            "the file was ever committed rotate its credentials and purge it from Git history."
        ),
        references=["https://cwe.mitre.org/data/definitions/538.html"],
        tags=["env-file"],
        evidence=[Evidence(
            type=EvidenceType.FILE, description="Environment file not covered by .gitignore (values not included)",
            file=rel_path, redacted=True,
            data={"variables": keys[:MAX_REPORTED_KEYS], "variable_count": len(keys),
                  "gitignore_present": gitignore_present},
        )],
    )


def _is_real_env_file(rel_path: str) -> bool:
    name = PurePosixPath(rel_path).name.lower()
    return (name == ".env" or name.startswith(".env.")) and not cx.is_env_example(rel_path)


@register
class SecretsScanner(Scanner):
    name = "secrets"
    title = "Secrets detection"
    kind = ScanKind.SOURCE

    async def run(self, ctx: ScanContext) -> list[Finding]:
        assert ctx.root is not None
        allowlist, notes = compile_allowlist(ctx.settings.secrets_allowlist)
        ctx.inventory.notes.extend(notes)
        findings: list[Finding] = []
        env_files: list[tuple[str, list[str]]] = []
        env_findings: dict[str, list[Finding]] = {}  # held back until we know whether the file is local-only
        candidates: dict[str, str] = {}  # code and env files, for the default-secret-in-use check
        for path in ctx.iter_files():
            rel = ctx.rel(path)
            if rel == ".":  # the scan root is a single file
                rel = path.name
            if cx.is_lockfile_or_generated(rel):
                continue
            text = ctx.read_text(path)
            if not text:
                continue
            if _is_real_env_file(rel) and ctx.root.is_dir():
                env_findings[rel] = analyze_text(text, rel, allowlist)
            else:
                findings.extend(analyze_text(text, rel, allowlist))
            if rel.lower().endswith(CODE_SUFFIXES) or ".env" in rel.rsplit("/", 1)[-1].lower():
                candidates[rel] = text
            if _is_real_env_file(rel):
                keys = env_secret_keys(text, rel, allowlist)
                if keys:
                    env_files.append((rel, keys))
        coverage = HistoryCoverage(watch=set(env_findings))
        history: list[Finding] = []
        if ctx.root.is_dir():
            history, history_notes = await asyncio.to_thread(
                scan_git_history, ctx.root, ctx.settings, allowlist, coverage
            )
            ctx.inventory.notes.extend(history_notes)
        cache: dict[str, GitIgnore | None] = {}
        ignored = {rel: is_git_ignored(rel, self._ignore_files(ctx, rel, cache)) for rel in env_findings}
        for rel, keys in env_files:
            if ctx.root.is_dir() and not ignored.get(rel, False):
                findings.append(env_file_finding(rel, keys, gitignore_present=bool(self._ignore_files(ctx, rel, cache))))
        local_only: list[str] = []
        for rel, found in env_findings.items():
            # A git-ignored environment file that no commit ever recorded is where secrets belong:
            # it exists on this machine only. Its values are reported once the file can reach others.
            if found and ignored[rel] and coverage.reliable and rel not in coverage.paths:
                local_only.append(rel)
            else:
                findings.extend(found)
        if local_only:
            ctx.inventory.notes.append(
                "secrets: values in " + ", ".join(sorted(local_only)[:8])
                + (f" and {len(local_only) - 8} more" if len(local_only) > 8 else "")
                + " are not reported: the file is ignored by Git and was never committed, so it stays on this machine."
            )
        findings.extend(find_default_secrets_in_use(candidates))
        findings.extend(history)
        return findings

    @staticmethod
    def _ignore_files(ctx: ScanContext, rel: str, cache: dict[str, GitIgnore | None]) -> list[GitIgnore]:
        """.gitignore files from the scan root down to the directory of ``rel``."""
        assert ctx.root is not None
        dirs = [""]
        parts = rel.split("/")[:-1]
        dirs += ["/".join(parts[:n]) for n in range(1, len(parts) + 1)]
        out: list[GitIgnore] = []
        for base in dirs:
            if base not in cache:
                path: Path = ctx.root / base / ".gitignore" if base else ctx.root / ".gitignore"
                text = ctx.read_text(path) if path.is_file() and not path.is_symlink() else None
                cache[base] = GitIgnore(text, base) if text is not None else None
            found = cache[base]
            if found is not None:
                out.append(found)
        return out
