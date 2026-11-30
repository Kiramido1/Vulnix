"""Pure secrets analysis of one text: provider formats, generic assignments, gated entropy.

``analyze_text`` returns redacted findings; ``analyze_hits`` returns the internal candidates
(values kept in memory only) for callers that must de-duplicate across files or history.
Limits: line-oriented heuristics over text; binary formats, archives and encoded/encrypted
containers are not inspected, and no credential is ever validated against a service.
"""

from __future__ import annotations

import re
from bisect import bisect_right

from vulnix.models import Finding
from vulnix.scanners.secrets import context as cx
from vulnix.scanners.secrets.assignments import line_hits
from vulnix.scanners.secrets.findings import build_finding, lower_severity, masked_snippet
from vulnix.scanners.secrets.hits import Hit
from vulnix.scanners.secrets.patterns import provider_hits

_COMMENT_ONLY_RE = re.compile(r"^\s*(?:#|//|--|;|/\*|<!--)")


class _Lines:
    def __init__(self, text: str) -> None:
        self.text = text
        self.starts = [0]
        pos = text.find("\n")
        while pos != -1:
            self.starts.append(pos + 1)
            pos = text.find("\n", pos + 1)

    def number(self, offset: int) -> int:
        return bisect_right(self.starts, offset)

    def bounds(self, number: int) -> tuple[int, int]:
        start = self.starts[number - 1]
        end = self.starts[number] - 1 if number < len(self.starts) else len(self.text)
        return start, end

    def get(self, number: int) -> str:
        start, end = self.bounds(number)
        return self.text[start:end].rstrip("\r")


def _suppressed(lines: _Lines, number: int) -> bool:
    if cx.is_suppressed(lines.get(number)):
        return True
    if number > 1:
        prev = lines.get(number - 1)
        return bool(_COMMENT_ONLY_RE.match(prev)) and cx.is_suppressed(prev)
    return False


def analyze_hits(text: str, rel_path: str, allowlist: list[re.Pattern[str]]) -> list[Hit]:
    """Filtered, de-duplicated candidates of one file with line numbers and redacted snippets."""
    if not text or cx.is_lockfile_or_generated(rel_path):
        return []
    lines = _Lines(text)
    hits = provider_hits(text, rel_path)
    if not cx.is_env_example(rel_path):
        taken = [(h.start, h.end) for h in hits]
        config_file = cx.is_config_file(rel_path)
        for number in range(1, len(lines.starts) + 1):
            start, _ = lines.bounds(number)
            hits.extend(line_hits(lines.get(number), start, config_file, taken))
    all_spans = [span for h in hits for span in h.spans()]
    test_or_docs = cx.is_test_or_docs(rel_path)
    out: dict[tuple[str, str], Hit] = {}
    for hit in sorted(hits, key=lambda h: h.start):
        hit.line = lines.number(hit.start)
        line_start, line_end = lines.bounds(hit.line)
        line = lines.get(hit.line)
        if _suppressed(lines, hit.line) or any(rx.search(hit.value) or rx.search(line) for rx in allowlist):
            continue
        first = out.get((hit.rule_id, hit.value))
        if first is not None:
            if hit.line != first.line and hit.line not in first.other_lines:
                first.other_lines.append(hit.line)
            continue
        if test_or_docs:
            hit.severity = lower_severity(hit.severity)
            hit.tags.append("test-or-docs")
        hit.snippet = masked_snippet(line, line_start, all_spans, hit.start, runs_on=hit.end > line_end)
        out[(hit.rule_id, hit.value)] = hit
    return list(out.values())


def analyze_text(text: str, rel_path: str, allowlist: list[re.Pattern[str]]) -> list[Finding]:
    """Findings for one file's text. ``allowlist`` regexes are matched against the value and its line."""
    return [build_finding(hit, rel_path) for hit in analyze_hits(text, rel_path, allowlist)]
