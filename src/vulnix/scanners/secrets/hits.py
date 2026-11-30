"""Internal candidate record shared by the detection layers.

A ``Hit`` holds the matched value in memory so duplicates and allowlists can be evaluated.
The value is excluded from ``repr`` and is never copied into a Finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vulnix.models import Confidence, Severity


@dataclass
class Hit:
    rule_id: str
    kind: str  # e.g. "aws-access-key-id"
    title: str
    severity: Severity
    confidence: Confidence
    detector: str  # "pattern" | "assignment" | "entropy"
    start: int  # absolute offsets of the secret value inside the scanned text
    end: int
    value: str = field(repr=False)
    key_name: str = ""
    entropy: float | None = None
    cwe: tuple[str, ...] = ("CWE-798",)
    tags: list[str] = field(default_factory=list)
    data: dict[str, object] = field(default_factory=dict)  # public facts only (never value-derived text)
    extra_spans: list[tuple[int, int]] = field(default_factory=list, repr=False)  # companions to mask
    line: int = 0
    other_lines: list[int] = field(default_factory=list)
    snippet: str = ""

    def spans(self) -> list[tuple[int, int]]:
        return [(self.start, self.end), *self.extra_spans]
