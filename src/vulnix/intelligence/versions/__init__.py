"""Per-ecosystem version ordering and affected-range evaluation (the correctness core of matching).

No string comparison of versions anywhere: every ecosystem has its own scheme module, and every verdict
that cannot be established from parsed versions is UNKNOWN.
"""

from __future__ import annotations

from vulnix.intelligence.versions.base import InvalidVersion
from vulnix.intelligence.versions.constraints import constraint_may_include_affected, satisfies
from vulnix.intelligence.versions.cpe import DISTRO_REASON, match_cpe
from vulnix.intelligence.versions.ranges import (
    Match,
    Verdict,
    describe_osv_ranges,
    match_osv,
    match_range_text,
    nearest_fix,
)
from vulnix.intelligence.versions.schemes import canonical_ecosystem, compare, version_key

__all__ = [
    "DISTRO_REASON",
    "InvalidVersion",
    "Match",
    "Verdict",
    "canonical_ecosystem",
    "compare",
    "constraint_may_include_affected",
    "describe_osv_ranges",
    "match_cpe",
    "match_osv",
    "match_range_text",
    "nearest_fix",
    "satisfies",
    "version_key",
]
