"""Range evaluation: the logic that decides whether a version is affected. Expected values are hand-derived."""

from __future__ import annotations

import pytest

from vulnix.intelligence import versions as V
from vulnix.intelligence.records import CpeMatch

A, N, U = V.Verdict.AFFECTED, V.Verdict.NOT_AFFECTED, V.Verdict.UNKNOWN


def rng(*events, kind="ECOSYSTEM"):
    return [{"type": kind, "events": [dict([e]) for e in events]}]


INTRO_FIX = rng(("introduced", "2.0.0"), ("fixed", "2.15.0"))


@pytest.mark.parametrize("eco,version,expected", [
    ("npm", "1.9.9", N), ("npm", "2.0.0", A), ("npm", "2.14.1", A), ("npm", "2.15.0", N), ("npm", "2.15.1", N),
    ("npm", "10.0.0", N),            # numeric, not lexical: "10.0.0" < "2.15.0" as strings
    ("npm", "2.9.0", A),             # and "2.9.0" > "2.15.0" as strings
    ("npm", "2.15.0-rc.1", A),       # a pre-release of the fix does not contain the fix
    ("npm", "2.0.0-beta.1", N),      # a pre-release of the introducing version predates it
    ("npm", "v2.14.1", A),
    ("Maven", "2.14.1", A), ("Maven", "2.15.0", N), ("Maven", "2.15", N), ("Maven", "2.15.0-SNAPSHOT", A),
    ("PyPI", "2.14.1", A), ("PyPI", "2.15.0rc1", A), ("PyPI", "2.15", N), ("PyPI", "2.15.0.post1", N), ("PyPI", "2.0.0.dev1", N),
    ("RubyGems", "2.14.1", A), ("RubyGems", "2.15.0.rc1", A), ("RubyGems", "2.15.0", N),
    ("Packagist", "v2.14.1", A), ("Packagist", "2.15.0-RC1", A), ("Packagist", "2.15.0", N),
    ("NuGet", "2.14.1", A), ("NuGet", "2.15.0-preview1", A), ("NuGet", "2.15.0", N),
    ("crates.io", "2.14.1", A), ("crates.io", "2.15.0", N),
    ("Go", "v2.14.1", A), ("Go", "v2.15.0", N),
])
def test_introduced_fixed_boundaries_per_ecosystem(eco, version, expected):
    assert V.match_osv(eco, version, INTRO_FIX, []).verdict is expected


def test_lower_than_fixed_is_not_enough_the_range_must_include_it():
    # 1.5.0 is below the fix 2.15.0 but the vulnerability was only introduced in 2.0.0
    assert V.match_osv("npm", "1.5.0", INTRO_FIX, []).verdict is N


def test_last_affected_is_inclusive_and_limit_is_exclusive():
    last = rng(("introduced", "1.0.0"), ("last_affected", "1.4.2"))
    assert [V.match_osv("npm", v, last, []).verdict for v in ("1.4.1", "1.4.2", "1.4.3")] == [A, A, N]
    limit = rng(("introduced", "1.0.0"), ("limit", "2.0.0"))
    assert [V.match_osv("npm", v, limit, []).verdict for v in ("1.9.9", "2.0.0")] == [A, N]


def test_introduced_zero_and_open_ended():
    assert V.match_osv("PyPI", "0.0.1", rng(("introduced", "0"), ("fixed", "1.0")), []).verdict is A
    assert V.match_osv("PyPI", "99.0", rng(("introduced", "0")), []).verdict is A  # no fix published: still affected


def test_multiple_ranges_and_reintroduction():
    multi = rng(("introduced", "2.0"), ("fixed", "2.3.1")) + rng(("introduced", "2.4"), ("fixed", "2.12.2")) + rng(("introduced", "2.13.0"), ("fixed", "2.15.0"))
    got = {v: V.match_osv("Maven", v, multi, []).verdict for v in ("1.9", "2.3.0", "2.3.1", "2.3.2", "2.4", "2.12.1", "2.12.2", "2.14.1", "2.15.0")}
    assert got == {"1.9": N, "2.3.0": A, "2.3.1": N, "2.3.2": N, "2.4": A, "2.12.1": A, "2.12.2": N, "2.14.1": A, "2.15.0": N}
    single = rng(("introduced", "1.0"), ("fixed", "1.2"), ("introduced", "2.0"), ("fixed", "2.2"))  # reintroduced in one range
    assert [V.match_osv("PyPI", v, single, []).verdict for v in ("1.1", "1.5", "2.1", "2.2")] == [A, N, A, N]
    m = V.match_osv("Maven", "2.14.1", multi, [])
    assert m.fixed == ["2.3.1", "2.12.2", "2.15.0"] and "2.13.0" in m.range_text


def test_explicit_versions_list():
    assert V.match_osv("PyPI", "1.0.post1", [], ["1.0", "1.0.post1"]).verdict is A
    assert V.match_osv("PyPI", "1.0.0", [], ["1.0"]).verdict is A  # normalized equality, not string equality
    assert V.match_osv("PyPI", "1.1", [], ["1.0"]).verdict is N


@pytest.mark.parametrize("version", [None, "", "not-a-version", "dev-main", "latest"])
def test_missing_or_unparseable_version_is_unknown_never_guessed(version):
    m = V.match_osv("npm", version, INTRO_FIX, [])
    assert m.verdict is U and m.reason


def test_git_ranges_and_unknown_ecosystem_are_unknown():
    assert V.match_osv("npm", "1.0.0", rng(("introduced", "abc123"), ("fixed", "def456"), kind="GIT"), []).verdict is U
    assert V.match_osv("Hex", "1.0.0", INTRO_FIX, []).verdict is U
    assert V.match_osv("Hex", "1.0.0", [], ["1.0.0"]).verdict is A  # identical explicit version is still a match
    assert V.match_osv("npm", "2.1.0", rng(("introduced", "2.0.0"), ("fixed", "garbage!!")), []).verdict is U


def test_ecosystem_names_are_normalized():
    for name in ("PyPI", "pypi", "PyPI:foo", "PYPI"):
        assert V.match_osv(name, "2.1.0", INTRO_FIX, []).verdict is A
    assert V.canonical_ecosystem("cargo") == "crates.io" and V.canonical_ecosystem("composer") == "Packagist"
    assert V.canonical_ecosystem("gem") == "RubyGems" and V.canonical_ecosystem("golang") == "Go"


def test_pep440_epoch_and_local_versions():
    r = rng(("introduced", "0"), ("fixed", "2.0"))
    assert V.match_osv("PyPI", "1!1.0", r, []).verdict is N  # epoch 1 sorts after 2.0
    assert V.match_osv("PyPI", "1.9+local.1", r, []).verdict is A


# ------------------------------------------------------------------ GHSA range text
@pytest.mark.parametrize("text,version,expected", [
    (">= 4.0, < 4.2.1", "4.2.0", A), (">= 4.0, < 4.2.1", "4.2.1", N), (">= 4.0, < 4.2.1", "3.9", N),
    ("< 1.2.3", "1.2.2", A), ("< 1.2.3", "1.2.3", N), ("<= 3.4.5", "3.4.5", A), ("<= 3.4.5", "3.4.6", N),
    ("= 2.0.0", "2.0.0", A), ("= 2.0.0", "2.0.1", N), ("> 1.0, <= 1.5", "1.0", N), ("> 1.0, <= 1.5", "1.5", A),
])
def test_range_text(text, version, expected):
    assert V.match_range_text("npm", version, text).verdict is expected


def test_range_text_edge_cases():
    assert V.match_range_text("npm", "1.0.0", None).verdict is U and V.match_range_text("npm", None, "< 2").verdict is U
    assert V.match_range_text("npm", "1.0.0", "nonsense ~~").verdict is U
    assert V.match_range_text("npm", "1.0.0", "< 2.0.0", first_patched="2.0.0").fixed == ["2.0.0"]


# ------------------------------------------------------------------ CPE
def cpe(version="*", **kw):
    return CpeMatch(criteria=f"cpe:2.3:a:f5:nginx:{version}:*:*:*:*:*:*:*", **kw)


def test_cpe_bounds_inclusive_and_exclusive():
    c = cpe(version_start_including="0.6.18", version_end_excluding="1.20.1")
    assert [V.match_cpe(v, c).verdict for v in ("0.6.17", "0.6.18", "1.18.0", "1.20.0", "1.20.1", "1.21.0")] == [N, A, A, A, N, N]
    c2 = cpe(version_start_excluding="1.0", version_end_including="1.5")
    assert [V.match_cpe(v, c2).verdict for v in ("1.0", "1.0.1", "1.5", "1.5.1")] == [N, A, A, N]
    assert V.match_cpe("1.9.0", cpe(version_end_excluding="1.10.0")).verdict is A  # numeric compare


def test_cpe_exact_wildcard_and_non_vulnerable():
    assert V.match_cpe("2.4.49", cpe("2.4.49")).verdict is A and V.match_cpe("2.4.50", cpe("2.4.49")).verdict is N
    assert V.match_cpe("1.0", cpe()).verdict is A and V.match_cpe(None, cpe()).verdict is U
    assert V.match_cpe("1.0", cpe(vulnerable=False)).verdict is N
    assert V.match_cpe("1.1.1k", cpe(version_end_excluding="1.1.1l")).verdict is A  # OpenSSL letter suffix


@pytest.mark.parametrize("version", ["1.18.0-6ubuntu14.4", "1:2.4.57-2+deb12u1", "1.20.1-1.el9", "2.4.37-47.module+el8"])
def test_distribution_package_revisions_are_uncertain_not_definite(version):
    m = V.match_cpe(version, cpe(version_end_excluding="99"))
    assert m.verdict is U and "backported" in m.reason


# ------------------------------------------------------------------ declared constraints
@pytest.mark.parametrize("eco,version,constraint,expected", [
    ("npm", "4.17.21", "^4.17.15", True), ("npm", "5.0.0", "^4.17.15", False), ("npm", "0.2.5", "^0.2.3", True), ("npm", "0.3.0", "^0.2.3", False),
    ("npm", "1.2.9", "~1.2.3", True), ("npm", "1.3.0", "~1.2.3", False), ("npm", "1.5.0", ">=1.0.0 <2.0.0", True),
    ("npm", "2.0.0", "1.x || 3.x", False), ("npm", "3.1.0", "1.x || 3.x", True), ("npm", "1.0.0", "latest", None),
    ("PyPI", "2.5", ">=2.0,<3", True), ("PyPI", "3.0", ">=2.0,<3", False), ("PyPI", "1.4.5", "~=1.4.2", True), ("PyPI", "1.5.0", "~=1.4.2", False),
    ("RubyGems", "2.2.9", "~> 2.2", True), ("RubyGems", "3.0", "~> 2.2", False),
    ("Packagist", "1.2.5", "^1.2", True), ("Packagist", "2.0.0", "^1.2", False),
    ("crates.io", "1.2.5", "1.2", True), ("crates.io", "2.0.0", "1.2", False),
    ("Maven", "1.5", "[1.0,2.0)", True), ("Maven", "2.0", "[1.0,2.0)", False),
])
def test_satisfies(eco, version, constraint, expected):
    assert V.satisfies(eco, version, constraint) is expected


def test_constraint_only_never_yields_a_definite_positive():
    affected = rng(("introduced", "0"), ("fixed", "4.17.21"))
    assert V.constraint_may_include_affected("npm", "^4.17.15", affected, []) is U   # may resolve to 4.17.15..4.17.20
    assert V.constraint_may_include_affected("npm", "^4.17.21", affected, []) is N   # provably outside
    assert V.constraint_may_include_affected("npm", ">=5.0.0", affected, []) is N
    assert V.constraint_may_include_affected("npm", "*", affected, []) is U
    assert V.constraint_may_include_affected("npm", "weird ??", affected, []) is U
    assert V.constraint_may_include_affected("PyPI", ">=2.0", rng(("introduced", "0"), ("fixed", "2.32.4")), []) is U
    assert V.constraint_may_include_affected("PyPI", ">=2.32.4", rng(("introduced", "0"), ("fixed", "2.32.4")), []) is N


def test_nearest_fix_and_description():
    assert V.nearest_fix("PyPI", "3.2.0", ["2.2.28", "3.2.13", "4.0.4"]) == "3.2.13"
    assert V.nearest_fix("PyPI", "4.1.0", ["2.2.28", "3.2.13"]) is None
    assert V.describe_osv_ranges(rng(("introduced", "2.0"), ("fixed", "2.15.0")) + rng(("introduced", "3.0"), ("last_affected", "3.1"))) == ">=2.0, <2.15.0 || >=3.0, <=3.1"


def test_constraint_against_inclusive_last_affected_bound():
    last = rng(("introduced", "1.0.0"), ("last_affected", "1.4.2"))
    assert V.constraint_may_include_affected("npm", ">=1.4.2 <1.5.0", last, []) is U  # 1.4.2 itself is affected
    assert V.constraint_may_include_affected("npm", ">1.4.2", last, []) is N
    fixed = rng(("introduced", "1.0.0"), ("fixed", "1.4.2"))
    assert V.constraint_may_include_affected("npm", ">=1.4.2 <1.5.0", fixed, []) is N  # 1.4.2 is the fix
