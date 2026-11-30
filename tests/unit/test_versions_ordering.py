"""Version ordering per ecosystem: hand-written chains from each scheme's specification."""

from __future__ import annotations

import itertools

import pytest

from vulnix.intelligence.versions import InvalidVersion, canonical_ecosystem, compare, version_key

# Strictly ascending chains: every element is smaller than every later element.
CHAINS: dict[str, list[list[str]]] = {
    "npm": [
        # SemVer 2.0.0 section 11 example
        ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
         "1.0.0-rc.1", "1.0.0"],
        ["0.9.9", "1.0.0", "1.0.1", "1.9.0", "1.10.0", "2.0.0", "10.0.0"],
        ["1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0-a", "1.0.0-a.1", "1.0.0-b"],
    ],
    "crates.io": [
        ["0.1.0", "0.2.0-alpha.1", "0.2.0", "0.10.0", "1.0.0-rc.1", "1.0.0-rc.2", "1.0.0"],
    ],
    "Go": [
        ["v0.0.0-20200101000000-aaaaaaaaaaaa", "v0.0.0-20210101000000-abcdef123456", "v0.0.1", "v0.1.0",
         "v1.2.3-0.20210101000000-abcdef123456", "v1.2.3-rc.1", "v1.2.3", "v1.2.4", "v1.10.0", "v2.0.0+incompatible"],
    ],
    "NuGet": [
        ["1.0.0-alpha", "1.0.0-beta", "1.0.0-rc.1", "1.0.0", "1.0.0.1", "1.0.1", "1.9.0", "1.10.0", "2.0.0"],
    ],
    "PyPI": [
        ["1.0.dev1", "1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0.post1", "1.1"],
        ["2.0", "2.9", "2.10", "10.0", "1!0.5"],
        ["4.2", "4.2.1rc1", "4.2.1", "4.2.1+local.1", "4.2.1.post1"],
    ],
    "Maven": [
        ["1-alpha", "1-beta", "1-milestone", "1-rc", "1-snapshot", "1", "1-sp", "1-xyz", "1.1"],
        ["1.0-alpha1", "1.0-alpha2", "1.0-beta1", "1.0-m2", "1.0-rc1", "1.0-SNAPSHOT", "1.0", "1.0.1", "1.0.10", "1.1"],
        ["1-foo2", "1-foo10"],
        ["1-abc", "1-xyz"],
        ["1-1", "1.1"],
        ["2.9.9", "2.9.10", "2.9.10.1", "2.10.0"],
        ["5.3.9.RELEASE", "5.3.20.RELEASE", "6.0.0-M1", "6.0.0-RC1", "6.0.0"],
    ],
    "RubyGems": [
        ["1.0.a", "1.0.b1", "1.0.b2", "1.0.rc1", "1.0", "1.0.1", "1.9", "1.10"],
        ["0.9", "1.0.0.pre", "1.0.0", "1.0.0.1"],
        ["2.0.0-beta", "2.0.0"],
    ],
    "Packagist": [
        ["1.0.0-dev", "1.0.0-alpha1", "1.0.0-beta1", "1.0.0-beta2", "1.0.0-RC1", "1.0.0", "1.0.0-patch1", "1.0.1"],
        ["v1.9.0", "v1.10.0", "2.0.0", "10.0.0"],
        ["2.0.0-alpha", "2.0.0-alpha.3", "2.0.0-b1", "2.0.0RC2", "2.0"],
    ],
    "generic": [
        ["1.1.1", "1.1.1a", "1.1.1k", "1.1.1w", "3.0.0"],
        ["8.2", "8.2p1", "8.9p1", "8.10"],
        ["2.4.0-rc1", "2.4.0", "2.4.9", "2.4.49", "2.4.50", "2.10.0"],
        ["1.18.0", "1.19.10", "1.20.0"],
    ],
}

# Groups whose members are all equal to each other.
EQUAL: dict[str, list[list[str]]] = {
    "npm": [["1.2.3", "v1.2.3", "=1.2.3", "1.2.3+build.5"], ["1.0.0-rc.1", "1.0.0-rc.1+sha.abc"]],
    "crates.io": [["1.0.0", "1.0.0+meta"]],
    "Go": [["v1.2.3", "1.2.3"], ["v2.0.0+incompatible", "v2.0.0"]],
    "NuGet": [["1.0.0", "1.0.0.0", "1.0"], ["1.0.0-BETA", "1.0.0-beta"]],
    "PyPI": [["1.0", "1.0.0", "1.0.0.0"], ["1.0rc1", "1.0-rc.1", "1.0c1"], ["1.0.post1", "1.0-1"], ["v1.0", "1.0"]],
    "Maven": [
        ["1", "1.0", "1.0.0", "1-ga", "1-final", "1.0-RELEASE", "1.ga", "1-0"],
        ["1-rc", "1-cr", "1-RC"],
        ["1-a1", "1-alpha-1", "1-ALPHA-1"],
        ["1.0.0.RELEASE", "1.0.0.Final", "1.0.0"],
    ],
    "RubyGems": [["1", "1.0", "1.0.0"], ["1.0.0-rc1", "1.0.0.pre.rc1"]],
    "Packagist": [
        ["1.2", "1.2.0", "1.2.0.0", "v1.2.0"],
        ["1.0.0-alpha1", "1.0.0-a1", "1.0.0alpha1"],
        ["1.0.0-RC1", "1.0.0-rc1", "1.0.0RC1", "1.0.0-rc.1"],
        ["1.0.0-p1", "1.0.0-pl1", "1.0.0-patch1"],
        ["1.0.0", "1.0.0-stable", "1.0.0+build7"],
    ],
    "generic": [["1.0", "1.0.0", "v1.0.0"], ["2.4.0-RC1", "2.4.0-rc1"]],
}

INVALID: dict[str, list[str]] = {
    "npm": ["", "latest", "1.0.0rc1", "1.2.3.4", "^1.2.3", "1.x", "abc", "1.0.0-"],
    "crates.io": ["v1.0.0", "1.0.0.0", "*"],
    "Go": ["master", "1.2.3.4", "v1.2.x"],
    "NuGet": ["1.0.0.0.0", "1.*", "release"],
    "PyPI": ["2004d", "1.0-beta-final", "not a version", "0.1-bulbasaur", "==1.0"],
    "Maven": ["", "${project.version}", "[1.0,2.0)", "RELEASE", "1.0 beta"],
    "RubyGems": ["", "junk", "1..2", "1.0 beta", "a.1"],
    "Packagist": ["dev-main", "dev-feature/foo", "1.0.x-dev", "1.0.0-foo", "^1.0", "main"],
    "generic": ["", "unknown", "1:2.3", "1..2", "1.0 (custom)"],
}


def _cases(table: dict[str, list[list[str]]]) -> list[tuple[str, list[str]]]:
    return [(eco, group) for eco, groups in table.items() for group in groups]


@pytest.mark.parametrize(("eco", "chain"), _cases(CHAINS))
def test_ascending_chains(eco: str, chain: list[str]) -> None:
    for (i, low), (j, high) in itertools.combinations(enumerate(chain), 2):
        assert i < j
        assert compare(eco, low, high) == -1, f"{eco}: {low} should be < {high}"
        assert compare(eco, high, low) == 1, f"{eco}: {high} should be > {low}"
    assert sorted(chain, key=lambda v: version_key(eco, v)) == chain


@pytest.mark.parametrize(("eco", "group"), _cases(EQUAL))
def test_equal_groups(eco: str, group: list[str]) -> None:
    for a, b in itertools.product(group, repeat=2):
        assert compare(eco, a, b) == 0, f"{eco}: {a} should equal {b}"


@pytest.mark.parametrize(("eco", "version"), [(eco, v) for eco, items in INVALID.items() for v in items])
def test_invalid_versions_raise(eco: str, version: str) -> None:
    with pytest.raises(InvalidVersion):
        version_key(eco, version)
    with pytest.raises(InvalidVersion):
        compare(eco, version, "1.0.0")


@pytest.mark.parametrize("eco", sorted(CHAINS))
def test_compare_is_antisymmetric_and_transitive(eco: str) -> None:
    pool = sorted({v for chain in CHAINS[eco] for v in chain} | {v for group in EQUAL[eco] for v in group})
    for a, b in itertools.product(pool, repeat=2):
        assert compare(eco, a, b) == -compare(eco, b, a), f"{eco}: antisymmetry {a} vs {b}"
    for a, b, c in itertools.product(pool, repeat=3):
        if compare(eco, a, b) <= 0 and compare(eco, b, c) <= 0:
            assert compare(eco, a, c) <= 0, f"{eco}: transitivity {a} <= {b} <= {c}"
        if compare(eco, a, b) == 0:
            assert compare(eco, a, c) == compare(eco, b, c), f"{eco}: equal versions must order alike {a} {b} {c}"


@pytest.mark.parametrize("eco", ["npm", "crates.io", "Go", "NuGet", "PyPI", "Maven", "RubyGems", "Packagist", "generic"])
def test_numeric_not_lexical_traps(eco: str) -> None:
    assert compare(eco, "1.10.0", "1.9.0") == 1
    assert compare(eco, "2.0.0", "10.0.0") == -1
    assert compare(eco, "1.0.9", "1.0.10") == -1
    assert compare(eco, "3.2.1", "3.2.1") == 0


def test_prerelease_sorts_before_release_everywhere() -> None:
    assert compare("npm", "1.0.0-rc1", "1.0.0") == -1
    assert compare("PyPI", "1.0.0rc1", "1.0.0") == -1
    assert compare("Maven", "1.0.0-rc1", "1.0.0") == -1
    assert compare("RubyGems", "1.0.0.rc1", "1.0.0") == -1
    assert compare("Packagist", "1.0.0-RC1", "1.0.0") == -1
    assert compare("NuGet", "1.0.0-rc1", "1.0.0") == -1
    assert compare("Go", "v1.0.0-rc1", "v1.0.0") == -1
    assert compare("crates.io", "1.0.0-rc1", "1.0.0") == -1


def test_semver_numeric_identifiers_rank_below_alphanumeric() -> None:
    assert compare("npm", "1.0.0-9", "1.0.0-a") == -1
    assert compare("npm", "1.0.0-alpha.9", "1.0.0-alpha.10") == -1
    assert compare("npm", "1.0.0-alpha.10", "1.0.0-alpha.a") == -1
    assert compare("npm", "1.0.0-rc10", "1.0.0-rc9") == -1  # alphanumeric identifiers compare in ASCII order


def test_pep440_epoch_and_local() -> None:
    assert compare("PyPI", "1!0.5", "2.0") == 1
    assert compare("PyPI", "1.0+abc", "1.0") == 1
    assert compare("PyPI", "1.0.dev1", "1.0a1") == -1


def test_maven_specifics() -> None:
    assert compare("Maven", "1-sp", "1-ga") == 1
    assert compare("Maven", "1-sp.1", "1-ga.1") == 1
    assert compare("Maven", "1-SNAPSHOT", "1") == -1
    assert compare("Maven", "2.0.1-xyz", "2.0.1") == 1  # unknown qualifiers sort after the release
    assert compare("Maven", "31.1-jre", "31.1-android") == 1
    assert compare("Maven", "1.0-alpha-1", "1.0-ALPHA1") == 0


def test_gem_prerelease_letters_sort_before_numbers() -> None:
    assert compare("RubyGems", "1.0.a", "1.0") == -1
    assert compare("RubyGems", "1.0.a", "1.0.0") == -1
    assert compare("RubyGems", "1.0.a10", "1.0.a9") == 1
    assert compare("RubyGems", "3.0.0.beta2", "3.0.0.beta10") == -1


def test_ecosystem_names_are_normalized() -> None:
    assert canonical_ecosystem("Maven:https://repo1.maven.org/maven2") == "Maven"
    assert canonical_ecosystem("pypi") == "PyPI"
    assert canonical_ecosystem("crates.io") == "crates.io"
    assert canonical_ecosystem("Hex") is None
    assert compare("Maven:https://repo1.maven.org/maven2", "1.0-rc1", "1.0") == -1
    # PEP 440 rules are applied for 'PyPI' regardless of case; semver rules would reject '1.0rc1'.
    assert compare("pypi", "1.0rc1", "1.0") == -1


def test_unknown_ecosystem_uses_generic_comparator() -> None:
    assert compare("Hex", "1.10.0", "1.9.0") == 1
    with pytest.raises(InvalidVersion):
        compare("Hex", "garbage", "1.0")


def test_non_string_input_is_invalid() -> None:
    with pytest.raises(InvalidVersion):
        version_key("npm", None)  # type: ignore[arg-type]
