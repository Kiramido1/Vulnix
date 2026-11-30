# Correlation engine audit

Code: `src/vulnix/intelligence/versions/` (ordering and ranges), `src/vulnix/intelligence/correlation/engine.py`,
`src/vulnix/intelligence/store.py` (`normalize_name`, `reconcile`).
Tests: `test_versions_ordering.py` (119), `test_versions_ranges.py` (88), `test_correlation.py` (16), the live
OSV agreement test, and `test_cvss.py` (38).

## The eighteen points

| # | Aspect | Result | Evidence |
|---|---|---|---|
| 1 | Package name normalization | PASS | PyPI PEP 503 (`Django` = `django`); npm/NuGet/RubyGems/Packagist/crates lower-cased; Maven and Go case-sensitive — `test_pypi_name_normalization`, `test_ecosystems_are_never_confused` |
| 2 | Ecosystem normalization | PASS | `PyPI`, `pypi`, `PyPI:foo`; aliases cargo/composer/gem/golang — `test_ecosystem_names_are_normalized`; an npm package named `django` does not match PyPI advisories |
| 3 | Version parsing | PASS | per-ecosystem parsers; unparseable input → UNKNOWN with a reason — `test_missing_or_unparseable_version_is_unknown_never_guessed` |
| 4 | Range evaluation | PASS | OSV event walk, GHSA range text, CPE bounds — 88 range tests |
| 5 | Introduced / fixed boundaries | PASS | version == fixed → not affected; == introduced → affected; == last_affected → affected; limit exclusive. Four boundary mutations all caught |
| 6 | Multiple affected ranges | PASS | log4j-style three disjoint ranges and re-introduction inside one range |
| 7 | Pre-release versions | PASS | `2.15.0-rc.1` is affected when the fix is `2.15.0`; a pre-release of the introducing version is not |
| 8 | Semantic versioning | PASS | SemVer 2.0.0 precedence chain; `10.0.0 > 2.15.0`, `2.9.0 < 2.15.0` (not string order) |
| 9 | PEP 440 | PASS | dev/pre/post, epochs (`1!1.0 > 2.0`), local versions |
| 10 | Ecosystem-specific rules | PASS | Maven ComparableVersion, Gem::Version, Composer stability suffixes, NuGet 4-part, Go pseudo-versions; **live cross-check**: identical verdict to OSV's server for 16 package versions in 8 ecosystems |
| 11 | Missing version information | PASS | range-only declarations become `UNVERIFIED_ADVISORY` (LOW confidence) unless provably outside the range; never a definite positive — `test_constraint_only_never_yields_a_definite_positive` |
| 12 | Vendor backports | PASS (conservative) | distribution revisions (`1.18.0-6ubuntu14.4`, `1:2.4.57-2+deb12u1`, `.el9`) → UNKNOWN / POTENTIAL with "backported fixes cannot be determined" — `test_distribution_package_revisions_are_uncertain_not_definite`, `test_distribution_package_version_is_only_potential` |
| 13 | Package aliases / renames | PARTIAL | no rename database; a renamed package is only found under the name the advisory uses |
| 14 | CVE / GHSA / OSV reconciliation | PASS | advisories sharing an id or alias become one finding listing all advisory ids — Django 3.2.0: 66 OSV advisories → 38 findings (live) |
| 15 | Duplicate suppression | PASS | same package@version in two lockfiles → one finding with both locations; identical findings collapse on the fingerprint |
| 16 | Conflicting sources | PASS | a definite range match outweighs an alias with unevaluable data, and both reasons are recorded; NVD CVSS preferred over the advisory's, CVE.org fills gaps only |
| 17 | CPE matching | PASS | inclusive/exclusive bounds, exact versions, wildcard, non-vulnerable entries, per-product filtering inside multi-product CVEs |
| 18 | Source provenance | PASS | every finding records advisory ids, range evaluated, verdict, reason per advisory, sources per datum (`intel.sources`, `cvss_source`, `source_provenance`) |

## Regression cases for known vulnerable and patched versions (live)

lodash 4.17.15 / 4.17.21 (CVE-2020-8203), Django 3.2.0 / 3.2.25 (CVE-2021-35042), log4j-core 2.14.1 / 2.17.1
(CVE-2021-44228), golang.org/x/text v0.3.5 / v0.3.8 (CVE-2021-38561), rack 2.2.2 / 2.2.6.4 (CVE-2022-30122),
smallvec 1.6.0 / 1.6.1 (CVE-2021-25900), Newtonsoft.Json 12.0.1 / 13.0.1 (CVE-2024-21907), guzzlehttp/guzzle
7.4.0 / 7.4.5 (CVE-2022-31090). Each vulnerable version is reported for its CVE; each patched version is not.

## What each correlation result preserves

Original source and advisory identifier(s), ecosystem, package, detected version, affected range, fixed
version(s), the matching logic in words (`reasons`), confidence, and supporting evidence (file and line of the
manifest or lockfile entry, direct/transitive, parents). Verified by
`test_lockfile_version_in_range_is_confirmed_with_full_traceable_intel`.

## Mutation check

8 injected bugs in the correlator (status logic, alias merging, not-affected filtering, rejected-CVE handling,
product filtering, backport handling, range-only handling): 7 caught at once; the product-filter mutation
survived until a vendor-agnostic multi-product case was added, and is now caught. 5 boundary mutations in the
range evaluator: 4 caught at once, 1 (`last_affected` in constraint evaluation) after adding a test.

## Defects found and fixed

Range-only dependencies were never queried; a withdrawn CVE could still contribute scores (now excluded and
listed under `rejected_cves`); the swallowed `AttributeError` on product lookup; no CVE.org attribution.

## Remaining weaknesses

No package rename/alias data (point 13). CPE product names are mapped for 13 server products only. A manifest pin
without a lockfile is reported as POTENTIAL even when the pin is what is deployed. Reachability is not analysed.
