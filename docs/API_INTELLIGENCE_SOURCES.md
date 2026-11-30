# Vulnerability intelligence sources

Field names below were verified against live responses on 2026-11-30 (see "Verified" notes), not
written from memory. All collectors send a generic `vulnix/<version>` User-Agent and no user data.

## 1. NVD — CVE API 2.0

* Endpoint: `GET https://services.nvd.nist.gov/rest/json/cves/2.0`
* Docs: https://nvd.nist.gov/developers/vulnerabilities , https://nvd.nist.gov/developers/start-here
* Auth: optional API key in the `apiKey` request header (read from `$NVD_API_KEY`, never stored).
* Rate limits (documented): 5 requests / rolling 30 s without a key, 50 / 30 s with a key; NVD
  recommends sleeping ~6 s between requests. The collector spaces requests accordingly and honours
  HTTP 403/429 with backoff.
* Parameters used: `cveId`; `keywordSearch`; `lastModStartDate` + `lastModEndDate` (both required
  together, ISO-8601, maximum window 120 days); `startIndex` / `resultsPerPage` (max 2000).
* Verified response: top level `resultsPerPage, startIndex, totalResults, format, version,
  timestamp, vulnerabilities[]`; each item `cve` has `id, published, lastModified, vulnStatus,
  descriptions[{lang,value}], metrics{cvssMetricV40|V31|V30|V2[{source,type,cvssData{version,
  vectorString,baseScore,baseSeverity}}]}, weaknesses[{description[{value:"CWE-…"}]}],
  configurations[{nodes[{cpeMatch[{vulnerable,criteria,versionStartIncluding|Excluding,
  versionEndIncluding|Excluding}]}]}], references[{url}]`. In CVSS v2 `baseSeverity` sits beside
  `cvssData`, not inside it.
* CVSS selection: prefer the newest CVSS version; within a version prefer `type == "Primary"`.
  The chosen source and version are stored so reports can state where the score came from.
* Sync strategy: on-demand by `cveId` for CVEs referenced by advisories/KEV/exploits that a scan
  touches; incremental refresh with `lastModStartDate` from the stored cursor (windows ≤120 days),
  keeping only CVEs already in the cache or matching tracked products. No full mirror.

## 2. OSV.dev

* Docs: https://google.github.io/osv.dev/api/ , schema https://ossf.github.io/osv-schema/
* `POST https://api.osv.dev/v1/query` — `{"package":{"name","ecosystem"},"version"}` → `{"vulns":[…full records…]}`, paginated with `next_page_token`.
* `POST https://api.osv.dev/v1/querybatch` — `{"queries":[…]}` (max 1000 queries) →
  `{"results":[{"vulns":[{"id","modified"}], "next_page_token"?}]}`. **Verified: batch results
  contain only `id` and `modified`**, so details are fetched with
  `GET https://api.osv.dev/v1/vulns/{id}` and skipped when the stored `modified` is unchanged
  (incremental).
* No authentication, no documented hard rate limit; the collector bounds concurrency.
* Verified record: `id, summary, details, aliases[], modified, published, withdrawn?, severity[{type:"CVSS_V3"|"CVSS_V4", score:<vector>}], references[{type,url}], affected[{package{name,ecosystem,purl}, ranges[{type:"ECOSYSTEM"|"SEMVER"|"GIT", events[{introduced|fixed|last_affected|limit}]}], versions[], database_specific}], database_specific{severity?, cwe_ids?}`.
  `severity[].score` is a CVSS *vector string*; the base score is computed locally (CVSS 3.x) or
  taken from NVD.
* Ecosystem names used verbatim: `npm, PyPI, Packagist, Maven, Go, crates.io, RubyGems, NuGet`.

## 3. GitHub Advisory Database

* Source data: https://github.com/github/advisory-database (OSV-format JSON). The same reviewed
  advisories are served by OSV.dev (ids `GHSA-…`) and by the GitHub REST API.
* REST: `GET https://api.github.com/advisories` — docs
  https://docs.github.com/en/rest/security-advisories/global-advisories
* Parameters used: `ghsa_id`, `cve_id`, `ecosystem` (`pip, npm, composer, maven, go, rust,
  rubygems, nuget`), `affects` (`package@version`, up to 1000), `updated` (range), `per_page`
  (≤100), cursor pagination through the `Link: …; rel="next"` header (verified).
* Auth: optional `Authorization: Bearer $GITHUB_TOKEN`. Verified unauthenticated limit: 60
  requests/hour (`x-ratelimit-limit: 60`); `x-ratelimit-remaining` / `x-ratelimit-reset` are
  honoured. Headers sent: `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`.
* Verified record: `ghsa_id, cve_id, summary, description, severity, identifiers[], references[],
  published_at, updated_at, withdrawn_at, vulnerabilities[{package{ecosystem,name},
  vulnerable_version_range, first_patched_version}], cvss{vector_string,score},
  cvss_severities{cvss_v3,cvss_v4}, cwes[{cwe_id}], epss{percentage,percentile}`.
* Role: OSV is the primary per-package source (structured ranges). The GHSA collector adds
  GitHub's `severity`, `first_patched_version` and range text, and is the source for `intel update
  --source ghsa` (recently updated reviewed advisories). Given the 60/h anonymous limit it is used
  sparingly and degrades gracefully.

## 4. CISA Known Exploited Vulnerabilities

* Catalog page: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
* Feed: `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  (~1.9 MB, 1 808 entries when verified).
* Verified shape: `title, catalogVersion, dateReleased, count, vulnerabilities[{cveID,
  vendorProject, product, vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate,
  knownRansomwareCampaignUse, notes, cwes[]}]`.
* Sync: one conditional GET (`If-None-Match` / `If-Modified-Since`); `catalogVersion` is stored in
  the cursor. The whole catalog replaces the previous KEV flags so removals are reflected.

## 5. FIRST EPSS

* Docs: https://www.first.org/epss/api
* `GET https://api.first.org/data/v1/epss?cve=CVE-…,CVE-…` — comma-separated list; the collector
  chunks so the query string stays under 2 000 characters. `limit`/`offset` paginate.
* Verified shape: `{"status":"OK","status-code":200,"total":N,"offset":0,"limit":100,
  "data":[{"cve","epss":"0.891870000","percentile":"0.998540000","date":"YYYY-MM-DD"}]}` — scores
  are **strings** and are parsed to floats. CVEs unknown to EPSS are simply absent.
* Sync: only CVEs present in the local cache, refreshed when older than the cache TTL (scores
  change daily).

## 6. Exploit-DB

* Repository: https://gitlab.com/exploit-database/exploitdb
* File: `GET https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv`
  (~10.5 MB; `ETag` is served and used for conditional requests).
* Verified header: `id,file,description,date_published,author,type,platform,port,date_added,
  date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url`.
  `codes` is `;`-separated (`CVE-2009-3699;OSVDB-58726`).
* Only this metadata CSV is fetched. **Exploit files are never downloaded, stored or executed.**
  All fields are treated as untrusted text (escaped on output, never interpreted). SearchSploit is
  not used; search is a local SQL query (`vulnix intel exploits`).

## Collector behaviour common to all sources

HTTPS only, fixed host allowlist, certificate verification on, request timeout, bounded retries
with exponential backoff and jitter on 5xx / connection errors, `Retry-After` honoured on 429/403,
response size cap, conditional requests with stored validators, responses cached in `http_cache`
with expiry, every run recorded in `synchronization_history`, per-source health in
`intelligence_sources` (`ok | degraded | failed`, consecutive failures, last error). A failing
source never blocks the others, and scans fall back to cached data with a note in the report.
