# AI orchestration

Orchestration is the trusted code that turns a validated plan into scanner runs and one report.
It lives in `src/vulnix/ai/session.py` (`Workflow`) and `src/vulnix/ai/capabilities.py`. The
model can only name a capability and a target; the orchestrator decides which internal modules
that means and runs them through `run_modules` in `core/orchestrator.py`.

## Capability registry (`CAPABILITIES`)

| Capability | Internal modules | Target | Approval | Network to target |
|---|---|---|---|---|
| `project_discovery` | `discovery` | path | none | no |
| `dependency_scan` | `discovery`, `dependencies` | path | none | no |
| `source_scan` | `code` | path | none | no |
| `secret_scan` | `secrets` | path | none | no |
| `infrastructure_scan` | `infra` | path | none | no |
| `server_config_scan` | `server-config` | path | none | no |
| `live_web_scan` | `fingerprint`, `headers`, `cookies`, `cors`, `tls`, `webserver`, `exposure` | url | `live` | yes |
| `header_scan` | `headers` | url | `live` | yes |
| `tls_scan` | `tls` | url | `live` | yes |
| `cookie_scan` | `cookies` | url | `live` | yes |
| `cors_scan` | `cors` | url | `live` | yes |

"Network to target" means the capability contacts the scan target. `dependency_scan` can still
query vulnerability intelligence (OSV) unless `--no-network` is set; that is the existing
behaviour of the `dependencies` module and is independent of the AI brain.

A "path" target is the path of a component found by project discovery. A "url" target is a URL
the operator passed with `--url`. There is no capability for host audits (`vulnix scan server
--local` / `--ssh`), and none that writes, deletes, executes or fetches arbitrary URLs.

`describe_for_model()` gives the model the name, description, target type and
`needs_operator_approval` of each capability. Module names are not sent.

`RELEVANT` maps what a component contains to the capabilities that apply:

| Component contains | Capabilities |
|---|---|
| `manifests` | `dependency_scan` |
| `source` | `source_scan`, `secret_scan` |
| `infrastructure` | `infrastructure_scan` |
| `server_config` | `server_config_scan` |

## Corrective actions (`CORRECTIONS`)

| Action | Effect |
|---|---|
| `retry_step` | Runs a capability on a target again. A step that already succeeded is not re-run. |
| `scan_component` | Runs a capability on a discovered component that the plan did not cover. |
| `revalidate_findings` | Tags the named findings with the result of the version-range re-check (`revalidated:range-mismatch` or `revalidated:range-confirmed`). |
| `flag_for_review` | Tags the named findings `needs-review`. |

`retry_step` and `scan_component` become `PlanStep`s and pass through `validate_plan` exactly
like the original plan. The other two only add tags. See AI_DECISION_ENGINE.md for who may
request them and when.

## Executing one step (`Workflow._execute`)

1. **Context.** For a path capability a new `ScanContext` is created with
   `root = <scan root>/<component path>`; for a URL capability, with `url` and a
   `SafeHttpClient`. One context per step: inventories are not shared between steps.
2. **Scope for URLs.** The URL's host is added to `scope.allowed_hosts` (the operator supplied
   and approved it), then `SafeHttpClient.check_target` applies the normal network rules
   (private addresses refused without `--allow-private`, `--no-network`, DNS pinning). A
   `ScopeError` or `NetworkDisabledError` makes the step `failed` with that reason.
3. **Run.** `run_modules(ctx, capability.modules)` runs the modules in isolation. Nothing is
   deduplicated, scored or numbered here.
4. **Path prefixing.** Scanners report paths relative to their own root, which is the component.
   The orchestrator prefixes the component path onto every evidence `file`, onto `target` when
   it is one of those files, onto each dependency's `source_file` and onto each technology's
   `root`, so everything in the report is relative to the project root (`backend/app.py:14`, not
   `app.py:14`). Inventory notes are prefixed with `<component>: `.
5. **Module titles.** Each module result is titled `<module title> [<component path or URL>]`, so
   the report shows which component a module run belongs to.
6. **Status.** The step is `failed` if any of its modules failed; the reason lists them
   (truncated to 500 characters). Otherwise it is `ok`.

Around each step the workflow records an `execute` and an `executed` event and persists the
results so far (WORKFLOW_STATE_MACHINE.md). Steps run one after another; modules of the same
stage inside one step run concurrently, as in a classic scan.

## Merging and finalization

Results are kept per step, keyed `capability|target`. `Workflow._merged` takes a deep copy of
all raw findings from all steps and calls `finalize_findings` once with a context for the
project root:

* drop rules listed in `disabled_rules`;
* deduplicate by fingerprint (rule, target, first evidence location, package, version, CVE
  ids), merging evidence and references; because paths were prefixed first, the same file
  scanned through two overlapping components collapses to one finding;
* merge duplicate reports of one hard-coded secret on one line;
* attack classification and provenance (`enrich`), risk score;
* apply `min_severity`, order by risk, assign `SEC-nnnnn`.

This is recomputed for every review round and once more for the final report, so finding ids
are assigned once per merge and can change when a corrective step adds findings. Tags requested
during review are therefore stored by fingerprint and re-applied after each merge.

`Workflow._finish` then builds one `ScanReport`:

* modules: every module result of every step; a `skipped` entry for each step that did not get
  approval ("operator approval for live scanning was not given"); a `failed` entry for a step
  that failed before any module ran;
* dependencies and technologies: union over the steps, de-duplicated;
* notes: scanner notes, discovery notes (`Environment.notes`), unsupported manifests, remaining
  coverage gaps, rejected operations, version-range mismatches, AI notes
  (AI_DECISION_ENGINE.md);
* `settings`: includes `ai_used`, `ai_model`, `plan_source` (`ai` or `deterministic-fallback`)
  and `modules_requested` as `capability@target`;
* `command`: `ai-scan` when a model answer was used, otherwise `scan (rule-based workflow)`;
* `status`: `completed`, `partial` or `failed` from the final workflow state.

The report is saved with `ScanRepository.save` when at least one step ran or a finding exists,
and is rendered by the normal report formats.

## How the classic `vulnix scan all` differs

| | Classic (`scan all`, or `--no-ai`) | Workflow (`scan all --ai`) |
|---|---|---|
| Planning | none: `discovery`, `dependencies`, `code`, `secrets`, `infra`, `server-config` on the root, plus the live modules when a URL is given | plan per component, from the model or `fallback_plan`, validated |
| Scan contexts | one for the whole root | one per step, rooted at the component |
| Which module reads which file | every module walks the whole root | a module reads a component only when a step planned that capability for it (see below) |
| Live checks | run when `--url` (or a URL target) is given; the URL on the command line is the authorization | need `--url` and approval (`--approve-live` or the interactive prompt) |
| Target | a directory, a file or a URL | a directory is required |
| Finalization | once, by `run_scan` | once per merge, by `Workflow._merged` |
| Review and correction | none | coverage and failure facts, optional model review, bounded corrective rounds |
| Persistence | `scan_runs` and related tables | the same, plus `ai_workflows` and `ai_events` |
| `command` in the report | `all` | `ai-scan` or `scan (rule-based workflow)` |

## Limitations of the per-component model

These follow from running each step in a context rooted at the component:

* **Modules run only where they were planned.** The classic scan runs every source module over
  the whole tree. The workflow runs `secret_scan` only on components that contain source or
  manifests (rule-based plan) or where the model planned it. Example, observed with the
  rule-based plan on a copy of `tests/fixtures/vulnerable_app` with a `.env` holding two
  credentials added to the root: the root became a component with infrastructure files but no source or manifests,
  `infrastructure_scan` reported the file's permissions (`INFRA-PERM-KEY-READABLE`), and the
  three `SECRET-*` findings the classic scan reported for that file were absent. The workflow
  ended `COMPLETED` with no coverage gap, because `coverage_gaps` checks only the capabilities
  in `RELEVANT` for what a component contains. `COMPLETED` therefore means "every component got
  its relevant capabilities", not "every module read every file".
* **`.gitignore` is read from the component, not the project root.** A directory ignored by the
  root `.gitignore` but located inside a component is skipped by the classic scan and scanned by
  the workflow. Virtual environments (detected by `pyvenv.cfg`) and built-in excludes are still
  skipped. For the same reason the secrets module's "environment file not covered by
  `.gitignore`" check sees only `.gitignore` files at or below the component.
* **Exclude patterns containing `/`** are matched against paths relative to the component.
* **`secret_scan` examines Git history only when the component directory itself contains
  `.git`**, which is normally only the root component.
* **Internet exposure in the risk score.** The final merge uses a context without a URL, so the
  "internet-facing" factor is never derived from `--url` in the workflow.
* **Technologies** are collected only by steps that include the `discovery` module
  (`project_discovery`, `dependency_scan`). A component with source but no manifest contributes
  none to the report unless `project_discovery` was planned for it; the rule-based planner does
  not plan it.
