# AI decision engine

`Brain` in `src/vulnix/ai/brain.py` makes three kinds of decision. Each is one request to the
provider with the fixed `SYSTEM` prompt, a JSON user message and a JSON schema for the answer.
Each answer is validated before anything uses it. If a request or its validation fails, or the
provider raises anything unexpected, the method raises `AIUnavailableError` and the caller
continues without the model.

| Decision | Method | Used by | Input | Output |
|---|---|---|---|---|
| Plan | `Brain.plan` | `scan all --ai`, `analyze` | capability descriptions, authorized URLs, the operator's request, the environment summary | `ExecutionPlan` |
| Review | `Brain.review` | `scan all --ai`, once per review round | environment, plan, execution facts, finding counts, finding summaries | `Review` |
| Answer | `Brain.ask` | `ask`, any non-command line typed in the shell | the question, a stored scan's summary and selected findings | `Answer` |

The user message is `{"task": ..., <trusted keys>, "untrusted_data": {...}}`. Trusted keys hold
only data written by Vulnix (capability descriptions, the list of allowed corrections, the
authorized URLs). Everything derived from the project or from feeds, and the operator's free
text, goes under `untrusted_data` after `clean()`: control characters, zero-width characters
and bidirectional-override characters replaced by spaces, strings cut to 240 characters,
dictionaries to 60 keys, lists to 120 items.

## Prompt size

`Brain._render` fits the user message into the provider's `prompt_budget()` (for Groq: the
smaller of 80 % of the model's context and the account's tokens-per-minute limit minus 2,500
tokens reserved for the answer; GROQ_CONFIGURATION.md). Tokens are estimated as one per three
characters. When the message is too large:

1. empty fields are removed from the finding summaries, then the lowest-ranked quarter of the
   findings is dropped repeatedly until the message fits. Findings are ranked by risk, so the
   top of the list is kept. `findings_shown` is updated and `findings_omitted_for_size` tells
   the model how many were left out;
2. if it is still too large, the descriptive lists of the environment are cut (2 file names per
   list, 5 skipped directories, 3 notes) and the `reason` texts of plan steps are removed.
   Failures, coverage gaps and revalidation results are never trimmed.

If the provider still answers that the request is too large, the brain retries once with half
the budget. Consequence: `ai.max_findings_in_context` is an upper bound. Before the first
response of a command the Groq provider assumes 8,000 tokens per minute, which leaves room for
roughly 15,000 characters of user message, so on a project with many findings the model reviews
only the highest-risk ones. The model's assessment then covers less than the report does.

## Schemas

The schemas are sent as `response_format` on models that support it and as text in the system
prompt otherwise (GROQ_CONFIGURATION.md). In all three, every property is required and no extra
property is allowed.

**`PLAN_SCHEMA`** – an object with:

* `project_type`: string (the task asks for frontend, backend, full_stack, infrastructure or
  unknown; the value is displayed, not interpreted);
* `summary`: string;
* `steps`: array of `{capability, target, reason}`, all strings.

**`REVIEW_SCHEMA`** – an object with:

* `verdict`: `accept`, `correct` or `incomplete`;
* `assessment`: string;
* `corrections`: array of `{action, capability, target, finding_ids, reason}` where `action` is
  one of `flag_for_review`, `retry_step`, `revalidate_findings`, `scan_component`;
* `related_findings`: array of `{finding_ids, explanation}`;
* `attack_chains`: array of `{title, finding_ids, explanation, confidence}` with `confidence`
  `low`, `medium` or `high`;
* `concerns`: array of strings;
* `next_steps`: array of strings.

**`ANSWER_SCHEMA`** – an object with `answer` (string), `finding_ids` (array of strings),
`confidence` (`low`, `medium`, `high`) and `limits` (string).

## Validation of a plan

`parse_plan` checks the shape and keeps at most `MAX_STEPS` (60) steps. `validate_plan` then
sorts each step into `steps` (run now), `awaiting_approval` or `rejected`:

| Check | Result when it fails |
|---|---|
| `capability` is a key of `CAPABILITIES` | rejected: "not a registered capability" |
| URL capability: scheme is `http` or `https` and the target, ignoring a trailing `/`, equals a URL the operator passed for this run | rejected: "URL was not authorized by the operator for this run" |
| Path capability: target is not absolute, does not start with `~`, has no `..` segment and resolves inside the scan root | rejected: "path is outside the authorized scan root" |
| Path capability: the normalized target is the `path` of a component in the `Environment` | rejected: "not a component found by project discovery" |
| Same `(capability, target)` already seen | dropped silently |
| Capability needs an approval (`live`) that has not been given | moved to `awaiting_approval` |

Accepted steps are rebuilt from validated values (registry name, normalized target, reason cut
to 300 characters). Rejections are recorded as `rejected_operation` events and appear in the
report as "Rejected AI-requested operation: ..." (plan) or "Rejected AI-requested correction:
..." (review). The same function validates the rule-based
plan and every corrective step.

## Validation of a review

`sanitize_review` removes whatever the model referenced that does not exist:

* corrections whose `action` is not in `CORRECTIONS` are dropped; at most 20 are kept;
* finding ids that are not in the current merged finding list are removed from corrections,
  `related_findings` and `attack_chains` (duplicates too);
* a `flag_for_review` or `revalidate_findings` correction left without any real finding id is
  dropped;
* a related-findings group or attack chain left with fewer than two real finding ids is dropped;
  at most 15 groups and 10 chains are kept; a chain's `confidence` outside `low`, `medium`,
  `high` becomes `low`;
* in the prose (`assessment`, `concerns`, `next_steps`, chain titles and explanations) every
  `SEC-nnnnn` id that does not exist is replaced by `[unknown finding id]`, and the texts are
  cut (assessment 4,000 characters, concerns and next steps 600 each, explanations 1,000,
  titles 200);
* `concerns` is cut to 15 entries, `next_steps` to 10;
* an unknown `verdict` becomes `incomplete`.

`Brain.ask` filters `finding_ids` the same way against the ids of the stored scan.

The `verdict` is recorded in the `ai_review` event. It does not decide the final workflow state;
that is computed from step results and coverage (WORKFLOW_STATE_MACHINE.md).

## Rule-based fallback planner

`fallback_plan` is used when no provider is configured or `Brain.plan` fails. For every
component with role `project`:

* each capability in `RELEVANT` for each kind of material the component contains;
* `secret_scan` as well when the component has source or manifests and it was not already
  added (reason "configuration files may hold credentials").

It adds `live_web_scan` for each authorized URL, which still needs approval. The plan is
labelled `source = "deterministic-fallback"` with the summary "Rule-based plan (AI reasoning was
not used)." It never plans `project_discovery`, test fixtures or the narrower live capabilities.

## Review facts and rule-based corrections

Before each review, `Workflow._facts` computes, without the model:

| Fact | Source |
|---|---|
| `executed_ok` | steps with status `ok` |
| `failures` | failed steps with `reason`, `category` from `classify_failure` (`timeout`, `network_failure`, `unsupported_format`, `environment_issue`, `implementation_defect`, `unknown`) and `retryable` (category in `RETRYABLE`: `timeout`, `network_failure`). The category is a keyword match on the failure message; a message naming a Python exception class is an `implementation_defect` and is not retried. |
| `coverage_gaps` | `coverage_gaps(env, ok_steps)`: for each project component and each kind of material, the relevant capabilities that no successful step covered. A step on `.` or on a parent directory covers the components below it. |
| `skipped_for_approval`, `rejected_operations` | from plan validation |
| `revalidation` | `revalidate_dependency_findings`: every `DEP-VULN` finding with a resolved version is re-evaluated against the stored advisory ranges with the version matcher. Returns `performed`, a one-line `summary`, `checked`, `unverifiable` (advisory not in the local store) and `mismatches` (findings whose status claims the version is affected while the recomputed verdict does not). Nothing is modified. |

These facts are given to the model, and two of them are acted on whether or not the model asks:

* every coverage gap becomes a `scan_component` correction;
* every retryable failure becomes a `retry_step` correction;
* every revalidation mismatch is tagged `revalidated:range-mismatch`.

The model's corrections and the rule-based ones go through the same path
(`Workflow._validate_corrections`): each `(action, capability, target)` is attempted at most
once per run, `scan_component` and `retry_step` are validated by `validate_plan`, and the rest
are applied as tags. In the output, corrections are marked `ai` or `rule`; executed steps are
shown as `workflow`.

Corrections are applied in at most `ai.max_review_rounds` rounds (default 2). One more review
runs after the last round to assess the final state. Nothing it requests is executed or tagged;
only the rule that tags revalidation mismatches still applies. With `max_review_rounds: 0`
there is a single review, no corrective step runs, and remaining gaps are reported as gaps.

An empty or entirely rejected model plan does not end the run when discovery found something to
scan: the workflow proceeds to the review, where the uncovered components are scanned by rule.

## What the model can and cannot influence

| The model can | Effect |
|---|---|
| choose which registered capabilities run on which discovered components, and in what order | after validation |
| request live capabilities for URLs the operator passed | only run with approval |
| request `retry_step` / `scan_component` | after validation, bounded rounds |
| request `flag_for_review` for existing findings | adds the tag `needs-review` |
| request `revalidate_findings` for existing findings | adds `revalidated:range-mismatch` or `revalidated:range-confirmed` |
| write an assessment, concerns, attack chains, next steps, an answer | shown as labelled text |

| The model cannot | Why |
|---|---|
| create, delete or edit a finding | no code path takes findings from model output |
| change severity, status, confidence, evidence or risk score | tags are the only field written |
| name a module, command, file or URL of its own | targets must match the environment or the authorized URLs |
| run anything without validation | `validate_plan` precedes every execution |
| decide the final state or exit code | computed from step results, coverage and `--fail-on` |
| suppress a coverage gap or a failed step | both are reported from the facts regardless of its verdict |

Limitation of `revalidate_findings`: the tag `revalidated:range-confirmed` is given to every
requested finding that is not in the mismatch list. That includes findings the re-check did not
cover (non-dependency findings, findings without a resolved version, advisories no longer in the
store). Read it as "no mismatch was found", not as a positive confirmation.

## How AI text appears in the report

AI output reaches the report only as entries in `ScanReport.notes`, added by
`Workflow._finish`, and only when a model answer was actually used:

* `AI assessment (<model>; reasoning aid, not evidence): ...` (first 700 characters);
* `AI concern: ...` (up to 6);
* `AI-suggested attack chain (<confidence> confidence, unverified): <title> [<finding ids>] ...`
  (up to 5).

When the model was not used, the notes say so instead: "AI reasoning was not used for this run
(no AI provider configured); the plan is rule-based." or "AI planning was NOT performed (...);
rule-based planning was used instead." Rejected operations and remaining coverage gaps are notes
too. The terminal view prints the assessment under the heading "AI assessment (reasoning aid;
the findings above are the evidence)" followed by up to five next steps. `related_findings` is
validated but currently not shown or stored in the report.

## `vulnix ask`

`ask` works on a stored scan (the latest for the project, or `--run N`). The findings sent to
the model are selected by code, not by the model: `_relevant` scores each finding by how many
words of the question longer than three characters occur in its title, rule id, package, CVE
ids, category, vulnerability type or target, and breaks ties by risk score; the top
`ai.max_findings_in_context` (default 60) are sent. This is plain keyword matching. A question
phrased with words that appear in no finding simply gets the highest-risk findings, and a
finding outside the selection is invisible to the model. The answer is printed with the finding
ids it cites, its stated limits and the line "It explains the scan results; it is not new
evidence." Without a key, `ask` prints how to set one and exits with code 3.
