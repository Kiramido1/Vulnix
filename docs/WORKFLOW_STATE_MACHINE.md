# Workflow state machine

Every run of `vulnix scan all --ai` is a workflow with a state, stored in SQLite together with
an audit trail. The states and transitions are defined in `src/vulnix/ai/workflow.py`
(`WorkflowState`, `TRANSITIONS`); the code that moves between them is `Workflow.run` in
`src/vulnix/ai/session.py`. `vulnix analyze` and `vulnix ask` do not create workflows.

## States

| State | Meaning |
|---|---|
| `DISCOVERING` | initial state; the environment is being built |
| `PLANNING` | a plan is requested from the model or built by `fallback_plan`, then validated |
| `WAITING_FOR_APPROVAL` | the plan contains steps that need the operator's approval |
| `RUNNING` | approved steps are executed |
| `REVIEWING` | facts are computed and, if a provider is available, the model reviews the run |
| `CORRECTING` | corrective steps are executed |
| `COMPLETED` | terminal: every executed step succeeded, nothing is uncovered, nothing awaits approval |
| `PARTIALLY_COMPLETED` | terminal: results exist but something failed, is uncovered or was not approved |
| `FAILED` | terminal: no step succeeded, or the run raised an error |
| `CANCELLED` | terminal: the run was interrupted |

## Transitions

| From | Allowed next states (`TRANSITIONS`) |
|---|---|
| `DISCOVERING` | `PLANNING`, `FAILED`, `CANCELLED` |
| `PLANNING` | `WAITING_FOR_APPROVAL`, `RUNNING`, `COMPLETED`, `FAILED`, `CANCELLED` |
| `WAITING_FOR_APPROVAL` | `RUNNING`, `PARTIALLY_COMPLETED`, `CANCELLED` |
| `RUNNING` | `REVIEWING`, `FAILED`, `CANCELLED` |
| `REVIEWING` | `CORRECTING`, `COMPLETED`, `PARTIALLY_COMPLETED`, `FAILED`, `CANCELLED` |
| `CORRECTING` | `REVIEWING`, `FAILED`, `CANCELLED` |
| `COMPLETED`, `PARTIALLY_COMPLETED`, `FAILED`, `CANCELLED` | none |

`WorkflowStore.transition` raises `VulnixError("invalid workflow transition A -> B")` for
anything else. A transition to the current state is accepted and recorded.

## What triggers each transition

| Transition | Trigger |
|---|---|
| → `DISCOVERING` | `WorkflowStore.create` |
| `DISCOVERING` → `PLANNING` | `discover_environment` returned |
| `PLANNING` → `WAITING_FOR_APPROVAL` | the validated plan has `awaiting_approval` steps (a live capability without `--approve-live`) |
| `PLANNING` → `COMPLETED` | no step to run, none awaiting approval and no coverage gap, which means discovery found nothing scannable ("nothing to scan"); no review takes place |
| `PLANNING` → `RUNNING` | no approval needed. Also taken with zero runnable steps when the plan was empty or fully rejected but components exist; they are then scanned by rule during review |
| `WAITING_FOR_APPROVAL` → `RUNNING` | always, after the approval answer; if approval was refused the live steps stay unexecuted and the other steps run |
| `RUNNING` → `REVIEWING` | all approved steps were executed (failed steps included) |
| `REVIEWING` → `CORRECTING` | validated corrective steps exist and the round limit is not reached |
| `CORRECTING` → `REVIEWING` | the corrective steps were executed |
| `REVIEWING` → `COMPLETED` / `PARTIALLY_COMPLETED` / `FAILED` | final state, below |
| any non-terminal → `CANCELLED` | `KeyboardInterrupt`, `SystemExit` or task cancellation |
| any non-terminal → `FAILED` | any other exception, when `TRANSITIONS` allows it from the current state |

`WAITING_FOR_APPROVAL` → `PARTIALLY_COMPLETED` is allowed by the table but not used by the
current code: a run with refused approval still passes through `RUNNING` and `REVIEWING`.

## Review loop

```
REVIEWING  round 0: merge findings, compute facts, model review (if available),
                    add rule-based corrections, validate, apply tags
   │ runnable corrective steps?            no ──> final state
   ▼ yes
CORRECTING round 1: execute the steps
   ▼
REVIEWING  round 1: ... same ...
   ...
REVIEWING  round max_review_rounds: review only; nothing further is executed or tagged
                    on request (revalidation mismatches are still tagged)
```

With the default `ai.max_review_rounds: 2` there are at most two `CORRECTING` phases and three
reviews. Each `(action, capability, target)` is attempted once per run, so the loop cannot
repeat the same correction.

## Final state

Evaluated after the review loop, from step results only:

| Condition (first match) | State | Report `status` | Effect on exit code |
|---|---|---|---|
| steps were executed and none has status `ok` | `FAILED` | `failed` | 3 |
| a step failed, or `coverage_gaps` is not empty, or steps still await approval | `PARTIALLY_COMPLETED` | `partial` | by `--fail-on` |
| otherwise | `COMPLETED` | `completed` | by `--fail-on` |

The model's `verdict` is not part of this decision.

On an exception the handler records an `aborted` event, moves to `CANCELLED` or `FAILED` when
the transition is allowed, and re-raises. `FAILED` is not allowed from `WAITING_FOR_APPROVAL`,
so a non-cancellation error there leaves the stored state unchanged. If the bookkeeping itself
fails, `ai_workflow_bookkeeping_failed` is written to `audit.log` and the original error is
still raised. No report is produced for an aborted run.

## Persistence

Migration 3 (`_m003_ai_workflows` in `src/vulnix/database/session.py`) creates two tables.

**`ai_workflows`**: `id`, `root` (absolute scan root, indexed), `request` (the `--request`
text), `state`, `ai_used`, `model`, `scan_run_id` (the saved report), `data` (JSON),
`created_at`, `updated_at`.

**`ai_events`**: `id`, `workflow_id` (foreign key, cascade delete, indexed), `at`, `kind` (at
most 32 characters), `detail` (JSON).

Keys of `ai_workflows.data`:

| Key | Written | Content |
|---|---|---|
| `plan` | after plan validation | the `ExecutionPlan` as proposed (before validation), with its `source` |
| `results` | after every executed step | `capability|target` → step result: status, reason, notes, module results, findings with their (already redacted) evidence, technologies, dependencies |
| `resumable` | with `results` | `true` when the results were stored |
| `usage` | at the end | provider counters (`requests`, `prompt_tokens`, `completion_tokens`, `failures`, `by_model`) |
| `summary` | at the end | final `state`, number of `findings`, applied `corrections`, remaining `coverage_gaps`, `ai_notes` |
| `pending`, `done` | at creation | empty lists; not used by the current code |

**Size limit.** `results` is stored only while the combined length of the serialized step
results is at most `MAX_STORED_RESULT_BYTES` (6,000,000; measured in characters of the Python
representation, not bytes of JSON). Above it, `results` is replaced by `{}` and `resumable` is
set to `false`: the run stays auditable through its events but cannot be resumed.

The database is the normal Vulnix database in the data directory (`$VULNIX_HOME` or
`~/.local/share/vulnix`, or `%LOCALAPPDATA%\vulnix` on Windows). Workflow rows contain findings, so they deserve the same protection as
reports. Prompts and raw model responses are not stored.

## Resume, as implemented

`vulnix scan all --ai --resume` (`--resume` alone also selects the workflow):

1. `WorkflowStore.interrupted(root)` looks at the most recent workflow for exactly this root. It
   qualifies when it never wrote its final `summary` and its state is not `COMPLETED` or
   `PARTIALLY_COMPLETED`. That covers a process that died mid-run (non-terminal state) and a
   run aborted by Ctrl-C or an error (`CANCELLED` or `FAILED` without a summary). A run that
   finished, including one that finished `FAILED` because every step failed, wrote a summary
   and is not resumable.
2. A new workflow row is always created. The old row is not modified and keeps its state.
3. If the old row has `resumable: true` and a stored `plan`, that plan is reused without asking
   the model, the step results with status `ok` are loaded, and a `resumed` event and the note
   "Resumed workflow #N: K completed step(s) reused, plan unchanged." are recorded.
4. Discovery runs again and the stored plan is validated again against the current environment,
   URLs and approvals. Steps already `ok` are skipped; failed and unexecuted steps run. Review
   and correction then proceed normally.

Limits to be aware of:

* **Granularity is the step.** Results are stored after each finished step. A step that was
  running when the run stopped starts again from the beginning.
* **A run interrupted during planning or approval has no stored results.** The plan is stored
  after validation and `resumable` is set with the first stored step result, so a run that
  stopped earlier is planned from scratch.
* If there is nothing to resume, or the results were too large to store, `--resume` silently
  behaves like a normal `--ai` run and plans from scratch.
* Only the latest workflow of the root is considered. Once a newer run exists, an older
  interrupted one can no longer be resumed.
* Reused results are not re-checked against file changes made since the interrupted run.
* A resumed run reports the model as used only if a review request succeeds in the new run.

## Audit events (`ai_events.kind`)

| Kind | Recorded when | Detail |
|---|---|---|
| `state` | creation and every transition | `from`, `to`; plus `steps` (entering `WAITING_FOR_APPROVAL`, `CORRECTING`), `round`, `note` |
| `environment` | discovery finished | `components` (paths), `skipped` and `unsupported` counts |
| `ai_plan` | the model returned a usable plan | `model`, `project_type`, `steps` as proposed, before validation |
| `ai_unavailable` | a model request failed | `stage` (`planning` or `review`), `error` |
| `rejected_operation` | validation rejected a step | `stage` (`plan` or `correction`), `capability`, `target`, `reason` |
| `approval` | the approval question was answered | `granted`, `steps` |
| `resumed` | an interrupted workflow was reused | `from_workflow`, `reused` step keys |
| `execute` | before a step runs | `capability`, `target`, `reason` |
| `executed` | after a step ran | `capability`, `target`, `status`, `findings` (count), `reason`, `failure_category` |
| `ai_review` | the model returned a usable review | `round`, `verdict`, `corrections`, `assessment` (first 600 characters) |
| `correction` | a tagging correction was applied | `action`, `finding_ids`, `reason`, `by` (`ai` or `rule`) |
| `aborted` | the run raised | `error` |

Corrective steps that execute are recorded by the `state` event entering `CORRECTING` (with the
steps) and by their `execute` / `executed` events.

In addition the provider and the workflow write lines to `audit.log` in the data directory:
`ai_workflow_start`, `ai_workflow_end`, `ai_request` (provider, model, prompt and completion
tokens), `ai_request_failed` (provider, model, error), `ai_request_retry_relaxed` (a request
repeated without constrained decoding) and `ai_workflow_bookkeeping_failed`.
These are the only records of requests made by `vulnix analyze` and `vulnix ask`.

## `vulnix status`

`vulnix status [--path DIR]` prints, without contacting Groq:

* the provider line: `groq`, the configured model, and whether a key is available (from the
  environment or the stored key; it is not validated here);
* the latest workflow for the directory: id, state, whether the model was used, the scan run,
  the update time;
* up to five remaining coverage gaps from the stored summary;
* the last 14 audit events;
* "This workflow did not finish. Resume it with: vulnix scan all --ai --resume" when
  `WorkflowStore.interrupted` returns the latest workflow;
* the five most recent stored scans of the directory.
