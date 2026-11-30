# Central AI brain: architecture

The AI brain is an optional layer on top of the scanner. It uses the Groq chat-completions API to
propose a scan plan, review the results and answer questions about a stored scan. It does not
scan anything, read any file or run any command. Every detection still comes from the engines
described in ARCHITECTURE.md.

The subsystem is off by default (mode `classic`). It is used only by `vulnix scan all` when
`--ai` or `--resume` is given, when the mode was switched with `vulnix mode ai`, or when the
configuration has `ai.enabled: true`; and by `vulnix analyze`, `vulnix ask` and questions typed
in the shell started by `vulnix` with no arguments. A request is sent only when a Groq API key is available
(environment variable or stored key, GROQ_CONFIGURATION.md).

## Governing principle

The model reasons and proposes; trusted code validates and executes; deterministic scanners are
the only source of evidence. The model receives structured metadata (component paths, technology
names, module results, finding summaries) and must answer with one JSON object. That object is
parsed, checked against the capability allowlist and the authorized scope, and only the parts
that survive are acted on, by code in this repository. Nothing the model writes becomes a
finding, changes a severity or status, or is treated as proof. If the provider is missing or
fails, the same workflow runs with rule-based planning and supervision and says so in the report.

## Big picture

```
 user
  │  vulnix scan all --ai [--url U --approve-live] [--request "..."]
  ▼
 CLI (cli/main.py scan_all → cli/ai.py run_workflow)
  │
  ▼
 Workflow (ai/session.py) ── state + audit ──> WorkflowStore (ai/workflow.py) ──> SQLite
  │                                             ai_workflows, ai_events
  │ 1 DISCOVERING   discover_environment()  (ai/environment.py, filesystem only)
  │                        │ Environment: components, skipped dirs, unsupported manifests
  │ 2 PLANNING             ▼
  │      ┌──────────────────────────────┐  JSON plan   ┌───────────────────────────────┐
  │      │ Brain (ai/brain.py)          │ ───────────> │ validate_plan (ai/plan.py)    │
  │      │  └ GroqProvider (provider.py)│              │  capability allowlist, scope, │
  │      │     HTTPS → api.groq.com     │              │  approval gate                │
  │      └──────────────────────────────┘              └───────────────────────────────┘
  │        no key / failure → fallback_plan()                   │ approved steps
  │ 3 WAITING_FOR_APPROVAL (live capabilities only)             ▼
  │ 4 RUNNING       for each step: CAPABILITIES[name].modules → run_modules()
  │                        │          (core/orchestrator.py, one ScanContext per component)
  │                        ▼
  │                 scanner modules: discovery, dependencies, code, secrets, infra,
  │                 server-config, fingerprint, headers, cookies, cors, tls, webserver, exposure
  │                        │ raw findings, module results
  │ 5 REVIEWING            ▼
  │      facts (ai/supervisor.py, ai/plan.py coverage_gaps) ──> Brain.review ──> sanitize_review
  │ 6 CORRECTING    validated corrections + rule-based corrections → back to RUNNING code path
  │                        │
  ▼                        ▼
 finalize_findings() once → ScanReport → ScanRepository.save() → reporting.render()
```

`vulnix analyze` runs steps 1 and 2 only and prints the plan. `vulnix ask` runs none of them: it
loads a stored scan and sends a summary of it with the question.

## The seven concerns

| Concern | Module | What it does | Model involved |
|---|---|---|---|
| AI reasoning | `vulnix.ai.brain` (`Brain.plan`, `Brain.review`, `Brain.ask`), `vulnix.ai.provider` (`GroqProvider`) | Builds prompts from structured data, sends one request per decision, validates the JSON answer | Yes, this is the only place |
| Project discovery | `vulnix.ai.environment` (`discover_environment`), using `vulnix.discovery.engine` | Walks the scan root and describes components, technologies, skipped directories, unsupported manifests | No |
| Orchestration | `vulnix.ai.session` (`Workflow`), `vulnix.ai.workflow` (`WorkflowStore`), `vulnix.ai.plan` (`validate_plan`), `vulnix.ai.capabilities` | Drives the state machine, validates every proposed step, maps capabilities to scanner modules, records the audit trail | No (it consumes model output after validation) |
| Deterministic scanning | `vulnix.core.orchestrator` (`run_modules`), `vulnix.scanners.*`, `vulnix.discovery` | Produces findings and evidence | No |
| Threat intelligence | `vulnix.intelligence` (`IntelStore`, correlation, version matching) | Correlates dependencies with advisories; used by the `dependencies` module and by `revalidate_dependency_findings` | No |
| Validation | `vulnix.ai.plan` (`validate_plan`, `coverage_gaps`), `vulnix.ai.brain` (`sanitize_review`), `vulnix.ai.supervisor` (`classify_failure`, `revalidate_dependency_findings`) | Rejects out-of-scope or unknown operations, drops references to findings that do not exist, computes coverage and failure facts, re-checks version ranges | No |
| Reporting | `vulnix.core.orchestrator` (`finalize_findings`, `ScanReport`), `vulnix.reporting`, `vulnix.cli.ai` (`show_result`) | One merged report; AI text appears only as labelled notes | No (it prints validated model text, labelled) |

## Module map (`src/vulnix/ai/`)

| File | Contents |
|---|---|
| `provider.py` | `GroqProvider`, `AIProvider` protocol, `MODELS` capability registry, `Usage`, `AIUnavailableError`, retries and fallback model |
| `capabilities.py` | `CAPABILITIES` (what may be requested), `CORRECTIONS` (corrective actions), `RELEVANT` (evidence kind → capabilities), `describe_for_model` |
| `environment.py` | `Environment`, `Component`, `SkippedDirectory`, `discover_environment` |
| `plan.py` | `ExecutionPlan`, `PlanStep`, `ValidatedPlan`, `PLAN_SCHEMA`, `parse_plan`, `validate_plan`, `fallback_plan`, `coverage_gaps` |
| `brain.py` | `SYSTEM` prompt, `Brain`, `REVIEW_SCHEMA`, `ANSWER_SCHEMA`, `summarize_environment`, `summarize_finding`, `clean`, `sanitize_review` |
| `supervisor.py` | `classify_failure`, `RETRYABLE`, `revalidate_dependency_findings` |
| `workflow.py` | `WorkflowState`, `TRANSITIONS`, `TERMINAL`, `WorkflowStore` |
| `session.py` | `Workflow` (the whole run), `StepResult`, `AIRunResult` |

The commands live in `src/vulnix/cli/ai.py` (`analyze`, `ask`, `status`, `run_workflow`); the
`--ai` branch of `scan all` is in `src/vulnix/cli/main.py`; the operating mode and key storage
(`vulnix mode`, `vulnix key`) are in `src/vulnix/cli/setup.py`; a bare `vulnix` shows the
welcome screen from `src/vulnix/cli/banner.py` and, on a terminal, starts the shell in
`src/vulnix/cli/shell.py`.

## With and without Groq

| Situation | Planning | Review | Corrections | Report |
|---|---|---|---|---|
| Key set, requests succeed | `Brain.plan`, then `validate_plan` | `Brain.review` each round, then `sanitize_review` | Model's requests plus rule-based ones, all validated | `command` is `ai-scan`; notes carry the AI assessment, labelled |
| No key (none in the environment, none stored, none entered at the first-use prompt) | `fallback_plan` | Facts are computed, no model review | Rule-based only (coverage gaps, retryable failures) | `command` is `scan (rule-based workflow)`; note "AI reasoning was not used for this run" |
| Key set, a request fails | `fallback_plan` for that stage | Skipped for that round | Rule-based only for that round | Note "AI planning was NOT performed (...)" or "AI review was NOT performed (...)" |
| `--no-ai`, or mode `classic` without `--ai` | The workflow is not used at all; `scan all` runs the classic single-pass scan | | | |

A provider failure never aborts a scan and never changes a finding. The stages fail
independently: a run can have an AI plan and a rule-based review, or the reverse.

Related documents: PROJECT_DISCOVERY.md, AI_ORCHESTRATION.md, AI_DECISION_ENGINE.md,
WORKFLOW_STATE_MACHINE.md, AI_SECURITY_BOUNDARIES.md, GROQ_CONFIGURATION.md, AI_BRAIN_TESTING.md.
