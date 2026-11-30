# Groq configuration

The AI brain uses the Groq chat-completions API. Statements about Groq in this document were
checked against https://console.groq.com/docs on 2026-11-30; the service can change after that
date. Where the code relies on Groq behaviour that was not part of that check, the text says
so. The integration itself had not been run against the real API when this was written
(AI_BRAIN_TESTING.md).

## Getting a key

Create a key at https://console.groq.com/keys, then give it to Vulnix in one of three ways.

| Way | How | Where the key lives |
|---|---|---|
| Environment variable | `export GROQ_API_KEY=...` in the shell that runs Vulnix | only in that environment |
| Stored key | `vulnix key set` (hidden input), `vulnix key set --stdin` for scripts, or `vulnix key set KEY` (stays in shell history; the command warns) | `credentials.json` in the data directory, plain text, file mode `0600` |
| First-use prompt | the first AI command on a terminal without a key asks for it with hidden input, up to three times | same file |

Rules:

* The environment variable always takes precedence over the stored key.
* The data directory is `$VULNIX_HOME`, or `~/.local/share/vulnix`, or `%LOCALAPPDATA%\vulnix` on Windows by default. `data_dir` in
  `vulnix.yaml` does not move `credentials.json` or `user.json`.
* Before storing, Vulnix checks the key with `GET https://api.groq.com/openai/v1/models` (this
  endpoint was not part of the 2026-11-30 check). A key answered with HTTP 401 or 403 is not
  stored. When Groq cannot be reached, `vulnix key set` on a terminal asks whether to store it
  anyway; with `KEY` or `--stdin` it is stored and reported as "not verified".
* The prompt is skipped when standard input or standard error is not a terminal, or with
  `--quiet`. The command then continues without AI.
* `vulnix key status` says whether a key is available and from where, never the key.
  `vulnix key remove` deletes the stored key.
* The key is never written to `vulnix.yaml`, the database, reports or logs. The configuration
  holds only the *name* of the variable (`api_key_env`).

## Operating mode

`vulnix mode` shows the mode; `vulnix mode ai` and `vulnix mode classic` change it. The mode is
stored per user in `user.json` in the data directory and defaults to `classic`.

| Mode | `vulnix scan all` |
|---|---|
| `classic` | classic single-pass scan; nothing is sent to Groq unless `--ai` or `--resume` is given |
| `ai` | the AI workflow, as if `ai.enabled: true`; `--no-ai` gives the classic scan for one run |

`vulnix mode ai` needs a key (it runs the first-use prompt if none exists) and refuses to
switch without one. The mode does not affect `vulnix analyze`, `vulnix ask` or the other scan
commands (`scan code`, `scan dependencies`, …), which never use the workflow.

## The `ai:` block of `vulnix.yaml`

All fields of `AISettings` (`src/vulnix/core/config.py`):

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `false` | When `true`, `vulnix scan all` uses the AI workflow without `--ai`. Forced to `true` while the mode is `ai`. `--no-ai` overrides it. The AI commands (`analyze`, `ask`) work regardless of this setting. |
| `provider` | `groq` | Informational. Groq is the only provider implemented; the value is not read. |
| `model` | `openai/gpt-oss-120b` | Model for every request. |
| `fallback_model` | `openai/gpt-oss-20b` | Tried once when the primary model fails. Set it equal to `model` to disable. |
| `api_key_env` | `GROQ_API_KEY` | Name of the environment variable holding the key. |
| `reasoning_effort` | `auto` | `auto` uses `low` for planning (a validated mapping that needs little thinking) and `medium` for review and answers, and waits for the per-minute token window between requests when the previous response says the next one would not fit. `low`, `medium` or `high` force one level. Higher effort reserves more of the per-minute token allowance for the model's thinking, so fewer findings fit in the review prompt; on an 8,000 tokens-per-minute plan `high` for reviews returned empty answers in live tests. Sent only to models whose registry entry accepts the value. |
| `timeout` | `60.0` | Seconds, per HTTP request. |
| `max_retries` | `3` | Number of attempts per model for one request (not retries in addition to the first attempt; values below 1 mean one attempt). |
| `max_findings_in_context` | `60` | Upper bound on the finding summaries sent in one review or `ask` request. Fewer are sent when the prompt must be shrunk (below). |
| `max_review_rounds` | `2` | Maximum number of corrective rounds in a workflow. |
| `remember_project` | `true` | Reserved. Not read by the current code: workflow history is always stored locally. |

```yaml
ai:
  enabled: false
  model: openai/gpt-oss-120b
  fallback_model: openai/gpt-oss-20b
  api_key_env: GROQ_API_KEY
  reasoning_effort: auto
  timeout: 60
  max_retries: 3
  max_findings_in_context: 60
  max_review_rounds: 2
```

## Model capability registry (`MODELS` in `provider.py`)

| Model | Context assumed | Response format used | `reasoning_effort` sent |
|---|---|---|---|
| `openai/gpt-oss-120b` | 131,072 | `json_schema`, `strict: true` | `low`, `medium`, `high` |
| `openai/gpt-oss-20b` | 131,072 | `json_schema`, `strict: true` | `low`, `medium`, `high` |
| `qwen/qwen3.8-27b` | 131,072 | `json_schema`, `strict: true` | not sent |
| `llama-3.3-70b-versatile` | 131,072 | `{"type": "json_object"}` | not sent |
| `llama-3.1-8b-instant` | 131,072 | `{"type": "json_object"}` | not sent |
| any other model (`UNKNOWN_MODEL`) | 32,000 | `{"type": "json_object"}` | not sent |

The "context assumed" column is what the code uses. Of these figures only the 131,072 of
`openai/gpt-oss-120b` was part of the 2026-11-30 check.

Groq documents `response_format` of type `json_schema` with `strict: true` (constrained
decoding) for `openai/gpt-oss-120b`, `openai/gpt-oss-20b`, `qwen/qwen3.8-27b` and
`meta-models/muse-spark-open`, and JSON-object mode otherwise; `reasoning_effort`
(`low` | `medium` | `high`) for the GPT-OSS models. Production chat models listed on that date:
`openai/gpt-oss-120b` (131,072 context), `openai/gpt-oss-20b`, `llama-3.3-70b-versatile`,
`llama-3.1-8b-instant`.

A model that is not in `MODELS` is still usable. It is treated conservatively: JSON-object mode,
no `reasoning_effort`, and a 32,000-token context assumption. This currently applies to
`meta-models/muse-spark-open` too: Groq supports strict schemas for it, but it has no registry
entry, so Vulnix uses JSON-object mode with it.

In JSON-object mode the schema is appended to the system prompt as text and the model is asked
to answer with one matching JSON object. The answer is not constrained by the API in that mode,
so shape errors are more likely; they are caught by validation and lead to the fallback
described below. With either mode, all requests use `temperature: 0`.

## Requests, retries and fallback, as implemented

**Prompt budget.** Before sending, the brain shrinks the prompt to
`GroqProvider.prompt_budget()`: the smaller of 80 % of the primary model's assumed context and
the account's tokens-per-minute limit minus 2,500 tokens reserved for the answer
(`RESERVED_FOR_ANSWER`), never below 1,200. The per-minute limit is read from the
`x-ratelimit-limit-tokens` header of the previous response of the same command; until one has
arrived, 8,000 is assumed (`DEFAULT_TOKENS_PER_MINUTE`). Token counts are estimated as one token
per three characters. What is dropped to fit is described in AI_DECISION_ENGINE.md ("Prompt
size"). The code comments give the reason: a request above the per-minute token limit is
rejected with HTTP 413. That behaviour was not part of the 2026-11-30 check.

For each decision `GroqProvider.complete_json` then does the following.

1. **Key.** If no key is available, raise `AIUnavailableError` with the hint to set one. A key
   containing spaces, non-ASCII or unprintable characters is refused locally, without a request.
2. **Models.** Try `model`, then `fallback_model` (once each; duplicates removed).
3. **Size check.** If the estimated prompt exceeds 80 % of that model's assumed context, the
   model is skipped ("prompt too large").
4. **Attempts.** Up to `max_retries` attempts per model:

   | Outcome | Handling |
   |---|---|
   | Network error or timeout | wait `min(8, 0.5 · 2^attempt)` seconds plus up to 0.3 s jitter, retry; after the last attempt: "network error" |
   | HTTP 429 or 5xx | wait for `retry-after` when it is a number of seconds, otherwise the same backoff; retry. If the wait would exceed 65 s (`MAX_RATE_LIMIT_WAIT`) or attempts are exhausted: "rate limited by Groq" / "server error HTTP N" |
   | HTTP 401 or 403 | no retry: "Groq rejected the API key (HTTP N)" |
   | HTTP 413 | no retry: "request too large for this Groq plan's tokens-per-minute limit" |
   | HTTP 400 | the request is sent once more to the same model in JSON-object mode (schema as text in the prompt, no constrained decoding); `ai_request_retry_relaxed` is written to `audit.log`. The code comment gives the reason: Groq answers 400 when the model's output fails constrained JSON validation. That behaviour was not part of the 2026-11-30 check. |
   | any other non-200 status | no retry: "HTTP N from Groq (model): " followed by the code and message of the error object in the response, at most 300 characters |
   | HTTP 200 whose content is not a JSON object | no retry on this model: "returned a response that is not valid JSON" |
   | HTTP 200 with a JSON object | returned to the brain for validation |

5. **Fallback model.** Any failure of the primary model, including a rejected key, moves on to
   the fallback model. A failure of both raises `AIUnavailableError("Groq request failed: ...")`.

When the error says the request was too large, the brain renders the prompt again with half the
budget and calls the provider once more. The brain then validates the returned object
(AI_DECISION_ENGINE.md). An object of the wrong shape is also an `AIUnavailableError`; it does
not trigger another request.

**Rate limits.** Groq reports limits in the headers `x-ratelimit-limit-requests`,
`x-ratelimit-remaining-requests`, `x-ratelimit-limit-tokens`, `x-ratelimit-remaining-tokens` and
`x-ratelimit-reset-*`, and answers HTTP 429 with `retry-after` when a limit is hit. Vulnix keeps
the headers of the last response on the provider object (`GroqProvider.rate_limit`), uses the
token limit for the prompt budget and reacts to 429 as above. It does not track the remaining
quota, does not pace requests ahead of a limit and does not display the quota. A wait of up to
65 seconds can therefore occur in the middle of a run.

**Usage tracking.** Groq responses carry a `usage` block (`prompt_tokens`, `completion_tokens`,
`total_tokens`). `Usage` accumulates, per command invocation: `requests`, `prompt_tokens`,
`completion_tokens`, `failures` (failed model attempts) and `by_model`. A missing or malformed
usage block counts as zero tokens and never fails a request. A workflow stores the counters in
`ai_workflows.data.usage` and prints "N AI request(s), M prompt tokens" after the run. Each
successful request also writes an `ai_request` line with its token counts to `audit.log`; that
is the only usage record for `analyze` and `ask`. There is no spending limit and no cumulative
total across runs.

A workflow sends one plan request and one review request per review round: between 2 and
`2 + max_review_rounds` successful requests (2 to 4 by default), fewer when resuming.

## When Groq is unavailable

| Situation | `scan all --ai` | `analyze` | `ask` |
|---|---|---|---|
| No key (after the first-use prompt, if one was shown) | Warning "AI reasoning is not available: set the GROQ_API_KEY environment variable ... Continuing with the rule-based workflow."; the scan runs; report note "AI reasoning was not used for this run (no AI provider configured); the plan is rule-based."; footer "AI brain: not used" | Same warning; the rule-based plan is shown, titled "Rule-based plan (AI not used)" | Same warning plus "The scan results are still available: `vulnix report`."; exit code 3 |
| Key rejected, network down, rate limited, request too large, invalid answer | The scan runs; report notes "AI planning was NOT performed (<reason>); rule-based planning was used instead." and/or "AI review was NOT performed (...)"; an `ai_unavailable` event per failed stage | "AI planning was not performed (<reason>); showing the rule-based plan." | "The AI could not answer (<reason>). The scan results are unaffected: `vulnix report`."; exit code 3 |

In every case the findings are the ones the deterministic modules produce. Exit codes of
`scan all --ai` follow the usual rules (ARCHITECTURE.md) and are not affected by AI
availability. The warning text names only the environment variable; `vulnix key set` works as
well.

## Cost

Groq bills per input and output token, per model, and prices change. Check
https://console.groq.com/docs/models for current prices and limits before enabling AI in
automation. The token counts actually used are in the run footer and in `audit.log`.

## Commands

| Command | What it does |
|---|---|
| `vulnix` | Prints the welcome screen (version, mode, whether a key is available, command list). When both input and output are a terminal it then starts a shell for the current directory. Vulnix commands work there without the `vulnix` prefix (`analyze`, `status`, `mode ai`, `scan live URL`, …); a bare `scan` means `scan all`, which uses the AI workflow in mode `ai` or with `--ai`. Any line that is not a command is asked about the latest scan, as `vulnix ask` does. Built-ins: `help`, `save`, `cd`, `pwd`, `history`, `clear`, `exit`. After a scan, an analysis or an answer the shell offers to save the output as Markdown under `vulnix-reports/`. |
| `vulnix analyze [PATH]` | Describes the project (components, technologies, what is skipped) and shows the proposed plan after validation. Scans nothing. |
| `vulnix scan all [PATH] --ai` | Runs the workflow: discover, plan, approve, run, review, correct, report. |
| `  --url URL` | Authorizes one URL for live capabilities. They still need approval. |
| `  --approve-live` | Gives that approval in advance. Without it Vulnix asks on a terminal and refuses elsewhere. |
| `  --request "..."` | Free text describing what you want; passed to the planner as untrusted data. Ignored by the rule-based planner. |
| `  --resume` | Reuses the plan and finished steps of this project's interrupted workflow, when one exists (WORKFLOW_STATE_MACHINE.md for the limits). Implies the workflow. |
| `  --no-ai` | Runs the classic scan even in mode `ai`, with `ai.enabled: true` or with `--ai`. |
| `vulnix ask "QUESTION" [--path DIR] [--run N]` | Sends a summary of the stored scan and the question; prints the answer, the finding ids it relies on and its stated limits. Needs a stored scan and a key. |
| `vulnix status [--path DIR]` | Provider configuration, the latest workflow and its audit trail, recent scans. Sends nothing. |
| `vulnix mode [ai\|classic]` | Shows or changes the operating mode. |
| `vulnix key set [KEY] [--stdin]`, `vulnix key status`, `vulnix key remove` | Manage the stored key. |

The usual `scan all` options (`--output`, `--format`, `--fail-on`, `--exclude`, `--severity`,
`--no-network`, `--include-ignored`, `--allow-private`, …) apply to the workflow as well. Note
that `--no-network` disables live scanning and intelligence lookups but not the requests to
Groq (AI_SECURITY_BOUNDARIES.md).

## Free plan behaviour

Measured on a free Groq account (`openai/gpt-oss-120b`): 8,000 tokens per minute, 1,000 requests per day and
200,000 tokens per day. One AI workflow costs about 8,000 to 9,000 tokens, so the daily allowance covers roughly
20 full AI scans.

- **Per-minute limit.** The plan and the review do not fit in the same minute. Vulnix reads the rate-limit headers
  and waits for the window to refill (up to 65 seconds) instead of sending a request that would be rejected.
- **Daily limit.** When the daily allowance of the configured model is used up, Vulnix says so, uses
  `fallback_model` for the rest of the run without asking the exhausted model again, and names the model that
  actually answered in the run notes and the report.
- **Fallback model.** Under `reasoning_effort: auto` the fallback model runs at `low` effort; at `medium` it
  returned empty answers on this plan.
