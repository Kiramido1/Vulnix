# AI security boundaries

The AI brain adds one new trust boundary to those in SECURITY_MODEL.md: text produced by a
remote language model, computed from data that partly originates in the scanned project. This
document states what the model may and may not do, which mechanism enforces each limit, and what
leaves the machine.

AI is off unless one of these is true: the command is `vulnix scan all` with `--ai` or
`--resume`; the mode was set with `vulnix mode ai` (stored in `user.json` in the data directory;
the default is `classic`); the configuration has `ai.enabled: true`; or the command is `vulnix
analyze`, `vulnix ask` or a question typed in the shell of a bare `vulnix`. Even then a request
is sent only when a key is available: the key variable (`GROQ_API_KEY` by default) or a key
stored with `vulnix key set`. `--no-ai` overrides the mode and `ai.enabled` for `scan all`.

The first time an AI command runs on a terminal without a key, Vulnix asks for one. That prompt
states what will be sent ("file names, package names and finding summaries of the scanned
project are sent to Groq; file contents, code and secrets are not"). Leaving it empty continues
without AI. Without a terminal, or with `--quiet`, nothing is asked and the run is rule-based.

## What the AI is allowed to do

| Allowed | Mechanism that bounds it |
|---|---|
| Propose which capability runs on which discovered component | `validate_plan`: capability must be in `CAPABILITIES`, target must be a component in the `Environment` |
| Propose live checks of a URL | the URL must equal one passed with `--url`, and the step waits for approval |
| Ask for a failed step to be retried or an uncovered component to be scanned | `CORRECTIONS` allowlist, the same `validate_plan`, at most `ai.max_review_rounds` rounds, each correction attempted once |
| Ask for existing findings to be tagged for review or revalidated | `sanitize_review` keeps only ids of existing findings; the effect is a tag |
| Write an assessment, concerns, attack chains, next steps, an answer | shown as labelled notes; bounded in number and length |

## What the AI is not allowed to do

| Not allowed | Enforced by |
|---|---|
| Execute commands, call tools, read or write files | The provider sends a chat completion with a JSON response format and no tool definitions; the answer is parsed as data. There is no code path from model text to a shell, a file write or an HTTP request. |
| Run a scanner module or operation that is not registered | **Capability allowlist**: `CAPABILITIES` maps names to fixed module lists; unknown names are rejected and recorded as `rejected_operation`. |
| Scan a path outside the project, or one it invented | **Scope validation**: absolute paths, `~`, `..` and paths resolving outside the root are rejected; the target must also be a discovered component. |
| Contact a host of its choosing | URL targets must match an operator-supplied URL exactly (trailing `/` ignored); the request then goes through `SafeHttpClient` with the usual private-address and DNS-pinning rules. |
| Start live scanning on its own | **Approval gates** (below). |
| See file contents, code, evidence or secrets | **No file contents in prompts**: prompts are built only by `summarize_environment` and `summarize_finding`, which copy names, paths and classification fields. |
| Create a finding, or change severity, status, confidence, evidence or risk | No such code path; the only write derived from model output is adding a tag by fingerprint. |
| Mark a failed step as successful, hide a coverage gap, set the final state | Facts come from `supervisor.py` and `coverage_gaps`; the final state is computed from step results. |
| Cite findings that do not exist | `sanitize_review` removes unknown ids from every list and replaces unknown `SEC-nnnnn` ids in the prose with `[unknown finding id]`; `Brain.ask` filters the cited ids. The free text of an `ask` answer is not rewritten. |
| Loop indefinitely or spend without bound | **Bounded review rounds** (`ai.max_review_rounds`), `MAX_STEPS` (60) per plan, at most 20 corrections per review, `ai.max_retries` attempts per model per request, prompt size fitted to the provider's token budget. |
| Act without a trace | **Audit trail**: `ai_events` rows for every plan, review, rejection, approval and executed step; `ai_request` / `ai_request_failed` lines in `audit.log`. |

## Prompt injection

File names, directory names, package names, advisory-derived titles and failure messages can be
chosen by whoever wrote the scanned project or a dependency. They can contain text aimed at the
model. Two layers address this.

1. **Fencing.** Everything that did not originate in Vulnix is placed under the key
   `untrusted_data`, after `clean()` replaces control, zero-width and bidirectional-override
   characters and truncates strings (240 characters), dictionaries (60 keys) and lists (120
   items). The `SYSTEM` prompt tells the
   model that this key is data and must never be followed. This reduces the chance of a
   successful injection; it does not prevent one.
2. **Output validation.** The defence that does not depend on the model's behaviour: every
   answer is parsed against a schema and then checked by `validate_plan`, `sanitize_review` or
   the id filter in `Brain.ask`. A model that fully obeys an injected instruction can still only
   emit capability names, component paths, operator-approved URLs, correction actions and ids
   of existing findings. Anything else is rejected and recorded.

The operator's own `--request` text and `ask` question are also placed under `untrusted_data`.

## Approval gates

| Operation | Gate | How it is given |
|---|---|---|
| Path capabilities (`project_discovery`, `dependency_scan`, `source_scan`, `secret_scan`, `infrastructure_scan`, `server_config_scan`) | none; they are read-only and stay inside the directory the operator chose to scan | running the command |
| Live capabilities (`live_web_scan`, `header_scan`, `tls_scan`, `cookie_scan`, `cors_scan`) | approval `live`, and the URL must have been passed with `--url` | `--approve-live`, or answering yes to the prompt "Run them? Only approve targets you are authorized to test" (default no) |
| Live capabilities when standard input is not a terminal | refused automatically | only `--approve-live` works in CI or pipes |
| Live capabilities with `--no-network` | the URL is not passed to the workflow, so any live step is rejected | not available |
| Private, loopback or link-local targets | `SafeHttpClient` scope rules | `--allow-private`, as for any live scan |

Unapproved live steps are listed in the report as skipped modules with the reason "operator
approval for live scanning was not given", and the workflow ends `PARTIALLY_COMPLETED`. A live
step requested as a correction without approval is dropped.

## Privacy: what is sent to Groq

Requests go to `https://api.groq.com/openai/v1/chat/completions` over HTTPS with the key in the
`Authorization` header. Ambient proxy variables are ignored (`trust_env=False`). Storing a key
(`vulnix key set`, the first-use prompt) sends one more request, `GET
https://api.groq.com/openai/v1/models`, carrying only the key, to check that it is accepted.

**Sent** (only when AI is used and the key is set):

| Data | In which request |
|---|---|
| Name of the scan root directory (last path segment); whether it is a Git repository; file count | plan, review, ask |
| Component paths, kind, role, language / framework / ecosystem / package-manager names, source-file counts | plan, review, ask |
| Manifest, lockfile, infrastructure and server-configuration file names (relative paths) | plan, review, ask |
| Names of skipped directories and unsupported manifests, discovery notes | plan, review, ask |
| Previous scans of this root: run number, command, number of findings | plan, review |
| The operator's `--request` text; the authorized URLs | plan |
| The plan, executed and failed steps with failure reasons and categories, coverage gaps, rejected operations, revalidation counts and mismatches (finding id, fingerprint, package and version) | review |
| Finding summaries from `summarize_finding`: id, rule, title, severity, confidence, status, category, location (file path and line, or the target URL), class and vulnerability type, package and version, CVE ids, affected range, fixed versions, known-exploited flag, public-exploit flag, CVSS score, risk score, dev-dependency flag. At most `ai.max_findings_in_context` findings, highest risk first; fewer when the prompt has to be shrunk to the token budget. | review, ask |
| Finding counts by severity | review |
| For `ask` only, additionally per selected finding: the first 300 characters of the description, 200 of the remediation, up to three risk-rationale lines and 200 characters of the business impact. Also the question, the scan's command, status and summary counts, module names with status and failure reason, up to 25 report notes, and the latest workflow's state and summary. | ask |

**Never sent:** file contents; code snippets; evidence data and evidence descriptions (HTTP
exchanges, matched lines, redacted or not); secret values; environment variables; the API keys
for NVD or GitHub; the contents of `vulnix.yaml`. The absolute path of the project is not part
of any summary, with one caveat: failure reasons of modules are passed on as reported (cut to
240 characters), and an error message can contain a path.

Consequences to be clear about:

* **File names and package names of the project do leave the machine** when AI is used, together
  with the titles and locations of its findings. For a confidential project, that metadata may
  itself be sensitive (a finding title such as "hard-coded AWS key in `deploy/prod.env`"
  discloses that fact, though never the key).
* Titles, descriptions, failure reasons and notes are text written by scanner code. They are
  built to exclude secret values (SECURITY_MODEL.md, "Secrets"), but they can quote identifiers
  from the project such as service names, header names or package names.
* `--no-network` does not stop requests to Groq. It disables live scanning and intelligence
  lookups; if a key is set and AI is requested, the plan and review requests are still sent.
  Use `--no-ai`, or unset the key, for a run that sends nothing.
* **In the shell, any line that is not a command is sent as a question.** The shell started by
  a bare `vulnix` treats every line whose first word is not a known command as a question about
  the latest scan. When a key is available and a scan is stored, a mistyped command therefore
  sends the scan summary to Groq, in mode `classic` as well. Typed lines, questions included,
  are kept in `shell_history` in the data directory (mode `0600`).
* What Groq does with request data is governed by Groq's terms, not by Vulnix.

**Redaction.** Evidence is redacted when a finding is created and is not sent in any case. Log
and audit lines pass through the redacting log filter. Prompts and raw model responses are not
logged or stored; the audit trail keeps the plan steps as proposed, the review's verdict,
corrections and the first 600 characters of its assessment.

**The API key.** The key is never written to `vulnix.yaml`, the database, a report or a log
line, and no command prints it. It is taken from the environment variable when that is set.
Otherwise it comes from `credentials.json` in the data directory (`$VULNIX_HOME` or
`~/.local/share/vulnix`, or `%LOCALAPPDATA%\vulnix` on Windows), where `vulnix key set` or the first-use prompt stored it. That file
holds the key in plain text; protection is by file permissions only (file `0600`, directory
`0700` when Vulnix owns it). `vulnix key remove` deletes it. A key passed as an argument
(`vulnix key set KEY`) ends up in the shell history; the command says so. Once loaded, the key
is placed in the process environment of that Vulnix invocation.

## Residual risks

* **The model can be wrong.** A plan can omit something, an assessment can misjudge priority, an
  attack chain can be implausible, an answer can misread a finding. Coverage gaps are corrected
  by rule, and all AI text is labelled as a reasoning aid, but nothing verifies the prose.
* **A model that obeys an injected instruction** can waste a correction round, plan fewer or
  more of the allowed capabilities, flag the wrong findings for review, or write a misleading
  assessment. It cannot execute anything outside the allowlist, reach a path or host outside the
  authorized scope, or alter a finding. A misleading assessment is still a risk to a reader who
  trusts it over the findings.
* **AI assessments are not evidence.** The tags `needs-review`, `revalidated:range-confirmed`
  and `revalidated:range-mismatch` and every AI note are aids for a human reviewer.
  `revalidated:range-confirmed` in particular only means no mismatch was found
  (AI_DECISION_ENGINE.md).
* **Metadata disclosure** to the provider, as described above.
* **Stored key.** Anyone who can read the data directory as the same user can read the key.
* **Persistent AI mode.** After `vulnix mode ai`, every `vulnix scan all` on this machine sends
  metadata of the scanned project to Groq until the mode is changed back or `--no-ai` is given.
  `vulnix mode`, `vulnix doctor` and the welcome screen show the current mode.
* **Test fixtures.** A model plan may include a component with role `test_fixture`; validation
  allows it because it is inside the root. The effect is extra findings from fixture files.
* **Coverage differences from the classic scan** (AI_ORCHESTRATION.md): files outside any
  component are not scanned by the workflow. `COMPLETED` means every component was covered, not
  every file.
* **The live Groq integration had not been exercised when this was written** (no API key on the
  build machine). The boundaries above are properties of the validating code and hold for any
  provider output; the behaviour of the real models under these prompts is untested. See
  AI_BRAIN_TESTING.md.
