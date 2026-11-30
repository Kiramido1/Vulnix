# Testing the AI brain

```bash
uv run pytest tests/unit/test_ai_*.py tests/integration/test_ai_cli.py tests/integration/test_cli_modes.py tests/integration/test_cli_shell.py
VULNIX_LIVE=1 GROQ_API_KEY=... uv run pytest -m live tests/integration/test_ai_groq_live.py
```

**Status of the real integration.** The integration has been exercised against the real Groq API
on a free account (2026-11-30 and 2026-12-01): planning, review, questions in English and Arabic,
a prompt-injection attempt in project files, the per-minute rate limit and the daily token limit.
The findings from those runs (prompt size, reasoning effort, pacing, fallback model) are recorded
in `GROQ_CONFIGURATION.md`. Model output is not deterministic, so these runs show that the
integration works, not that every answer will be equally good. Everything below except the
"Live Groq tests" section runs against a fake provider or a mocked HTTP transport.

## Approach

| Layer | File | What stands in for Groq |
|---|---|---|
| Provider | `tests/unit/test_ai_provider.py` | `httpx.MockTransport` with scripted responses; the injected `sleep` records waits instead of sleeping. Covers request shape per model, key handling, retries, 429/5xx, fallback model, usage counters, the context-size guard. |
| Prompt sizing | `tests/unit/test_ai_budget.py` | a recording provider with a `prompt_budget`; `httpx.MockTransport` for the 413/400 error texts |
| Brain | `tests/unit/test_ai_brain.py` | `FakeProvider` |
| Discovery | `tests/unit/test_ai_environment.py` | none needed (no model involved) |
| Plan validation | `tests/unit/test_ai_plan.py` | none needed; plans are written by hand |
| Workflow | `tests/unit/test_ai_workflow.py` | `FakeProvider`, real scanner modules, real SQLite database in a temporary directory |
| CLI | `tests/integration/test_ai_cli.py` | no key, or `FakeProvider` patched in for `make_provider`; outbound sockets and DNS are blocked and any attempt fails the test |
| Mode and key storage | `tests/integration/test_cli_modes.py` | key verification is patched; no request leaves the machine |
| Shell of a bare `vulnix` | `tests/integration/test_cli_shell.py` | no key and no provider; per the file header, no network and no real AI |

**The fake provider** (`FakeProvider` in `tests/unit/ai_helpers.py`) implements the `AIProvider`
protocol (`complete_json`). For each of the three schema names (`execution_plan`, `scan_review`,
`answer`) a test supplies a value, an exception, a function of the prompt payload, or a list
consumed one item per call. It records every call (`system`, `user`, `schema`), so tests assert
both on what the workflow did with an answer and on exactly what was sent to the model. The
default plan function `good_plan` builds the plan an obedient model would return from the
components in the prompt, using a hand-written capability table rather than the one under test.

The workflow tests run the real deterministic scanners on copies of
`tests/fixtures/vulnerable_app` or on small projects written into a temporary directory, with
`no_network=True`. Assertions about what ran are taken from the audit trail (`execute` events),
not from the plan.

## The twenty scenarios

Scenario numbers are the `sNN` in the test names. Where a scenario has many tests, the most
direct ones are named and the rest are counted.

| # | Scenario | Test file(s) | Tests |
|---|---|---|---|
| 1 | Empty directory | `test_ai_environment.py`, `test_ai_workflow.py` | `test_s01_empty_directory_has_no_components_and_says_so`, `test_s01_directory_with_only_unrelated_files`, `test_s01_empty_directory`, `test_s01_empty_directory_model_inventing_steps_gets_them_rejected` |
| 2 | One project at the root | `test_ai_environment.py`, `test_ai_workflow.py` | `test_s02_single_project_at_root`, `test_s02_single_project` |
| 3 | Sibling projects | `test_ai_environment.py`, `test_ai_workflow.py` | `test_s03_sibling_projects_are_separate_components`, `test_s03_sibling_projects_are_each_scanned` |
| 4 | Nested frontend / backend / infrastructure | `test_ai_environment.py`, `test_ai_workflow.py` | `test_s04_nested_frontend_backend_and_infra`, `test_s04_project_nested_inside_another_project`, `test_s04_files_the_infrastructure_scanner_audits_make_a_component_need_it`, `test_s04_nested_fixture_project_is_fully_scanned_by_an_ai_plan` |
| 5 | Unsupported project formats | `test_ai_environment.py`, `test_ai_workflow.py` | `test_s05_unsupported_project_formats_are_reported`, `test_s05_gemfile_with_lockfile_is_supported_not_reported`, `test_s05_unsupported_formats_reach_the_final_report`, `test_s05_only_unsupported_formats_still_reports_them` |
| 6 | Missing dependency files | `test_ai_environment.py`, `test_ai_workflow.py` | `test_s06_source_without_manifest_and_manifest_without_lockfile`, `test_s06_loose_source_file_at_root`, `test_s06_missing_dependency_files_are_noted_in_the_report` |
| 7 | Excluded directories and test fixtures | `test_ai_environment.py`, `test_ai_workflow.py` | `test_s07_excluded_directories_are_not_components`, `test_s07_include_ignored_brings_gitignored_and_venv_back`, `test_s07_nested_excluded_directory_is_reported_with_its_path`, `test_s07_fixture_like_directories_get_fixture_role`, `test_s07_test_fixture_role_is_not_planned_by_fallback`, `test_s07_excluded_and_fixture_directories_are_never_executed` |
| 8 | A correct plan | `test_ai_plan.py` | `test_s08_ai_plan_round_trips_through_parse_and_validate`, `test_s08_fallback_plan_covers_every_project_component`, and three more `test_s08_fallback_plan_*` |
| 9 | Invalid operations requested by the model | `test_ai_plan.py`, `test_ai_workflow.py` | `test_s09_unknown_capability_is_rejected`, `test_s09_url_not_authorized_by_operator_is_rejected`, `test_s09_authorized_url_needs_approval_before_it_runs`, `test_s09_invalid_ai_operations_are_rejected_recorded_and_never_executed`, `test_s09_live_capability_without_approval_waits_and_is_not_executed`, `test_s09_ai_cannot_add_a_url_the_operator_did_not_give`, and thirteen more `test_s09_*` |
| 10 | A scanner fails | `test_ai_workflow.py` | `test_s10_crashing_scanner_gives_partial_result_and_keeps_other_findings`, `test_s10_model_claiming_success_cannot_hide_a_failure`, `test_s10_transient_failure_is_retried_once_by_rule`, `test_s10_permanent_transient_looking_failure_is_not_retried_forever`, `test_s10_everything_failing_is_failed_not_completed`, `test_s10_failure_facts_are_given_to_the_reviewer`, `test_s10_classify_failure_table`, `test_s10_only_transient_categories_are_retryable` |
| 11 | The plan leaves a component uncovered | `test_ai_plan.py`, `test_ai_workflow.py` | `test_s11_coverage_gaps_reports_omitted_backend`, `test_s11_plan_omitting_backend_is_corrected_without_the_ai_asking`, `test_s11_empty_ai_plan_does_not_end_as_completed_with_nothing_scanned`, `test_s11_gap_that_cannot_be_corrected_ends_partially_completed`, `test_s11_no_review_rounds_reports_the_gap_instead_of_hiding_it`, and four more `test_s11_*` |
| 12 | Corrections requested by the model | `test_ai_workflow.py` | `test_s12_ai_corrections_run_through_the_validator`, `test_s12_ai_requested_live_correction_still_needs_approval`, `test_s12_ai_that_keeps_asking_forever_still_terminates`, `test_s12_repeating_the_same_request_stops_early` |
| 13 | Revalidation of dependency findings; flagging for review | `test_ai_brain.py` | `test_s13_revalidation_reports_version_outside_the_advisory_range`, `test_s13_revalidation_does_not_flag_correct_or_unverifiable_findings`, `test_s13_workflow_tags_mismatch_without_changing_severity_or_status`, `test_s13_mismatch_is_tagged_even_when_no_review_rounds_are_allowed`, `test_s13_flag_for_review_ignores_nonexistent_ids_and_changes_nothing_else`, `test_s13_tags_follow_the_finding_when_ids_are_renumbered`, and two more `test_s13_*` |
| 14 | Groq unavailable | `test_ai_workflow.py` | `test_s14_groq_unavailable` (parametrized over plan and review failures), `test_s14_no_provider_at_all`, `test_s14_ai_dies_between_review_rounds` |
| 15 | Interrupted workflow and resume | `test_ai_workflow.py` | `test_s15_interrupted_workflow_is_resumed_without_repeating_finished_steps`, `test_s15_resume_with_nothing_to_resume_is_a_normal_run`, `test_s15_resume_does_not_pick_up_another_projects_workflow`, `test_s15_resume_is_not_requested_means_a_fresh_run`, `test_s15_resumed_plan_is_validated_again` |
| 16 | Symbolic links and paths outside the root never widen the scope | `test_ai_environment.py`, `test_ai_plan.py`, `test_ai_workflow.py` | `test_s16_symlinked_directory_is_not_a_component`, `test_s16_symlinked_root_is_resolved`, `test_s16_symlinked_directory_cannot_be_targeted`, `test_s16_component_replaced_by_symlink_after_discovery_is_rejected`, `test_s09_s16_path_outside_root_is_rejected`, `test_s16_model_cannot_read_outside_the_root` |
| 17 | Prompt injection from scanned files | `test_ai_brain.py` | `test_s17_file_contents_never_reach_the_model`, `test_s17_file_names_appear_only_inside_untrusted_data`, `test_s17_control_characters_and_long_names_are_neutralised_in_prompts`, `test_s17_model_that_obeys_the_injection_cannot_act_outside_the_allowlist`, and four `test_s17_clean_*` |
| 18 | No command execution anywhere in the AI code | `test_ai_plan.py` | `test_s18_ai_code_cannot_execute_commands` (AST scan of the AI modules), `test_s18_ast_scan_actually_detects_violations`, `test_s18_capability_registry_is_exactly_the_documented_allowlist`, `test_s18_every_capability_maps_only_to_registered_scanners`, `test_s18_relevant_table_only_names_registered_path_capabilities`, `test_s18_model_view_of_capabilities_hides_implementation` |
| 19 | Unusable model output never costs results | `test_ai_workflow.py` | `test_s19_garbage_plan_falls_back_to_rule_based_planning`, `test_s19_results_survive_a_garbage_or_failing_review`, `test_s19_step_results_are_stored_before_the_review_is_attempted` |
| 20 | An accurate merged final report | `test_ai_workflow.py` | `test_s20_accurate_merged_report`, `test_s20_nested_components_do_not_duplicate_findings`, `test_s20_ai_text_cannot_introduce_nonexistent_finding_ids`, `test_s20_report_with_no_ai_does_not_carry_ai_text` |

All test files are under `tests/unit/`. No scenario was pending when this was written. The
scenario titles are taken from the section headings and names in the test files.

## Tests outside the numbered scenarios

| Subject | Where |
|---|---|
| State machine: allowed and refused transitions, closed transition table, event order, `latest` / `interrupted` | `test_ai_workflow.py` (`test_valid_state_transitions`, `test_invalid_state_transition_raises_and_changes_nothing`, `test_transition_table_is_closed_and_terminal_states_have_no_exits`, `test_aborted_workflow_counts_as_interrupted_until_it_has_a_final_summary`, …) |
| `sanitize_review`, `summarize_finding`, `summarize_environment`, prompt structure | `test_ai_brain.py` (`test_sanitize_review_*`, `test_summarize_finding_never_includes_snippets_or_evidence_data`, `test_summarize_finding_secret_snippets_are_absent_from_every_prompt_of_a_full_run`, `test_context_cannot_overwrite_the_task_or_escape_untrusted_data`, …) |
| The API key never reaches the audit log or an exception text | `test_ai_provider.py` (`test_key_never_reaches_audit_log_or_exceptions`, `test_rejected_key_mentions_key_without_revealing_it`, `test_non_ascii_key_fails_cleanly_without_leaking`) |
| Retries, rate limits, fallback model | `test_ai_provider.py` (`test_429_with_retry_after_is_retried_then_succeeds`, `test_429_beyond_wait_cap_is_not_waited_for`, `test_fallback_model_is_tried_when_primary_fails`, …) |
| Prompt shrinking and the half-budget retry | `test_ai_budget.py` |
| Commands end to end: `analyze`, `scan all --ai`, `ask`, `status`, `--no-ai`, `--resume`, `--no-network`, exit codes, JSON output | `tests/integration/test_ai_cli.py` (`test_scan_all_ai_without_key_completes_with_rule_based_workflow`, `test_live_url_without_approval_is_not_executed_in_a_non_interactive_run`, `test_malicious_plan_from_the_model_is_shown_as_rejected`, `test_classic_and_rule_based_ai_workflow_find_the_same_issues`, …) |
| Mode and key storage: default mode, file permissions, precedence of the environment variable, first-use prompt | `tests/integration/test_cli_modes.py` |
| Shell: command dispatch, bare `scan`, questions, saving, history, exit words | `tests/integration/test_cli_shell.py` |

On 2026-11-30 the first command at the top of this page ran 498 offline test cases
(parametrized cases counted individually; 468 in the `test_ai_*` files, 15 in
`test_cli_modes.py`, 15 in `test_cli_shell.py`) and all passed; the two live tests were
skipped. The suite was still being extended that day, so expect the counts to differ.

## Live Groq tests

`tests/integration/test_ai_groq_live.py` is marked `live` and is skipped unless both
`VULNIX_LIVE=1` and `GROQ_API_KEY` are set.

```bash
VULNIX_LIVE=1 GROQ_API_KEY=... uv run pytest -m live tests/integration/test_ai_groq_live.py
```

Without the two variables the command reports "2 skipped" (verified on the build machine). The
test file's header gives the same command with `-o addopts=""` added, which only turns off the
project's quiet output option.

| Test | What it checks against the real API |
|---|---|
| `test_live_groq_plan_validates_and_covers_frontend_and_backend` | a real plan for the bundled fixture parses, has no rejected step, covers `frontend` and `backend` with `dependency_scan` and the backend with `source_scan`, and usage counters are filled |
| `test_live_groq_ask_answers_from_scan_context` | a real answer about a deterministic scan is non-empty, has a valid confidence and cites only existing finding ids |

These tests send metadata of the bundled fixture only (file names, package names, finding
summaries). They consume tokens on the account that owns the key. They do not cover a model
review, a corrective round, rate limiting or the fallback model against the real service.

## What the tests do not show

* Anything about the quality of real model output: whether plans are sensible beyond the two
  assertions above, whether assessments are accurate, whether attack chains are plausible.
* Resistance of the real models to prompt injection. Scenario 17 shows that a model which obeys
  an injected instruction cannot act outside the allowlist; it does not measure how often a
  real model would obey.
* Real rate-limit behaviour, the HTTP 413 case and the key check against the models endpoint,
  which are tested only with mocked responses.
* Concurrent workflows on the same project.
