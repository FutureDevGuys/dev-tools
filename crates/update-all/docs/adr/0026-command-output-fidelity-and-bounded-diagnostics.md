---
authority: canonical
owner: dev-tools/update-all
---

# ADR 0026: Command output fidelity and bounded diagnostics

status: proposed
verification: pending

## Context

Appending diagnostic stderr to machine-readable stdout can invalidate a successful inventory query. Dashboard severity previously depended on the stream, multiline messages lost their line boundaries, and warning samples could crowd a later error out of the summary. The diagnostic collector searched an unbounded list even though only five samples were rendered. Quiet npm configuration could suppress the lifecycle warning that triggered executable health verification.

## Decision

Machine-readable capture returns stdout alone while failed commands preserve both streams as evidence. Streaming logs retain stream identity and classify explicit diagnostic syntax independently of the stream. Multiline messages become individual logical records. Diagnostic collection keeps fixed sample budgets per severity, renders errors first, and reports omitted occurrences with a complete-task-log reference. Diagnostic severity remains independent of package transaction status. ADR 0003's bounded JSON and full-log authority remain in force.

A runner deadline remains a timeout with unknown underlying cause. It retains
observed partial output and settles its owned input/capture workers before
returning. It cannot authorize automatic replay or be classified as a network
failure from the deadline alone. Native managers own their normal retries;
additional non-timeout retries require the configured task policy. Failed tasks
retain known before-state and observed outcomes, with unavailable after-state
explicitly unconfirmed. Deferred results distinguish installed and available
versions; availability is not an installed transition. Compact failure details
prefer causal stderr while complete output remains in the task log. Explicit
error syntax retains precedence. When it is absent, the compact failure summary
uses the final non-progress record instead of an earlier startup/progress line.
That record is terminal context, not proof of the underlying cause; it does not
reclassify a successful command, change diagnostic severity, or authorize replay.
Generic custom-task lock diagnostics require explicit lock-contention or busy-file
evidence, not a substring in ordinary progress such as locked dependency fetching.
Unclassified command failures keep their original failure context; explicit
contention in an unknown task remains diagnostic-only and never authorizes replay.

Recorded timeout diagnostics name the executed program and its configured deadline for every provider. Primary commands and pre-commands also name the selected task policy. A pre-command failure identifies the phase and prevents the primary command from running. Provider output alone cannot establish a runner deadline.

The command deadline uses one monotonic start through the direct-child wait and
owned capture/input settlement. A direct child exiting does not grant an
unbounded drain interval to descendants retaining its pipes. If that interval
exhausts the original deadline, the execution owner terminates its owned group,
settles its I/O workers, and reports a typed timeout with the observed output.
Scheduler resources remain held until settlement. Output that settles within the
deadline keeps the direct child's status. Cancellation retains ADR 0027's
already-observed-exit precedence; it does not become a timeout solely because
cleanup takes time. This does not add termination authority over escaped
descendants or bound kernel-blocked filesystem operations.

Before reporting a planned npm root as updated, verify its installed version, manifest and declared executable health even when npm printed no lifecycle warning. Share version and root observations across the planned batch. An isolated recovery invocation requests warning output without changing persistent npm configuration; lifecycle authorization continues to follow ADR 0002.

Each closure member's complete registry manifest must be observed successfully and decoded as one unambiguous manifest before authorizing its scripts. The manifest name and version must exactly match the requested closure member. JSON objects and npm 12's singleton-array response are accepted; empty and multiple-result arrays are rejected. Unavailable or malformed registry metadata, invalid dependency shapes and non-registry sources stop recovery before the script-authorized retry. Existing observational parsing does not grant that authority.

## Invariants

- Successful stderr cannot become an npm path or completion-provider JSON document; failure context retains both streams.
- Every logical message line reaches the dashboard and journal with its task identity.
- Collector state stays bounded independently of distinct input count; fixed sample budgets make processing linear in input bytes.
- Late errors remain eligible, omitted occurrences are explicit, and diagnostic messages remain visible at default report verbosity.
- Warning and error colors agree across raw logs and diagnostic reports without marking a package transaction failed solely because it emitted a diagnostic.
- Diagnostic samples do not inflate package item counts; a concise failed-command summary prefers explicit error evidence over preceding progress or warnings.
- Dashboard eviction counts remain visible at the tail; full persisted logs remain accessible.
- Progress coalescing preserves warnings, errors and ordinary package messages.
- A broken declared executable cannot be reported as updated solely because npm returned success.

## Rejected alternatives

Increasing line and sample limits postpones omission while increasing memory. Product-specific exceptions make generic collection and health checks brittle. Unconditionally authorizing npm scripts discards the existing isolated registry-closure authority.

## Consequences and known limitations

Each task and the combined dashboard pane still retain separate bounded windows. Explicit diagnostic syntax does not establish the severity of arbitrary prose. Executable probes add bounded work for planned npm updates; other native platforms remain unqualified. The scaling benchmark measures the collector, not end-to-end updater performance.

Crossterm remains a required dependency for terminal colors and width discovery in plain reports. The optional `tui` feature controls Ratatui dashboard rendering; disabling it must leave the plain reporting build functional.

Ordinary command tasks preserve the execution owner's typed cancellation error through the primary command, pre-command and command retry boundaries so the scheduler records cancellation rather than a command failure. Diagnostic text, a nonzero process exit or a later cancellation request alone does not reclassify a completed task outcome. [ADR 0027](0027-execution-owned-cancellation-outcomes.md) defines cancellation ownership and preservation of already-observed outcomes. Optional report/recovery policies remain separate.

The foreground log viewer uses `less +G -K -R -S`. Active and completed logs open at the end in normal browsing mode, where `q` returns to the dashboard. `F` explicitly enters follow mode; Ctrl-C returns from that mode or ordinary browsing. The `tail -f` fallback still requires Ctrl-C, not `q`. Less's documented interrupt exit status 2 means the user dismissed that viewer with Ctrl-C, so it resumes the dashboard without a failure advisory. This numeric status convention applies only to Less. On Unix, the native tail fallback terminates on SIGINT when dismissed with Ctrl-C; that signal is accepted only for tail. Launch errors, other nonzero statuses and other signal termination remain failures. On Linux, the shared inherited-command owner gives the viewer its own foreground process group and restores dashboard ownership after it exits. Terminal Ctrl-C therefore reaches the viewer, not the updater. A process-directed SIGINT to the updater remains genuine cancellation: the existing signal handler requests cancellation and the inherited-command owner settles the viewer before returning. Non-Linux platforms retain the previous launch and signal-suppression behavior; this change does not qualify their interrupt isolation.

## Verification

- `deadline_names_the_provider_and_policy_and_stops_further_work`

- `unknown_task_recovery_requires_lock_contention_evidence`
- `custom_task_lock_diagnostics_never_add_implicit_replay`

- `output_diagnostic_levels_agree_across_streams_and_reports`
- `command_diagnostics_preserve_late_errors_and_explain_omissions`
- `diagnostic_footer_preserves_messages_and_severity_at_default_verbosity`
- `multiline_task_logs_retain_every_logical_line_in_dashboard_and_journal`
- `successful_capture_keeps_unterminated_stdout_separate_from_stderr`
- `stdout_capture_failure_keeps_both_streams_in_error_context`
- `capture_timeout_preserves_partial_output_and_settles_owned_io`
- `capture_deadline_includes_descendant_pipe_drain_after_leader_exit`
- `capture_deadline_allows_descendant_output_that_settles_in_time`
- `command_deadline_settles_descendant_output_and_releases_scheduler_lock`
- `cargo_catalog_report_preserves_updates_with_available_prereleases`
- `go_catalog_report_preserves_mixed_versions_and_partial_failure`
- `failed_command_report_retains_pipx_before_inventory_without_claiming_refresh`
- `command_failure_summary_keeps_causal_stderr_and_explicit_error_precedence`
- `command_failure_summary_uses_terminal_context_without_explicit_errors`
- `controlled_catalog_failure_summary_keeps_terminal_context`
- `structured_command_result_marks_a_successful_process_as_deferred`
- `command_policy_does_not_retry_transient_network_failure_without_policy_retry`
- `command_policy_timeout_never_retries_even_with_transient_partial_output`
- `command_task_failure_preserves_causal_evidence_and_before_inventory`
- `npm_failed_discovery_retains_partial_output_without_authorizing_updates`
- `npm_global_path_ignores_stderr_diagnostics`
- `npm_silent_install_does_not_report_a_broken_executable_as_updated`
- `does_not_coalesce_diagnostics_or_package_messages_containing_byte_counts`
- `dashboard_shows_evicted_log_counts_while_following_the_tail`
- `raw_diagnostic_badges_follow_severity_independently_of_stream`
- `raw_diagnostic_badges_render_in_focused_and_global_logs`
- `raw_diagnostic_badges_leave_neutral_and_report_display_kinds_unchanged`
- `raw_diagnostic_badges_preserve_prompt_precedence`
- `raw_diagnostic_badges_preserve_search_highlighting`
- `raw_diagnostic_badge_width_matches_wrapped_rendering`
- `diagnostic_report_warning_cells_use_warning_colors`
- `diagnostic_marker_colors_do_not_highlight_identifier_substrings`
- `task_failure_summary_prefers_a_late_error_over_earlier_warnings`
- `diagnostic_samples_are_not_counted_as_package_transaction_items`
- `controlled_catalog_keeps_late_errors_in_full_logs_and_bounded_summary`
- `later_command_errors_upgrade_the_existing_diagnostic_advisory`
- `detailed_task_changes_keep_diagnostic_row_severity`
- `npm_silent_install_recovers_the_observed_registry_script_closure`
- `npm_silent_install_never_authorizes_scripts_without_verified_registry_metadata`
- `pipx_inventory_reads_json_independently_of_stderr_diagnostics`

- `streaming_pipe_preserves_blank_records_and_line_boundaries`
- `streaming_pipe_partial_prompt_terminators_do_not_create_blank_records`
- `pty_reader_preserves_blank_records_and_split_crlf`
- `streaming_readers_do_not_emit_after_capture_guard`
- `stream_callback_keeps_subprocess_blanks_in_raw_log_only`
- `diagnostic_rollup_preserves_complete_notes_at_every_verbosity`
- `diagnostic_rollup_colors_do_not_change_transaction_status`
- `log_pager_accepts_only_less_interrupt_status`
- `log_pager_accepts_only_tail_sigint`
- `log_pager_less_args_browse_at_end_and_exit_on_interrupt`
- `real_less_q_returns_from_completed_task_and_run_logs`
- `real_less_q_returns_while_task_keeps_running`
- `real_less_explicit_follow_ctrl_c_returns_without_canceling_task`
- `real_less_owns_foreground_until_dashboard_resumes`
- `direct_sigint_cancels_updater_and_reaps_foreground_pager`
- `real_tail_ctrl_c_returns_without_canceling_task_or_warning`
- `direct_sigint_cancels_updater_and_reaps_tail_fallback`
- `command_task_preserves_typed_cancellation_from_primary_and_pre_command`
- `command_task_does_not_infer_cancellation_from_failure_text`
- `command_task_preserves_typed_cancellation_from_transient_retry`

## Runtime acceptance

Run a controlled catalog fixture with stdout and stderr diagnostics, more unique warnings than the sample budget, a late error and multiline result text. Verify complete disk logs, journal line boundaries, diagnostic severity and the omitted-sample notice. Check dashboard tail eviction counts. Repeat the npm lane against a disposable user-owned installation with a manifest-current but broken launcher and verify bounded recovery without persisted lifecycle trust. Native Windows and WSL acceptance and installed-release activation remain separate gates.

In a real terminal, open active and completed task/run logs with the actual Less executable, dismiss with `q`, reopen, and verify dashboard recovery without a viewer-failure advisory or cancelled tasks. Enter follow mode with `F`, observe newly appended output, and dismiss with Ctrl-C without cancelling the task. On Linux, verify that Less owns a foreground process group distinct from the updater and that dashboard foreground ownership returns on dismissal. Send SIGINT directly to the updater while the viewer is open and verify genuine cancellation, viewer cleanup and restored dashboard ownership. Repeat the Ctrl-C and direct-SIGINT checks with a PATH exposing the actual tail executable but no Less. Verify restored terminal modes after closing the dashboard. Separately verify that a genuine viewer error still emits the failure advisory and that the dashboard's cancel-all control still cancels its tasks after returning. A source-binary check is not signed-release acceptance. Independently cancel active ordinary commands without opening a pager and verify canceled task state/counts in the dashboard, event journal and task/run JSON. Repeat with a pre-command and a transient retry; completed successes and genuine earlier failures in the same run must keep their original outcomes.

## Supersession conditions

Supersede this record if structured provider diagnostics replace text classification, log persistence changes authority, or a versioned npm protocol replaces manifest and executable health verification.
