---
authority: canonical
owner: dev-tools/update-all
---

# ADR 0052: Observational local task preview

status: proposed
verification: pending

## Context

Ordinary update invocations may execute detection probes before any work starts, including custom fallback probes. Launching ordinary selection just to show a preview is neither side-effect-free nor a reliable bound on the launch-to-result time. A quick preview alone does not satisfy the goal of a fast, fully settled ordinary no-work invocation.

## Decision

Add an explicit local preview of selection using the same admitted configuration, selectors, category rules and dependency graph as ordinary execution, but make it impossible for that entry point to launch a detection probe. Existing executable candidates needing a probe remain conditional instead of being presumed healthy or silently omitted. Report local detection separately from provider freshness, which is unknown until provider-owned evidence is supported. A partial preview is not a task run, does not replace refresh or apply, and cannot authorize either.

## Invariants

- Preview has no journal, UI preference writes, task-run lock admission, subprocess, elevation or provider network actions.
- Preview returns partial coverage and never represents a task or host as current, updated or verified.
- Ordering and health edges remain distinct; conditional selection may differ on fresh ordinary admission.
- Ordinary startup, provider verification, task execution, journal finalization and restart semantics remain unchanged.

## Rejected alternatives

Launching the ordinary setup and discarding results, and labeling a locally present executable or a prior successful run as proof of currentness.

## Consequences and known limitations

The preview does not establish cache freshness, active-run ownership, or applicability of a probe-dependent command. Selection observations are time-of-check local facts, not reusable authority. The timing fields are diagnostic subtotals, not whole-command acceptance.

## Verification

- `local_plan_preserves_selection_without_launching_probes_or_admitting_a_run`
- `local_plan_will_not_combine_with_restart_or_fall_back_from_missing_config`
- `local_plan_does_not_report_success_if_output_fails`

## Runtime acceptance

Use an isolated installed-candidate fixture with present, absent, deferred and excluded selections. Confirm the probe is not launched, no journal or preferences are created, and ordinary execution retains all protection and outcome evidence. Measure externally from process launch through settled report persistence and process exit; measure dashboard exit separately with an immediate scripted dismissal once terminal outcomes are shown. Compare equivalent tasks and effects across repeat, cold, stale, busy and upstream-change cases. Never count a partial preview as an ordinary no-work success.

## Supersession conditions

Supersede this decision when a full evidence-backed local run replaces a partial preview or when a preview can first authorize an apply.
