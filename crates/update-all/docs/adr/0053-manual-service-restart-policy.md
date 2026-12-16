---
authority: canonical
owner: dev-tools/update-all
---

# ADR 0053: Manual service restart policy

status: proposed
verification: pending

## Context

The service scanner can recognize stale code or a missing bus name without knowing which supervisor owns a service's lifecycle. A direct restart of a supervised unit can conflict with a controller's readiness and teardown rules.

## Decision

Keep the service inventory and review in ADR 0051. Let the local operator configure exact service unit names in `[updaters].manual_service_restarts`. A configured unit is observed but removed from the choices in both frontends. When found, the final report records the original observation and that a manual or supervisor-owned restart is needed.

## Invariants

The default adds no exclusions. Configuration cannot match arbitrary globs or supply a replacement command. The policy cannot grant new restart authority or suppress scanner errors. A configured unit cannot be restarted by selecting all candidates, and the report cannot claim it restarted.

## Rejected alternatives

Do not hide units by filtering scanner output; that loses pending-work evidence. Do not treat failed restart requests as successful or guess where to redirect them.

## Consequences and known limitations

The operator remains responsible for identifying the correct service manager. Update All does not probe the manager's policy or automatically restart a supervisor. The setting is absent from generated defaults; when opted in, remove it before rolling back to a binary that does not recognize it.

## Verification

- `manual_service_restart_policy_accepts_only_exact_unit_names`
- `service_review_never_directly_restarts_a_configured_manual_unit`

## Runtime acceptance

Run the native signed candidate on Arch with a fixture of two disposable services detected by the native scanner after replacing their running executable paths. Mark one service manual and select all offered actions. Confirm the protected service keeps its PID, its neighbor starts a new invocation, and the durable report preserves the protected unit's pending observation. Use a no-op package provider and a narrow authorization path; do not exercise a user's live streaming unit.

## Supersession conditions

Revisit when an OS or provider exposes reliable structured restart-ownership metadata.
