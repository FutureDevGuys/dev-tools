---
authority: canonical
owner: dev-tools/update-all
---

# ADR 0051: Service restart review

status: proposed
verification: pending

## Context

Handing an interactive service picker the terminal interrupts dashboard navigation. A queued quit can also leave the user waiting in the completed run view.

## Decision

Keep the Arch task identifier stable. Run checkservices in reporting mode, validate both sections and send a single review request to the dashboard. In plain mode use the shared terminal lease. Run systemctl try-restart once per selected unit. A cancel-and-quit request exits the dashboard after the run settles.

## Invariants

No service starts by default. A missing response, empty selection or disconnected frontend authorizes nothing. The task only accepts selections from the inventory. Cancellation prevents subsequent restart attempts. Authentication still uses the native terminal.

## Rejected alternatives

Scraping an interactive command would couple input handling to translated menu text. Restarting everything automatically would take away the operator's choice.

## Consequences and known limitations

The scanner must emit two complete count sections with quoted service names. Unsupported records fail the scan. A unit can stop between detection and selection, so a successful request does not prove that a process restarted.

## Verification

- `accepts_complete_scan_and_identifies_display_managers`
- `service_review_stays_in_dashboard_and_a_single_quit_settles`

## Runtime acceptance

On Arch, compare the read-only scan with the panel. Skip all, then select one disposable active service and verify its process changes while other services stay untouched. Quit during a slow scan and confirm the terminal returns once with the cancellation artifact written.

## Supersession conditions

Revisit if the scanner gains a structured protocol or service management moves to a different provider.
