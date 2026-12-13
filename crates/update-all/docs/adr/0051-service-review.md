---
authority: canonical
owner: dev-tools/update-all
---

# ADR 0051: Service restart review

status: accepted
verification: verified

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

On Arch, the installed signed 0.1.24 executable showed the service review after the real scanner found one disposable systemd service. Skipping kept its PID. Selecting it changed the PID, left the control service running with the same PID and cleared the scan. This used a no-op package provider and a test adapter restricted to the approved scanner and disposable unit. With a delayed scanner and persistent review enabled, one quit key terminated the child, recorded exactly one cancellation request, wrote a canceled run and exited with code 3.

## Supersession conditions

Revisit if the scanner gains a structured protocol or service management moves to a different provider.
