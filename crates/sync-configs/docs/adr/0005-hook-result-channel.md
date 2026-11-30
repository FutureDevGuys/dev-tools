# ADR 0005: Hook result channel for reporting unchanged state

status: accepted
verification: source and native fixtures pass; native acceptance on other platforms pending

## Context

Every successful `pre_script` or `post_script` hook was reported as `performed`. Hooks are frequently reconcilers that check state and change nothing, so a fully converged second run still reported them as work and the summary never showed an all-up-to-date run.

## Decision

An executed user-privilege hook on Unix receives `SYNC_CONFIGS_HOOK_RESULT`, the path of an empty file created exclusively (`O_EXCL|O_NOFOLLOW`, mode 0600) in a fresh per-invocation 0700 directory. After a successful exit the file is opened with `O_NOFOLLOW`, required to be a regular file owned by the effective user, and read up to 64 bytes. Exactly `unchanged` (optionally one trailing newline) reports the entry hook as up to date. `changed` or an empty or missing file keeps `performed`. Any other content, a non-regular file, a link, or an unreadable file is a hook protocol error. It is reported with the hook's own `on_fail` failure state, so `continue` is informational and `skip` and `abort` act as for a failed hook; it is never harsher than the hook failing. A failed hook ignores the file, so no value can turn a failure into success. An `unchanged` hook that printed output is reported as information rather than up to date, so up-to-date folding never hides its output. If the channel cannot be created, the hook runs without the variable, an information record says so, and it reports `performed`; documented hook code guards the write with `if [ -n "${SYNC_CONFIGS_HOOK_RESULT-}" ]`. Dry-run and validation do not execute hooks and are unchanged. Hook stdout and stderr handling is unchanged.

This is an additive extension to hook API 1, whose contract already tells consumers to tolerate additional fields, so the version stays `1`. The ambient value is stripped like every other contract key.

Privileged hooks do not receive the variable and keep reporting `performed`. `sudo` closes inherited descriptors, so a descriptor channel is not available, and a path written by root in a directory chosen by the invoking user is a symbolic-link redirection primitive. Giving root a root-owned channel would need a second privileged helper that this change does not justify. A privileged hook can be split so the no-op check runs as an unprivileged hook. Non-Unix platforms never offer the variable.

## Verification

`hook_contracts` covers exact token interpretation, tampering by link, directory and oversize content, failure precedence, file and directory modes, freshness and removal, the absence of the variable for privileged and planned hooks. `native_integration_contracts` runs the real binary, including run-log counts, a FIFO in place of the file, and a missing temporary directory: a second run with an `unchanged` hook reports `0 updated` and only up-to-date entries for both phases, the result matrix produces the documented counts and exit code, and dry-run and ambient spoofing are inert.
