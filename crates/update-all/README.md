# update-all

`update-all` runs detected system and developer-tool updates through a catalog-driven engine with compact dashboard and plain-output frontends.

Public built-ins cover broadly applicable package and language managers. Additional organizations and users can add namespaced TOML catalogs under the platform configuration directory without rebuilding the binary.

The command updates itself only from authenticated stable-release manifests. Runtime release checks use native HTTPS and do not require Git, GitHub CLI, curl, wget, Python, authentication, or a source checkout.

See the repository [README](../../README.md) and [update-all documentation](../../docs/update-all.md) for installation, catalog authoring, result semantics, and the release trust model.

Configuration reads honor `--config` before nonempty `UPDATE_ALL_CONFIG`.
An absent or invalid explicitly selected file fails before tasks start; it never
falls back to an unrelated configuration. Unset or exactly empty environment
selection preserves ordinary discovery. Explicit inputs must be regular files
(including symlinks to regular files); relative and literal whitespace paths
remain supported. This does not change configuration-file creation commands.

Command timeouts report the configured duration and task policy. Pipx's default is 600 seconds to allow time for work such as rebuilding an interrupted environment. Set `[tasks.pipx_upgrade].timeout_secs` for a different budget, or use `UPDATE_ALL_PIPX_UPGRADE_TIMEOUT_SECS` as a fallback when the configuration does not specify that task policy. A runner timeout stops the current attempt and requires an explicit rerun.

## Blocked or deferred updates

Task runs return 0 for clean completion or intentional exclusions, 1 for an
operational task or journal failure, 2 when selected work remains explicitly
blocked or deferred, and 3 for global cancellation. Cancellation takes precedence,
then operational failure. These task-run codes are separate from the common
managed-update command API.

A task may retain its rich `completed` status while individual packages are
blocked; that is no longer a clean run. Ordinary nonblocking warnings alone still
allow exit 0. `--fail-fast` stops later admission on failures or blocked/deferred
work, but lets already running tasks settle. An intentional privilege exclusion
alone stays a clean skip; a selected health dependent without its capability does
not. NPM reports an unknown after-version when installation was not observed,
keeping a requested target in notes rather than presenting it as installed.

Pacman/yay version-constraint failures remain failed transactions. Recovery reports
which dependent requires which constraint when the provider output identifies it,
and does not retry a mixed AUR source failure, clear its cache, remove the dependent,
ignore packages, downgrade, or bypass dependency checks to force progress. Resolve
compatible provider and dependent versions through the package manager, then rerun
the full upgrade. A rebuild alone does not establish compatibility when the package
recipe still requires an older version; a combined-upgrade flag is not an atomic
compatibility repair.

## Automate an explicit completion sync

The task-run exit codes above do not describe the result of
`update-all completions sync`. That command can exit 0 even when requested
completion work failed or was deferred. Its `completion_outcome=` progress
line is not proof that all the requested work finished.

When calling sync directly from a script, check both the process exit code and
the final `UPDATE_ALL_RESULT` JSON record. Exit 0 with `updated` or `no_op`
reports completed work; `no_op` means no changes were reported, not that every
available completion is up to date. A `failed` or `deferred` result is not
success. A nonzero exit or missing result record is not success either.
A custom Update All task that calls sync can set `result_protocol = 1` in
its task definition to require and interpret the record.

## Restart after updates

Run `update-all --restart-after` (alias `--reboot`) to request a non-forced restart after all selected tasks settle and their run logs are durably finalized. Save your work first. Failed, deferred, skipped, and warning-bearing task results still permit restart. The completed dashboard shows a countdown and closes after three minutes without input. Keyboard, paste, and mouse input in that dashboard reset the countdown; resize events and new log output do not. Use `q` to close early and proceed with restart, or `Ctrl+C` to cancel restart. Set `[ui].restart_idle_secs` to a positive number of seconds, or override it for one run with `--restart-idle-secs SECONDS`. The timer starts after task completion and applies only to dashboard runs selected with `--restart-after`; plain output does not wait for input. The task-run exit code and saved results still report update failures or deferrals after an accepted restart request. Explicit cancellation, an empty task selection, startup failure, or evidence-write failure prevents restart. Help/version and maintenance subcommands never restart the host. Restart is off by default and has no persistent activation setting.

Linux requires a native systemd host with inhibitor checking (systemd 248+); WSL,
containers and other init systems are unsupported. Windows requests an immediate
non-forced restart. macOS requests the native restart confirmation dialog, which you
must confirm. Existing OS policy and application vetoes still apply. The command
does not acquire privileges, force applications closed or retry a failed request.
`restart.json` beside the run logs records the request outcome; acceptance is not
proof that the computer restarted. If denied or uncertain, check the OS and restart
manually. Native macOS/Windows acceptance is pending, not established by Linux tests.

Developers can run harmless executable lifecycle tests with
`cargo test -p update-all --features restart-test-backend --test restart_after`.
This test feature disables native restart entirely; do not distribute such builds.

## If storage fills during a run

Required log or artifact write failures stop new task admissions and make the run
fail. Already-running commands remain owned and are settled through the existing
execution lifecycle; the dashboard is restored before the final diagnostic is
printed. Available evidence preserves observed outcomes, but completely full or
failed storage may prevent final records from being written at all.

JSON artifact replacements are staged before publication, preserving the last
complete snapshot if a later write fails. That snapshot can record completed
tasks and exit zero while metadata remains `finalizing`; it does not establish
successful invocation finalization or authorize replay. This replacement
guarantee is not power-loss durability.

A failed or missing record is not proof that a package update did nothing.
Package managers may have partially changed their installations before failure
or cancellation. Free space, inspect the affected manager's state, and follow its
recovery procedure before retrying; do not infer success from a downloaded version
or automatically rerun every updater. This behavior applies with or without the
restart flag, and incomplete evidence always prevents an automatic restart.

### Inspect damaged run evidence

Use `update-all runs inspect [QUERY] --json` to inspect local run metadata and
final artifacts without repairs, package commands, network access, or replay.
With no query, it lists observed runs. An exact directory basename takes
precedence over recorded UUID or display-name matches in other directories.
If no exact directory exists, the query matches either recorded field.

To avoid a directory-name collision, select only the recorded field:

```sh
update-all runs inspect 3a5cd2cc-be48-4006-b630-6cce99a110b2 --by uuid --json
update-all runs inspect "weekly refresh" --by display-name --json
```

These case-sensitive matches use valid metadata, and return every matching
record when the field is repeated. To inspect one observed directory directly,
use its `directory_name` basename without `--by`, not its absolute `path`.

The `update-all-run-inspection-v1` result distinguishes missing, malformed,
unreadable, unsafe, oversized and unsupported evidence. Unknown facts are null.
`evidence_status: available` means the two artifacts are readable and supported,
not that the run completed or packages are healthy; journal consistency is not
checked. Human inspection shows the recorded metadata status, escapes directory
names and uses `?` for unknown counts. JSON `path` is display text, as in
`restore` and `resume`. If a native path cannot be represented verbatim in
UTF-8, the report uses replacement characters; use a recorded run UUID with
`--by uuid` rather than the displayed path for an exact inspection.

`restore` and `resume` also use null task/issue counts (rather than misleading
zero) for unavailable final evidence. Healthy legacy results remain equivalent.
A malformed metadata neighbor no longer hides healthy history. Scan limits are
4096 root entries, 256 KiB per metadata file, 8 MiB per run artifact and 64 MiB of
initially observed eligible files. No scan silently returns a truncated result.

Exact directory-name inspection reads only that child, even when unrelated
history exceeds the aggregate scan bounds. Observation is not a coherent live
filesystem snapshot or protection against adversarial parent-directory races.

Reported storage exhaustion (ENOSPC, EDQUOT or explicit supported disk/quota messages) stops automatic command retries and further NPM recovery. Partial package changes may remain: inspect the affected prefix/cache/temp filesystem and package state before explicitly retrying. This is reported-error handling, not a free-space guarantee or automatic cleanup.

Update All no longer deletes hidden NPM directories just because their names resemble temporary staging. They may contain retained package data, even when a canonical package also exists. A bounded advisory reports observed entries without claiming they are stale or recoverable; review conflicts explicitly. NPM's own authorized update behavior is unchanged, and Update All does not automatically restore retained copies.

### Local task preview

Run `update-all --config PATH --only CATEGORY plan` to print the tentative task list and its dependency edges as JSON. Configuration, selection and bootstrap flags go before `plan`; ordinary execution options do not apply. The command does not launch tasks or detection probes, asks for no privileges, writes no run or preferences, and does not check remote sources. A candidate whose local executable needs a probe is shown as deferred. Freshness is unknown: neither a short preview nor an empty preview means the ordinary update run has no work.
