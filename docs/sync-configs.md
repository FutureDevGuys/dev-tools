# sync-configs

The [TOML retirement ADR](../crates/sync-configs/docs/adr/0001-toml-suppression-retirement-and-nan.md) records NaN comparison and preservation of disabling comments when receipt-owned keys retire.

The [durable overlay ADR](../crates/sync-configs/docs/adr/0003-durable-overlay-publication.md) defines serialized target/receipt publication and forward recovery. The implementation is included in the [0.4.0 release](https://github.com/FutureDevGuys/dev-tools/releases/tag/sync-configs/v0.4.0) for Linux x86-64. Full native interruption recovery, lock contention, and release acceptance checks remain pending, as do hardware power-loss testing and consumer qualification. The earlier acceptance of the 0.3.1 artifact is unchanged.

`sync-configs` is a config-only convergence engine. It consumes an explicit trusted manifest and supports symlink and copy realization, recursive expansion and filters, permissions, JSON and TOML overlays, ownership receipts, removed-key reconciliation, trusted hooks, bounded native-sudo hooks and regular-file targets, profiles, external profile maps, dry-run, validation, and structured value-free output.

Results remain buffered into deterministic status groups. Informational records join their own group instead of appearing before the report, and captured hook output uses the same colored, aligned group/name columns as entry results. An interactive terminal receives one immediate value-free line in those same colored, aligned columns before each selected pre- or post-script so a long native or network hook cannot look frozen; the line contains only the phase and declared entry labels. Noninteractive and JSON consumers remain quiet until their normal result, and JSON stdout contains exactly one JSON document.

Dry-run and `--validate` perform no desired-state writes and execute no hooks. On supported runtimes, both still record a diagnostic run by default. Use `--log-style off` to suppress those diagnostic files. The command never installs packages, applications, Dev Tools products, or itself.

Normal convergence and validation return `0` when the selected operation completes, `1` for a validated convergence/check failure, and `2` for CLI parsing or invalid invocation. Ctrl-C requests orderly cancellation and returns `130` after owned hook/reconciler processes and temporary state are settled; repeated interrupts coalesce during cleanup, and an interrupt arriving after terminal finalization begins does not rewrite the published outcome. JSON convergence output uses one value-free document with `schema_version`, `outcome`, `exit_code`, `dry_run`, `profiles`, and, when present, structured reconciler results; an interrupted JSON run reports `outcome: interrupted` and `error_kind: interrupted`. Schema additions are additive within a major product line.

## Default configuration and profiles

Without arguments, SyncConfigs reads `$XDG_CONFIG_HOME/sync-configs/manifest.yaml`, falling back to `~/.config/sync-configs/manifest.yaml` on POSIX; Windows uses `%APPDATA%/sync-configs/manifest.yaml`. A manifest may select its normal profiles through the existing external profile-map format:

```yaml
default_profile_map:
  path: ./profiles.yaml
  host: workstation
  field: config_profiles
```

This default applies only when no CLI profile or host/profile-map selection is supplied. Explicit selections replace it. The referenced map remains the authority for profile membership; the manifest does not copy that list. Omission preserves the existing unprofiled-only behavior. Invalid active defaults fail before hooks or desired-state writes.

A manifest symlink resolves relative sources, entry directories and hook working directories beside the actual target manifest. Its adjacent `manifest.override.yaml` remains beside the supplied link, so a machine-local override can select its default profile map without editing shared configuration. A default declared in that override replaces the base default. These contracts are included in the [0.3.0 release](https://github.com/FutureDevGuys/dev-tools/releases/tag/sync-configs/v0.3.0); 0.2.1 does not support them. [ADR 0002](../crates/sync-configs/docs/adr/0002-default-profile-map-and-linked-manifests.md) records the behavior and required verification.

## Bounded diagnostics

On accepted Unix runtimes, convergence, dry-run, and validation create an owner-only run directory beneath `$XDG_STATE_HOME/sync-configs/runs` unless logging is disabled. Root precedence is `--log-root`, `SYNC_CONFIGS_LOG_ROOT`, then the platform default; an explicit root must be absolute. `run.json` records lifecycle, selected logging policy, outcome, and value-free counts. The default `events` style also writes `events.jsonl`; `transcript` writes `console.log`; and `both` writes both payloads. `off` creates nothing. Windows reserves `%LOCALAPPDATA%\sync-configs\runs` as its future root, but recording and log-management commands currently fail closed before storage access because inherited ACLs are not proof of owner-only custody; normal convergence degrades that diagnostic failure to a value-free warning. Windows logging remains disabled until an audited native DACL boundary and runtime acceptance exist.

Fatal engine failures retain the existing JSON `error_kind: convergence_failed` and exit 1, with an additive closed `failure` object shared by terminal `run.json` metadata and an Error-level `run_failure` event. It distinguishes typed hook timeout (including pre/post phase), privileged-command timeout, authentication process failure or unsuccessful exit (including cached-check/prompt stage and available OS/exit/signal numbers), and an authentication prompt refused without the terminal foreground. Other fatal causes use `kind: convergence_failed`; arbitrary error text, paths, commands, environment and captured output are excluded. This projection does not infer a cause from elapsed time, classify aggregate report failures as timeouts, or recover details missing from older runs. Existing interruption precedence, logging filters/limits, diagnostic-failure neutrality and metadata-before-final-event durability stay unchanged. [ADR 0128](adr/0128-sync-configs-fatal-run-diagnostics.md) records the source-only change and pending native qualification.

Orchestrators may set `SYNC_CONFIGS_PARENT_RUN_ID` to another canonical run identifier to correlate child diagnostics. Invalid or free-form values are ignored rather than persisted.

Structured events deliberately contain no manifest path or value, environment value, credential, hook command, hook output, or arbitrary exception text. Entry labels are represented only by a short SHA-256 correlation identifier. `debug`, `info`, `warning`, `error`, and `critical` select the minimum event severity, with `info` as the default. A transcript is an explicit operator choice because it preserves the console text and may therefore contain sensitive hook output.

Events stop at 8 MiB and transcripts stop at 16 MiB. Finalization retains completed, failed, and interrupted runs for at most 30 days, 100 runs, and 128 MiB in aggregate; live or malformed run directories are not automatically deleted. `sync-configs logs list [--json]`, `sync-configs logs show RUN_ID`, and `sync-configs logs prune [--dry-run]` provide bounded inspection and explicit maintenance. Logging is diagnostic unmanaged state rather than a convergence postcondition: failure to create, append, finalize, or prune a run warns on stderr and does not convert a successful configuration run into failure.

## Typed external reconcilers

The fixed `dev-tools-reconcile-v1` protocol lets an owner tool reconcile its own user configuration without turning `sync-configs` into an orchestration language. A reconciler entry declares one absolute executable, one desired-state source, a user or system scope, user or sudo privilege, and the fixed protocol identifier. Arbitrary commands, flags, shell strings, and templates are rejected.

```yaml
reconcilers:
  - name: dev-auth-user-config
    group: Identity
    subgroup: Dev Auth
    executable: /usr/local/bin/dev-auth
    source: ./dev-auth/config-v2.toml
    scope: user
    privilege: sudo
    protocol: dev-tools-reconcile-v1
```

For each selected entry, `sync-configs` runs only `reconcile plan --source PATH --output PLAN --format json`, `reconcile apply --plan PLAN --sha256 HEX --format json`, and `reconcile verify --source PATH --format json`. Plans stay in a private temporary directory and are removed after the terminal result. The owner tool must publish a nonempty, single-link, mode-`0600` regular plan owned by the native caller even when planning runs through sudo; `sync-configs` nofollow-opens and identity-stabilizes that plan before approving its digest. Subprocesses have fixed time and output bounds; their result must use the value-free `dev-tools-reconcile-result-v1` schema. Human output uses the existing group, color, and summary presentation. JSON output includes structured reconciler results and never includes captured owner-tool output. Dry-run executes planning for user-privileged reconcilers and never applies; a sudo reconciler is reported as deferred because dry-run never authenticates. A sudo reconciler shares the same one-time native sudo session used by privileged hooks.

The owner tool remains solely responsible for domain validation, action planning, mutation, receipts, and verification. In particular, the dev-auth reconciler manages only the current user configuration; it cannot install dev-auth, alter administrator policy, manage services, activate same-name launchers, or enroll credentials.

The released native `sync-configs` executable is built from the workspace crate with `cargo build --release --locked --bin sync-configs`; target hosts do not need Python or a package resolver. Release-set construction reads the product version from Cargo metadata and signs a manifest of exact target-specific artifacts under the independent `sync-configs/vX.Y.Z` tag. The [standalone Windows x86-64 release](https://github.com/FutureDevGuys/dev-tools/releases/tag/sync-configs%2Fv0.4.1) runs as `sync-configs.exe`. Managed installation and rollback remain Linux x86-64 only. The signed 0.2.0 generation passed isolated fresh installation without external tools, live upgrade from retained 0.1.11, no-change repeat installation, offline rollback and restoration. Consumer-owned convergence qualification and broader native runtime acceptance remain separate gates.

Fresh installations and native steady state have no Python dependency. During a managed upgrade from the retained Python `sync-configs 0.1.13` artifact, keep that interpreter available through adoption and the rollback window: Update All health-checks the prior artifact before replacing it and again before rolling back to it. A command installed outside Update All's product root (for example through pip or pipx) remains externally managed and is reported rather than overwritten; migrate that installation deliberately before expecting authenticated native activation.

## Native one-shot operations

The same native executable exposes focused operations for trusted callers that do not need a manifest: `sync-configs json-overlay SOURCE TARGET`, `sync-configs toml-overlay SOURCE TARGET`, and `sync-configs managed-path-policy SOURCE TARGET`. Overlay commands retain `--dry-run` and `--check`; check exits `1` when a write would be required. JSON supports repeatable `--replace-json-pointer` plus receipt-backed removed-key reconciliation. TOML supports source- or target-wins conflicts, comment policy, receipt-backed removed-key reconciliation, and `--remove` for exact source-owned keys. The classifier supports safe, strict, and takeover policies plus an optional recognized skeleton and human or JSON output. These are native subcommands, not Python module entrypoints or compatibility shims.

In the durable overlay implementation, Linux manifest and standalone writers share permanent locks beside the exact target and optional receipt, regardless of managed ID or receipt-root selection. A private journal retains target and optional receipt candidates before target mutation; a durable receipt reservation prevents another target from reusing that receipt after a crash. Retrying the original source path, target, operation and receipt selection finishes that candidate and then merges current source contents. Drift outside retained states or changed parent custody blocks recovery without overwriting the occupant. Target-only TOML removal enters the same boundary and retains its source-owned leaf scope. Errors after journal entry can follow durable changes; recovery completes forward rather than restoring an in-memory snapshot.

These writers require caller-owned, single-link ordinary targets without special or group/other write bits and caller-owned, nonwritable-by-others real parents. Existing UID/GID/mode are retained; new targets use 0600 and new parents use 0700. Publication inputs/targets are bounded to 16 MiB and receipts to 1 MiB. Transaction names beginning `.sync-configs-overlay-` are reserved; retained lock files must remain present while writers can run. Dry-run/check create no transaction state and report observable pending work for explicit mutating retry. The Windows implementation revalidates the parent by volume and file identity and creates recovery journals and reservations with a protected owner-only ACL. [Native Windows checks](adr/0148-windows-release-candidates.md) cover concurrent writers, permission preservation and interrupted publication. Other runtimes reject required writes until their own durable custody boundary exists. Older writers must be quiesced; this cooperating-writer protocol does not fence them or external editors.

In the current source, the manifest skips missing overlay sources unless a pending transaction is visible for the selected overlay. If the manifest reports pending recovery for a missing source, restore the source at its original path and rerun the same mutating command with the same profile and receipt settings. The 0.4.0 release skips this case without reporting pending recovery.

`sync-configs completion bash|zsh|fish|elvish|powershell` emits a first-party completion definition for the complete native CLI.

`sync-configs build-info --json` emits the common checkout-independent `dev-tools-build-info-v1` document. The hidden `--build-info` form remains for rollback to the pre-standard 0.1 line and is removed in the next minor release after one accepted release has shipped the standard subcommand.

## Comment-aware TOML overlays

TOML overlays default to `commented_target_policy: respect`. When the target already contains a recognizable commented assignment, or a commented table header covering a source assignment, that source path stays inactive. The final plain report lists only dotted paths under `Suppressed by comments`; it never includes their values. Leading whitespace before `#` is supported. Use `activate` only when comments are documentation rather than an intentional disabled state, or `error` when any suppression must block the run.

Retiring a key or an empty table does not retire its surrounding suppression directives. If the TOML editor drops a directive with its former formatting anchor, the overlay retains it at the document's beginning, fully qualifying a formerly table-scoped assignment. This also protects settings added by a later source revision. Comment-shaped text inside a multiline string is data, not a suppression directive. TOML `nan`, signed NaN spellings, and infinities remain valid overlay values; semantic verification treats NaN as equivalent to NaN without hiding finite-value or opposite-infinity conflicts.

```yaml
entries:
  - name: provider-config
    source: ./provider.toml
    target: ~/.config/example/config.toml
    mode: toml_overlay
    commented_target_policy: respect
    mutually_exclusive_sibling_keys:
      - under: providers.*
        keys: [auth, env_key]
```

`mutually_exclusive_sibling_keys` is a generic semantic constraint. Each `under` path may contain `*` for one table level. If the effective source activates one listed key, the overlay removes target-only active siblings from that group while preserving unrelated target-only keys. More than one active source key in a group fails before writing. A source key suppressed by a respected target comment is not active and therefore does not displace another live sibling.

JSON has no standard comment syntax, so JSON overlays do not implement comment suppression. Another comment-capable format may adopt the same `respect|activate|error` contract when its parser can identify comments without guessing.

## Declarative state preconditions

Callers may require a non-secret JSON state contract before any entry is processed:

```yaml
state_preconditions:
  - type: json_fields
    path: ~/.local/state/example/state.json
    fields:
      current_version: 2
      pending: null
    remediation: Run the owner's full convergence command.
```

The check is read-only in normal and dry-run modes. Missing, invalid, or mismatched state stops before hooks or writes and reports only the path, mismatched field names, and caller-authored remediation. The owning system—not `sync-configs`—must create or advance the state.

## Privileged regular-file targets

On POSIX, a trusted manifest may request one bounded elevated realization with `target_privilege: sudo`. The initial contract admits only a literal regular-file source, `mode: copy`, and a literal absolute target. The entry must explicitly declare the target owner, group, parent-directory mode, and file mode:

```yaml
entries:
  - name: system-policy
    source: ./system/example.conf
    target: /etc/example/example.conf
    mode: copy
    target_privilege: sudo
    target_owner: root
    target_group: root
    target_parent_mode: "0755"
    permissions:
      file: "0644"
    reconcile_existing: true
```

`target_privilege` accepts `user` (the default) or `sudo`. The `target_owner`, `target_group`, and `target_parent_mode` fields are valid only with `sudo`; `permissions.file` remains the target file-mode declaration. Privileged targets reject relative targets, globs, directories, filters, overlays, source permission changes, per-entry scripts, symbolic-link sources, symbolic-link targets, and symbolic-link target parents. The declared owner and group must exist. The resulting parent must remain traversable and the file readable by the invoking user, because planning and no-op verification deliberately occur without elevation. `target_parent_mode` governs the parent directory mode only; existing parent ownership is preserved rather than inferred from the file target.

All selected privileged entries are validated before authentication. The planner compares source content with target content and checks the target's user, group, and mode plus the parent directory's user, group, and mode. Disabled profiles, dry-run, existing-content conflicts, and exact postconditions execute no sudo command. Differing existing content follows the ordinary copy authority boundary: set `reconcile_existing: true` or deliberately select the takeover managed-path policy to replace it.

When mutation is required, `sync-configs` authorizes one shared native sudo session for the entire run, as described under [privileged hooks](#privileged-hooks). It revalidates the complete active privileged-target batch before authentication, then revalidates source, target, and parent identities immediately before each mutation, applies parent metadata only when needed, installs the candidate into a same-directory temporary regular file, verifies its digest and metadata, and atomically replaces the target. It then verifies the complete postcondition. A failed or interrupted staged install settles its adjacent temporary candidate before returning; drift, unsafe paths, malformed state, and failed verification stop closed. `sync-configs` never runs its whole process as root, and the public engine contains no caller-specific destinations or policy.

## Privileged hooks

Trusted entries may independently set `pre_script_privilege: sudo` or `post_script_privilege: sudo`; the default is `user`. After profile selection, a normal run authorizes one shared native sudo session immediately before the first eligible privileged phase: before a privileged pre-hook, before target/reconciler mutation that needs sudo, or before a privileged post-hook only when that entry actually converged successfully. Existing authorization is reused; dry-run, disabled profiles, ineligible post-hooks, blocked/no-op targets, and unselected reconcilers never authenticate. An unavailable or rejected session stops before the affected mutation boundary. The manifest remains the sole authority for which command is elevated, and sudo remains the sole credential cache and authorization boundary. The selected sudo binary, elevated shell, privileged-target helpers, and sudo reconciler executable must resolve through root-owned, non-group/world-writable files and ancestor paths; user-writable aliases are rejected during preflight and before authentication.

Authorization tries three steps in order and stops at the first that succeeds. A valid sudo timestamp (`sudo -n -v`) authorizes the session. Otherwise `sync-configs` runs `true` in the exact `sudo -n --` form its privileged work uses, with closed stdin, captured output and a 30-second bound; exit status 0 authorizes the session. Like sudo, `true` is found in the absolute `PATH` entries in order and then in `/usr/bin`, `/bin` and `/usr/local/bin`; the first candidate that passes the same root-owned authority check runs, and without one the run moves to the next step. This command check detects policy that authorizes commands without a timestamp, such as a sudoers `NOPASSWD` rule for specific commands, which `sudo -v` can miss, and it reports exactly what later privileged work will see, including the decision of a sudo policy or approval plugin. Only then does an interactive `sudo -v` run, inheriting the terminal so sudo owns the visible prompt, and only when standard input is a terminal and the process group owns the controlling terminal's foreground. A background process group cannot read the terminal: its prompt stops on `SIGTTIN` while the typed reply echoes unread. Without the foreground, the run stops before prompting with a typed error that names the remedy: run `sync-configs` directly in a terminal, or authenticate first in a user-visible terminal and confirm `sudo -n -v` succeeds. sudo's default timestamps are per terminal, so authenticate in the terminal session that launches the run. No step reads, proxies or collects a credential. [ADR 0004](../crates/sync-configs/docs/adr/0004-noninteractive-sudo-authorization.md) records the decision.

Authentication failures distinguish the noninteractive cached check from the terminal-facing prompt. Diagnostics retain only the fixed process-error category and numeric OS code, the prompt's exit code and signal, or the value-free `authentication_prompt_unavailable` kind for a prompt refused without the terminal foreground; they do not retain executable paths, arguments, environment, subprocess output or original I/O error text. These diagnostics only describe a failure. They do not alter timestamp reuse, the authorization order above, interruption precedence or credential custody. A successful cached check or command check suppresses the prompt, and failed authentication never marks the session authenticated.

Each user hook receives closed stdin, the environment captured when the run was planned, a five-minute timeout, and independent 16 MiB stdout/stderr result bounds. Product-owned hook metadata overrides captured values as described below. A privileged hook requests preservation of only the explicit metadata keys through sudo's `--preserve-env=KEYS`; it does not use `sudo -E`, bypass sudo policy, or forward arbitrary variables. A host policy that rejects that request fails the privileged invocation normally. A hook timeout or limit failure is value-free in structured status. On Unix the shared command runner owns the hook process group and terminalizes it before returning; platforms without an accepted descendant-containment primitive must not claim equivalent process-tree cleanup from compilation alone.

### Hook environment API 1

Every executed manifest pre/post hook receives this additive public contract. Consumers should tolerate additional fields. Metadata is delivered to the hook, not added to diagnostic events; trusted hooks remain responsible for what they print. Ambient values cannot override these keys, including optional keys that must be absent. Validation and dry-run never execute hooks. External reconciler protocol I/O is unchanged.

| Variable | Value |
| --- | --- |
| `SYNC_CONFIGS_HOOK_API_VERSION` | `1` |
| `SYNC_CONFIGS_ACTIVE_PROFILES` | Selected profiles, deduplicated in selection order, comma-separated |
| `SYNC_CONFIGS_MANIFEST_PATH` | Absolute loaded manifest path |
| `SYNC_CONFIGS_CONFIG_DIR` | Absolute hook working directory |
| `SYNC_CONFIGS_RUN_ID` | Existing diagnostic run ID; absent when logging is off |
| `SYNC_CONFIGS_HOOK_PHASE` | `pre` or `post` |
| `SYNC_CONFIGS_HOOK_PRIVILEGE` | `user` or `sudo` |
| `SYNC_CONFIGS_ENTRY_NAME` | Selected entry name |
| `SYNC_CONFIGS_ENTRY_SCOPE` | Existing group/subgroup scope label, or `root` |
| `SYNC_CONFIGS_ENTRY_SOURCE` | Resolved absolute source path |
| `SYNC_CONFIGS_ENTRY_TARGET` | Resolved absolute target path using the engine's target resolution |
| `SYNC_CONFIGS_ENTRY_MODE` | `symlink`, `copy`, `json_overlay`, or `toml_overlay` |
| `SYNC_CONFIGS_ENTRY_PROFILES` | Entry-declared profiles, comma-separated |
| `SYNC_CONFIGS_ENTRY_CONVERGENCE` | Post-only: `changed` or `up_to_date`; absent in pre-hooks |
| `SYNC_CONFIGS_HOOK_RESULT` | Optional, user-privilege hooks on Unix only: absolute path of a private result file (see below); absent for `sudo` hooks, in dry-run and validation |

#### Reporting that a hook changed nothing

A hook that reconciles state and usually changes nothing can say so. Before each user-privilege hook runs, `sync-configs` creates a fresh directory that only the invoking user can use, holding one empty owner-only file, and passes its path as `SYNC_CONFIGS_HOOK_RESULT`. The hook may write exactly `unchanged` or `changed`, optionally followed by one newline. The file and directory are removed after the hook exits, and the file is read back without following symbolic links (and without blocking on a FIFO), only if it is a regular file owned by the invoking user, and only up to 64 bytes.

Guard the write: the variable is absent for `sudo` hooks, on platforms without the channel, with older `sync-configs` releases, and when the private directory cannot be created (for example `TMPDIR` is missing). A bare `printf unchanged > "$SYNC_CONFIGS_HOOK_RESULT"` then fails the hook. Use an `if`, so the hook still exits 0 when the variable is unset (a trailing `[ -n "$VAR" ] && printf ...` would exit 1 there):

```sh
if [ -n "${SYNC_CONFIGS_HOOK_RESULT-}" ]; then printf unchanged > "$SYNC_CONFIGS_HOOK_RESULT"; fi
```

| Hook outcome | Record | Counts as |
| --- | --- | --- |
| exits 0 and writes `unchanged`, prints nothing | `<phase> completed (unchanged)` | up to date |
| exits 0 and writes `unchanged`, prints to stdout or stderr | same message, with the output shown | information, so the output is visible without `--verbose` |
| exits 0 and writes `changed` or nothing | `<phase> completed` | performed (the behavior before this variable existed) |
| exits 0 and writes anything else, or replaces the file with a link or non-regular file | `<phase> wrote an invalid SYNC_CONFIGS_HOOK_RESULT (hook protocol error, on_fail=POLICY)` | the hook's `on_fail` severity: `continue` is information, `skip` and `abort` act exactly as for a failed hook |
| exits non-zero | existing failure record and `on_fail` handling | result file is ignored; a failed hook is never reported as success |
| channel could not be created | `<phase> ran without SYNC_CONFIGS_HOOK_RESULT (result channel could not be created)` plus the normal record | an extra information record; the hook is reported as performed |

A protocol error is deliberately no harsher than the hook failing, so under `on_fail: continue` a stray token does not fail the run. Hooks that do not use the variable are reported exactly as before; the only addition is the Information record above when the channel cannot be created, which every user hook on Unix gets in that case. This is an additive feature of hook API 1, so the version stays `1`. Hook stdout and stderr are captured and shown as before. Dry-run and validation execute no hooks and are unchanged.

Privileged (`sudo`) hooks do not receive the variable and keep reporting `performed`. `sudo` closes inherited descriptors by default, and a path that a root process writes in a directory the unprivileged hook can modify would let the hook redirect a root write through a link it controls. A privileged hook that wants a quiet no-op should split its check into an unprivileged hook. Platforms without the link-safe private file implementation (non-Unix) never offer the variable.

The environment describes the selected manifest entry, not each recursively expanded child. Relative target resolution retains the engine's caller-directory semantics even when the hook's working directory is elsewhere.

```yaml
entries:
  - name: native-consumer-hooks
    source: ./hook-reconciler
    target: ~/.local/libexec/example/hook-reconciler
    mode: copy
    pre_script: /usr/local/libexec/example-hook-reconciler apply --scope system
    pre_script_privilege: sudo
    post_script: ~/.local/libexec/example-hook-reconciler apply --scope user
    post_script_privilege: user
```
