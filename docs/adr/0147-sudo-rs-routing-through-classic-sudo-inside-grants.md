---
authority: canonical
owner: dev-auth
---

# ADR 0147: A `sudo-rs` stand-in hands calls inside a grant to classic sudo

status: proposed
verification: hermetic tests, native setup and ungranted dispatch passed. Full native acceptance remains pending.

## Context

Administrator grants reach native sudo through the product's sudo plugin (ADR 0115). The plugin audits each invocation, asks the coordinator to approve it, and admits the command into the grant's boundary under the grant's deadline. sudo-rs has no plugin interface. A host that runs privileged steps through `sudo-rs`, for example a package updater configured with `PrivilegeElevationCommand=sudo-rs`, therefore never uses an active grant. sudo-rs also reads the files in `/etc/sudoers.d`. It ignores the classic-only lines of `50-dev-auth-privilege`, warns about them, and asks for a password. That is safe, but the grant has no effect on the step.

## Decision

### The stand-in routes, and decides nothing

The grant component installs `/usr/local/bin/sudo-rs`, which comes before `/usr/bin` on an ordinary `PATH`. It is a symlink to the release executable, as the transparent `git` and `gh` launchers are, and `main` selects the stand-in by the executed name.

The stand-in looks, as the invoking real UID and without privilege, at whether managed sudo routing would consider this process:

- the process runs beneath the coordinator's cgroup, `/system.slice/dev-auth-grants.service`, where every process belongs to a managed job, such as the program of `privilege run`; or
- a root-owned routing marker under `/run/dev-auth-grants` selects the account or the workload that the process runs in (ADR 0136).

When the look is affirmative, the stand-in executes `/usr/bin/sudo`, the only sudo program that setup accepts in a grant policy, with the identical argv, `argv[0]` included, and the unchanged environment. Rust's `Command::exec` clears the signal mask and resets SIGPIPE to its default before the exec, so apart from that the handoff is unchanged, and both sudo programs set up their own signals. The plugin and the coordinator then decide the call exactly as they decide a direct `sudo`, with the grant's approval, audit and hard deadline. When the look is negative or fails, the stand-in executes `/usr/bin/sudo-rs` with the same argv and environment. It executes only these absolute paths and never searches `PATH`, so it cannot reach itself. When `/usr/bin/sudo-rs` does not exist, it prints one line and exits 127. Another execution failure exits 126.

The stand-in holds no authority. A look that wrongly says yes only gives the call to classic sudo, whose plugin answers native for an unselected account. A look that wrongly says no gives it to sudo-rs, which asks for a password as before.

### One implementation of the look

The marker look is the one that the sudo plugin performs before it connects, `managed_routing`. It moves with the custody checks and the cgroup helpers it needs to `privilege/grants/sudo_routing.rs`, which the plugin compiles through a path module like its other shared files. Both components run this one implementation.

The plugin finds the coordinator's cgroup from the peer of its socket. The stand-in uses the coordinator unit's fixed cgroup instead, because it must not connect to the coordinator: the coordinator accepts sudo connections only from the bound sudo image.

### Installation and ownership

`/usr/local/bin/sudo-rs` is a path of the grant component, `grant_sudo_rs`, and is installed only on Linux and only with that component. It is present while the component is transparent, as the sudoers rule is, and absent otherwise. It is not part of the credential installation's transparent launchers, because privilege-only setup never activates those.

The plan records the path's current state, and the grant payload records the link target as `sudo_rs`. Setup owns an existing `sudo-rs` only when it is a root-owned symlink to this release's executable, to the executable that the retained generation's transparent payload records, or to the link that the retained generation kept as its prior state, which its own planning accepted only as owned. Any other object at the path is foreign, and planning refuses it with "refusing to replace an unowned launcher". Apply publishes the link after the other component files, through a temporary symlink and a rename, from the retained state before the plan or from the candidate's state. Restoration returns the path to its retained state before the plan. Repair republishes it, and uninstall removes it before the other files. Restoration, repair and uninstall also accept an absent path, for example after root removed the link by hand: absence is safe, and each of them recreates or keeps the state it leaves.

### Limits

- Outside a grant, the real sudo-rs runs and still warns about the classic-only lines of the sudoers file.
- Inside a grant, the command runs with classic sudo's behavior, options and policy, not sudo-rs's.
- A call to the absolute `/usr/bin/sudo-rs`, or with a `PATH` that puts `/usr/bin` first, bypasses the stand-in and asks for a password.
- The plugin keeps `/usr/bin/sudo` as the only sudo program that setup accepts.
- A caller whose real and effective IDs already differ, for example a set-ID wrapper, reaches Dev Auth's set-ID entry guard instead of the stand-in, as calls to the `git` and `gh` launchers already do.

## Verification

Hermetic tests cover the routing decision with injected looks: an affirmative look executes `/usr/bin/sudo` with the identical argv, a negative or failed look executes `/usr/bin/sudo-rs`, a missing program exits 127, and a real execution of an absent program returns without replacing the process. They cover a job cgroup that routes without a marker, an absent runtime and a runtime that root does not own. Setup tests in a temporary directory cover the link operations that apply, restoration, repair and uninstall use: publishing, keeping, removing and restoring the link, and refusing a foreign file or symlink. They also cover the ownership rule. The component paths themselves are root-owned, so these call sites have no hermetic test. A source build of the executable, run through a symlink named `sudo-rs` outside a grant, printed the version of the real sudo-rs 0.2.16.

On 2026-12-11, native Linux setup upgraded Dev Auth from 0.5.7 to [0.5.9](https://github.com/FutureDevGuys/dev-tools/releases/tag/dev-auth%2Fv0.5.9) and verified its converged plan. The root-owned `/usr/local/bin/sudo-rs` link resolved to `/usr/local/lib/dev-auth/versions/0.5.9/dev-auth`. With no active administrator grant, `sudo-rs --version` printed sudo-rs 0.2.16. In a separate terminal without cached authorization, `sudo-rs -n true` reported that authentication was required and exited 1. The real sudo-rs still warned about the classic sudoers entries.

Native acceptance still needs a package update through `sudo-rs` under a user grant and under `privilege run`, the same update outside any grant, and signed restoration and uninstall of the link.
