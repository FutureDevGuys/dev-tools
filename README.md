# Dev Tools

Reliable, inspectable tools for keeping a developer workstation current, fast, and reproducible across supported platforms.

Dev Tools is a product workspace, not a package manager and not a workstation configuration repository. Each command is independently installable and independently released.

![Update All dashboard showing six compact functional groups](docs/assets/update-all-dashboard.png)

| Product | Use it for |
|---|---|
| [`update-all`](docs/update-all.md) | Run supported package and tool updaters through one dependable plan and dashboard. |
| [`dev-auth`](docs/dev-auth.md) | Supply bounded automation credentials to standard Git, GitHub CLI, child-process, and OpenSSH-agent interfaces. The standalone transparent-broker successor is documented in [dev-auth v0.3 architecture](docs/dev-auth-v0.3.md). |
| [`dev-cache`](docs/dev-cache.md) | Route and automatically maintain known disposable build caches on storage you select without moving source or deliverables. |
| [`sync-configs`](docs/sync-configs.md) | Converge explicitly selected files, directories, and structured overlays from a trusted manifest. |
| [`skills-sync`](docs/skills-sync.md) | Reconcile installed agent skills and their links from an explicit lock and provider selection. |
| [`port-guard`](docs/port-guard.md) (planned) | Limit chosen ports on a Linux machine to approved devices, whatever its other firewall tools do. |
| [`release-admin`](docs/release-admin.md) (planned) | Build, verify, sign, publish, and audit releases while preserving separate authority boundaries. |

## Installation

Verified release artifacts are the supported installation path. Every product uses its own nested release tag, such as `update-all/v1.2.3`. A one-time Update All seed establishes the embedded trust root; authenticated native HTTPS then resolves and installs current stable products without Git, GitHub CLI, curl, wget, authentication, or a source checkout. The seed is not desired-version state and never needs to be refreshed.

A native Linux x86-64 host can download `update-all-0.1.8-linux-x86_64` from the [`update-all/v0.1.8` release](https://github.com/FutureDevGuys/dev-tools/releases/tag/update-all%2Fv0.1.8), make it executable, and run:

```sh
./update-all-0.1.8-linux-x86_64 self install
~/.local/bin/update-all product install dev-cache
~/.local/bin/update-all product install sync-configs
~/.local/bin/update-all product install skills-sync
```

The current stable `dev-auth` is distributed through the same signed release format and provisioned through its product-owned setup workflow. It remains deliberately outside unattended `update-all` product installation because setup includes administrator policy and explicit credential enrollment.

Ordinary `update-all` runs update already-installed managed products through the visible `builtin/dev-tools-*` tasks when those tasks are selected. Startup performs no hidden release check or activation; the legacy `install.auto_update` field is inert. Use `update-all self update` for an explicit authenticated update of the installed updater. Fresh and steady-state `sync-configs` installations use a target-specific native executable and need no Python runtime. A managed upgrade from the retained Python `sync-configs 0.1.13` artifact keeps that interpreter available only through adoption and the rollback window, as described in the [sync-configs guide](docs/sync-configs.md).

| Platform | Status | Notes |
|---|---|---|
| Linux x86-64 | Installation accepted; broader acceptance pending | Signed native installation, repeat operation and offline rollback passed for Update All, Dev Cache and Sync Configs. Full product-standard and consumer runtime acceptance remain separate gates. |
| Windows | Acceptance pending | Artifacts may be built, but runtime support is not claimed until native Windows acceptance passes. |
| WSL | Acceptance pending | Runtime support is not claimed until the WSL acceptance harness passes. |
| macOS | Unclaimed | Some updater definitions are portable, but product runtime acceptance is not complete. |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
python -m pytest tests
```

See the [product standard](docs/product-standard.md), [architecture decisions](docs/adr/README.md), [documentation index](docs/README.md), [security policy](SECURITY.md), [contribution guide](CONTRIBUTING.md), and [license terms](LICENSE-MIT) ([Apache-2.0](LICENSE-APACHE)).

## Non-goals

- Dev Tools does not choose personal packages, applications, host profiles, desktop policy, or private updater tasks.
- It does not synchronize credentials, browser state, sessions, tunnels, or complete environment snapshots; `dev-auth` consumes only an already-enrolled bounded automation authority.
- It does not install timers, daemons, watchers, scheduled tasks, or a background updater. `port-guard unit` prints a startup unit for you to install.
- It does not silently adopt old product names, paths, or configuration.
