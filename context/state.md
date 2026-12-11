# Active work

- Update All generic lock diagnostics, PR #116: source and controlled Linux CLI validation pass. One socket fixture remains blocked by the cloud sandbox and fails identically on baseline. Release and desktop installation remain pending; no installed product changed.

- **Dev Auth 0.5.6.** #105's lifecycle fixes merged in #124 (ADR 0144), after an independent review and a re-review. Remaining:
  - Published on 2026-11-27 as generation 31 from `6662671`, built twice byte-identically and verified anonymously. An upgrade from 0.5.5 must be planned and applied by the 0.5.6 executable, and applied outside any grant, because the apply restarts the coordinator.
  - Native acceptance of the six lifecycle edges, which ADR 0144 records as `status: proposed`.
  - Low review leftovers. The managed-sudo bridge's checks after the preflight answer (`sudo_bridge.rs`) still drop the connection during a drain instead of answering `draining`. Setup accepts only an exact 5 s `control-group` stop while startup accepts up to 5 s. Startup reads the previous-unit bound from the second `TEARDOWNS` entry; a test pins the list. The checks after approval in delegation, launch activation and the `exec` slot have no hermetic test.
- **Terminal approval of administrator grants** (ADR 0145, #129) is released as Dev Auth 0.5.7 (generation 32, `a041fb6`) and installed on the development host. Native acceptance there so far:
  - A session-less `systemd-run --user --pipe … privilege grant request` returned `approval_required` (exit 3) in 44 ms.
  - The journal recorded `interactive=false challenge=true` and no desktop agent activity, and no grant was issued.
  - Also observed on 2026-11-28: with KDE's agent running, a request from a foreground terminal prompted in that terminal and logged no agent activity. `--approval-agent session` without a terminal brought back the KDE dialog and issued the grant. The 0.5.7 release itself went through an unchanged desktop-approved workload launch.

  The owner's cross-platform terminal approval design is a later, separate ADR and is not started.
- **Update All 0.1.21** is published (generation 22) with the structured item reporting, the dashboard colors, the first-install fixes and the benign diagnostics (#125): yay's keyring probe (`gpg: error reading key: No public key`) and uv's missing-extra warning no longer mark a clean run as completed with issues.
- **Agent Plugins as a Dev Tools product**, after Dev Auth 0.5.6. The owner: "Do this task here: 'dev-tools: agent-plugins as an encapsulated, modular product'". Their wider direction: "it needs to be able to just work when given a config or just given arguments or flags. However, I think that there should be commands to generate default configurations too", "I think update all also does something similar, so that would need to change too", and "the finished tools themselves are encapsulated and hermetic". Not started. The work:
  - port the agent-tooling projector to Rust on shared crates;
  - add a command that writes the default configuration;
  - use the shared update and release crates, then release the product;
  - move Update All's similar logic onto the same shared crate.
- Skills Sync 0.2.1 is prepared in source and unpublished. The newest Skills Sync release is 0.2.0.
- Dev Cache's native container cache stays off by default, and native Docker acceptance has not run (#41).
- Native Windows, WSL and macOS acceptance has not run, so supported platforms are Linux only.
- **Windows release candidates** (ADR 0148, `feat/windows-artifacts`): Windows CI and the multi-target release path await a Windows CI run, independent reproduction, native acceptance, and an admitted publication. Windows managed Dev Tools updates remain unavailable.
- **Windows readiness.** The owner: "dev tools things are definitely meant to be hermetic and non-bespoke to any OS or machine" and "Dev Tools: make Windows tests pass under Wine". The Windows test programs of the user-facing products now pass under Wine (1,107 passing; the 3 `update-all` package-authority tests need a Python helper and a source checkout, which Wine cannot supply). Nothing has run on native Windows, so no Windows support is claimed. Before any claim: native acceptance, an audited owner-only ACL for SyncConfigs transaction files, and a check that a file swapped between validation and replacement is never overwritten (the Windows publication path revalidates by identity but replaces by path). Windows release artifacts do not exist yet; consumers such as Syscfg's Windows apply defer the stages that need them.
- Branches `auric/generic-secret-projection-policy-20261022` (1,220 changed lines) and `feat/generic-workload-acceptance-20261022` (599) hold unmerged Dev Auth projection and acceptance work with no pull request. #75 may supersede them; compare before reusing or deleting them.
- **sudo-rs routing** (ADR 0147, Dev Auth 0.5.9 in source). The owner asked that Dev Auth "works with both sudo and sudo-rs" and chose to route sudo-rs through Dev Auth. Branch `feat/dev-auth-sudo-rs-routing` holds the stand-in, its setup ownership and the docs, committed and not pushed. Remaining: review, a pull request, release, and native acceptance of a package update through `sudo-rs` inside and outside a grant and of signed setup, restoration and uninstall of `/usr/local/bin/sudo-rs`.
