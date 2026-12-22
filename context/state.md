# Active work

- **Port Guard** (ADR 0151) is on `main` as source only. Its first release waits for the owner to start it. It needs the common `update` commands, the release registry entry, and acceptance with real Tailscale, Docker and UFW installations. No branch is open for these.
- **Update All local planner**, branch `perf/update-all-local-plan` (ADR 0052): additive process-free selection, not a fast ordinary run. Pending fresh review, provider-owned evidence classification and comparative native process-to-settled-report / dashboard-to-dismiss acceptance.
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
- WSL, macOS and managed Windows installation acceptance remain open.
- **Windows readiness.** The owner: "dev tools things are definitely meant to be hermetic and non-bespoke to any OS or machine" and "Dev Tools: make Windows tests pass under Wine". The Windows test programs of the user-facing products now pass under Wine (1,107 passing; the 3 `update-all` package-authority tests need a Python helper and a source checkout, which Wine cannot supply). The Windows overlay contract requires cooperating writers. An external editor can still race the final path replacement after validation. Keep managed updates disabled until the native installation authority is qualified.
- Branches `auric/generic-secret-projection-policy-20261022` (1,220 changed lines) and `feat/generic-workload-acceptance-20261022` (599) hold unmerged Dev Auth projection and acceptance work with no pull request. #75 may supersede them; compare before reusing or deleting them.
- **sudo-rs routing** (ADR 0147). The owner asked that Dev Auth "works with both sudo and sudo-rs". [#185](https://github.com/FutureDevGuys/dev-tools/pull/185) shipped in 0.5.9. Linux setup and ungranted dispatch passed. Verify the audit and package updates under both grant scopes and outside a grant, then signed restoration and uninstall on an isolated host.
- **Windows timeout test.** The [first push run](https://github.com/FutureDevGuys/dev-tools/actions/runs/49139376902/attempts/1) timed out before capturing the PowerShell startup marker. The unchanged rerun and independent dispatch passed. Investigate startup timing if it recurs.
