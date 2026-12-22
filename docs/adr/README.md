---
authority: canonical
owner: dev-tools
---

# Dev Tools architecture decisions

Read the applicable records before changing a public product contract or cross-product foundation. The normative current behavior is defined by [the product standard](../product-standard.md).

SyncConfigs also maintains product-local records, including [durable overlay publication](../../crates/sync-configs/docs/adr/0003-durable-overlay-publication.md), which selects the focused installation file boundary and records pending source-only verification.

| ADR | Decision | Status | Verification |
| --- | --- | --- | --- |
| [0151](0151-port-guard.md) | Port Guard limits chosen ports to approved devices from its own nftables table, so other firewall tools' rules can't open them | proposed | hermetic Linux source tests and virtual machine restarts passed; installed-release acceptance pending |
| [0150](0150-dev-cache-overlapping-maintenance.md) | Dev Cache coalesces optional post-command work without gating low-space recovery | proposed | Linux overlap and routing checks passed; installed release pending |
| [0149](0149-dev-cache-shell-discovery.md) | Dev Cache passes native UVX completion variants and UV installation-path queries directly to the tool | proposed | Linux source and native CLI checks passed; installed release pending |
| [0148](0148-windows-release-candidates.md) | Windows MSVC candidates for Update All and SyncConfigs in the signed multi-target release set | proposed | standalone Windows binaries reproduced, signed sets compared and public downloads verified |
| [0147](0147-sudo-rs-routing-through-classic-sudo-inside-grants.md) | Dev Auth installs a `sudo-rs` stand-in with the grant component that hands a call inside a grant to classic sudo, so the grant's approval, audit and deadline apply, and runs the real sudo-rs otherwise | proposed | hermetic source tests passed; native acceptance pending |
| [0146](0146-bounded-cache-growth-with-per-entry-locks.md) | Dev Cache always limits its size, collects idle entries while other commands run by locking each entry instead of the root, and recovers a full volume; supersedes the collection exclusion of 0127, 0100 and 0103 | proposed | hermetic source tests and a full-volume Linux run passed; installed-release acceptance pending |
| [0145](0145-terminal-approval-of-administrator-grants.md) | Dev Auth approves a new administrator grant request in the requester's own terminal agent, ends a request with no terminal with the retryable `approval_required`, and allows the session or desktop agent only for `--approval-agent session`, refuses a coordinator of another release; workload launches, maintenance and credential flows keep their agents | proposed | hermetic source tests passed; native acceptance pending |
| [0144](0144-dev-auth-coordinator-lifecycle-edges.md) | Dev Auth keeps grants across a PolicyKit restart, restarts the coordinator after any unordered exit, starts it under the previous unit, exempts its cgroup from systemd-oomd and tells refused work to rerun during a drain | proposed | hermetic source tests passed; native acceptance pending |
| [0143](0143-uv-completion-global-options.md) | UV completion passthrough after recognized global options | proposed | Linux completion acceptance passed; three unrelated environment-dependent tests blocked |
| [0142](0142-calling-thread-foreground-terminal-custody.md) | Linux calling-thread foreground terminal custody shared by native command consumers | accepted | native mechanism and signed Linux consumer qualification passed |
| [0141](0141-graceful-ends-and-drained-stops-for-managed-work.md) | Dev Auth ends managed work with SIGTERM and a fixed 10-second grace before SIGKILL, drains an orderly coordinator stop, refuses setup over running jobs, never idles a grant with attached work, contains OOM kills and job process groups, and keeps admitted grants working across a sudo-program change | proposed | hermetic source tests passed; native acceptance pending |
| [0140](0140-candidate-rendered-setup-plans.md) | Dev Auth renders a setup plan only in the release it installs, and every release hands a plan to that release before judging it | proposed | hermetic source tests passed; signed upgrade acceptance pending |
| [0139](0139-command-scoped-grants-and-remaining-time-checks.md) | Dev Auth runs one program as the caller under a freshly approved grant that only its process tree can use, and checks a covering grant's remaining time | proposed | hermetic source tests passed; native acceptance pending |
| [0138](0138-trust-change-drain-and-observed-supervision.md) | Dev Auth drains the grant coordinator when its policy or sudo program changes, acts only on observed native state, and gives native sudo to an unanswered invocation that the coordinator does not own | proposed | hermetic source tests passed; native acceptance pending |
| [0137](0137-coordinator-fault-containment-and-sudo-refusal-reasons.md) | Dev Auth ends the grant coordinator only on an integrity failure, retries unit verification at startup, and prints why its sudo plugin refused | proposed | hermetic source tests passed; native acceptance pending |
| [0136](0136-grant-lifetime-sudo-routing-and-job-survival.md) | Dev Auth ends sudo routing with its grant and keeps an attached managed job running when sudo or its completion channel is lost | proposed | hermetic source tests passed; native acceptance pending |
| [0135](0135-admission-bound-workload-environment-projections.md) | Dev Auth binds generic environment projection destinations to its configured workload consumer | proposed | synthetic Linux user-only acceptance passed; Strong and signed delivery pending |
| [0130](0130-mode-bound-setup-transition-root.md) | Dev Auth prepares the exact installation root mode before transition retention | proposed | pending native acceptance |
| [0125](0125-descriptor-relative-ordinary-files-and-locks.md) | Descriptor-relative ordinary files and resource locks | proposed | pending |
| [0001](0001-standalone-products-and-shared-rust-foundations.md) | Standalone products and shared Rust foundations | proposed | pending |
| [0002](0002-common-product-cli-and-explicit-network-boundaries.md) | Common product CLI and explicit network boundaries | proposed | pending |
| [0003](0003-native-release-administration-and-separated-authority.md) | Native release administration and separated authority | proposed | pending |
| [0004](0004-typed-privilege-operations-and-plan-bundles.md) | One-shot authorization and bounded administrator sessions | proposed | pending |
| [0005](0005-rust-operational-language-and-platform-policy.md) | Rust operational language and platform policy | proposed | pending |
| [0006](0006-public-producer-private-consumer-direction.md) | Public producer and private consumer direction | proposed | pending |
| [0007](0007-provider-neutral-secret-operations.md) | Provider-neutral secret operations | proposed | pending |
| [0008](0008-trusted-hook-execution-context.md) | Trusted hook execution context | proposed | pending |
| [0009](0009-smart-workload-continuation-bindings.md) | Smart workload continuation bindings | proposed | pending |
| [0010](0010-cancellable-public-command-input.md) | Cancellable public command input | proposed | pending |
| [0011](0011-strict-authority-request-decoding.md) | Strict authority-request decoding | proposed | pending |
| [0012](0012-static-product-completion-rendering.md) | Static product completion rendering | proposed | pending |
| [0013](0013-compiler-intercept-maintenance-boundary.md) | Compiler intercept maintenance boundary | proposed | pending |
| [0014](0014-skills-sync-explicit-repair-transition.md) | Skills Sync explicit repair transition | proposed | pending |
| [0015](0015-dev-cache-read-only-root-observation.md) | Dev Cache read-only root observation | proposed | pending |
| [0016](0016-artifact-update-common-doctor-result.md) | Artifact Update common doctor result | proposed | pending |
| [0017](0017-binding-target-specific-resolution.md) | Binding target-specific resolution | proposed | pending |
| [0113](0113-exact-native-binding-identity-encoding.md) | Exact native binding identity encoding | proposed | pending |
| [0018](0018-journal-owned-initial-directory-publication.md) | Journal-owned initial-directory publication | proposed | pending |
| [0019](0019-truthful-common-update-mutation-results.md) | Truthful common update mutation results | proposed | pending |
| [0020](0020-separate-update-artifact-preparation.md) | Separate update artifact preparation | proposed | pending |
| [0021](0021-linux-atomic-document-durability.md) | Linux atomic-document durability | proposed | pending |
| [0022](0022-linux-public-regular-file-stdout.md) | Linux public regular-file stdout | proposed | pending |
| [0023](0023-explicit-installation-protocol-cutover.md) | Explicit installation-protocol cutover | proposed | pending |
| [0024](0024-linux-atomic-document-retirement.md) | Linux atomic-document retirement | proposed | pending |
| [0025](0025-product-authority-ledger-import.md) | Product-authority ledger import | proposed | pending |
| [0026](0026-local-update-mutation-preparation.md) | Local update mutation preparation | proposed | pending |
| [0027](0027-read-only-cutover-observations.md) | Read-only cutover observations | proposed | pending |
| [0028](0028-conditional-absent-installation-cutover.md) | Conditional absent-installation cutover | proposed | pending |
| [0030](0030-published-authority-upgrade-recovery.md) | Published-authority upgrade recovery | proposed | pending |
| [0032](0032-conditional-legacy-installation-cutover.md) | Conditional legacy-installation cutover | proposed | pending |
| [0033](0033-read-only-legacy-adoption-preflight.md) | Read-only legacy-adoption preflight | proposed | pending |
| [0034](0034-journaled-receiptless-protocol-adoption.md) | Journaled receipt-less protocol adoption | proposed | pending |
| [0037](0037-dev-auth-local-doctor-and-explicit-execution-results.md) | Dev Auth local doctor and explicit execution results | proposed | pending |
| [0038](0038-dev-auth-logical-resource-authority.md) | Dev Auth logical resource authority | proposed | pending |
| [0039](0039-dev-auth-versioned-workload-authority.md) | Dev Auth explicit v3 workload authority and native adaptation | proposed | pending |
| [0040](0040-dev-auth-logical-delivery-and-native-projections.md) | Dev Auth logical delivery and native child projections | proposed | pending |
| [0041](0041-dev-auth-enrollment-authorized-native-launch.md) | Dev Auth enrollment-authorized native workload launch | proposed | pending |
| [0042](0042-dev-auth-versioned-setup-authority.md) | Dev Auth schema-bound setup authority and destinations | proposed | pending |
| [0043](0043-dev-auth-setup-admission-exclusion.md) | Dev Auth setup admission exclusion and durable activation state | proposed | pending |
| [0044](0044-dev-auth-installed-candidate-recovery.md) | Dev Auth recovery from retained approval and installed candidate | proposed | pending |
| [0045](0045-dev-auth-legacy-rollback-exclusion.md) | Dev Auth native maintenance exclusion and full-generation protection | proposed | pending |
| [0046](0046-dev-auth-retiring-account-generation.md) | Dev Auth retiring-account inventory, retention and deactivation | proposed | pending |
| [0047](0047-identity-bound-document-removal.md) | Identity-bound Linux document removal and durable absence | proposed | pending |
| [0048](0048-dev-auth-restoration-direction-state.md) | Dev Auth durable restoration direction and inactive terminal state | proposed | pending |
| [0049](0049-dev-auth-user-generation-restoration.md) | Dev Auth retained user-generation restoration | proposed | pending |
| [0050](0050-dev-auth-integration-retirement-durability.md) | Dev Auth durable integration retirement ownership ordering | proposed | pending |
| [0051](0051-retained-activation-withdrawal.md) | Retained installation activation withdrawal | proposed | pending |
| [0052](0052-dev-auth-initial-installation-restoration.md) | Dev Auth initial user-installation absence restoration | proposed | pending |
| [0053](0053-existing-document-directory-authority.md) | Descriptor-bound documents in an existing directory | proposed | pending |
| [0054](0054-retained-privileged-launcher-restoration.md) | Dev Auth retained privileged launcher restoration | proposed | pending |
| [0055](0055-retained-setup-helper-restoration.md) | Dev Auth retained setup helper restoration | proposed | pending |
| [0056](0056-retained-strong-generation-documents.md) | Dev Auth retained strong-generation documents | proposed | pending |
| [0057](0057-retained-native-service-shutdown.md) | Dev Auth retained native service shutdown | proposed | pending |
| [0058](0058-existing-directory-symbolic-link-retirement.md) | Descriptor-bound symbolic-link retirement | proposed | pending |
| [0059](0059-retained-user-integration-retirement.md) | Dev Auth generation-bound user integration retirement | proposed | pending |
| [0060](0060-retained-forward-integration-retirement.md) | Retained integration retirement in forward setup | proposed | pending |
| [0061](0061-native-owner-workload-link-publication.md) | Native ownership of root-published workload links | proposed | pending |
| [0062](0062-explicit-symbolic-link-owner-authority.md) | Explicit symbolic-link owner authority | proposed | pending |
| [0063](0063-retained-legacy-workload-link-ownership.md) | Dev Auth retained legacy workload-link ownership | proposed | pending |
| [0064](0064-initial-strong-generation-withdrawal.md) | Dev Auth initial strong-generation withdrawal | proposed | pending |
| [0065](0065-prompt-free-user-enrollment-read.md) | Dev Auth prompt-free user enrollment reads | proposed | pending |
| [0066](0066-component-validation-and-admitted-provider-observation.md) | Dev Auth component validation and admitted provider observation | proposed | pending |
| [0067](0067-product-validation-of-retained-executables.md) | Product validation of retained executables | proposed | pending |
| [0068](0068-exact-binary-transition-recovery.md) | Exact binary-transition recovery | proposed | pending |
| [0069](0069-dev-auth-committed-binary-journal-settlement.md) | Dev Auth committed binary-journal settlement | proposed | pending |
| [0070](0070-bounded-open-artifact-observation.md) | Bounded open-artifact observation | proposed | pending |
| [0071](0071-fixed-setup-artifact-authority.md) | Fixed setup artifact authority | proposed | pending |
| [0072](0072-initial-product-receipt-recovery.md) | Dev Auth initial product receipt recovery | proposed | pending |
| [0073](0073-initial-staged-binary-forward-recovery.md) | Dev Auth initial staged-binary forward recovery | proposed | pending |
| [0074](0074-committed-upgrade-product-receipt-recovery.md) | Dev Auth committed upgrade product receipt recovery | proposed | pending |
| [0075](0075-staged-user-upgrade-forward-recovery.md) | Dev Auth staged user-only upgrade forward recovery | proposed | pending |
| [0076](0076-unstaged-user-upgrade-forward-recovery.md) | Dev Auth unstaged user-only upgrade forward recovery | proposed | pending |
| [0077](0077-unstaged-initial-user-installation-recovery.md) | Dev Auth unstaged initial user-only installation recovery | proposed | pending |
| [0078](0078-complete-strong-candidate-receipt-recovery.md) | Dev Auth complete strong-candidate receipt recovery | proposed | pending |
| [0079](0079-retained-strong-helper-completion.md) | Dev Auth retained strong helper completion | proposed | pending |
| [0080](0080-retained-strong-system-definition-completion.md) | Dev Auth retained strong system-definition completion | proposed | pending |
| [0081](0081-retained-strong-launcher-completion.md) | Dev Auth retained strong launcher completion | proposed | pending |
| [0082](0082-retained-strong-binary-forward-recovery.md) | Dev Auth retained strong binary forward recovery | proposed | pending |
| [0083](0083-conditional-document-directory-preparation.md) | Conditional document-directory preparation | proposed | pending |
| [0084](0084-native-setup-exclusion-across-broker-and-maintenance.md) | Native setup exclusion across broker and maintenance | proposed | pending |
| [0085](0085-linux-workload-lifecycle-and-public-restoration.md) | Linux workload lifecycle and public restoration | proposed | pending |
| [0091](0091-dev-cache-stable-volume-repair.md) | Dev Cache stable volume evidence and automatic device-number repair | proposed | pending |
| [0092](0092-existing-public-command-directory-mode.md) | Update All preserves owned public command directory mode | proposed | pending |
| [0093](0093-read-only-cache-root-intercept-fallback.md) | Dev Cache falls back to original tools when the selected root becomes read-only | proposed | pending |
| [0094](0094-reusable-bounded-maintenance-sessions.md) | Reusable bounded Linux maintenance sessions | proposed | pending |
| [0095](0095-standalone-receipt-install-maintenance.md) | Standalone receipt-bound maintenance adapter | proposed | pending |

Product-scoped records remain with their product. The existing [Update All ADR series](../../crates/update-all/docs/adr/README.md) remains authoritative for Update All decisions until an applicable record is explicitly superseded.

`proposed` plus `verification: pending` means implementation or acceptance remains incomplete. `accepted` requires `verification: verified`. A material change to an accepted decision requires a new numbered record and a replacement link; accepted decisions are not silently rewritten.

| [0086](0086-local-cache-workspace-discovery.md) | Local cache workspace discovery without Git execution | proposed | pending |
| [0087](0087-linux-launcher-path-dispatch.md) | Linux launcher path dispatch | proposed | pending |
| [0088](0088-consumed-inherited-command-supervision.md) | Consumed inherited-command supervision | proposed | pending |

| [0096](0096-producer-neutral-native-receipt-qualification.md) | Producer-neutral native receipt qualification | proposed | pending |

| [0097](0097-versioned-config-only-reconciliation.md) | Versioned config-only reconciliation | proposed | pending |
| [0098](0098-linux-private-authority-filesystem-custody.md) | Linux private-authority filesystem custody | proposed | pending |
| [0099](0099-explicit-native-container-build-cache.md) | Explicit native container build-cache scope (availability superseded by 0104) | proposed | pending |
| [0100](0100-nonblocking-cache-observation-and-setup.md) | Nonblocking cache observation and routed setup | proposed | pending |
| [0102](0102-dev-cache-scoped-status-and-single-pass-report.md) | Dev Cache scoped status and single-pass space observation | proposed | pending |
| [0103](0103-dev-cache-indexed-gc-size-observation.md) | Dev Cache indexed GC size observation | proposed | pending |
| [0104](0104-dev-cache-experimental-native-cache-gate.md) | Default-off experimental native cache | proposed | pending |

| [0105](0105-retained-cargo-final-outputs.md) | Opt-in retained Cargo final-output routing | proposed | pending |
| [0106](0106-dev-cache-bounded-catalog-inventory.md) | Bounded read-only resource catalog inventory | proposed | pending |
| [0107](0107-owner-linked-cargo-orphan-gc.md) | Owner-linked Cargo orphan collection | proposed | pending |

| [0114](0114-admitted-value-free-resource-metadata.md) | Admitted value-free resource metadata | proposed | pending |

| [0118](0118-consumed-native-command-graphs.md) | Consumed native command graphs | proposed | pending |

| [0115](0115-native-administrator-grants-with-maintenance-compatibility.md) | Native administrator grants with maintenance compatibility | proposed | pending |

| [0116](0116-retained-grant-setup-and-explicit-empty-native-files.md) | Retained grant setup and explicit empty native files | proposed | pending |

| [0117](0117-deployment-selected-binding-source-lifecycle.md) | Deployment-selected binding source lifecycle and code trust | proposed | pending |

| [0119](0119-bounded-grant-output-and-native-launch-activation.md) | Bounded grant output and native launch activation | proposed | pending |

| [0120](0120-setup-owned-updates-and-preserving-maintenance.md) | Setup-owned updates and preserving maintenance | proposed | pending |

| [0121](0121-terminal-command-graph-custody.md) | Foreground terminal command graph custody | proposed | pending |
| [0122](0122-exact-plan-node-identity-and-streams.md) | Exact plan node identity and streams | proposed | pending |
| [0123](0123-completion-intercept-passthrough.md) | Native completion intercept passthrough | proposed | pending |
| [0124](0124-explicit-pending-update-recovery.md) | Explicit pending update recovery | proposed | pending |
| [0126](0126-owned-version-retention-pins.md) | Owned version retention pins | proposed | pending |
| [0127](0127-active-workload-root-coordination.md) | Active workload root coordination | proposed | pending |
| [0128](0128-sync-configs-fatal-run-diagnostics.md) | SyncConfigs closed fatal-run diagnostics | proposed | pending |
| [0129](0129-independent-file-publication-contracts.md) | Independent file publication contracts | proposed | pending |
| [0131](0131-authenticated-native-workload-stdio-handoff.md) | Authenticated native workload standard-stream handoff | proposed | pending |

| [0132](0132-admission-before-public-signing-input.md) | Admission before public signing input | proposed | pending |
| [0133](0133-native-account-workstation-config-authority.md) | Native-account workstation configuration authority | proposed | pending |
| [0134](0134-provider-neutral-operation-only-ssh-signing.md) | Provider-neutral operation-only signing | proposed | pending |
