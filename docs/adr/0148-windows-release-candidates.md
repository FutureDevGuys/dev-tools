---
authority: canonical
owner: dev-tools
---

# ADR 0148: Windows release candidates for Update All and SyncConfigs

status: proposed
verification: standalone Windows binaries reproduced, signed sets compared and public downloads verified

## Decision

Build Windows x86-64 candidates on Windows with MSVC. Both binaries compile a shared, dependency-free `.res` writer into their Cargo build scripts. It embeds a package-derived VERSIONINFO resource and an application manifest with the `asInvoker` execution level.

Keep signing and publication on the admitted Linux release host. Extend the existing set constructor to stage independently reproduced Windows candidates supplied by the release operator, then bind them alongside the locally built Linux executables in the product's existing source-bound manifest. The release administrator admits an exact Windows build only after two independent builds of the approved commit agree and the native product acceptance suite passes. Record the run references and evidence in the change adding the product, version, commit, length and SHA-256 to `ACCEPTED_WINDOWS_BUILDS`. Build the release administrator from that later reviewed revision and select the original approved commit as the product source. No caller-supplied path, digest, flag or signed manifest can authorize an unlisted candidate. Both manifest construction paths check the measured artifact identity before invoking the signer. Publication repeats the check after authenticating the local bytes and before contacting the provider. The constructor verifies the signed set against the staged bytes and reports that the set includes externally built inputs. Publication accepts only registered product-target pairs and authenticates the exact file set and every anonymously downloaded asset.

## Verification

Compare the generated resources with equivalent `llvm-rc` output byte for byte. Windows CI checks that the actual MSVC executables expose the embedded resources and runs each packaged program against private inputs. Release conformance exercises signing, exact-set verification, and publication with both targets, including rejection of missing, tampered, and unsupported assets.

## Runtime acceptance

Before the first Windows-bearing release, run the product standard's native qualification and reproduce the complete release set. Update All's Windows workload can run from a standalone executable with Windows task selection. Managed Dev Tools update and rollback commands return unsupported on Windows until the native installation authority is accepted. SyncConfigs must pass its native custody and replacement checks before claiming Windows support.

## Standalone acceptance for 58d90e6

[Push build](https://github.com/FutureDevGuys/dev-tools/actions/runs/48903343466) and [independent dispatch](https://github.com/FutureDevGuys/dev-tools/actions/runs/48903351502) built `58d90e6105162d1812246bd7bd4bd8bd0027db30` with Rust 1.100.1 on fresh Windows Server 2025 runners. Both jobs checked packaged identity, manifests, resources and behavior, and ran the Windows task, transaction, overlay and standalone tests. Each downloaded archive matched its provider digest. Both extracted file sets matched byte for byte.

| Windows x86-64 product | Bytes | SHA-256 |
| --- | ---: | --- |
| Update All 0.1.23 | 10629120 | `62cab0c41810531cfce85f22d517183a814346497ec7d424d5632b4049490edb` |
| SyncConfigs 0.4.1 | 5355520 | `6a15a5452417b24b120628dc84f460c37f446d3fa116ef2e888e5574af30ccde` |

The same digests were checked on a native Windows desktop before execution under a restricted non-administrator token. In a disposable directory with spaces, both programs activated from an earlier candidate, rolled back to that candidate and activated again. The externally managed file replacements verified both build identities and the restored byte digests. Update All initialized and validated configuration, completed the selected local task and stopped a timed-out nested command before its delayed write. Managed updates remain unsupported.

JSON and TOML overlays preserved local fields, the owner and permissions, including a protected DACL. Repeats left timestamps alone and check mode passed. Two cooperating writers preserved both edits after retry. A changed file and a substituted file during contention were each preserved with exit 1. The retained recovery journal had a protected owner-only DACL with one explicit grant. After forced process termination during staging, a retry completed the interrupted operation. As documented in the [overlay contract](../sync-configs.md), external editors must be quiescent during publication. An external write between final validation and rename is outside the cooperating-writer guarantee.

This admission covers only these standalone executables. Two independently constructed signed release sets compared equal. Publication and a separate verification pass checked anonymous downloads of [Update All 0.1.23](https://github.com/FutureDevGuys/dev-tools/releases/tag/update-all%2Fv0.1.23) at generation 24 and [SyncConfigs 0.4.1](https://github.com/FutureDevGuys/dev-tools/releases/tag/sync-configs%2Fv0.4.1) at generation 20. The downloaded Windows files matched the digests above.

## Standalone Update All acceptance for ca5c930

The [push build on its second attempt](https://github.com/FutureDevGuys/dev-tools/actions/runs/49139376902/attempts/2) and [independent dispatch](https://github.com/FutureDevGuys/dev-tools/actions/runs/49139393715) built commit `ca5c9308b6b416c370e2412e54a42f61b44f9c97`. Both used Rust 1.100.1 on Windows Server 2025 (`windows-2025-vs2026`) and passed Windows resource, identity, smoke and native contract checks. The two downloaded Update All 0.1.24 executables compared byte for byte at 10,681,344 bytes with SHA-256 `59bb2b11bf1bded1d2cc06f3f1f1a8dcd2dc1253460c56713a60d0cb45188dbc`. The [first push attempt](https://github.com/FutureDevGuys/dev-tools/actions/runs/49139376902/attempts/1) timed out without capturing the PowerShell child startup marker. The same test passed on the unchanged revision in both successful runs.

On a Windows desktop with a restricted token, a temporary installation with spaces in its path switched from verified 0.1.23 to the candidate, back to 0.1.23 and again to the candidate. Each replacement matched its expected digest and version. The candidate reported the clean source revision and MSVC target, initialized and strictly validated a fresh configuration, and ran one selected local task. A nested command wrote a startup marker before its one-second timeout. The run reported failure with a timeout and exit 1, and the delayed write was absent after six seconds. This qualifies standalone use only.

Two independently constructed signed sets for [Update All 0.1.24](https://github.com/FutureDevGuys/dev-tools/releases/tag/update-all%2Fv0.1.24), generation 25, passed verification and exact comparison. Publication verified the public downloads. The standalone Windows executable matches the build above.

## Standalone Update All acceptance for b3575f4

The [push run](https://github.com/FutureDevGuys/dev-tools/actions/runs/49750717846) and [independent dispatch](https://github.com/FutureDevGuys/dev-tools/actions/runs/49750723641) built the exact signed `b3575f4e261c4dfbbe8c0523924159741ff8aa59` source with Rust 1.100.1 on fresh Windows Server 2025 runners (image `win25-vs2026 20261207.335.1`). Both jobs passed native task and overlay suites, verified resource and application manifests, and exercised the packaged executable against temporary configuration. The downloaded Update All 0.1.25 Windows executables matched byte-for-byte: 10,734,592 bytes, SHA-256 `57eaf03e2ebd24d905aba97cff80afe8e01a61352e8c723ab8e2600ec7993516`.

A [separate native Windows qualification run](https://github.com/FutureDevGuys/dev-tools/actions/runs/49752170796) verified those exact packaged bytes and their embedded version/source/target, and then drove the public `plan` entry point from a disposable path containing spaces. It observed a partial plan, an unresolved executable probe and unknown freshness, with no probe marker, task marker, run artifact or UI preference. Ordinary execution with the same configuration subsequently produced both markers and a settled task in the persisted report. This is native standalone evidence, not a claim that the candidate was installed or exercised on a restricted-token physical desktop. Managed Windows updates remain unsupported. Linux signed-set reproduction, publication and installed acceptance remain separate gates.


## Standalone Update All acceptance for fefe1f0

The [paired qualification dispatch](https://github.com/FutureDevGuys/dev-tools/actions/runs/49844839045) used two independent, fresh Windows Server 2025 jobs ([candidate a](https://github.com/FutureDevGuys/dev-tools/actions/runs/49844839045/job/153587890098), [candidate b](https://github.com/FutureDevGuys/dev-tools/actions/runs/49844839045/job/153587890583)). Both checked out approved signed product source `fefe1f00c75a66f9c9906440e039ce71fb5cf011`, using image `win25-vs2026 20261213.340.1`, pinned Rust 1.100.1 and the standard locked MSVC build, application resource/manifest verification, packaged standalone task and native task/overlay tests. The signed qualification workflow commit was `1e27c28921d69dfebe32dfc47eb762771669321e` on a temporary branch, not the product source. GitHub retained independent archives (IDs `17021073558` and `17023081893`). Both archived provider digests and per-job receipts verified, and the Update All 0.1.26 executables matched byte-for-byte: 10,756,096 bytes, SHA-256 `97e4db9b90efdbde0e2f62f9882025b543c519e24557d0819edcbcde7de66772`.

The identical candidate also appeared in the [earlier exact-image dispatch](https://github.com/FutureDevGuys/dev-tools/actions/runs/49841654874). The earlier [different-image push](https://github.com/FutureDevGuys/dev-tools/actions/runs/49841471029) passed tests but produced different PE bytes and is not admitted. This entry qualifies standalone Windows use only; Linux native service-policy acceptance, signed set reproduction, publication and managed installation remain separate gates.
