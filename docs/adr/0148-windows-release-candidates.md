---
authority: canonical
owner: dev-tools
---

# ADR 0148: Windows release candidates for Update All and SyncConfigs

status: proposed
verification: pending

## Decision

Build Windows x86-64 candidates on Windows with MSVC. Both binaries compile a shared, dependency-free `.res` writer into their Cargo build scripts. It embeds a package-derived VERSIONINFO resource and an application manifest with the `asInvoker` execution level.

Keep signing and publication on the admitted Linux release host. Extend the existing set constructor to stage independently reproduced Windows candidates supplied by the release operator, then bind them alongside the locally built Linux executables in the product's existing source-bound manifest. The release administrator admits an exact Windows build only after two independent builds of the approved commit agree and the native product acceptance suite passes. Record the run references and evidence in the change adding the product, version, commit, length and SHA-256 to `ACCEPTED_WINDOWS_BUILDS`. Build the release administrator from that later reviewed revision and select the original approved commit as the product source. No caller-supplied path, digest, flag or signed manifest can authorize an unlisted candidate. Both manifest construction paths check the measured artifact identity before invoking the signer. Publication repeats the check after authenticating the local bytes and before contacting the provider. The constructor verifies the signed set against the staged bytes and reports that the set includes externally built inputs. Publication accepts only registered product-target pairs and authenticates the exact file set and every anonymously downloaded asset.

## Verification

Compare the generated resources with equivalent `llvm-rc` output byte for byte. Windows CI checks that the actual MSVC executables expose the embedded resources and runs each packaged program against private inputs. Release conformance exercises signing, exact-set verification, and publication with both targets, including rejection of missing, tampered, and unsupported assets.

## Runtime acceptance

Before the first Windows-bearing release, run the product standard's native qualification and reproduce the complete release set. Update All's Windows workload can run from a standalone executable with Windows task selection. Managed Dev Tools update and rollback commands return unsupported on Windows until the native installation authority is accepted. SyncConfigs must pass its native custody and replacement checks before claiming Windows support.
