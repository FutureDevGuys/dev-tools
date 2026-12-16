//! Product-owned verification compatibility for the published signer bootstrap.
use anyhow::{bail, Result};
pub(super) use dev_tools_release::build_unsigned_product_manifest as construct;

pub(super) fn accepted_schemas(product: &str) -> Vec<String> {
    let mut schemas = vec!["dev-tools-product-v2".into()];
    if product == "dev-auth" {
        schemas.push("dev-auth-product-v2".into());
    }
    schemas
}

pub(super) fn require_publishable(product: &str, version: &str, schema: &str) -> Result<()> {
    if schema == "dev-tools-product-v2"
        || (product == "dev-auth" && version == "0.3.11" && schema == "dev-auth-product-v2")
    {
        Ok(())
    } else {
        bail!("product manifest has an unsupported publication contract outside the one-release signer bootstrap policy")
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct WindowsBuild<'a> {
    pub product: &'a str,
    pub version: &'a str,
    pub source_commit: &'a str,
    pub length: u64,
    pub sha256: &'a str,
}

// Add an exact build only after independent reproduction and native acceptance (ADR 0148).
const ACCEPTED_WINDOWS_BUILDS: &[WindowsBuild<'static>] = &[
    WindowsBuild {
        product: "update-all",
        version: "0.1.23",
        source_commit: "58d90e6105162d1812246bd7bd4bd8bd0027db30",
        length: 10_629_120,
        sha256: "62cab0c41810531cfce85f22d517183a814346497ec7d424d5632b4049490edb",
    },
    WindowsBuild {
        product: "update-all",
        version: "0.1.24",
        source_commit: "ca5c9308b6b416c370e2412e54a42f61b44f9c97",
        length: 10_681_344,
        sha256: "59bb2b11bf1bded1d2cc06f3f1f1a8dcd2dc1253460c56713a60d0cb45188dbc",
    },
    WindowsBuild {
        product: "update-all",
        version: "0.1.25",
        source_commit: "b3575f4e261c4dfbbe8c0523924159741ff8aa59",
        length: 10_734_592,
        sha256: "57eaf03e2ebd24d905aba97cff80afe8e01a61352e8c723ab8e2600ec7993516",
    },
    WindowsBuild {
        product: "update-all",
        version: "0.1.26",
        source_commit: "fefe1f00c75a66f9c9906440e039ce71fb5cf011",
        length: 10_756_096,
        sha256: "97e4db9b90efdbde0e2f62f9882025b543c519e24557d0819edcbcde7de66772",
    },
    WindowsBuild {
        product: "sync-configs",
        version: "0.4.1",
        source_commit: "58d90e6105162d1812246bd7bd4bd8bd0027db30",
        length: 5_355_520,
        sha256: "6a15a5452417b24b120628dc84f460c37f446d3fa116ef2e888e5574af30ccde",
    },
];

pub(super) fn require_windows_acceptance(build: WindowsBuild<'_>) -> Result<()> {
    if !ACCEPTED_WINDOWS_BUILDS.contains(&build) {
        bail!("Windows artifact lacks reviewed reproduction and native acceptance");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dev_tools_release::{ManifestArtifact, ProductManifestSpec};

    #[test]
    fn admission_binds_every_field_of_the_reproduced_windows_build() {
        let accepted = || WindowsBuild {
            product: "update-all",
            version: "0.1.23",
            source_commit: "58d90e6105162d1812246bd7bd4bd8bd0027db30",
            length: 10_629_120,
            sha256: "62cab0c41810531cfce85f22d517183a814346497ec7d424d5632b4049490edb",
        };
        require_windows_acceptance(accepted()).unwrap();
        let current = || WindowsBuild {
            product: "update-all",
            version: "0.1.26",
            source_commit: "fefe1f00c75a66f9c9906440e039ce71fb5cf011",
            length: 10_756_096,
            sha256: "97e4db9b90efdbde0e2f62f9882025b543c519e24557d0819edcbcde7de66772",
        };
        require_windows_acceptance(current()).unwrap();
        assert!(require_windows_acceptance(WindowsBuild {
            sha256: "d0e62aabb7ca67f7d95121856306fdf68012bdc39f2a383d012caaa320b7f4a0",
            ..current()
        })
        .is_err());
        assert!(require_windows_acceptance(WindowsBuild {
            sha256: accepted().sha256,
            ..current()
        })
        .is_err());
        for changed in [
            WindowsBuild {
                product: "sync-configs",
                ..accepted()
            },
            WindowsBuild {
                version: "0.1.24",
                ..accepted()
            },
            WindowsBuild {
                source_commit: "2cdc2a0b106e3aeedb4eb5c39aa52d83383c4c45",
                ..accepted()
            },
            WindowsBuild {
                length: 10_629_121,
                ..accepted()
            },
            WindowsBuild {
                sha256: "6a15a5452417b24b120628dc84f460c37f446d3fa116ef2e888e5574af30ccde",
                ..accepted()
            },
        ] {
            assert!(require_windows_acceptance(changed).is_err());
        }
    }

    #[test]
    fn legacy_publication_is_limited_to_exact_bootstrap_identity() {
        assert!(require_publishable("dev-auth", "0.3.11", "dev-auth-product-v2").is_ok());
        for (product, version, schema) in [
            ("dev-auth", "0.3.10", "dev-auth-product-v2"),
            ("dev-auth", "0.3.12", "dev-auth-product-v2"),
            ("dev-auth", "0.3.11+other", "dev-auth-product-v2"),
            ("update-all", "0.3.11", "dev-auth-product-v2"),
            ("dev-auth", "0.3.11", "dev-tools-product-v1"),
        ] {
            assert!(require_publishable(product, version, schema).is_err());
        }
    }

    #[test]
    fn construction_never_emits_the_retired_bootstrap_format() {
        for (product, version, schema) in [
            ("dev-auth", "0.3.11", "dev-tools-product-v2"),
            ("dev-auth", "0.3.12", "dev-tools-product-v2"),
            ("dev-auth", "0.3.10", "dev-tools-product-v2"),
            ("update-all", "0.3.11", "dev-tools-product-v2"),
        ] {
            let spec = ProductManifestSpec {
                product: product.into(), version: version.into(), generation: 31,
                source_commit: "a".repeat(40),
                artifacts: vec![ManifestArtifact {
                    target: "linux-x86_64".into(),
                    url: format!("https://github.com/FutureDevGuys/dev-tools/releases/download/{product}%2Fv{version}/{product}-{version}-linux-x86_64"),
                    length: 10, sha256: "b".repeat(64),
                }],
            };
            let bytes = construct(&spec).unwrap();
            let identity = dev_tools_release::validate_unsigned_product_manifest(&bytes).unwrap();
            assert_eq!(identity.schema, schema);
            let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                document["source_commit"].as_str(),
                Some(spec.source_commit.as_str())
            );
        }
    }
}
