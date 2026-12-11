use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use dev_tools_release::{
    accept_verified_release, build_signed_envelope, build_unsigned_crate_set,
    build_unsigned_product_manifest, build_unsigned_root_document, fetch_https,
    latest_product_release, release_key_id, root_key_id, select_stable_release_assets,
    select_stable_release_assets_with_fallback, validate_unsigned_product_manifest,
    validate_unsigned_release_document, verify_artifact_bytes, verify_crate_package_bytes,
    verify_crate_set_metadata, verify_release_bytes, verify_release_metadata, ArtifactUrlPolicy,
    CratePackageSpec, CrateSetAuthority, CrateSetMetadata, CrateSetSpec, EnvelopeSignature,
    HttpsPolicy, ManifestArtifact, ProductManifestSpec, ReleaseAuthority, ReleaseBundle,
    ReleaseMetadata, ReleaseState, RootDocumentSpec, RootReleaseKey,
};
#[cfg(unix)]
use dev_tools_release::{
    accept_verified_release_at, cache_verified_release, load_cached_release, load_release_state_at,
    observe_cached_release,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{symlink, MetadataExt};
use std::time::Duration;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn located_https_public_boundary_rejects_invalid_authority_without_io() {
    let policy = HttpsPolicy {
        allowed_hosts: BTreeSet::from(["example.test".into()]),
        max_redirects: 2,
        timeout: Duration::from_secs(1),
        user_agent: "test".into(),
    };
    for url in [
        "http://example.test/feed",
        "https://untrusted.test/feed",
        "https://user@example.test/feed",
        "https://example.test/feed#fragment",
    ] {
        assert!(dev_tools_release::fetch_located_conditional_https(
            url,
            &policy,
            1024,
            &dev_tools_release::HttpsValidators::default()
        )
        .is_err());
    }
    assert_eq!(
        dev_tools_release::resolve_https_reference(
            "https://example.test/releases/feed",
            "../app.zip"
        )
        .unwrap(),
        "https://example.test/app.zip"
    );
}

#[test]
fn unsigned_manifest_validation_requires_canonical_stable_release_contract() {
    let manifest = json!({
        "schema": "dev-auth-product-v2",
        "product": "dev-auth",
        "generation": 17,
        "version": "0.3.6",
        "source_commit": "a".repeat(40),
        "engine_protocol": 1,
        "artifacts": {
            "linux-x86_64": {
                "url": "https://github.com/FutureDevGuys/dev-tools/releases/download/dev-auth%2Fv0.3.6/dev-auth-0.3.6-linux-x86_64",
                "length": 42,
                "sha256": "b".repeat(64),
            }
        }
    });
    let canonical = serde_jcs::to_vec(&manifest).unwrap();
    let parsed = validate_unsigned_product_manifest(&canonical).unwrap();
    assert_eq!(parsed.product, "dev-auth");
    assert_eq!(parsed.generation, 17);

    let noncanonical = serde_json::to_vec_pretty(&manifest).unwrap();
    assert!(validate_unsigned_product_manifest(&noncanonical).is_err());
    let mut arbitrary = manifest;
    arbitrary["schema"] = Value::String("arbitrary-document".into());
    assert!(validate_unsigned_product_manifest(&serde_jcs::to_vec(&arbitrary).unwrap()).is_err());
}

#[test]
fn shared_builder_is_the_canonical_source_bound_manifest_authority() {
    let bytes = build_unsigned_product_manifest(&ProductManifestSpec {
        product: "release-admin".into(),
        generation: 7,
        version: "1.2.3".into(),
        source_commit: "a".repeat(40),
        artifacts: vec![
            ManifestArtifact {
                target: "linux-x86_64".into(),
                url: "https://github.com/FutureDevGuys/dev-tools/releases/download/release-admin%2Fv1.2.3/release-admin-1.2.3-linux-x86_64".into(),
                length: 41,
                sha256: "b".repeat(64),
            },
            ManifestArtifact {
                target: "windows-x86_64".into(),
                url: "https://github.com/FutureDevGuys/dev-tools/releases/download/release-admin%2Fv1.2.3/release-admin-1.2.3-windows-x86_64.exe".into(),
                length: 42,
                sha256: "c".repeat(64),
            },
        ],
    })
    .expect("build canonical manifest");

    assert_eq!(
        bytes,
        br#"{"artifacts":{"linux-x86_64":{"length":41,"sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","url":"https://github.com/FutureDevGuys/dev-tools/releases/download/release-admin%2Fv1.2.3/release-admin-1.2.3-linux-x86_64"},"windows-x86_64":{"length":42,"sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","url":"https://github.com/FutureDevGuys/dev-tools/releases/download/release-admin%2Fv1.2.3/release-admin-1.2.3-windows-x86_64.exe"}},"engine_protocol":1,"generation":7,"product":"release-admin","schema":"dev-tools-product-v2","source_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":"1.2.3"}"#
    );
    assert_eq!(
        validate_unsigned_product_manifest(&bytes)
            .expect("validate builder output")
            .product,
        "release-admin"
    );

    let duplicate = ProductManifestSpec {
        product: "release-admin".into(),
        generation: 7,
        version: "1.2.3".into(),
        source_commit: "a".repeat(40),
        artifacts: vec![
            ManifestArtifact {
                target: "linux-x86_64".into(),
                url: "https://example.invalid/one".into(),
                length: 1,
                sha256: "b".repeat(64),
            },
            ManifestArtifact {
                target: "linux-x86_64".into(),
                url: "https://example.invalid/two".into(),
                length: 1,
                sha256: "c".repeat(64),
            },
        ],
    };
    assert!(build_unsigned_product_manifest(&duplicate).is_err());
}

#[test]
fn crate_set_builder_and_verifier_bind_exact_packages_to_reviewed_source() {
    let root_key = SigningKey::from_bytes(&[7; 32]);
    let release_key = SigningKey::from_bytes(&[9; 32]);
    let release_id = release_key_id(&hex(&release_key.verifying_key().to_bytes())).unwrap();
    let unsigned_root = build_unsigned_root_document(&RootDocumentSpec {
        generation: 4,
        release_keys: vec![RootReleaseKey {
            public_key: hex(&release_key.verifying_key().to_bytes()),
            revoked: false,
        }],
    })
    .unwrap();
    let root = build_signed_envelope(
        &unsigned_root,
        &[EnvelopeSignature {
            key_id: root_key_id(&hex(&root_key.verifying_key().to_bytes())).unwrap(),
            signature: root_key.sign(&unsigned_root).to_bytes().to_vec(),
        }],
    )
    .unwrap();
    let command = b"command crate bytes";
    let product = b"product crate bytes";
    let source_commit = "a".repeat(40);
    let unsigned = build_unsigned_crate_set(&CrateSetSpec {
        generation: 1,
        source_commit: source_commit.clone(),
        registry: "crates-io".into(),
        packages: vec![
            CratePackageSpec {
                name: "dev-tools-product".into(),
                version: "0.1.0".into(),
                length: product.len() as u64,
                sha256: format!("{:x}", Sha256::digest(product)),
            },
            CratePackageSpec {
                name: "dev-tools-command".into(),
                version: "0.1.0".into(),
                length: command.len() as u64,
                sha256: format!("{:x}", Sha256::digest(command)),
            },
        ],
    })
    .unwrap();
    assert_eq!(
        unsigned,
        format!(
            "{{\"authority\":\"dev-tools-shared-crates\",\"generation\":1,\"packages\":{{\"dev-tools-command\":{{\"length\":{},\"sha256\":\"{:x}\",\"version\":\"0.1.0\"}},\"dev-tools-product\":{{\"length\":{},\"sha256\":\"{:x}\",\"version\":\"0.1.0\"}}}},\"registry\":\"crates-io\",\"schema\":\"dev-tools-crate-set-v1\",\"source_commit\":\"{}\"}}",
            command.len(),
            Sha256::digest(command),
            product.len(),
            Sha256::digest(product),
            source_commit
        )
        .as_bytes()
    );
    let identity = validate_unsigned_release_document(&unsigned).unwrap();
    assert_eq!(identity.authority, "dev-tools-shared-crates");
    assert_eq!(identity.schema, "dev-tools-crate-set-v1");
    let manifest = build_signed_envelope(
        &unsigned,
        &[EnvelopeSignature {
            key_id: release_id,
            signature: release_key.sign(&unsigned).to_bytes().to_vec(),
        }],
    )
    .unwrap();
    let verified = verify_crate_set_metadata(
        &CrateSetMetadata { root, manifest },
        &CrateSetAuthority {
            trusted_root_key: hex(&root_key.verifying_key().to_bytes()),
            registry: "crates-io".into(),
            source_commit: source_commit.clone(),
        },
    )
    .unwrap();
    assert_eq!(verified.packages.len(), 2);
    verify_crate_package_bytes(&verified, "dev-tools-command", "0.1.0", command).unwrap();
    assert!(verify_crate_package_bytes(&verified, "dev-tools-command", "0.1.0", product).is_err());
}

#[test]
fn crate_set_contract_rejects_duplicates_prereleases_and_unknown_documents() {
    let package = CratePackageSpec {
        name: "dev-tools-command".into(),
        version: "0.1.0".into(),
        length: 3,
        sha256: "b".repeat(64),
    };
    let mut duplicate = package.clone();
    duplicate.sha256 = "c".repeat(64);
    assert!(build_unsigned_crate_set(&CrateSetSpec {
        generation: 1,
        source_commit: "a".repeat(40),
        registry: "crates-io".into(),
        packages: vec![package.clone(), duplicate],
    })
    .is_err());
    let mut prerelease = package;
    prerelease.version = "0.1.0-alpha.1".into();
    assert!(build_unsigned_crate_set(&CrateSetSpec {
        generation: 1,
        source_commit: "a".repeat(40),
        registry: "crates-io".into(),
        packages: vec![prerelease],
    })
    .is_err());
    let wrong_authority = serde_jcs::to_vec(&json!({
        "schema": "dev-tools-crate-set-v1",
        "authority": "dev-auth",
        "generation": 1,
        "source_commit": "a".repeat(40),
        "registry": "crates-io",
        "packages": {"dev-tools-command": {
            "version": "0.1.0",
            "length": 3,
            "sha256": "b".repeat(64),
        }},
    }))
    .unwrap();
    assert!(validate_unsigned_release_document(&wrong_authority).is_err());
    assert!(validate_unsigned_release_document(br#"{\"schema\":\"unknown\"}"#).is_err());
}

#[test]
fn shared_root_builder_sorts_keys_and_emits_one_canonical_envelope() {
    let root_key = SigningKey::from_bytes(&[7; 32]);
    let first_release = SigningKey::from_bytes(&[8; 32]);
    let second_release = SigningKey::from_bytes(&[9; 32]);
    let unsigned = build_unsigned_root_document(&RootDocumentSpec {
        generation: 3,
        release_keys: vec![
            RootReleaseKey {
                public_key: hex(&second_release.verifying_key().to_bytes()),
                revoked: false,
            },
            RootReleaseKey {
                public_key: hex(&first_release.verifying_key().to_bytes()),
                revoked: true,
            },
        ],
    })
    .expect("build root payload");
    let signed = build_signed_envelope(
        &unsigned,
        &[EnvelopeSignature {
            key_id: root_key_id(&hex(&root_key.verifying_key().to_bytes())).unwrap(),
            signature: root_key.sign(&unsigned).to_bytes().to_vec(),
        }],
    )
    .expect("build signed root");
    let value: Value = serde_json::from_slice(&signed).expect("root envelope JSON");
    let keys = value["signed"]["release_keys"]
        .as_array()
        .expect("release keys");
    assert!(keys[0]["key_id"].as_str() < keys[1]["key_id"].as_str());
    assert_eq!(
        keys[1]["key_id"],
        release_key_id(&hex(&second_release.verifying_key().to_bytes())).unwrap()
    );
    assert_eq!(signed.last(), Some(&b'\n'));
}

fn signed(value: Value, key_id: &str, key: &SigningKey) -> Vec<u8> {
    let canonical = serde_jcs::to_vec(&value).unwrap();
    serde_json::to_vec(&json!({
        "signed": value,
        "signatures": [{
            "key_id": key_id,
            "signature": BASE64.encode(key.sign(&canonical).to_bytes()),
        }],
    }))
    .unwrap()
}

fn release_fixture(
    product: &str,
    schema: &str,
    source_commit: Option<&str>,
    target: &str,
    artifact_url: &str,
    artifact_url_policy: ArtifactUrlPolicy,
) -> (ReleaseBundle, ReleaseAuthority) {
    let root_key = SigningKey::from_bytes(&[7; 32]);
    let release_key = SigningKey::from_bytes(&[9; 32]);
    let release_id = release_key_id(&hex(&release_key.verifying_key().to_bytes())).unwrap();
    let root = signed(
        json!({
            "schema": "dev-tools-root-v1",
            "generation": 3,
            "release_keys": [{
                "key_id": release_id.clone(),
                "public_key": hex(&release_key.verifying_key().to_bytes()),
                "revoked": false,
            }],
        }),
        "root-test",
        &root_key,
    );
    let artifact = b"signed product fixture".to_vec();
    let mut manifest = json!({
        "schema": schema,
        "product": product,
        "generation": 11,
        "version": "1.2.3",
        "engine_protocol": 1,
        "artifacts": {
            target: {
                "url": artifact_url,
                "length": artifact.len(),
                "sha256": format!("{:x}", Sha256::digest(&artifact)),
            }
        },
    });
    if let Some(commit) = source_commit {
        manifest["source_commit"] = Value::String(commit.into());
    }
    let manifest = signed(manifest, &release_id, &release_key);
    (
        ReleaseBundle {
            root,
            manifest,
            artifact,
        },
        ReleaseAuthority {
            trusted_root_key: hex(&root_key.verifying_key().to_bytes()),
            product: product.into(),
            accepted_manifest_schemas: vec![schema.into()],
            target: target.into(),
            artifact_url: artifact_url_policy,
            require_source_commit: source_commit.is_some(),
            engine_protocol: 1,
        },
    )
}

fn fixture(schema: &str, source_commit: Option<&str>) -> (ReleaseBundle, ReleaseAuthority) {
    let product = if schema == "dev-auth-product-v2" {
        "dev-auth"
    } else {
        "product"
    };
    let artifact_url = format!(
        "https://github.com/FutureDevGuys/dev-tools/releases/download/{product}%2Fv1.2.3/{product}-1.2.3-linux-x86_64"
    );
    release_fixture(
        product,
        schema,
        source_commit,
        "linux-x86_64",
        &artifact_url,
        ArtifactUrlPolicy::Exact(artifact_url.clone()),
    )
}

#[test]
fn staged_download_authenticates_metadata_and_bounds_before_any_transfer() {
    let (bundle, authority) = fixture("dev-tools-product-v2", Some(&"a".repeat(40)));
    let mut metadata = ReleaseMetadata {
        root: bundle.root,
        manifest: bundle.manifest,
    };
    let policy = HttpsPolicy {
        allowed_hosts: BTreeSet::new(), // Any attempted connection must fail admission.
        max_redirects: 0,
        timeout: Duration::from_secs(1),
        user_agent: "staging-test".into(),
    };
    let mut staged = Vec::new();
    for limit in [0, 1, u64::MAX] {
        let error = dev_tools_release::fetch_artifact_to_staging(
            &metadata,
            &authority,
            &policy,
            limit,
            &mut staged,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("artifact size bound"),
            "{error:#}"
        );
        assert_eq!(
            error
                .downcast_ref::<dev_tools_release::ArtifactTransferError>()
                .unwrap()
                .kind(),
            dev_tools_release::ArtifactTransferErrorKind::InvalidLimit
        );
        assert!(staged.is_empty());
    }
    metadata.manifest[0] ^= 1;
    let error = dev_tools_release::fetch_artifact_to_staging(
        &metadata,
        &authority,
        &policy,
        256 * 1024 * 1024,
        &mut staged,
    )
    .unwrap_err();
    assert!(!error.to_string().contains("HTTPS"), "{error:#}");
    assert_eq!(
        error
            .downcast_ref::<dev_tools_release::ArtifactTransferError>()
            .unwrap()
            .kind(),
        dev_tools_release::ArtifactTransferErrorKind::Authentication
    );
    assert!(staged.is_empty());
}

fn github_release_fixture(
    product: &str,
    target: &str,
    artifact_name: &str,
) -> (ReleaseBundle, ReleaseAuthority) {
    let artifact_url = format!(
        "https://github.com/FutureDevGuys/dev-tools/releases/download/{product}%2Fv1.2.3/{artifact_name}"
    );
    let (schema, source_commit) = if product == "dev-auth" {
        ("dev-auth-product-v2", Some("a".repeat(40)))
    } else {
        ("dev-tools-product-v1", None)
    };
    release_fixture(
        product,
        schema,
        source_commit.as_deref(),
        target,
        &artifact_url,
        ArtifactUrlPolicy::GitHubRelease {
            owner: "FutureDevGuys".into(),
            repository: "dev-tools".into(),
        },
    )
}

#[test]
fn github_release_policy_matches_native_artifact_names_for_every_product_and_target() {
    let products = [
        "update-all",
        "dev-auth",
        "dev-cache",
        "sync-configs",
        "skills-sync",
    ];
    let targets = [
        ("linux-x86_64", ""),
        ("linux-aarch64", ""),
        ("macos-x86_64", ""),
        ("macos-aarch64", ""),
        ("windows-x86_64", ".exe"),
        ("windows-aarch64", ".exe"),
    ];

    for product in products {
        for (target, executable_suffix) in targets {
            let artifact_name = format!("{product}-1.2.3-{target}{executable_suffix}");
            let (bundle, authority) = github_release_fixture(product, target, &artifact_name);

            let verified = verify_release_metadata(
                &ReleaseMetadata {
                    root: bundle.root,
                    manifest: bundle.manifest,
                },
                &authority,
            )
            .unwrap_or_else(|error| panic!("{product} {target}: {error:#}"));

            assert_eq!(
                verified.artifact_url,
                format!(
                    "https://github.com/FutureDevGuys/dev-tools/releases/download/{product}%2Fv1.2.3/{artifact_name}"
                )
            );
        }
    }
}

#[test]
fn verifies_v1_and_source_bound_v2_without_weakening_either_contract() {
    let (v1, v1_authority) = fixture("dev-tools-product-v1", None);
    let verified = verify_release_bytes(&v1, &v1_authority).unwrap();
    assert_eq!(verified.source_commit, None);
    assert_eq!(verified.version.to_string(), "1.2.3");

    let (v2, v2_authority) = fixture("dev-auth-product-v2", Some(&"a".repeat(40)));
    let verified = verify_release_bytes(&v2, &v2_authority).unwrap();
    assert_eq!(verified.source_commit.as_deref(), Some(&*"a".repeat(40)));

    let (unsigned_source, mut strict_authority) = fixture("dev-tools-product-v1", None);
    strict_authority.require_source_commit = true;
    assert!(verify_release_bytes(&unsigned_source, &strict_authority).is_err());
}

#[test]
fn legacy_manifest_schemas_remain_bound_to_their_original_products() {
    let artifact_url = "https://github.com/FutureDevGuys/dev-tools/releases/download/product%2Fv1.2.3/product-1.2.3-linux-x86_64";
    let (dev_auth_schema_for_other_product, authority) = release_fixture(
        "product",
        "dev-auth-product-v2",
        Some(&"a".repeat(40)),
        "linux-x86_64",
        artifact_url,
        ArtifactUrlPolicy::Exact(artifact_url.into()),
    );
    assert!(verify_release_bytes(&dev_auth_schema_for_other_product, &authority).is_err());

    let (v1_schema_for_dev_auth, authority) = release_fixture(
        "dev-auth",
        "dev-tools-product-v1",
        None,
        "linux-x86_64",
        artifact_url,
        ArtifactUrlPolicy::Exact(artifact_url.into()),
    );
    assert!(verify_release_bytes(&v1_schema_for_dev_auth, &authority).is_err());
}

#[test]
fn verifies_a_source_bound_multi_target_v2_as_one_selected_target() {
    let root_key = SigningKey::from_bytes(&[7; 32]);
    let release_key = SigningKey::from_bytes(&[9; 32]);
    let release_id = release_key_id(&hex(&release_key.verifying_key().to_bytes())).unwrap();
    let root = signed(
        json!({
            "schema": "dev-tools-root-v1",
            "generation": 3,
            "release_keys": [{
                "key_id": release_id.clone(),
                "public_key": hex(&release_key.verifying_key().to_bytes()),
                "revoked": false,
            }],
        }),
        "root-test",
        &root_key,
    );
    let linux_artifact = b"linux release";
    let macos_artifact = b"macos release".to_vec();
    let source_commit = "a".repeat(40);
    let manifest_document = json!({
        "schema": "dev-tools-product-v2",
        "product": "product",
        "generation": 12,
        "version": "1.2.3",
        "source_commit": source_commit,
        "engine_protocol": 1,
        "artifacts": {
            "linux-x86_64": {
                "url": "https://github.com/FutureDevGuys/dev-tools/releases/download/product%2Fv1.2.3/product-1.2.3-linux-x86_64",
                "length": linux_artifact.len(),
                "sha256": format!("{:x}", Sha256::digest(linux_artifact)),
            },
            "macos-aarch64": {
                "url": "https://github.com/FutureDevGuys/dev-tools/releases/download/product%2Fv1.2.3/product-1.2.3-macos-aarch64",
                "length": macos_artifact.len(),
                "sha256": format!("{:x}", Sha256::digest(&macos_artifact)),
            },
        },
    });
    let unsigned = serde_jcs::to_vec(&manifest_document).unwrap();
    let validated = validate_unsigned_product_manifest(&unsigned).unwrap();
    assert_eq!(validated.schema, "dev-tools-product-v2");
    let mut missing_source = manifest_document.clone();
    missing_source
        .as_object_mut()
        .unwrap()
        .remove("source_commit");
    assert!(
        validate_unsigned_product_manifest(&serde_jcs::to_vec(&missing_source).unwrap()).is_err()
    );
    let manifest = signed(manifest_document, &release_id, &release_key);
    let authority = ReleaseAuthority {
        trusted_root_key: hex(&root_key.verifying_key().to_bytes()),
        product: "product".into(),
        accepted_manifest_schemas: vec!["dev-tools-product-v2".into()],
        target: "macos-aarch64".into(),
        artifact_url: ArtifactUrlPolicy::GitHubRelease {
            owner: "FutureDevGuys".into(),
            repository: "dev-tools".into(),
        },
        require_source_commit: true,
        engine_protocol: 1,
    };

    let verified = verify_release_bytes(
        &ReleaseBundle {
            root,
            manifest,
            artifact: macos_artifact,
        },
        &authority,
    )
    .unwrap();

    assert_eq!(verified.manifest_schema, "dev-tools-product-v2");
    assert_eq!(
        verified.source_commit.as_deref(),
        Some(source_commit.as_str())
    );
    assert_eq!(verified.target, "macos-aarch64");
}

#[test]
fn rejects_revoked_keys_wrong_urls_and_artifact_changes() {
    let (mut bundle, authority) = fixture("dev-auth-product-v2", Some(&"b".repeat(40)));
    bundle.artifact.push(0);
    assert!(verify_release_bytes(&bundle, &authority).is_err());

    let (bundle, mut wrong_url) = fixture("dev-auth-product-v2", Some(&"b".repeat(40)));
    wrong_url.artifact_url = ArtifactUrlPolicy::Exact("https://example.invalid/wrong".into());
    assert!(verify_release_bytes(&bundle, &wrong_url).is_err());
}

#[test]
fn metadata_can_be_authenticated_before_the_artifact_is_downloaded() {
    let (bundle, authority) = fixture("dev-tools-product-v1", None);
    let verified = verify_release_metadata(
        &ReleaseMetadata {
            root: bundle.root.clone(),
            manifest: bundle.manifest.clone(),
        },
        &authority,
    )
    .unwrap();
    verify_artifact_bytes(&verified, &bundle.artifact).unwrap();

    let mut changed = bundle.artifact;
    changed.push(0);
    assert!(verify_artifact_bytes(&verified, &changed).is_err());
}

#[test]
fn stable_selection_is_product_scoped_and_rejects_prereleases() {
    let releases = serde_json::to_vec(&json!([
        {
            "tag_name": "product/v1.2.3-beta.1",
            "draft": false,
            "prerelease": false,
            "assets": []
        },
        {
            "tag_name": "other/v9.0.0",
            "draft": false,
            "prerelease": false,
            "assets": []
        },
        {
            "tag_name": "product/v1.2.2",
            "draft": false,
            "prerelease": false,
            "assets": [
                {"name": "dev-tools-root.json", "browser_download_url": "https://github.com/root-old"},
                {"name": "product-stable.json", "browser_download_url": "https://github.com/manifest-old"}
            ]
        },
        {
            "tag_name": "product/v1.2.3",
            "draft": false,
            "prerelease": false,
            "assets": [
                {"name": "dev-tools-root.json", "browser_download_url": "https://github.com/root"},
                {"name": "product-stable.json", "browser_download_url": "https://github.com/manifest"}
            ]
        }
    ])).unwrap();

    let selected = select_stable_release_assets(
        &releases,
        "product",
        "dev-tools-root.json",
        "product-stable.json",
    )
    .unwrap();
    assert_eq!(selected.version.to_string(), "1.2.3");
    assert_eq!(selected.root_url, "https://github.com/root");
    assert_eq!(selected.manifest_url, "https://github.com/manifest");
}

fn release_page(tags: &[&str], notes: &str) -> Vec<u8> {
    let releases = tags
        .iter()
        .map(|tag| {
            json!({
                "tag_name": tag,
                "draft": false,
                "prerelease": false,
                "body": notes,
                "assets": [
                    {"name": "dev-tools-root.json", "browser_download_url": format!("https://github.com/root/{tag}")},
                    {"name": "product-stable.json", "browser_download_url": format!("https://github.com/manifest/{tag}")}
                ]
            })
        })
        .collect::<Vec<_>>();
    serde_json::to_vec(&releases).unwrap()
}

#[test]
fn the_newest_product_release_is_found_in_a_list_of_any_length() {
    // Two releases fill a page here, and the product's only release is on the
    // second one. Each page is larger than the signed-metadata bound.
    let notes = "n".repeat(600 * 1024);
    let first = "https://api.github.com/repos/example/tools/releases?per_page=2";
    let mut requested = Vec::new();
    let selected = latest_product_release("product", Some(first), |url, limit| {
        requested.push(url.to_owned());
        let page = if url == first {
            release_page(&["other/v9.0.0", "other/v8.0.0"], &notes)
        } else {
            release_page(&["product/v1.2.3"], &notes)
        };
        assert!(page.len() as u64 <= limit);
        Ok(page)
    })
    .unwrap();
    assert_eq!(requested, [first.to_owned(), format!("{first}&page=2")]);
    assert_eq!(selected.version.to_string(), "1.2.3");
    assert_eq!(selected.root_url, "https://github.com/root/product/v1.2.3");
}

#[test]
fn the_published_list_is_used_and_a_release_listed_without_assets_stays_the_newest() {
    let list = serde_json::to_vec(&json!([
        {"tag_name": "dev-cache/v0.1.10", "draft": false, "prerelease": false, "assets": []},
        {"tag_name": "dev-cache/v9.0.0", "draft": true, "prerelease": false, "assets": []},
        {"tag_name": "dev-cache/v8.0.0", "draft": false, "prerelease": true, "assets": []},
        {"tag_name": "update-all/v7.0.0", "draft": false, "prerelease": false, "assets": []},
        {"tag_name": "dev-cache/v0.1.9", "draft": false, "prerelease": false, "assets": [
            {"name": "dev-tools-root.json", "browser_download_url": "https://github.com/old-root"},
            {"name": "dev-cache-stable.json", "browser_download_url": "https://github.com/old-manifest"}
        ]}
    ]))
    .unwrap();
    let mut requested = Vec::new();
    let selected = latest_product_release("dev-cache", None, |url, _| {
        requested.push(url.to_owned());
        Ok(list.clone())
    })
    .unwrap();
    assert_eq!(
        requested,
        ["https://api.github.com/repos/FutureDevGuys/dev-tools/releases?per_page=100"]
    );
    assert_eq!(selected.version.to_string(), "0.1.10");
    assert_eq!(selected.root_url, "https://github.com/FutureDevGuys/dev-tools/releases/download/dev-cache%2Fv0.1.10/dev-tools-root.json");
    assert_eq!(selected.manifest_url, "https://github.com/FutureDevGuys/dev-tools/releases/download/dev-cache%2Fv0.1.10/dev-cache-stable.json");
}

#[test]
fn a_plain_file_can_replace_the_release_list() {
    // A file server ignores the page number and returns the same list again.
    let tags = (0..40)
        .map(|patch| format!("product/v1.0.{patch}"))
        .collect::<Vec<_>>();
    let tags = tags.iter().map(String::as_str).collect::<Vec<_>>();
    let mut requests = 0;
    let selected = latest_product_release(
        "product",
        Some("https://mirror.example/releases.json"),
        |_, _| {
            requests += 1;
            Ok(release_page(&tags, ""))
        },
    )
    .unwrap();
    assert_eq!(selected.version.to_string(), "1.0.39");
    assert_eq!(requests, 2);
}

#[test]
fn a_page_size_above_the_providers_maximum_still_reads_every_page() {
    let other = (0..100)
        .map(|patch| format!("other/v1.0.{patch}"))
        .collect::<Vec<_>>();
    let other = other.iter().map(String::as_str).collect::<Vec<_>>();
    let first = "https://api.github.com/repos/example/tools/releases?per_page=200";
    let selected = latest_product_release("product", Some(first), |url, _| {
        Ok(if url == first {
            release_page(&other, "")
        } else {
            release_page(&["product/v1.2.3"], "")
        })
    })
    .unwrap();
    assert_eq!(selected.version.to_string(), "1.2.3");
}

#[test]
fn a_release_list_that_never_ends_is_refused() {
    let mut page = 0;
    assert!(latest_product_release(
        "product",
        Some("https://api.github.com/repos/example/tools/releases?per_page=1"),
        |_, _| {
            page += 1;
            Ok(release_page(&[format!("product/v1.0.{page}").as_str()], ""))
        },
    )
    .is_err());
}

#[test]
fn missing_embedded_assets_use_only_the_selected_canonical_release_urls() {
    let releases = serde_json::to_vec(&json!([
        {
            "tag_name": "dev-cache/v0.1.10",
            "draft": false,
            "prerelease": false,
            "assets": []
        },
        {
            "tag_name": "dev-cache/v0.1.9",
            "draft": false,
            "prerelease": false,
            "assets": [
                {"name": "dev-tools-root.json", "browser_download_url": "https://github.com/old-root"},
                {"name": "dev-cache-stable.json", "browser_download_url": "https://github.com/old-manifest"}
            ]
        }
    ]))
    .unwrap();
    assert!(select_stable_release_assets(
        &releases,
        "dev-cache",
        "dev-tools-root.json",
        "dev-cache-stable.json"
    )
    .is_err());
    let selected = select_stable_release_assets_with_fallback(
        &releases,
        "dev-cache",
        "dev-tools-root.json",
        "dev-cache-stable.json",
        Some("https://github.com/FutureDevGuys/dev-tools/releases/download/"),
    )
    .unwrap();
    assert_eq!(selected.version.to_string(), "0.1.10");
    assert_eq!(selected.root_url, "https://github.com/FutureDevGuys/dev-tools/releases/download/dev-cache%2Fv0.1.10/dev-tools-root.json");
    assert_eq!(selected.manifest_url, "https://github.com/FutureDevGuys/dev-tools/releases/download/dev-cache%2Fv0.1.10/dev-cache-stable.json");
}

#[test]
fn incomplete_index_fallback_rejects_ambiguous_assets_and_unsafe_bases() {
    let ambiguous = serde_json::to_vec(&json!([{
        "tag_name": "dev-cache/v0.1.10",
        "draft": false,
        "prerelease": false,
        "assets": [
            {"name": "dev-tools-root.json", "browser_download_url": "https://github.com/one"},
            {"name": "dev-tools-root.json", "browser_download_url": "https://github.com/two"}
        ]
    }]))
    .unwrap();
    assert!(select_stable_release_assets_with_fallback(
        &ambiguous,
        "dev-cache",
        "dev-tools-root.json",
        "dev-cache-stable.json",
        Some("https://github.com/FutureDevGuys/dev-tools/releases/download/"),
    )
    .is_err());
    let empty = serde_json::to_vec(&json!([{
        "tag_name": "dev-cache/v0.1.10",
        "draft": false,
        "prerelease": false,
        "assets": []
    }]))
    .unwrap();
    for base in [
        "http://github.com/FutureDevGuys/dev-tools/releases/download/",
        "https://user:password@github.com/FutureDevGuys/dev-tools/releases/download/",
        "https://github.com/FutureDevGuys/dev-tools/releases/download/?query=1",
    ] {
        assert!(select_stable_release_assets_with_fallback(
            &empty,
            "dev-cache",
            "dev-tools-root.json",
            "dev-cache-stable.json",
            Some(base),
        )
        .is_err());
    }
    assert!(select_stable_release_assets_with_fallback(
        &empty,
        "dev-cache",
        "../dev-tools-root.json",
        "dev-cache-stable.json",
        Some("https://github.com/FutureDevGuys/dev-tools/releases/download/"),
    )
    .is_err());
}

#[test]
fn github_release_selection_ignores_unrelated_api_fields() {
    let releases = br#"[
      {
        "url": "https://api.github.com/repos/example/tools/releases/1",
        "tag_name": "dev-auth/v0.3.1",
        "draft": false,
        "prerelease": false,
        "created_at": "2026-09-01T00:00:00Z",
        "assets": [
          {
            "id": 1,
            "name": "dev-tools-root.json",
            "browser_download_url": "https://github.com/example/tools/releases/download/dev-auth%2Fv0.3.1/dev-tools-root.json",
            "content_type": "application/json"
          },
          {
            "id": 2,
            "name": "dev-auth-stable.json",
            "browser_download_url": "https://github.com/example/tools/releases/download/dev-auth%2Fv0.3.1/dev-auth-stable.json",
            "content_type": "application/json"
          }
        ]
      }
    ]"#;

    let selected = select_stable_release_assets(
        releases,
        "dev-auth",
        "dev-tools-root.json",
        "dev-auth-stable.json",
    )
    .unwrap();

    assert_eq!(selected.version.to_string(), "0.3.1");
}

#[test]
fn https_transport_rejects_untrusted_origins_before_network_access() {
    let policy = HttpsPolicy {
        allowed_hosts: BTreeSet::from(["api.github.com".into()]),
        max_redirects: 3,
        timeout: Duration::from_secs(30),
        user_agent: "dev-tools-release-test".into(),
    };
    assert!(fetch_https("http://api.github.com/releases", &policy, 1024, None).is_err());
    let denied = fetch_https("https://example.invalid/releases", &policy, 1024, None).unwrap_err();
    assert!(denied
        .downcast_ref::<dev_tools_release::HttpsAdmissionFailure>()
        .is_some());
    assert!(fetch_https("https://api.github.com/releases", &policy, 0, None).is_err());
    assert!(fetch_https(
        "https://api.github.com/releases",
        &policy,
        1024,
        Some("bad\nheader")
    )
    .is_err());
}

#[test]
fn release_state_rejects_rollback_and_equivocation() {
    let (bundle, authority) = fixture("dev-auth-product-v2", Some(&"c".repeat(40)));
    let verified = verify_release_bytes(&bundle, &authority).unwrap();
    let mut state = ReleaseState::default();
    assert!(accept_verified_release(&mut state, &verified).unwrap());
    assert!(!accept_verified_release(&mut state, &verified).unwrap());

    let mut rollback = verified.clone();
    rollback.manifest_generation -= 1;
    let retained = state.clone();
    let error = accept_verified_release(&mut state, &rollback)
        .unwrap_err()
        .to_string();
    assert!(error.contains(&format!(
        "offered generation {}",
        rollback.manifest_generation
    )));
    assert!(error.contains(&format!(
        "previously accepted generation {}",
        state.accepted_generation
    )));
    assert!(error.contains("retained release state is unchanged"));
    assert_eq!(state, retained);

    let mut invalid_display = state.clone();
    invalid_display.accepted_version = Some("1.2.3\nforged diagnostic".into());
    let before = invalid_display.clone();
    let error = accept_verified_release(&mut invalid_display, &rollback)
        .unwrap_err()
        .to_string();
    assert!(!error.contains("forged diagnostic"));
    assert!(error.contains("unknown or invalid"));
    assert_eq!(invalid_display, before);

    let mut equivocation = verified.clone();
    equivocation.manifest_sha256 = "d".repeat(64);
    assert!(accept_verified_release(&mut state, &equivocation).is_err());

    let mut version_rollback = verified;
    version_rollback.manifest_generation += 1;
    version_rollback.version = semver::Version::parse("1.2.2").unwrap();
    assert!(accept_verified_release(&mut state, &version_rollback).is_err());
}

#[test]
fn release_state_preserves_version_bytes_across_metadata_rotation() {
    let (bundle, authority) = fixture("dev-auth-product-v2", Some(&"c".repeat(40)));
    let verified = verify_release_bytes(&bundle, &authority).unwrap();
    let mut state = ReleaseState::default();
    accept_verified_release(&mut state, &verified).unwrap();
    let original = serde_json::to_vec(&state).unwrap();

    let mut replacement = verified.clone();
    replacement.manifest_generation += 1;
    replacement.manifest_sha256 = "d".repeat(64);
    replacement.artifact_sha256 = "e".repeat(64);
    assert!(accept_verified_release(&mut state, &replacement).is_err());
    assert_eq!(serde_json::to_vec(&state).unwrap(), original);

    replacement.artifact_sha256 = verified.artifact_sha256;
    replacement.root_generation += 1;
    replacement.root_sha256 = "f".repeat(64);
    assert!(accept_verified_release(&mut state, &replacement).unwrap());
    assert!(!accept_verified_release(&mut state, &replacement).unwrap());
}

#[test]
#[cfg(unix)]
fn accepted_release_state_is_locked_persistent_and_idempotent() {
    let (bundle, authority) = fixture("dev-auth-product-v2", Some(&"e".repeat(40)));
    let verified = verify_release_bytes(&bundle, &authority).unwrap();
    let root = tempfile::tempdir().unwrap();
    let state_path = root.path().join("release/state.json");
    let owner = fs::metadata(root.path()).unwrap().uid();
    assert!(accept_verified_release_at(&state_path, owner, &verified).unwrap());
    assert!(!accept_verified_release_at(&state_path, owner, &verified).unwrap());
    assert_eq!(
        load_release_state_at(&state_path, owner)
            .unwrap()
            .accepted_version
            .as_deref(),
        Some("1.2.3")
    );
    let mut rollback = verified;
    rollback.manifest_generation -= 1;
    assert!(accept_verified_release_at(&state_path, owner, &rollback).is_err());
}

#[test]
#[cfg(unix)]
fn verified_release_cache_round_trips_only_authenticated_exact_bytes() {
    let (bundle, authority) = fixture("dev-auth-product-v2", Some(&"f".repeat(40)));
    let root = tempfile::tempdir().unwrap();
    let owner = fs::metadata(root.path()).unwrap().uid();
    let cached = cache_verified_release(
        root.path(),
        &authority,
        &ReleaseMetadata {
            root: bundle.root.clone(),
            manifest: bundle.manifest.clone(),
        },
        &bundle.artifact,
        owner,
    )
    .unwrap();
    assert_eq!(cached.verified.version.to_string(), "1.2.3");
    let loaded = load_cached_release(
        root.path(),
        &authority,
        &semver::Version::parse("1.2.3").unwrap(),
        owner,
    )
    .unwrap();
    assert_eq!(loaded.verified, cached.verified);
    assert_eq!(fs::read(loaded.artifact_path).unwrap(), bundle.artifact);
}

#[test]
#[cfg(unix)]
fn read_only_cache_observation_does_not_initialize_and_requires_the_exact_receipt() {
    let (bundle, authority) = fixture("dev-auth-product-v2", Some(&"f".repeat(40)));
    let root = tempfile::tempdir().unwrap();
    let cache = root.path().join("cache");
    let version = semver::Version::parse("1.2.3").unwrap();
    let owner = fs::metadata(root.path()).unwrap().uid();
    assert!(observe_cached_release(&cache, &authority, &version, owner)
        .unwrap()
        .is_none());
    assert!(!cache.exists());
    let cached = cache_verified_release(
        &cache,
        &authority,
        &ReleaseMetadata {
            root: bundle.root,
            manifest: bundle.manifest,
        },
        &bundle.artifact,
        owner,
    )
    .unwrap();
    let lock = cache.join("release-cache.lock");
    let lock_before = fs::metadata(&lock).unwrap();
    assert_eq!(
        observe_cached_release(&cache, &authority, &version, owner)
            .unwrap()
            .unwrap()
            .verified,
        cached.verified
    );
    assert_eq!(fs::metadata(&lock).unwrap().ino(), lock_before.ino());
    let entry = cached.root_path.parent().unwrap();
    fs::remove_file(entry.join("receipt.json")).unwrap();
    assert!(observe_cached_release(&cache, &authority, &version, owner)
        .unwrap()
        .is_none());
    assert!(!entry.join("receipt.json").exists());
}

#[test]
#[cfg(unix)]
fn verified_release_cache_resumes_receipt_last_and_rejects_linked_entries() {
    let (bundle, authority) = fixture("dev-auth-product-v2", Some(&"1".repeat(40)));
    let root = tempfile::tempdir().unwrap();
    let owner = fs::metadata(root.path()).unwrap().uid();
    let metadata = ReleaseMetadata {
        root: bundle.root.clone(),
        manifest: bundle.manifest.clone(),
    };
    let cached =
        cache_verified_release(root.path(), &authority, &metadata, &bundle.artifact, owner)
            .unwrap();
    let entry = cached.root_path.parent().unwrap().to_path_buf();
    fs::remove_file(entry.join("receipt.json")).unwrap();
    let resumed =
        cache_verified_release(root.path(), &authority, &metadata, &bundle.artifact, owner)
            .unwrap();
    assert_eq!(resumed.verified, cached.verified);

    fs::remove_dir_all(&entry).unwrap();
    let outside = tempfile::tempdir().unwrap();
    symlink(outside.path(), &entry).unwrap();
    assert!(
        cache_verified_release(root.path(), &authority, &metadata, &bundle.artifact, owner,)
            .is_err()
    );
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
}
