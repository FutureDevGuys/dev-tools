use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;
use sync_configs::overlay::json::{self, JsonOverlayOptions};
use sync_configs::overlay::toml::{
    self, CommentedTargetPolicy, ExclusiveSiblingGroup, TomlConflictPolicy, TomlOverlayOptions,
};
use sync_configs::overlay::{self, PathKey};
use sync_configs::paths::PathPlatform;
use tempfile::tempdir;

/// Reports whether a link was created; false (after saying why) when Windows
/// withholds the symlink privilege, so the calling test can skip.
fn linked(result: std::io::Result<()>) -> bool {
    match result {
        Ok(()) => true,
        Err(error) if cfg!(windows) && error.raw_os_error() == Some(1314) => {
            eprintln!("skipping: symbolic-link privilege not held");
            false
        }
        Err(error) => panic!("create link: {error}"),
    }
}

fn link_file(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    let result = std::os::unix::fs::symlink(target, link);
    #[cfg(windows)]
    let result = std::os::windows::fs::symlink_file(target, link);
    linked(result)
}

fn link_dir(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    let result = std::os::unix::fs::symlink(target, link);
    #[cfg(windows)]
    let result = std::os::windows::fs::symlink_dir(target, link);
    linked(result)
}

fn key(parts: &[&str]) -> PathKey {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

#[test]
fn ownership_receipt_requires_an_absolute_explicit_state_root() {
    let error = overlay::ownership::receipt_path("fixture", Some(Path::new("relative")))
        .expect_err("relative receipt state root must fail closed");

    assert!(format!("{error:#}").contains("absolute"));
}

#[test]
fn ownership_receipt_state_root_uses_only_absolute_platform_environment_roots() {
    struct Case {
        name: &'static str,
        platform: PathPlatform,
        environment: &'static [(&'static str, &'static str)],
        expected: &'static str,
    }

    for case in [
        Case {
            name: "absolute XDG state root",
            platform: PathPlatform::Posix,
            environment: &[
                ("XDG_STATE_HOME", "/var/state/operator"),
                ("HOME", "/home/operator"),
            ],
            expected: "/var/state/operator/sync-configs",
        },
        Case {
            name: "relative XDG state root falls back to HOME",
            platform: PathPlatform::Posix,
            environment: &[
                ("XDG_STATE_HOME", "relative-state"),
                ("HOME", "/home/operator"),
            ],
            expected: "/home/operator/.local/state/sync-configs",
        },
        Case {
            name: "absolute Windows local app data",
            platform: PathPlatform::Windows,
            environment: &[
                ("LOCALAPPDATA", r"D:\State"),
                ("USERPROFILE", r"C:\Users\operator"),
            ],
            expected: r"D:\State\sync-configs\state",
        },
        Case {
            name: "relative Windows local app data falls back to profile",
            platform: PathPlatform::Windows,
            environment: &[
                ("LOCALAPPDATA", "relative-state"),
                ("USERPROFILE", r"C:\Users\operator"),
            ],
            expected: r"C:\Users\operator\AppData\Local\sync-configs\state",
        },
        Case {
            name: "Windows drive and home path fallback",
            platform: PathPlatform::Windows,
            environment: &[("HOMEDRIVE", "C:"), ("HOMEPATH", r"\Users\operator")],
            expected: r"C:\Users\operator\AppData\Local\sync-configs\state",
        },
    ]
    .into_iter()
    // A Windows host classifies POSIX roots such as "/var/state" as relative.
    .filter(|case| cfg!(not(windows)) || case.platform == PathPlatform::Windows)
    {
        let environment: BTreeMap<OsString, OsString> = case
            .environment
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect();
        let actual = overlay::ownership::default_state_root_with(case.platform, |name| {
            environment.get(OsStr::new(name)).cloned()
        })
        .unwrap_or_else(|error| panic!("{}: {error:#}", case.name));

        assert_eq!(actual, PathBuf::from(case.expected), "{}", case.name);
    }
}

#[test]
fn ownership_receipt_state_root_rejects_a_relative_home_fallback() {
    let error = overlay::ownership::default_state_root_with(PathPlatform::Posix, |name| {
        (name == "HOME").then(|| OsString::from("relative-home"))
    })
    .expect_err("relative HOME must not anchor ownership receipts");

    assert!(format!("{error:#}").contains("absolute"));
}

#[test]
fn json_overlay_is_source_wins_recursive_and_retains_target_only_values() {
    let source = r#"{"nested":{"same":1,"changed":2,"added":3},"shape":null}"#;
    let target = r#"{"nested":{"same":1,"changed":1,"local":4},"shape":{"local":true},"only":5}"#;

    let result =
        json::overlay_json_text(source, target, &[], &BTreeSet::new()).expect("overlay valid JSON");
    let merged: serde_json::Value = serde_json::from_str(&result.text).expect("merged JSON");

    assert_eq!(
        merged,
        json!({
            "nested": {"same": 1, "changed": 2, "added": 3, "local": 4},
            "shape": null,
            "only": 5
        })
    );
    assert_eq!(result.added, 1);
    assert_eq!(result.overwritten, 2);
    assert_eq!(result.replaced, 0);
    assert_eq!(result.removed, 0);
    assert!(result.changed);
}

#[test]
fn json_pointer_replacement_is_rfc6901_exact_and_missing_is_not_null() {
    let source = r#"{"a/b":{"~key":{"managed":1}},"present":null}"#;
    let target = r#"{"a/b":{"~key":{"managed":0,"local":2}},"present":null}"#;

    let result = json::overlay_json_text(
        source,
        target,
        &["/a~1b/~0key".to_owned()],
        &BTreeSet::new(),
    )
    .expect("replace escaped pointer");
    let merged: serde_json::Value = serde_json::from_str(&result.text).expect("merged JSON");

    assert_eq!(merged["a/b"]["~key"], json!({"managed": 1}));
    assert_eq!(result.replaced, 1);
    assert!(json::get_pointer_value(&merged, "/missing").is_err());
    assert_eq!(
        json::get_pointer_value(&merged, "/present").unwrap(),
        &json!(null)
    );
}

#[test]
fn json_removed_key_receipt_retires_only_previously_owned_leaves() {
    let directory = tempdir().expect("tempdir");
    let source = directory.path().join("source.json");
    let target = directory.path().join("target.json");
    let state = directory.path().join("state");
    fs::write(&source, "{\"managed\":{\"kept\":1,\"retired\":2}}\n").unwrap();
    fs::write(&target, "{\"managed\":{\"local\":3}}\n").unwrap();

    let options = JsonOverlayOptions {
        reconcile_removed_keys: true,
        managed_overlay_id: Some("fixture".to_owned()),
        state_root: Some(state.clone()),
        ..JsonOverlayOptions::default()
    };
    let first = json::overlay_json_file(&source, &target, &options).expect("first overlay");
    assert!(first.ownership_changed);

    fs::write(&source, "{\"managed\":{\"kept\":1}}\n").unwrap();
    let second = json::overlay_json_file(&source, &target, &options).expect("retire key");
    let merged: serde_json::Value =
        serde_json::from_slice(&fs::read(&target).unwrap()).expect("target JSON");
    let receipt: serde_json::Value = serde_json::from_slice(
        &fs::read(state.join("overlays/fixture.json")).expect("ownership receipt"),
    )
    .expect("receipt JSON");

    assert_eq!(second.removed, 1);
    assert_eq!(merged, json!({"managed": {"kept": 1, "local": 3}}));
    assert_eq!(
        receipt,
        json!({
            "schema_version": 1,
            "managed_overlay_id": "fixture",
            "managed_paths": [["managed", "kept"]]
        })
    );

    let third = json::overlay_json_file(&source, &target, &options).expect("idempotent overlay");
    assert!(!third.changed);
    assert!(!third.ownership_changed);
}

#[cfg(unix)]
#[test]
fn atomic_overlay_preserves_regular_target_mode_and_materializes_symlink_safely() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    let directory = tempdir().expect("tempdir");
    let source = directory.path().join("source.json");
    let target = directory.path().join("target.json");
    fs::write(&source, "{\"managed\":true}\n").unwrap();
    fs::write(&target, "{\"managed\":false}\n").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
    let before = fs::metadata(&target).unwrap();

    json::overlay_json_file(&source, &target, &JsonOverlayOptions::default())
        .expect("replace regular target");
    let after = fs::metadata(&target).unwrap();
    assert_eq!(after.mode() & 0o7777, 0o640);
    assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));

    let referent = directory.path().join("referent.json");
    let link = directory.path().join("link.json");
    fs::write(&referent, "{\"managed\":false}\n").unwrap();
    symlink(&referent, &link).unwrap();
    let result = json::overlay_json_file(&source, &link, &JsonOverlayOptions::default())
        .expect("materialize target symlink");
    assert!(result.materialized_symlink);
    assert!(!fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        fs::read_to_string(&referent).unwrap(),
        "{\"managed\":false}\n"
    );
}

#[test]
fn ownership_receipts_fail_closed_without_disclosing_payload_values() {
    let directory = tempdir().expect("tempdir");
    let receipt = directory.path().join("receipt.json");
    fs::write(
        &receipt,
        r#"{"schema_version":1,"managed_overlay_id":"fixture","managed_paths":[["secret-value"],["secret-value"]]}"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&receipt, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let error = overlay::ownership::load_paths(&receipt, "fixture")
        .expect_err("duplicate receipt paths must fail");
    let message = format!("{error:#}");
    assert!(message.contains("duplicate managed path"));
    assert!(!message.contains("secret-value"));
}

#[test]
fn ownership_receipt_symlink_is_rejected_without_following_it() {
    let directory = tempdir().expect("tempdir");
    let referent = directory.path().join("referent.json");
    let receipt = directory.path().join("receipt.json");
    fs::write(
        &referent,
        r#"{"schema_version":1,"managed_overlay_id":"fixture","managed_paths":[["managed"]]}"#,
    )
    .unwrap();
    if !link_file(&referent, &receipt) {
        return;
    }

    let error = overlay::ownership::load_paths(&receipt, "fixture")
        .expect_err("receipt symlink must fail closed");
    assert!(format!("{error:#}").contains("must be a regular file"));
}

#[test]
fn ownership_receipt_rejects_a_symlinked_parent_boundary() {
    let directory = tempdir().expect("tempdir");
    let external = directory.path().join("external");
    let state = directory.path().join("state");
    fs::create_dir_all(&external).unwrap();
    fs::create_dir_all(&state).unwrap();
    let external_receipt = external.join("fixture.json");
    fs::write(
        &external_receipt,
        r#"{"schema_version":1,"managed_overlay_id":"fixture","managed_paths":[["managed"]]}"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&external_receipt, fs::Permissions::from_mode(0o600)).unwrap();
    }
    if !link_dir(&external, &state.join("overlays")) {
        return;
    }

    let error = overlay::ownership::load_paths(&state.join("overlays/fixture.json"), "fixture")
        .expect_err("parent symlink must fail closed");
    assert!(format!("{error:#}").contains("real directory"));
}

#[test]
fn json_overlay_rejects_a_symlinked_target_parent_before_reading_or_writing() {
    let directory = tempdir().expect("tempdir");
    let source = directory.path().join("source.json");
    let external = directory.path().join("external");
    let target_parent = directory.path().join("target-parent");
    let external_target = external.join("target.json");
    fs::write(&source, "{\"managed\":true}\n").unwrap();
    fs::create_dir(&external).unwrap();
    fs::write(&external_target, "{\"private\":\"unchanged\"}\n").unwrap();
    if !link_dir(&external, &target_parent) {
        return;
    }

    let error = json::overlay_json_file(
        &source,
        &target_parent.join("target.json"),
        &JsonOverlayOptions::default(),
    )
    .expect_err("target parent symlink must fail closed");

    assert!(format!("{error:#}").contains("JSON overlay target parent must be a real directory"));
    assert_eq!(
        fs::read_to_string(&external_target).unwrap(),
        "{\"private\":\"unchanged\"}\n"
    );
}

#[test]
fn toml_overlay_rejects_a_symlinked_target_parent_before_reading_or_writing() {
    let directory = tempdir().expect("tempdir");
    let source = directory.path().join("source.toml");
    let external = directory.path().join("external");
    let target_parent = directory.path().join("target-parent");
    let external_target = external.join("target.toml");
    fs::write(&source, "managed = true\n").unwrap();
    fs::create_dir(&external).unwrap();
    fs::write(&external_target, "private = \"unchanged\"\n").unwrap();
    if !link_dir(&external, &target_parent) {
        return;
    }

    let error = toml::overlay_toml_file(
        &source,
        &target_parent.join("target.toml"),
        &TomlOverlayOptions::default(),
    )
    .expect_err("target parent symlink must fail closed");

    assert!(format!("{error:#}").contains("TOML overlay target parent must be a real directory"));
    assert_eq!(
        fs::read_to_string(&external_target).unwrap(),
        "private = \"unchanged\"\n"
    );
}

#[test]
fn managed_overlay_rejects_a_symlinked_receipt_parent_without_external_effects() {
    let directory = tempdir().expect("tempdir");
    let source = directory.path().join("source.json");
    let target = directory.path().join("target.json");
    let state = directory.path().join("state");
    let external = directory.path().join("external");
    fs::write(&source, "{\"managed\":true}\n").unwrap();
    fs::write(&target, "{\"local\":true}\n").unwrap();
    fs::create_dir_all(&state).unwrap();
    fs::create_dir(&external).unwrap();
    if !link_dir(&external, &state.join("overlays")) {
        return;
    }

    let error = json::overlay_json_file(
        &source,
        &target,
        &JsonOverlayOptions {
            reconcile_removed_keys: true,
            managed_overlay_id: Some("fixture".to_owned()),
            state_root: Some(state),
            ..JsonOverlayOptions::default()
        },
    )
    .expect_err("receipt parent symlink must fail closed");

    assert!(
        format!("{error:#}").contains("overlay ownership receipt parent must be a real directory")
    );
    assert_eq!(fs::read_dir(&external).unwrap().count(), 0);
    assert_eq!(fs::read_to_string(&target).unwrap(), "{\"local\":true}\n");
}

#[test]
fn toml_target_leaf_symlink_is_still_materialized_without_changing_its_referent() {
    let directory = tempdir().expect("tempdir");
    let source = directory.path().join("source.toml");
    let referent = directory.path().join("referent.toml");
    let target = directory.path().join("target.toml");
    fs::write(&source, "managed = true\n").unwrap();
    fs::write(&referent, "managed = false\n").unwrap();
    if !link_file(&referent, &target) {
        return;
    }

    let result = toml::overlay_toml_file(&source, &target, &TomlOverlayOptions::default())
        .expect("materialize a safe target leaf symlink");

    assert!(result.materialized_symlink);
    assert!(!fs::symlink_metadata(&target)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read_to_string(&target).unwrap(), "managed = true\n");
    assert_eq!(fs::read_to_string(&referent).unwrap(), "managed = false\n");
}

#[test]
fn toml_respect_policy_suppresses_assignments_and_table_descendants() {
    let source =
        "[bridge]\nenv_key = \"SOURCE_PRIVATE\"\nmodel = \"new\"\n[disabled]\na = 1\nb = 2\n";
    let target = "[bridge]\n  # env_key = \"TARGET_PRIVATE\"\nmodel = \"old\"\n# [disabled]\n";
    let options = TomlOverlayOptions::default();

    let result = toml::overlay_toml_text(source, target, &options, &BTreeSet::new())
        .expect("comment-aware overlay");
    let parsed: toml_edit::DocumentMut = result.text.parse().expect("merged TOML");

    assert_eq!(
        result.suppressed,
        vec![
            key(&["bridge", "env_key"]),
            key(&["disabled", "a"]),
            key(&["disabled", "b"])
        ]
    );
    assert_eq!(parsed["bridge"]["model"].as_str(), Some("new"));
    assert!(parsed["bridge"].get("env_key").is_none());
    assert!(parsed.get("disabled").is_none());
    assert!(result.text.contains("TARGET_PRIVATE"));
    assert!(!result.text.contains("SOURCE_PRIVATE"));
}

#[test]
fn toml_activate_and_error_comment_policies_are_value_blind() {
    let activate = TomlOverlayOptions {
        commented_target_policy: CommentedTargetPolicy::Activate,
        ..TomlOverlayOptions::default()
    };
    let activated = toml::overlay_toml_text(
        "secret = \"SOURCE_PRIVATE\"\n",
        "# secret = \"TARGET_PRIVATE\"\n",
        &activate,
        &BTreeSet::new(),
    )
    .expect("activate source key");
    assert_eq!(activated.suppressed, Vec::<PathKey>::new());
    let parsed: toml_edit::DocumentMut = activated.text.parse().unwrap();
    assert_eq!(parsed["secret"].as_str(), Some("SOURCE_PRIVATE"));

    let reject = TomlOverlayOptions {
        commented_target_policy: CommentedTargetPolicy::Error,
        ..TomlOverlayOptions::default()
    };
    let error = toml::overlay_toml_text(
        "secret = \"SOURCE_PRIVATE\"\n",
        "# secret = \"TARGET_PRIVATE\"\n",
        &reject,
        &BTreeSet::new(),
    )
    .expect_err("comment suppression must be rejected");
    let message = format!("{error:#}");
    assert!(message.contains("secret"));
    assert!(!message.contains("SOURCE_PRIVATE"));
    assert!(!message.contains("TARGET_PRIVATE"));
}

#[test]
fn toml_exclusive_siblings_support_wildcards_and_exact_accounting() {
    let options = TomlOverlayOptions {
        exclusive_sibling_groups: vec![ExclusiveSiblingGroup {
            parent_pattern: key(&["model_providers", "*"]),
            keys: key(&["auth", "env_key"]),
        }],
        ..TomlOverlayOptions::default()
    };
    let result = toml::overlay_toml_text(
        "[model_providers.bridge]\nenv_key = \"NAME\"\nmodel = \"new\"\n",
        "[model_providers.bridge]\nauth = \"PRIVATE\"\nmodel = \"old\"\nlocal = true\n",
        &options,
        &BTreeSet::new(),
    )
    .expect("exclusive sibling overlay");
    let parsed: toml_edit::DocumentMut = result.text.parse().unwrap();
    let bridge = parsed["model_providers"]["bridge"].as_table().unwrap();

    assert!(bridge.get("auth").is_none());
    assert_eq!(bridge["env_key"].as_str(), Some("NAME"));
    assert_eq!(bridge["model"].as_str(), Some("new"));
    assert_eq!(bridge["local"].as_bool(), Some(true));
    assert_eq!(result.added, 1);
    assert_eq!(result.overwritten, 1);
    assert_eq!(result.removed, 1);
}

#[test]
fn toml_manifest_key_parser_accepts_one_level_wildcards_and_quoted_dots() {
    assert_eq!(
        toml::parse_toml_key_path(r#"model_providers.*."key.with.dot""#).unwrap(),
        key(&["model_providers", "*", "key.with.dot"])
    );
    assert_eq!(
        toml::render_toml_key_path(&["line\nbreak\"slash\\".to_owned()]),
        r#""line\nbreak\"slash\\""#
    );
}

#[test]
fn toml_invalid_exclusive_source_reports_keys_but_never_values() {
    let options = TomlOverlayOptions {
        exclusive_sibling_groups: vec![ExclusiveSiblingGroup {
            parent_pattern: key(&["provider"]),
            keys: key(&["auth", "env_key"]),
        }],
        ..TomlOverlayOptions::default()
    };
    let error = toml::overlay_toml_text(
        "[provider]\nauth = \"PRIVATE_A\"\nenv_key = \"PRIVATE_B\"\n",
        "",
        &options,
        &BTreeSet::new(),
    )
    .expect_err("invalid source must fail");
    let message = format!("{error:#}");
    assert!(message.contains("auth"));
    assert!(message.contains("env_key"));
    assert!(!message.contains("PRIVATE_A"));
    assert!(!message.contains("PRIVATE_B"));
}

#[test]
fn toml_receipt_excludes_suppressed_paths_and_is_idempotent() {
    let directory = tempdir().expect("tempdir");
    let source = directory.path().join("source.toml");
    let target = directory.path().join("target.toml");
    let state = directory.path().join("state");
    fs::write(&source, "[bridge]\nenv_key = \"NAME\"\nmodel = \"new\"\n").unwrap();
    fs::write(
        &target,
        "[bridge]\n# env_key = \"PRIVATE\"\nmodel = \"old\"\n",
    )
    .unwrap();

    let options = TomlOverlayOptions {
        reconcile_removed_keys: true,
        managed_overlay_id: Some("comment-aware".to_owned()),
        state_root: Some(state.clone()),
        ..TomlOverlayOptions::default()
    };
    let first = toml::overlay_toml_file(&source, &target, &options).expect("first overlay");
    assert!(first.ownership_changed);
    let receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(state.join("overlays/comment-aware.json")).unwrap())
            .unwrap();
    assert_eq!(receipt["managed_paths"], json!([["bridge", "model"]]));

    let second = toml::overlay_toml_file(&source, &target, &options).expect("second overlay");
    assert!(!second.changed);
    assert!(!second.ownership_changed);
}

#[test]
fn target_wins_toml_mode_only_adds_missing_values() {
    let options = TomlOverlayOptions {
        conflict_policy: TomlConflictPolicy::Target,
        ..TomlOverlayOptions::default()
    };
    let result = toml::overlay_toml_text(
        "managed = 1\nmissing = 2\n",
        "# local layout\nmanaged = 9\nlocal = 3\n",
        &options,
        &BTreeSet::new(),
    )
    .expect("target-wins overlay");
    let parsed: toml_edit::DocumentMut = result.text.parse().unwrap();

    assert_eq!(parsed["managed"].as_integer(), Some(9));
    assert_eq!(parsed["missing"].as_integer(), Some(2));
    assert_eq!(parsed["local"].as_integer(), Some(3));
    assert_eq!(result.added, 1);
    assert_eq!(result.overwritten, 0);
}

#[test]
fn toml_nonfinite_values_survive_overlay_and_repeat() {
    for conflict_policy in [TomlConflictPolicy::Source, TomlConflictPolicy::Target] {
        let options = TomlOverlayOptions {
            conflict_policy,
            preserve_target_layout: true,
            ..TomlOverlayOptions::default()
        };
        let source = "managed = true\nshared = nan\n";
        let target = "shared = nan\nlocal = [nan, +nan, -nan, inf, -inf]\n[nested]\nvalue = nan\n";
        let first = toml::overlay_toml_text(source, target, &options, &BTreeSet::new())
            .expect("TOML nonfinite values have stable document semantics");
        assert!(first.text.contains("local = [nan, +nan, -nan, inf, -inf]"));
        assert!(first.text.contains("value = nan"));
        assert_eq!(first.overwritten, 0);
        let second = toml::overlay_toml_text(source, &first.text, &options, &BTreeSet::new())
            .expect("repeat nonfinite overlay");
        assert!(!second.changed);
        assert_eq!(second.overwritten, 0);
    }
}

#[test]
fn toml_retirement_preserves_suppression_on_following_runs() {
    let directory = tempdir().unwrap();
    let source = directory.path().join("source.toml");
    let target = directory.path().join("target.toml");
    let options = TomlOverlayOptions {
        reconcile_removed_keys: true,
        managed_overlay_id: Some("retirement-comments".into()),
        state_root: Some(directory.path().join("state")),
        preserve_target_layout: true,
        ..TomlOverlayOptions::default()
    };
    fs::write(&source, "retired = true\noptional = true\n").unwrap();
    fs::write(&target, "# optional = false\nretired = true\nlocal = 7\n").unwrap();
    toml::overlay_toml_file(&source, &target, &options).unwrap();
    fs::write(&source, "optional = true\n").unwrap();
    let retirement = toml::overlay_toml_file(&source, &target, &options).unwrap();
    assert_eq!(retirement.removed, 1);
    assert!(retirement.text.contains("# optional = false"));
    let repeat = toml::overlay_toml_file(&source, &target, &options).unwrap();
    assert_eq!(repeat.suppressed, vec![key(&["optional"])]);
    assert!(!repeat.changed);
    assert!(!repeat.ownership_changed);
}

#[test]
fn toml_retirement_keeps_scoped_and_table_directives_after_their_anchors_disappear() {
    for preserve_target_layout in [false, true] {
        let options = TomlOverlayOptions {
            preserve_target_layout,
            ..TomlOverlayOptions::default()
        };
        let source = "unrelated = true\n";
        let target = "# [disabled]\nroot_retired = 1\n[section]\n# \"option.with.dot\" = false\nretired = 2\n[other]\nlocal = 3\n";
        let retired = BTreeSet::from([key(&["root_retired"]), key(&["section", "retired"])]);
        let first = toml::overlay_toml_text(source, target, &options, &retired).unwrap();
        assert_eq!(first.removed, 2);
        // These directives must survive even though neither setting is yet in
        // the source. Losing them would silently activate a later addition.
        let next_source =
            "unrelated = true\n[section]\n\"option.with.dot\" = true\n[disabled]\nadded = true\n";
        let second =
            toml::overlay_toml_text(next_source, &first.text, &options, &BTreeSet::new()).unwrap();
        assert_eq!(
            second.suppressed,
            vec![
                key(&["disabled", "added"]),
                key(&["section", "option.with.dot"])
            ]
        );
        let parsed: toml_edit::DocumentMut = second.text.parse().unwrap();
        assert!(parsed.get("section").is_none());
        assert!(parsed.get("disabled").is_none());
        assert_eq!(parsed["other"]["local"].as_integer(), Some(3));
        let repeat =
            toml::overlay_toml_text(next_source, &second.text, &options, &BTreeSet::new()).unwrap();
        assert!(!repeat.changed);
    }
}

#[test]
fn toml_nonfinite_equality_does_not_hide_a_real_conflict() {
    for (source, target) in [("1.5", "nan"), ("nan", "1.5"), ("inf", "-inf")] {
        let result = toml::overlay_toml_text(
            &format!("value = {source}\n"),
            &format!("value = {target}\n"),
            &TomlOverlayOptions::default(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(result.overwritten, 1);
        assert_eq!(result.text, format!("value = {source}\n"));
    }
}

#[test]
fn toml_comment_directives_exclude_multiline_string_contents() {
    let target = "description = '''\n[not_a_table]\n# optional = false\n# [disabled]\n'''\n# root_option = false\nlocal = 1\n";
    let source = "root_option = true\n[not_a_table]\noptional = true\n[disabled]\nenabled = true\n";
    let options = TomlOverlayOptions {
        preserve_target_layout: true,
        ..TomlOverlayOptions::default()
    };
    let result = toml::overlay_toml_text(source, target, &options, &BTreeSet::new()).unwrap();
    assert_eq!(result.suppressed, vec![key(&["root_option"])]);
    let parsed: toml_edit::DocumentMut = result.text.parse().unwrap();
    assert_eq!(parsed["not_a_table"]["optional"].as_bool(), Some(true));
    assert_eq!(parsed["disabled"]["enabled"].as_bool(), Some(true));
    assert!(parsed.get("root_option").is_none());
}

#[test]
fn toml_comment_directives_keep_table_scope_after_multiline_values() {
    let source = concat!(
        "[actual]\ndisabled = true\n",
        "[not_a_table]\ndisabled = true\n",
        "[next]\ndisabled = true\n",
    );

    for (name, value, line_ending) in [
        ("compact array", "[[\"not_a_table\"]]", "\n"),
        ("multiline array", "[\n    [\"not_a_table\"]\n]", "\n"),
        (
            "multiline array with CRLF",
            "[\n    [\"not_a_table\"]\n]",
            "\r\n",
        ),
        (
            "array inside inline table",
            "{ values = [\n    [\"not_a_table\"]\n] }",
            "\n",
        ),
    ] {
        let target = format!(
            "[actual]\nlocal = {value}\n# disabled = false\n[next] # real header\n# disabled = false\n"
        )
        .replace('\n', line_ending);
        let result = toml::overlay_toml_text(
            source,
            &target,
            &TomlOverlayOptions::default(),
            &BTreeSet::new(),
        )
        .unwrap_or_else(|error| panic!("{name}: {error:#}"));
        let parsed: toml_edit::DocumentMut = result.text.parse().unwrap();

        assert_eq!(
            result.suppressed,
            vec![key(&["actual", "disabled"]), key(&["next", "disabled"])],
            "{name}"
        );
        assert!(parsed["actual"].get("disabled").is_none(), "{name}");
        assert!(parsed["next"].get("disabled").is_none(), "{name}");
        assert_eq!(
            parsed["not_a_table"]["disabled"].as_bool(),
            Some(true),
            "{name}"
        );
    }
}

#[test]
fn toml_comment_directives_ignore_assignment_comments_inside_arrays() {
    let source = "[actual]\nadded = true\ndisabled = true\n";
    let target = "[actual]\nlocal = [\n  # added = false\n  1,\n]\n# disabled = false\n";
    let result = toml::overlay_toml_text(
        source,
        target,
        &TomlOverlayOptions::default(),
        &BTreeSet::new(),
    )
    .unwrap();
    let parsed: toml_edit::DocumentMut = result.text.parse().unwrap();

    assert_eq!(result.suppressed, vec![key(&["actual", "disabled"])]);
    assert_eq!(parsed["actual"]["added"].as_bool(), Some(true));
    assert!(parsed["actual"].get("disabled").is_none());
}

#[cfg(windows)]
#[test]
fn edit_while_publication_waits_for_a_writer_survives_the_retry() {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    use std::process::Command;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

    let temp = tempdir().unwrap();
    let root = temp.path();
    let target = root.join("config.json");
    fs::write(&target, br#"{"local":1}"#).unwrap();
    fs::write(root.join("source.json"), br#"{"managed":2}"#).unwrap();
    // Like a running editor, allow readers but prevent the final rename.
    let mut editor = fs::OpenOptions::new()
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&target)
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_sync-configs"))
        .current_dir(root)
        .args(["json-overlay", "source.json", "config.json"])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !fs::read_dir(root).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".sync-configs-overlay-tmp-")
    }) {
        if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("publication never reached staging");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    editor.write_all(br#"{"local":3}"#).unwrap();
    editor.sync_all().unwrap();
    drop(editor);
    assert_eq!(child.wait().unwrap().code(), Some(1));
    assert_eq!(fs::read(&target).unwrap(), br#"{"local":3}"#);
}
