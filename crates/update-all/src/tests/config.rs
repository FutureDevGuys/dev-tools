use super::{load_runtime_config, merge_user_completion_catalog, validate_config};
use crate::completions::registry::Registry;
use tempfile::TempDir;

#[test]
fn restart_review_timeout_defaults_to_three_minutes_and_rejects_zero() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("config.toml");
    std::fs::write(&path, "").unwrap();
    assert_eq!(
        load_runtime_config(Some(path.clone()))
            .unwrap()
            .ui
            .restart_idle_secs,
        180
    );
    let template: toml::Value = toml::from_str(super::default_config_template()).unwrap();
    assert_eq!(template["ui"]["restart_idle_secs"].as_integer(), Some(180));
    std::fs::write(&path, "[ui]\nrestart_idle_secs=12\n").unwrap();
    assert_eq!(
        load_runtime_config(Some(path.clone()))
            .unwrap()
            .ui
            .restart_idle_secs,
        12
    );
    validate_config(Some(path.clone()), true).unwrap();
    std::fs::write(&path, "[ui]\nrestart_idle_secs=0\n").unwrap();
    assert!(load_runtime_config(Some(path.clone())).is_err());
    assert!(validate_config(Some(path), true).is_err());
}

#[cfg(unix)]
#[test]
fn configuration_writer_preserves_legacy_destination_selection_in_isolated_processes() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt, path::PathBuf, process::Command};
    if let Some(expected) = std::env::var_os("UPDATE_ALL_WRITER_EXPECTED") {
        assert_eq!(
            super::resolve_config_write_path(None).unwrap(),
            PathBuf::from(expected)
        );
        let explicit = PathBuf::from("absent-explicit-writer-target.toml");
        assert_eq!(
            super::resolve_config_write_path(Some(explicit.clone())).unwrap(),
            explicit
        );
        return;
    }
    for existing_default in [false, true] {
        for (selection, exists, chosen) in [
            (None, false, false),
            (Some(OsString::from("")), false, false),
            (Some(OsString::from("absent.toml")), false, true),
            (Some(OsString::from(" ")), false, false),
            (Some(OsString::from(" ")), true, true),
            (
                Some(OsString::from_vec(b"native-\xff.toml".to_vec())),
                false,
                false,
            ),
            (
                Some(OsString::from_vec(b"native-\xff.toml".to_vec())),
                true,
                false,
            ),
        ] {
            let root = TempDir::new().unwrap();
            let fallback = root.path().join("config/update-all/config.toml");
            if existing_default {
                std::fs::create_dir_all(fallback.parent().unwrap()).unwrap();
                std::fs::write(&fallback, "").unwrap();
            }
            if exists {
                std::fs::write(root.path().join(selection.as_ref().unwrap()), "").unwrap();
            }
            let expected = if chosen {
                PathBuf::from(selection.as_ref().unwrap())
            } else {
                fallback
            };
            let mut child = Command::new(std::env::current_exe().unwrap());
            child.env_clear()
                .env("HOME", root.path().join("home"))
                .env("XDG_CONFIG_HOME", root.path().join("config"))
                .env("UPDATE_ALL_WRITER_EXPECTED", &expected)
                .current_dir(root.path())
                .args(["--exact", "config::tests::configuration_writer_preserves_legacy_destination_selection_in_isolated_processes"]);
            if let Some(selection) = selection {
                child.env("UPDATE_ALL_CONFIG", selection);
            }
            let output = child.output().unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[test]
fn logging_retention_defaults_and_overrides_are_explicit() {
    let tmp = TempDir::new().unwrap();
    let default_config = tmp.path().join("default.toml");
    std::fs::write(&default_config, "").unwrap();
    let defaults = load_runtime_config(Some(default_config)).unwrap();
    assert_eq!(defaults.logging.retention_max_age_days, 30);
    assert_eq!(defaults.logging.retention_max_runs, 100);
    assert_eq!(defaults.logging.retention_max_bytes, 128 * 1024 * 1024);

    let override_config = tmp.path().join("override.toml");
    std::fs::write(
        &override_config,
        "[logging]\nretention_max_age_days = 7\nretention_max_runs = 12\nretention_max_bytes = 4096\n",
    )
    .unwrap();
    let overridden = load_runtime_config(Some(override_config)).unwrap();
    assert_eq!(overridden.logging.retention_max_age_days, 7);
    assert_eq!(overridden.logging.retention_max_runs, 12);
    assert_eq!(overridden.logging.retention_max_bytes, 4096);
}

#[test]
fn completion_snapshot_retention_defaults_and_overrides_are_explicit() {
    let tmp = TempDir::new().unwrap();
    let default_config = tmp.path().join("default.toml");
    std::fs::write(&default_config, "").unwrap();
    let defaults = load_runtime_config(Some(default_config)).unwrap();
    assert_eq!(defaults.completions.retention_prior_snapshots, 3);
    assert_eq!(defaults.completions.retention_min_age_hours, 24);

    let override_config = tmp.path().join("override.toml");
    std::fs::write(
        &override_config,
        "[completions]\nretention_prior_snapshots = 7\nretention_min_age_hours = 48\n",
    )
    .unwrap();
    let overridden = load_runtime_config(Some(override_config)).unwrap();
    assert_eq!(overridden.completions.retention_prior_snapshots, 7);
    assert_eq!(overridden.completions.retention_min_age_hours, 48);
}

#[test]
fn external_catalog_uses_top_level_tasks() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    let catalog = tmp.path().join("catalog.toml");
    std::fs::write(
        &config,
        "[updaters]\nrun_all_detected = false\ncatalogs = [\"catalog.toml\"]\n",
    )
    .unwrap();
    std::fs::write(
        &catalog,
        "[tasks.\"team/index\"]\nlabel = \"Index\"\ncommand = \"indexer\"\n",
    )
    .unwrap();

    let runtime = load_runtime_config(Some(config)).unwrap();
    assert!(runtime.updaters.custom_tasks.contains_key("team/index"));
}

#[test]
fn external_catalog_rejects_config_file_shape() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    let catalog = tmp.path().join("catalog.toml");
    std::fs::write(&config, "[updaters]\ncatalogs = [\"catalog.toml\"]\n").unwrap();
    std::fs::write(
        &catalog,
        "[updaters.tasks.\"team/index\"]\ncommand = \"indexer\"\n",
    )
    .unwrap();

    let error = load_runtime_config(Some(config)).unwrap_err().to_string();
    assert!(error.contains("parse updater catalog"), "{error}");
}

#[test]
fn discovered_catalog_directories_define_their_owned_namespaces() {
    let tmp = TempDir::new().unwrap();
    let config_root = tmp.path().join("update-all");
    let managed = config_root.join("catalog.d/workstation");
    let local = config_root.join("catalog.d/local");
    std::fs::create_dir_all(&managed).unwrap();
    std::fs::create_dir_all(&local).unwrap();
    let config = config_root.join("config.toml");
    std::fs::write(&config, "[updaters]\nrun_all_detected = false\n").unwrap();
    std::fs::write(
        managed.join("desktop.toml"),
        "[tasks.\"workstation/desktop\"]\ncommand = \"desktop-refresh\"\n",
    )
    .unwrap();
    std::fs::write(
        local.join("notes.toml"),
        "[tasks.\"local/notes\"]\ncommand = \"notes-sync\"\n",
    )
    .unwrap();

    let runtime = load_runtime_config(Some(config)).unwrap();
    assert!(runtime
        .updaters
        .custom_tasks
        .contains_key("workstation/desktop"));
    assert!(runtime.updaters.custom_tasks.contains_key("local/notes"));
}

#[test]
fn discovered_catalog_rejects_foreign_namespace() {
    let tmp = TempDir::new().unwrap();
    let config_root = tmp.path().join("update-all");
    let managed = config_root.join("catalog.d/workstation");
    std::fs::create_dir_all(&managed).unwrap();
    let config = config_root.join("config.toml");
    std::fs::write(&config, "[updaters]\nrun_all_detected = false\n").unwrap();
    std::fs::write(
        managed.join("desktop.toml"),
        "[tasks.\"local/desktop\"]\ncommand = \"desktop-refresh\"\n",
    )
    .unwrap();

    let error = load_runtime_config(Some(config)).unwrap_err().to_string();
    assert!(
        error.contains("must use the 'workstation/' namespace"),
        "{error}"
    );
}

#[test]
fn discovered_catalog_rejects_an_invalid_namespace_directory() {
    let tmp = TempDir::new().unwrap();
    let config_root = tmp.path().join("update-all");
    let invalid = config_root.join("catalog.d/Not Managed");
    std::fs::create_dir_all(&invalid).unwrap();
    let config = config_root.join("config.toml");
    std::fs::write(&config, "[updaters]\nrun_all_detected = false\n").unwrap();

    let error = load_runtime_config(Some(config)).unwrap_err().to_string();
    assert_eq!(error, "invalid updater catalog namespace directory");
}

#[cfg(unix)]
#[test]
fn discovered_catalog_rejects_a_linked_namespace_boundary() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let config_root = tmp.path().join("update-all");
    let catalog_root = config_root.join("catalog.d");
    let external = tmp.path().join("external");
    std::fs::create_dir_all(&catalog_root).unwrap();
    std::fs::create_dir_all(&external).unwrap();
    symlink(&external, catalog_root.join("workstation")).unwrap();
    let config = config_root.join("config.toml");
    std::fs::write(&config, "[updaters]\nrun_all_detected = false\n").unwrap();

    let error = load_runtime_config(Some(config)).unwrap_err().to_string();
    assert_eq!(error, "updater catalog namespace must be a real directory");
}

#[test]
fn runtime_config_rejects_unknown_custom_updater_after_reference() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    std::fs::write(
        &config,
        "[updaters.tasks.notes]\ncommand = \"notes-sync\"\nafter = [\"missing-updater\"]\n",
    )
    .unwrap();

    let error = load_runtime_config(Some(config)).unwrap_err().to_string();
    assert!(error.contains("updaters.tasks.notes.after"), "{error}");
    assert!(
        error.contains("unknown task selector 'missing-updater'"),
        "{error}"
    );
}

#[test]
fn external_catalog_parses_ordering_after_all_selected_tasks() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    let catalog = tmp.path().join("catalog.toml");
    std::fs::write(
        &config,
        "[updaters]\nrun_all_detected = true\ncatalogs = [\"catalog.toml\"]\n",
    )
    .unwrap();
    std::fs::write(
        &catalog,
        "[tasks.\"team/finalize\"]\ncommand = \"finalize\"\nafter_selected = true\nafter_selected_exclude = [\"builtin/npm\"]\n",
    )
    .unwrap();

    let runtime = load_runtime_config(Some(config)).unwrap();
    let task = &runtime.updaters.custom_tasks["team/finalize"];
    assert!(task.after_selected);
    assert_eq!(task.after_selected_exclude, ["builtin/npm"]);
}

#[test]
fn runtime_config_rejects_unknown_after_selected_exclusion() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    std::fs::write(
        &config,
        "[updaters.tasks.notes]\ncommand = \"notes-sync\"\nafter_selected = true\nafter_selected_exclude = [\"missing-updater\"]\n",
    )
    .unwrap();

    let error = load_runtime_config(Some(config)).unwrap_err().to_string();
    assert!(
        error.contains("updaters.tasks.notes.after_selected_exclude"),
        "{error}"
    );
    assert!(
        error.contains("unknown task id 'missing-updater'"),
        "{error}"
    );
}

#[test]
fn duplicate_task_ids_fail_without_override() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    let first = tmp.path().join("first.toml");
    let second = tmp.path().join("second.toml");
    std::fs::write(
        &config,
        "[updaters]\ncatalogs = [\"first.toml\", \"second.toml\"]\n",
    )
    .unwrap();
    for catalog in [&first, &second] {
        std::fs::write(catalog, "[tasks.\"team/index\"]\ncommand = \"indexer\"\n").unwrap();
    }

    let error = load_runtime_config(Some(config)).unwrap_err().to_string();
    assert!(
        error.contains("duplicate updater task id 'team/index'"),
        "{error}"
    );
    assert!(error.contains("already defined"), "{error}");
}

#[test]
fn strict_validation_accepts_minimal_current_config() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    std::fs::write(
        &config,
        "[install]\nauto_update = false\n\n[updaters]\nrun_all_detected = false\n",
    )
    .unwrap();

    let report = validate_config(Some(config), true).unwrap();
    assert!(report.warnings.is_empty());
}

#[test]
fn completion_binding_priority_survives_runtime_config_parsing() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    std::fs::write(
        &config,
        concat!(
            "[[completions.tools]]\n",
            "name = \"demo\"\n",
            "provider = \"path\"\n",
            "priority = 73\n",
        ),
    )
    .unwrap();

    let runtime = load_runtime_config(Some(config)).unwrap();
    assert_eq!(runtime.completions.tools.len(), 1);
    assert_eq!(runtime.completions.tools[0].priority, Some(73));
}

#[test]
fn completion_dynamic_trust_survives_runtime_config_parsing() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    std::fs::write(
        &config,
        concat!(
            "[[completions.tools]]\n",
            "name = \"demo\"\n",
            "provider = \"path\"\n",
            "trust_dynamic = true\n",
        ),
    )
    .unwrap();

    let runtime = load_runtime_config(Some(config)).unwrap();
    assert_eq!(runtime.completions.tools.len(), 1);
    assert!(runtime.completions.tools[0].trust_dynamic);
}

#[test]
fn completion_default_shells_survive_runtime_config_parsing_and_reject_mixed_all() {
    let temp = tempfile::TempDir::new().unwrap();
    let config = temp.path().join("config.toml");
    std::fs::write(&config, "[completions]\nshells = [\"zsh\", \"bash\"]\n").unwrap();

    let runtime = load_runtime_config(Some(config.clone())).unwrap();
    assert_eq!(runtime.completions.shells, ["zsh", "bash"]);

    std::fs::write(&config, "[completions]\nshells = [\"all\", \"zsh\"]\n").unwrap();
    let error = load_runtime_config(Some(config)).unwrap_err();
    assert!(format!("{error:#}").contains("mutually exclusive"));
}

#[test]
fn path_completion_merge_marks_new_tool_as_ambient() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    std::fs::write(
        &config,
        concat!(
            "[[completions.tools]]\n",
            "name = \"demo\"\n",
            "provider = \"path\"\n",
        ),
    )
    .unwrap();

    let runtime = load_runtime_config(Some(config)).unwrap();
    let catalog: Registry =
        serde_json::from_str(r#"{"schema_version":1,"providers":[],"tools":[]}"#).unwrap();
    let merged = merge_user_completion_catalog(catalog, Some(&runtime));
    assert_eq!(merged.tools.len(), 1);
    assert!(merged.tools[0].ambient);
    assert!(!merged.tools[0].trust_dynamic);
}

#[test]
fn catalog_protocols_locks_authority_and_result_contract_are_validated() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    let catalog = tmp.path().join("catalog.toml");
    std::fs::write(
        &config,
        "[updaters]\nrun_all_detected = false\ncatalogs = [\"catalog.toml\"]\n",
    )
    .unwrap();
    std::fs::write(
        &catalog,
        concat!(
            "schema_version = 1\nengine_api = 1\nadapter_api = 1\n",
            "[tasks.\"team/index\"]\ncommand = \"indexer\"\n",
            "resource_locks = [\"index-database\"]\nauthority = \"index-owner\"\n",
            "result_protocol = 1\n",
        ),
    )
    .unwrap();

    let runtime = load_runtime_config(Some(config)).unwrap();
    let task = &runtime.updaters.custom_tasks["team/index"];
    assert_eq!(task.resource_locks, ["index-database"]);
    assert_eq!(task.authority.as_deref(), Some("index-owner"));
    assert_eq!(task.result_protocol, Some(1));
}

#[test]
fn unsupported_catalog_engine_api_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    let catalog = tmp.path().join("catalog.toml");
    std::fs::write(&config, "[updaters]\ncatalogs = [\"catalog.toml\"]\n").unwrap();
    std::fs::write(
        &catalog,
        "schema_version = 1\nengine_api = 2\nadapter_api = 1\n[tasks.\"team/index\"]\ncommand = \"indexer\"\n",
    )
    .unwrap();

    let error = load_runtime_config(Some(config)).unwrap_err().to_string();
    assert!(error.contains("engine_api=2 is unsupported"), "{error}");
}

#[test]
fn duplicate_authority_claims_and_builtin_ids_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("config.toml");
    std::fs::write(
        &config,
        concat!(
            "[updaters.tasks.\"team/first\"]\ncommand = \"first\"\nauthority = \"shared\"\n",
            "[updaters.tasks.\"team/second\"]\ncommand = \"second\"\nauthority = \"shared\"\n",
        ),
    )
    .unwrap();
    let error = load_runtime_config(Some(config.clone()))
        .unwrap_err()
        .to_string();
    assert!(error.contains("authority 'shared'"), "{error}");

    std::fs::write(
        &config,
        "[updaters.tasks.\"builtin/npm\"]\ncommand = \"custom-npm\"\n",
    )
    .unwrap();
    let error = load_runtime_config(Some(config)).unwrap_err().to_string();
    assert!(error.contains("embedded public catalog"), "{error}");
}

#[test]
fn privilege_configuration_preserves_default_and_validates_new_modes() {
    let temp = TempDir::new().unwrap();
    let config = temp.path().join("config.toml");
    std::fs::write(&config, "").unwrap();
    assert_eq!(
        load_runtime_config(Some(config.clone()))
            .unwrap()
            .updaters
            .privilege_mode,
        crate::updaters::PrivilegeMode::PromptTty
    );
    for mode in [
        "skip",
        "best_effort_skip",
        "never",
        "prompt_tty",
        "prompt",
        "fail",
        "fail_run",
        "auto",
        "required",
    ] {
        std::fs::write(
            &config,
            format!("[updaters]\nprivilege_mode = \"{mode}\"\n"),
        )
        .unwrap();
        assert_eq!(
            load_runtime_config(Some(config.clone()))
                .unwrap()
                .updaters
                .privilege_mode,
            crate::updaters::PrivilegeMode::parse(mode).unwrap(),
            "{mode}"
        );
    }
    std::fs::write(&config, "[updaters]\nprivilege_mode = \"automatic\"\n").unwrap();
    let error = load_runtime_config(Some(config)).unwrap_err().to_string();
    assert!(error.contains("auto|required"), "{error}");
}

#[test]
fn manual_service_restart_policy_accepts_only_exact_unit_names() {
    let temp = TempDir::new().unwrap();
    let config = temp.path().join("config.toml");
    for (pattern, valid) in [
        ("worker@main.service", true),
        ("worker*.service", false),
        ("-a.service", false),
        ("../worker.service", false),
        ("worker.socket", false),
        (".service", false),
    ] {
        std::fs::write(
            &config,
            format!("[updaters]\nmanual_service_restarts = [\"{pattern}\"]\n"),
        )
        .unwrap();
        assert_eq!(validate_config(Some(config.clone()), true).is_ok(), valid);
        let runtime = load_runtime_config(Some(config.clone()));
        assert_eq!(runtime.is_ok(), valid);
        if let Ok(runtime) = runtime {
            assert_eq!(runtime.updaters.manual_service_restarts.len(), 1);
            assert!(runtime.updaters.manual_service_restarts.contains(pattern));
        }
    }
}
