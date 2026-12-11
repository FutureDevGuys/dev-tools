//! Real executable acceptance for damaged run history and retention in disposable fixtures.
use serde_json::{json, Value};
use std::time::Duration;
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};
use tempfile::TempDir;
use wait_timeout::ChildExt;

struct Fixture {
    root: TempDir,
    config: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let config = root.path().join("config.toml");
        fs::create_dir(root.path().join("runs")).unwrap();
        fs::write(
            &config,
            format!(
                "[logging]\nrun_dir={:?}\n",
                root.path().join("runs").display().to_string()
            ),
        )
        .unwrap();
        Self { root, config }
    }
    fn run(&self, args: &[&str]) -> Output {
        let mut child = Command::new(
            std::env::var_os("UPDATE_ALL_INSPECTION_TEST_BINARY")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_update-all"))),
        )
        .args(["--config"])
        .arg(&self.config)
        .args(args)
        .env("HOME", self.root.path())
        .env("PATH", "")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
        if child
            .wait_timeout(Duration::from_secs(5))
            .unwrap()
            .is_none()
        {
            let _ = child.kill();
            let _ = child.wait();
            panic!("run-history command exceeded timeout");
        }
        child.wait_with_output().unwrap()
    }
    fn entry(&self, name: &str, artifact: &str) -> PathBuf {
        self.entry_with_identity(name, name, name, "completed", artifact)
    }

    fn entry_with_identity(
        &self,
        name: &str,
        run_id: &str,
        display_name: &str,
        status: &str,
        artifact: &str,
    ) -> PathBuf {
        let dir = self.root.path().join("runs").join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("run-meta.json"), json!({"schema_version":1,"run_id":run_id,"display_name":display_name,"created_unix_ms":1,"updated_unix_ms":1,"status":status,"run_dir":dir,"pid":1,"host_os":"linux","ui_mode":"plain","engine_mode":"async","selected_tasks":["npm"]}).to_string()).unwrap();
        fs::write(dir.join("run.json"), artifact).unwrap();
        dir
    }

    fn inspect(&self, args: &[&str]) -> Value {
        let args = [["runs", "inspect", "--json"].as_slice(), args].concat();
        let out = self.run(&args);
        assert!(out.status.success(), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["schema"], "update-all-run-inspection-v1");
        report["runs"].clone()
    }
}

#[test]
fn inspection_does_not_require_an_explicit_updater_catalog() {
    let f = Fixture::new();
    let id = "a7c4ed1d-4950-4721-90a8-ef4bac9d3226";
    f.entry_with_identity(
        "chosen-run",
        id,
        "kept run",
        "completed",
        r#"{"tasks":[],"exit_code":0}"#,
    );
    let logging = fs::read_to_string(&f.config).unwrap();
    fs::write(
        &f.config,
        format!("{logging}\n[updaters]\ncatalogs = [\"portable catalog.toml\"]\n"),
    )
    .unwrap();
    let catalog = f.root.path().join("portable catalog.toml");
    fs::write(&catalog, "schema_version = 1\n").unwrap();
    let expected = f.inspect(&[id, "--by", "uuid"]);
    assert_eq!(expected[0]["run_id"], id);
    assert_eq!(expected[0]["directory_name"], "chosen-run");
    assert_eq!(expected[0]["evidence_status"], "available");

    fs::remove_file(&catalog).unwrap();
    let before = snapshot(f.root.path());
    assert_eq!(f.inspect(&[id, "--by", "uuid"]), expected);
    assert_eq!(f.inspect(&["chosen-run"]), expected);

    for args in [
        ["config", "validate", "--strict"].as_slice(),
        ["runs", "prune", "--dry-run"].as_slice(),
        ["rename", id, "must stay unchanged"].as_slice(),
    ] {
        let out = f.run(args);
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        assert!(out.stdout.is_empty(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("portable catalog.toml"));
    }
    assert_eq!(snapshot(f.root.path()), before);
}

#[test]
fn inspection_does_not_require_a_discovered_updater_catalog() {
    let f = Fixture::new();
    f.entry("retained", r#"{"tasks":[],"exit_code":0}"#);
    let expected = f.inspect(&[]);
    let expected_plain = f.run(&["runs", "inspect"]).stdout;

    let catalog_dir = f.root.path().join("catalog.d/local");
    fs::create_dir_all(&catalog_dir).unwrap();
    let catalog = catalog_dir.join("workspace.toml");
    fs::write(&catalog, "[incomplete\n").unwrap();
    let before = snapshot(f.root.path());

    assert_eq!(f.inspect(&[]), expected);
    let plain = f.run(&["runs", "inspect"]);
    assert!(plain.status.success(), "{plain:?}");
    assert!(plain.stderr.is_empty(), "{plain:?}");
    assert_eq!(plain.stdout, expected_plain);

    let validation = f.run(&["config", "validate", "--strict"]);
    assert_eq!(validation.status.code(), Some(3), "{validation:?}");
    assert!(String::from_utf8_lossy(&validation.stderr).contains("workspace.toml"));
    assert_eq!(snapshot(f.root.path()), before);
}

#[test]
fn legacy_history_does_not_require_updater_catalogs() {
    for discovered in [false, true] {
        let f = Fixture::new();
        let id = "a7c4ed1d-4950-4721-90a8-ef4bac9d3226";
        let artifact = r#"{"tasks":[],"exit_code":0}"#;
        f.entry_with_identity("retained", id, "shared name", "completed", artifact);
        let older_id = "3a5cd2cc-be48-4006-b630-6cce99a110b2";
        let older = f
            .entry_with_identity("older", older_id, "shared name", "completed", artifact)
            .join("run-meta.json");
        let mut metadata: Value = serde_json::from_slice(&fs::read(&older).unwrap()).unwrap();
        metadata["updated_unix_ms"] = json!(0);
        fs::write(older, metadata.to_string()).unwrap();

        let commands: &[(&[&str], i32)] = &[
            (&["restore", "--limit", "1", "--json"], 0),
            (&["restore", "shared name", "--json"], 0),
            (&["restore"], 0),
            (&["resume", id, "--json"], 0),
            (&["resume", "shared name", "--json"], 0),
            (&["resume", "retained"], 0),
            (&["resume", "unmatched", "--json"], 1),
        ];
        let expected: Vec<_> = commands
            .iter()
            .map(|(args, status)| {
                let out = f.run(args);
                assert_eq!(out.status.code(), Some(*status), "{args:?}: {out:?}");
                out
            })
            .collect();
        let limited: Value = serde_json::from_slice(&expected[0].stdout).unwrap();
        assert_eq!(limited.as_array().unwrap().len(), 1);
        assert_eq!(limited[0]["run_id"], id);
        let ambiguity: Value = serde_json::from_slice(&expected[4].stdout).unwrap();
        assert_eq!(ambiguity["run_id"], id);
        assert!(String::from_utf8_lossy(&expected[4].stderr).contains("multiple runs matched"));

        if discovered {
            let namespace = f.root.path().join("catalog.d/local");
            fs::create_dir_all(&namespace).unwrap();
            fs::write(namespace.join("broken.toml"), "[incomplete\n").unwrap();
        } else {
            let logging = fs::read_to_string(&f.config).unwrap();
            fs::write(
                &f.config,
                format!("{logging}\n[updaters]\ncatalogs = [\"missing.toml\"]\n"),
            )
            .unwrap();
        }

        let before = snapshot(f.root.path());
        for ((args, status), previous) in commands.iter().zip(expected) {
            let out = f.run(args);
            assert_eq!(
                out.status.code(),
                Some(*status),
                "discovered={discovered}: {args:?}: {out:?}"
            );
            assert_eq!(out.stdout, previous.stdout, "{args:?}");
            assert_eq!(out.stderr, previous.stderr, "{args:?}");
        }
        assert_eq!(snapshot(f.root.path()), before);
    }
}

#[test]
fn read_only_history_preserves_primary_config_errors() {
    let f = Fixture::new();
    f.entry("retained", r#"{"tasks":[],"exit_code":0}"#);
    let check = |expected: &str| {
        let before = snapshot(f.root.path());
        for args in [
            ["runs", "inspect", "--json"].as_slice(),
            ["restore", "--json"].as_slice(),
            ["resume", "retained", "--json"].as_slice(),
        ] {
            let out = f.run(args);
            assert_eq!(out.status.code(), Some(3), "{out:?}");
            assert!(out.stdout.is_empty(), "{out:?}");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(expected),
                "{out:?}"
            );
        }
        assert_eq!(snapshot(f.root.path()), before);
    };

    let logging = fs::read_to_string(&f.config).unwrap();
    for (content, expected) in [
        ("[logging\n".to_string(), "parse config"),
        ("[logging]\nrun_dir = 17\n".to_string(), "run_dir"),
        (
            format!("{logging}\n[ui]\nmode = \"invalid\"\n"),
            "invalid ui.mode",
        ),
        (
            format!("{logging}\n[completions]\nshells = [\"bash\", \"all\"]\n"),
            "validate completions.shells",
        ),
    ] {
        fs::write(&f.config, content).unwrap();
        check(expected);
    }

    fs::remove_file(&f.config).unwrap();
    check("config file not found");
    fs::create_dir(&f.config).unwrap();
    check("config path is not a regular file");
}

#[test]
fn corrupt_neighbor_does_not_hide_healthy_history() {
    let f = Fixture::new();
    f.entry("healthy", r#"{"tasks":[],"exit_code":0}"#);
    let bad = f.entry("broken", "");
    fs::write(bad.join("run-meta.json"), "{").unwrap();
    let out = f.run(&["restore", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rows[0]["run_id"], "healthy");
    assert!(String::from_utf8_lossy(&out.stderr).contains("inspect"));
    assert!(f.run(&["resume", "healthy", "--json"]).status.success());
}

#[cfg(unix)]
#[test]
fn non_utf8_archive_path_does_not_hide_run_inspection_json() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let fixture = Fixture::new();
    let healthy_name = "café";
    let archive_id = "a7c4ed1d-4950-4721-90a8-ef4bac9d3226";
    let artifact = r#"{"schema_version":1,"tasks":[{"status":"completed"}],"exit_code":0}"#;
    let healthy = fixture.entry(healthy_name, artifact);
    let source = fixture.entry(archive_id, artifact);
    let archive = source
        .parent()
        .unwrap()
        .join(OsString::from_vec(b"archive-\xff".to_vec()));
    fs::rename(&source, &archive).unwrap();
    assert!(archive.to_str().is_none());
    let before = snapshot(fixture.root.path());

    let inspected = fixture.run(&["runs", "inspect", "--json"]);
    assert!(
        inspected.status.success(),
        "{}",
        String::from_utf8_lossy(&inspected.stderr)
    );
    let report: Value = serde_json::from_slice(&inspected.stdout).unwrap();
    assert_eq!(report["schema"], "update-all-run-inspection-v1");
    let rows = report["runs"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let archived_row = rows.iter().find(|row| row["run_id"] == archive_id).unwrap();
    assert_eq!(
        archived_row["path"].as_str(),
        Some(archive.to_string_lossy().as_ref())
    );
    assert_eq!(archived_row["evidence_status"], "available");
    assert_eq!(archived_row["task_count"], 1);
    assert_eq!(archived_row["exit_code"], 0);
    let healthy_row = rows
        .iter()
        .find(|row| row["run_id"] == healthy_name)
        .unwrap();
    assert_eq!(healthy_row["path"].as_str(), healthy.to_str());

    let exact = fixture.run(&["runs", "inspect", archive_id, "--json"]);
    assert!(
        exact.status.success(),
        "{}",
        String::from_utf8_lossy(&exact.stderr)
    );
    let exact: Value = serde_json::from_slice(&exact.stdout).unwrap();
    assert_eq!(exact["runs"], serde_json::json!([archived_row]));

    let plain = fixture.run(&["runs", "inspect"]);
    assert!(plain.status.success());
    let plain = String::from_utf8(plain.stdout).unwrap();
    assert_eq!(plain.matches("evidence=available").count(), 2);

    let restore = fixture.run(&["restore", "--json"]);
    assert!(restore.status.success());
    let restore: Vec<Value> = serde_json::from_slice(&restore.stdout).unwrap();
    let restored_archive = restore
        .iter()
        .find(|row| row["run_id"] == archive_id)
        .unwrap();
    assert_eq!(restored_archive["path"], archived_row["path"]);
    assert_eq!(snapshot(fixture.root.path()), before);
}

#[test]
fn explicit_selectors_resolve_competing_directory_names() {
    let old_id = "a7c4ed1d-4950-4721-90a8-ef4bac9d3226";
    let failed_id = "3a5cd2cc-be48-4006-b630-6cce99a110b2";
    let display_name = "weekly refresh";
    for (field, query) in [("uuid", failed_id), ("display-name", display_name)] {
        let f = Fixture::new();
        let shadow = f.entry_with_identity(
            query,
            old_id,
            "ordinary archive",
            "completed",
            r#"{"schema_version":1,"tasks":[{"status":"completed"}],"exit_code":0}"#,
        );
        let failed_dir = f.entry_with_identity(
            "run-failed",
            failed_id,
            display_name,
            "failed",
            r#"{"schema_version":1,"tasks":[{"status":"failed"}],"exit_code":1}"#,
        );
        let before = snapshot(f.root.path());

        let all = f.inspect(&[]);
        assert_eq!(all.as_array().unwrap().len(), 2);
        let positional = f.inspect(&[query]);
        let selected = f.inspect(&[query, "--by", field]);
        assert_eq!(positional.as_array().unwrap().len(), 1);
        assert_eq!(positional[0]["run_id"], old_id);
        assert_eq!(positional[0]["exit_code"], 0);
        assert_eq!(selected, f.inspect(&["run-failed"]));
        assert_eq!(selected[0]["run_id"], failed_id);
        assert_eq!(selected[0]["recorded_status"], "failed");
        assert_eq!(selected[0]["exit_code"], 1);
        assert_eq!(selected[0]["issue_count"], 1);
        let absolute = f.run(&["runs", "inspect", failed_dir.to_str().unwrap(), "--json"]);
        assert_eq!(absolute.status.code(), Some(1), "{absolute:?}");
        assert!(absolute.stdout.is_empty(), "{absolute:?}");
        assert_eq!(snapshot(f.root.path()), before);

        fs::write(shadow.join("run-meta.json"), "{").unwrap();
        let before = snapshot(f.root.path());
        let damaged = f.inspect(&[query]);
        assert_eq!(damaged.as_array().unwrap().len(), 1);
        assert_eq!(damaged[0]["metadata_status"], "malformed");
        assert!(damaged[0]["run_id"].is_null());
        assert_eq!(f.inspect(&[query, "--by", field]), selected);
        assert_eq!(snapshot(f.root.path()), before);
    }
}

#[test]
fn explicit_selectors_match_one_valid_field_and_keep_all_matching_runs() {
    let f = Fixture::new();
    let id = "a7c4ed1d-4950-4721-90a8-ef4bac9d3226";
    let other_id = "3a5cd2cc-be48-4006-b630-6cce99a110b2";
    let malformed_id = "bdb5f63f-fa1f-4c05-ae9f-d84f8453a75f";
    let artifact = r#"{"tasks":[],"exit_code":0}"#;
    f.entry_with_identity("a", id, "first", "completed", artifact);
    f.entry_with_identity("b", id, id, "completed", artifact);
    f.entry_with_identity("c", other_id, id, "completed", artifact);
    let ambiguous = f
        .entry_with_identity("ambiguous", id, id, "completed", artifact)
        .join("run-meta.json");
    let original = fs::read_to_string(&ambiguous).unwrap();
    fs::write(
        ambiguous,
        format!(
            r#"{},"run_id":"{other_id}"}}"#,
            original.strip_suffix('}').unwrap()
        ),
    )
    .unwrap();
    let malformed = f
        .entry_with_identity(malformed_id, malformed_id, id, "completed", artifact)
        .join("run-meta.json");
    fs::write(malformed, "{").unwrap();
    let before = snapshot(f.root.path());

    let valid_directories = |args: &[&str]| {
        f.inspect(args)
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["directory_name"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(valid_directories(&[id, "--by", "uuid"]), ["a", "b"]);
    assert_eq!(valid_directories(&["--by", "display-name", id]), ["b", "c"]);
    assert_eq!(valid_directories(&[id]), ["a", "b", "c"]);
    assert_eq!(valid_directories(&["b"]), ["b"]);
    assert_eq!(
        f.inspect(&[malformed_id])[0]["metadata_status"],
        "malformed"
    );
    for query in [malformed_id.to_string(), id.to_ascii_uppercase()] {
        let out = f.run(&["runs", "inspect", &query, "--by", "uuid", "--json"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr)
            .contains("no run matched the exact inspection query"));
    }
    assert_eq!(snapshot(f.root.path()), before);
}

#[test]
fn inspection_help_and_explicit_selector_usage() {
    let f = Fixture::new();
    let out = f.run(&["runs", "inspect", "--help"]);
    assert!(out.status.success(), "{out:?}");
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("--by <BY>"), "{help}");
    assert!(
        help.contains("uuid") && help.contains("display-name"),
        "{help}"
    );
    assert!(help.contains("takes precedence"), "{help}");
    for args in [
        ["--by", "uuid", "--json"],
        ["--by", "directory", "anything"],
    ] {
        let out = f.run(&[["runs", "inspect"].as_slice(), &args].concat());
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty(), "{out:?}");
    }
}

#[test]
fn inspection_reports_unknown_without_rewriting_evidence() {
    let f = Fixture::new();
    let bad = f.entry("broken", "null");
    let original = fs::read(bad.join("run-meta.json")).unwrap();
    let before = snapshot(f.root.path());
    let out = f.run(&["runs", "inspect", "broken", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["schema"], "update-all-run-inspection-v1");
    assert_eq!(report["runs"][0]["run_artifact_status"], "malformed");
    assert!(report["runs"][0]["task_count"].is_null());
    assert_eq!(fs::read(bad.join("run-meta.json")).unwrap(), original);
    assert_eq!(fs::read_to_string(bad.join("run.json")).unwrap(), "null");
    let restored: Value = serde_json::from_slice(&f.run(&["restore", "--json"]).stdout).unwrap();
    assert!(restored[0]["issue_count"].is_null());
    let plain = f.run(&["resume", "broken"]);
    assert!(String::from_utf8_lossy(&plain.stdout).contains("Issue count: ?"));
    assert_eq!(snapshot(f.root.path()), before);
}

#[test]
fn inspection_and_legacy_history_reject_duplicate_observed_artifact_fields() {
    let f = Fixture::new();
    let duplicates = [
        (
            "summary-last-clean",
            r#"{"schema_version":1,"tasks":[{"status":"failed"}],"exit_code":1,"tasks":[],"exit_code":0}"#,
        ),
        (
            "summary-last-failure",
            r#"{"schema_version":1,"tasks":[],"exit_code":0,"tasks":[{"status":"failed"}],"exit_code":1}"#,
        ),
        (
            "identical-exit",
            r#"{"tasks":[],"exit_code":0,"exit_code":0}"#,
        ),
        (
            "null-first-exit",
            r#"{"tasks":[],"exit_code":null,"exit_code":0}"#,
        ),
        (
            "duplicate-timing",
            r#"{"tasks":[],"tasks_elapsed_ms":19,"tasks_elapsed_ms":0}"#,
        ),
        (
            "version-last-v1",
            r#"{"schema_version":2,"schema_version":1,"tasks":[]}"#,
        ),
        (
            "version-last-future",
            r#"{"schema_version":1,"schema_version":2,"tasks":[]}"#,
        ),
        (
            "duplicate-task-status",
            r#"{"tasks":[{"status":"failed","\u0073tatus":"completed"}],"exit_code":0}"#,
        ),
        (
            "duplicate-issue-flag",
            r#"{"tasks":[{"status":"completed","completed_with_issues":true,"completed_with_issues":false}]}"#,
        ),
        (
            "duplicate-advisories",
            r#"{"tasks":[{"status":"completed","advisories":[{"severity":"error"}],"advisories":[]}]}"#,
        ),
        (
            "duplicate-advisory-severity",
            r#"{"tasks":[{"status":"completed","advisories":[{"severity":"error","severity":"info"}]}]}"#,
        ),
        (
            "duplicate-advisory-code",
            r#"{"tasks":[{"status":"completed","advisories":[{"severity":"info","code":"deferred","code":"notice"}]}]}"#,
        ),
        (
            "duplicate-sections",
            r#"{"tasks":[{"status":"completed","report_sections":[{"rows":[{"status":"failed"}]}],"report_sections":[]}]}"#,
        ),
        (
            "duplicate-rows",
            r#"{"tasks":[{"status":"completed","report_sections":[{"rows":[{"status":"failed"}],"rows":[]}]}]}"#,
        ),
        (
            "duplicate-row-status",
            r#"{"tasks":[{"status":"completed","report_sections":[{"rows":[{"status":"failed","status":"passed"}]}]}]}"#,
        ),
    ];
    for (name, artifact) in duplicates {
        f.entry_with_identity(name, name, name, "failed", artifact);
    }

    let before = snapshot(f.root.path());
    let inspect = f.inspect(&[]);
    let rows = inspect.as_array().unwrap();
    assert_eq!(rows.len(), duplicates.len());
    for row in rows {
        assert_eq!(row["metadata_status"], "loaded", "{row}");
        assert_eq!(row["recorded_status"], "failed", "{row}");
        assert_eq!(row["run_artifact_status"], "malformed", "{row}");
        assert_eq!(row["evidence_status"], "incomplete", "{row}");
        for fact in ["task_count", "issue_count", "exit_code"] {
            assert!(row[fact].is_null(), "{row}");
        }
    }

    let restored = f.run(&["restore", "--json"]);
    assert!(restored.status.success(), "{restored:?}");
    assert!(restored.stderr.is_empty(), "{restored:?}");
    let stored: Vec<Value> = serde_json::from_slice(&restored.stdout).unwrap();
    assert_eq!(stored.len(), duplicates.len());
    for row in &stored {
        assert_eq!(row["status"], "failed", "{row}");
        assert_eq!(row["run_json_status"], "malformed", "{row}");
        for fact in ["task_count", "issue_count", "exit_code", "elapsed_ms"] {
            assert!(row[fact].is_null(), "{row}");
        }
    }
    let resumed = f.run(&["resume", "summary-last-clean", "--json"]);
    assert!(resumed.status.success(), "{resumed:?}");
    let selected: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(
        stored
            .iter()
            .find(|row| row["run_id"] == "summary-last-clean"),
        Some(&selected)
    );
    let plain = f.run(&["resume", "summary-last-clean"]);
    assert!(plain.status.success(), "{plain:?}");
    let plain = String::from_utf8(plain.stdout).unwrap();
    assert!(plain.contains("Run artifact: malformed"), "{plain}");
    assert!(plain.contains("Issue count: ?"), "{plain}");
    assert_eq!(snapshot(f.root.path()), before);
}

#[test]
fn inspection_accepts_legacy_and_ignores_unobserved_artifact_fields() {
    let f = Fixture::new();
    let fixtures = [
        (
            "legacy",
            r#"{"tasks":[{"status":"skipped"}],"exit_code":null,"tasks_elapsed_ms":"unavailable"}"#,
            "loaded",
        ),
        (
            "extension",
            r#"{"schema_version":1,"tasks":[{"status":"completed","unknown":{"status":"first","status":"second"},"arbitrary":1,"arbitrary":2,"advisories":[{"severity":"info","code":"deferred","ext":true,"ext":false}]}],"exit_code":0,"issue_count":100,"issue_count":0}"#,
            "loaded",
        ),
        (
            "future",
            r#"{"schema_version":2,"tasks":{"future_shape":true},"tasks":{"valid_for_future":true}}"#,
            "unsupported",
        ),
        (
            "explicit-null-version",
            r#"{"schema_version":null,"tasks":[]}"#,
            "unsupported",
        ),
    ];
    for (name, artifact, _) in fixtures {
        f.entry(name, artifact);
    }

    let before = snapshot(f.root.path());
    for (name, _, expected) in fixtures {
        let rows = f.inspect(&[name]);
        let row = &rows[0];
        assert_eq!(row["run_artifact_status"], expected, "{row}");
        if expected == "unsupported" {
            assert_eq!(row["evidence_status"], "incomplete", "{row}");
            assert!(row["task_count"].is_null(), "{row}");
        } else {
            assert_eq!(row["evidence_status"], "available", "{row}");
            assert_eq!(row["task_count"], 1, "{row}");
            if name == "extension" {
                assert_eq!(row["issue_count"], 1, "{row}");
                assert_eq!(row["exit_code"], 0, "{row}");
            } else {
                assert_eq!(row["issue_count"], 0, "{row}");
                assert!(row["exit_code"].is_null(), "{row}");
            }
        }
    }
    assert_eq!(snapshot(f.root.path()), before);
}

#[test]
fn wrong_shaped_artifacts_are_not_successful_empty_runs() {
    let f = Fixture::new();
    for (i, artifact) in [
        "null",
        "{}",
        r#"{"tasks":"oops"}"#,
        r#"{"tasks":[null]}"#,
        r#"{"tasks":[{"status":"invented"}]}"#,
    ]
    .iter()
    .enumerate()
    {
        f.entry(&format!("bad-{i}"), artifact);
    }
    let out = f.run(&["restore", "--json"]);
    assert!(out.status.success());
    let rows: Value = serde_json::from_slice(&out.stdout).unwrap();
    for row in rows.as_array().unwrap() {
        assert_eq!(row["run_json_status"], "malformed");
        assert!(row["task_count"].is_null());
    }
}

#[test]
fn active_finalizing_metadata_and_warning_skips_remain_truthful() {
    let f = Fixture::new();
    let dir = f.entry("active", r#"{"tasks":[{"status":"skipped","advisories":[{"severity":"warning","code":"deferred"}]}]}"#);
    let path = dir.join("run-meta.json");
    let mut metadata: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    metadata["status"] = json!("finalizing");
    fs::write(&path, metadata.to_string()).unwrap();
    let out = f.run(&["resume", "active", "--json"]);
    assert!(out.status.success());
    let row: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(row["status"], "finalizing");
    assert_eq!(row["issue_count"], 1);
    fs::write(
        dir.join("run.json"),
        r#"{"tasks":[{"status":"skipped","advisories":"damaged"}]}"#,
    )
    .unwrap();
    let out = f.run(&["resume", "active", "--json"]);
    let row: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(row["issue_count"].is_null());
}

#[test]
fn plain_inspection_distinguishes_finalizing_from_available_snapshot() {
    let f = Fixture::new();
    let dir = f.entry(
        "retained",
        r#"{"tasks":[{"status":"completed"}],"exit_code":0}"#,
    );
    let path = dir.join("run-meta.json");
    let mut metadata: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    metadata["status"] = json!("finalizing");
    fs::write(&path, metadata.to_string()).unwrap();
    let before = snapshot(f.root.path());
    let plain = f.run(&["runs", "inspect", "retained"]);
    assert!(plain.status.success());
    let output = String::from_utf8_lossy(&plain.stdout);
    assert!(output.contains("recorded status=finalizing"), "{output}");
    assert!(
        output.contains(
            "Available means readable snapshots, not a verified final invocation outcome."
        ),
        "{output}"
    );
    let json = f.run(&["runs", "inspect", "retained", "--json"]);
    assert!(json.status.success());
    let report: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["runs"][0]["evidence_status"], "available");
    assert_eq!(report["runs"][0]["recorded_status"], "finalizing");
    assert_eq!(report["runs"][0]["exit_code"], 0);
    assert_eq!(snapshot(f.root.path()), before);
}

#[test]
fn unsupported_and_oversized_evidence_is_unknown() {
    let f = Fixture::new();
    let dir = f.entry("future", r#"{"schema_version":99,"tasks":[]}"#);
    let path = dir.join("run-meta.json");
    let mut metadata: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    metadata["schema_version"] = json!(99);
    fs::write(&path, metadata.to_string()).unwrap();
    let out = f.run(&["runs", "inspect", "future", "--json"]);
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["runs"][0]["metadata_status"], "unsupported");
    assert_eq!(report["runs"][0]["run_artifact_status"], "unsupported");
    assert!(report["runs"][0]["run_id"].is_null());
    let file = fs::File::create(dir.join("run.json")).unwrap();
    file.set_len(9 * 1024 * 1024).unwrap();
    let out = f.run(&["runs", "inspect", "--json"]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["runs"][0]["run_artifact_status"], "oversized");
}

fn configured_prune_root(f: &Fixture, suffix: &str) -> PathBuf {
    let root = f.root.path().join("runs");
    let path = format!("{}{suffix}", root.display());
    fs::write(&f.config, format!("[logging]\nrun_dir={path:?}\n")).unwrap();
    root
}

#[test]
fn retention_preview_reports_a_genuinely_absent_or_empty_run_root() {
    let suffixes: &[&str] = if cfg!(unix) { &["", "/", "/."] } else { &[""] };
    for present in [false, true] {
        let f = Fixture::new();
        let root = f.root.path().join("runs");
        if !present {
            fs::remove_dir(&root).unwrap();
        }
        for suffix in suffixes {
            configured_prune_root(&f, suffix);
            let before = snapshot(f.root.path());
            let out = f.run(&["runs", "prune", "--dry-run"]);
            assert_eq!(snapshot(f.root.path()), before);
            assert!(
                out.status.success() && out.stderr.is_empty(),
                "present={present}, suffix={suffix:?}: {out:?}"
            );
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(
                report,
                json!({"dry_run": true, "removed": [], "retained": [], "reclaimed_bytes": 0})
            );
        }
    }
}

#[test]
#[cfg(unix)]
fn retention_preview_rejects_a_dangling_configured_run_root() {
    assert_dangling_run_root_rejected("");
}

#[test]
#[cfg(unix)]
fn retention_preview_rejects_a_dangling_run_root_with_trailing_slash() {
    assert_dangling_run_root_rejected("/");
}

#[test]
#[cfg(unix)]
fn retention_preview_rejects_a_dangling_run_root_with_trailing_dot() {
    assert_dangling_run_root_rejected("/.");
}

#[cfg(unix)]
fn assert_dangling_run_root_rejected(suffix: &str) {
    use std::os::unix::fs::symlink;

    let f = Fixture::new();
    let root = configured_prune_root(&f, suffix);
    let missing_target = PathBuf::from("unmounted-runs");
    fs::remove_dir(&root).unwrap();
    symlink(&missing_target, &root).unwrap();
    let before = snapshot(f.root.path());

    let out = f.run(&["runs", "prune", "--dry-run"]);
    assert_eq!(snapshot(f.root.path()), before);
    assert_eq!(fs::read_link(&root).unwrap(), missing_target);
    assert!(!f.root.path().join(missing_target).exists());
    assert!(!out.status.success(), "suffix={suffix:?}: {out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(
        error.contains("run root is not a real directory"),
        "{error}"
    );
    assert!(error.contains(root.to_str().unwrap()), "{error}");
}

#[test]
fn retention_prunes_only_expired_runs_with_supported_metadata() {
    let f = Fixture::new();
    let artifact = r#"{"tasks":[],"exit_code":0}"#;
    let expired = f.entry("expired", artifact);
    for (name, key, value, status) in [
        ("future", "schema_version", json!(99), "unsupported"),
        ("malformed", "run_id", json!(""), "malformed"),
        (
            "oversized",
            "display_name",
            json!("x".repeat(300 * 1024)),
            "oversized",
        ),
        ("active", "status", json!("running"), "loaded"),
    ] {
        let metadata = f.entry(name, artifact).join("run-meta.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&metadata).unwrap()).unwrap();
        doc[key] = value;
        fs::write(metadata, doc.to_string()).unwrap();
        let out = f.run(&["runs", "inspect", name, "--json"]);
        assert!(out.status.success());
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["runs"][0]["metadata_status"], status);
    }
    let duplicate = f.entry("duplicate", artifact).join("run-meta.json");
    let original = fs::read_to_string(&duplicate).unwrap();
    fs::write(
        duplicate,
        format!(
            r#"{},"run_id":"other-id"}}"#,
            original.strip_suffix('}').unwrap()
        ),
    )
    .unwrap();

    let before = snapshot(f.root.path());
    let preview = f.run(&["runs", "prune", "--dry-run"]);
    assert!(preview.status.success());
    let mut expected: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(expected["dry_run"], true);
    assert_eq!(expected["removed"], json!(["expired"]));
    assert_eq!(
        expected["retained"],
        json!(["active", "duplicate", "future", "malformed", "oversized"])
    );
    let duplicate = f.run(&["runs", "inspect", "duplicate", "--json"]);
    assert!(duplicate.status.success());
    let report: Value = serde_json::from_slice(&duplicate.stdout).unwrap();
    assert_eq!(report["runs"][0]["metadata_status"], "malformed");
    assert_eq!(snapshot(f.root.path()), before);

    let applied = f.run(&["runs", "prune"]);
    assert!(applied.status.success());
    expected["dry_run"] = json!(false);
    let actual: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(actual, expected);
    assert_eq!(
        snapshot(f.root.path()),
        before
            .into_iter()
            .filter(|(path, _, _)| !path.starts_with(&expired))
            .collect::<Vec<_>>()
    );
}

#[test]
#[cfg(unix)]
fn symlinks_and_fifos_are_not_followed_or_opened() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    let dir = f.entry("unsafe", "");
    fs::remove_file(dir.join("run.json")).unwrap();
    symlink("/dev/zero", dir.join("run.json")).unwrap();
    fs::remove_file(dir.join("run-meta.json")).unwrap();
    use std::os::unix::ffi::OsStrExt;
    let fifo = std::ffi::CString::new(dir.join("run-meta.json").as_os_str().as_bytes()).unwrap();
    // SAFETY: the temporary path is a live NUL-terminated CString.
    #[allow(unsafe_code)]
    let created = unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) };
    assert_eq!(created, 0);
    let out = f.run(&["runs", "inspect", "--json"]);
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["runs"][0]["metadata_status"], "unsafe");
    assert_eq!(report["runs"][0]["run_artifact_status"], "unsafe");
    assert!(!f.run(&["rename", "unsafe", "new-name"]).status.success());
    assert!(fs::symlink_metadata(dir.join("run.json"))
        .unwrap()
        .file_type()
        .is_symlink());
}

fn snapshot(root: &std::path::Path) -> Vec<(PathBuf, Vec<u8>, u32)> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        let metadata = fs::symlink_metadata(&path).unwrap();
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode()
        };
        #[cfg(not(unix))]
        let mode = u32::from(metadata.permissions().readonly());
        let bytes = if metadata.is_file() {
            fs::read(&path).unwrap()
        } else {
            Vec::new()
        };
        entries.push((path.clone(), bytes, mode));
        if metadata.is_dir() {
            entries.extend(snapshot(&path));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

#[test]
fn exact_directory_inspection_works_beside_large_unrelated_history() {
    let f = Fixture::new();
    f.entry("target", "null");
    for index in 0..9 {
        let dir = f.entry(&format!("large-{index}"), "");
        fs::File::create(dir.join("run.json"))
            .unwrap()
            .set_len(8 * 1024 * 1024)
            .unwrap();
    }
    assert!(!f.run(&["runs", "inspect", "--json"]).status.success());
    let out = f.run(&["runs", "inspect", "target", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["runs"].as_array().unwrap().len(), 1);
    for field in ["uuid", "display-name"] {
        let exact_field = f.run(&["runs", "inspect", "target", "--by", field, "--json"]);
        assert_eq!(exact_field.status.code(), Some(1), "{exact_field:?}");
        assert!(exact_field.stdout.is_empty(), "{exact_field:?}");
        assert!(String::from_utf8_lossy(&exact_field.stderr).contains("64 MiB observation bound"));
    }
}

#[test]
fn explicit_info_deferral_is_counted_in_existing_run_history() {
    let f = Fixture::new();
    for status in ["completed", "skipped"] {
        let name = format!("deferred-{status}");
        let artifact = format!("{{\"tasks\":[{{\"status\":\"{status}\",\"completed_with_issues\":false,\"advisories\":[{{\"severity\":\"info\",\"code\":\"deferred\"}}]}}],\"issue_count\":0,\"exit_code\":2}}");
        f.entry(&name, &artifact);
        let out = f.run(&["resume", &name, "--json"]);
        assert!(out.status.success());
        let run: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(run["issue_count"], 1);
        let inspect: Value =
            serde_json::from_slice(&f.run(&["runs", "inspect", &name, "--json"]).stdout).unwrap();
        assert_eq!(inspect["runs"][0]["issue_count"], 1);
    }
}
