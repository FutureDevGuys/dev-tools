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
        let dir = self.root.path().join("runs").join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("run-meta.json"), json!({"schema_version":1,"run_id":name,"display_name":name,"created_unix_ms":1,"updated_unix_ms":1,"status":"completed","run_dir":dir,"pid":1,"host_os":"linux","ui_mode":"plain","engine_mode":"async","selected_tasks":["npm"]}).to_string()).unwrap();
        fs::write(dir.join("run.json"), artifact).unwrap();
        dir
    }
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
