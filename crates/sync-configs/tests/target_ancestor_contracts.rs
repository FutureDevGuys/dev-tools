//! Reject impossible manifest target graphs before writing targets or convergence state.
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use tempfile::TempDir;

const FILE_AT_PARENT: &str =
    "  - name: parent-file\n    source: ./main.conf\n    target: ./not-created\n    mode: copy\n";
const NESTED_FILE: &str = "  - name: nested-file\n    source: ./child.conf\n    target: ./not-created/b.conf\n    mode: copy\n";
const SIBLING_FILE: &str = "  - name: sibling-file\n    source: ./main.conf\n    target: ./not-created/a.conf\n    mode: copy\n";
const DIRECTORY_TREE: &str =
    "  - name: tree\n    source: ./source-tree\n    target: ./not-created\n    mode: copy\n";

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn visit(root: &Path, dir: &Path, files: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap().to_owned();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                files.insert(relative, None);
                visit(root, &path, files);
            } else {
                assert!(kind.is_file(), "unexpected filesystem object: {path:?}");
                files.insert(relative, Some(fs::read(path).unwrap()));
            }
        }
    }

    let mut files = BTreeMap::new();
    visit(root, root, &mut files);
    files
}

fn run_read_only_fixture(
    entries: &str,
    flags: &[&str],
    format: &str,
    existing_parent: bool,
) -> Output {
    let dir = TempDir::new().expect("isolated preview fixture");
    let root = dir.path();
    fs::write(root.join("main.conf"), "first fixture\n").unwrap();
    fs::write(root.join("child.conf"), "second fixture\n").unwrap();
    fs::create_dir_all(root.join("source-tree/subdir")).unwrap();
    fs::write(root.join("source-tree/from-tree.conf"), "tree child\n").unwrap();
    fs::write(
        root.join("source-tree/subdir/deeper.conf"),
        "nested tree child\n",
    )
    .unwrap();
    if existing_parent {
        fs::create_dir(root.join("not-created")).unwrap();
        fs::write(
            root.join("not-created/keep.conf"),
            "existing directory content\n",
        )
        .unwrap();
    }
    fs::write(root.join("manifest.yaml"), format!("entries:\n{entries}")).unwrap();
    let before = snapshot(root);

    let mut command = Command::new(env!("CARGO_BIN_EXE_sync-configs"));
    command
        .env_clear()
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("XDG_STATE_HOME", root.join("state"))
        .env("LOCALAPPDATA", root.join("local"))
        .env("TMPDIR", root)
        .env("TMP", root)
        .env("TEMP", root)
        .env("LC_ALL", "C")
        .current_dir(root)
        .stdin(Stdio::null())
        .args([
            "--config",
            "manifest.yaml",
            "--log-style",
            "off",
            "--no-color",
            "--format",
            format,
        ])
        .args(flags);
    if cfg!(windows) {
        for name in ["SystemRoot", "ComSpec"] {
            if let Some(value) = env::var_os(name) {
                command.env(name, value);
            }
        }
    } else {
        command.env("PATH", "/usr/bin:/bin");
    }

    let output = command.output().expect("run sync-configs manifest");
    assert_eq!(
        snapshot(root),
        before,
        "manifest check changed the filesystem: {output:?}"
    );
    output
}

fn preview(entries: &str, flag: &str, format: &str) -> Output {
    run_read_only_fixture(entries, &[flag], format, false)
}

fn success_json(output: &Output) {
    assert!(output.status.success(), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).expect("preview JSON");
    assert_eq!(result["exit_code"], 0);
    assert_eq!(result["outcome"], "completed");
}

fn failure_json(output: &Output) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).expect("preview JSON");
    assert_eq!(result["exit_code"], 1);
    assert_eq!(result["outcome"], "failed");
    assert_eq!(result["error_kind"], "convergence_failed");
}

#[test]
fn validate_rejects_a_file_target_that_must_also_be_a_directory() {
    let entries = format!("{FILE_AT_PARENT}{NESTED_FILE}");
    failure_json(&preview(&entries, "--validate", "json"));

    let output = preview(&entries, "--validate", "text");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    for expected in ["parent-file", "nested-file", "not-created", "b.conf"] {
        assert!(
            stderr.contains(expected),
            "missing {expected:?} in {stderr}"
        );
    }
}

#[test]
fn dry_run_rejects_the_same_collision_in_child_first_order() {
    let entries = format!("{NESTED_FILE}{FILE_AT_PARENT}");
    failure_json(&preview(&entries, "--dry-run", "json"));
}

#[test]
fn dry_run_checks_ancestor_conflicts_after_expanding_a_directory_source() {
    let entries = format!("{DIRECTORY_TREE}    directory_strategy: recursive\n{NESTED_FILE}")
        .replace(
            "./not-created/b.conf",
            "./not-created/from-tree.conf/b.conf",
        );
    failure_json(&preview(&entries, "--dry-run", "json"));
}

#[test]
fn apply_rejects_the_collision_before_creating_either_target_or_the_lock() {
    let entries = format!("{FILE_AT_PARENT}{NESTED_FILE}");
    failure_json(&run_read_only_fixture(&entries, &[], "json", false));
}

#[test]
fn sibling_files_and_directory_sources_can_share_a_real_parent_target() {
    for entries in [
        format!("{SIBLING_FILE}{NESTED_FILE}"),
        format!("{DIRECTORY_TREE}{NESTED_FILE}"),
        format!("{DIRECTORY_TREE}    directory_strategy: recursive\n{NESTED_FILE}"),
    ] {
        for flag in ["--validate", "--dry-run"] {
            success_json(&preview(&entries, flag, "json"));
        }
    }
}

#[test]
fn a_preserved_existing_directory_or_a_missing_source_does_not_claim_a_file_ancestor() {
    let entries = format!("{FILE_AT_PARENT}{NESTED_FILE}");
    let missing = entries.replace("./main.conf", "./missing.conf");
    for flag in ["--validate", "--dry-run"] {
        success_json(&run_read_only_fixture(&entries, &[flag], "json", true));
        success_json(&preview(&missing, flag, "json"));
    }
}
