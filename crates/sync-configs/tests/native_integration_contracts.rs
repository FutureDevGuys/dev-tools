#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};
use tempfile::TempDir;

#[derive(Debug)]
struct Sandbox {
    root: TempDir,
}

impl Sandbox {
    fn new() -> Self {
        let root = TempDir::new().expect("create isolated sync-configs sandbox");
        for name in ["home", "config", "state", "cache", "data", "tmp"] {
            fs::create_dir(root.path().join(name)).expect("create isolated platform directory");
        }
        Self { root }
    }

    fn path(&self) -> &Path {
        self.root.path()
    }

    fn write(&self, relative: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path().join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create fixture parent");
        }
        fs::write(&path, contents).expect("write fixture");
        path
    }

    fn manifest(&self, contents: &str) -> PathBuf {
        self.write("manifest.yaml", contents)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum SnapshotNode {
    Directory,
    File(Vec<u8>),
    Symlink(String),
}

fn sync_configs_command(sandbox: &Sandbox) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sync-configs"));
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", sandbox.path().join("home"))
        .env("XDG_CONFIG_HOME", sandbox.path().join("config"))
        .env("XDG_STATE_HOME", sandbox.path().join("state"))
        .env("XDG_CACHE_HOME", sandbox.path().join("cache"))
        .env("XDG_DATA_HOME", sandbox.path().join("data"))
        .env("TMPDIR", sandbox.path().join("tmp"))
        .env("SYNC_CONFIGS_LOG_ROOT", sandbox.path().join("logs"))
        .env("LC_ALL", "C.UTF-8")
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .current_dir(sandbox.path());
    command
}

fn run(sandbox: &Sandbox, manifest: &Path, extra_arguments: &[&str]) -> Output {
    let mut command = sync_configs_command(sandbox);
    command
        .args([
            "--no-color",
            "--log-style",
            "off",
            "--format",
            "json",
            "--config",
        ])
        .arg(manifest)
        .args(extra_arguments);
    command.output().expect("execute sync-configs candidate")
}

fn run_parse_case(sandbox: &Sandbox, arguments: &[&str]) -> Output {
    sync_configs_command(sandbox)
        .args(arguments)
        .output()
        .expect("execute sync-configs parse case")
}

fn json_output(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "expected exactly one JSON document ({error}); stdout={:?}; stderr={:?}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "stdout={:?} stderr={:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn snapshot(root: &Path) -> BTreeMap<String, SnapshotNode> {
    fn visit(base: &Path, path: &Path, result: &mut BTreeMap<String, SnapshotNode>) {
        let mut children = fs::read_dir(path)
            .expect("read snapshot directory")
            .map(|child| child.expect("read snapshot item").path())
            .collect::<Vec<_>>();
        children.sort();
        for child in children {
            let relative = child
                .strip_prefix(base)
                .expect("snapshot child under root")
                .to_string_lossy()
                .replace('\\', "/");
            let metadata = fs::symlink_metadata(&child).expect("snapshot metadata");
            if metadata.file_type().is_symlink() {
                let raw = fs::read_link(&child).expect("read snapshot symlink");
                let rendered = if raw.is_absolute() {
                    raw.strip_prefix(base)
                        .map(|relative| format!("<root>/{}", relative.display()))
                        .unwrap_or_else(|_| raw.display().to_string())
                } else {
                    raw.display().to_string()
                };
                result.insert(relative, SnapshotNode::Symlink(rendered));
            } else if metadata.is_dir() {
                result.insert(relative, SnapshotNode::Directory);
                visit(base, &child, result);
            } else if metadata.is_file() {
                result.insert(
                    relative,
                    SnapshotNode::File(fs::read(&child).expect("read snapshot file")),
                );
            } else {
                panic!("unexpected special file in snapshot: {}", child.display());
            }
        }
    }

    let mut result = BTreeMap::new();
    if root.exists() {
        visit(root, root, &mut result);
    }
    result
}

fn ordinary_file_identity(path: &Path) -> (u64, std::time::SystemTime) {
    let metadata = fs::metadata(path).expect("target metadata");
    (metadata.len(), metadata.modified().expect("target mtime"))
}

fn copy_fixture(sandbox: &Sandbox) -> PathBuf {
    sandbox.write("source.txt", "desired\n");
    sandbox.manifest(&format!(
        "default_mode: copy\nentries:\n  - name: copy-file\n    source: ./source.txt\n    target: {}\n",
        sandbox.path().join("output/target.txt").display()
    ))
}

#[test]
fn copy_first_and_second_pass_are_idempotent() {
    let sandbox = Sandbox::new();
    let manifest = copy_fixture(&sandbox);

    let first = run(&sandbox, &manifest, &[]);
    assert_success(&first);
    assert_eq!(
        fs::read(sandbox.path().join("output/target.txt")).unwrap(),
        b"desired\n"
    );

    let before = ordinary_file_identity(&sandbox.path().join("output/target.txt"));
    let second = run(&sandbox, &manifest, &[]);
    assert_success(&second);
    assert_eq!(
        ordinary_file_identity(&sandbox.path().join("output/target.txt")),
        before
    );
}

#[test]
fn symlink_creation_and_second_pass_are_stable() {
    let sandbox = Sandbox::new();
    sandbox.write("source.txt", "source\n");
    let manifest = sandbox.manifest(&format!(
        "entries:\n  - name: linked\n    source: ./source.txt\n    target: {}\n    mode: symlink\n",
        sandbox.path().join("output/linked.txt").display()
    ));

    let first = run(&sandbox, &manifest, &[]);
    assert_success(&first);
    let link = fs::read_link(sandbox.path().join("output/linked.txt")).unwrap();
    assert_eq!(
        link.strip_prefix(sandbox.path()).unwrap(),
        Path::new("source.txt")
    );

    let second = run(&sandbox, &manifest, &[]);
    assert_success(&second);
    assert_eq!(
        fs::read_link(sandbox.path().join("output/linked.txt")).unwrap(),
        link
    );
}

fn directory_fixture(sandbox: &Sandbox) -> PathBuf {
    sandbox.write("tree/keep.txt", "keep\n");
    sandbox.write("tree/drop.tmp", "drop\n");
    sandbox.write("tree/nested/also.txt", "nested\n");
    sandbox.write("literal.txt", "base\n");
    sandbox.write("literal.override.txt", "override\n");
    sandbox.manifest(&format!(
        "entries:\n  - name: recursive\n    source: ./tree\n    target: {}\n    mode: copy\n    directory_strategy: recursive\n    exclude: ['*.tmp']\n    discover_ignore_files: false\n    use_default_filters: false\n  - name: source-override\n    source: ./literal.txt\n    target: {}\n    mode: copy\n",
        sandbox.path().join("output/tree").display(),
        sandbox.path().join("output/overridden.txt").display(),
    ))
}

#[test]
fn directory_expansion_filters_and_source_overrides_converge() {
    let sandbox = Sandbox::new();
    let manifest = directory_fixture(&sandbox);
    let output = run(&sandbox, &manifest, &[]);
    assert_success(&output);
    assert!(!sandbox.path().join("output/tree/drop.tmp").exists());
    assert_eq!(
        fs::read_to_string(sandbox.path().join("output/overridden.txt")).unwrap(),
        "override\n"
    );
    assert_eq!(
        snapshot(&sandbox.path().join("output")),
        BTreeMap::from([
            (
                "overridden.txt".to_owned(),
                SnapshotNode::File(b"override\n".to_vec())
            ),
            ("tree".to_owned(), SnapshotNode::Directory),
            (
                "tree/keep.txt".to_owned(),
                SnapshotNode::File(b"keep\n".to_vec())
            ),
            ("tree/nested".to_owned(), SnapshotNode::Directory),
            (
                "tree/nested/also.txt".to_owned(),
                SnapshotNode::File(b"nested\n".to_vec())
            ),
        ])
    );
}

fn overlay_fixture(sandbox: &Sandbox) -> PathBuf {
    sandbox.write(
        "desired.json",
        "{\"managed\":{\"enabled\":true},\"shape\":\"new\"}\n",
    );
    sandbox.write(
        "output/settings.json",
        "{\"managed\":{\"enabled\":false,\"keep\":7},\"shape\":{\"old\":1},\"user\":\"stay\"}\n",
    );
    sandbox.write(
        "desired.toml",
        "[managed]\nenabled = true\nname = \"native\"\n",
    );
    sandbox.write(
        "output/settings.toml",
        "user = \"stay\"\n\n[managed]\nenabled = false\nkeep = 7\n",
    );
    sandbox.manifest(&format!(
        "entries:\n  - name: json\n    source: ./desired.json\n    target: {}\n    mode: json_overlay\n  - name: toml\n    source: ./desired.toml\n    target: {}\n    mode: toml_overlay\n",
        sandbox.path().join("output/settings.json").display(),
        sandbox.path().join("output/settings.toml").display(),
    ))
}

#[test]
fn json_and_toml_overlays_converge_semantically() {
    let sandbox = Sandbox::new();
    let manifest = overlay_fixture(&sandbox);
    let first = run(&sandbox, &manifest, &[]);
    assert_success(&first);

    let json_value: Value = serde_json::from_slice(
        &fs::read(sandbox.path().join("output/settings.json")).expect("JSON target"),
    )
    .expect("valid JSON target");
    assert_eq!(json_value["managed"]["enabled"], true);
    assert_eq!(json_value["managed"]["keep"], 7);
    assert_eq!(json_value["shape"], "new");
    assert_eq!(json_value["user"], "stay");

    let toml = fs::read_to_string(sandbox.path().join("output/settings.toml")).unwrap();
    let document = toml
        .parse::<toml_edit::DocumentMut>()
        .expect("valid TOML target");
    assert_eq!(document["user"].as_str(), Some("stay"));
    assert_eq!(document["managed"]["enabled"].as_bool(), Some(true));
    assert_eq!(document["managed"]["name"].as_str(), Some("native"));
    assert_eq!(document["managed"]["keep"].as_integer(), Some(7));

    let json_before = fs::read(sandbox.path().join("output/settings.json")).unwrap();
    let toml_before = fs::read(sandbox.path().join("output/settings.toml")).unwrap();
    let second = run(&sandbox, &manifest, &[]);
    assert_success(&second);
    assert_eq!(
        fs::read(sandbox.path().join("output/settings.json")).unwrap(),
        json_before
    );
    assert_eq!(
        fs::read(sandbox.path().join("output/settings.toml")).unwrap(),
        toml_before
    );
}

fn profile_fixture(sandbox: &Sandbox) -> (PathBuf, PathBuf) {
    sandbox.write("linux.txt", "linux\n");
    sandbox.write("desktop.txt", "desktop\n");
    sandbox.write("windows.txt", "windows\n");
    let manifest = sandbox.manifest(&format!(
        "entries:\n  - name: linux\n    source: ./linux.txt\n    target: {}\n    mode: copy\n    profiles: [linux]\n  - name: desktop\n    source: ./desktop.txt\n    target: {}\n    mode: copy\n    profiles: [desktop]\n  - name: windows\n    source: ./windows.txt\n    target: {}\n    mode: copy\n    profiles: [windows]\n",
        sandbox.path().join("output/linux.txt").display(),
        sandbox.path().join("output/desktop.txt").display(),
        sandbox.path().join("output/windows.txt").display(),
    ));
    let profile_map = sandbox.write(
        "profiles.yaml",
        "schema_version: 1\nprofiles:\n  workstation: [linux, desktop, linux]\n",
    );
    (manifest, profile_map)
}

#[test]
fn profile_map_selection_and_order_are_stable() {
    let sandbox = Sandbox::new();
    let (manifest, profile_map) = profile_fixture(&sandbox);
    let map_arg = profile_map.to_string_lossy().into_owned();
    let output = run(
        &sandbox,
        &manifest,
        &["--profile-map", &map_arg, "--host-profile", "workstation"],
    );
    assert_success(&output);
    assert_eq!(
        json_output(&output)["profiles"],
        json!(["linux", "desktop"])
    );
    assert!(sandbox.path().join("output/linux.txt").exists());
    assert!(sandbox.path().join("output/desktop.txt").exists());
    assert!(!sandbox.path().join("output/windows.txt").exists());
}

fn linked_default_profile_fixture(sandbox: &Sandbox) -> PathBuf {
    let manifest = sandbox.write(
        "source/manifest.yaml",
        "default_mode: copy\ndefault_profile_map:\n  path: ./unused-map.yaml\n  host: unused\nentries_dir: ./entries\n",
    );
    sandbox.write("source/selected.txt", "selected\n");
    sandbox.write("source/alternate.txt", "alternate\n");
    sandbox.write(
        "source/entries/10-files.yaml",
        "entries:\n  - name: selected\n    source: ./selected.txt\n    target: ~/selected.txt\n    profiles: [desktop]\n    pre_script: /bin/sh hook.sh\n  - name: alternate\n    source: ./alternate.txt\n    target: ~/alternate.txt\n    profiles: [alternate]\n",
    );
    sandbox.write(
        "source/hook.sh",
        "set -eu\ntest \"$SYNC_CONFIGS_ACTIVE_PROFILES\" = desktop,linux\ntest \"$SYNC_CONFIGS_CONFIG_DIR\" = \"$(pwd -P)\"\ntest \"$SYNC_CONFIGS_MANIFEST_PATH\" = \"$SYNC_CONFIGS_CONFIG_DIR/manifest.yaml\"\ntest \"$SYNC_CONFIGS_ENTRY_SOURCE\" = \"$SYNC_CONFIGS_CONFIG_DIR/selected.txt\"\nprintf '%s\\n' \"$SYNC_CONFIGS_ACTIVE_PROFILES\" > hook-profiles.txt\n",
    );
    sandbox.write(
        "config/sync-configs/profiles.yaml",
        "profiles:\n  workstation:\n    config_profiles: [desktop, linux, desktop]\n",
    );
    sandbox.write(
        "config/sync-configs/manifest.override.yaml",
        "default_profile_map:\n  path: ./profiles.yaml\n  host: workstation\n  field: config_profiles\n",
    );
    let link = sandbox.path().join("config/sync-configs/manifest.yaml");
    std::os::unix::fs::symlink(&manifest, &link).expect("link default manifest");
    link
}

#[test]
fn no_arguments_follow_linked_manifest_and_local_default_profile_map() {
    let sandbox = Sandbox::new();
    let manifest = linked_default_profile_fixture(&sandbox);
    sandbox.write("home/alternate.txt", "preserve local\n");

    let first = sync_configs_command(&sandbox)
        .output()
        .expect("run with no arguments");
    assert_success(&first);
    assert_eq!(
        fs::read(sandbox.path().join("home/selected.txt")).unwrap(),
        b"selected\n"
    );
    assert_eq!(
        fs::read(sandbox.path().join("home/alternate.txt")).unwrap(),
        b"preserve local\n"
    );
    assert_eq!(
        fs::read(sandbox.path().join("source/hook-profiles.txt")).unwrap(),
        b"desktop,linux\n"
    );
    assert!(fs::symlink_metadata(&manifest)
        .unwrap()
        .file_type()
        .is_symlink());

    let before = ordinary_file_identity(&sandbox.path().join("home/selected.txt"));
    let second = sync_configs_command(&sandbox)
        .output()
        .expect("repeat with no arguments");
    assert_success(&second);
    assert_eq!(
        ordinary_file_identity(&sandbox.path().join("home/selected.txt")),
        before
    );
    assert_eq!(
        fs::read(sandbox.path().join("home/alternate.txt")).unwrap(),
        b"preserve local\n"
    );
}

#[test]
fn explicit_profile_choices_do_not_read_the_dormant_default_map() {
    for explicit_map in [false, true] {
        let sandbox = Sandbox::new();
        let manifest = linked_default_profile_fixture(&sandbox);
        fs::remove_file(sandbox.path().join("config/sync-configs/profiles.yaml")).unwrap();
        let map = sandbox.write("explicit.yaml", "profiles:\n  choice: [alternate]\n");
        let map_arg = map.to_string_lossy().into_owned();
        let arguments = if explicit_map {
            vec!["--profile-map", &map_arg, "--host-profile", "choice"]
        } else {
            vec!["--profile", "alternate"]
        };
        let output = run(&sandbox, &manifest, &arguments);
        assert_success(&output);
        assert_eq!(json_output(&output)["profiles"], json!(["alternate"]));
        assert_eq!(
            fs::read(sandbox.path().join("home/alternate.txt")).unwrap(),
            b"alternate\n"
        );
        assert!(!sandbox.path().join("home/selected.txt").exists());
        assert!(!sandbox.path().join("source/hook-profiles.txt").exists());
    }
}

#[test]
fn malformed_default_map_selection_fails_before_hooks_or_target_writes() {
    let sandbox = Sandbox::new();
    linked_default_profile_fixture(&sandbox);
    sandbox.write("home/selected.txt", "local\n");
    sandbox.write(
        "config/sync-configs/profiles.yaml",
        "profiles:\n  workstation: [desktop]\n",
    );

    let output = sync_configs_command(&sandbox)
        .output()
        .expect("reject malformed default selection");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("config_profiles"));
    assert_eq!(
        fs::read(sandbox.path().join("home/selected.txt")).unwrap(),
        b"local\n"
    );
    assert!(!sandbox.path().join("home/alternate.txt").exists());
    assert!(!sandbox.path().join("source/hook-profiles.txt").exists());
}

fn hook_fixture(sandbox: &Sandbox, fail: bool) -> PathBuf {
    sandbox.write(
        "hook.sh",
        "#!/bin/sh\nset -eu\ncase \"$1\" in\n  pre) printf 'generated\\n' > generated.txt ;;\n  post) printf 'post\\n' > post.marker ;;\n  fail) exit 23 ;;\nesac\n",
    );
    let phase = if fail { "fail" } else { "pre" };
    sandbox.manifest(&format!(
        "entries:\n  - name: hooked\n    source: ./generated.txt\n    target: {}\n    mode: copy\n    pre_script: /usr/bin/sh hook.sh {}\n    pre_script_on_fail: abort\n    post_script: /usr/bin/sh hook.sh post\n    post_script_on_fail: abort\n",
        sandbox.path().join("output/target.txt").display(), phase,
    ))
}

#[test]
fn successful_hooks_and_aborting_pre_hook_follow_runtime_contract() {
    for fail in [false, true] {
        let sandbox = Sandbox::new();
        let manifest = hook_fixture(&sandbox, fail);
        let output = run(&sandbox, &manifest, &[]);
        if fail {
            assert_eq!(output.status.code(), Some(1));
            assert!(!sandbox.path().join("post.marker").exists());
        } else {
            assert_success(&output);
            assert!(sandbox.path().join("post.marker").exists());
            assert_eq!(
                fs::read_to_string(sandbox.path().join("output/target.txt")).unwrap(),
                "generated\n"
            );
        }
    }
}

#[test]
fn hooks_receive_selected_profiles_and_owned_metadata() {
    let sandbox = Sandbox::new();
    sandbox.write("source.txt", "payload");
    sandbox.write("metadata.sh", "set -eu\ntest \"$SYNC_CONFIGS_HOOK_API_VERSION\" = 1\ntest \"$SYNC_CONFIGS_ACTIVE_PROFILES\" = desktop,linux\ntest \"$SYNC_CONFIGS_ENTRY_NAME\" = metadata\ntest \"$SYNC_CONFIGS_ENTRY_MODE\" = copy\ntest \"$SYNC_CONFIGS_HOOK_PHASE\" = \"$1\"\nif [ \"$1\" = pre ]; then test -z \"${SYNC_CONFIGS_ENTRY_CONVERGENCE+x}\"; else test \"$SYNC_CONFIGS_ENTRY_CONVERGENCE\" = changed; fi\ntest -z \"${SYNC_CONFIGS_RUN_ID+x}\"\n");
    let manifest = sandbox.manifest("entries:\n  - name: metadata\n    profiles: [desktop]\n    source: ./source.txt\n    target: ./out.txt\n    mode: copy\n    pre_script: /bin/sh metadata.sh pre\n    post_script: /bin/sh metadata.sh post\n    post_script_on_fail: abort\n");
    let output = sync_configs_command(&sandbox)
        .args(["--log-style", "off", "--config"])
        .arg(manifest)
        .args([
            "--profile",
            "desktop",
            "--profile",
            "linux",
            "--profile",
            "desktop",
        ])
        .env("SYNC_CONFIGS_ACTIVE_PROFILES", "spoofed")
        .env("SYNC_CONFIGS_RUN_ID", "spoofed")
        .env("SYNC_CONFIGS_ENTRY_CONVERGENCE", "spoofed")
        .output()
        .expect("execute hooks");
    assert_success(&output);
    assert!(sandbox.path().join("out.txt").exists());
}

#[test]
fn dry_run_is_read_only_end_to_end() {
    let sandbox = Sandbox::new();
    let manifest = hook_fixture(&sandbox, false);
    let output = run(&sandbox, &manifest, &["--dry-run"]);
    assert_success(&output);
    assert_eq!(json_output(&output)["dry_run"], true);
    assert!(!sandbox.path().join("generated.txt").exists());
    assert!(!sandbox.path().join("post.marker").exists());
    assert!(!sandbox.path().join("output/target.txt").exists());
}

#[test]
fn hook_run_identity_matches_the_diagnostic_run_without_logging_metadata_values() {
    let sandbox = Sandbox::new();
    sandbox.write("source.txt", "payload");
    let manifest = sandbox.manifest("entries:\n  - name: metadata\n    source: ./source.txt\n    target: ./out.txt\n    mode: copy\n    pre_script: 'test -z \"$SYNC_CONFIGS_ACTIVE_PROFILES\" && printf %s \"$SYNC_CONFIGS_RUN_ID\" > hook-run-id'\n");
    let output = sync_configs_command(&sandbox)
        .args(["--log-style", "events", "--config"])
        .arg(manifest)
        .output()
        .unwrap();
    assert_success(&output);
    let id = fs::read_to_string(sandbox.path().join("hook-run-id")).unwrap();
    let run = sandbox.path().join("logs").join(&id);
    let metadata: Value = serde_json::from_slice(&fs::read(run.join("run.json")).unwrap()).unwrap();
    assert_eq!(metadata["run_id"], id);
    let events = fs::read_to_string(run.join("events.jsonl")).unwrap();
    assert!(!events.contains("SYNC_CONFIGS_"));
    assert!(!events.contains(&sandbox.path().display().to_string()));
}

#[test]
fn cli_dependency_errors_exit_two_without_logs() {
    let sandbox = Sandbox::new();
    let profile_map = sandbox.write("profiles.yaml", "schema_version: 1\nprofiles: {}\n");
    let output = run_parse_case(
        &sandbox,
        &[
            "--profile-map",
            profile_map.to_str().unwrap(),
            "--log-style",
            "off",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!sandbox.path().join("logs").exists());
}

#[test]
fn missing_json_field_does_not_satisfy_expected_null_end_to_end() {
    let sandbox = Sandbox::new();
    sandbox.write("state.json", "{}\n");
    sandbox.write("source.txt", "must-not-leak\n");
    let manifest = sandbox.manifest(&format!(
        "state_preconditions:\n  - type: json_fields\n    path: {}\n    fields:\n      enabled: null\n    remediation: repair state first\nentries:\n  - name: gated\n    source: ./source.txt\n    target: {}\n    mode: copy\n",
        sandbox.path().join("state.json").display(),
        sandbox.path().join("output/target.txt").display(),
    ));
    let output = run(&sandbox, &manifest, &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!sandbox.path().join("output/target.txt").exists());
    assert_eq!(json_output(&output)["outcome"], "failed");
}

#[test]
fn override_manifest_hooks_execute_end_to_end() {
    let sandbox = Sandbox::new();
    sandbox.write("source.txt", "source\n");
    sandbox.write(
        "hook.sh",
        "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$1\" >> override-hooks.marker\n",
    );
    let manifest = sandbox.manifest(&format!(
        "entries:\n  - name: base\n    source: ./source.txt\n    target: {}\n    mode: copy\n",
        sandbox.path().join("output/target.txt").display()
    ));
    sandbox.write(
        "manifest.override.yaml",
        format!(
            "entries:\n  - name: replacement\n    source: ./source.txt\n    target: {}\n    mode: copy\n    pre_script: /usr/bin/sh hook.sh pre\n    post_script: /usr/bin/sh hook.sh post\n",
            sandbox.path().join("output/target.txt").display()
        ),
    );

    let output = run(&sandbox, &manifest, &[]);
    assert_success(&output);
    assert_eq!(
        fs::read_to_string(sandbox.path().join("override-hooks.marker")).unwrap(),
        "pre\npost\n"
    );
}

#[test]
fn post_hooks_do_not_run_after_missing_source() {
    let sandbox = Sandbox::new();
    sandbox.write(
        "hook.sh",
        "#!/bin/sh\nset -eu\nprintf 'ran\\n' > post.marker\n",
    );
    let manifest = sandbox.manifest(&format!(
        "entries:\n  - name: absent\n    source: ./missing.txt\n    target: {}\n    mode: copy\n    post_script: /usr/bin/sh hook.sh\n",
        sandbox.path().join("output/target.txt").display()
    ));
    let output = run(&sandbox, &manifest, &[]);
    assert_success(&output);
    assert!(!sandbox.path().join("post.marker").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn manifest_missing_overlay_source_with_pending_target_journal_is_an_error() {
    assert_manifest_missing_overlay_source_needs_recovery(false);
}

#[cfg(target_os = "linux")]
#[test]
fn manifest_missing_overlay_source_with_pending_receipt_reservation_is_an_error() {
    assert_manifest_missing_overlay_source_needs_recovery(true);
}

#[cfg(target_os = "linux")]
fn assert_manifest_missing_overlay_source_needs_recovery(receipt_only: bool) {
    use sha2::{Digest, Sha256};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let sandbox = Sandbox::new();
    let target = sandbox.write("output/target.json", br#"{"local":"keep","managed":1}"#);
    let receipt = sandbox.write(
        "state/sync-configs/overlays/missing-source-fixture.json",
        br#"{"schema_version":1,"managed_overlay_id":"missing-source-fixture","managed_paths":[["managed"]]}"#,
    );
    fs::set_permissions(&receipt, fs::Permissions::from_mode(0o600)).unwrap();
    let manifest = sandbox.manifest(&format!(
        "entries:\n  - name: overlay\n    source: ./missing.json\n    target: {}\n    mode: json_overlay\n    reconcile_removed_keys: true\n    managed_overlay_id: missing-source-fixture\n",
        target.display()
    ));
    let modes: [&[&str]; 2] = [&[], &["--dry-run"]];
    let tracked = || {
        (
            snapshot(target.parent().unwrap()),
            snapshot(receipt.parent().unwrap()),
        )
    };

    let untouched = tracked();
    for flags in modes {
        let output = human_run(&sandbox, &manifest, flags);
        assert_success(&output);
        assert!(stdout_of(&output).contains("Skipped (missing source)"));
        assert_eq!(tracked(), untouched);
    }

    // Pending work is detected by the selected marker's name and existence.
    // A diagnostic about a missing source must never parse or replay the journal.
    let (resource, suffix) = if receipt_only {
        (&receipt, ".receipt")
    } else {
        (&target, ".json")
    };
    let mut key = Sha256::new();
    key.update(b"sync-configs-overlay-leaf-v1\0");
    key.update(resource.file_name().unwrap().as_bytes());
    let marker = resource.with_file_name(format!(
        ".sync-configs-overlay-{:x}{suffix}",
        key.finalize()
    ));
    fs::write(&marker, b"opaque synthetic pending marker").unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();

    let identity = |path: &Path| {
        let metadata = fs::symlink_metadata(path).unwrap();
        (
            metadata.ino(),
            metadata.mode(),
            metadata.uid(),
            metadata.gid(),
            metadata.modified().unwrap(),
        )
    };
    let paths = [target.as_path(), receipt.as_path(), marker.as_path()];
    let bytes_before = tracked();
    let identities_before = paths.map(identity);
    let outcomes = modes.map(|flags| {
        let human = human_run(&sandbox, &manifest, flags);
        let machine = run(&sandbox, &manifest, flags);
        assert_eq!(tracked(), bytes_before, "changed files for {flags:?}");
        assert_eq!(paths.map(identity), identities_before, "{flags:?}");
        assert!(!sandbox.path().join("missing.json").exists());
        (human, machine)
    });
    assert_eq!(
        outcomes
            .each_ref()
            .map(|(human, machine)| (human.status.code(), machine.status.code())),
        [(Some(1), Some(1)); 2],
        "apply and dry-run must both fail in human and JSON modes"
    );
    for (human, machine) in outcomes {
        let text = stdout_of(&human);
        assert!(text.contains("transaction is pending"), "{text}");
        assert!(
            text.contains("restore the source at its original path"),
            "{text}"
        );
        assert!(!text.contains("opaque synthetic pending marker"), "{text}");
        let report = json_output(&machine);
        assert_eq!(report["outcome"], "failed");
        assert_eq!(report["exit_code"], 1);
    }
}

#[test]
fn commented_target_policy_activate_applies_end_to_end() {
    let sandbox = Sandbox::new();
    sandbox.write("desired.toml", "feature = true\n");
    sandbox.write(
        "output/settings.toml",
        "# feature = false\nuser = \"stay\"\n",
    );
    let manifest = sandbox.manifest(&format!(
        "entries:\n  - name: policy\n    source: ./desired.toml\n    target: {}\n    mode: toml_overlay\n    commented_target_policy: activate\n",
        sandbox.path().join("output/settings.toml").display()
    ));
    let output = run(&sandbox, &manifest, &[]);
    assert_success(&output);
    let target = fs::read_to_string(sandbox.path().join("output/settings.toml")).unwrap();
    assert!(target.lines().any(|line| line.trim() == "feature = true"));
    assert!(target.contains("user = \"stay\""));
}

#[test]
fn unknown_manifest_fields_fail_closed_end_to_end() {
    let sandbox = Sandbox::new();
    sandbox.write("source.txt", "source\n");
    let manifest = sandbox.manifest(&format!(
        "entries:\n  - name: unknown\n    source: ./source.txt\n    target: {}\n    mode: copy\n    invented_semantics: true\n",
        sandbox.path().join("output/target.txt").display()
    ));
    let output = run(&sandbox, &manifest, &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!sandbox.path().join("output/target.txt").exists());
    let value = json_output(&output);
    assert_eq!(value["outcome"], "failed");
    assert_eq!(value["error_kind"], "convergence_failed");
    assert_eq!(value["failure"]["kind"], "convergence_failed");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("source\n"));
}

#[test]
fn directory_copy_detects_content_drift_end_to_end() {
    let sandbox = Sandbox::new();
    sandbox.write("source/nested.txt", "one\n");
    let manifest = sandbox.manifest(&format!(
        "entries:\n  - name: directory-copy\n    source: ./source\n    target: {}\n    mode: copy\n    directory_strategy: as_directory\n    reconcile_existing: true\n",
        sandbox.path().join("output/copied").display()
    ));

    let first = run(&sandbox, &manifest, &[]);
    assert_success(&first);
    sandbox.write("source/nested.txt", "two\n");
    let second = run(&sandbox, &manifest, &[]);
    assert_success(&second);
    assert_eq!(
        fs::read_to_string(sandbox.path().join("output/copied/nested.txt")).unwrap(),
        "two\n"
    );
}

#[test]
fn strict_policy_never_adopts_an_identical_regular_file_as_symlink() {
    let sandbox = Sandbox::new();
    sandbox.write("source.txt", "same\n");
    sandbox.write("output/target.txt", "same\n");
    let manifest = sandbox.manifest(&format!(
        "entries:\n  - name: strict\n    source: ./source.txt\n    target: {}\n    mode: symlink\n",
        sandbox.path().join("output/target.txt").display()
    ));
    let output = run(&sandbox, &manifest, &["--managed-path-policy", "strict"]);
    assert_success(&output);
    assert!(
        fs::symlink_metadata(sandbox.path().join("output/target.txt"))
            .unwrap()
            .is_file()
    );
}

fn result_hook_manifest(sandbox: &Sandbox, cases: &[(&str, &str, &str, &str)]) -> PathBuf {
    sandbox.write("source.txt", "payload\n");
    let mut manifest = String::from("entries:\n");
    for (name, phase, on_fail, body) in cases {
        let script = sandbox.write(&format!("{name}.sh"), format!("{body}\n"));
        manifest.push_str(&format!(
            "  - name: {name}\n    source: ./source.txt\n    target: ./out-{name}.txt\n    mode: copy\n    {phase}_script: /bin/sh {}\n    {phase}_script_on_fail: {on_fail}\n",
            script.display()
        ));
    }
    sandbox.manifest(&manifest)
}

/// The documented, guarded way to report a result.
fn report(token: &str) -> String {
    format!(
        "if [ -n \"${{SYNC_CONFIGS_HOOK_RESULT-}}\" ]; then printf {token} > \"$SYNC_CONFIGS_HOOK_RESULT\"; fi"
    )
}

fn human_run(sandbox: &Sandbox, manifest: &Path, extra: &[&str]) -> Output {
    sync_configs_command(sandbox)
        .args(["--no-color", "--log-style", "off"])
        .args(extra)
        .arg("--config")
        .arg(manifest)
        .output()
        .expect("execute sync-configs")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn has_line(text: &str, label: &str, name: &str, needle: &str) -> bool {
    text.lines()
        .any(|line| line.contains(label) && line.contains(name) && line.contains(needle))
}

#[test]
fn hook_reporting_unchanged_makes_a_converged_second_run_fully_up_to_date() {
    for phase in ["pre", "post"] {
        let sandbox = Sandbox::new();
        let manifest = result_hook_manifest(
            &sandbox,
            &[("reconciler", phase, "abort", &report("unchanged"))],
        );
        let first = human_run(&sandbox, &manifest, &["--verbose"]);
        assert_success(&first);
        assert!(stdout_of(&first).contains("1 updated, 1 up-to-date"));
        let second = human_run(&sandbox, &manifest, &["--verbose"]);
        assert_success(&second);
        let second = stdout_of(&second);
        assert!(second.contains("0 updated, 2 up-to-date"), "{second}");
        assert!(!second.contains("Performed"), "{second}");
        assert!(
            second.contains(&format!("{phase}_script completed (unchanged)")),
            "{second}"
        );
        // JSON output and exit code agree.
        let json = run(&sandbox, &manifest, &[]);
        assert_success(&json);
        assert_eq!(json_output(&json)["outcome"], "completed");
    }
}

#[test]
fn run_log_counts_unchanged_hooks_as_up_to_date_and_protocol_errors_by_severity() {
    let sandbox = Sandbox::new();
    let manifest = result_hook_manifest(
        &sandbox,
        &[
            ("quiet", "post", "abort", &report("unchanged")),
            ("garbage-abort", "post", "abort", &report("maybe")),
            ("garbage-continue", "post", "continue", &report("maybe")),
        ],
    );
    let mut counts = None;
    for round in 0..2 {
        let output = sync_configs_command(&sandbox)
            .args(["--log-style", "events", "--config"])
            .arg(&manifest)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "round {round}");
        let logs = sandbox.path().join("logs");
        let mut runs: Vec<_> = fs::read_dir(&logs)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        runs.sort_by_key(|path| {
            fs::metadata(path.join("events.jsonl"))
                .unwrap()
                .modified()
                .unwrap()
        });
        let events = fs::read_to_string(runs.last().unwrap().join("events.jsonl")).unwrap();
        let summary = events
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|event| event["event"] == "run_summary" || event["kind"] == "run_summary")
            .unwrap_or_else(|| panic!("no run_summary in {events}"));
        counts = Some(summary["counts"].clone());
        assert!(events.contains("\"entry_status\""));
    }
    let counts = counts.unwrap();
    // Second run: 3 up-to-date targets + 1 up-to-date hook, 1 abort script error, 1 info (6 records).
    assert_eq!(counts["up_to_date"], 4, "{counts}");
    assert_eq!(counts["script_error"], 1, "{counts}");
    assert_eq!(counts["info"], 1, "{counts}");
    assert_eq!(counts["total"], 6, "{counts}");
}

#[test]
fn hook_result_values_map_to_performed_up_to_date_or_a_protocol_error() {
    let sandbox = Sandbox::new();
    let manifest = result_hook_manifest(
        &sandbox,
        &[
            (
                "said-unchanged",
                "post",
                "continue",
                "echo unchanged > \"$SYNC_CONFIGS_HOOK_RESULT\"",
            ),
            (
                "said-changed",
                "post",
                "continue",
                "echo changed > \"$SYNC_CONFIGS_HOOK_RESULT\"",
            ),
            ("said-nothing", "post", "continue", ":"),
            ("garbage-continue", "post", "continue", &report("maybe")),
            ("garbage-abort", "post", "abort", &report("maybe")),
            (
                "failed-unchanged",
                "post",
                "continue",
                "echo unchanged > \"$SYNC_CONFIGS_HOOK_RESULT\"; exit 9",
            ),
        ],
    );
    let output = human_run(&sandbox, &manifest, &["--verbose"]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout_of(&output);
    assert!(
        has_line(
            &text,
            "[skip]",
            "said-unchanged",
            "post_script completed (unchanged)"
        ),
        "{text}"
    );
    assert!(
        has_line(&text, "[do]", "said-changed", "post_script completed"),
        "{text}"
    );
    assert!(
        has_line(&text, "[do]", "said-nothing", "post_script completed"),
        "{text}"
    );
    assert!(
        has_line(
            &text,
            "[info]",
            "garbage-continue",
            "hook protocol error, on_fail=continue"
        ),
        "{text}"
    );
    assert!(
        has_line(
            &text,
            "[error]",
            "garbage-abort",
            "hook protocol error, on_fail=abort"
        ),
        "{text}"
    );
    assert!(
        has_line(
            &text,
            "[info]",
            "failed-unchanged",
            "failed (exit 9, on_fail=continue)"
        ),
        "{text}"
    );
    // 6 targets plus the changed and silent hooks are performed; one hook is up to date.
    assert!(text.contains("Summary: 8 updated, 1 up-to-date"), "{text}");
    assert!(text.contains("1 errors"), "{text}");

    // A continue-only protocol error does not fail the run.
    let sandbox = Sandbox::new();
    let manifest = result_hook_manifest(
        &sandbox,
        &[("garbage-continue", "post", "continue", &report("maybe"))],
    );
    assert_success(&human_run(&sandbox, &manifest, &[]));
}

#[test]
fn unchanged_hook_output_stays_visible_without_verbose() {
    let sandbox = Sandbox::new();
    let manifest = result_hook_manifest(
        &sandbox,
        &[(
            "noisy",
            "post",
            "abort",
            &format!(
                "echo 'warning: drift ignored' >&2; echo out-line; {}",
                report("unchanged")
            ),
        )],
    );
    let output = human_run(&sandbox, &manifest, &[]);
    assert_success(&output);
    let text = stdout_of(&output);
    assert!(
        has_line(
            &text,
            "[info]",
            "noisy",
            "post_script completed (unchanged)"
        ),
        "{text}"
    );
    assert!(
        text.contains("warning: drift ignored") && text.contains("out-line"),
        "{text}"
    );
}

#[test]
fn missing_result_channel_is_reported_and_guarded_hooks_still_succeed() {
    let sandbox = Sandbox::new();
    let manifest = result_hook_manifest(
        &sandbox,
        &[("guarded", "post", "abort", &report("unchanged"))],
    );
    let output = sync_configs_command(&sandbox)
        .args(["--no-color", "--log-style", "off", "--config"])
        .arg(&manifest)
        .env("TMPDIR", sandbox.path().join("no-such-tmp"))
        .output()
        .unwrap();
    assert_success(&output);
    let text = stdout_of(&output);
    assert!(
        has_line(
            &text,
            "[info]",
            "guarded",
            "ran without SYNC_CONFIGS_HOOK_RESULT"
        ),
        "{text}"
    );
    assert!(
        has_line(&text, "[do]", "guarded", "post_script completed"),
        "{text}"
    );
}

#[test]
fn hook_result_is_absent_in_dry_run_and_ambient_values_cannot_spoof_it() {
    let sandbox = Sandbox::new();
    let manifest = result_hook_manifest(
        &sandbox,
        &[(
            "probe",
            "post",
            "abort",
            "printf %s \"${SYNC_CONFIGS_HOOK_RESULT-unset}\" > seen.txt",
        )],
    );
    let dry = sync_configs_command(&sandbox)
        .args(["--log-style", "off", "--dry-run", "--config"])
        .arg(&manifest)
        .output()
        .unwrap();
    assert_success(&dry);
    assert!(!sandbox.path().join("seen.txt").exists());

    let ambient = sandbox.write("ambient-result", "unchanged");
    let output = sync_configs_command(&sandbox)
        .args(["--log-style", "off", "--config"])
        .arg(&manifest)
        .env("SYNC_CONFIGS_HOOK_RESULT", &ambient)
        .output()
        .unwrap();
    assert_success(&output);
    let seen = fs::read_to_string(sandbox.path().join("seen.txt")).unwrap();
    assert_ne!(Path::new(&seen), ambient.as_path());
    assert!(
        seen.starts_with(sandbox.path().join("tmp").to_str().unwrap()),
        "{seen}"
    );
    assert!(
        !Path::new(&seen).exists(),
        "result channel must be removed after the hook"
    );

    // A hook that writes nothing must not inherit an ambient `unchanged` file.
    let quiet = result_hook_manifest(&sandbox, &[("quiet", "post", "abort", ":")]);
    let output = sync_configs_command(&sandbox)
        .args(["--no-color", "--log-style", "off", "--config"])
        .arg(&quiet)
        .env("SYNC_CONFIGS_HOOK_RESULT", &ambient)
        .output()
        .unwrap();
    assert_success(&output);
    let text = stdout_of(&output);
    assert!(
        has_line(&text, "[do]", "quiet", "post_script completed"),
        "{text}"
    );
    assert!(!text.contains("(unchanged)"), "{text}");
    assert_eq!(fs::read_to_string(&ambient).unwrap(), "unchanged");
}
