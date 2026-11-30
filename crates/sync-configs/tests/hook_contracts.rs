#![cfg(all(unix, any(debug_assertions, feature = "test-support")))]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
#[cfg(any(debug_assertions, feature = "test-support"))]
use std::time::{Duration, Instant};

use sync_configs::hooks::{
    EntryConvergence, HookContext, HookDecision, HookError, HookOutputStream, HookPhase, HookPlan,
    HookRunMode, HookShell, HookState, PostHookDecision,
};
use sync_configs::manifest::{load_manifest, select_entries_for_profiles, LoadOptions, Manifest};
use sync_configs::paths::{PathContext, PathPlatform};
use sync_configs::privilege::PrivilegeSession;
use tempfile::TempDir;

fn path_context(root: &Path) -> PathContext {
    PathContext::new(
        PathPlatform::Posix,
        root.to_path_buf(),
        Some(root.join("home")),
        root.join("temp"),
        BTreeMap::new(),
    )
}

fn load(root: &Path, yaml: &str) -> Manifest {
    let path = root.join("manifest.yaml");
    fs::write(&path, yaml).expect("write manifest");
    load_manifest(
        &path,
        &LoadOptions::default().with_path_context(path_context(root)),
    )
    .expect("load manifest")
}

fn write_executable(path: &Path, contents: &str) {
    fs::write(path, contents).expect("write executable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod executable");
}

fn forwarding_shell(root: &Path) -> (HookShell, PathBuf) {
    let executable = root.join("trusted-shell");
    let log = root.join("shell-argv.jsonl");
    write_executable(
        &executable,
        &format!(
            r#"#!/usr/bin/python3
import json
import pathlib
import subprocess
import sys

log = pathlib.Path({log:?})
with log.open("a", encoding="utf-8") as stream:
    stream.write(json.dumps(sys.argv[1:]) + "\n")
completed = subprocess.run(["/bin/sh", *sys.argv[1:]], check=False)
raise SystemExit(completed.returncode)
"#,
            log = log.display().to_string(),
        ),
    );
    (
        HookShell::posix(executable).expect("trusted test shell"),
        log,
    )
}

fn forwarding_sudo(root: &Path) -> (PathBuf, PathBuf) {
    let executable = root.join("sudo");
    let log = root.join("sudo-argv.jsonl");
    write_executable(
        &executable,
        &format!(
            r#"#!/usr/bin/python3
import json
import pathlib
import subprocess
import sys

arguments = sys.argv[1:]
log = pathlib.Path({log:?})
with log.open("a", encoding="utf-8") as stream:
    stream.write(json.dumps(arguments) + "\n")
if arguments == ["-n", "-v"] or arguments == ["-v"]:
    raise SystemExit(0)
if len(arguments) > 2 and arguments[0] == "-n" and arguments[1].startswith("--preserve-env="):
    import os
    keys = arguments[1].split("=", 1)[1].split(",")
    environment = {{key: os.environ[key] for key in keys}}
    assert arguments[2] == "--"
    completed = subprocess.run(arguments[3:], env=environment, check=False)
    raise SystemExit(completed.returncode)
if arguments[:2] == ["-n", "--"]:
    completed = subprocess.run(arguments[2:], check=False)
    raise SystemExit(completed.returncode)
raise SystemExit(64)
"#,
            log = log.display().to_string(),
        ),
    );
    (executable, log)
}

fn read_argv_log(path: &Path) -> Vec<Vec<String>> {
    fs::read_to_string(path)
        .expect("read argv log")
        .lines()
        .map(|line| serde_json::from_str(line).expect("argv JSON"))
        .collect()
}

#[test]
fn metadata_contract_is_equivalent_through_user_and_environment_reset_sudo() {
    for privilege in ["user", "sudo"] {
        let root = TempDir::new().expect("temp root");
        let probe = root.path().join("probe.py");
        fs::write(&probe, "import os,json\nprint(json.dumps({k:v for k,v in os.environ.items() if k.startswith('SYNC_CONFIGS_')}))\n").unwrap();
        let command = format!("/usr/bin/python3 '{}'", probe.display());
        let manifest = load(root.path(), &format!(
            "entries:\n  - name: metadata\n    source: ./source\n    target: ./target\n    mode: copy\n    profiles: [desktop, linux]\n    pre_script: {command:?}\n    post_script: {command:?}\n    pre_script_privilege: {privilege}\n    post_script_privilege: {privilege}\n"));
        let (sudo, _) = forwarding_sudo(root.path());
        let session = PrivilegeSession::new_authenticated_injected_sudo_for_test(sudo).unwrap();
        let plan = HookPlan::prepare(
            manifest.entries.iter(),
            root.path(),
            HookShell::current().unwrap(),
            HookRunMode::Apply,
        )
        .unwrap()
        .with_context(HookContext::new(
            manifest.path.clone(),
            &["desktop".into(), "linux".into(), "desktop".into()],
            Some("test-run"),
            path_context(root.path()),
        ));
        let pre = plan.run_pre_hooks(Some(&session)).unwrap();
        assert_eq!(
            pre[0].execution.as_ref().unwrap().status().state,
            HookState::Succeeded
        );
        let mut expected = serde_json::json!({
            "SYNC_CONFIGS_HOOK_API_VERSION":"1",
            "SYNC_CONFIGS_ACTIVE_PROFILES":"desktop,linux",
            "SYNC_CONFIGS_MANIFEST_PATH":manifest.path,
            "SYNC_CONFIGS_CONFIG_DIR":root.path(),
            "SYNC_CONFIGS_RUN_ID":"test-run",
            "SYNC_CONFIGS_HOOK_PHASE":"pre",
            "SYNC_CONFIGS_HOOK_PRIVILEGE":privilege,
            "SYNC_CONFIGS_ENTRY_NAME":"metadata",
            "SYNC_CONFIGS_ENTRY_SCOPE":"root",
            "SYNC_CONFIGS_ENTRY_SOURCE":root.path().join("source"),
            "SYNC_CONFIGS_ENTRY_TARGET":root.path().join("target"),
            "SYNC_CONFIGS_ENTRY_MODE":"copy",
            "SYNC_CONFIGS_ENTRY_PROFILES":"desktop,linux"
        });
        let actual: serde_json::Value =
            serde_json::from_slice(pre[0].execution.as_ref().unwrap().stdout()).unwrap();
        // Other application variables are not part of the product-owned contract.
        for (key, value) in expected.as_object().unwrap() {
            assert_eq!(&actual[key], value, "{key}");
        }
        assert!(actual.get("SYNC_CONFIGS_ENTRY_CONVERGENCE").is_none());
        for (outcome, label) in [
            (EntryConvergence::Changed, "changed"),
            (EntryConvergence::UpToDate, "up_to_date"),
        ] {
            let post = plan.run_post_hooks(Some(&session), |_| outcome).unwrap();
            assert_eq!(post[0].execution.status().state, HookState::Succeeded);
            let actual: serde_json::Value =
                serde_json::from_slice(post[0].execution.stdout()).unwrap();
            expected["SYNC_CONFIGS_HOOK_PHASE"] = "post".into();
            expected["SYNC_CONFIGS_ENTRY_CONVERGENCE"] = label.into();
            for (key, value) in expected.as_object().unwrap() {
                assert_eq!(&actual[key], value, "{key}");
            }
            if privilege == "sudo" {
                assert_eq!(actual, expected);
            }
        }
    }
}

#[test]
fn privileged_hook_rejects_a_user_owned_shell_before_execution() {
    let root = TempDir::new().expect("temp root");
    let manifest = load(
        root.path(),
        "entries:\n  - name: privileged\n    source: ./source\n    target: ./target\n    pre_script: printf bad\n    pre_script_privilege: sudo\n",
    );
    let (shell, shell_log) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hook");
    let (sudo, sudo_log) = forwarding_sudo(root.path());
    let mut session = PrivilegeSession::new_injected_sudo_for_test(sudo)
        .expect("strict command authority with injected sudo");

    let error = plan
        .authenticate(&mut session)
        .expect_err("user-owned shell must be rejected");

    assert!(matches!(error, HookError::Privilege(_)));
    assert!(!sudo_log.exists());
    assert!(!shell_log.exists());
}

#[test]
fn privileged_hook_preserves_the_trusted_posix_shell_spelling() {
    let root = TempDir::new().expect("temp root");
    let marker = root.path().join("ran");
    let manifest = load(
        root.path(),
        &format!(
            "entries:\n  - name: privileged\n    source: ./source\n    target: ./target\n    pre_script: printf ok > '{}'\n    pre_script_privilege: sudo\n",
            marker.display()
        ),
    );
    let shell = HookShell::posix(PathBuf::from("/bin/sh")).expect("POSIX shell");
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hook");
    let (sudo, sudo_log) = forwarding_sudo(root.path());
    let session = PrivilegeSession::new_authenticated_injected_sudo_for_test(sudo)
        .expect("strict command authority with injected sudo");

    plan.run_pre_hooks(Some(&session)).expect("run hook");

    assert_eq!(fs::read_to_string(marker).expect("marker"), "ok");
    let calls = read_argv_log(&sudo_log);
    assert_eq!(calls[0][2], "/bin/sh");
}

#[test]
fn hooks_run_in_manifest_order_and_post_hooks_follow_successful_convergence() {
    let root = TempDir::new().expect("temp root");
    let marker = root.path().join("order");
    let manifest = load(
        root.path(),
        &format!(
            r#"
entries:
  - name: first
    source: ./first
    target: ./out-first
    mode: copy
    pre_script: printf 'pre-first\n' >> '{marker}'
    post_script: printf 'post-first\n' >> '{marker}'
  - name: second
    source: ./second
    target: ./out-second
    mode: copy
    pre_script: printf 'pre-second\n' >> '{marker}'
    post_script: printf 'post-second\n' >> '{marker}'
"#,
            marker = marker.display(),
        ),
    );
    let (shell, _) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hooks");

    let pre = plan.run_pre_hooks(None).expect("run pre hooks");
    assert_eq!(
        pre.iter().map(|item| item.decision).collect::<Vec<_>>(),
        vec![HookDecision::Proceed, HookDecision::Proceed]
    );
    let post = plan
        .run_post_hooks(None, |_| EntryConvergence::Changed)
        .expect("run post hooks");
    assert_eq!(post.len(), 2);
    assert_eq!(
        fs::read_to_string(marker).expect("order marker"),
        "pre-first\npre-second\npost-first\npost-second\n"
    );
}

#[test]
fn override_manifest_hooks_are_part_of_the_executable_plan() {
    let root = TempDir::new().expect("temp root");
    let marker = root.path().join("override-ran");
    let base = root.path().join("manifest.yaml");
    fs::write(
        &base,
        "entries:\n  - name: base\n    source: ./same\n    target: ./base-target\n    mode: copy\n",
    )
    .expect("base manifest");
    fs::write(
        root.path().join("manifest.override.yaml"),
        format!(
            "entries:\n  - name: override\n    source: ./same\n    target: ./override-target\n    mode: copy\n    pre_script: printf override > '{}'\n",
            marker.display()
        ),
    )
    .expect("override manifest");
    let manifest = load_manifest(
        &base,
        &LoadOptions::default().with_path_context(path_context(root.path())),
    )
    .expect("merged manifest");
    let (shell, _) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare override hook");

    let results = plan.run_pre_hooks(None).expect("run override hook");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].entry.name, "override");
    assert_eq!(fs::read_to_string(marker).unwrap(), "override");
}

#[test]
fn pre_hook_abort_skip_and_continue_are_distinct_without_stopping_later_hooks() {
    let root = TempDir::new().expect("temp root");
    let marker = root.path().join("attempts");
    let manifest = load(
        root.path(),
        &format!(
            r#"
entries:
  - name: aborting
    source: ./a
    target: ./out-a
    pre_script: printf a >> '{marker}'; printf abort-output; exit 7
    pre_script_on_fail: abort
  - name: skipping
    source: ./b
    target: ./out-b
    pre_script: printf b >> '{marker}'; exit 8
    pre_script_on_fail: skip
  - name: continuing
    source: ./c
    target: ./out-c
    pre_script: printf c >> '{marker}'; exit 9
    pre_script_on_fail: continue
"#,
            marker = marker.display(),
        ),
    );
    let (shell, _) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hooks");

    let results = plan.run_pre_hooks(None).expect("run hooks");
    assert_eq!(
        results.iter().map(|item| item.decision).collect::<Vec<_>>(),
        vec![
            HookDecision::Abort,
            HookDecision::Skip,
            HookDecision::Proceed
        ]
    );
    assert_eq!(
        results
            .iter()
            .map(|item| item.execution.as_ref().unwrap().status().state)
            .collect::<Vec<_>>(),
        vec![
            HookState::FailedAbort,
            HookState::FailedSkip,
            HookState::FailedContinue,
        ]
    );
    assert_eq!(fs::read_to_string(marker).unwrap(), "abc");
    assert_eq!(
        results[0].execution.as_ref().unwrap().stdout(),
        b"abort-output"
    );
}

#[test]
fn post_hooks_never_run_for_failed_missing_or_skipped_entries() {
    let root = TempDir::new().expect("temp root");
    let marker = root.path().join("post-ran");
    let mut rows = String::new();
    for name in ["changed", "current", "failed", "missing", "skipped"] {
        rows.push_str(&format!(
            "  - name: {name}\n    source: ./{name}\n    target: ./out-{name}\n    post_script: printf '{name}\\n' >> '{}'\n",
            marker.display()
        ));
    }
    let manifest = load(root.path(), &format!("entries:\n{rows}"));
    let (shell, _) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hooks");

    let results = plan
        .run_post_hooks(None, |entry| match entry.name.as_str() {
            "changed" => EntryConvergence::Changed,
            "current" => EntryConvergence::UpToDate,
            "failed" => EntryConvergence::Failed,
            "missing" => EntryConvergence::MissingSource,
            _ => EntryConvergence::Skipped,
        })
        .expect("run eligible post hooks");

    assert_eq!(results.len(), 2);
    assert_eq!(
        results
            .iter()
            .map(|result| result.entry.name.as_str())
            .collect::<Vec<_>>(),
        ["changed", "current"]
    );
    assert_eq!(fs::read_to_string(marker).unwrap(), "changed\ncurrent\n");
}

#[test]
fn one_shared_sudo_authentication_executes_exact_shell_argv_for_both_phases() {
    const CHILD: &str = "SYNC_CONFIGS_TEST_SHARED_AUTH_CHILD";
    if std::env::var_os(CHILD).as_deref() != Some(std::ffi::OsStr::new("1")) {
        // Other test threads can fork while this fixture's executable is open
        // for writing. CLOEXEC closes that inherited descriptor only at exec;
        // until then Linux can reject our synthetic sudo with ETXTBSY. Create
        // and execute it after entering an isolated, single-test process.
        let executable = std::env::current_exe().expect("test executable");
        let arguments = [
            "--exact".into(),
            "one_shared_sudo_authentication_executes_exact_shell_argv_for_both_phases".into(),
            "--test-threads=1".into(),
            "--nocapture".into(),
        ];
        let environment = BTreeMap::from([
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("TMPDIR".into(), std::env::temp_dir().into_os_string()),
            (CHILD.into(), "1".into()),
        ]);
        let output = dev_tools_command::run_bounded_command(&dev_tools_command::BoundedCommand {
            executable: &executable,
            arguments: &arguments,
            environment: &environment,
            cwd: None,
            timeout: Duration::from_secs(30),
            output_limit: 64 * 1024,
        })
        .expect("run isolated shared-authentication fixture");
        assert!(
            output.status.success(),
            "isolated shared-authentication fixture failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let root = TempDir::new().expect("temp root");
    let marker = root.path().join("privileged-order");
    let pre = format!("printf pre >> '{}'", marker.display());
    let post = format!("printf post >> '{}'", marker.display());
    let manifest = load(
        root.path(),
        &format!(
            r#"
entries:
  - name: privileged
    source: ./source
    target: ./target
    pre_script: {pre:?}
    pre_script_privilege: sudo
    post_script: {post:?}
    post_script_privilege: sudo
"#,
        ),
    );
    let (shell, _) = forwarding_shell(root.path());
    let shell_path = shell.executable().to_path_buf();
    let (sudo, sudo_log) = forwarding_sudo(root.path());
    let mut session = PrivilegeSession::new_fully_injected_for_test(sudo).expect("sudo session");
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hooks");

    assert!(plan.requires_privilege());
    plan.authenticate(&mut session).expect("authenticate once");
    plan.authenticate(&mut session)
        .expect("reuse authentication");
    plan.run_pre_hooks(Some(&session)).expect("privileged pre");
    plan.run_post_hooks(Some(&session), |_| EntryConvergence::Changed)
        .expect("privileged post");

    assert_eq!(fs::read_to_string(marker).unwrap(), "prepost");
    assert_eq!(
        read_argv_log(&sudo_log),
        vec![
            vec!["-n".to_owned(), "-v".to_owned()],
            vec![
                "-n".into(),
                "--".into(),
                shell_path.display().to_string(),
                "-c".into(),
                pre,
            ],
            vec![
                "-n".into(),
                "--".into(),
                shell_path.display().to_string(),
                "-c".into(),
                post,
            ],
        ]
    );
}

#[test]
fn privileged_hook_requirements_are_phase_and_eligibility_aware() {
    let root = TempDir::new().expect("temp root");
    let manifest = load(
        root.path(),
        r#"
entries:
  - name: pre
    source: ./pre
    target: ./out-pre
    pre_script: "printf pre"
    pre_script_privilege: sudo
  - name: post-current
    source: ./post-current
    target: ./out-current
    post_script: "printf current"
    post_script_privilege: sudo
  - name: post-missing
    source: ./post-missing
    target: ./out-missing
    post_script: "printf missing"
    post_script_privilege: sudo
"#,
    );
    let (shell, _) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hooks");

    assert!(plan.requires_privilege());
    assert!(plan.requires_pre_privilege());
    assert!(plan.requires_post_privilege());
    assert!(plan.requires_eligible_post_privilege(|entry| {
        if entry.name == "post-current" {
            EntryConvergence::UpToDate
        } else {
            EntryConvergence::MissingSource
        }
    }));
    assert!(!plan.requires_eligible_post_privilege(|_| { EntryConvergence::MissingSource }));

    let post_only = HookPlan::prepare(
        manifest.entries[1..].iter(),
        root.path(),
        HookShell::posix(PathBuf::from("/bin/sh")).expect("shell"),
        HookRunMode::Apply,
    )
    .expect("prepare post-only hooks");
    assert!(post_only.requires_privilege());
    assert!(!post_only.requires_pre_privilege());
    assert!(post_only.requires_post_privilege());
}

#[test]
fn dry_run_validation_disabled_profiles_and_no_hook_plans_execute_nothing() {
    let root = TempDir::new().expect("temp root");
    let marker = root.path().join("must-not-run");
    let command = format!("printf bad > '{}'", marker.display());
    let manifest = load(
        root.path(),
        &format!(
            r#"
entries:
  - name: enabled
    profiles: [enabled]
    source: ./enabled
    target: ./out-enabled
    pre_script: {command:?}
    pre_script_privilege: sudo
  - name: disabled
    profiles: [disabled]
    source: ./disabled
    target: ./out-disabled
    pre_script: {command:?}
    pre_script_privilege: sudo
"#,
        ),
    );
    let enabled = select_entries_for_profiles(&manifest.entries, &["enabled".to_owned()]);
    assert_eq!(enabled.len(), 1);
    let (sudo, sudo_log) = forwarding_sudo(root.path());
    let mut session = PrivilegeSession::new_injected_sudo_for_test(sudo).expect("sudo session");

    for mode in [HookRunMode::DryRun, HookRunMode::Validate] {
        let (shell, shell_log) = forwarding_shell(root.path());
        let plan = HookPlan::prepare(enabled.iter().copied(), root.path(), shell, mode)
            .expect("prepare non-applying hooks");
        assert!(!plan.requires_privilege());
        plan.authenticate(&mut session)
            .expect("no-op authentication");
        let pre = plan.run_pre_hooks(None).expect("non-applying pre phase");
        if mode == HookRunMode::DryRun {
            assert_eq!(
                pre[0].execution.as_ref().unwrap().status().state,
                HookState::Planned
            );
        } else {
            assert!(pre[0].execution.is_none());
        }
        assert!(!shell_log.exists());
    }

    let (shell, shell_log) = forwarding_shell(root.path());
    let no_hooks = load(
        root.path(),
        "entries:\n  - name: plain\n    source: ./plain\n    target: ./out-plain\n",
    );
    let plan = HookPlan::prepare(
        no_hooks.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare no-hook plan");
    assert!(!plan.requires_privilege());
    assert!(plan.run_pre_hooks(None).expect("no-hook pre phase")[0]
        .execution
        .is_none());
    assert!(!shell_log.exists());
    assert!(!sudo_log.exists());
    assert!(!marker.exists());
}

#[test]
fn every_selected_privileged_hook_is_validated_before_authentication() {
    let root = TempDir::new().expect("temp root");
    let mut manifest = load(
        root.path(),
        r#"
entries:
  - name: first
    source: ./first
    target: ./out-first
    pre_script: "printf safe"
    pre_script_privilege: sudo
  - name: invalid-later-hook
    source: ./second
    target: ./out-second
    post_script: "printf initially-valid"
    post_script_privilege: sudo
"#,
    );
    manifest.entries[1].post_script = Some("invalid\0script".to_owned());
    let (shell, _) = forwarding_shell(root.path());
    let (sudo, sudo_log) = forwarding_sudo(root.path());
    let _session = PrivilegeSession::new_injected_sudo_for_test(sudo).expect("sudo session");

    let error = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect_err("NUL-bearing hook must fail preflight");
    assert!(error.to_string().contains("invalid hook command"));
    assert!(
        !sudo_log.exists(),
        "validation must precede sudo authentication"
    );
}

#[test]
fn captured_values_are_explicit_and_structured_status_is_value_free() {
    let root = TempDir::new().expect("temp root");
    let secret = "TOP_SECRET_HOOK_VALUE";
    let command = format!("printf '{secret}'; printf 'PRIVATE_ERR' >&2");
    let manifest = load(
        root.path(),
        &format!(
            "entries:\n  - name: secret-output\n    source: ./source\n    target: ./target\n    pre_script: {command:?}\n"
        ),
    );
    let (shell, argv_log) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hook");

    let result = plan.run_pre_hooks(None).expect("run hook");
    let execution = result[0].execution.as_ref().expect("hook execution");
    assert_eq!(execution.stdout(), secret.as_bytes());
    assert_eq!(execution.stderr(), b"PRIVATE_ERR");
    let status = serde_json::to_string(execution.status()).expect("status JSON");
    let progress = serde_json::to_string(&result[0].progress.unwrap()).expect("progress JSON");
    let debug = format!("{:?}", result[0]);
    for structured in [&status, &progress, &debug] {
        assert!(!structured.contains(secret));
        assert!(!structured.contains("PRIVATE_ERR"));
        assert!(!structured.contains(&command));
        assert!(!structured.contains("secret-output"));
    }
    assert_eq!(
        read_argv_log(&argv_log),
        vec![vec!["-c".to_owned(), command]]
    );
}

#[test]
fn hook_stdin_is_closed_and_the_captured_environment_is_inherited_explicitly() {
    let root = TempDir::new().expect("temp root");
    let manifest = load(
        root.path(),
        r#"
entries:
  - name: closed-stdin
    source: ./source
    target: ./target
    pre_script: 'if IFS= read -r value; then exit 91; fi; printf "%s" "$PATH"'
"#,
    );
    let (shell, _) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hook");

    let records = plan.run_pre_hooks(None).expect("run hook");

    assert_eq!(
        records[0].execution.as_ref().unwrap().status().state,
        HookState::Succeeded
    );
    assert_eq!(
        records[0].execution.as_ref().unwrap().stdout(),
        std::env::var_os("PATH").unwrap_or_default().as_bytes()
    );
}

#[test]
fn hook_stdout_is_rejected_when_it_exceeds_the_capture_limit() {
    let root = TempDir::new().expect("temp root");
    let manifest = load(
        root.path(),
        r#"
entries:
  - name: oversized-output
    source: ./source
    target: ./target
    pre_script: /usr/bin/head -c 16777217 /dev/zero
"#,
    );
    let (shell, _) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hook");

    let error = plan
        .run_pre_hooks(None)
        .expect_err("oversized hook output must fail closed");

    assert!(matches!(
        error,
        HookError::OutputLimit {
            phase: HookPhase::Pre,
            stream: HookOutputStream::Stdout,
        }
    ));
}

#[cfg(any(debug_assertions, feature = "test-support"))]
#[test]
fn hook_stderr_limit_has_a_distinct_value_free_classification() {
    let root = TempDir::new().expect("temp root");
    let private_output = "PRIVATE_HOOK_STDERR_VALUE";
    let command = format!("printf '%s' '{private_output}' >&2");
    let manifest = load(
        root.path(),
        &format!(
            "entries:\n  - name: oversized-stderr\n    source: ./source\n    target: ./target\n    pre_script: {command:?}\n"
        ),
    );
    let (shell, _) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hook")
    .with_execution_limits_for_test(Duration::from_secs(1), 8);

    let error = plan
        .run_pre_hooks(None)
        .expect_err("oversized stderr must fail closed");

    assert!(matches!(
        &error,
        HookError::OutputLimit {
            phase: HookPhase::Pre,
            stream: HookOutputStream::Stderr,
        }
    ));
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains(private_output));
    assert!(!rendered.contains(&command));
}

#[cfg(any(debug_assertions, feature = "test-support"))]
#[test]
fn hook_timeout_is_fast_distinct_and_value_free() {
    let root = TempDir::new().expect("temp root");
    let private_command = "while :; do :; done # PRIVATE_TIMEOUT_COMMAND";
    let manifest = load(
        root.path(),
        &format!(
            "entries:\n  - name: timeout\n    source: ./source\n    target: ./target\n    pre_script: {private_command:?}\n"
        ),
    );
    let shell = HookShell::posix(PathBuf::from("/bin/sh")).expect("POSIX shell");
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hook")
    .with_execution_limits_for_test(Duration::from_millis(20), 1024);

    let started = Instant::now();
    let error = plan
        .run_pre_hooks(None)
        .expect_err("nonterminating hook must time out");

    assert!(matches!(
        &error,
        HookError::TimedOut {
            phase: HookPhase::Pre,
        }
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains(private_command));
    assert!(!rendered.contains("PRIVATE_TIMEOUT_COMMAND"));
    let diagnostic = sync_configs::engine::EngineError::Hook(error).failure_diagnostic();
    assert_eq!(
        serde_json::to_value(diagnostic).unwrap(),
        serde_json::json!({"kind": "hook_timed_out", "phase": "pre_script"})
    );
}

#[test]
fn hook_start_failure_is_distinct_and_does_not_disclose_the_command() {
    let root = TempDir::new().expect("temp root");
    let shell_path = root.path().join("broken-shell");
    write_executable(&shell_path, "#!/missing-hook-interpreter\n");
    let private_command = "printf PRIVATE_START_COMMAND";
    let manifest = load(
        root.path(),
        &format!(
            "entries:\n  - name: broken\n    source: ./source\n    target: ./target\n    pre_script: {private_command:?}\n"
        ),
    );
    let shell = HookShell::posix(shell_path).expect("executable shell file");
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hook");

    let error = plan
        .run_pre_hooks(None)
        .expect_err("invalid interpreter must fail at start");

    assert!(matches!(
        &error,
        HookError::Start {
            phase: HookPhase::Pre,
            ..
        }
    ));
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains(private_command));
    assert!(!rendered.contains("PRIVATE_START_COMMAND"));
}

#[test]
fn simple_python_hooks_remain_raw_shell_commands() {
    let root = TempDir::new().expect("temp root");
    let script = root.path().join("generate_mcp_surfaces.py");
    let marker = root.path().join("generated");
    fs::write(
        &script,
        format!(
            "from pathlib import Path\nPath({marker:?}).write_text('ok\\n', encoding='utf-8')\n",
            marker = marker.display().to_string(),
        ),
    )
    .expect("write script");
    let command = format!("python3 {}", script.display());
    let manifest = load(
        root.path(),
        &format!(
            "entries:\n  - name: generate\n    source: ./source\n    target: ./target\n    pre_script: {command:?}\n"
        ),
    );
    let (shell, argv_log) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hook");

    let result = plan.run_pre_hooks(None).expect("run hook");

    assert_eq!(result[0].decision, HookDecision::Proceed);
    assert!(marker.is_file());
    assert_eq!(
        read_argv_log(&argv_log),
        vec![vec!["-c".to_owned(), command]]
    );
}

#[test]
fn post_failure_policy_changes_outcome_without_hiding_captured_output() {
    let root = TempDir::new().expect("temp root");
    let manifest = load(
        root.path(),
        r#"
entries:
  - name: aborting
    source: ./a
    target: ./out-a
    post_script: "printf abort; exit 2"
    post_script_on_fail: abort
  - name: continuing
    source: ./b
    target: ./out-b
    post_script: "printf continue; exit 3"
    post_script_on_fail: continue
  - name: skipping-policy
    source: ./c
    target: ./out-c
    post_script: "printf skip; exit 4"
    post_script_on_fail: skip
"#,
    );
    let (shell, _) = forwarding_shell(root.path());
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root.path(),
        shell,
        HookRunMode::Apply,
    )
    .expect("prepare hooks");

    let results = plan
        .run_post_hooks(None, |_| EntryConvergence::UpToDate)
        .expect("run post hooks");
    assert_eq!(
        results.iter().map(|item| item.decision).collect::<Vec<_>>(),
        [
            PostHookDecision::Abort,
            PostHookDecision::Complete,
            PostHookDecision::Complete,
        ]
    );
    assert_eq!(results[0].execution.stdout(), b"abort");
    assert_eq!(results[1].execution.stdout(), b"continue");
    assert_eq!(results[2].execution.stdout(), b"skip");
}

#[test]
fn hook_phase_and_progress_names_are_stable_public_tokens() {
    assert_eq!(
        serde_json::to_string(&HookPhase::Pre).unwrap(),
        "\"pre_script\""
    );
    assert_eq!(
        serde_json::to_string(&HookPhase::Post).unwrap(),
        "\"post_script\""
    );
    assert_eq!(
        HookShell::current().unwrap().executable(),
        Path::new("/bin/sh")
    );
}

fn run_result_hook(
    root: &Path,
    privilege: &str,
    command: &str,
    mode: HookRunMode,
) -> sync_configs::hooks::HookExecution {
    let manifest = load(
        root,
        &format!(
            "entries:\n  - name: result\n    source: ./source\n    target: ./target\n    mode: copy\n    post_script: {command:?}\n    post_script_privilege: {privilege}\n    post_script_on_fail: abort\n"
        ),
    );
    let (sudo, _) = forwarding_sudo(root);
    let session = PrivilegeSession::new_authenticated_injected_sudo_for_test(sudo).unwrap();
    let plan = HookPlan::prepare(
        manifest.entries.iter(),
        root,
        HookShell::current().unwrap(),
        mode,
    )
    .unwrap()
    .with_context(HookContext::new(
        manifest.path.clone(),
        &[],
        None,
        path_context(root),
    ));
    let mut records = plan
        .run_post_hooks(Some(&session), |_| EntryConvergence::UpToDate)
        .unwrap();
    records.remove(0).execution
}

#[test]
fn hook_result_channel_is_interpreted_exactly() {
    use sync_configs::hooks::HookResult::{Changed, Invalid, NotReported, Unchanged};
    let cases = [
        (
            "printf unchanged > \"$SYNC_CONFIGS_HOOK_RESULT\"",
            Unchanged,
        ),
        ("echo unchanged > \"$SYNC_CONFIGS_HOOK_RESULT\"", Unchanged),
        ("printf changed > \"$SYNC_CONFIGS_HOOK_RESULT\"", Changed),
        (":", NotReported),
        ("printf '' > \"$SYNC_CONFIGS_HOOK_RESULT\"", NotReported),
        ("rm \"$SYNC_CONFIGS_HOOK_RESULT\"", NotReported),
        ("echo Unchanged > \"$SYNC_CONFIGS_HOOK_RESULT\"", Invalid),
        (
            "printf 'unchanged\\n\\n' > \"$SYNC_CONFIGS_HOOK_RESULT\"",
            Invalid,
        ),
        ("printf ' changed' > \"$SYNC_CONFIGS_HOOK_RESULT\"", Invalid),
        (
            "printf 'unchanged x' > \"$SYNC_CONFIGS_HOOK_RESULT\"",
            Invalid,
        ),
        (
            "head -c 4096 /dev/zero > \"$SYNC_CONFIGS_HOOK_RESULT\"",
            Invalid,
        ),
        (
            "rm \"$SYNC_CONFIGS_HOOK_RESULT\"; ln -s /etc/hostname \"$SYNC_CONFIGS_HOOK_RESULT\"",
            Invalid,
        ),
        (
            "rm \"$SYNC_CONFIGS_HOOK_RESULT\"; mkdir \"$SYNC_CONFIGS_HOOK_RESULT\"",
            Invalid,
        ),
    ];
    for (command, expected) in cases {
        let root = TempDir::new().unwrap();
        let execution = run_result_hook(root.path(), "user", command, HookRunMode::Apply);
        assert_eq!(execution.result(), expected, "{command}");
        // A protocol error takes the hook's on_fail (abort) failure state.
        let state = if expected == Invalid {
            HookState::FailedAbort
        } else {
            HookState::Succeeded
        };
        assert_eq!(execution.status().state, state, "{command}");
    }
}

#[test]
fn a_fifo_in_place_of_the_result_file_is_invalid_and_never_blocks() {
    use sync_configs::hooks::HookResult;
    let root = TempDir::new().unwrap();
    let path = root.path().to_path_buf();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let execution = run_result_hook(
            &path,
            "user",
            "rm \"$SYNC_CONFIGS_HOOK_RESULT\"; mkfifo \"$SYNC_CONFIGS_HOOK_RESULT\"",
            HookRunMode::Apply,
        );
        let _ = sender.send(execution.result());
    });
    let result = receiver
        .recv_timeout(Duration::from_secs(20))
        .expect("reading a FIFO result must not block");
    assert_eq!(result, HookResult::Invalid);
}

#[test]
fn failed_hooks_ignore_the_result_file() {
    use sync_configs::hooks::HookResult;
    for command in [
        "printf unchanged > \"$SYNC_CONFIGS_HOOK_RESULT\"; exit 3",
        "printf junk > \"$SYNC_CONFIGS_HOOK_RESULT\"; exit 3",
    ] {
        let root = TempDir::new().unwrap();
        let execution = run_result_hook(root.path(), "user", command, HookRunMode::Apply);
        assert_eq!(execution.status().state, HookState::FailedAbort);
        assert_eq!(execution.result(), HookResult::NotReported);
    }
}

#[test]
fn hook_result_channel_is_private_fresh_and_removed() {
    // `ls -ld` is POSIX; modes are checked from Rust rather than GNU stat.
    let root = TempDir::new().unwrap();
    let probe =
        "p=$SYNC_CONFIGS_HOOK_RESULT; echo \"$p\"; ls -ld \"$p\"; ls -ld \"$(dirname \"$p\")\"";
    let run = || {
        let execution = run_result_hook(root.path(), "user", probe, HookRunMode::Apply);
        let text = String::from_utf8(execution.stdout().to_vec()).unwrap();
        let lines: Vec<String> = text.lines().map(str::to_owned).collect();
        assert_eq!(lines.len(), 3, "{text}");
        lines
    };
    let first = run();
    let second = run();
    // GNU ls appends `.` (SELinux context) or `+` (ACL) after the ten mode
    // characters, so compare only those.
    let mode = |line: &str| line.split_whitespace().next().unwrap()[..10].to_owned();
    assert_eq!(mode(&first[1]), "-rw-------");
    assert_eq!(mode(&first[2]), "drwx------");
    assert_ne!(first[0], second[0]);
    assert!(!Path::new(&first[0]).exists());

    // Owner check from Rust: the channel is owned by the invoking user.
    let owner_probe = "p=$SYNC_CONFIGS_HOOK_RESULT; echo \"$p\"; ls -ldn \"$p\"";
    let execution = run_result_hook(root.path(), "user", owner_probe, HookRunMode::Apply);
    let text = String::from_utf8(execution.stdout().to_vec()).unwrap();
    let uid = fs::metadata(root.path()).unwrap().uid().to_string();
    assert_eq!(
        text.lines().nth(1).unwrap().split_whitespace().nth(2),
        Some(uid.as_str()),
        "{text}"
    );
}

#[test]
fn privileged_and_planned_hooks_get_no_result_channel() {
    use sync_configs::hooks::HookResult;
    let root = TempDir::new().unwrap();
    let sudo = run_result_hook(
        root.path(),
        "sudo",
        "printf %s \"${SYNC_CONFIGS_HOOK_RESULT-unset}\"",
        HookRunMode::Apply,
    );
    assert_eq!(sudo.stdout(), b"unset");
    assert_eq!(sudo.result(), HookResult::NotReported);

    let dry = run_result_hook(root.path(), "user", "exit 1", HookRunMode::DryRun);
    assert_eq!(dry.status().state, HookState::Planned);
    assert_eq!(dry.result(), HookResult::NotReported);
}
