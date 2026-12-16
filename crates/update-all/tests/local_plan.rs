#![cfg(target_os = "linux")]

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

fn invocation(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_update-all"));
    command
        .env_clear()
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("PATH", root)
        .current_dir(root)
        .args(["--config", "update-all.toml"]);
    command
}

fn report(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn local_plan_preserves_selection_without_launching_probes_or_admitting_a_run() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let probe = root.join("test-native-candidate");
    fs::write(&probe, "#!/bin/sh\ncase \"$1\" in --test-probe) printf ran > probe-ran;; *) printf executed > task-ran;; esac\n").unwrap();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        root.join("update-all.toml"),
        r#"
[updaters]
run_all_detected = false
include = ["local/first", "local/second", "local/third", "local/excluded"]
exclude = ["local/excluded"]

[updaters.tasks."local/first"]
command = "never-installed-main"
detect_mode = "command_available"
os = ["linux"]
command_candidates = [{ program = "test-native-candidate", probe_args = ["--test-probe"] }]

[updaters.tasks."local/second"]
command = "never-installed-second"
detect_mode = "always"
os = ["linux"]
after = ["local/first"]

[updaters.tasks."local/third"]
command = "never-installed-third"
detect_mode = "always"
os = ["linux"]
depends_on = ["local/first"]
after = ["local/second"]

[updaters.tasks."local/excluded"]
command = "never-installed-excluded"
detect_mode = "always"
os = ["linux"]
"#,
    )
    .unwrap();

    let result = report(
        invocation(root)
            .env("UPDATE_ALL_UI_STATE_FILE", root.join("ui/pref"))
            .arg("plan")
            .output()
            .unwrap(),
    );
    assert_eq!(result["schema"], "update-all-local-plan-v1");
    assert_eq!(result["coverage"], "partial");
    let tasks = result["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 3);
    assert_eq!(tasks[0]["id"], "local/first");
    assert_eq!(tasks[0]["detection"], "probe_deferred");
    assert_eq!(tasks[1]["id"], "local/second");
    assert_eq!(tasks[1]["detection"], "locally_detected");
    assert_eq!(tasks[1]["after"], serde_json::json!(["local/first"]));
    assert_eq!(tasks[1]["depends_on"], serde_json::json!([]));
    assert_eq!(tasks[2]["id"], "local/third");
    assert_eq!(tasks[2]["after"], serde_json::json!(["local/second"]));
    assert_eq!(tasks[2]["depends_on"], serde_json::json!(["local/first"]));
    let filtered = report(
        invocation(root)
            .args([
                "--only",
                "local/first,local/second",
                "--exclude",
                "local/second",
                "plan",
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(filtered["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["tasks"][0]["id"], "local/first");
    assert!(tasks.iter().all(|task| task["freshness"] == "unknown"));
    assert!(!root.join("probe-ran").exists());
    assert!(!root.join("config").exists());
    assert!(!root.join("state").exists());

    assert!(!root.join(".cache/update_all_ui_mode.txt").exists());
    assert!(!root.join("ui").exists());
    assert!(!root.join("task-ran").exists());

    let ordinary = invocation(root)
        .args(["--plain", "--only", "local/first"])
        .output()
        .unwrap();
    assert!(ordinary.status.success(), "{ordinary:?}");
    assert_eq!(fs::read(root.join("probe-ran")).unwrap(), b"ran");
    assert_eq!(fs::read(root.join("task-ran")).unwrap(), b"executed");
    assert_eq!(
        fs::read(root.join(".cache/update_all_ui_mode.txt")).unwrap(),
        b"plain\n"
    );

    fs::remove_file(probe).unwrap();
    let cold = report(invocation(root).arg("plan").output().unwrap());
    assert_eq!(cold["tasks"].as_array().unwrap().len(), 2);
    assert_eq!(cold["tasks"][0]["id"], "local/second");
    assert_eq!(cold["coverage"], "partial");
}

#[test]
fn local_plan_will_not_combine_with_restart_or_fall_back_from_missing_config() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let missing = invocation(root).arg("plan").output().unwrap();
    assert_eq!(missing.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("update-all.toml"));

    fs::write(root.join("update-all.toml"), "").unwrap();
    let restart = invocation(root)
        .args(["--restart-after", "plan"])
        .output()
        .unwrap();
    assert_eq!(restart.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&restart.stderr).contains("plan accepts only"));
    assert!(!root.join("state").exists());
    assert!(!root.join("config").exists());
}

#[test]
fn local_plan_does_not_report_success_if_output_fails() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("update-all.toml"), "").unwrap();
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = invocation(root).arg("plan").stdout(full).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("local plan"));
}

/// External launch-to-exit evidence for one harmless ordinary workload; not a
/// substitute for native release/platform/provider/dashboard acceptance.
#[test]
#[ignore = "opt-in elapsed-time sampling; run an optimized build outside competing load"]
fn ordinary_no_work_launch_to_exit_samples() {
    use std::time::Instant;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let command = root.join("test-local-no-work");
    fs::write(
        &command,
        "#!/bin/sh\nprintf 'ordinary-no-work-fixture\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&command, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        root.join("update-all.toml"),
        r#"
[updaters]
run_all_detected = false
include = ["local/no-work"]

[updaters.tasks."local/no-work"]
command = "test-local-no-work"
detect_mode = "command_available"
os = ["linux"]
"#,
    )
    .unwrap();

    let mut samples = Vec::with_capacity(30);
    let reports = root.join("state/update-all/runs");
    for sample in 0..31 {
        let mut child = invocation(root);
        child.arg("--plain");
        let start = Instant::now();
        let output = child.output().unwrap();
        let elapsed = start.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(
            output.status.code(),
            Some(0),
            "{:?}\n{:?}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let reports_found = fs::read_dir(&reports)
            .unwrap()
            .map(|entry| entry.unwrap().path().join("run.json"))
            .filter(|path| path.is_file())
            .collect::<Vec<_>>();
        assert_eq!(reports_found.len(), 1);
        let artifact = &reports_found[0];
        let run: Value = serde_json::from_slice(&fs::read(artifact).unwrap()).unwrap();
        assert_eq!(run["exit_code"], 0);
        assert_eq!(run["selected_tasks"], serde_json::json!(["local/no-work"]));
        assert_eq!(run["unstarted_tasks"], serde_json::json!([]));
        assert_eq!(run["tasks"].as_array().unwrap().len(), 1);
        let task = &run["tasks"][0];
        assert_eq!(task["status"], "completed");
        assert_eq!(task["task_id"], "local/no-work");
        let log = fs::read_to_string(
            artifact
                .parent()
                .unwrap()
                .join(task["log_file"].as_str().unwrap()),
        )
        .unwrap();
        assert!(log.contains("ordinary-no-work-fixture"));
        assert_eq!(run["failed_task_count"], 0);
        assert_eq!(run["canceled_task_count"], 0);
        if sample == 0 {
            writeln!(
                std::io::stderr(),
                "ordinary-local-no-work first process: {elapsed:.3} ms"
            )
            .unwrap();
        } else {
            samples.push(elapsed);
        }
        // Keep the logical workload identical while retaining the warmed OS
        // cache; the elapsed measurement excludes this fixture's read/cleanup.
        fs::remove_dir_all(artifact.parent().unwrap()).unwrap();
    }
    samples.sort_by(f64::total_cmp);
    writeln!(
        std::io::stderr(),
        "ordinary-local-no-work warm n={} median={:.3} p95={:.3} max={:.3} ms",
        samples.len(),
        (samples[14] + samples[15]) / 2.0,
        samples[28],
        samples[29]
    )
    .unwrap();
}
