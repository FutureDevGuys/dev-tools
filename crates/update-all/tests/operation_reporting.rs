//! Standalone final-report acceptance through a real PTY and disposable native providers.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

fn report_home(engine: &str) -> (TempDir, PathBuf) {
    let home = match std::env::var_os("UPDATE_ALL_REPORT_TEST_KEEP_DIR") {
        Some(root) => tempfile::Builder::new()
            .prefix(engine)
            .tempdir_in(root)
            .unwrap(),
        None => TempDir::new().unwrap(),
    };
    let config = home.path().join("config/update-all");
    fs::create_dir_all(config.join("catalog.d/local")).unwrap();
    fs::write(config.join("config.toml"), format!("[install]\nauto_update=false\n[engine]\nmode={engine:?}\njobs=\"1\"\n[ui.dashboard]\nnote_verbosity=\"all\"\n[tasks.tool_update]\nretries=0\ntimeout_secs=5\n")).unwrap();
    (home, config)
}

fn run_report_pty(
    executable: &Path,
    home: &Path,
    provider_dir: &Path,
    selection: &str,
) -> (ExitStatus, Vec<u8>) {
    let size = libc::winsize {
        ws_row: 60,
        ws_col: 240,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let (mut master_fd, mut slave_fd) = (-1, -1);
    // SAFETY: all output pointers and the window-size pointer remain valid during openpty.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size,
            )
        },
        0
    );
    // SAFETY: successful openpty returned two distinct owned descriptors.
    let (mut master, slave) =
        unsafe { (File::from_raw_fd(master_fd), File::from_raw_fd(slave_fd)) };
    // SAFETY: master remains an open descriptor; F_SETFL updates its nonblocking flag.
    assert_ne!(
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
        -1
    );
    let mut child = Command::new(executable)
        .env_clear()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("PATH", provider_dir)
        .env("TERM", "xterm-256color")
        .env("NO_COLOR", "1")
        .current_dir(home)
        .args(["--plain", "--completions", "off", "--only", selection])
        .stdin(Stdio::null())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut output = Vec::new();
    let status = loop {
        let mut buffer = [0; 8192];
        while let Ok(count) = master.read(&mut buffer) {
            if count == 0 {
                break;
            }
            output.extend_from_slice(&buffer[..count]);
        }
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "final report fixture timed out: {}",
                String::from_utf8_lossy(&output)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut buffer = [0; 8192];
    while let Ok(count) = master.read(&mut buffer) {
        if count == 0 {
            break;
        }
        output.extend_from_slice(&buffer[..count]);
    }
    (status, output)
}

fn report_text(output: &[u8]) -> String {
    let raw = String::from_utf8_lossy(output);
    let ansi = regex::Regex::new(r"\x1b\[[0-9;]*[A-Za-z]").unwrap();
    ansi.replace_all(&raw, "").into_owned()
}

fn recorded_run(home: &Path) -> (PathBuf, Value) {
    let mut runs = fs::read_dir(home.join("state/update-all/runs"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_dir());
    let run = runs.next().expect("expected one recorded run");
    assert!(runs.next().is_none(), "expected only one recorded run");
    let artifact = serde_json::from_slice(&fs::read(run.join("run.json")).unwrap()).unwrap();
    (run, artifact)
}

fn cells(line: &str) -> Vec<String> {
    line.split('│')
        .skip(1)
        .map(str::trim)
        .map(str::to_owned)
        .collect()
}

#[test]
fn truthful_operation_final_rollup_pty_preserves_outcomes_and_observations() {
    let provider_root = TempDir::new().unwrap();
    let provider = provider_root.path().join("provider");
    assert!(Command::new("rustc")
        .args(["--edition=2024", "-C", "debuginfo=0"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/operation_reporting.rs"
        ))
        .arg("-o")
        .arg(&provider)
        .status()
        .unwrap()
        .success());
    let executable = std::env::var_os("UPDATE_ALL_REPORT_TEST_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_update-all")));
    for engine in ["sync", "async"] {
        let (home, config) = report_home(engine);
        let mut catalog = String::new();
        for id in ["noop", "updated", "deferred", "unknown"] {
            catalog.push_str(&format!("[tasks.\"local/{id}\"]\nlabel=\"Fixture {id}\"\ncategory=\"maintenance\"\nos=[\"linux\"]\ndetect_mode=\"command_available\"\ncommand={:?}\nargs=[{id:?}]\npolicy_key=\"tool_update\"\n", provider.to_string_lossy()));
            catalog.push_str(if id == "deferred" {
                "result_protocol=1\n"
            } else {
                "report_parser=\"operation_result\"\n"
            });
        }
        fs::write(config.join("catalog.d/local/reporting.toml"), catalog).unwrap();
        let (status, output) = run_report_pty(
            &executable,
            home.path(),
            provider_root.path(),
            "local/noop,local/updated,local/deferred,local/unknown",
        );
        fs::write(home.path().join("pty-output.txt"), &output).unwrap();
        let text = report_text(&output);
        assert_eq!(status.code(), Some(2), "{engine}: {text}");
        for expected in [
            "Package Change Rollup",
            "Deferred",
            "Unconfirmed",
            "deferred=1",
            "unconfirmed=1",
            "Command Diagnostics",
            "fixture operation diagnostic",
        ] {
            assert!(
                text.contains(expected),
                "{engine} missing {expected}: {text}"
            );
        }
        let overview = text
            .rsplit("Final Task Overview")
            .next()
            .unwrap()
            .split("Needs Attention")
            .next()
            .unwrap();
        for (task, outcome, count) in [
            ("Fixture deferred", "Deferred", "deferred=1"),
            ("Fixture unknown", "Unconfirmed", "unconfirmed=1"),
        ] {
            let row = overview.lines().find(|line| line.contains(task)).unwrap();
            assert_eq!(row.split('│').nth(3).unwrap().trim(), outcome, "{row}");
            assert!(row.split('│').nth(4).unwrap().contains(count), "{row}");
        }
        assert!(
            !text.contains("emitted") && !text.contains("captured"),
            "{text}"
        );
        let rollup = text.rsplit("Package Change Rollup").next().unwrap();
        let package_rows = rollup.split("Command Diagnostics").next().unwrap();
        let header = package_rows
            .lines()
            .find(|line| line.contains("│ Item") && line.contains("│ Action"))
            .unwrap_or_else(|| panic!("{engine} missing action column: {package_rows}"));
        assert_eq!(
            &cells(header)[2..7],
            ["Item", "Action", "Before", "After", "Result"]
        );
        let item = package_rows
            .lines()
            .find(|line| line.contains("│ updated component"))
            .unwrap_or_else(|| panic!("{engine} missing structured item: {package_rows}"));
        assert_eq!(
            &cells(item)[2..7],
            ["updated component", "update", "1.0", "2.0", "Updated"]
        );
        assert!(
            !package_rows.contains("fixture operation diagnostic"),
            "{text}"
        );
        let (_, artifact) = recorded_run(home.path());
        assert_eq!(artifact["exit_code"], 2);
        assert_eq!(artifact["issue_count"], 3);
        let history = Command::new(&executable)
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join("config"))
            .env("XDG_STATE_HOME", home.path().join("state"))
            .args(["resume", artifact["run_id"].as_str().unwrap(), "--json"])
            .output()
            .unwrap();
        assert!(history.status.success());
        let history: Value = serde_json::from_slice(&history.stdout).unwrap();
        assert_eq!(history["run_json_status"], "loaded", "{history}");
        assert_eq!(history["exit_code"], 2, "{history}");
        assert_eq!(history["issue_count"], 3, "{history}");
        let tasks = artifact["tasks"].as_array().unwrap();
        let noop = tasks
            .iter()
            .find(|task| task["task_id"] == "local/noop")
            .unwrap();
        let diagnostic = &noop["report_sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|section| section["key"] == "command_diagnostics")
            .unwrap()["rows"][0];
        assert_eq!(diagnostic["name"], "warning");
        assert!(diagnostic["before"].is_null() && diagnostic["after"].is_null());
        let row = |id: &str| -> &Value {
            let task = tasks.iter().find(|task| task["task_id"] == id).unwrap();
            assert_eq!(task["status"], "completed");
            &task["report_sections"]
                .as_array()
                .unwrap()
                .iter()
                .find(|section| section["key"] == "operation_results")
                .unwrap()["rows"][0]
        };
        assert!(row("local/noop")["before"].is_null());
        assert_eq!(row("local/noop")["after"], "0.2.0");
        assert_eq!(row("local/updated")["after"], "2.0");
        assert!(row("local/updated")["note"]
            .as_str()
            .unwrap()
            .contains("available: 3.0"));
        assert_eq!(row("local/deferred")["status"], "deferred");
        assert!(row("local/deferred")["after"].is_null());
        let items = tasks
            .iter()
            .find(|task| task["task_id"] == "local/deferred")
            .unwrap()["report_sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|section| section["key"] == "operation_items_update")
            .unwrap()["rows"]
            .as_array()
            .unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["name"], "updated component");
        assert_eq!(items[0]["before"], "1.0");
        assert_eq!(items[0]["after"], "2.0");
        assert_eq!(items[0]["status"], "updated");
        assert_eq!(row("local/unknown")["status"], "unconfirmed");
        assert!(row("local/unknown")["after"].is_null());
        if std::env::var_os("UPDATE_ALL_REPORT_TEST_KEEP_DIR").is_some() {
            let _ = home.keep();
        }
        assert_failed_process_keeps_structured_observations(engine, &executable, &provider);
    }
}

fn assert_failed_process_keeps_structured_observations(
    engine: &str,
    executable: &Path,
    provider: &Path,
) {
    const TASK: &str = "local/failed";
    const DETAIL: &str = "fixture recorded partial effects before failing";
    let (home, config) = report_home(engine);
    let invocations = home.path().join("failed-invocations");
    fs::write(
        config.join("catalog.d/local/reporting.toml"),
        format!(
            "[tasks.\"{TASK}\"]\nlabel=\"Fixture failed\"\ncategory=\"maintenance\"\nos=[\"linux\"]\ndetect_mode=\"command_available\"\ncommand={:?}\nargs=[\"failed\",{:?}]\npolicy_key=\"tool_update\"\nresult_protocol=1\n",
            provider.to_string_lossy(),
            invocations.to_string_lossy(),
        ),
    )
    .unwrap();
    let (status, output) =
        run_report_pty(executable, home.path(), provider.parent().unwrap(), TASK);
    fs::write(home.path().join("pty-output.txt"), &output).unwrap();
    let text = report_text(&output);
    assert_eq!(status.code(), Some(1), "{engine}: {text}");
    assert_eq!(fs::read_to_string(invocations).unwrap(), "invoked\n");
    let (run, artifact) = recorded_run(home.path());
    assert_eq!(artifact["engine_mode"], engine);
    assert_eq!(artifact["selected_tasks"], serde_json::json!([TASK]));
    assert_eq!(artifact["status"], "failed");
    assert_eq!(artifact["exit_code"], 1);
    assert_eq!(artifact["failed_task_count"], 1);
    let tasks = artifact["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 1);
    let task = &tasks[0];
    assert_eq!(task["task_id"], TASK);
    assert_eq!(task["status"], "failed");
    assert!(
        task["details"]
            .as_array()
            .unwrap()
            .iter()
            .any(|detail| detail == DETAIL),
        "{task}"
    );
    let log = fs::read_to_string(run.join(task["log_file"].as_str().unwrap())).unwrap();
    assert!(
        log.lines()
            .any(|line| line.contains("UPDATE_ALL_RESULT ") && line.contains(DETAIL)),
        "{log}"
    );

    let sections = task["report_sections"].as_array().unwrap();
    let rows = |key: &str| {
        sections
            .iter()
            .find(|section| section["key"] == key)
            .unwrap()["rows"]
            .as_array()
            .unwrap()
    };
    let aggregate = rows("operation_results");
    assert_eq!(aggregate.len(), 1);
    assert_eq!(aggregate[0]["status"], "failed");
    assert_eq!(aggregate[0]["before"], "1.5");
    assert!(aggregate[0]["after"].is_null());
    assert!(aggregate[0]["note"].as_str().unwrap().contains(DETAIL));

    let overview = text
        .rsplit_once("Final Task Overview")
        .unwrap_or_else(|| panic!("{engine} missing final overview: {text}"))
        .1
        .split("Needs Attention")
        .next()
        .unwrap();
    let rollup = text
        .rsplit_once("Package Change Rollup")
        .unwrap_or_else(|| panic!("{engine} missing package change rollup: {text}"))
        .1
        .split("Final Task Overview")
        .next()
        .unwrap();
    let task_row = overview
        .lines()
        .find(|row| row.contains("│ Fixture failed"))
        .unwrap();
    assert_eq!(task_row.split('│').nth(3).unwrap().trim(), "Failed");
    for (action, subject, before, after, outcome, label) in [
        (
            "update",
            "Fixture widget",
            "1.5",
            "2.0",
            "updated",
            "Updated",
        ),
        (
            "inspect",
            "Fixture catalog",
            "v3",
            "v3",
            "unchanged",
            "Unchanged",
        ),
    ] {
        let items = rows(&format!("operation_items_{action}"));
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(item["name"], subject);
        assert_eq!(item["before"], before);
        assert_eq!(item["after"], after);
        assert_eq!(item["status"], outcome);
        let display = rollup
            .lines()
            .find(|line| line.contains(&format!("│ {subject}")))
            .unwrap();
        assert_eq!(
            &cells(display)[2..7],
            [subject, action, before, after, label]
        );
    }
    if std::env::var_os("UPDATE_ALL_REPORT_TEST_KEEP_DIR").is_some() {
        let _ = home.keep();
    }
}
