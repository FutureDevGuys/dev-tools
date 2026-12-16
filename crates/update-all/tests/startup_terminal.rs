#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[cfg(feature = "tui")]
#[path = "fixtures/run_reference.rs"]
mod run_reference;

fn executable(path: &std::path::Path, source: &str) {
    fs::write(path, source).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

struct SessionChild {
    process: Child,
    session: u32,
}

impl Drop for SessionChild {
    fn drop(&mut self) {
        for entry in fs::read_dir("/proc").unwrap().flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            let Some((_, fields)) = stat.rsplit_once(") ") else {
                continue;
            };
            if fields
                .split_whitespace()
                .nth(3)
                .and_then(|v| v.parse::<u32>().ok())
                == Some(self.session)
            {
                // SAFETY: the fixture launched the retained child as this private session leader.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
        let _ = self.process.wait();
    }
}

fn spawn_terminal(
    mut command: Command,
    rows: u16,
    cols: u16,
    blocked_output: bool,
) -> (File, SessionChild) {
    let (master, slave) = unsafe {
        let (mut master, mut slave) = (-1, -1);
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: openpty initializes both fresh descriptors and borrows size.
        assert_eq!(
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size
            ),
            0
        );
        (File::from_raw_fd(master), File::from_raw_fd(slave))
    };
    let slave_fd = slave.as_raw_fd();
    command
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(if blocked_output {
            Stdio::piped()
        } else {
            Stdio::from(slave.try_clone().unwrap())
        })
        .stderr(Stdio::from(slave));
    // SAFETY: the child creates a session and claims only the fixture's PTY.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 || libc::ioctl(slave_fd, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let process = command.spawn().unwrap();
    let child = SessionChild {
        session: process.id(),
        process,
    };
    // SAFETY: the fixture still holds the master file descriptor.
    unsafe {
        let flags = libc::fcntl(master.as_raw_fd(), libc::F_GETFL);
        assert_eq!(
            libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK),
            0
        );
    }
    (master, child)
}

fn completed_artifact(root: &std::path::Path) -> Option<std::path::PathBuf> {
    let runs = fs::read_dir(root.join("state/update-all/runs")).ok()?;
    runs.flatten()
        .map(|entry| entry.path().join("run.json"))
        .find(|path| {
            fs::read(path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .is_some_and(|artifact| artifact["tasks_completed_unix_ms"].as_u64().is_some())
        })
}

fn journey(ui: &str, engine: &str, outcome: &str) {
    journey_with_arch(ui, engine, outcome, None);
}

fn journey_with_arch(ui: &str, engine: &str, outcome: &str, provider: Option<&std::path::Path>) {
    let root = TempDir::new().unwrap();
    run_journey(&root, ui, engine, outcome, provider);
    if outcome == "service-confirmed" {
        run_journey(&root, ui, engine, "service-clean-rerun", provider);
    }
}

fn run_journey(
    root: &TempDir,
    ui: &str,
    engine: &str,
    outcome: &str,
    provider: Option<&std::path::Path>,
) {
    let previous = completed_artifact(root.path());
    let service = provider.is_some();
    let direct = outcome == "direct";
    let blocked_output = outcome == "blocked-output";
    let nested = outcome == "nested";
    let bin = root.path().join("bin");
    let config = root.path().join("config/update-all");
    let catalog = config.join("catalog.d/local");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&catalog).unwrap();
    executable(
        &bin.join("sudo"),
        r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$FIXTURE_ROOT/sudo.log"
read -r pid comm state parent group session tty rest < /proc/$$/stat
identity="$parent $session $tty"
if [ "$*" = '-v' ] || { [ "$FIXTURE_OUTCOME" = blocked-output ] && [ "$*" = '-n -v' ] && [ ! -f "$FIXTURE_ROOT/ticket" ]; }; then
    printf '%s\n' "$identity" > "$FIXTURE_ROOT/ticket"
    exit 0
fi
if [ "${FIXTURE_NESTED:-0}" = 1 ]; then
    read -r expected_parent expected_session expected_tty < "$FIXTURE_ROOT/ticket"
    [ "$session $tty" = "$expected_session $expected_tty" ] && [ "$parent" != "$expected_parent" ] || exit 94
    printf '%s\n' "$identity" > "$FIXTURE_ROOT/nested-identity"
else
    IFS= read -r expected < "$FIXTURE_ROOT/ticket"
    [ "$identity" = "$expected" ] || exit 90
fi
if [ "$*" = '-n -v' ]; then exit 0; fi
[ "$1" = '-n' ] && [ "$2" = '--' ] || exit 91
shift 2
exec "$@"
"#,
    );
    executable(
        &bin.join("manager"),
        r#"#!/bin/sh
set -eu
FIXTURE_NESTED=1 "$FIXTURE_ROOT/bin/sudo" -n -- "$FIXTURE_ROOT/bin/probe" "$@"
code=$?
exit "$code"
"#,
    );
    executable(
        &bin.join("probe"),
        &r#"#!/bin/sh
set -eu
printf 'effect\n' >> "$FIXTURE_ROOT/launches"
printf '<%s>\n' "$@" >> "$FIXTURE_ROOT/effects"
if [ "$FIXTURE_OUTCOME" = direct ]; then
    [ -t 1 ] && [ -t 2 ] || exit 93
    printf 'Native stdout and stderr are terminals\n'
fi
printf 'Native question? '
IFS= read -r answer < /dev/tty
[ "$answer" = yes ] || exit 92
printf '\n'
printf 'captured stderr\n' >&2
case "$FIXTURE_OUTCOME" in
    failure) printf 'sudo: a password is required\n' >&2; exit 7 ;;
    cancel) printf 'Ready for cancellation\n'; while :; do sleep 1; done ;;
    timeout)
        sleep 60 &
        printf '%s\n' "$!" > "$FIXTURE_ROOT/descendant"
        printf 'Ready for cancellation\n'
        wait "$!" ;;
    blocked-output)
        sleep 60 &
        printf '%s\n' "$!" > "$FIXTURE_ROOT/descendant"
        payload='FLOOD_PAYLOAD'
        while :; do printf '%s\n' "$payload"; sleep 0.01; done ;;
    stop) kill -STOP $$ ;;
esac
printf 'UPDATE_ALL_RESULT {"outcome":"updated","detail":"native terminal verified"}\n'
"#
        .replace("FLOOD_PAYLOAD", &"m".repeat(1024)),
    );
    fs::write(
        config.join("config.toml"),
        format!(
            r#"
[ui]
persist_until_exit=false
[updaters]
run_all_detected=false
{}
[tasks.tool_update]
timeout_secs={}
retries=2
retry_backoff_secs=0
{}
"#,
            if blocked_output {
                "privilege_mode=\"required\""
            } else {
                ""
            },
            if matches!(outcome, "timeout" | "blocked-output") {
                1
            } else {
                5
            },
            if direct {
                "[runtime.interactive]\nmode=\"direct_tty\""
            } else {
                ""
            }
        ),
    )
    .unwrap();
    let mut tasks = String::new();
    let count = if outcome == "success" { 2 } else { 1 };
    for index in 0..count {
        tasks.push_str(&format!(
            r#"
[tasks."local/probe-{index}"]
label="Native terminal {index}"
os=["linux"]
detect_mode="command_available"
command="{}"
args=["literal space", "$(literal)"]
requires_elevation={}
needs_sudo_session={}
interactive=true
{}
policy_key="tool_update"
"#,
            if nested { "manager" } else { "probe" },
            !nested,
            nested,
            if direct { "" } else { "result_protocol=1" }
        ));
    }
    fs::write(catalog.join("terminal.toml"), tasks).unwrap();

    let lock = root.path().join("database with spaces/db.lck");
    if let Some(provider) = provider {
        if previous.is_none() {
            for name in ["yay", "checkservices", "systemctl"] {
                fs::hard_link(provider, bin.join(name)).unwrap();
            }
        }
        if outcome == "service-locked" {
            fs::create_dir(lock.parent().unwrap()).unwrap();
            fs::write(&lock, "owned by the package manager").unwrap();
        } else if outcome == "service-lock-error" {
            fs::write(lock.parent().unwrap(), "not a directory").unwrap();
        }
        fs::write(
            config.join("config.toml"),
            format!(
                "[install]\nauto_update=false\n[ui]\npersist_until_exit={}\n{}",
                matches!(outcome, "service-quit" | "service-running-quit"),
                if outcome == "service-managed" {
                    "[updaters]\nmanual_service_restarts=[\"first.service\"]\n"
                } else {
                    ""
                }
            ),
        )
        .unwrap();
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_update-all"));
    command
        .env_clear()
        .env("HOME", root.path())
        .env("XDG_CONFIG_HOME", root.path().join("config"))
        .env("XDG_STATE_HOME", root.path().join("state"))
        .env("XDG_DATA_HOME", root.path().join("data"))
        .env(
            "PATH",
            if service {
                bin.display().to_string()
            } else {
                format!("{}:/usr/bin:/bin", bin.display())
            },
        )
        .env("UPDATE_ALL_PACMAN_DB_LOCK", &lock)
        .env("TERM", "xterm-256color")
        .env("FIXTURE_ROOT", root.path())
        .env("FIXTURE_OUTCOME", outcome)
        .args([
            "--ui",
            ui,
            "--engine-mode",
            engine,
            "--jobs",
            "2",
            "--only",
            if service {
                "builtin/yay,builtin/arch-update-services"
            } else if count == 2 {
                "local/probe-0,local/probe-1"
            } else {
                "local/probe-0"
            },
        ]);
    let (mut master, mut child) = spawn_terminal(command, 30, 100, blocked_output);
    let mut screen = vt100::Parser::new(30, 100, 0);
    let started = Instant::now();
    let mut output = String::new();
    let mut stdout_drain = None;
    let mut artifact_before_stdout_drain = false;
    let (mut questions, mut cursor_queries, mut cancelled) = (0, 0, false);
    let status = loop {
        let mut chunk = [0; 8192];
        if let Ok(length) = master.read(&mut chunk) {
            output.push_str(&String::from_utf8_lossy(&chunk[..length]));
            if outcome == "service-skip" {
                screen.process(&chunk[..length]);
            }
        }
        let queries = output.matches("\x1b[6n").count();
        while cursor_queries < queries {
            master.write_all(b"\x1b[1;1R").unwrap();
            cursor_queries += 1;
        }
        if service
            && !cancelled
            && ((output.contains("Restart services?")
                && (outcome != "service-skip" || screen.screen().contents().contains("Space/x")))
                || (outcome == "service-running-quit" && root.path().join("scanning-pid").exists()))
        {
            if outcome == "service-skip" {
                let view = screen.screen().contents();
                let reason = |name: &str| {
                    view.lines()
                        .find_map(|line| {
                            let (prefix, detail) = line.split_once(name)?;
                            prefix.contains("[ ]").then_some(detail.to_lowercase())
                        })
                        .unwrap_or_else(|| panic!("{name} missing from selection panel:\n{view}"))
                };
                let bus_only = reason("first.service");
                let both = reason("second.service");
                let code_only = reason("only-code.service");
                assert!(
                    bus_only.contains("bus") && !bus_only.contains("deleted"),
                    "{view}"
                );
                assert!(both.contains("bus") && both.contains("deleted"), "{view}");
                assert!(
                    code_only.contains("deleted") && !code_only.contains("bus"),
                    "{view}"
                );
                assert!(
                    !root.path().join("inspected").exists(),
                    "probed before selection"
                );
                assert!(
                    !root.path().join("restarted").exists(),
                    "restarted before selection"
                );
            }
            if outcome == "service-plain" {
                for (index, unit, deleted) in
                    [("1", "first.service", false), ("2", "second.service", true)]
                {
                    let detail = output
                        .lines()
                        .find_map(|line| {
                            let (prefix, detail) = line.split_once(unit)?;
                            (prefix.trim().trim_end_matches(['.', ')']) == index).then_some(detail)
                        })
                        .unwrap_or_else(|| {
                            panic!("{unit} missing from numbered choices:\n{output}")
                        })
                        .to_lowercase();
                    assert!(detail.contains("bus"), "{output}");
                    assert_eq!(detail.contains("deleted"), deleted, "{output}");
                }
            }
            let keys: &[u8] = match outcome {
                "service-quit" | "service-running-quit" => b"q",
                "service-skip" | "service-warnings" => b"s",
                "service-plain" => b"1 9\n2 2\n",
                "service-managed" if ui == "plain" => b"1 9\n0\n",
                "service-managed" => b"a\r",
                _ => b"j \r",
            };
            master.write_all(keys).unwrap();
            cancelled = true;
        }
        let prompts = output.matches("Native question? ").count();
        while questions < prompts && questions < count {
            master.write_all(b"yes\n").unwrap();
            questions += 1;
        }
        if outcome == "cancel" && output.contains("Ready for cancellation") && !cancelled {
            master.write_all(&[3]).unwrap();
            cancelled = true;
        }
        if blocked_output && stdout_drain.is_none() && completed_artifact(root.path()).is_some() {
            artifact_before_stdout_drain = true;
            let mut stdout = child.process.stdout.take().unwrap();
            stdout_drain = Some(thread::spawn(move || {
                let mut bytes = Vec::new();
                stdout.read_to_end(&mut bytes).unwrap();
                bytes
            }));
        }
        if let Some(status) = child.process.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > Duration::from_secs(15) {
            panic!("{ui}/{engine}/{outcome} did not settle: {output}");
        }
        thread::sleep(Duration::from_millis(5));
    };
    let expected_exit = match outcome {
        "success"
        | "direct"
        | "nested"
        | "service-restart"
        | "service-managed"
        | "service-confirmed"
        | "service-clean-rerun"
        | "service-warnings"
        | "service-skip"
        | "service-before-only"
        | "service-after-only"
        | "service-plain" => 0,
        "cancel" | "service-quit" | "service-running-quit" => 3,
        _ => 1,
    };
    assert_eq!(
        status.code(),
        Some(expected_exit),
        "{ui}/{engine}/{outcome}: {output}"
    );
    if let Some(reader) = stdout_drain {
        let _ = reader.join().unwrap();
    }
    if blocked_output {
        assert!(
            artifact_before_stdout_drain,
            "task completion waited for caller stdout"
        );
    }
    let runs = root.path().join("state/update-all/runs");
    let run = fs::read_dir(runs)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| Some(path.join("run.json")) != previous)
        .unwrap();
    let artifact: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("run.json")).unwrap()).unwrap();
    if service {
        let task = |id: &str| {
            artifact["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|task| task["task_id"] == id)
                .unwrap()
        };
        let yay = task("builtin/yay");
        if matches!(outcome, "service-locked" | "service-lock-error") {
            assert!(!root.path().join("yay-ran").exists());
            assert!(!root.path().join("scanning-pid").exists());
            assert!(!root.path().join("restarted").exists());
            assert_eq!(yay["status"], "failed");
            let row = &yay["report_sections"][0]["rows"][0];
            assert_eq!(row["status"], "blocked");
            assert_eq!(row["name"], lock.to_str().unwrap());
            if outcome == "service-locked" {
                assert_eq!(
                    fs::read_to_string(&lock).unwrap(),
                    "owned by the package manager"
                );
            } else {
                assert!(yay["detail"].as_str().unwrap().contains("cannot check"));
            }
            return;
        }
        assert!(root.path().join("yay-ran").exists());
        let effects = root.path().join("restarted");
        let reads = fs::read_to_string(root.path().join("inspected")).unwrap_or_default();
        if outcome == "service-clean-rerun" {
            assert!(!cancelled, "a clean follow-up must not ask for a selection");
            assert_eq!(
                task("builtin/arch-update-services")["detail"],
                "No pending service restarts"
            );
            assert_eq!(reads, "second.service\nsecond.service\n");
            assert_eq!(
                fs::read_to_string(effects).unwrap(),
                "try-restart\n--\nsecond.service\n"
            );
            return;
        }
        if outcome == "service-warnings" {
            assert_eq!(yay["completed_with_issues"], true);
            let diagnostics = yay["report_sections"]
                .as_array()
                .unwrap()
                .iter()
                .find(|section| section["key"] == "command_diagnostics")
                .unwrap();
            let notes = diagnostics["rows"].to_string();
            assert!(
                notes.contains("6 occurrences")
                    && notes.contains("PGP signatures")
                    && notes.contains("$srcdir/ tree"),
                "{notes}"
            );
            let full_log = fs::read_to_string(run.join("task-builtin%2Fyay.log")).unwrap();
            for n in 1..=6 {
                assert!(full_log.contains(&format!(
                    "held-{n}: ignoring package upgrade (1.0-1 => 1.1-1)"
                )));
            }
        }
        if outcome == "service-bad-scan" {
            assert!(!cancelled && !root.path().join("restarted").exists());
            assert!(artifact
                .to_string()
                .contains("checkservices reported a diagnostic"));
            return;
        }
        assert!(cancelled, "service test never sent input: {output}");
        if outcome == "service-running-quit" {
            let pid = fs::read_to_string(root.path().join("scanning-pid")).unwrap();
            assert!(!std::path::Path::new("/proc").join(pid.trim()).exists());
        }
        let events = fs::read_to_string(run.join("events.jsonl")).unwrap();
        assert!(!events.contains("frontend_suspended"));
        assert!(!events.contains("arch-update -s"));
        if matches!(
            outcome,
            "service-restart"
                | "service-managed"
                | "service-confirmed"
                | "service-plain"
                | "service-before-only"
                | "service-after-only"
                | "service-failed"
        ) {
            let section = task("builtin/arch-update-services")["report_sections"]
                .as_array()
                .unwrap()
                .iter()
                .find(|section| section["key"] == "arch_update_services")
                .unwrap();
            let rows = &section["rows"];
            assert_eq!(rows[0]["status"], "skipped");
            if outcome == "service-managed" {
                assert_eq!(rows[0]["name"], "first.service");
                assert!(rows[0]["note"]
                    .as_str()
                    .unwrap()
                    .contains("restart through the owning manager"));
                if ui == "plain" {
                    assert!(output
                        .lines()
                        .any(|line| line.contains("1  second.service")));
                    assert!(!output.lines().any(|line| line.contains("1  first.service")));
                } else {
                    let request = events
                        .lines()
                        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                        .find(|event| event["kind"] == "service_restart_requested")
                        .unwrap();
                    assert_eq!(
                        request["payload"]["units"],
                        serde_json::json!(["second.service"])
                    );
                }
            }
            assert_eq!(rows[2]["name"], "second.service");
            assert_eq!(
                rows[2]["status"],
                match outcome {
                    "service-failed" => "failed",
                    "service-confirmed" => "updated",
                    _ => "refreshed",
                }
            );
            let note = rows[2]["note"].as_str().unwrap();
            assert!(
                note.contains("deleted") && note.contains("system bus"),
                "{note}"
            );
            assert!(rows[0]["note"].as_str().unwrap().contains("system bus"));
            assert!(!rows[0]["note"].as_str().unwrap().contains("deleted"));
            if outcome == "service-confirmed" {
                assert_eq!(rows[2]["before"], "PID:41");
                assert_eq!(rows[2]["after"], "PID:42");
                assert!(events.contains("restarted=1"));
            }
            if matches!(outcome, "service-before-only" | "service-after-only") {
                let before_observed = outcome == "service-before-only";
                let (before, after) = if before_observed {
                    assert_eq!(rows[2]["before"], "PID:41");
                    assert!(rows[2]["after"].is_null());
                    ("PID:41", "-")
                } else {
                    assert!(rows[2]["before"].is_null());
                    assert_eq!(rows[2]["after"], "PID:42");
                    ("-", "PID:42")
                };
                let log = fs::read_to_string(run.join("run.log")).unwrap();
                let mut formats = [false, false];
                for line in log.lines().filter(|line| line.contains("Restart Req")) {
                    if let Some((_, tail)) = line.split_once("second.service") {
                        let columns = tail
                            .split(|c: char| c.is_whitespace() || c == '│')
                            .filter(|cell| !cell.is_empty())
                            .take(2)
                            .collect::<Vec<_>>();
                        assert_eq!(columns, [before, after], "{line}");
                        formats[usize::from(tail.contains('│'))] = true;
                    }
                }
                assert_eq!(formats, [true, true], "missing restart report:\n{log}");
            }
            let sudo = fs::read_to_string(root.path().join("sudo.log")).unwrap();
            assert!(!sudo.contains("systemctl show"), "{sudo}");
            assert_eq!(
                reads,
                if outcome == "service-failed" {
                    "second.service\n"
                } else {
                    "second.service\nsecond.service\n"
                }
            );
            assert_eq!(rows[1]["name"], "sddm.service");
            assert_eq!(rows[1]["status"], "skipped");
            if ui == "plain" {
                assert!(output.contains("Invalid selection"));
                assert!(output.contains("restart_requests=1"));
            }
            assert_eq!(
                fs::read_to_string(effects).unwrap(),
                "try-restart\n--\nsecond.service\n"
            );
        } else {
            assert!(!effects.exists());
            assert!(reads.is_empty());
        }
        if matches!(outcome, "service-quit" | "service-running-quit") {
            assert_eq!(artifact["status"], "canceled");
            assert_eq!(events.matches("run_cancel_requested").count(), 1);
        }
        return;
    }
    for task in artifact["tasks"].as_array().unwrap() {
        let expected = match outcome {
            "success" | "direct" | "nested" => "completed",
            "cancel" => "canceled",
            _ => "failed",
        };
        assert_eq!(task["status"], expected, "{artifact}");
        if matches!(outcome, "success" | "nested") {
            assert_eq!(task["detail"], "native terminal verified");
        }
        if matches!(outcome, "timeout" | "blocked-output") {
            let detail = task["detail"].as_str().unwrap();
            assert!(detail.contains("timeout running"), "{artifact}");
            assert!(detail.contains("after 1s"), "{artifact}");
            assert!(detail.contains("while executing probe"), "{artifact}");
            assert!(detail.contains("task policy `tool_update`"), "{artifact}");
        }
    }
    let effects = fs::read_to_string(root.path().join("effects")).unwrap();
    let launches = fs::read_to_string(root.path().join("launches")).unwrap();
    assert_eq!(
        launches.lines().count(),
        count,
        "protected command replayed: {launches}"
    );
    assert_eq!(effects, "<literal space>\n<$(literal)>\n".repeat(count));
    let sudo = fs::read_to_string(root.path().join("sudo.log")).unwrap();
    assert_eq!(
        sudo.lines().filter(|line| *line == "-v").count(),
        if blocked_output { 0 } else { 1 },
        "{sudo}"
    );
    let log = fs::read_to_string(run.join("run.log")).unwrap();
    if direct {
        assert!(
            output.contains("Native stdout and stderr are terminals"),
            "{output}"
        );
    } else {
        assert!(log.contains("captured stderr"), "{log}");
    }
    if outcome == "success" {
        assert!(log.contains("UPDATE_ALL_RESULT"), "{log}");
    }
    if nested {
        let startup = fs::read_to_string(root.path().join("ticket")).unwrap();
        let nested = fs::read_to_string(root.path().join("nested-identity")).unwrap();
        let startup = startup.split_whitespace().collect::<Vec<_>>();
        let nested = nested.split_whitespace().collect::<Vec<_>>();
        assert_ne!(startup[0], nested[0]);
        assert_eq!(&startup[1..], &nested[1..]);
    }
    if matches!(outcome, "timeout" | "blocked-output") {
        let pid = fs::read_to_string(root.path().join("descendant")).unwrap();
        let stat = fs::read_to_string(format!("/proc/{}/stat", pid.trim()));
        assert!(
            stat.is_err() || stat.unwrap().rsplit_once(") ").unwrap().1.starts_with('Z'),
            "owned descendant {} survived {outcome}",
            pid.trim()
        );
    }
}

#[test]
fn custom_privileged_tasks_reuse_startup_terminal_and_preserve_captured_results() {
    for ui in ["plain", "dashboard"] {
        for engine in ["sync", "async"] {
            journey(ui, engine, "success");
        }
    }
}

#[test]
fn native_terminal_failure_and_cancellation_never_replay_protected_effects() {
    for outcome in ["failure", "cancel", "stop", "timeout"] {
        journey("dashboard", "async", outcome);
    }
}

#[test]
fn explicit_direct_tty_privileged_tasks_keep_native_output_terminals() {
    journey("dashboard", "async", "direct");
}

#[test]
fn redirected_caller_stdout_does_not_block_native_task_timeout_or_artifact() {
    journey("plain", "async", "blocked-output");
}

#[test]
fn custom_nested_sudo_reuses_startup_terminal_without_direct_parent_identity() {
    journey("dashboard", "async", "nested");
}

fn build_arch_fixture(provider: &std::path::Path) {
    assert!(Command::new("rustc")
        .args(["--edition=2021", "-C", "debuginfo=0"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/arch_update.rs"
        ))
        .arg("-o")
        .arg(provider)
        .status()
        .unwrap()
        .success());
}

#[test]
fn service_review_stays_in_dashboard_and_a_single_quit_settles() {
    let providers = TempDir::new().unwrap();
    let provider = providers.path().join("arch-provider");
    build_arch_fixture(&provider);
    for outcome in [
        "service-restart",
        "service-confirmed",
        "service-warnings",
        "service-locked",
        "service-lock-error",
        "service-bad-scan",
        "service-failed",
        "service-skip",
        "service-quit",
        "service-running-quit",
    ] {
        journey_with_arch("dashboard", "async", outcome, Some(&provider));
    }
    journey_with_arch("plain", "async", "service-plain", Some(&provider));
}

#[test]
fn service_review_never_directly_restarts_a_configured_manual_unit() {
    let providers = TempDir::new().unwrap();
    let provider = providers.path().join("arch-provider");
    build_arch_fixture(&provider);
    journey_with_arch("dashboard", "async", "service-managed", Some(&provider));
    journey_with_arch("plain", "async", "service-managed", Some(&provider));
}

#[test]
fn service_report_does_not_invent_an_unobserved_pid() {
    let providers = TempDir::new().unwrap();
    let provider = providers.path().join("arch-provider");
    build_arch_fixture(&provider);
    for outcome in ["service-before-only", "service-after-only"] {
        journey_with_arch("dashboard", "async", outcome, Some(&provider));
    }
}

fn run_yay_transaction_fixture(mode: &str, expect_success: bool) -> serde_json::Value {
    let bin = TempDir::new().unwrap();
    let provider = bin.path().join("yay");
    build_arch_fixture(&provider);
    let home = TempDir::new().unwrap();
    let root = home.path();
    let config = root.join("config/update-all");
    fs::create_dir_all(config.join("catalog.d/local")).unwrap();
    fs::write(
        config.join("config.toml"),
        "[install]\nauto_update=false\n[updaters]\nrun_all_detected=false\n[tasks.tool_update]\nretries=0\ntimeout_secs=5\n",
    )
    .unwrap();
    fs::write(
        config.join("catalog.d/local/hold.toml"),
        format!(
            r#"
[tasks."local/hold"]
label="Fixture package manager"
category="system"
os=["linux"]
detect_mode="command_available"
command={:?}
args=["-Syu", "--noconfirm"]
policy_key="tool_update"
report_parser="yay"
"#,
            provider.to_string_lossy()
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_update-all"))
        .env_clear()
        .current_dir(root)
        .env("HOME", root)
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("PATH", bin.path())
        .env("FIXTURE_ROOT", root)
        .env("FIXTURE_OUTCOME", mode)
        .args([
            "--ui",
            "plain",
            "--engine-mode",
            "async",
            "--only",
            "local/hold",
        ])
        .output()
        .unwrap();
    if mode == "yay-resume-holds" {
        assert!(matches!(output.status.code(), Some(0 | 2)), "{output:?}");
        assert_eq!(
            fs::read_to_string(root.join("yay-attempts")).unwrap(),
            "-Syu --noconfirm\n-Syu --noconfirm --ignore recovery-target-debug\n"
        );
    } else {
        assert_eq!(
            output.status.code(),
            Some(i32::from(!expect_success)),
            "{output:?}"
        );
    }
    let artifact: serde_json::Value =
        serde_json::from_slice(&fs::read(completed_artifact(root).unwrap()).unwrap()).unwrap();
    artifact["tasks"][0].clone()
}

fn yay_package_rows(task: &serde_json::Value) -> &[serde_json::Value] {
    task["report_sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|section| section["key"] == "yay_packages")
        .unwrap()["rows"]
        .as_array()
        .unwrap()
}

fn verify_held_upgrade_journey(succeeds: bool) {
    let task = run_yay_transaction_fixture(
        if succeeds {
            "yay-hold-success"
        } else {
            "yay-hold-failure"
        },
        succeeds,
    );
    assert_eq!(
        task["status"],
        if succeeds { "completed" } else { "failed" }
    );
    let package_rows = yay_package_rows(&task);
    let held = &package_rows[0];
    assert_eq!(held["name"], "extra/held-settings");
    assert_eq!(held["status"], "skipped");
    let note = held["note"].as_str().unwrap();
    assert!(!note.contains("resum"), "{note}");
    assert!(note.contains("held") || note.contains("ignored"), "{note}");
    assert_eq!(package_rows[1]["name"], "extra/unconfirmed-settings");
    assert_eq!(
        package_rows[1]["status"],
        if succeeds { "updated" } else { "blocked" }
    );
    if succeeds {
        assert!(held["after"].is_null(), "{held}");
        assert_eq!(task["completed_with_issues"], true);
    }
}

#[test]
fn ignored_package_on_failed_first_transaction_is_not_reported_as_resumed() {
    verify_held_upgrade_journey(false);
}

#[test]
fn successful_yay_transaction_does_not_mark_a_held_proposal_as_updated() {
    verify_held_upgrade_journey(true);
}

#[test]
fn resumed_yay_report_distinguishes_configured_holds_and_actual_retry_exclusions() {
    let task = run_yay_transaction_fixture("yay-resume-holds", true);
    let rows = yay_package_rows(&task);
    let find = |package: &str| rows.iter().find(|row| row["name"] == package).unwrap();
    for name in ["extra/configured-hold", "extra/moving-settings"] {
        let row = find(name);
        assert_eq!(row["status"], "skipped", "{row}");
        assert!(row["after"].is_null(), "{row}");
        let note = row["note"].as_str().unwrap();
        assert!(note.contains("held") && !note.contains("resum"), "{row}");
    }
    assert_eq!(find("extra/moving-settings")["before"], "2.0-1");
    let excluded = find("extra/recovery-target-debug");
    assert_eq!(excluded["status"], "skipped", "{excluded}");
    assert_eq!(excluded["note"], "excluded from resumed bulk update");
    let neighbor = find("extra/confirmed-neighbor");
    assert_eq!(neighbor["status"], "updated", "{neighbor}");
    assert_eq!(neighbor["after"], "5.0-1");
}
