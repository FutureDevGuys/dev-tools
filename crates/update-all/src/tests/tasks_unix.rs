use super::*;
use crate::config::BootstrapConfig;
use crate::test_support::{env_guard, write_executable as write_executable_atomic};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

struct EnvVarGuard {
    key: &'static str,
    old: Option<OsString>,
}

impl EnvVarGuard {
    fn set(key: &'static str, value: impl Into<OsString>) -> Self {
        let old = env::var_os(key);
        env::set_var(key, value.into());
        Self { key, old }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        if let Some(old) = self.old.take() {
            env::set_var(self.key, old);
        } else {
            env::remove_var(self.key);
        }
    }
}

fn write_executable(path: &Path, content: &str) {
    write_executable_atomic(path, content).unwrap();
}

fn read_counter(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|_| "0".to_string())
}

fn npm_silent_install_health_fixture(mode: &str) -> (TempDir, TaskResult) {
    let _lock = env_guard();
    let temp = TempDir::new().unwrap();
    let bin = temp.path().join("bin");
    let root = temp.path().join("lib/node_modules");
    let package = root.join("native-fixture");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&package).unwrap();
    fs::write(
        package.join("package.json"),
        r#"{"name":"native-fixture","version":"2.0.0","bin":{"native-fixture":"launcher"}}"#,
    )
    .unwrap();
    write_executable(&package.join("launcher"), "#!/bin/sh\nexit 127\n");
    write_executable(
        &bin.join("native-fixture"),
        "#!/bin/sh\nprintf 'native payload missing\\n' >&2\nexit 127\n",
    );
    write_executable(
        &bin.join("npm"),
        r#"#!/bin/sh
set -eu
case "$1" in
  prefix) printf '%s\n' "$NPM_STUB_PREFIX" ;;
  root) printf '%s\n' "$NPM_STUB_ROOT" ;;
  list) printf '%s\n' '{"dependencies":{"native-fixture":{"version":"2.0.0"}}}' ;;
  outdated)
    if [ -f "$NPM_STUB_PREFIX/installed" ]; then printf '{}\n'; else
      printf '%s\n' '{"native-fixture":{"current":"1.0.0","wanted":"2.0.0","latest":"2.0.0"}}'
      exit 1
    fi ;;
  view)
    if [ -f "$NPM_STUB_PREFIX/installed" ]; then
      case "$NPM_STUB_MODE" in
        unavailable_metadata) printf 'registry unavailable\n' >&2; exit 7 ;;
        invalid_metadata) printf 'not JSON\n'; exit 0 ;;
        noisy_metadata) printf 'wrapper output {}\n'; exit 0 ;;
        malformed_dependency) printf '%s\n' '{"name":"native-fixture","version":"2.0.0","dependencies":{"local":17}}'; exit 0 ;;
        array_metadata) printf '%s\n' '[{"name":"native-fixture","version":"2.0.0"}]'; exit 0 ;;
        missing_identity) printf '%s\n' '{}'; exit 0 ;;
        error_metadata) printf '%s\n' '{"error":{}}'; exit 0 ;;
        wrong_name) printf '%s\n' '{"name":"other","version":"2.0.0"}'; exit 0 ;;
        wrong_version) printf '%s\n' '{"name":"native-fixture","version":"9.0.0"}'; exit 0 ;;
        wrong_array_identity) printf '%s\n' '[{"name":"other","version":"9.0.0"}]'; exit 0 ;;
        empty_metadata) printf '%s\n' '[]'; exit 0 ;;
        ambiguous_metadata) printf '%s\n' '[{},{}]'; exit 0 ;;
        non_registry) printf '%s\n' '{"name":"native-fixture","version":"2.0.0","dependencies":{"local":"file:../local"}}'; exit 0 ;;
      esac
    fi
    printf '%s\n' '{"name":"native-fixture","version":"2.0.0"}' ;;
  install)
    printf '%s\n' "$*" >>"$NPM_STUB_PREFIX/install-count"
    touch "$NPM_STUB_PREFIX/installed"
    for arg in "$@"; do
      case "$arg" in
        --loglevel=warn)
          if [ "$NPM_STUB_MODE" != broken ]; then
            printf 'npm warn install-scripts native-fixture@2.0.0 (postinstall: node install.js)\n' >&2
          fi ;;
        --allow-scripts=native-fixture)
          if [ "$NPM_STUB_MODE" = recovered ] || [ "$NPM_STUB_MODE" = array_metadata ]; then
            printf '#!/bin/sh\nexit 0\n' >"$NPM_STUB_PREFIX/bin/native-fixture"
            printf '#!/bin/sh\nexit 0\n' >"$NPM_STUB_ROOT/native-fixture/launcher"
          fi ;;
      esac
    done ;;

  *) exit 2 ;;
esac
"#,
    );
    let old_path = env::var_os("PATH").unwrap_or_default();
    let _path = EnvVarGuard::set(
        "PATH",
        format!("{}:{}", bin.display(), old_path.to_string_lossy()),
    );
    let _root = EnvVarGuard::set("NPM_STUB_ROOT", root.into_os_string());
    let _prefix = EnvVarGuard::set("NPM_STUB_PREFIX", temp.path().as_os_str().to_os_string());
    let _mode = EnvVarGuard::set("NPM_STUB_MODE", mode);
    let result = npm::task_npm_sync(&test_context(Arc::new(PrivilegeSession::default()))).unwrap();
    (temp, result)
}

#[test]
fn npm_silent_install_does_not_report_a_broken_executable_as_updated() {
    let (temp, result) = npm_silent_install_health_fixture("broken");
    let row = result
        .report_sections
        .iter()
        .flat_map(|s| &s.rows)
        .find(|row| row.name == "native-fixture")
        .unwrap();
    assert_eq!(row.status, TaskReportStatus::Blocked);
    assert!(row
        .note
        .as_deref()
        .is_some_and(|note| note.contains("executable") && note.contains("health")));
    assert!(result.blocks_dependents());
    assert_eq!(
        fs::read_to_string(temp.path().join("install-count"))
            .unwrap()
            .lines()
            .count(),
        2
    );
}

#[test]
fn sudo_keepalive_drop_stops_thread() {
    let stop = Arc::new(AtomicBool::new(false));
    let active_pid = Arc::new(Mutex::new(None));
    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let stop_for_thread = stop.clone();
    let handle = thread::spawn(move || {
        started_tx.send(()).unwrap();
        while !stop_for_thread.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(1));
        }
        done_tx.send(()).unwrap();
    });
    let keepalive = SudoKeepalive {
        stop: stop.clone(),
        active_pid,
        handle: Some(handle),
    };
    started_rx.recv_timeout(Duration::from_secs(1)).unwrap();

    drop(keepalive);

    let stopped_by_drop = done_rx.recv_timeout(Duration::from_millis(50)).is_ok();
    if !stopped_by_drop {
        stop.store(true, Ordering::SeqCst);
        let _ = done_rx.recv_timeout(Duration::from_secs(1));
    }
    assert!(
        stopped_by_drop,
        "drop should stop the sudo keepalive thread"
    );
}

#[test]
fn npm_silent_install_recovers_the_observed_registry_script_closure() {
    for mode in ["recovered", "array_metadata"] {
        let (temp, result) = npm_silent_install_health_fixture(mode);
        let row = result
            .report_sections
            .iter()
            .flat_map(|section| &section.rows)
            .find(|row| row.name == "native-fixture")
            .unwrap();
        assert_eq!(row.status, TaskReportStatus::Updated, "{result:?}");
        assert!(row
            .note
            .as_deref()
            .is_some_and(|note| note.contains("registry-only lifecycle closure")));
        let invocations = fs::read_to_string(temp.path().join("install-count")).unwrap();
        assert_eq!(invocations.lines().count(), 3);
        assert_eq!(
            invocations
                .lines()
                .filter(|line| line.contains("--allow-scripts=native-fixture"))
                .count(),
            1
        );
        assert!(!temp.path().join(".npmrc").exists());
    }
}

#[test]
fn npm_silent_install_never_authorizes_scripts_without_verified_registry_metadata() {
    for mode in [
        "unavailable_metadata",
        "invalid_metadata",
        "noisy_metadata",
        "malformed_dependency",
        "missing_identity",
        "error_metadata",
        "wrong_name",
        "wrong_version",
        "wrong_array_identity",
        "empty_metadata",
        "ambiguous_metadata",
        "non_registry",
    ] {
        let (temp, result) = npm_silent_install_health_fixture(mode);
        let row = result
            .report_sections
            .iter()
            .flat_map(|section| &section.rows)
            .find(|row| row.name == "native-fixture")
            .unwrap();
        assert_eq!(row.status, TaskReportStatus::Blocked, "{mode}: {result:?}");
        let invocations = fs::read_to_string(temp.path().join("install-count")).unwrap();
        assert_eq!(invocations.lines().count(), 2, "{mode}: {invocations}");
        assert!(
            !invocations.contains("--allow-scripts="),
            "{mode}: {invocations}"
        );
    }
}

fn test_context(privilege_session: Arc<PrivilegeSession>) -> SyncContext {
    SyncContext {
        flags: Sections {
            exclude: BTreeSet::new(),
            only: None,
        },
        host_os: HostOs::Linux,
        updater_config: UpdaterConfig {
            run_all_detected: false,
            include: BTreeSet::new(),
            exclude: BTreeSet::new(),
            manual_service_restarts: BTreeSet::new(),
            privilege_mode: crate::updaters::PrivilegeMode::PromptTty,
            custom_tasks: BTreeMap::new(),
            bootstrap: BootstrapConfig {
                enabled: false,
                windows_foundations: Vec::new(),
            },
        },
        completions_mode: "off".to_string(),
        completion_providers: "npm".to_string(),
        completion_discover: "0".to_string(),
        completion_strict: "warn".to_string(),
        completion_report: "compact".to_string(),
        filter_progress_noise: false,
        emit_plain: false,
        event_tx: None,
        run_log: None,
        rc_root: PathBuf::new(),
        completion_managed_root: PathBuf::from("/tmp/update-all-test-completions"),
        completion_config_path: None,
        completion_catalog_path: PathBuf::new(),
        completion_registry_path: PathBuf::new(),
        task_policies: TaskPolicies {
            npm_install: TaskPolicy::new(10, 0, 0),
            pipx_upgrade: TaskPolicy::new(10, 0, 0),
            system_update: TaskPolicy::new(10, 0, 0),
            aur_update: TaskPolicy::new(10, 0, 0),
            tool_update: TaskPolicy::new(10, 0, 0),
            extra: BTreeMap::new(),
        },
        interactive_runtime: InteractiveRuntimeConfig {
            mode: InteractiveExecutionMode::AutoFallback,
            stall_seconds: 20,
            max_line_bytes: 262_144,
            max_capture_bytes: 16_777_216,
            retry_once: true,
        },
        note_verbosity: crate::config::NoteVerbosity::Failures,
        debug_report: false,
        privilege_session,
        runtime_control: None,
        prompt_runtime: Arc::new(PromptRuntime::default()),
    }
}

#[test]
fn task_completion_sync_publishes_to_the_resolved_managed_root() {
    let temp = TempDir::new().unwrap();
    let managed_root = temp.path().join("resolved-managed-root");
    let catalog_path = managed_root.join("cache/managed-tools.json");
    let config_path = temp.path().join("config.toml");
    fs::write(&config_path, "").unwrap();

    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.completion_providers = String::new();
    ctx.rc_root = temp.path().join("legacy-rc-root");
    ctx.completion_managed_root = managed_root.clone();
    ctx.completion_catalog_path = catalog_path.clone();
    ctx.completion_config_path = Some(config_path);

    let result = ctx.completion_sync_for_task(TASK_COMPLETIONS).unwrap();

    assert!(result
        .events
        .iter()
        .any(|event| event.starts_with("__UA_COMP_PUBLIC|published|")));
    assert!(managed_root.join("current").is_file());
    assert!(managed_root.join("snapshots").is_dir());
    assert!(
        !catalog_path.exists(),
        "the implicit empty catalog must remain virtual and read-only"
    );
    let sections = completion_report_sections(&result);
    assert_eq!(sections.len(), 1);
    assert_eq!(sections[0].rows.len(), 1);
    assert_eq!(sections[0].rows[0].name, "managed-snapshot");
    assert_eq!(sections[0].rows[0].status, TaskReportStatus::Updated);
    assert_eq!(sections[0].rows[0].after.as_deref(), Some("published"));
    assert!(
        !ctx.rc_root.exists(),
        "public task-backed sync must not create or write the legacy rc root"
    );
}

#[test]
fn sudo_preflight_runs_once_per_session() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let count_file = temp.path().join("sudo-preflight-count");

    write_executable(
        &bin_dir.join("sudo"),
        r#"#!/bin/sh
set -eu
count_file="${SUDO_STUB_COUNT_FILE:?missing count file}"
if [ "${1:-}" = "-v" ]; then
  count=0
  if [ -f "$count_file" ]; then
    count="$(cat "$count_file")"
  fi
  count=$((count + 1))
  printf '%s\n' "$count" > "$count_file"
  exit 0
fi
if [ "${1:-}" = "-n" ]; then
  shift
  if [ "${1:-}" = "-v" ]; then
    exit 0
  fi
  if [ "${1:-}" = "--" ]; then
    shift
  fi
  exec "$@"
fi
echo "unsupported sudo args: $*" >&2
exit 2
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let _count_guard = EnvVarGuard::set(
        "SUDO_STUB_COUNT_FILE",
        count_file.as_os_str().to_os_string(),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let first = TaskSpec {
        id: "elevated-a".to_string(),
        label: "Elevated A".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: "true".to_string(),
            args: Vec::new(),
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: true,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let second = TaskSpec {
        id: "elevated-b".to_string(),
        label: "Elevated B".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: "true".to_string(),
            args: Vec::new(),
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: true,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };

    ensure_sudo_preflight_once(&ctx, &first).unwrap();
    ensure_sudo_preflight_once(&ctx, &second).unwrap();

    let count = fs::read_to_string(&count_file).unwrap();
    assert_eq!(count.trim(), "1");
}

#[test]
fn command_policy_retries_transient_network_failure_when_explicitly_configured() {
    // The fixture's cat lookup inherits PATH, which other tests temporarily replace.
    let _lock = env_guard();
    let temp = TempDir::new().unwrap();
    let script = temp.path().join("flaky-network");
    let counter = temp.path().join("counter");
    write_executable(
        &script,
        r#"#!/bin/sh
count_file="$1"
count=0
if [ -f "$count_file" ]; then
  count="$(cat "$count_file")"
fi
count=$((count + 1))
printf '%s\n' "$count" > "$count_file"
if [ "$count" -eq 1 ]; then
  printf '%s\n' 'npm error code ETIMEDOUT' >&2
  exit 1
fi
printf '%s\n' 'ok'
"#,
    );
    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let out = ctx
        .run_command_with_policy(
            "demo",
            script.to_str().unwrap(),
            vec![counter.to_string_lossy().to_string()],
            &TaskPolicy::new(10, 1, 0),
            false,
        )
        .unwrap();

    assert!(out.contains("ok"));
    assert_eq!(read_counter(&counter).trim(), "2");
}

#[test]
fn command_policy_does_not_retry_transient_network_failure_without_policy_retry() {
    let temp = TempDir::new().unwrap();
    let script = temp.path().join("network-failure");
    let attempts = temp.path().join("attempts");
    write_executable(
        &script,
        r#"#!/bin/sh
printf 'attempt\n' >> "$1"
printf 'npm error code ETIMEDOUT\n' >&2
exit 1
"#,
    );
    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let error = ctx
        .run_command_with_policy(
            "demo",
            script.to_str().unwrap(),
            vec![attempts.to_string_lossy().to_string()],
            &TaskPolicy::new(10, 0, 0),
            false,
        )
        .expect_err("network failure must remain failed with no configured retries");

    assert!(process_exit_output(&error).is_some_and(|output| output.contains("ETIMEDOUT")));
    assert_eq!(fs::read_to_string(&attempts).unwrap().lines().count(), 1);
}

#[test]
fn command_policy_timeout_never_retries_even_with_transient_partial_output() {
    for diagnostic in ["resource busy", "npm error code ETIMEDOUT"] {
        let temp = TempDir::new().unwrap();
        let script = temp.path().join("timeout-after-effect");
        let attempts = temp.path().join("attempts");
        write_executable(
            &script,
            r#"#!/bin/sh
printf 'attempt\n' >> "$1"
printf 'installed fixture-tool 2.0.0\n'
printf '%s\n' "$2" >&2
exec /bin/sleep 20
"#,
        );
        let ctx = test_context(Arc::new(PrivilegeSession::default()));
        let error = ctx
            .run_command_with_policy(
                "demo",
                script.to_str().unwrap(),
                vec![
                    attempts.to_string_lossy().to_string(),
                    diagnostic.to_string(),
                ],
                &TaskPolicy::new(1, 2, 0),
                false,
            )
            .expect_err("an execution deadline must remain a timeout");

        assert!(crate::util::process::process_timed_out(&error), "{error:#}");
        let output = process_exit_output(&error).expect("partial timeout output");
        assert!(output.contains("installed fixture-tool 2.0.0"));
        assert!(output.contains(diagnostic));
        assert_eq!(
            fs::read_to_string(&attempts).unwrap().lines().count(),
            1,
            "timeout replayed effects after diagnostic {diagnostic}: {error:#}"
        );
    }
}

#[test]
fn command_task_failure_preserves_causal_evidence_and_before_inventory() {
    for failure in ["timeout", "exit"] {
        let temp = TempDir::new().unwrap();
        let script = temp.path().join("inventory-fixture");
        let invocations = temp.path().join("invocations");
        write_executable(
            &script,
            r#"#!/bin/sh
printf '%s\n' "$1" >> "$2"
if [ "$1" = list ]; then
  printf 'fixture-tool 1.2.3\n'
  exit 0
fi
printf 'installed fixture-tool 2.0.0\n'
printf 'fixture compiler cannot load native target\n' >&2
if [ "$1" = timeout ]; then
  exec /bin/sleep 20
fi
exit 7
"#,
        );
        let run_log = Arc::new(RunLogSink::new(temp.path(), false).unwrap());
        let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
        ctx.run_log = Some(run_log.clone());
        ctx.task_policies.tool_update = TaskPolicy::new(1, 0, 0);
        let command = CommandTask {
            program: script.to_string_lossy().to_string(),
            args: vec![
                failure.to_string(),
                invocations.to_string_lossy().to_string(),
            ],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: vec![CommandReportCommand {
                program: script.to_string_lossy().to_string(),
                args: vec![
                    "list".to_string(),
                    invocations.to_string_lossy().to_string(),
                ],
                when: CommandReportWhen::BeforeAfter,
                allow_exit_codes: vec![0],
                state_pattern: Some(CommandStateReportPattern {
                    regex: Regex::new(r"^(?P<name>\S+) (?P<version>\S+)$").unwrap(),
                    section_key: "fixture_inventory".to_string(),
                    section_title: "Fixture Inventory".to_string(),
                    name: None,
                    version: None,
                    include_unchanged: true,
                }),
            }],
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "tool_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        };
        let spec = TaskSpec {
            id: "failure-inventory-fixture".to_string(),
            label: "Failure inventory fixture".to_string(),
            depends_on: Vec::new(),
            kind: TaskKind::Command(command.clone()),
            category: "maintenance".to_string(),
            resource_locks: BTreeSet::new(),
        };

        let result = run_command_task(&ctx, &spec, &command).expect("failed task result");

        assert_eq!(result.status, TaskStatus::Failed, "{failure}: {result:?}");
        let row = result
            .report_sections
            .iter()
            .find(|section| section.key == "fixture_inventory")
            .expect("before inventory must survive command failure")
            .rows
            .iter()
            .find(|row| row.name == "fixture-tool")
            .expect("observed installed package");
        assert_eq!(row.status, TaskReportStatus::Unconfirmed);
        assert_eq!(row.before.as_deref(), Some("1.2.3"));
        assert!(row.after.is_none());
        assert_eq!(
            row.note.as_deref(),
            Some("after-state not observed; update not confirmed")
        );
        assert!(!result
            .primary_detail()
            .contains("installed fixture-tool 2.0.0"));
        if failure == "timeout" {
            assert!(result.primary_detail().contains("timeout running"));
            assert!(!result
                .primary_detail()
                .to_ascii_lowercase()
                .contains("network"));
        } else {
            assert!(result
                .primary_detail()
                .contains("fixture compiler cannot load native target"));
        }
        assert_eq!(
            fs::read_to_string(&invocations).unwrap(),
            format!("list\n{failure}\n"),
            "failed mutation must not run an after-state probe or replay"
        );
        let raw = fs::read_to_string(
            run_log
                .run_dir()
                .join("task-failure-inventory-fixture.raw.log"),
        )
        .unwrap();
        assert!(raw.contains("installed fixture-tool 2.0.0"));
        assert!(raw.contains("fixture compiler cannot load native target"));
    }
}

#[test]
fn command_policy_does_not_retry_deterministic_failure_without_policy_retry() {
    // Keep the counter fixture's inherited PATH stable even if an unexpected retry runs.
    let _lock = env_guard();
    let temp = TempDir::new().unwrap();
    let script = temp.path().join("source-validation-fails");
    let counter = temp.path().join("counter");
    write_executable(
        &script,
        r#"#!/bin/sh
count_file="$1"
count=0
if [ -f "$count_file" ]; then
  count="$(cat "$count_file")"
fi
count=$((count + 1))
printf '%s\n' "$count" > "$count_file"
printf '%s\n' '==> ERROR: One or more files did not pass the validity check!' >&2
exit 1
"#,
    );
    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let result = ctx.run_command_with_policy(
        "demo",
        script.to_str().unwrap(),
        vec![counter.to_string_lossy().to_string()],
        &TaskPolicy::new(10, 0, 0),
        false,
    );

    assert!(result.is_err());
    assert_eq!(read_counter(&counter).trim(), "1");
}

#[test]
fn npm_refreshes_package_when_current_version_is_missing() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    let npm_root = temp.path().join("npm-root");
    let install_marker = temp.path().join("installed");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&npm_root).unwrap();
    let refreshed = npm_root.join("missing-current");
    fs::create_dir_all(&refreshed).unwrap();

    write_executable(
        &bin_dir.join("npm"),
        r#"#!/bin/sh
set -eu

if [ "$1" = "root" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_ROOT:?missing root}"
  exit 0
fi

if [ "$1" = "prefix" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_PREFIX:?missing prefix}"
  exit 0
fi

if [ "$1" = "list" ] && [ "${2:-}" = "-g" ]; then
  if [ -f "${NPM_STUB_INSTALLED:?missing marker}" ]; then
    printf '%s\n' '{"dependencies":{"missing-current":{"version":"1.2.3"}}}'
  else
    printf '%s\n' '{"dependencies":{"missing-current":{"overridden":false}}}'
  fi
  exit 0
fi

if [ "$1" = "outdated" ] && [ "${2:-}" = "-g" ]; then
  if [ -f "${NPM_STUB_INSTALLED:?missing marker}" ]; then
    printf '%s\n' '{}'
  else
    printf '{"missing-current":{"wanted":"1.2.3","latest":"1.2.3","dependent":"global","location":"%s"}}\n' "${NPM_STUB_PACKAGE:?missing package location}"
  fi
  exit 1
fi

if [ "$1" = "view" ]; then
  printf '%s\n' '{}'
  exit 0
fi

if [ "$1" = "install" ]; then
  shift
  found=0
  for arg in "$@"; do
    if [ "$arg" = "missing-current@1.2.3" ]; then
      found=1
    fi
  done
  if [ "$found" -ne 1 ]; then
    printf '%s\n' "missing expected install target: $*" >&2
    exit 2
  fi
  touch "${NPM_STUB_INSTALLED:?missing marker}"
  printf '%s\n' '{"name":"missing-current","version":"1.2.3"}' >"$NPM_STUB_ROOT/missing-current/package.json"
  printf '%s\n' 'installed missing-current'
  exit 0
fi

printf '%s\n' "unexpected npm args: $*" >&2
exit 2
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let _root_guard = EnvVarGuard::set("NPM_STUB_ROOT", npm_root.as_os_str().to_os_string());
    let _prefix_guard = EnvVarGuard::set("NPM_STUB_PREFIX", temp.path().as_os_str().to_os_string());
    let _package_guard = EnvVarGuard::set(
        "NPM_STUB_PACKAGE",
        npm_root.join("missing-current").as_os_str().to_os_string(),
    );
    let _marker_guard = EnvVarGuard::set(
        "NPM_STUB_INSTALLED",
        install_marker.as_os_str().to_os_string(),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let result = npm::task_npm_sync(&ctx).unwrap();

    assert_eq!(result.status, TaskStatus::Completed, "{result:#?}");
    assert!(install_marker.is_file());
    let rows = &result.report_sections[0].rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "missing-current");
    assert_eq!(rows[0].status, TaskReportStatus::Updated);
    assert_eq!(rows[0].before.as_deref(), Some("missing metadata"));
    assert_eq!(rows[0].after.as_deref(), Some("1.2.3"));
    assert_eq!(
        rows[0].note.as_deref(),
        Some("current version unavailable; reinstalled selected target")
    );
}

#[test]
fn npm_uses_global_list_version_for_scoped_package_when_current_version_is_missing() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    let npm_root = temp.path().join("npm-root");
    let install_marker = temp.path().join("installed");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&npm_root).unwrap();

    write_executable(
        &bin_dir.join("npm"),
        r#"#!/bin/sh
set -eu

if [ "$1" = "root" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_ROOT:?missing root}"
  exit 0
fi

if [ "$1" = "prefix" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_PREFIX:?missing prefix}"
  exit 0
fi

if [ "$1" = "list" ] && [ "${2:-}" = "-g" ]; then
  cat <<'JSON'
{"dependencies":{"@qwen-code/qwen-code":{"version":"0.15.11","overridden":false}}}
JSON
  exit 0
fi

if [ "$1" = "outdated" ] && [ "${2:-}" = "-g" ]; then
  cat <<'JSON'
{"@qwen-code/qwen-code":{"wanted":"0.15.11","latest":"0.15.11","dependent":"global"}}
JSON
  exit 1
fi

if [ "$1" = "view" ]; then
  printf '%s\n' '"0.15.11"'
  exit 0
fi

if [ "$1" = "install" ]; then
  touch "${NPM_STUB_INSTALLED:?missing marker}"
  printf '%s\n' 'unexpected install'
  exit 0
fi

printf '%s\n' "unexpected npm args: $*" >&2
exit 2
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let _root_guard = EnvVarGuard::set("NPM_STUB_ROOT", npm_root.as_os_str().to_os_string());
    let _prefix_guard = EnvVarGuard::set("NPM_STUB_PREFIX", temp.path().as_os_str().to_os_string());
    let _marker_guard = EnvVarGuard::set(
        "NPM_STUB_INSTALLED",
        install_marker.as_os_str().to_os_string(),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let result = npm::task_npm_sync(&ctx).unwrap();

    assert_eq!(result.status, TaskStatus::Completed, "{result:#?}");
    assert!(!install_marker.exists());
    let rows = &result.report_sections[0].rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "@qwen-code/qwen-code");
    assert_eq!(rows[0].status, TaskReportStatus::Unchanged);
    assert_eq!(rows[0].before.as_deref(), Some("0.15.11"));
    assert_eq!(rows[0].after.as_deref(), Some("0.15.11"));
    assert_eq!(rows[0].note.as_deref(), Some("target version is not newer"));
}

#[test]
fn npm_uses_package_location_version_when_current_version_is_missing() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    let npm_root = temp.path().join("npm-root");
    let package_dir = npm_root.join("node_modules").join("location-version");
    let install_marker = temp.path().join("installed");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&package_dir).unwrap();
    fs::write(package_dir.join("package.json"), r#"{"version":"1.2.3"}"#).unwrap();

    write_executable(
        &bin_dir.join("npm"),
        r#"#!/bin/sh
set -eu

if [ "$1" = "root" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_ROOT:?missing root}"
  exit 0
fi

if [ "$1" = "prefix" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_PREFIX:?missing prefix}"
  exit 0
fi

if [ "$1" = "list" ] && [ "${2:-}" = "-g" ]; then
  cat <<'JSON'
{"dependencies":{"location-version":{"overridden":false}}}
JSON
  exit 0
fi

if [ "$1" = "outdated" ] && [ "${2:-}" = "-g" ]; then
  printf '{"location-version":{"wanted":"1.2.3","latest":"1.2.3","dependent":"global","location":"%s"}}\n' "${NPM_STUB_PACKAGE_DIR:?missing package dir}"
  exit 1
fi

if [ "$1" = "view" ]; then
  printf '%s\n' '"1.2.3"'
  exit 0
fi

if [ "$1" = "install" ]; then
  touch "${NPM_STUB_INSTALLED:?missing marker}"
  printf '%s\n' 'unexpected install'
  exit 0
fi

printf '%s\n' "unexpected npm args: $*" >&2
exit 2
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let _root_guard = EnvVarGuard::set("NPM_STUB_ROOT", npm_root.as_os_str().to_os_string());
    let _prefix_guard = EnvVarGuard::set("NPM_STUB_PREFIX", temp.path().as_os_str().to_os_string());
    let _package_guard = EnvVarGuard::set(
        "NPM_STUB_PACKAGE_DIR",
        package_dir.as_os_str().to_os_string(),
    );
    let _marker_guard = EnvVarGuard::set(
        "NPM_STUB_INSTALLED",
        install_marker.as_os_str().to_os_string(),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let result = npm::task_npm_sync(&ctx).unwrap();

    assert_eq!(result.status, TaskStatus::Completed);
    assert!(!install_marker.exists());
    let rows = &result.report_sections[0].rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "location-version");
    assert_eq!(rows[0].status, TaskReportStatus::Unchanged);
    assert_eq!(rows[0].before.as_deref(), Some("1.2.3"));
    assert_eq!(rows[0].after.as_deref(), Some("1.2.3"));
    assert_eq!(rows[0].note.as_deref(), Some("target version is not newer"));
}

#[test]
fn npm_no_updates_reports_installed_global_versions() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    let npm_root = temp.path().join("npm-root");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&npm_root).unwrap();

    write_executable(
        &bin_dir.join("npm"),
        r#"#!/bin/sh
set -eu

if [ "$1" = "root" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_ROOT:?missing root}"
  exit 0
fi

if [ "$1" = "prefix" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_PREFIX:?missing prefix}"
  exit 0
fi

if [ "$1" = "outdated" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' '{}'
  exit 0
fi

if [ "$1" = "list" ] && [ "${2:-}" = "-g" ]; then
  cat <<'JSON'
{"dependencies":{"codex":{"version":"0.133.0"},"@qwen-code/qwen-code":{"version":"0.15.11"}}}
JSON
  exit 0
fi

if [ "$1" = "install" ]; then
  printf '%s\n' "install should not run when nothing is outdated" >&2
  exit 2
fi

printf '%s\n' "unexpected npm args: $*" >&2
exit 2
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let _root_guard = EnvVarGuard::set("NPM_STUB_ROOT", npm_root.as_os_str().to_os_string());
    let _prefix_guard = EnvVarGuard::set("NPM_STUB_PREFIX", temp.path().as_os_str().to_os_string());

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let result = npm::task_npm_sync(&ctx).unwrap();

    assert_eq!(result.status, TaskStatus::Completed);
    let rows = &result.report_sections[0].rows;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].name, "@qwen-code/qwen-code");
    assert_eq!(rows[0].status, TaskReportStatus::Unchanged);
    assert_eq!(rows[0].before.as_deref(), Some("0.15.11"));
    assert_eq!(rows[0].after.as_deref(), Some("0.15.11"));
    assert_eq!(rows[0].note.as_deref(), Some("installed"));
    assert_eq!(rows[1].name, "codex");
    assert_eq!(rows[1].before.as_deref(), Some("0.133.0"));
    assert_eq!(rows[1].after.as_deref(), Some("0.133.0"));
    assert_eq!(rows[1].note.as_deref(), Some("installed"));
}

#[test]
fn npm_report_does_not_infer_codex_from_path_when_not_npm_owned() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    let npm_root = temp.path().join("npm-root");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&npm_root).unwrap();

    write_executable(
        &bin_dir.join("codex"),
        r#"#!/bin/sh
printf '%s\n' "codex 0.137.0"
"#,
    );
    write_executable(
        &bin_dir.join("npm"),
        r#"#!/bin/sh
set -eu

if [ "$1" = "root" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_ROOT:?missing root}"
  exit 0
fi

if [ "$1" = "prefix" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_PREFIX:?missing prefix}"
  exit 0
fi

if [ "$1" = "outdated" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' '{}'
  exit 0
fi

if [ "$1" = "list" ] && [ "${2:-}" = "-g" ]; then
  cat <<'JSON'
{"dependencies":{"@qwen-code/qwen-code":{"version":"0.15.11"}}}
JSON
  exit 0
fi

printf '%s\n' "unexpected npm args: $*" >&2
exit 2
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let _root_guard = EnvVarGuard::set("NPM_STUB_ROOT", npm_root.as_os_str().to_os_string());
    let _prefix_guard = EnvVarGuard::set("NPM_STUB_PREFIX", temp.path().as_os_str().to_os_string());

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let result = npm::task_npm_sync(&ctx).unwrap();

    assert_eq!(result.status, TaskStatus::Completed);
    let rows = &result.report_sections[0].rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "@qwen-code/qwen-code");
    assert!(rows.iter().all(|row| row.name != "codex"), "{rows:#?}");
}

#[test]
fn npm_blocks_non_writable_global_prefix_before_any_mutation() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    let npm_prefix = temp.path().join("locked-prefix");
    let npm_root = npm_prefix.join("lib/node_modules");
    let system_package = npm_root.join("system-owned-tool");
    let install_marker = temp.path().join("install-attempted");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&npm_root).unwrap();
    fs::create_dir_all(&system_package).unwrap();
    fs::write(
        system_package.join("package.json"),
        r#"{"name":"system-owned-tool","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::set_permissions(&npm_prefix, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&npm_root, fs::Permissions::from_mode(0o555)).unwrap();

    write_executable(
        &bin_dir.join("npm"),
        r#"#!/bin/sh
set -eu

if [ "$1" = "prefix" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_PREFIX:?missing prefix}"
  exit 0
fi

if [ "$1" = "root" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_ROOT:?missing root}"
  exit 0
fi

if [ "$1" = "list" ] && [ "${2:-}" = "-g" ]; then
  cat <<'JSON'
{"dependencies":{"system-owned-tool":{"version":"1.0.0"},"unowned-root-residue":{"version":"1.0.0"}}}
JSON
  exit 0
fi

if [ "$1" = "outdated" ] && [ "${2:-}" = "-g" ]; then
  printf '{"system-owned-tool":{"current":"1.0.0","wanted":"2.0.0","latest":"2.0.0","location":"%s"},"unowned-root-residue":{"current":"1.0.0","wanted":"2.0.0","latest":"2.0.0","location":"%s"}}\n' "${NPM_STUB_SYSTEM_PACKAGE:?missing system package path}" "${NPM_STUB_PACKAGE:?missing package path}"
  exit 1
fi

if [ "$1" = "view" ]; then
  printf '%s\n' '{}'
  exit 0
fi

if [ "$1" = "install" ] || [ "$1" = "update" ]; then
  touch "${NPM_STUB_INSTALL_MARKER:?missing install marker}"
  printf '%s\n' 'mutation must have been blocked' >&2
  exit 1
fi

printf '%s\n' "unexpected npm args: $*" >&2
exit 2
"#,
    );
    write_executable(
        &bin_dir.join("pacman"),
        r#"#!/bin/sh
set -eu
if [ "${1:-}" = "-Qqo" ] && [ "${2:-}" = "${NPM_STUB_SYSTEM_MANIFEST:?missing system manifest}" ]; then
  printf '%s\n' 'node-system-tool'
  exit 0
fi
exit 1
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let _prefix_guard = EnvVarGuard::set("NPM_STUB_PREFIX", npm_prefix.as_os_str().to_os_string());
    let _root_guard = EnvVarGuard::set("NPM_STUB_ROOT", npm_root.as_os_str().to_os_string());
    let _package_guard = EnvVarGuard::set(
        "NPM_STUB_PACKAGE",
        npm_root
            .join("unowned-root-residue")
            .as_os_str()
            .to_os_string(),
    );
    let _system_package_guard = EnvVarGuard::set(
        "NPM_STUB_SYSTEM_PACKAGE",
        system_package.as_os_str().to_os_string(),
    );
    let _system_manifest_guard = EnvVarGuard::set(
        "NPM_STUB_SYSTEM_MANIFEST",
        system_package
            .join("package.json")
            .as_os_str()
            .to_os_string(),
    );
    let _marker_guard = EnvVarGuard::set(
        "NPM_STUB_INSTALL_MARKER",
        install_marker.as_os_str().to_os_string(),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let result = npm::task_npm_sync(&ctx).unwrap();

    assert_eq!(result.status, TaskStatus::Completed, "{result:#?}");
    assert!(
        !install_marker.exists(),
        "npm mutation must not be attempted"
    );
    assert_eq!(result.advisories.len(), 1, "{result:#?}");
    assert_eq!(result.advisories[0].code, "npm-global-authority-blocked");
    assert!(result.advisories[0].blocks_dependents);
    let rows = result
        .report_sections
        .iter()
        .find(|section| section.key == "npm_authority")
        .expect("npm authority report")
        .rows
        .as_slice();
    assert_eq!(rows.len(), 3, "{rows:#?}");
    assert_eq!(rows[0].name, "global npm tree");
    assert_eq!(rows[0].status, TaskReportStatus::Blocked);
    assert_eq!(rows[1].name, "system-owned-tool");
    assert_eq!(rows[1].status, TaskReportStatus::Skipped);
    assert!(
        rows[1]
            .note
            .as_deref()
            .is_some_and(|note| note.contains("pacman package node-system-tool")),
        "{rows:#?}"
    );
    assert_eq!(rows[2].name, "unowned-root-residue");
    assert_eq!(rows[2].status, TaskReportStatus::Blocked);
    assert!(
        rows[2]
            .note
            .as_deref()
            .is_some_and(|note| note.contains("not mutated")),
        "{rows:#?}"
    );
}

#[test]
fn npm_failed_discovery_retains_partial_output_without_authorizing_updates() {
    let _lock = env_guard();
    let temp = TempDir::new().unwrap();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let attempts = temp.path().join("attempts");
    write_executable(
        &bin.join("npm"),
        r#"#!/bin/sh
set -eu
printf '%s\n' "$1" >> "$NPM_DISCOVERY_FIXTURE_ATTEMPTS"
case "$1" in
  list) printf '%s\n' '{"dependencies":{}}' ;;
  outdated)
    printf 'partial discovery observation\n'
    printf 'registry discovery failed before package selection\n' >&2
    exit 2 ;;
  *) exit 9 ;;
esac
"#,
    );
    let old_path = env::var_os("PATH").unwrap_or_default();
    let _path = EnvVarGuard::set(
        "PATH",
        format!("{}:{}", bin.display(), old_path.to_string_lossy()),
    );
    let _attempts = EnvVarGuard::set(
        "NPM_DISCOVERY_FIXTURE_ATTEMPTS",
        attempts.as_os_str().to_os_string(),
    );
    let run_log = Arc::new(RunLogSink::new(temp.path(), false).unwrap());
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.run_log = Some(run_log.clone());
    let result = npm::task_npm_sync(&ctx).unwrap();
    assert_eq!(result.status, TaskStatus::Failed);
    assert!(result
        .primary_detail()
        .contains("registry discovery failed before package selection"));
    assert!(!result
        .primary_detail()
        .contains("partial discovery observation"));
    assert_eq!(fs::read_to_string(attempts).unwrap(), "list\noutdated\n");
    let raw = fs::read_to_string(run_log.run_dir().join("task-builtin%2Fnpm.raw.log")).unwrap();
    assert!(raw.contains("partial discovery observation"));
    assert!(raw.contains("registry discovery failed before package selection"));
    assert!(raw.contains("no update plan accepted"));
}

#[test]
fn npm_invalid_outdated_payload_never_runs_unscoped_update_fallback() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    let mutation_marker = temp.path().join("mutation-attempted");
    fs::create_dir_all(&bin_dir).unwrap();
    write_executable(
        &bin_dir.join("npm"),
        r#"#!/bin/sh
set -eu
if [ "$1" = "list" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' '{"dependencies":{"demo":{"version":"1.0.0"}}}'
  exit 0
fi
if [ "$1" = "outdated" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' 'npm warning followed by invalid {json'
  exit 1
fi
if [ "$1" = "install" ] || [ "$1" = "update" ]; then
  touch "${NPM_STUB_MUTATION_MARKER:?missing marker}"
  exit 1
fi
printf '%s\n' "unexpected npm args: $*" >&2
exit 2
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let _marker_guard = EnvVarGuard::set(
        "NPM_STUB_MUTATION_MARKER",
        mutation_marker.as_os_str().to_os_string(),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let result = npm::task_npm_sync(&ctx).unwrap();

    assert_eq!(result.status, TaskStatus::Failed, "{result:#?}");
    assert!(!mutation_marker.exists());
    assert!(
        result
            .details
            .iter()
            .any(|detail| detail.contains("refusing the unscoped npm update -g fallback")),
        "{result:#?}"
    );
}

#[test]
fn npm_permission_failure_suppresses_individual_retry_storm() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    let npm_root = temp.path().join("lib/node_modules");
    let install_counter = temp.path().join("install-count");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&npm_root).unwrap();
    write_executable(
        &bin_dir.join("npm"),
        r#"#!/bin/sh
set -eu
if [ "$1" = "prefix" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_PREFIX:?missing prefix}"
  exit 0
fi
if [ "$1" = "root" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' "${NPM_STUB_ROOT:?missing root}"
  exit 0
fi
if [ "$1" = "list" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' '{"dependencies":{"first":{"version":"1.0.0"},"second":{"version":"1.0.0"}}}'
  exit 0
fi
if [ "$1" = "outdated" ] && [ "${2:-}" = "-g" ]; then
  printf '%s\n' '{"first":{"current":"1.0.0","wanted":"2.0.0","latest":"2.0.0"},"second":{"current":"1.0.0","wanted":"2.0.0","latest":"2.0.0"}}'
  exit 1
fi
if [ "$1" = "view" ]; then
  printf '%s\n' '{}'
  exit 0
fi
if [ "$1" = "install" ]; then
  count=0
  if [ -f "${NPM_STUB_INSTALL_COUNTER:?missing counter}" ]; then
    count="$(cat "$NPM_STUB_INSTALL_COUNTER")"
  fi
  count=$((count + 1))
  printf '%s\n' "$count" > "$NPM_STUB_INSTALL_COUNTER"
  printf '%s\n' 'npm error code EACCES: permission denied' >&2
  exit 1
fi
printf '%s\n' "unexpected npm args: $*" >&2
exit 2
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let _prefix_guard = EnvVarGuard::set("NPM_STUB_PREFIX", temp.path().as_os_str().to_os_string());
    let _root_guard = EnvVarGuard::set("NPM_STUB_ROOT", npm_root.as_os_str().to_os_string());
    let _counter_guard = EnvVarGuard::set(
        "NPM_STUB_INSTALL_COUNTER",
        install_counter.as_os_str().to_os_string(),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let result = npm::task_npm_sync(&ctx).unwrap();

    assert_eq!(result.status, TaskStatus::Completed, "{result:#?}");
    assert_eq!(fs::read_to_string(&install_counter).unwrap().trim(), "1");
    assert_eq!(result.advisories.len(), 1, "{result:#?}");
    assert_eq!(result.advisories[0].code, "npm-global-authority-blocked");
    let rows = &result
        .report_sections
        .iter()
        .find(|section| section.key == "npm_authority")
        .expect("npm authority report")
        .rows;
    assert_eq!(rows.len(), 2, "{rows:#?}");
    assert!(
        rows.iter()
            .all(|row| row.status == TaskReportStatus::Blocked),
        "{rows:#?}"
    );
}

#[test]
fn external_manager_preflight_skip_reports_current_version() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    write_executable(
        &bin_dir.join("uv"),
        r#"#!/bin/sh
set -eu
if [ "${1:-}" = "--version" ]; then
  printf '%s\n' "uv 0.11.11 (stub linux)"
  exit 0
fi
exit 1
"#,
    );
    write_executable(
        &bin_dir.join("pacman"),
        r#"#!/bin/sh
set -eu
if [ "${1:-}" = "-Qqo" ]; then
  printf '%s\n' "uv"
  exit 0
fi
exit 1
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let spec = TaskSpec {
        id: "uv".to_string(),
        label: "UV".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Managed(ManagedTaskExecutor::Completions),
        category: "language".to_string(),
        resource_locks: BTreeSet::new(),
    };

    let result =
        preflight_external_manager_skip(HostOs::Linux, &spec, "uv").expect("preflight skip");

    assert_eq!(result.status, TaskStatus::Skipped);
    assert!(
        result.details[0].contains("uv is owned by pacman package uv"),
        "{:?}",
        result.details
    );
    assert_eq!(result.report_sections.len(), 1);
    assert_eq!(result.report_sections[0].key, "version_lines");
    let row = &result.report_sections[0].rows[0];
    assert_eq!(row.name, "uv");
    assert_eq!(row.status, TaskReportStatus::Skipped);
    assert_eq!(row.before.as_deref(), Some("0.11.11"));
    assert_eq!(row.after.as_deref(), Some("0.11.11"));
    assert_eq!(
        row.note.as_deref(),
        Some("managed by external package manager")
    );
}

#[test]
fn sudo_preflight_failure_is_cached_per_session() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let count_file = temp.path().join("sudo-preflight-count");

    write_executable(
        &bin_dir.join("sudo"),
        r#"#!/bin/sh
set -eu
count_file="${SUDO_STUB_COUNT_FILE:?missing count file}"
if [ "${1:-}" = "-v" ]; then
  count=0
  if [ -f "$count_file" ]; then
    count="$(cat "$count_file")"
  fi
  count=$((count + 1))
  printf '%s\n' "$count" > "$count_file"
  echo "sudo: a password is required" >&2
  exit 1
fi
echo "unsupported sudo args: $*" >&2
exit 2
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let _count_guard = EnvVarGuard::set(
        "SUDO_STUB_COUNT_FILE",
        count_file.as_os_str().to_os_string(),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "elevated-a".to_string(),
        label: "Elevated A".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: "true".to_string(),
            args: Vec::new(),
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: true,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };

    let first = ensure_sudo_preflight_once(&ctx, &spec)
        .expect_err("expected failing preflight")
        .to_string();
    let second = ensure_sudo_preflight_once(&ctx, &spec)
        .expect_err("expected cached failing preflight")
        .to_string();
    let count = fs::read_to_string(&count_file).unwrap();

    assert!(first.contains("sudo preflight failed"), "{first}");
    assert_eq!(second, first);
    assert_eq!(count.trim(), "1");
}

#[test]
fn successful_sudo_preflight_clears_cached_runtime_error() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    write_executable(
        &bin_dir.join("sudo"),
        r#"#!/bin/sh
set -eu
if [ "${1:-}" = "-v" ]; then
  exit 0
fi
if [ "${1:-}" = "-n" ]; then
  shift
  if [ "${1:-}" = "-v" ]; then
    exit 0
  fi
  if [ "${1:-}" = "--" ]; then
    shift
  fi
  exec "$@"
fi
echo "unsupported sudo args: $*" >&2
exit 2
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);

    let privilege_session = Arc::new(PrivilegeSession::default());
    record_sudo_runtime_error(
        &privilege_session,
        "sudo keepalive error: password required",
    );
    let ctx = test_context(privilege_session.clone());
    let spec = TaskSpec {
        id: "elevated-a".to_string(),
        label: "Elevated A".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: "true".to_string(),
            args: Vec::new(),
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: true,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };

    ensure_sudo_preflight_once(&ctx, &spec).unwrap();

    assert_eq!(sudo_runtime_error(&privilege_session), None);
}

#[test]
fn sudo_session_task_respects_skip_mode() {
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.updater_config.privilege_mode = crate::updaters::PrivilegeMode::Skip;

    let spec = TaskSpec {
        id: "needs-sudo-session".to_string(),
        label: "Needs Sudo Session".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: "true".to_string(),
            args: Vec::new(),
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: true,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };

    let cmd = match &spec.kind {
        TaskKind::Command(cmd) => cmd.clone(),
        _ => panic!("expected command task"),
    };
    let result = run_command_task(&ctx, &spec, &cmd).expect("task result");
    assert_eq!(result.status, TaskStatus::Skipped);
    assert!(result
        .details
        .first()
        .map(|d| d.contains("requires elevation; skipped"))
        .unwrap_or(false));
}

fn cancellation_command_fixture(script: &str) -> (TaskSpec, CommandTask) {
    let command = CommandTask {
        program: "/bin/sh".to_string(),
        args: vec!["-c".to_string(), script.to_string()],
        mode: None,
        command_candidates: Vec::new(),
        pre_commands: Vec::new(),
        report_commands: Vec::new(),
        report_patterns: Vec::new(),
        report_scoped_deltas: Vec::new(),
        policy_key: "tool_update".to_string(),
        requires_elevation: false,
        needs_sudo_session: false,
        interactive: false,
        external_window: false,
        shell: false,
        windows_bridge: false,
        report_parser: None,
        plain_header: None,
        plain_start: None,
        success_details: Vec::new(),
        external_manager_skip: false,
        result_protocol: None,
    };
    let spec = TaskSpec {
        id: "cancel-fixture".to_string(),
        label: "Cancellation fixture".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(command.clone()),
        category: "maintenance".to_string(),
        resource_locks: BTreeSet::new(),
    };
    (spec, command)
}

#[test]
fn command_task_preserves_typed_cancellation_from_primary_and_pre_command() {
    let _lock = env_guard();
    for pre_command in [false, true] {
        let runtime = Arc::new(RuntimeControl::default());
        runtime.cancel_all.store(true, Ordering::SeqCst);
        let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
        ctx.runtime_control = Some(runtime);
        let (spec, mut command) = cancellation_command_fixture("/bin/sleep 5");
        if pre_command {
            command.pre_commands.push(CommandPreCommand {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "/bin/sleep 5".to_string()],
            });
        }
        let error = run_command_task(&ctx, &spec, &command).unwrap_err();
        assert!(
            error.downcast_ref::<crate::Cancelled>().is_some(),
            "typed cancellation lost (pre-command={pre_command}): {error:#}"
        );
    }
}

#[test]
fn command_task_does_not_infer_cancellation_from_failure_text() {
    let _lock = env_guard();
    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let (spec, command) = cancellation_command_fixture("printf 'cancelled\\n' >&2; exit 42");
    let result = run_command_task(&ctx, &spec, &command).unwrap();
    assert_eq!(result.status, TaskStatus::Failed);
    assert!(result
        .details
        .iter()
        .any(|detail| detail.contains("cancelled")));
}

#[test]
fn command_task_preserves_typed_cancellation_from_transient_retry() {
    let _lock = env_guard();
    let temp = TempDir::new().unwrap();
    let count = temp.path().join("attempts");
    let (mut spec, command) = cancellation_command_fixture(&format!(
        "if [ ! -f '{}' ]; then touch '{}'; printf 'EBUSY\\n' >&2; exit 1; fi; printf 'RETRY_READY\\n'; while :; do sleep 0.1; done",
        count.display(), count.display(),
    ));
    spec.id = "pacman".to_string();
    let runtime = Arc::new(RuntimeControl::default());
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.runtime_control = Some(runtime.clone());
    ctx.task_policies.tool_update.retry_backoff = Duration::from_millis(10);
    let (event_tx, event_rx) = mpsc::channel();
    ctx.event_tx = Some(DashboardSender::new(event_tx, None));
    let (result_tx, result_rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        result_tx
            .send(run_command_task(&ctx, &spec, &command))
            .unwrap();
    });
    loop {
        if let DashboardEvent::LogLine(record) =
            event_rx.recv_timeout(Duration::from_secs(5)).unwrap()
        {
            if record.line == "RETRY_READY" {
                // Let the execution owner observe cancellation and perform its cleanup.
                runtime.cancel_all.store(true, Ordering::SeqCst);
                break;
            }
        }
    }
    let error = result_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .unwrap_err();
    worker.join().unwrap();
    assert!(
        error.downcast_ref::<crate::Cancelled>().is_some(),
        "{error:#}"
    );
}

#[test]
fn normal_cancellation_notifies_owner_and_forced_cleanup_still_terminates() {
    use wait_timeout::ChildExt;
    for cancel_all in [false, true] {
        let mut child = Command::new("/bin/sleep").arg("5").spawn().unwrap();
        let runtime = RuntimeControl::default();
        runtime.register_spawn("fixture", child.id(), false);
        if cancel_all {
            assert_eq!(runtime.request_cancel_all(), vec!["fixture".to_string()]);
        } else {
            assert!(runtime.request_task_cancel("fixture"));
        }
        assert!(runtime.should_cancel("fixture"));
        assert!(child
            .wait_timeout(Duration::from_millis(50))
            .unwrap()
            .is_none());
        runtime.force_terminate_task("fixture");
        assert!(child
            .wait_timeout(Duration::from_secs(2))
            .unwrap()
            .is_some());
        runtime.clear_spawn("fixture");
    }
}

#[test]
fn command_policy_pending_cancellation_does_not_spawn_new_work() {
    let temp = TempDir::new().unwrap();
    let marker = temp.path().join("unexpected-command");
    let runtime = Arc::new(RuntimeControl::default());
    runtime.request_task_cancel("fixture");
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.runtime_control = Some(runtime);
    let error = ctx
        .run_command_with_policy(
            "fixture",
            "/bin/sh",
            vec![
                "-c".to_string(),
                format!("printf unexpected > '{}'", marker.display()),
            ],
            &TaskPolicy::new(5, 0, 0),
            false,
        )
        .unwrap_err();
    assert!(error.downcast_ref::<crate::Cancelled>().is_some());
    assert!(!marker.exists());
}

#[test]
fn ui_suspend_waits_for_ack() {
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    let (raw_tx, rx) = mpsc::channel::<DashboardEvent>();
    ctx.event_tx = Some(DashboardSender::new(raw_tx, None));

    let ui_thread = thread::spawn(move || {
        let event = rx
            .recv_timeout(Duration::from_secs(1))
            .expect("suspend event");
        match event {
            DashboardEvent::UiSuspendRequested { reason, ack } => {
                assert_eq!(reason, "test-suspend");
                ack.expect("ack sender").send(()).expect("send ack");
            }
            _ => panic!("expected UiSuspendRequested"),
        }
    });

    assert!(ctx.request_ui_suspend_and_wait("test-suspend", Duration::from_secs(1)));
    ui_thread.join().expect("ui thread");
}

#[test]
fn ui_resume_returns_false_when_ack_missing() {
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    let (raw_tx, rx) = mpsc::channel::<DashboardEvent>();
    ctx.event_tx = Some(DashboardSender::new(raw_tx, None));

    let ui_thread = thread::spawn(move || {
        let event = rx
            .recv_timeout(Duration::from_secs(1))
            .expect("resume event");
        match event {
            DashboardEvent::UiResumeRequested { ack: _ } => {}
            _ => panic!("expected UiResumeRequested"),
        }
    });

    assert!(!ctx.request_ui_resume_and_wait(Duration::from_millis(50)));
    ui_thread.join().expect("ui thread");
}

fn collect_log_view_ui_events(
    rx: mpsc::Receiver<DashboardEvent>,
) -> thread::JoinHandle<Vec<&'static str>> {
    thread::spawn(move || {
        let mut events = Vec::new();
        for _ in 0..2 {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(DashboardEvent::UiSuspendRequested { reason, ack }) => {
                    assert!(
                        reason.contains("opening log viewer for"),
                        "unexpected suspend reason: {reason}"
                    );
                    if let Some(ack) = ack {
                        ack.send(()).expect("send suspend ack");
                    }
                    events.push("suspend");
                }
                Ok(DashboardEvent::UiResumeRequested { ack }) => {
                    if let Some(ack) = ack {
                        ack.send(()).expect("send resume ack");
                    }
                    events.push("resume");
                }
                Ok(other) => panic!("unexpected dashboard event: {other:?}"),
                Err(_) => break,
            }
        }
        events
    })
}

fn collect_log_view_events_until_resume(
    rx: mpsc::Receiver<DashboardEvent>,
    suspend_seen: mpsc::Sender<()>,
) -> thread::JoinHandle<(Vec<&'static str>, Vec<String>)> {
    thread::spawn(move || {
        let mut transitions = Vec::new();
        let mut runtime_lines = Vec::new();
        let mut announced_suspend = false;
        loop {
            match rx.recv_timeout(Duration::from_secs(2)) {
                Ok(DashboardEvent::UiSuspendRequested { reason, ack }) => {
                    assert!(
                        reason.contains("opening log viewer for"),
                        "unexpected suspend reason: {reason}"
                    );
                    if let Some(ack) = ack {
                        ack.send(()).expect("send suspend ack");
                    }
                    transitions.push("suspend");
                    if !announced_suspend {
                        suspend_seen.send(()).expect("send suspend seen");
                        announced_suspend = true;
                    }
                }
                Ok(DashboardEvent::UiResumeRequested { ack }) => {
                    if let Some(ack) = ack {
                        ack.send(()).expect("send resume ack");
                    }
                    transitions.push("resume");
                    break;
                }
                Ok(DashboardEvent::LogLine(record)) => runtime_lines.push(record.line),
                Ok(other) => panic!("unexpected dashboard event: {other:?}"),
                Err(err) => panic!("timed out collecting log view events: {err}"),
            }
        }
        (transitions, runtime_lines)
    })
}

#[test]
fn open_log_view_uses_foreground_pager_and_resumes_dashboard() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let kitty_called_file = temp.path().join("kitty-called");
    let less_args_file = temp.path().join("less-args");
    write_executable(
        &bin_dir.join("kitty"),
        r#"#!/bin/sh
printf '%s\n' "$@" > "${KITTY_CALLED_FILE:?missing kitty called file}"
exit 0
"#,
    );
    write_executable(
        &bin_dir.join("less"),
        r#"#!/bin/sh
printf '%s\n' "$@" > "${LESS_ARGS_FILE:?missing less args file}"
exit 0
"#,
    );

    let run_log = Arc::new(RunLogSink::new(temp.path(), false).unwrap());
    fs::write(run_log.run_dir().join("task-npm.log"), "npm log line\n").unwrap();
    let (raw_tx, rx) = mpsc::channel::<DashboardEvent>();
    let tx = DashboardSender::new(raw_tx, Some(run_log.clone()));
    let ui_thread = collect_log_view_ui_events(rx);

    let _path_guard = EnvVarGuard::set("PATH", bin_dir.as_os_str().to_os_string());
    let _kitty_guard = EnvVarGuard::set(
        "KITTY_CALLED_FILE",
        kitty_called_file.as_os_str().to_os_string(),
    );
    let _less_guard = EnvVarGuard::set("LESS_ARGS_FILE", less_args_file.as_os_str().to_os_string());

    open_requested_log_view(
        &tx,
        Some(&run_log),
        &LogViewTarget::Task {
            id: "npm".to_string(),
        },
    )
    .unwrap();

    let events = ui_thread.join().expect("ui thread");
    assert_eq!(events, vec!["suspend", "resume"]);
    let less_args = fs::read_to_string(&less_args_file).unwrap();
    assert!(less_args.contains("+G"), "{less_args}");
    assert!(less_args.contains("-K"), "{less_args}");
    assert!(less_args.contains("-R"), "{less_args}");
    assert!(less_args.contains("-S"), "{less_args}");
    assert!(less_args.contains("task-npm.log"), "{less_args}");
    assert!(
        !kitty_called_file.exists(),
        "log view should not open a popup terminal"
    );
}

#[test]
fn log_pager_accepts_only_less_interrupt_status() {
    let temp = TempDir::new().unwrap();
    let program = temp.path().join("pager");
    let log = temp.path().join("run.log");
    fs::write(&log, "log line\n").unwrap();

    for code in [0, 1, 2, 15, 130] {
        write_executable(&program, &format!("#!/bin/sh\nexit {code}\n"));
        for kind in [
            LogPagerKind::Less,
            LogPagerKind::Tail,
            LogPagerKind::Bat,
            LogPagerKind::More,
        ] {
            let result = run_log_pager_command(kind, &program, &log);
            assert_eq!(
                result.is_ok(),
                code == 0 || (kind == LogPagerKind::Less && code == 2),
                "unexpected {kind:?} result for status {code}: {result:?}"
            );
        }
    }

    write_executable(&program, "#!/bin/sh\nkill -TERM $$\n");
    assert!(run_log_pager_command(LogPagerKind::Less, &program, &log).is_err());
    assert!(
        run_log_pager_command(LogPagerKind::Less, &temp.path().join("missing"), &log)
            .unwrap_err()
            .to_string()
            .contains("launch less")
    );
}

#[test]
fn log_pager_accepts_only_tail_sigint() {
    let temp = TempDir::new().unwrap();
    let program = temp.path().join("pager");
    let log = temp.path().join("run.log");
    fs::write(&log, "log line\n").unwrap();

    write_executable(&program, "#!/bin/sh\nkill -INT $$\n");
    assert!(run_log_pager_command(LogPagerKind::Tail, &program, &log).is_ok());
    for kind in [LogPagerKind::Less, LogPagerKind::Bat, LogPagerKind::More] {
        assert!(run_log_pager_command(kind, &program, &log).is_err());
    }
    write_executable(&program, "#!/bin/sh\nkill -TERM $$\n");
    assert!(run_log_pager_command(LogPagerKind::Tail, &program, &log).is_err());
}

#[test]
fn completed_run_control_drain_opens_foreground_log_view_and_resumes_dashboard() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let kitty_called_file = temp.path().join("kitty-called");
    let less_args_file = temp.path().join("less-args");
    write_executable(
        &bin_dir.join("kitty"),
        r#"#!/bin/sh
printf '%s\n' "$@" > "${KITTY_CALLED_FILE:?missing kitty called file}"
exit 0
"#,
    );
    write_executable(
        &bin_dir.join("less"),
        r#"#!/bin/sh
printf '%s\n' "$@" > "${LESS_ARGS_FILE:?missing less args file}"
exit 0
"#,
    );

    let run_log = Arc::new(RunLogSink::new(temp.path(), false).unwrap());
    fs::write(run_log.run_dir().join("run.log"), "run log line\n").unwrap();
    let (raw_event_tx, event_rx) = mpsc::channel::<DashboardEvent>();
    let event_tx = DashboardSender::new(raw_event_tx, Some(run_log.clone()));
    let (control_tx, control_rx) = mpsc::channel::<UiControlEvent>();
    let ui_thread = collect_log_view_ui_events(event_rx);

    let _path_guard = EnvVarGuard::set("PATH", bin_dir.as_os_str().to_os_string());
    let _kitty_guard = EnvVarGuard::set(
        "KITTY_CALLED_FILE",
        kitty_called_file.as_os_str().to_os_string(),
    );
    let _less_guard = EnvVarGuard::set("LESS_ARGS_FILE", less_args_file.as_os_str().to_os_string());

    control_tx
        .send(UiControlEvent::OpenLog {
            target: LogViewTarget::Run,
        })
        .unwrap();

    assert!(drain_completed_run_ui_controls(
        &control_rx,
        &event_tx,
        Some(&run_log)
    ));

    let events = ui_thread.join().expect("ui thread");
    assert_eq!(events, vec!["suspend", "resume"]);
    let less_args = fs::read_to_string(&less_args_file).unwrap();
    assert!(less_args.contains("run.log"), "{less_args}");
    assert!(
        !kitty_called_file.exists(),
        "log view should not open a popup terminal"
    );
}

#[test]
fn active_open_log_control_returns_before_foreground_pager_exits() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let less_args_file = temp.path().join("less-args");
    let release_file = temp.path().join("release-pager");
    write_executable(
        &bin_dir.join("less"),
        r#"#!/bin/sh
printf '%s\n' "$@" > "${LESS_ARGS_FILE:?missing less args file}"
while [ ! -f "${PAGER_RELEASE_FILE:?missing release file}" ]; do
  sleep 0.05
done
exit 0
"#,
    );

    let run_log = Arc::new(RunLogSink::new(temp.path(), false).unwrap());
    fs::write(run_log.run_dir().join("task-npm.log"), "npm log line\n").unwrap();
    let (raw_tx, rx) = mpsc::channel::<DashboardEvent>();
    let tx = DashboardSender::new(raw_tx, Some(run_log.clone()));
    let ui_thread = collect_log_view_ui_events(rx);
    let pager_path =
        env::join_paths([bin_dir.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    let _path_guard = EnvVarGuard::set("PATH", pager_path);
    let _less_guard = EnvVarGuard::set("LESS_ARGS_FILE", less_args_file.as_os_str().to_os_string());
    let _release_guard = EnvVarGuard::set(
        "PAGER_RELEASE_FILE",
        release_file.as_os_str().to_os_string(),
    );

    let release_for_thread = release_file.clone();
    let release_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(600));
        fs::write(release_for_thread, b"done").unwrap();
    });

    let started = std::time::Instant::now();
    let mut active_log_viewer = None;
    handle_active_open_log_control(
        &tx,
        Some(&run_log),
        LogViewTarget::Task {
            id: "npm".to_string(),
        },
        &mut active_log_viewer,
    );
    let elapsed = started.elapsed();

    release_thread.join().expect("release thread");
    let events = ui_thread.join().expect("ui thread");
    assert_eq!(events, vec!["suspend", "resume"]);
    assert!(
        elapsed < Duration::from_millis(200),
        "active log view handler blocked scheduler for {elapsed:?}"
    );
    assert!(less_args_file.exists(), "foreground pager was not launched");
}

#[test]
fn active_open_log_control_ignores_second_request_while_pager_is_open() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let less_args_file = temp.path().join("less-args");
    let release_file = temp.path().join("release-pager");
    let starts_file = temp.path().join("pager-starts");
    write_executable(
        &bin_dir.join("less"),
        r#"#!/bin/sh
printf '%s\n' 'start' >> "${PAGER_STARTS_FILE:?missing starts file}"
printf '%s\n' "$@" > "${LESS_ARGS_FILE:?missing less args file}"
while [ ! -f "${PAGER_RELEASE_FILE:?missing release file}" ]; do
  sleep 0.05
done
exit 0
"#,
    );

    let run_log = Arc::new(RunLogSink::new(temp.path(), false).unwrap());
    fs::write(run_log.run_dir().join("task-npm.log"), "npm log line\n").unwrap();
    let (raw_tx, rx) = mpsc::channel::<DashboardEvent>();
    let tx = DashboardSender::new(raw_tx, Some(run_log.clone()));
    let (suspend_seen_tx, suspend_seen_rx) = mpsc::channel::<()>();
    let ui_thread = collect_log_view_events_until_resume(rx, suspend_seen_tx);
    let pager_path =
        env::join_paths([bin_dir.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    let _path_guard = EnvVarGuard::set("PATH", pager_path);
    let _less_guard = EnvVarGuard::set("LESS_ARGS_FILE", less_args_file.as_os_str().to_os_string());
    let _release_guard = EnvVarGuard::set(
        "PAGER_RELEASE_FILE",
        release_file.as_os_str().to_os_string(),
    );
    let _starts_guard =
        EnvVarGuard::set("PAGER_STARTS_FILE", starts_file.as_os_str().to_os_string());

    let mut active_log_viewer = None;
    handle_active_open_log_control(
        &tx,
        Some(&run_log),
        LogViewTarget::Task {
            id: "npm".to_string(),
        },
        &mut active_log_viewer,
    );
    suspend_seen_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("first pager suspend event");

    handle_active_open_log_control(
        &tx,
        Some(&run_log),
        LogViewTarget::Task {
            id: "npm".to_string(),
        },
        &mut active_log_viewer,
    );

    fs::write(&release_file, b"done").unwrap();
    if let Some(handle) = active_log_viewer.take() {
        handle.join().expect("active log viewer thread");
    }
    let (events, runtime_lines) = ui_thread.join().expect("ui thread");

    assert_eq!(events, vec!["suspend", "resume"]);
    let starts = fs::read_to_string(&starts_file).unwrap();
    assert_eq!(
        starts.lines().count(),
        1,
        "expected exactly one pager launch, got {starts:?}"
    );
    assert!(
        runtime_lines
            .iter()
            .any(|line| line.contains("log viewer already open")),
        "missing already-open runtime log in {runtime_lines:?}"
    );
}

#[test]
fn interactive_sudo_session_uses_startup_terminal_on_linux() {
    let cmd = CommandTask {
        program: "arch-update".to_string(),
        args: vec!["-s".to_string()],
        mode: None,
        command_candidates: Vec::new(),
        pre_commands: Vec::new(),
        report_commands: Vec::new(),
        report_patterns: Vec::new(),
        report_scoped_deltas: Vec::new(),
        policy_key: "system_update".to_string(),
        requires_elevation: false,
        needs_sudo_session: true,
        interactive: true,
        external_window: false,
        shell: false,
        windows_bridge: false,
        report_parser: None,
        plain_header: None,
        plain_start: None,
        success_details: Vec::new(),
        external_manager_skip: false,
        result_protocol: None,
    };

    assert_eq!(
        interactive_execution_path(HostOs::Linux, &cmd),
        if cfg!(target_os = "linux") {
            InteractiveExecutionPath::AuthenticatedForeground
        } else {
            InteractiveExecutionPath::DashboardManaged
        }
    );
}

#[test]
fn uv_preflight_skips_when_owned_by_pacman() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let count_file = temp.path().join("uv-count");

    write_executable(
        &bin_dir.join("uv"),
        &format!(
            r#"#!/bin/sh
	set -eu
	if [ "${{1:-}}" = "--version" ]; then
	  printf 'uv 0.11.11\n'
	  exit 0
	fi
	count_file="{}"
	count=0
	if [ -f "$count_file" ]; then
  count="$(cat "$count_file")"
fi
count=$((count + 1))
printf '%s\n' "$count" > "$count_file"
echo "uv should not have been executed" >&2
exit 99
"#,
            count_file.display()
        ),
    );

    write_executable(
        &bin_dir.join("pacman"),
        r#"#!/bin/sh
set -eu
if [ "${1:-}" = "-Qqo" ] && [ -n "${2:-}" ]; then
  printf 'uv\n'
  exit 0
fi
exit 1
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "uv".to_string(),
        label: "UV".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: "uv".to_string(),
            args: vec!["self".to_string(), "update".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: true,
            result_protocol: None,
        }),
        category: "language".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");

    assert_eq!(result.status, TaskStatus::Skipped);
    assert!(result.details[0].contains("owned by pacman package uv"));
    assert!(result
        .advisories
        .iter()
        .any(|advisory| advisory.summary.contains("external package manager pacman")));
    assert!(
        !count_file.exists(),
        "uv self update should not have been executed"
    );
}

#[test]
fn external_manager_skip_is_command_metadata_not_uv_specific() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let count_file = temp.path().join("custom-count");

    write_executable(
        &bin_dir.join("custom-self-updater"),
        &format!(
            r#"#!/bin/sh
	set -eu
	if [ "${{1:-}}" = "--version" ]; then
	  printf 'custom-self-updater 1.2.3\n'
	  exit 0
	fi
	count_file="{}"
	count=0
	if [ -f "$count_file" ]; then
  count="$(cat "$count_file")"
fi
count=$((count + 1))
printf '%s\n' "$count" > "$count_file"
echo "custom updater should not have been executed" >&2
exit 99
"#,
            count_file.display()
        ),
    );

    write_executable(
        &bin_dir.join("pacman"),
        r#"#!/bin/sh
set -eu
if [ "${1:-}" = "-Qqo" ] && [ -n "${2:-}" ]; then
  printf 'custom-pkg\n'
  exit 0
fi
exit 1
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "custom-self-updater".to_string(),
        label: "Custom Self Updater".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: "custom-self-updater".to_string(),
            args: vec!["self".to_string(), "update".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: true,
            result_protocol: None,
        }),
        category: "custom".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");

    assert_eq!(result.status, TaskStatus::Skipped);
    assert!(result.details[0].contains("owned by pacman package custom-pkg"));
    assert!(result
        .advisories
        .iter()
        .any(|advisory| advisory.summary.contains("external package manager pacman")));
    assert!(
        !count_file.exists(),
        "custom updater self update should not have been executed"
    );
}

#[test]
fn interactive_sudo_session_reserves_native_input_on_linux() {
    let cmd = CommandTask {
        program: "arch-update".to_string(),
        args: vec!["-s".to_string()],
        mode: None,
        command_candidates: Vec::new(),
        pre_commands: Vec::new(),
        report_commands: Vec::new(),
        report_patterns: Vec::new(),
        report_scoped_deltas: Vec::new(),
        policy_key: "system_update".to_string(),
        requires_elevation: false,
        needs_sudo_session: true,
        interactive: true,
        external_window: false,
        shell: false,
        windows_bridge: false,
        report_parser: None,
        plain_header: None,
        plain_start: None,
        success_details: Vec::new(),
        external_manager_skip: false,
        result_protocol: None,
    };

    assert_eq!(
        command_supports_dashboard_input(
            &cmd,
            &InteractiveRuntimeConfig {
                mode: InteractiveExecutionMode::AutoFallback,
                stall_seconds: 20,
                max_line_bytes: 262_144,
                max_capture_bytes: 16_777_216,
                retry_once: true,
            }
        ),
        !cfg!(target_os = "linux")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn foreground_sudo_refuses_launch_without_dashboard_terminal_release() {
    let temp = TempDir::new().unwrap();
    let effect = temp.path().join("effect");
    let (tx, _unacknowledged_ui) = mpsc::channel();
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.event_tx = Some(DashboardSender::new(tx, None));
    ctx.runtime_control = Some(Arc::new(RuntimeControl::default()));

    let error = run_command_with_transcript(
        &ctx,
        "local/foreground-fixture",
        &TaskPolicy::new(5, 3, 0),
        "/bin/sh",
        &[
            "-c".into(),
            "printf effect > \"$1\"".into(),
            "fixture".into(),
            effect.to_string_lossy().into_owned(),
        ],
        InteractiveExecutionPath::AuthenticatedForeground,
    )
    .expect_err("a dashboard that retains the terminal must prevent launch");

    assert!(
        error
            .to_string()
            .contains("dashboard did not release the foreground terminal"),
        "{error:#}"
    );
    assert!(!effect.exists(), "command ran without terminal release");
}

#[test]
fn interactive_external_window_still_wins_when_requested() {
    let cmd = CommandTask {
        program: "arch-update".to_string(),
        args: vec!["-s".to_string()],
        mode: None,
        command_candidates: Vec::new(),
        pre_commands: Vec::new(),
        report_commands: Vec::new(),
        report_patterns: Vec::new(),
        report_scoped_deltas: Vec::new(),
        policy_key: "system_update".to_string(),
        requires_elevation: false,
        needs_sudo_session: true,
        interactive: true,
        external_window: true,
        shell: false,
        windows_bridge: false,
        report_parser: None,
        plain_header: None,
        plain_start: None,
        success_details: Vec::new(),
        external_manager_skip: false,
        result_protocol: None,
    };

    assert_eq!(
        interactive_execution_path(HostOs::Linux, &cmd),
        InteractiveExecutionPath::ExternalWindow
    );
}

#[test]
fn pre_commands_do_not_inherit_primary_external_window_path() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let terminal_count = temp.path().join("terminal-count");
    let pre_count = temp.path().join("pre-count");
    let main_count = temp.path().join("main-count");

    write_executable(
        &bin_dir.join("kitty"),
        &format!(
            r#"#!/bin/sh
set -eu
count_file="{}"
count=0
if [ -f "$count_file" ]; then
  count="$(cat "$count_file")"
fi
printf '%s\n' "$((count + 1))" > "$count_file"
prev=
last=
for arg in "$@"; do
  prev="$last"
  last="$arg"
done
if [ "$prev" = "bash" ]; then
  exec /bin/bash "$last"
fi
exit 2
"#,
            terminal_count.display()
        ),
    );
    write_executable(
        &bin_dir.join("pre-step"),
        &format!(
            r#"#!/bin/sh
set -eu
printf '1\n' > "{}"
"#,
            pre_count.display()
        ),
    );
    write_executable(
        &bin_dir.join("main-step"),
        &format!(
            r#"#!/bin/sh
set -eu
printf '1\n' > "{}"
"#,
            main_count.display()
        ),
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);

    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.run_log = Some(Arc::new(
        crate::logging::RunLogSink::new(temp.path(), false).expect("run log"),
    ));

    let spec = TaskSpec {
        id: "custom-external".to_string(),
        label: "Custom External".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: "main-step".to_string(),
            args: Vec::new(),
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: vec![CommandPreCommand {
                program: "pre-step".to_string(),
                args: Vec::new(),
            }],
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: true,
            external_window: true,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "custom".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");

    assert_eq!(result.status, TaskStatus::Completed);
    assert_eq!(read_counter(&pre_count).trim(), "1");
    assert_eq!(read_counter(&main_count).trim(), "1");
    assert_eq!(
        read_counter(&terminal_count).trim(),
        "1",
        "only the primary command should use the external terminal launcher"
    );
}

#[test]
fn sudo_runtime_error_blocks_sudo_session_task_before_launch() {
    let privilege_session = Arc::new(PrivilegeSession::default());
    record_sudo_runtime_error(
        &privilege_session,
        "sudo keepalive error: password required",
    );
    let ctx = test_context(privilege_session);
    let spec = TaskSpec {
        id: "arch-update-services".to_string(),
        label: "Arch-Update Services".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: "arch-update".to_string(),
            args: vec!["-s".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: true,
            needs_sudo_session: true,
            interactive: true,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("command task result");
    assert_eq!(result.status, TaskStatus::Failed);
    assert!(result.details[0].contains("sudo session is unavailable before launch"));
}

#[test]
fn sudo_session_tasks_launch_with_noninteractive_sudo_after_preflight() {
    let cmd = CommandTask {
        program: "arch-update".to_string(),
        args: vec!["-s".to_string()],
        mode: None,
        command_candidates: Vec::new(),
        pre_commands: Vec::new(),
        report_commands: Vec::new(),
        report_patterns: Vec::new(),
        report_scoped_deltas: Vec::new(),
        policy_key: "system_update".to_string(),
        requires_elevation: true,
        needs_sudo_session: true,
        interactive: false,
        external_window: false,
        shell: false,
        windows_bridge: false,
        report_parser: None,
        plain_header: None,
        plain_start: None,
        success_details: Vec::new(),
        external_manager_skip: false,
        result_protocol: None,
    };

    let (program, args) = build_command_invocation(HostOs::Linux, &cmd);
    assert_eq!(program, "sudo");
    assert_eq!(args.first().map(String::as_str), Some("-n"));
    assert_eq!(args.get(1).map(String::as_str), Some("--"));
    assert_eq!(
        Path::new(args.get(2).map(String::as_str).unwrap_or_default())
            .file_name()
            .and_then(|name| name.to_str()),
        Some("arch-update")
    );
    assert_eq!(args.get(3).map(String::as_str), Some("-s"));
}

#[test]
fn interactive_elevated_command_uses_one_sudo_process_without_auth_replay() {
    let _lock = env_guard();

    for scenario in [
        "success",
        "password_timeout",
        "nested_auth_failure",
        "nested_failure",
        "command_timeout",
    ] {
        let temp = TempDir::new().unwrap();
        let bin_dir = temp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let sudo_log = temp.path().join("sudo.log");
        let reached_file = temp.path().join("arch-update-reached");

        write_executable(
            &bin_dir.join("sudo"),
            r#"#!/bin/sh
set -eu
printf 'sudo %s\n' "$*" >> "${SUDO_STUB_LOG:?}"
if [ "${1:-}" = "-n" ] && [ "${2:-}" = "-v" ]; then
  exit 0
fi
if [ "${1:-}" = "-n" ]; then
  shift
fi
if [ "${1:-}" != "--" ]; then
  echo "unexpected separate sudo authentication or launch" >&2
  exit 2
fi
shift
if [ "${SUDO_STUB_SCENARIO:?}" = "password_timeout" ]; then
  echo "sudo: timed out reading password" >&2
  exit 1
fi
exec "$@"
"#,
        );
        write_executable(
            &bin_dir.join("arch-update"),
            r#"#!/bin/sh
set -eu
printf 'reached\n' >> "${ARCH_UPDATE_REACHED:?missing reached file}"
[ "${1:-}" = "-s" ] && [ "${2:-}" = 'one argument; $HOME' ] || exit 90
printf 'arch-update %s\n' "$*"
if [ "${SUDO_STUB_SCENARIO:?}" = "command_timeout" ]; then
  sleep 2
fi
if [ "${SUDO_STUB_SCENARIO:?}" = "nested_failure" ]; then
  echo 'protected command failed after making a change' >&2
  exit 7
fi
if [ "${SUDO_STUB_SCENARIO:?}" = "nested_auth_failure" ]; then
  echo "sudo: a password is required" >&2
  exit 1
fi
"#,
        );

        let old_path = env::var_os("PATH").unwrap_or_default();
        let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
        let _path_guard = EnvVarGuard::set("PATH", merged_path);
        let _sudo_log_guard =
            EnvVarGuard::set("SUDO_STUB_LOG", sudo_log.as_os_str().to_os_string());
        let _scenario_guard = EnvVarGuard::set("SUDO_STUB_SCENARIO", scenario);
        let _reached_guard = EnvVarGuard::set(
            "ARCH_UPDATE_REACHED",
            reached_file.as_os_str().to_os_string(),
        );

        let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
        ctx.task_policies.system_update.timeout = Duration::from_millis(250);
        ctx.task_policies.system_update.retries = 3;
        ctx.task_policies.system_update.retry_backoff = Duration::ZERO;
        let spec = TaskSpec {
            id: "arch-update-services".to_string(),
            label: "Arch-Update Services".to_string(),
            depends_on: Vec::new(),
            kind: TaskKind::Command(CommandTask {
                program: "arch-update".to_string(),
                args: vec!["-s".to_string(), "one argument; $HOME".to_string()],
                mode: None,
                command_candidates: Vec::new(),
                pre_commands: Vec::new(),
                report_commands: Vec::new(),
                report_patterns: Vec::new(),
                report_scoped_deltas: Vec::new(),
                policy_key: "system_update".to_string(),
                requires_elevation: true,
                needs_sudo_session: true,
                interactive: true,
                external_window: false,
                shell: false,
                windows_bridge: false,
                report_parser: None,
                plain_header: None,
                plain_start: None,
                success_details: Vec::new(),
                external_manager_skip: false,
                result_protocol: None,
            }),
            category: "system".to_string(),
            resource_locks: BTreeSet::new(),
        };
        let TaskKind::Command(cmd) = &spec.kind else {
            panic!("expected command task");
        };

        let result = run_command_task(&ctx, &spec, cmd).expect("command task result");
        let sudo_log_after_run = fs::read_to_string(&sudo_log).unwrap_or_default();

        assert_eq!(
            result.status,
            if scenario == "success" {
                TaskStatus::Completed
            } else {
                TaskStatus::Failed
            },
            "{scenario}: {result:#?}\nsudo log:\n{sudo_log_after_run}"
        );
        let sudo_lines = sudo_log_after_run.lines().collect::<Vec<_>>();
        assert_eq!(
            sudo_lines
                .iter()
                .filter(|line| line.starts_with(if cfg!(target_os = "linux") {
                    "sudo -n --"
                } else {
                    "sudo --"
                }))
                .count(),
            1,
            "authentication or side effects were replayed: {sudo_log_after_run}"
        );
        assert!(!sudo_lines.contains(&"sudo -v"), "{sudo_log_after_run}");
        assert!(
            !sudo_lines
                .iter()
                .any(|line| line.starts_with(if cfg!(target_os = "linux") {
                    "sudo --"
                } else {
                    "sudo -n --"
                })),
            "{sudo_log_after_run}"
        );
        if scenario == "password_timeout" {
            assert!(
                !reached_file.exists(),
                "protected command ran without authentication"
            );
        } else {
            assert_eq!(
                fs::read_to_string(&reached_file).unwrap().lines().count(),
                1
            );
        }
        if matches!(scenario, "password_timeout" | "nested_auth_failure") {
            assert!(
                result
                    .details
                    .iter()
                    .any(|detail| detail.contains(if cfg!(target_os = "linux") {
                        "startup sudo authority was unavailable at launch"
                    } else {
                        "task terminal"
                    })),
                "{result:#?}"
            );
        }
    }
}

#[test]
fn qualified_interactive_task_reaches_pty_and_accepts_sequential_answers() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let answers_file = temp.path().join("answers");
    write_executable(
        &bin_dir.join("arch-update"),
        r#"#!/bin/sh
set -eu
printf 'Proceed with installation? [Y/n] '
IFS= read -r first
printf '==> Packages to exclude: '
IFS= read -r second
printf 'first=<%s>\nsecond=<%s>\n' "$first" "$second" > "${ANSWERS_FILE:?missing answers file}"
printf 'interactive command complete\n'
"#,
    );

    let old_path = env::var_os("PATH").unwrap_or_default();
    let merged_path = format!("{}:{}", bin_dir.display(), old_path.to_string_lossy());
    let _path_guard = EnvVarGuard::set("PATH", merged_path);
    let _answers_guard = EnvVarGuard::set("ANSWERS_FILE", answers_file.as_os_str().to_os_string());

    let run_log = Arc::new(RunLogSink::new(temp.path(), false).unwrap());
    let (raw_tx, event_rx) = mpsc::channel::<DashboardEvent>();
    let event_tx = DashboardSender::new(raw_tx, Some(run_log.clone()));
    let runtime_control = Arc::new(RuntimeControl::default());
    let prompt_runtime = Arc::new(PromptRuntime::default());
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.event_tx = Some(event_tx.clone());
    ctx.run_log = Some(run_log.clone());
    ctx.runtime_control = Some(runtime_control.clone());
    ctx.prompt_runtime = prompt_runtime.clone();
    ctx.interactive_runtime.mode = InteractiveExecutionMode::Capture;

    let task_id = "builtin/arch-update-services";
    let spec = TaskSpec {
        id: task_id.to_string(),
        label: "Arch-Update Services".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: "arch-update".to_string(),
            args: vec!["-s".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: true,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: Some(BuiltinReportParser::ArchUpdateServices),
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "maintenance".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(command) = spec.kind.clone() else {
        panic!("expected command task");
    };
    let task_id_owned = task_id.to_string();
    let (result_tx, result_rx) = mpsc::channel();
    thread::spawn(move || {
        let result = run_command_task(&ctx, &spec, &command);
        result_tx.send(result).unwrap();
    });

    let mut generations = Vec::new();
    while generations.len() < 2 {
        match event_rx.recv_timeout(Duration::from_secs(3)).unwrap() {
            DashboardEvent::PromptRequested {
                id,
                generation,
                prompt,
            } => {
                assert_eq!(id, task_id_owned);
                generations.push(generation);
                let answer = if generation == 1 { "" } else { "2 4" };
                assert!(submit_prompt_answer(
                    &event_tx,
                    &runtime_control,
                    &prompt_runtime,
                    &id,
                    generation,
                    answer.to_string(),
                ));
                assert!(!submit_prompt_answer(
                    &event_tx,
                    &runtime_control,
                    &prompt_runtime,
                    &id,
                    generation,
                    "duplicate".to_string(),
                ));
                assert!(!prompt.is_empty());
            }
            _ => {}
        }
    }

    let result = result_rx
        .recv_timeout(Duration::from_secs(3))
        .unwrap()
        .unwrap();
    assert_eq!(result.status, TaskStatus::Completed, "{result:#?}");
    assert_eq!(generations, vec![1, 2]);
    assert_eq!(
        fs::read_to_string(&answers_file).unwrap(),
        "first=<>\nsecond=<2 4>\n"
    );

    let encoded = task_file_stem(task_id);
    assert!(run_log
        .run_dir()
        .join(format!("interactive-{encoded}.sh"))
        .is_file());
    assert!(!run_log.run_dir().join("interactive-builtin").exists());
    let journal = fs::read_to_string(run_log.run_dir().join("events.jsonl")).unwrap();
    assert_eq!(journal.matches("\"kind\":\"prompt_requested\"").count(), 2);
    assert_eq!(journal.matches("\"kind\":\"prompt_answered\"").count(), 2);
    assert!(journal.contains("\"generation\":1"), "{journal}");
    assert!(journal.contains("\"generation\":2"), "{journal}");
}

#[test]
fn yay_conflict_recovery_excludes_target_and_resumes_without_owner_removal() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("recovery.log");
    let log_file_str = log_file.display().to_string();
    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
case "${{1:-}}" in
  -Syu)
    if [ "${{3:-}}" = "--ignore" ] && [ "${{4:-}}" = "exodus-debug" ]; then
      cat <<'EOF'
:: 1 package to upgrade/install.
1  core/linux-lts  6.18.28-1 -> 6.18.32-1
EOF
      exit 0
	fi
    cat <<'EOF' >&2
error: failed to commit transaction (conflicting files)
exodus-debug: /usr/lib/debug/.build-id/be/ffc50b8076e4eac5a913fca05e8f10eb93fa0b.debug exists in filesystem (owned by pinokio-bin-debug)
Errors occurred, no packages were upgraded.
EOF
    exit 1
    ;;
esac
echo "unexpected yay args: $*" >&2
exit 2
"#,
            log_file_str
        ),
    );
    write_executable(
        &bin_dir.join("sudo"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'sudo %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-n" ]; then
  shift
  if [ "${{1:-}}" = "--" ]; then
    shift
  fi
  exec "$@"
fi
echo "unsupported sudo args: $*" >&2
exit 2
"#,
            log_file_str
        ),
    );
    write_executable(
        &bin_dir.join("pacman"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'pacman %s\n' "$*" >> "$log_file"
echo "pacman should not be used for default conflict recovery" >&2
exit 9
"#,
            log_file_str
        ),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };

    let cmd = match &spec.kind {
        TaskKind::Command(cmd) => cmd.clone(),
        _ => panic!("expected command task"),
    };
    let result = run_command_task(&ctx, &spec, &cmd).expect("task result");
    assert_eq!(result.status, TaskStatus::Completed);
    assert!(result.details.iter().any(|detail| detail
        .contains("continued bulk update with conflicting package excluded: exodus-debug")));
    assert!(result.advisories.iter().any(|advisory| {
        advisory.code == "package-conflict-excluded"
            && advisory.severity == AdvisorySeverity::Warning
            && !advisory.blocks_dependents
            && advisory.summary.contains("exodus-debug")
    }));
    assert!(result
        .report_sections
        .iter()
        .any(|section| section.key == "package_recovery"));
    let recovery_section = result
        .report_sections
        .iter()
        .find(|section| section.key == "package_recovery")
        .expect("package recovery section");
    let exclusion_row = recovery_section
        .rows
        .iter()
        .find(|row| row.name == "exodus-debug")
        .expect("target exclusion row");
    assert_eq!(exclusion_row.status, TaskReportStatus::Info);
    assert_eq!(exclusion_row.before.as_deref(), Some("bulk conflict"));
    assert_eq!(exclusion_row.after.as_deref(), Some("ignored"));
    assert!(exclusion_row
        .note
        .as_deref()
        .is_some_and(|note| note.contains("pinokio-bin-debug")));

    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains("yay -Syu --noconfirm"));
    assert!(log.contains("yay -Syu --noconfirm --ignore exodus-debug"));
    assert!(!log.contains("pacman "));
    assert!(!log.contains("yay -S --noconfirm pinokio-bin-debug"));
    assert!(!log.contains("yay -S --noconfirm exodus-debug"));
}

#[test]
fn yay_conflict_recovery_reports_ignore_retry_failure_without_owner_removal() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("recovery-remove-fail.log");
    let log_file_str = log_file.display().to_string();

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-Syu" ] && [ "${{3:-}}" = "--ignore" ]; then
  echo "resume failed after ignore" >&2
  exit 1
fi
cat <<'EOF' >&2
error: failed to commit transaction (conflicting files)
exodus-debug: /usr/lib/debug/.build-id/be/ffc50b8076e4eac5a913fca05e8f10eb93fa0b.debug exists in filesystem (owned by pinokio-bin-debug)
Errors occurred, no packages were upgraded.
EOF
exit 1
"#,
            log_file_str
        ),
    );
    write_executable(
        &bin_dir.join("pacman"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'pacman %s\n' "$*" >> "$log_file"
echo "pacman should not be used for default conflict recovery" >&2
exit 9
"#,
            log_file_str
        ),
    );
    write_executable(
        &bin_dir.join("sudo"),
        r#"#!/bin/sh
set -eu
if [ "${1:-}" = "-n" ]; then
  shift
  if [ "${1:-}" = "--" ]; then
    shift
  fi
  exec "$@"
fi
exit 2
"#,
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");
    assert_eq!(result.status, TaskStatus::Failed);
    assert!(result.details[0].contains("recovery resumed bulk update failed"));
    assert!(result
        .report_sections
        .iter()
        .any(|section| section.key == "package_recovery"));
    let recovery_section = result
        .report_sections
        .iter()
        .find(|section| section.key == "package_recovery")
        .expect("package recovery section");
    assert!(recovery_section.rows.iter().any(|row| {
        row.name == "exodus-debug"
            && row.status == TaskReportStatus::Failed
            && row
                .note
                .as_deref()
                .is_some_and(|note| note.contains("resume failed after ignore"))
    }));
    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains("yay -Syu --noconfirm --ignore exodus-debug"));
    assert!(!log.contains("pacman "));
    assert!(!log.contains("yay -S --noconfirm pinokio-bin-debug"));
}

#[test]
fn yay_conflict_recovery_reports_resume_failure() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("recovery-resume-fail.log");
    let log_file_str = log_file.display().to_string();
    let cache_dir = temp.path().join("cache").join("yay").join("exodus");
    fs::create_dir_all(&cache_dir).unwrap();
    let cached_pkg = cache_dir.join("exodus-debug-26.3.11-1-x86_64.pkg.tar.zst");
    fs::write(&cached_pkg, b"stub archive").unwrap();
    let cached_pkg_str = cached_pkg.display().to_string();

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-Syu" ] && [ "${{3:-}}" = "--ignore" ]; then
  echo "resume failed" >&2
  exit 1
	fi
	cat <<'EOF' >&2
:: 2 packages to upgrade/install.
2  core/linux-lts  6.18.28-1 -> 6.18.32-1
1  aur/exodus-debug 26.3.10-1 -> 26.3.11-1
error: failed to commit transaction (conflicting files)
exodus-debug: /usr/lib/debug/.build-id/be/ffc50b8076e4eac5a913fca05e8f10eb93fa0b.debug exists in filesystem (owned by pinokio-bin-debug)
Errors occurred, no packages were upgraded.
 -> error installing: [{}] - exit status 1
EOF
exit 1
"#,
            log_file_str, cached_pkg_str
        ),
    );
    write_executable(
        &bin_dir.join("sudo"),
        r#"#!/bin/sh
set -eu
if [ "${1:-}" = "-n" ]; then
  shift
  if [ "${1:-}" = "--" ]; then
    shift
  fi
  exec "$@"
fi
exit 2
"#,
    );
    write_executable(
        &bin_dir.join("pacman"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'pacman %s\n' "$*" >> "$log_file"
exit 0
"#,
            log_file_str
        ),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: Some(BuiltinReportParser::Yay),
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");
    assert_eq!(result.status, TaskStatus::Failed);
    assert!(result.details[0].contains("recovery resumed bulk update failed"));
    let yay_section = result
        .report_sections
        .iter()
        .find(|section| section.key == "yay_packages")
        .expect("original yay package report should be preserved");
    let names = yay_section
        .rows
        .iter()
        .map(|row| row.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(names, vec!["core/linux-lts", "aur/exodus-debug"]);
}

#[test]
fn yay_conflict_recovery_does_not_restore_owner_after_ignore_resume() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("recovery-restore-fail.log");
    let log_file_str = log_file.display().to_string();
    let cache_dir = temp.path().join("cache").join("yay").join("exodus");
    fs::create_dir_all(&cache_dir).unwrap();
    let cached_pkg = cache_dir.join("exodus-debug-26.3.11-1-x86_64.pkg.tar.zst");
    fs::write(&cached_pkg, b"stub archive").unwrap();
    let cached_pkg_str = cached_pkg.display().to_string();

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-S" ] && [ "${{3:-}}" = "pinokio-bin-debug" ]; then
  echo "restore failed" >&2
  exit 1
fi
case "${{1:-}}" in
  -Syu)
    if [ "${{3:-}}" = "--ignore" ]; then
      printf 'there is nothing to do\n'
      exit 0
    fi
    cat <<'EOF' >&2
error: failed to commit transaction (conflicting files)
exodus-debug: /usr/lib/debug/.build-id/be/ffc50b8076e4eac5a913fca05e8f10eb93fa0b.debug exists in filesystem (owned by pinokio-bin-debug)
Errors occurred, no packages were upgraded.
 -> error installing: [{}] - exit status 1
EOF
    exit 1
    ;;
  -S)
    printf 'installing %s\n' "${{3:-}}"
    exit 0
    ;;
esac
echo "unexpected yay args: $*" >&2
exit 2
"#,
            log_file_str, cached_pkg_str
        ),
    );
    write_executable(
        &bin_dir.join("sudo"),
        r#"#!/bin/sh
set -eu
if [ "${1:-}" = "-n" ]; then
  shift
  if [ "${1:-}" = "--" ]; then
    shift
  fi
  exec "$@"
fi
exit 2
"#,
    );
    write_executable(
        &bin_dir.join("pacman"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'pacman %s\n' "$*" >> "$log_file"
exit 0
"#,
            log_file_str
        ),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");
    assert_eq!(result.status, TaskStatus::Completed);
    assert!(result.details.iter().any(|detail| detail
        .contains("continued bulk update with conflicting package excluded: exodus-debug")));
    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains("yay -Syu --noconfirm --ignore exodus-debug"));
    assert!(!log.contains("yay -S --noconfirm pinokio-bin-debug"));
    assert!(!log.contains("pacman "));
}

#[test]
fn yay_source_validity_recovery_clears_cache_retries_and_resumes() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("recovery-source-validity.log");
    let log_file_str = log_file.display().to_string();
    let home_dir = temp.path().join("home");
    let source_dir = home_dir.join(".cache").join("yay").join("foo-bin");
    fs::create_dir_all(&source_dir).unwrap();
    fs::write(source_dir.join("artifact"), b"cached").unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-S" ] && [ "${{3:-}}" = "foo-bin" ]; then
  printf 'installed foo-bin\n'
  exit 0
fi
if [ "${{1:-}}" = "-S" ] && [ "${{3:-}}" = "--answerclean" ] && [ "${{9:-}}" = "foo-bin" ]; then
  printf 'installed foo-bin\n'
  exit 0
fi
if [ "${{1:-}}" = "-Syu" ] && [ "${{3:-}}" = "--ignore" ]; then
  printf 'there is nothing to do\n'
  exit 0
fi
cat <<'EOF' >&2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/foo-bin
 -> error making: foo-bin-exit status 1
EOF
exit 1
"#,
            log_file_str
        )
        .replace("HOME_PLACEHOLDER", &home_dir.display().to_string()),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");
    assert_eq!(result.status, TaskStatus::Completed);
    assert!(result
        .details
        .iter()
        .any(|detail| detail.contains("auto-recovered source/build failure for foo-bin")));
    assert!(!source_dir.exists());
    let recovery_section = result
        .report_sections
        .iter()
        .find(|section| section.key == "package_recovery")
        .expect("package recovery section");
    let cleanup_row = recovery_section
        .rows
        .iter()
        .find(|row| row.name == source_dir.display().to_string())
        .expect("source cleanup recovery row");
    assert_eq!(cleanup_row.status, TaskReportStatus::Skipped);
    assert_eq!(summarize_task_items(&result), "recovered=1 removed=1");

    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains(
        "yay -S --noconfirm --answerclean All --answerdiff None --answeredit None foo-bin"
    ));
    assert!(log.contains("yay -Syu --noconfirm --ignore foo-bin"));
}

#[test]
fn yay_source_validity_recovery_uses_yay_metadata_without_yay_task_id() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("configured-aur-recovery.log");
    let log_file_str = log_file.display().to_string();
    let home_dir = temp.path().join("home");
    let source_dir = home_dir.join(".cache").join("yay").join("foo-bin");
    fs::create_dir_all(&source_dir).unwrap();
    fs::write(source_dir.join("artifact"), b"cached").unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-S" ] && [ "${{3:-}}" = "--answerclean" ] && [ "${{9:-}}" = "foo-bin" ]; then
  printf 'installed foo-bin\n'
  exit 0
fi
if [ "${{1:-}}" = "-Syu" ] && [ "${{3:-}}" = "--ignore" ]; then
  printf 'there is nothing to do\n'
  exit 0
fi
cat <<'EOF' >&2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/foo-bin
 -> error making: foo-bin-exit status 1
EOF
exit 1
"#,
            log_file_str
        )
        .replace("HOME_PLACEHOLDER", &home_dir.display().to_string()),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "aur-helper".to_string(),
        label: "AUR Helper".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "aur_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: Some(BuiltinReportParser::Yay),
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");
    assert_eq!(result.status, TaskStatus::Completed);
    assert!(result
        .details
        .iter()
        .any(|detail| detail.contains("auto-recovered source/build failure for foo-bin")));
    assert!(!source_dir.exists());
    assert!(result
        .report_sections
        .iter()
        .any(|section| section.key == "package_recovery"));

    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains(
        "yay -S --noconfirm --answerclean All --answerdiff None --answeredit None foo-bin"
    ));
    assert!(log.contains("yay -Syu --noconfirm --ignore foo-bin"));
}

#[test]
fn yay_source_validity_recovery_excludes_unresolved_package_after_flagged_retry() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("recovery-source-validity-failure.log");
    let log_file_str = log_file.display().to_string();
    let home_dir = temp.path().join("home");
    let source_dir = home_dir.join(".cache").join("yay").join("foo-bin");
    fs::create_dir_all(&source_dir).unwrap();
    fs::write(source_dir.join("artifact"), b"cached").unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-Syu" ] && [ "${{3:-}}" = "--ignore" ]; then
  cat <<'EOF'
:: 1 package to upgrade/install.
1  core/linux-lts  6.18.28-1 -> 6.18.32-1
EOF
  exit 0
fi
if [ "${{1:-}}" = "-S" ] && [ "${{3:-}}" = "--answerclean" ]; then
  cat <<'EOF' >&2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/foo-bin
 -> error making: foo-bin-exit status 1
EOF
  exit 1
fi
cat <<'EOF' >&2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/foo-bin
 -> error making: foo-bin-exit status 1
EOF
exit 1
"#,
            log_file_str
        )
        .replace("HOME_PLACEHOLDER", &home_dir.display().to_string()),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");
    assert_eq!(result.status, TaskStatus::Completed);
    assert!(result
        .details
        .iter()
        .any(|detail| detail
            .contains("continued bulk update with unresolved package excluded: foo-bin")));
    assert!(result.advisories.iter().any(|advisory| {
        advisory.code == "upstream-source-drift"
            && !advisory.blocks_dependents
            && advisory
                .remediation
                .contains("upstream source or checksum drift")
    }));
    assert!(result
        .report_sections
        .iter()
        .any(|section| section.title == "Package Recovery Actions"));
    let recovery_section = result
        .report_sections
        .iter()
        .find(|section| section.key == "package_recovery")
        .expect("package recovery section");
    let cleanup_row = recovery_section
        .rows
        .iter()
        .find(|row| row.name == source_dir.display().to_string())
        .expect("source cleanup recovery row");
    assert_eq!(cleanup_row.status, TaskReportStatus::Skipped);
    let package_row = recovery_section
        .rows
        .iter()
        .find(|row| row.name == "foo-bin")
        .expect("unresolved package exclusion row");
    assert_eq!(package_row.status, TaskReportStatus::Info);
    assert_eq!(package_row.before.as_deref(), Some("failed"));
    assert_eq!(package_row.after.as_deref(), Some("ignored"));
    assert_eq!(
        summarize_task_items(&result),
        "info=1 removed=1 advisories=1"
    );

    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains(
        "yay -S --noconfirm --answerclean All --answerdiff None --answeredit None foo-bin"
    ));
    assert!(log.contains("yay -Syu --noconfirm --ignore foo-bin"));
}

#[test]
fn yay_source_recovery_ignores_mixed_build_failures_and_dependents() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("recovery-mixed-build-dependency.log");
    let log_file_str = log_file.display().to_string();
    let home_dir = temp.path().join("home");
    let gibo_dir = home_dir.join(".cache").join("yay").join("gibo-bin");
    fs::create_dir_all(&gibo_dir).unwrap();
    fs::write(gibo_dir.join("artifact"), b"cached").unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-Syu" ] && [ "${{3:-}}" = "--ignore" ]; then
  if [ "${{4:-}}" != "gibo-bin,lib32-gst-plugins-base-libs,lib32-gstreamer" ]; then
    printf 'unexpected ignore list: %s\n' "${{4:-}}" >&2
    exit 9
  fi
  cat <<'EOF'
 -> gibo-bin: ignoring package upgrade (3.0.16-2 => 3.0.22-1)
 -> lib32-gst-plugins-base-libs: ignoring package upgrade (1.28.1-3 => 1.28.3-1)
 -> lib32-gstreamer: ignoring package upgrade (1.28.1-3 => 1.28.3-1)
there is nothing to do
EOF
  exit 0
fi
if [ "${{1:-}}" = "-S" ] && [ "${{9:-}}" = "gibo-bin" ]; then
  cat <<'EOF' >&2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/gibo-bin
 -> error making: gibo-bin-exit status 1
EOF
  exit 1
fi
cat <<'EOF' >&2
1  core/linux-lts                      6.18.28-1 -> 6.18.33-1
2  aur/gibo-bin                        3.0.16-2  -> 3.0.22-1
3  aur/lib32-gst-plugins-base-libs     1.28.1-3  -> 1.28.3-1
4  aur/lib32-gstreamer                 1.28.1-3  -> 1.28.3-1
AUR Dependency (1): lib32-gstreamer-1.28.3-1
AUR Explicit (2): gibo-bin-3.0.22-1, lib32-gst-plugins-base-libs-1.28.3-1
upgrading linux-lts...
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/gibo-bin
 -> error making: gibo-bin-exit status 1
gstreamer/subprojects/gstreamer/libs/gst/helpers/ptp/meson.build:26:4: ERROR: Problem encountered: PTP not supported without Rust compiler
==> ERROR: A failure occurred in build().
 -> error making: lib32-gstreamer - exit status 4
gibo-bin - exit status 1
EOF
exit 1
"#,
            log_file_str
        )
        .replace("HOME_PLACEHOLDER", &home_dir.display().to_string()),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: Some(BuiltinReportParser::Yay),
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");
    assert_eq!(result.status, TaskStatus::Completed);
    assert!(result.advisories.iter().any(|advisory| {
        advisory.code == "package-recovery-exclusions" && !advisory.blocks_dependents
    }));

    let yay_rows = &result
        .report_sections
        .iter()
        .find(|section| section.key == "yay_packages")
        .expect("yay package report")
        .rows;
    assert_eq!(
        yay_rows
            .iter()
            .find(|row| row.name == "core/linux-lts")
            .expect("linux row")
            .status,
        TaskReportStatus::Updated
    );
    for package in [
        "aur/gibo-bin",
        "aur/lib32-gst-plugins-base-libs",
        "aur/lib32-gstreamer",
    ] {
        let row = yay_rows
            .iter()
            .find(|row| row.name == package)
            .unwrap_or_else(|| panic!("missing {package} row"));
        assert_eq!(row.status, TaskReportStatus::Skipped, "{row:?}");
        assert_eq!(
            row.note.as_deref(),
            Some("excluded from resumed bulk update")
        );
    }

    let recovery_rows = &result
        .report_sections
        .iter()
        .find(|section| section.key == "package_recovery")
        .expect("package recovery report")
        .rows;
    assert!(recovery_rows.iter().any(|row| {
        row.name == "lib32-gstreamer"
            && row.status == TaskReportStatus::Info
            && row
                .note
                .as_deref()
                .is_some_and(|note| note.contains("PTP not supported without Rust compiler"))
    }));
    assert!(recovery_rows.iter().any(|row| {
        row.name == "lib32-gst-plugins-base-libs"
            && row.status == TaskReportStatus::Info
            && row.note.as_deref().is_some_and(|note| {
                note.contains("dependent package grouped with an unresolved package-level failure")
            })
    }));

    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains(
        "yay -Syu --noconfirm --ignore gibo-bin,lib32-gst-plugins-base-libs,lib32-gstreamer"
    ));
}

#[test]
fn yay_source_recovery_handles_mixed_recovered_and_excluded_packages() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("recovery-source-mixed-list.log");
    let log_file_str = log_file.display().to_string();
    let home_dir = temp.path().join("home");
    let alpha_dir = home_dir.join(".cache").join("yay").join("alpha-bin");
    let beta_dir = home_dir.join(".cache").join("yay").join("beta-bin");
    fs::create_dir_all(&alpha_dir).unwrap();
    fs::create_dir_all(&beta_dir).unwrap();
    fs::write(alpha_dir.join("artifact"), b"cached").unwrap();
    fs::write(beta_dir.join("artifact"), b"cached").unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-Syu" ] && [ "${{3:-}}" = "--ignore" ] && [ "${{4:-}}" = "alpha-bin,beta-bin" ]; then
  cat <<'EOF'
:: 1 package to upgrade/install.
1  core/linux-lts  6.18.28-1 -> 6.18.32-1
EOF
  exit 0
fi
if [ "${{1:-}}" = "-S" ] && [ "${{9:-}}" = "alpha-bin" ]; then
  cat <<'EOF'
1  aur/alpha-bin  1.0.0-1 -> 1.0.1-1
EOF
  exit 0
fi
if [ "${{1:-}}" = "-S" ] && [ "${{9:-}}" = "beta-bin" ]; then
  cat <<'EOF' >&2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/beta-bin
 -> error making: beta-bin-exit status 1
EOF
  exit 1
fi
cat <<'EOF' >&2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/alpha-bin
error downloading sources: HOME_PLACEHOLDER/.cache/yay/beta-bin
 -> error making: beta-bin-exit status 1
EOF
exit 1
"#,
            log_file_str
        )
        .replace("HOME_PLACEHOLDER", &home_dir.display().to_string()),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: Some(BuiltinReportParser::Yay),
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");
    assert_eq!(result.status, TaskStatus::Completed);
    assert!(result.details.iter().any(|detail| {
        detail.contains("continued bulk update with unresolved package excluded: beta-bin")
    }));
    let recovery_section = result
        .report_sections
        .iter()
        .find(|section| section.key == "package_recovery")
        .expect("package recovery section");
    assert!(recovery_section.rows.iter().any(|row| {
        row.name == "alpha-bin"
            && row.status == TaskReportStatus::Updated
            && row.before.as_deref() == Some("failed")
            && row.after.as_deref() == Some("installed")
    }));
    assert!(recovery_section.rows.iter().any(|row| {
        row.name == "beta-bin"
            && row.status == TaskReportStatus::Info
            && row.before.as_deref() == Some("failed")
            && row.after.as_deref() == Some("ignored")
    }));

    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains(
        "yay -S --noconfirm --answerclean All --answerdiff None --answeredit None alpha-bin"
    ));
    assert!(log.contains(
        "yay -S --noconfirm --answerclean All --answerdiff None --answeredit None beta-bin"
    ));
    assert!(log.contains("yay -Syu --noconfirm --ignore alpha-bin,beta-bin"));
}

#[test]
fn yay_source_validity_retry_failure_preserves_original_package_report() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp
        .path()
        .join("recovery-source-validity-original-report.log");
    let log_file_str = log_file.display().to_string();
    let home_dir = temp.path().join("home");
    let source_dir = home_dir.join(".cache").join("yay").join("foo-bin");
    fs::create_dir_all(&source_dir).unwrap();
    fs::write(source_dir.join("artifact"), b"cached").unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-Syu" ]; then
  cat <<'EOF' >&2
:: 2 packages to upgrade/install.
2  core/linux-lts  6.18.28-1 -> 6.18.32-1
1  aur/foo-bin     1.0.0-1   -> 1.0.1-1
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/foo-bin
 -> error making: foo-bin-exit status 1
EOF
  exit 1
fi
cat <<'EOF' >&2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/foo-bin
 -> error making: foo-bin-exit status 1
EOF
exit 1
"#,
            log_file_str
        )
        .replace("HOME_PLACEHOLDER", &home_dir.display().to_string()),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: Some(BuiltinReportParser::Yay),
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");
    assert_eq!(result.status, TaskStatus::Failed);
    let yay_section = result
        .report_sections
        .iter()
        .find(|section| section.key == "yay_packages")
        .expect("original yay package report should be preserved");
    let names = yay_section
        .rows
        .iter()
        .map(|row| row.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(names, vec!["core/linux-lts", "aur/foo-bin"]);
    for row in &yay_section.rows {
        assert_eq!(row.status, TaskReportStatus::Blocked);
        assert_eq!(
            row.note.as_deref(),
            Some("listed before failed transaction; update not confirmed")
        );
    }
    assert!(result
        .report_sections
        .iter()
        .any(|section| section.key == "package_recovery"));

    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains(
        "yay -S --noconfirm --answerclean All --answerdiff None --answeredit None foo-bin"
    ));
}

#[test]
fn yay_source_cleanup_failure_preserves_original_package_report() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp
        .path()
        .join("recovery-source-cleanup-original-report.log");
    let log_file_str = log_file.display().to_string();
    let home_dir = temp.path().join("home");
    let blocked_parent = temp.path().join("blocked-parent");
    let source_dir = blocked_parent.join("foo-bin");
    fs::create_dir_all(&source_dir).unwrap();
    fs::write(source_dir.join("artifact"), b"cached").unwrap();
    let mut blocked_perms = fs::metadata(&blocked_parent).unwrap().permissions();
    blocked_perms.set_mode(0o500);
    fs::set_permissions(&blocked_parent, blocked_perms).unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
cat <<'EOF' >&2
:: 2 packages to upgrade/install.
2  core/linux-lts  6.18.28-1 -> 6.18.32-1
1  aur/foo-bin     1.0.0-1   -> 1.0.1-1
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: SOURCE_PLACEHOLDER
 -> error making: foo-bin-exit status 1
EOF
exit 1
"#,
            log_file_str
        )
        .replace("SOURCE_PLACEHOLDER", &source_dir.display().to_string()),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: Some(BuiltinReportParser::Yay),
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");
    let mut restored_perms = fs::metadata(&blocked_parent).unwrap().permissions();
    restored_perms.set_mode(0o700);
    fs::set_permissions(&blocked_parent, restored_perms).unwrap();

    assert_eq!(result.status, TaskStatus::Failed);
    assert!(result.details[0].contains("could not clear package cache/worktree"));
    let yay_section = result
        .report_sections
        .iter()
        .find(|section| section.key == "yay_packages")
        .expect("original yay package report should be preserved");
    let names = yay_section
        .rows
        .iter()
        .map(|row| row.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(names, vec!["core/linux-lts", "aur/foo-bin"]);
    for row in &yay_section.rows {
        assert_eq!(row.status, TaskReportStatus::Blocked);
        assert_eq!(
            row.note.as_deref(),
            Some("listed before failed transaction; update not confirmed")
        );
    }
    assert!(result
        .report_sections
        .iter()
        .any(|section| section.key == "package_recovery"));

    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains("yay -Syu --noconfirm"));
    assert!(!log.contains("yay -S --noconfirm --answerclean"));
}

#[test]
fn yay_source_validity_recovery_preserves_package_conflict_diagnostic() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("recovery-source-validity-conflict.log");
    let log_file_str = log_file.display().to_string();
    let home_dir = temp.path().join("home");
    let source_dir = home_dir.join(".cache").join("yay").join("foo-bin");
    fs::create_dir_all(&source_dir).unwrap();
    fs::write(source_dir.join("artifact"), b"cached").unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-Syu" ]; then
  cat <<'EOF' >&2
error: unresolvable package conflicts detected
:: jack2-1.9.22-2 and pipewire-jack-1:1.6.5-1 are in conflict
error: failed to prepare transaction (conflicting dependencies)
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/foo-bin
 -> error making: foo-bin-exit status 1
EOF
  exit 1
fi
cat <<'EOF' >&2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/foo-bin
 -> error making: foo-bin-exit status 1
EOF
exit 1
"#,
            log_file_str
        )
        .replace("HOME_PLACEHOLDER", &home_dir.display().to_string()),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");
    let recovery_rows = result
        .report_sections
        .iter()
        .find(|section| section.title == "Package Recovery Actions")
        .unwrap_or_else(|| {
            panic!(
                "package recovery section: result={result:?}; fixture_log={:?}; PATH={:?}; source_exists={}",
                fs::read_to_string(&log_file),
                env::var_os("PATH"),
                source_dir.exists(),
            )
        })
        .rows
        .iter()
        .filter_map(|row| row.note.as_deref())
        .collect::<Vec<_>>();

    assert!(
        recovery_rows
            .iter()
            .any(|note| note.contains("package dependency conflict involving jack2, pipewire-jack")),
        "{recovery_rows:?}"
    );
}

#[test]
fn yay_transaction_blocker_prevents_package_recovery_and_preserves_evidence() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("recovery-source-multi-blocker.log");
    let log_file_str = log_file.display().to_string();
    let home_dir = temp.path().join("home");
    let source_dir = home_dir.join(".cache").join("yay").join("gibo-bin");
    fs::create_dir_all(&source_dir).unwrap();
    fs::write(source_dir.join("artifact"), b"cached").unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-Syu" ]; then
  cat <<'EOF' >&2
:: 3 packages to upgrade/install.
3  core/linux-lts             6.18.28-1      -> 6.18.32-2
2  aur/gibo-bin               3.0.16-2       -> 3.0.22-1
1  aur/source-drift-demo-bin   26.429.61741-1 -> 26.513.20950-2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/gibo-bin
error downloading sources: HOME_PLACEHOLDER/.cache/yay/source-drift-demo-bin
error: unresolvable package conflicts detected
:: jack2-1.9.22-2 and pipewire-jack-1:1.6.5-1 are in conflict
error: failed to prepare transaction (conflicting dependencies)
 -> error making: gibo-bin-exit status 1
EOF
  exit 1
fi
cat <<'EOF' >&2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/gibo-bin
 -> error making: gibo-bin-exit status 1
EOF
exit 1
"#,
            log_file_str
        )
        .replace("HOME_PLACEHOLDER", &home_dir.display().to_string()),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: Some(BuiltinReportParser::Yay),
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");

    assert_eq!(result.status, TaskStatus::Failed);
    assert!(result.details.iter().any(|detail| {
        detail.contains("automatic mutation is not safe")
            && detail.contains("package dependency conflict involving jack2, pipewire-jack")
    }));
    assert!(source_dir.join("artifact").is_file());
    let command_log = fs::read_to_string(&log_file).unwrap();
    assert_eq!(command_log.lines().count(), 1, "{command_log}");
    assert!(
        command_log.contains("yay -Syu --noconfirm"),
        "{command_log}"
    );

    let yay_section = result
        .report_sections
        .iter()
        .find(|section| section.key == "yay_packages")
        .expect("original yay package report should be preserved");
    let names = yay_section
        .rows
        .iter()
        .map(|row| row.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        vec![
            "core/linux-lts",
            "aur/gibo-bin",
            "aur/source-drift-demo-bin"
        ]
    );
    for row in &yay_section.rows {
        assert_eq!(row.status, TaskReportStatus::Blocked);
        assert_eq!(
            row.note.as_deref(),
            Some("listed before failed transaction; update not confirmed")
        );
    }

    let recovery_rows = result
        .report_sections
        .iter()
        .find(|section| section.key == "package_recovery")
        .expect("package recovery section")
        .rows
        .iter()
        .collect::<Vec<_>>();
    assert!(
        recovery_rows
            .iter()
            .any(|row| row.name == "source-drift-demo-bin"
                && row.status == TaskReportStatus::Info
                && row
                    .note
                    .as_deref()
                    .is_some_and(|note| note.contains("source/checksum drift"))),
        "{recovery_rows:?}"
    );
    assert!(
        recovery_rows
            .iter()
            .filter_map(|row| row.note.as_deref())
            .any(|note| note.contains("package dependency conflict involving jack2, pipewire-jack")),
        "{recovery_rows:?}"
    );
}

#[test]
fn yay_source_validity_recovery_repairs_unreadable_user_cache_directory() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let home_dir = temp.path().join("home");
    let source_dir = home_dir.join(".cache").join("yay").join("foo-bin");
    let unreadable_dir = source_dir.join("pkg");
    fs::create_dir_all(&unreadable_dir).unwrap();
    fs::write(unreadable_dir.join("artifact"), b"cached").unwrap();
    let mut perms = fs::metadata(&unreadable_dir).unwrap().permissions();
    perms.set_mode(0o111);
    fs::set_permissions(&unreadable_dir, perms).unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    remove_yay_cleanup_path(&source_dir, "foo-bin").expect("cleanup should repair permissions");

    assert!(!source_dir.exists());
}

#[test]
fn yay_cleanup_permission_repair_is_limited_to_expected_cache_path() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let home_dir = temp.path().join("home");
    let outside_dir = temp.path().join("outside-cache");
    let unreadable_dir = outside_dir.join("pkg");
    fs::create_dir_all(&unreadable_dir).unwrap();
    fs::write(unreadable_dir.join("artifact"), b"cached").unwrap();
    let mut perms = fs::metadata(&unreadable_dir).unwrap().permissions();
    perms.set_mode(0o111);
    fs::set_permissions(&unreadable_dir, perms).unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    let err = remove_yay_cleanup_path(&outside_dir, "foo-bin").expect_err("outside path");

    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(outside_dir.exists());
    let mut repaired = fs::metadata(&unreadable_dir).unwrap().permissions();
    repaired.set_mode(0o755);
    fs::set_permissions(&unreadable_dir, repaired).unwrap();
}

#[test]
fn yay_package_recovery_plan_accepts_attributed_build_failure_without_cleanup() {
    let recovery = RecoveryPlan::diagnose(
        PackageManagerKind::PacmanLike,
        vec![RecoveryCause::BuildFailure {
            package: Some("demo-bin".to_string()),
            summary: "AUR build() failed".to_string(),
        }],
    );

    let plan = build_yay_package_recovery_plan(
        "==> ERROR: A failure occurred in build().\n -> error making: demo-bin-exit status 4",
        Some(&recovery),
    )
    .expect("attributed build failure should be recoverable");

    assert_eq!(
        plan.packages,
        vec![YayPackageRecoveryTargetPlan {
            package: "demo-bin".to_string(),
            kind: YayPackageRecoveryKind::BuildFailure,
            cause_summary: Some("AUR build() failed".to_string()),
            cleanup_paths: Vec::new(),
        }]
    );
}

#[test]
fn yay_package_recovery_plan_rejects_unattributed_build_failure() {
    let recovery = RecoveryPlan::diagnose(
        PackageManagerKind::PacmanLike,
        vec![
            RecoveryCause::BuildFailure {
                package: Some("demo-bin".to_string()),
                summary: "AUR build() failed".to_string(),
            },
            RecoveryCause::BuildFailure {
                package: None,
                summary: "unattributed build failure".to_string(),
            },
        ],
    );

    assert!(build_yay_package_recovery_plan(
        "==> ERROR: A failure occurred in build().\n -> error making: demo-bin-exit status 4",
        Some(&recovery),
    )
    .is_none());
}

#[test]
fn yay_attributed_build_failure_retries_then_resumes_without_cache_cleanup() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("attributed-build-recovery.log");
    let home_dir = temp.path().join("home");
    let cache_dir = home_dir.join(".cache").join("yay").join("demo-bin");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("artifact"), b"preserve").unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-Syu" ] && [ "${{3:-}}" = "--ignore" ] && [ "${{4:-}}" = "demo-bin" ]; then
  cat <<'EOF'
1  core/linux-lts  6.18.28-1 -> 6.18.32-1
 -> demo-bin: ignoring package upgrade (1.0.0-1 => 1.1.0-1)
EOF
  exit 0
fi
cat <<'EOF' >&2
:: 2 packages to upgrade/install.
2  core/linux-lts  6.18.28-1 -> 6.18.32-1
1  aur/demo-bin    1.0.0-1   -> 1.1.0-1
AUR Explicit (1): demo-bin-1.1.0-1
==> ERROR: A failure occurred in build().
 -> error making: demo-bin-exit status 4
demo-bin - exit status 4
EOF
exit 1
"#,
            log_file.display()
        ),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: Some(BuiltinReportParser::Yay),
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");

    assert_eq!(result.status, TaskStatus::Completed);
    assert!(cache_dir.join("artifact").is_file());
    assert!(result.advisories.iter().any(|advisory| {
        advisory.code == "package-recovery-exclusions" && !advisory.blocks_dependents
    }));
    let yay_rows = &result
        .report_sections
        .iter()
        .find(|section| section.key == "yay_packages")
        .expect("yay package report")
        .rows;
    assert!(yay_rows.iter().any(|row| {
        row.name == "aur/demo-bin"
            && row.status == TaskReportStatus::Skipped
            && row.note.as_deref() == Some("excluded from resumed bulk update")
    }));
    let recovery_rows = &result
        .report_sections
        .iter()
        .find(|section| section.key == "package_recovery")
        .expect("package recovery section")
        .rows;
    assert!(recovery_rows.iter().any(|row| {
        row.name == "demo-bin"
            && row.status == TaskReportStatus::Info
            && row.after.as_deref() == Some("ignored")
    }));
    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains(
        "yay -S --noconfirm --answerclean All --answerdiff None --answeredit None demo-bin"
    ));
    assert!(log.contains("yay -Syu --noconfirm --ignore demo-bin"));
}

#[test]
fn yay_transaction_conflict_prevents_unrelated_source_recovery() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("transaction-conflict.log");
    let log_file_str = log_file.display().to_string();
    let home_dir = temp.path().join("home");
    let source_dir = home_dir.join(".cache").join("yay").join("windsurf");
    fs::create_dir_all(&source_dir).unwrap();
    fs::write(source_dir.join("artifact"), b"cached").unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
cat <<'EOF' >&2
install: cannot stat 'usr/share/windsurf/resources/app/out/media/code-iconsvg.svg': No such file or directory
 -> error making: windsurf-exit status 4
error: failed to commit transaction (conflicting files)
/usr/lib/debug/.build-id/be/ffc50b8076e4eac5a913fca05e8f10eb93fa0b exists in both 'mullvad-vpn-bin-debug' and 'pinokio-bin-debug'
Errors occurred, no packages were upgraded.
EOF
exit 1
"#,
            log_file_str
        ),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: None,
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");

    assert_eq!(result.status, TaskStatus::Failed);
    assert!(result.details[0].contains("package install transaction hit conflicting files"));
    assert!(source_dir.exists());
    let log = fs::read_to_string(&log_file).unwrap();
    assert!(!log.contains("--answerclean"));
}

#[test]
fn async_outcome_prefers_canceled_over_failed() {
    assert_eq!(
        resolve_async_outcome(false, false, false),
        AsyncRunOutcome::Success
    );
    assert_eq!(
        resolve_async_outcome(false, true, false),
        AsyncRunOutcome::Deferred
    );
    assert_eq!(
        resolve_async_outcome(true, true, false),
        AsyncRunOutcome::Failed
    );
    assert_eq!(
        resolve_async_outcome(false, false, true),
        AsyncRunOutcome::Canceled
    );
    assert_eq!(
        resolve_async_outcome(true, true, true),
        AsyncRunOutcome::Canceled
    );
}

#[test]
fn stream_callback_keeps_subprocess_blanks_in_raw_log_only() {
    let temp = TempDir::new().unwrap();
    let run_log = Arc::new(RunLogSink::new(temp.path(), false).unwrap());
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.run_log = Some(run_log.clone());
    let (tx, rx) = mpsc::channel();
    ctx.event_tx = Some(DashboardSender::new(tx, Some(run_log.clone())));
    let callback = ctx.build_stream_callback("blank-fixture", false);
    for kind in [StreamKind::Stdout, StreamKind::Stderr] {
        callback(kind, "before blank".to_string());
        callback(kind, String::new());
        callback(kind, "after blank".to_string());
    }
    let raw = fs::read_to_string(run_log.run_dir().join("task-blank-fixture.raw.log")).unwrap();
    for stream in ["OUT", "STDERR"] {
        let record = format!("[blank-fixture] [INFO] [{stream}] \n");
        assert_eq!(raw.matches(&record).count(), 1);
    }
    let presented: Vec<_> = rx
        .try_iter()
        .filter_map(|event| match event {
            DashboardEvent::LogLine(record) => Some(record),
            _ => None,
        })
        .collect();
    assert_eq!(presented.len(), 4);
    assert!(presented.iter().all(|record| !record.line.is_empty()));
    let human = fs::read_to_string(run_log.run_dir().join("run.log")).unwrap();
    assert_eq!(human.lines().count(), 4);
    assert!(human.lines().all(|line| !line.trim().is_empty()));
    let journal = fs::read_to_string(run_log.run_dir().join("events.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = journal
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|event: &serde_json::Value| event["kind"] == "log_line")
        .collect();
    assert_eq!(lines.len(), 4);
    assert!(lines.iter().all(|event| event["payload"]["line"] != ""));
}

#[test]
fn interactive_sudo_transcript_wrappers_do_not_replay_protected_effects() {
    let _lock = env_guard();

    for (execution_path, force_capture_guard) in [
        (InteractiveExecutionPath::ForegroundReplay, false),
        (InteractiveExecutionPath::ImmediateForeground, false),
        (InteractiveExecutionPath::ForegroundReplay, true),
    ] {
        let temp = TempDir::new().unwrap();
        let sudo = temp.path().join("sudo");
        let protected = temp.path().join("protected-command");
        let effects = temp.path().join("effects");
        write_executable(
            &sudo,
            r#"#!/bin/sh
set -eu
[ "${1:-}" = "--" ] || exit 90
shift
exec "$@"
"#,
        );
        write_executable(
            &protected,
            r#"#!/bin/sh
set -eu
printf 'changed\n' >> "$1"
printf 'protected command failed after making a change\n' >&2
if [ "${2:-}" = "capture_guard" ]; then
  sleep 2
fi
exit 7
"#,
        );

        let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
        ctx.run_log = Some(Arc::new(RunLogSink::new(temp.path(), false).unwrap()));
        if force_capture_guard {
            ctx.interactive_runtime.max_line_bytes = 8;
        }
        let program = sudo.to_string_lossy().into_owned();
        let args = vec![
            "--".to_string(),
            protected.to_string_lossy().into_owned(),
            effects.to_string_lossy().into_owned(),
            if force_capture_guard {
                "capture_guard".to_string()
            } else {
                "ordinary_failure".to_string()
            },
        ];
        let error = run_command_with_transcript(
            &ctx,
            "sudo-wrapper-fixture",
            &TaskPolicy::new(5, 3, 0),
            &program,
            &args,
            execution_path,
        )
        .expect_err("protected command must report failure");

        if force_capture_guard {
            assert_eq!(
                capture_guard_reason(&error),
                Some(CaptureGuardReason::LineTooLong)
            );
        }
        assert_eq!(
            fs::read_to_string(&effects).unwrap().lines().count(),
            1,
            "wrapper replayed protected effects ({execution_path:?}, capture_guard={force_capture_guard}): {error:#}"
        );
    }
}

#[path = "tasks_privilege.rs"]
mod privilege_tests;

#[test]
fn failed_authoritative_evidence_blocks_command_and_precommand_admission() {
    let temp = TempDir::new().unwrap();
    let marker = temp.path().join("effect");
    let log = Arc::new(crate::logging::RunLogSink::new(temp.path(), false).unwrap());
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.run_log = Some(log.clone());
    log.inject_journal_fault_for_test();
    assert!(log
        .write_event("fixture_fault", None, serde_json::json!({}))
        .is_err());
    let error = ctx
        .run_command_with_policy(
            "fixture",
            "/bin/sh",
            vec![
                "-c".into(),
                format!("printf effect > '{}'", marker.display()),
            ],
            &TaskPolicy::new(1, 3, 0),
            false,
        )
        .unwrap_err();
    assert!(error.to_string().contains("authoritative run evidence"));
    assert!(!marker.exists());
}

#[test]
fn completion_progress_write_failure_latches_evidence_admission_failure() {
    let temp = TempDir::new().unwrap();
    let log = Arc::new(crate::logging::RunLogSink::new(temp.path(), false).unwrap());
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.run_log = Some(log.clone());
    fs::create_dir(log.run_dir().join("task-fixture.log")).unwrap();
    ctx.completion_progress_cb("fixture").unwrap()("progress".into());
    assert!(log.journal_failure().is_some());
    assert!(ctx.ensure_run_evidence_healthy().is_err());
}

#[test]
fn captured_npm_authority_failure_stops_guard_fallback_without_replaying() {
    let _lock = env_guard();
    let temp = TempDir::new().unwrap();
    let provider = temp.path().join("provider");
    assert!(Command::new("rustc")
        .args(["--edition=2024", "-C", "debuginfo=0"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/npm_authority.rs"
        ))
        .arg("-o")
        .arg(&provider)
        .status()
        .unwrap()
        .success());
    let _root = EnvVarGuard::set("AUTHORITY_FIXTURE_ROOT", temp.path());
    let _mode = EnvVarGuard::set("AUTHORITY_FIXTURE_MODE", "guard");
    let mut ctx = test_context(Arc::new(PrivilegeSession::default()));
    ctx.interactive_runtime.mode = InteractiveExecutionMode::AutoFallback;
    ctx.interactive_runtime.max_line_bytes = 4096;
    ctx.interactive_runtime.max_capture_bytes = 16384;
    ctx.interactive_runtime.retry_once = true;
    let error = ctx
        .run_command_with_policy_replay(
            TASK_NPM,
            provider.to_str().unwrap(),
            vec!["install".to_string()],
            &TaskPolicy::new(5, 2, 0),
            true,
            CommandReplayPolicy::NpmInstall,
        )
        .expect_err("guard-terminated mutation cannot succeed");
    assert_eq!(
        capture_guard_reason(&error),
        Some(CaptureGuardReason::LineTooLong)
    );
    assert!(crate::util::process::process_permission_denied(&error));
    assert_eq!(
        fs::read_to_string(temp.path().join("mutation-count")).unwrap(),
        "1"
    );
    assert_eq!(
        fs::read_to_string(temp.path().join("partial-effect")).unwrap(),
        "retained"
    );
}
#[test]
fn truthful_operation_result_cannot_be_satisfied_by_a_named_report_pattern() {
    let _lock = env_guard();
    let temp = TempDir::new().unwrap();
    let program = temp.path().join("operation-fixture");
    write_executable(&program, "#!/bin/sh\nprintf 'done\\n'\n");
    let task = crate::updaters::builtin_catalog()
        .unwrap()
        .into_iter()
        .find(|task| task.id == "builtin/dev-tools-update-all")
        .unwrap();
    let mut spec = builtin_to_task_spec(task, false);
    let TaskKind::Command(command) = &mut spec.kind else {
        panic!("expected command task");
    };
    command.program = program.display().to_string();
    command.args.clear();
    command.report_parser = Some(BuiltinReportParser::OperationResult);
    command.report_patterns = vec![CommandReportPattern {
        regex: Regex::new("^done$").unwrap(),
        section_key: "operation_results".to_string(),
        section_title: "Operation Results".to_string(),
        status: TaskReportStatus::Passed,
        name: Some("example".to_string()),
        before: None,
        after: None,
        note: None,
    }];
    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let TaskKind::Command(command) = &spec.kind else {
        unreachable!()
    };
    let result = run_command_task(&ctx, &spec, command).unwrap();
    assert_eq!(result.report_sections[0].rows[0].name, "example");
    assert_eq!(
        result.report_sections[0].rows[0].status,
        TaskReportStatus::Passed
    );
    assert_eq!(result.status, TaskStatus::Failed, "{result:?}");
    assert!(result
        .details
        .iter()
        .any(|detail| detail.contains("required operation result was absent or invalid")));
}

#[test]
fn truthful_declared_operation_result_rejects_missing_and_retains_failed_effects() {
    let _lock = env_guard();
    let temp = TempDir::new().unwrap();
    let program = temp.path().join("operation-fixture");
    let task = crate::updaters::builtin_catalog()
        .unwrap()
        .into_iter()
        .find(|task| task.id == "builtin/dev-tools-update-all")
        .unwrap();
    let mut spec = builtin_to_task_spec(task, false);
    let TaskKind::Command(command) = &mut spec.kind else {
        panic!("expected command task");
    };
    command.program = program.display().to_string();
    command.args.clear();
    command.report_parser = BuiltinReportParser::parse("operation_result");
    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    for payload in [
        "",
        "not JSON",
        "{\"schema\":\"wrong\",\"product\":\"example\",\"changed\":false,\"outcome\":\"no_op\"}",
    ] {
        write_executable(
            &program,
            &format!("#!/bin/sh\nprintf '%s\\n' '{payload}'\n"),
        );
        let TaskKind::Command(command) = &spec.kind else {
            unreachable!()
        };
        let result = run_command_task(&ctx, &spec, command).unwrap();
        assert_eq!(result.status, TaskStatus::Failed, "{result:?}");
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("operation result")),
            "{result:?}"
        );
    }
    write_executable(&program, "#!/bin/sh\nprintf '%s\\n' '{\"schema\":\"dev-tools-operation-result-v2\",\"product\":\"example\",\"operation\":\"update_apply\",\"outcome\":\"failed\",\"changed\":true,\"installed_version\":\"2.0\",\"exit_code\":1}'\nexit 1\n");
    let TaskKind::Command(command) = &spec.kind else {
        unreachable!()
    };
    let result = run_command_task(&ctx, &spec, command).unwrap();
    assert_eq!(result.status, TaskStatus::Failed);
    let row = &result
        .report_sections
        .iter()
        .find(|section| section.key == "operation_results")
        .unwrap()
        .rows[0];
    assert_eq!(row.after.as_deref(), Some("2.0"));
    assert!(row.before.is_none());
    assert!(row.note.as_deref().unwrap().contains("change reported"));
}

#[test]
fn truthful_item_observations_survive_a_failed_command_or_output_validation() {
    let _lock = env_guard();
    let temp = TempDir::new().unwrap();
    let task = crate::updaters::builtin_catalog()
        .unwrap()
        .into_iter()
        .find(|task| task.id == "builtin/dev-tools-update-all")
        .unwrap();
    let mut spec = builtin_to_task_spec(task, false);
    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    for (program, diagnostic, exit) in [
        (
            "winget",
            "Error processing package dependencies. Exiting...",
            0,
        ),
        ("provider", "deterministic provider exit", 7),
    ] {
        let program = temp.path().join(program);
        write_executable(
            &program,
            &format!(
                r#"#!/bin/sh
printf '%s\n' '{diagnostic}' 'UPDATE_ALL_ITEM {{"subject":"component","action":"update","outcome":"updated","before":"1","after":"2"}}' 'UPDATE_ALL_RESULT {{"outcome":"updated","detail":"component update completed"}}'
exit {exit}
"#
            ),
        );
        let TaskKind::Command(command) = &mut spec.kind else {
            panic!("expected command task");
        };
        command.program = program.display().to_string();
        command.args.clear();
        command.report_parser = None;
        command.result_protocol = None;
        let TaskKind::Command(command) = &spec.kind else {
            unreachable!();
        };
        let result = run_command_task(&ctx, &spec, command).unwrap();
        assert_eq!(result.status, TaskStatus::Failed);
        assert_ne!(result.details[0], "component update completed");
        assert!(
            !result.details[0].contains("UPDATE_ALL_RESULT"),
            "{result:?}"
        );
        let row = &result
            .report_sections
            .iter()
            .find(|section| section.key == "operation_items_update")
            .unwrap()
            .rows[0];
        assert_eq!(row.name, "component");
        assert_eq!(row.status, TaskReportStatus::Updated);
        assert_eq!(row.before.as_deref(), Some("1"));
        assert_eq!(row.after.as_deref(), Some("2"));
    }
}

#[test]
fn yay_dependency_constraint_blocks_checksum_recovery_without_mutating_cache() {
    let _lock = env_guard();

    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log_file = temp.path().join("recovery-dependency-constraint.log");
    let log_file_str = log_file.display().to_string();
    let home_dir = temp.path().join("home");
    let source_dir = home_dir.join(".cache").join("yay").join("source-demo-bin");
    fs::create_dir_all(&source_dir).unwrap();
    fs::write(source_dir.join("artifact"), b"cached").unwrap();
    let _home = EnvVarGuard::set("HOME", home_dir.as_os_str());

    write_executable(
        &bin_dir.join("yay"),
        &format!(
            r#"#!/bin/sh
set -eu
log_file="{}"
printf 'yay %s\n' "$*" >> "$log_file"
if [ "${{1:-}}" = "-Syu" ]; then
  cat <<'EOF' >&2
:: 3 packages to upgrade/install.
3  core/engine             1.0-1          -> 2.0-1
2  aur/source-demo-bin               3.0.16-2       -> 3.0.22-1
1  aur/other-source-bin   26.429.61741-1 -> 26.513.20950-2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/source-demo-bin
error downloading sources: HOME_PLACEHOLDER/.cache/yay/other-source-bin
error: failed to prepare transaction (could not satisfy dependencies)
:: installing engine (2.0-1) breaks dependency 'engine=1.0' required by bridge
 -> error making: source-demo-bin-exit status 1
EOF
  exit 1
fi
cat <<'EOF' >&2
==> ERROR: One or more files did not pass the validity check!
 -> error downloading sources: HOME_PLACEHOLDER/.cache/yay/source-demo-bin
 -> error making: source-demo-bin-exit status 1
EOF
exit 1
"#,
            log_file_str
        )
        .replace("HOME_PLACEHOLDER", &home_dir.display().to_string()),
    );

    let ctx = test_context(Arc::new(PrivilegeSession::default()));
    let spec = TaskSpec {
        id: "yay".to_string(),
        label: "Yay".to_string(),
        depends_on: Vec::new(),
        kind: TaskKind::Command(CommandTask {
            program: bin_dir.join("yay").display().to_string(),
            args: vec!["-Syu".to_string(), "--noconfirm".to_string()],
            mode: None,
            command_candidates: Vec::new(),
            pre_commands: Vec::new(),
            report_commands: Vec::new(),
            report_patterns: Vec::new(),
            report_scoped_deltas: Vec::new(),
            policy_key: "system_update".to_string(),
            requires_elevation: false,
            needs_sudo_session: false,
            interactive: false,
            external_window: false,
            shell: false,
            windows_bridge: false,
            report_parser: Some(BuiltinReportParser::Yay),
            plain_header: None,
            plain_start: None,
            success_details: Vec::new(),
            external_manager_skip: false,
            result_protocol: None,
        }),
        category: "system".to_string(),
        resource_locks: BTreeSet::new(),
    };
    let TaskKind::Command(cmd) = &spec.kind else {
        panic!("expected command task");
    };

    let result = run_command_task(&ctx, &spec, cmd).expect("task result");

    assert_eq!(result.status, TaskStatus::Failed);
    assert!(result.details.iter().any(|detail| {
        detail.contains("automatic mutation is not safe")
            && detail.contains("unsatisfied dependency constraint: bridge requires engine=1.0")
    }));
    assert_eq!(fs::read(source_dir.join("artifact")).unwrap(), b"cached");
    let command_log = fs::read_to_string(&log_file).unwrap();
    assert_eq!(command_log.lines().count(), 1, "{command_log}");
    assert!(
        command_log.contains("yay -Syu --noconfirm"),
        "{command_log}"
    );

    let yay_section = result
        .report_sections
        .iter()
        .find(|section| section.key == "yay_packages")
        .expect("original yay package report should be preserved");
    let names = yay_section
        .rows
        .iter()
        .map(|row| row.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        vec!["core/engine", "aur/source-demo-bin", "aur/other-source-bin"]
    );
    for row in &yay_section.rows {
        assert_eq!(row.status, TaskReportStatus::Blocked);
        assert_eq!(
            row.note.as_deref(),
            Some("listed before failed transaction; update not confirmed")
        );
    }

    let recovery_rows = result
        .report_sections
        .iter()
        .find(|section| section.key == "package_recovery")
        .expect("package recovery section")
        .rows
        .iter()
        .collect::<Vec<_>>();
    assert!(
        recovery_rows
            .iter()
            .any(|row| row.name == "other-source-bin"
                && row.status == TaskReportStatus::Info
                && row
                    .note
                    .as_deref()
                    .is_some_and(|note| note.contains("source/checksum drift"))),
        "{recovery_rows:?}"
    );
    assert!(
        recovery_rows
            .iter()
            .any(|row| row.status == TaskReportStatus::Blocked
                && row.note.as_deref().is_some_and(|note| note
                    .contains("unsatisfied dependency constraint: bridge requires engine=1.0"))),
        "{recovery_rows:?}"
    );
}
