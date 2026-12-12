//! Diagnostic cost and output contracts use isolated synthetic roots only.
use std::fs;
use std::path::Path;
use std::process::Command;

use dev_cache::root::RootHandle;

fn command(home: &Path, root: &RootHandle) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dev-cache"));
    command
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/nonexistent")
        .current_dir(home)
        .arg("--root")
        .arg(&root.root)
        .args(["--mode", "on", "--json"]);
    for name in ["WSL_DISTRO_NAME", "WSL_INTEROP", "COMPUTERNAME"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

#[test]
fn default_status_is_explicitly_unaudited_and_full_status_retains_catalog_audit() {
    let temp = tempfile::tempdir().unwrap();
    let root = RootHandle::initialize(&temp.path().join("cache-root")).unwrap();
    fs::write(root.control().join("resources/invalid.json"), b"not JSON").unwrap();
    let regular = command(temp.path(), &root).arg("status").output().unwrap();
    assert!(
        regular.status.success(),
        "{}",
        String::from_utf8_lossy(&regular.stderr)
    );
    let status: serde_json::Value = serde_json::from_slice(&regular.stdout).unwrap();
    assert_eq!(status["maintenance_scope"], "not_observed");
    assert!(status["maintenance"].is_null());
    let implicit = command(temp.path(), &root).output().unwrap();
    let implicit: serde_json::Value = serde_json::from_slice(&implicit.stdout).unwrap();
    assert_eq!(implicit, status);
    let full = command(temp.path(), &root)
        .args(["status", "--full"])
        .output()
        .unwrap();
    assert!(full.status.success());
    let full: serde_json::Value = serde_json::from_slice(&full.stdout).unwrap();
    assert_eq!(full["maintenance_scope"], "full");
    assert_eq!(
        full["maintenance"]["catalog_issues"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let doctor = command(temp.path(), &root).arg("doctor").output().unwrap();
    assert_eq!(doctor.status.code(), Some(1));
    let doctor: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    let maintenance = doctor["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "maintenance")
        .unwrap();
    assert_eq!(maintenance["ok"], false);
    assert_eq!(maintenance["status"], doctor["status"]["maintenance"]);
    assert_eq!(doctor["status"]["maintenance_scope"], "full");
}

fn assert_automatic_maintenance_observation(
    home: &Path,
    root: &RootHandle,
    recorded: serde_json::Value,
    observation_error: Option<&str>,
    healthy: bool,
) {
    let data = home.join("data");
    let intercept = data.join("dev-cache/intercepts");
    fs::create_dir_all(&intercept).unwrap();
    let run = |args: &[&str], status: i32| {
        let output = command(home, root)
            .env("XDG_DATA_HOME", &data)
            .env("LOCALAPPDATA", &data)
            .env("PATH", &intercept)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };

    let full = run(&["status", "--full"], 0);
    let maintenance = &full["maintenance"];
    assert_eq!(full["maintenance_scope"], "full");
    assert_eq!(maintenance["last_automatic"], recorded);
    assert_eq!(
        maintenance.get("last_automatic_error"),
        observation_error.map(serde_json::Value::from).as_ref()
    );

    let doctor = run(&["doctor"], i32::from(!healthy));
    let checks = doctor["checks"].as_array().unwrap();
    let check = checks
        .iter()
        .find(|check| check["name"] == "maintenance")
        .unwrap();
    assert_eq!(check["ok"], healthy);
    assert_eq!(&check["status"], maintenance);
    assert_eq!(&doctor["status"]["maintenance"], maintenance);

    let light = run(&["status"], 0);
    assert_eq!(light["maintenance_scope"], "not_observed");
    assert!(light["maintenance"].is_null());
}

#[test]
fn last_automatic_gc_observation_distinguishes_absent_and_malformed_records() {
    use serde_json::{json, Value};

    let temp = tempfile::tempdir().unwrap();
    let root = RootHandle::initialize(&temp.path().join("cache-root")).unwrap();
    let marker = root.control().join("last-automatic-gc.json");
    assert_automatic_maintenance_observation(temp.path(), &root, Value::Null, None, true);
    assert!(!marker.exists());

    for (record, healthy) in [
        (json!({"schema_version": 1, "complete": true}), true),
        (json!({"schema_version": 1, "complete": false}), false),
        (
            json!({"schema_version": 1, "complete": false, "error": "recorded prior failure"}),
            false,
        ),
    ] {
        let bytes = serde_json::to_vec(&record).unwrap();
        fs::write(&marker, &bytes).unwrap();
        assert_automatic_maintenance_observation(temp.path(), &root, record, None, healthy);
        assert_eq!(fs::read(&marker).unwrap(), bytes);
    }

    for bytes in [b"".as_slice(), b"{\"schema_version\":1,\"complete\":"] {
        fs::write(&marker, bytes).unwrap();
        assert_automatic_maintenance_observation(
            temp.path(),
            &root,
            Value::Null,
            Some("malformed"),
            false,
        );
        assert_eq!(fs::read(&marker).unwrap(), bytes);
    }

    fs::remove_file(&marker).unwrap();
    fs::create_dir(&marker).unwrap();
    assert!(fs::read(&marker).is_err());
    assert_automatic_maintenance_observation(
        temp.path(),
        &root,
        Value::Null,
        Some("unreadable"),
        false,
    );
    assert!(marker.is_dir());
}

#[cfg(unix)]
#[test]
fn last_automatic_gc_observation_reports_permission_denied_without_repair() {
    use std::io::ErrorKind;
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let root = RootHandle::initialize(&temp.path().join("cache-root")).unwrap();
    let marker = root.control().join("last-automatic-gc.json");
    let bytes = b"{\"schema_version\":1,\"complete\":true}";
    fs::write(&marker, bytes).unwrap();
    let permissions = fs::metadata(&marker).unwrap().permissions();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o000)).unwrap();
    // A process with DAC override can still read a mode-zero file.
    if let Err(error) = fs::read(&marker) {
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert_automatic_maintenance_observation(
            temp.path(),
            &root,
            serde_json::Value::Null,
            Some("unreadable"),
            false,
        );
        assert_eq!(
            fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
            0
        );
    }
    fs::set_permissions(&marker, permissions).unwrap();
    assert_eq!(fs::read(&marker).unwrap(), bytes);
    assert_automatic_maintenance_observation(
        temp.path(),
        &root,
        serde_json::from_slice(bytes).unwrap(),
        None,
        true,
    );
}

#[cfg(unix)]
#[test]
fn diagnostics_match_missing_intercepts_only_by_literal_path() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let data = temp.path().join("data");
    let root = RootHandle::initialize(&temp.path().join("cache-root")).unwrap();
    let intercept = data.join("dev-cache/intercepts");
    let unrelated = temp.path().join("removed-bin");
    let other = temp.path().join("also-removed-bin");
    let ordinary = temp.path().join("ordinary-bin");
    let alias = temp.path().join("intercept-alias");
    let profile = home.join(".profile");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&ordinary).unwrap();

    let check = |entries: Option<&[&Path]>, state: &str, occurrences: usize| {
        let active = state == "active";
        let run = |subcommand: &str| {
            let mut command = command(&home, &root);
            command.arg(subcommand).env("XDG_DATA_HOME", &data);
            if let Some(entries) = entries {
                command.env("PATH", std::env::join_paths(entries).unwrap());
            } else {
                command.env_remove("PATH");
            }
            let output = command.output().unwrap();
            let expected = if subcommand == "doctor" && !active {
                1
            } else {
                0
            };
            assert_eq!(
                output.status.code(),
                Some(expected),
                "wrong {subcommand} exit for {entries:?}"
            );
            assert!(output.stderr.is_empty(), "{output:?}");
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
        };
        let doctor = run("doctor");
        let activation = &doctor["activation"];
        assert_eq!(activation["path_state"], state, "{entries:?}");
        assert_eq!(activation["path_occurrences"], occurrences, "{entries:?}");
        let expected_files = if profile.exists() {
            serde_json::json!([profile])
        } else {
            serde_json::json!([])
        };
        assert_eq!(activation["persistent_activation_files"], expected_files);
        assert_eq!(doctor["status"]["routing_complete"], active);
        assert_eq!(run("status")["routing_complete"], active);
    };

    check(Some(&[&unrelated]), "persistent_configuration_missing", 0);
    fs::write(
        &profile,
        format!("export PATH=\"{}:$PATH\"\n", intercept.display()),
    )
    .unwrap();
    check(Some(&[&unrelated, &other]), "stale_current_shell", 0);
    check(Some(&[]), "stale_current_shell", 0);
    check(None, "stale_current_shell", 0);
    check(Some(&[&intercept, &unrelated]), "active", 1);
    check(Some(&[&unrelated, &intercept]), "intercept_not_first", 1);
    check(
        Some(&[&intercept, &intercept]),
        "duplicate_intercept_path",
        2,
    );

    fs::create_dir_all(&intercept).unwrap();
    std::os::unix::fs::symlink(&intercept, &alias).unwrap();
    check(Some(&[&alias, &unrelated]), "active", 1);
    check(Some(&[&ordinary, &alias]), "intercept_not_first", 1);
    check(Some(&[&alias, &intercept]), "duplicate_intercept_path", 2);
}

#[cfg(unix)]
#[test]
fn status_and_doctor_observe_each_native_command_once_per_invocation() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let root = RootHandle::initialize(&temp.path().join("cache-root")).unwrap();
    let bin = temp.path().join("tools");
    let log = temp.path().join("native-observations");
    let goenv = temp.path().join("go-env");
    fs::create_dir(&bin).unwrap();
    fs::write(&goenv, "GOMODCACHE=/fixture-only-configured-module-cache\n").unwrap();
    let stub = r#"#!/bin/sh
set -eu
name="${0##*/}"
printf '%s %s\n' "$name" "$*" >> "$PROBE_LOG"
case "$name:$*" in
    'bun:--version') if [ "$MODE" = changed ]; then printf '0.9.0\n'; else printf '1.2.7\n'; fi ;;
    'meson:--version') if [ "$MODE" = changed ]; then printf '9.2.0\n'; exit 14; else printf '1.5.7\n'; fi ;;
    'yarn:--version') if [ "$MODE" = changed ]; then printf '1.22.9\n\377\n'; else printf 'Yarn fixture\n1.22.9\n'; fi ;;
    'uv:--version') printf 'uv 0.8.9\n' ;;
    'go:version') printf 'go version go1.26.8 linux/amd64\n' ;;
    'go:env GOENV') printf '%s\n' "$GO_FIXTURE_ENV" ;;
    *) exit 91 ;;
esac
"#;
    for name in ["bun", "meson", "yarn", "uv", "go"] {
        let path = bin.join(name);
        fs::write(&path, stub).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for (args, mode) in [
        (&["status"][..], "steady"),
        (&[][..], "steady"),
        (&["status", "--full"][..], "steady"),
        (&["doctor"][..], "changed"),
        (&["status"][..], "steady"),
    ] {
        fs::write(&log, "").unwrap();
        let output = command(temp.path(), &root)
            .args(args)
            .env("PATH", &bin)
            .env("PROBE_LOG", &log)
            .env("MODE", mode)
            .env("GO_FIXTURE_ENV", &goenv)
            .output()
            .unwrap();
        let doctor = args == ["doctor"];
        assert_eq!(output.status.code(), Some(i32::from(doctor)), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let status = if doctor { &report["status"] } else { &report };
        let versions = &status["adapter_versions"];
        assert_eq!(versions["go"], "go version go1.26.8 linux/amd64");
        assert_eq!(versions["uv"], "uv 0.8.9");
        assert!(status["override_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason.as_str().unwrap().starts_with("go:GOMODCACHE:")));
        if mode == "changed" {
            assert_eq!(versions["bun"], "0.9.0");
            assert!(versions["meson"].is_null());
            assert_eq!(versions["yarn"], "1.22.9");
            for name in ["bun", "meson", "yarn"] {
                assert!(report["adapter_classifications"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| {
                        entry["adapter"] == name && entry["state"] == "unsupported_version"
                    }));
            }
        } else {
            assert_eq!(versions["bun"], "1.2.7");
            assert_eq!(versions["meson"], "1.5.7");
            assert_eq!(versions["yarn"], "Yarn fixture");
        }
        let log = fs::read_to_string(&log).unwrap();
        let mut probes: Vec<_> = log.lines().collect();
        probes.sort_unstable();
        assert_eq!(
            probes,
            [
                "bun --version",
                "go env GOENV",
                "go version",
                "meson --version",
                "uv --version",
                "yarn --version",
            ],
            "{args:?} mode={mode}"
        );
    }
}

#[cfg(unix)]
#[test]
fn diagnostic_cargo_version_uses_one_no_install_observation() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let root = RootHandle::initialize(&temp.path().join("cache-root")).unwrap();
    let tools = temp.path().join("tools");
    let sysroot = temp.path().join("sysroot");
    fs::create_dir(&tools).unwrap();
    fs::create_dir(&sysroot).unwrap();
    let manifest = temp.path().join("Cargo.toml");
    fs::write(&manifest, "[workspace]\n").unwrap();
    let config = temp.path().join("config.toml");
    let log = temp.path().join("cargo-argv");
    for (name, script) in [
        (
            "cargo",
            r#"#!/bin/sh
set -eu
printf '%s|%s|%s\n' "$*" "${RUSTUP_AUTO_INSTALL-unset}" "${DEV_CACHE_MODE-unset}" >> "$PROBE_LOG"
test "${RUSTUP_AUTO_INSTALL-}" = 0
test "${DEV_CACHE_MODE-}" = off
case "$*" in
  --version)
    case "$VERSION" in
      oversized) printf 'cargo 1.92.0 (fixture)\n%65537s' x ;;
      failed) printf 'cargo 1.92.0 (fixture)\n'; exit 17 ;;
      *) printf 'cargo %s (fixture)\n' "$VERSION" ;;
    esac ;;
  'locate-project --workspace --message-format=json') printf '%s\n' "$LOCATED_WORKSPACE" ;;
  '--version --verbose') printf 'cargo %s (fixture)\ncommit-hash: fixture\n' "$VERSION" ;;
  *) exit 91 ;;
esac
"#,
        ),
        (
            "rustc",
            r#"#!/bin/sh
set -eu
test "$RUSTUP_AUTO_INSTALL" = 0
test "$DEV_CACHE_MODE" = off
case "$*" in
  '--version --verbose') printf 'rustc 1.92.0 (fixture)\ncommit-hash: fixture\nhost: fixture-unknown-linux-gnu\n' ;;
  '--print sysroot') printf '%s\n' "$FIXTURE_SYSROOT" ;;
  *) exit 92 ;;
esac
"#,
        ),
    ] {
        let path = tools.join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let located = serde_json::json!({"root": manifest}).to_string();
    for (subcommand, final_outputs, version, supported) in [
        ("status", false, "1.92.0", false),
        ("status", true, "1.92.0", true),
        ("doctor", true, "1.92.0", true),
        ("status", true, "1.90.0", false),
        ("status", true, "unknown", false),
        ("doctor", true, "oversized", false),
        ("status", true, "failed", false),
    ] {
        let mut settings = dev_cache::config::Config {
            root: Some(root.root.clone()),
            ..Default::default()
        };
        settings.cargo.final_outputs = final_outputs;
        settings.write_atomic(&config).unwrap();
        fs::write(&log, "").unwrap();
        let output = command(temp.path(), &root)
            .arg("--config")
            .arg(&config)
            .arg(subcommand)
            .env("PATH", &tools)
            .env("RUSTUP_AUTO_INSTALL", "1")
            .env("DEV_CACHE_MODE", "on")
            .env("PROBE_LOG", &log)
            .env("VERSION", version)
            .env("LOCATED_WORKSPACE", &located)
            .env("FIXTURE_SYSROOT", &sysroot)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(i32::from(subcommand == "doctor")),
            "{output:?}"
        );
        assert!(output.stderr.is_empty(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let status = if subcommand == "doctor" {
            &report["status"]
        } else {
            &report
        };
        let args = fs::read_to_string(&log).unwrap();
        let displayed = &status["adapter_versions"]["cargo"];
        if matches!(version, "oversized" | "failed") {
            assert!(displayed.is_null(), "{args}");
        } else {
            assert_eq!(displayed, &format!("cargo {version} (fixture)"), "{args}");
        }
        if final_outputs && !supported {
            let expected_reason = if version == "1.90.0" {
                "Cargo 1.91 or newer is required"
            } else {
                "Cargo version unavailable or unrecognized"
            };
            assert!(status["abstentions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason.as_str().unwrap().ends_with(expected_reason)));
        }
        let mut expected = vec!["--version|0|off"];
        if supported {
            expected.extend([
                "locate-project --workspace --message-format=json|0|off",
                "--version --verbose|0|off",
            ]);
            let prefix = root.platform_root.join("outputs/cargo");
            let paths = status["effective_paths"]["cargo"].as_array().unwrap();
            let retained = paths
                .iter()
                .filter_map(|path| path.as_str())
                .map(Path::new)
                .find(|path| path.starts_with(&prefix))
                .expect("retained output route");
            assert!(!retained.exists());
        }
        assert_eq!(
            args.lines().collect::<Vec<_>>(),
            expected,
            "{subcommand}: {args}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn diagnostics_read_each_owned_intercept_once_per_invocation() {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};

    let temp = tempfile::tempdir().unwrap();
    let root = RootHandle::initialize(&temp.path().join("cache-root")).unwrap();
    let data = temp.path().join("data");
    let intercepts = data.join("dev-cache/intercepts");
    let native = temp.path().join("native");
    fs::create_dir_all(&intercepts).unwrap();
    fs::create_dir(&native).unwrap();
    let target = intercepts.join("bun");
    let payload = b"#!/bin/sh\nexit 90\n";
    fs::write(&target, payload).unwrap();
    fs::write(native.join("bun"), b"#!/bin/sh\nprintf '1.2.7\\n'\n").unwrap();
    for executable in [&target, &native.join("bun")] {
        fs::set_permissions(executable, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let digest = blake3::hash(payload).to_hex().to_string();
    fs::write(
        intercepts.join("bun.dev-cache-intercept.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "kind": "bun-intercept",
            "target": target,
            "digest": digest,
            "created_unix": 1,
        }))
        .unwrap(),
    )
    .unwrap();
    // Only the first native executable is probed for its version. Reads
    // further down PATH here come from checking for stale intercept copies.
    let later = temp.path().join("later");
    fs::create_dir(&later).unwrap();
    let candidate = later.join("bun");
    let check = |args: &[&str], expected: &str, expect_read: bool| {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        let mut watch = unsafe { fs::File::from_raw_fd(fd) };
        let add_watch = |file: &Path| {
            let path = CString::new(file.as_os_str().as_bytes()).unwrap();
            let wd = unsafe {
                libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_ACCESS | libc::IN_CLOSE_NOWRITE)
            };
            assert!(wd >= 0, "{}", std::io::Error::last_os_error());
            wd
        };
        let canonical_wd = add_watch(&target);
        let later_wd = add_watch(&candidate);
        let output = command(temp.path(), &root)
            .env("XDG_DATA_HOME", &data)
            .env(
                "PATH",
                std::env::join_paths([&intercepts, &native, &later]).unwrap(),
            )
            .args(args)
            .output()
            .unwrap();
        let routed = expected == "routed";
        let doctor = args == ["doctor"];
        assert_eq!(
            output.status.code(),
            Some(i32::from(doctor && !routed)),
            "{output:?}"
        );
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        if doctor {
            let entry = result["activation"]["entrypoints"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["command"] == "bun")
                .unwrap();
            assert_eq!(entry["owned"], true);
            assert_eq!(entry["intercept_digest"], digest);
            assert_eq!(entry["state"], expected);
        } else {
            assert_eq!(result["routing_complete"], routed);
        }
        let mut events = [0_u8; 4096];
        let len = watch.read(&mut events).unwrap();
        let mut candidate_read = false;
        let mut read = false;
        let mut reads = 0;
        // A watch on the file has no variable-length event name.
        let (events, remainder) = events[..len].as_chunks::<{ size_of::<libc::inotify_event>() }>();
        assert!(remainder.is_empty());
        for event in events {
            let mask = u32::from_ne_bytes(event[4..8].try_into().unwrap());
            let wd = i32::from_ne_bytes(event[..4].try_into().unwrap());
            if wd == later_wd {
                candidate_read |= mask & libc::IN_ACCESS != 0;
                continue;
            }
            assert_eq!(wd, canonical_wd);
            if mask & libc::IN_ACCESS != 0 {
                read = true;
            }
            if mask & libc::IN_CLOSE_NOWRITE != 0 {
                reads += usize::from(read);
                read = false;
            }
        }
        assert_eq!(reads, 1, "{args:?}");
        assert_eq!(candidate_read, expect_read, "{args:?}: {expected}");
    };
    let run = |bytes: &[u8], state: &str, read: bool| {
        fs::write(&candidate, bytes).unwrap();
        fs::set_permissions(&candidate, fs::Permissions::from_mode(0o755)).unwrap();
        for args in [&["status"][..], &["doctor"][..]] {
            check(args, state, read);
        }
    };
    run(b"different length", "routed", false);
    run(b"#!/bin/sh\nexit 91\n", "routed", true);
    run(payload, "stale_intercept_precedence", true);
    fs::write(later.join("bun.dev-cache-intercept.json"), "{}").unwrap();
    run(
        b"changed since activation",
        "stale_intercept_precedence",
        false,
    );
}

#[cfg(unix)]
#[test]
fn lightweight_status_and_path_never_open_an_unrelated_catalog_fifo() {
    use std::time::Duration;
    use wait_timeout::ChildExt;
    let temp = tempfile::tempdir().unwrap();
    let root = RootHandle::initialize(&temp.path().join("cache-root")).unwrap();
    let fifo = root.control().join("resources/unrelated.json");
    let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(status.success());
    for args in [&["status"][..], &["path", "cargo"], &["path", "npm"]] {
        let mut child = command(temp.path(), &root)
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let finished = child.wait_timeout(Duration::from_secs(5)).unwrap();
        if finished.is_none() {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        assert!(
            finished.is_some_and(|status| status.success()),
            "{args:?} inspected an unrelated blocking catalog record"
        );
    }
    assert!(fs::symlink_metadata(fifo).is_ok());
}

#[test]
fn report_has_consistent_categories_one_document_and_stderr_progress() {
    let temp = tempfile::tempdir().unwrap();
    let root = RootHandle::initialize(&temp.path().join("cache-root")).unwrap();
    fs::write(root.shared().join("payload"), b"cache").unwrap();
    fs::write(root.repos().join("payload"), b"workspace").unwrap();
    fs::write(root.artifacts().join("payload"), b"artifact").unwrap();
    fs::create_dir_all(root.platform_root.join("artifacts/metadata")).unwrap();
    fs::write(
        root.platform_root.join("artifacts/metadata/payload"),
        b"metadata",
    )
    .unwrap();
    let output = command(temp.path(), &root).arg("report").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["complete"], true);
    assert_eq!(report["cancelled"], false);
    assert_eq!(report["repos_bytes"], 9);
    assert_eq!(report["shared_bytes"], 5);
    assert_eq!(report["artifacts_bytes"], 8);
    assert_eq!(report["other_bytes"], 8);
    assert_eq!(report["bytes"], 30);
    assert!(String::from_utf8_lossy(&output.stderr).contains("scanning cache sizes"));
}
