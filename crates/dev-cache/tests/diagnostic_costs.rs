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
