use std::process::Command;

#[cfg(target_os = "linux")]
fn provider_failure_json(script: &[u8]) -> String {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join(".agents")).unwrap();
    std::fs::write(
        home.path().join(".agents/skills-lock.json"),
        br#"{"version":3,"skills":{}}"#,
    )
    .unwrap();
    let provider = home.path().join("invalid-provider");
    std::fs::write(&provider, script).unwrap();
    std::fs::set_permissions(&provider, std::fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_skills-sync"))
        .env_clear()
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .env("PATH", "/nonexistent")
        .current_dir(home.path())
        .args(["status", "--global", "--json", "--skills-cmd"])
        .arg(format!("{} secret-fixture-argument", provider.display()))
        .output()
        .unwrap();
    assert!(!output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    value["errors"].to_string()
}

#[cfg(target_os = "linux")]
#[test]
fn provider_exit_error_json_preserves_status_without_command_arguments() {
    let text = provider_failure_json(b"#!/bin/sh\nexit 7\n");
    assert!(text.contains("skills list -g --json failed"), "{text}");
    assert!(text.contains("exit status: 7"), "{text}");
    assert!(!text.contains("secret-fixture-argument"));
}

#[cfg(target_os = "linux")]
#[test]
fn provider_signal_error_json_does_not_invent_exit_code() {
    let text = provider_failure_json(b"#!/bin/sh\nkill -TERM $$\n");
    assert!(text.contains("skills list -g --json failed"), "{text}");
    assert!(text.contains("signal: 15"), "{text}");
    assert!(!text.contains("exit status"), "{text}");
    assert!(!text.contains("secret-fixture-argument"));
}

#[cfg(target_os = "linux")]
#[test]
fn provider_missing_interpreter_json_preserves_safe_os_cause() {
    let text = provider_failure_json(b"#!/nonexistent/skills-sync-fixture-interpreter\n");
    assert!(text.contains("NotFound"), "{text}");
    assert!(text.contains("os error 2"), "{text}");
    assert!(!text.contains("secret-fixture-argument"), "{text}");
    assert!(!text.contains("skills-sync-fixture-interpreter"), "{text}");
}

#[cfg(target_os = "linux")]
fn repair_result(home: &std::path::Path, mode: &str, dry_run: bool) -> serde_json::Value {
    // A native empty-inventory fixture: printf ignores the appended list argv.
    // No package runner, network access or user skill inventory is involved.
    let mut command = Command::new(env!("CARGO_BIN_EXE_skills-sync"));
    command
        .env_clear()
        .env("HOME", home)
        .env("TMPDIR", home)
        .env("PATH", "/nonexistent")
        .current_dir(home)
        .args([
            mode,
            "--global",
            "--json",
            "--skills-cmd",
            "/usr/bin/printf '[]'",
        ]);
    if dry_run {
        command.arg("--dry-run");
    }
    let output = command.output().unwrap();
    assert!(output.status.success(), "{mode}: {:?}", output);
    assert!(output.stderr.is_empty(), "{mode}: {:?}", output.stderr);
    serde_json::from_slice(&output.stdout).unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn repair_preserves_doctor_dry_run_without_creating_state() {
    let home = tempfile::tempdir().unwrap();
    let legacy = repair_result(home.path(), "doctor", true);
    assert_eq!(legacy["command"], "doctor");
    assert_eq!(legacy["planned_lock_repairs"].as_array().unwrap().len(), 1);
    let explicit = repair_result(home.path(), "repair", true);
    assert_eq!(explicit, legacy);
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn repair_applies_existing_lock_workflow_and_repeats_without_repair() {
    let home = tempfile::tempdir().unwrap();
    let applied = repair_result(home.path(), "repair", false);
    assert_eq!(applied["planned_lock_repairs"].as_array().unwrap().len(), 1);
    let lock = home.path().join(".agents/skills-lock.json");
    let bytes = std::fs::read(&lock).unwrap();
    let repeated = repair_result(home.path(), "repair", false);
    assert!(repeated["planned_lock_repairs"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(std::fs::read(&lock).unwrap(), bytes);
    assert_eq!(repair_result(home.path(), "doctor", false), repeated);
}

#[cfg(target_os = "linux")]
fn malformed_lock_case(args: &[&str], linked: bool, dry_run: bool, json: bool) {
    use std::{fs, os::unix::fs::symlink};

    let home = tempfile::tempdir().unwrap();
    let agents = home.path().join(".agents");
    fs::create_dir(&agents).unwrap();
    let lock = agents.join("skills-lock.json");
    let contents = br#"{"version":3,"skills":{"still-recoverable":"#;
    let data = if linked {
        symlink("my-lock.json", &lock).unwrap();
        agents.join("my-lock.json")
    } else {
        lock.clone()
    };
    fs::write(&data, contents).unwrap();
    // This provider visibly records even an inventory read and otherwise succeeds.
    fs::write(
        home.path().join("provider.sh"),
        ": > provider-called\nprintf '[]'\n",
    )
    .unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_skills-sync"));
    command
        .env_clear()
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .env("PATH", "/nonexistent")
        .current_dir(home.path())
        .args(args)
        .args(["--global", "--skills-cmd", "/bin/sh ./provider.sh"]);
    if dry_run {
        command.arg("--dry-run");
    }
    if json {
        command.arg("--json");
    }
    let output = command.output().unwrap();
    assert_eq!(
        fs::read(&data).unwrap(),
        contents,
        "{args:?} changed the lock"
    );
    if linked {
        assert_eq!(
            fs::read_link(&lock).unwrap(),
            std::path::Path::new("my-lock.json")
        );
    }
    assert!(
        !home.path().join("provider-called").exists(),
        "{args:?} ran the provider"
    );
    assert!(
        !output.status.success(),
        "{args:?} reported success: {output:?}"
    );
    let path = lock.to_str().unwrap();
    if json {
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            result["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|error| error.as_str().is_some_and(|message| message.contains(path))),
            "{result}"
        );
        assert!(
            result["planned_lock_repairs"]
                .as_array()
                .unwrap()
                .is_empty(),
            "{result}"
        );
    } else {
        let diagnostic = String::from_utf8(output.stderr).unwrap();
        assert!(diagnostic.contains(path), "{diagnostic}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn malformed_lock_refuses_all_repair_commands_without_touching_regular_or_linked_data() {
    for command in [&["repair"][..], &["doctor"][..], &["lock", "repair"][..]] {
        for linked in [false, true] {
            malformed_lock_case(command, linked, false, true);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn malformed_lock_dry_run_reports_failure_instead_of_planning_a_replacement() {
    for command in [&["repair"][..], &["doctor"][..], &["lock", "repair"][..]] {
        malformed_lock_case(command, false, true, true);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn malformed_lock_human_diagnostic_identifies_which_file_needs_repair() {
    for command in [&["repair"][..], &["doctor"][..], &["lock", "repair"][..]] {
        malformed_lock_case(command, false, false, false);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn genuinely_dangling_default_lock_still_bootstraps_without_creating_its_missing_target() {
    use std::{fs, os::unix::fs::symlink};

    let home = tempfile::tempdir().unwrap();
    let agents = home.path().join(".agents");
    fs::create_dir(&agents).unwrap();
    let lock = agents.join("skills-lock.json");
    symlink("removed-target", &lock).unwrap();

    let result = repair_result(home.path(), "repair", false);
    assert!(result["errors"].as_array().unwrap().is_empty());
    assert!(fs::symlink_metadata(&lock).unwrap().is_file());
    let bootstrapped: serde_json::Value =
        serde_json::from_slice(&fs::read(&lock).unwrap()).unwrap();
    assert_eq!(bootstrapped["skills"], serde_json::json!({}));
    assert!(!agents.join("removed-target").exists());
}

#[test]
fn completion_is_static_despite_invalid_operational_environment() {
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let output = Command::new(env!("CARGO_BIN_EXE_skills-sync"))
            .env_clear()
            .env("SKILLS_SYNC_SCOPE", "invalid")
            .env("SKILLS_SYNC_DRY_RUN", "invalid")
            .args(["completion", shell])
            .output()
            .unwrap();
        assert!(output.status.success(), "{shell}: {:?}", output.stderr);
        assert!(output.stderr.is_empty());
        let script = std::str::from_utf8(&output.stdout).unwrap();
        for token in [
            "skills-sync",
            "build-info",
            "completion",
            "doctor",
            "repair",
            "agent-link-policy",
            "command-timeout",
        ] {
            assert!(script.contains(token), "{shell}: missing {token}");
        }
    }
}

#[test]
fn completion_rejects_invalid_arguments_without_emitting_script() {
    for arguments in [
        vec!["completion"],
        vec!["completion", "unknown"],
        vec!["completion", "bash", "--json"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_skills-sync"))
            .env_clear()
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}

#[cfg(unix)]
#[test]
fn completion_bash_offers_nested_options_and_policy_values() {
    if !std::path::Path::new("/usr/bin/bash").is_file() {
        return;
    }
    let generated = Command::new(env!("CARGO_BIN_EXE_skills-sync"))
        .env_clear()
        .args(["completion", "bash"])
        .output()
        .unwrap();
    assert!(generated.status.success());
    let script = String::from_utf8(generated.stdout).unwrap();
    let probe = r#"source <(printf '%s' "$1")
read -r -a registration <<< "$(complete -p skills-sync)"
function_name=
for ((index=0; index+1<${#registration[@]}; index++)); do
    if [[ ${registration[index]} == -F ]]; then
        function_name=${registration[index+1]}
        break
    fi
done
[[ -n $function_name ]] || exit 1
COMP_WORDS=(skills-sync build-info --j)
COMP_CWORD=2
"$function_name" skills-sync --j build-info
printf '%s\n' "${COMPREPLY[@]}"
COMP_WORDS=(skills-sync lock repair --agent-link-p)
COMP_CWORD=3
"$function_name" skills-sync --agent-link-p repair
printf '%s\n' "${COMPREPLY[@]}"
COMP_WORDS=(skills-sync doctor --agent-link-policy rec)
COMP_CWORD=3
"$function_name" skills-sync rec --agent-link-policy
printf '%s\n' "${COMPREPLY[@]}"
COMP_WORDS=(skills-sync rep)
COMP_CWORD=1
"$function_name" skills-sync rep skills-sync
printf '%s\n' "${COMPREPLY[@]}"
"#;
    let output = Command::new("/usr/bin/bash")
        .env_clear()
        .env("PATH", "/nonexistent")
        .args(["--noprofile", "--norc", "-c", probe, "fixture", &script])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        b"--json\n--agent-link-policy\nreconcile\nrepair\n"
    );
}

#[test]
fn standard_build_info_subcommand_uses_the_common_product_schema() {
    let output = Command::new(env!("CARGO_BIN_EXE_skills-sync"))
        .args(["build-info", "--json"])
        .output()
        .expect("run standard build-info");
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("build-info JSON");
    assert_eq!(payload["schema"], "dev-tools-build-info-v1");
    assert_eq!(payload["product"], "skills-sync");
    assert_eq!(payload["version"], env!("CARGO_PKG_VERSION"));
    assert!(payload["source_commit"].as_str().is_some());
    assert!(payload["source_state"].as_str().is_some());
    assert!(payload["target"].as_str().is_some());
    assert!(payload["profile"].as_str().is_some());
    assert!(payload["built_unix"].as_u64().is_some());
}

#[test]
fn legacy_build_info_flag_remains_available_during_the_declared_window() {
    let output = Command::new(env!("CARGO_BIN_EXE_skills-sync"))
        .arg("--build-info")
        .output()
        .expect("run legacy build-info");
    assert!(output.status.success());
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("legacy build-info JSON");
    assert!(payload["git_commit"].as_str().is_some());
}
