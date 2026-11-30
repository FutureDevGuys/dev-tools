#![cfg(target_os = "linux")]

use assert_cmd::Command;
use serde_json::Value;

#[test]
fn common_check_missing_home_emits_one_json_configuration_error() {
    let output = Command::new(assert_cmd::cargo::cargo_bin!("update-all"))
        .env_clear()
        .args(["update", "check", "--json"])
        .timeout(std::time::Duration::from_secs(5))
        .assert()
        .code(2)
        .stderr("")
        .get_output()
        .stdout
        .clone();
    let result: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(result["schema"], "dev-tools-operation-result-v2");
    assert_eq!(result["operation"], "update_check");
    assert_eq!(result["changed"], false);
}

#[test]
fn common_status_observes_absence_without_initializing() {
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(assert_cmd::cargo::cargo_bin!("update-all"))
        .env_clear()
        .env("HOME", home.path())
        .env("XDG_STATE_HOME", home.path().join("state"))
        .env("PATH", "/nonexistent")
        .args(["update", "status", "--json"])
        .timeout(std::time::Duration::from_secs(5))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let result: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(result["schema"], "dev-tools-operation-result-v2");
    assert_eq!(result["installation_state"], "absent");
    assert_eq!(result["outcome"], "unknown");
    assert_eq!(result["changed"], false);
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn common_status_empty_xdg_state_home_uses_the_default_without_writes() {
    let fixture = b"external fixture, not executable";
    for (external, expected_state) in [(false, "absent"), (true, "external")] {
        let home = tempfile::tempdir().unwrap();
        let local = home.path().join(".local");
        let bin = local.join("bin");
        let public = bin.join("update-all");
        if external {
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::write(&public, fixture).unwrap();
        }

        let run = |xdg_state_home: Option<&std::path::Path>, exit_code| -> Value {
            let mut command = Command::new(assert_cmd::cargo::cargo_bin!("update-all"));
            command
                .env_clear()
                .env("HOME", home.path())
                .env("PATH", "/nonexistent")
                .current_dir(home.path())
                .args(["update", "status", "--json"])
                .timeout(std::time::Duration::from_secs(5));
            if let Some(state_home) = xdg_state_home {
                command.env("XDG_STATE_HOME", state_home);
            }
            let result = command.assert().code(exit_code).stderr("");
            serde_json::from_slice(&result.get_output().stdout).unwrap()
        };

        let default = run(None, 0);
        assert_eq!(default["installation_state"], expected_state);
        assert_eq!(default["changed"], false);
        assert_eq!(default, run(Some(&local.join("state")), 0));
        assert_eq!(default, run(Some(std::path::Path::new("")), 0));

        let relative = run(Some(std::path::Path::new("project-state")), 4);
        assert_eq!(relative["outcome"], "authority_violation");
        assert_eq!(relative["changed"], false);
        assert_eq!(
            std::fs::read_dir(home.path()).unwrap().count(),
            usize::from(external)
        );
        if external {
            assert_eq!(std::fs::read_dir(&local).unwrap().count(), 1);
            assert_eq!(std::fs::read_dir(&bin).unwrap().count(), 1);
            assert_eq!(std::fs::read(&public).unwrap(), fixture);
        }
    }
}

#[test]
fn common_status_preserves_external_command_and_emits_one_error_document() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let bin = home.path().join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let public = bin.join("update-all");
    std::fs::write(&public, b"external fixture, not executable").unwrap();
    let run = || {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin!("update-all"));
        command
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_STATE_HOME", home.path().join("state"))
            .env("PATH", "/nonexistent")
            .args(["update", "status", "--json"])
            .timeout(std::time::Duration::from_secs(5));
        command
    };
    let result: Value =
        serde_json::from_slice(&run().assert().success().get_output().stdout).unwrap();
    assert_eq!(result["outcome"], "external");
    assert_eq!(
        std::fs::read(&public).unwrap(),
        b"external fixture, not executable"
    );
    let product = home.path().join("state/dev-tools/products/update-all");
    std::fs::create_dir_all(&product).unwrap();
    std::fs::set_permissions(&product, std::fs::Permissions::from_mode(0o700)).unwrap();
    let receipt = product.join("installation-receipt-v1.json");
    std::fs::write(&receipt, b"unknown receipt").unwrap();
    let output = run()
        .assert()
        .code(4)
        .stderr("")
        .get_output()
        .stdout
        .clone();
    let result: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(result["exit_code"], 4);
    assert_eq!(result["changed"], false);
    assert_eq!(std::fs::read(&receipt).unwrap(), b"unknown receipt");
}

#[test]
fn common_status_missing_home_still_emits_json() {
    let output = Command::new(assert_cmd::cargo::cargo_bin!("update-all"))
        .env_clear()
        .args(["update", "status", "--json"])
        .timeout(std::time::Duration::from_secs(5))
        .assert()
        .code(2)
        .stderr("")
        .get_output()
        .stdout
        .clone();
    let result: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(result["exit_code"], 2);
    assert_eq!(result["changed"], false);
}

#[test]
fn common_status_human_distinguishes_absence_from_missing_release_evidence() {
    let home = tempfile::tempdir().unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("update-all"))
        .env_clear()
        .env("HOME", home.path())
        .env("XDG_STATE_HOME", home.path().join("state"))
        .env("PATH", "/nonexistent")
        .current_dir(home.path())
        .args(["update", "status"])
        .timeout(std::time::Duration::from_secs(5))
        .assert()
        .success()
        .stdout(concat!(
            "update-all update status: Unknown\n",
            "Installation: absent\n",
            "Release evidence: not cached\n",
        ))
        .stderr("");
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}
