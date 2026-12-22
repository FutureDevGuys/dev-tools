//! The commands around the guard itself, run the way a person or another tool would.
#![cfg(target_os = "linux")]

use dev_tools_conformance::{
    inspect_declared_stage, ProductDefinition, ProductLifecycle, ProductUnderTest, PUBLIC_PRODUCTS,
};
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

const PORT_GUARD: &str = env!("CARGO_BIN_EXE_port-guard");

/// The exit code, then standard output and standard error.
fn run(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(PORT_GUARD).args(args).output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    let code = output.status.code().unwrap();
    (code, text(output.stdout), text(output.stderr))
}

#[test]
fn meets_the_product_standard_as_far_as_it_claims_to() {
    let sandbox = tempfile::tempdir().unwrap();
    let definition = PUBLIC_PRODUCTS
        .into_iter()
        .find(|product| product.name == "port-guard")
        .expect("port-guard is missing from the product inventory");
    // The harness only takes released products, so check this one as if it were.
    let definition = ProductDefinition {
        lifecycle: ProductLifecycle::Current,
        ..definition
    };
    let subject = ProductUnderTest::new(definition, PORT_GUARD.into(), sandbox.path()).unwrap();
    let declared = inspect_declared_stage(&subject).unwrap();
    assert!(declared.passed_declared_stage(), "{declared:#?}");

    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let (code, script, _) = run(&["completion", shell]);
        assert!(code == 0 && script.contains("executable"), "{shell}");
    }
}

#[test]
fn doctor_reports_an_unusable_configuration_without_touching_anything() {
    let directory = tempfile::tempdir().unwrap();
    let at = |name: &str| directory.path().join(name).display().to_string();
    let (config, state) = (at("missing"), at("state"));
    let (code, report, message) =
        run(&["--config", &config, "--state", &state, "doctor", "--json"]);
    assert_eq!(code, 2);
    let report: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["schema"], "dev-tools-operation-result-v1");
    assert_eq!(report["exit_code"], 2);
    assert_eq!(report["error_kind"], "invalid_configuration");
    assert_eq!(report["healthy"], false);
    assert!(message.contains("cannot read"), "{message}");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn init_never_overwrites_a_configuration() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("port-guard.d");
    let init = || run(&["--config", config.to_str().unwrap(), "init"]);
    let (code, output, _) = init();
    assert_eq!(code, 0);
    let path = config.join("port-guard.toml");
    assert!(output.contains(path.to_str().unwrap()), "{output}");
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "others can read who is approved");
    assert_eq!(init().0, 0, "running it again with nothing changed is fine");

    fs::write(&path, "mine").unwrap();
    let (code, _, message) = init();
    assert_eq!(code, 1, "{message}");
    assert_eq!(fs::read_to_string(&path).unwrap(), "mine");
}

#[test]
fn unit_files_run_the_chosen_program() {
    for kind in [&["unit"][..], &["unit", "--nftables"]] {
        let (code, unit, _) = run(kind);
        assert_eq!(code, 0);
        assert!(unit.contains("/usr/local/bin/port-guard apply"), "{unit}");

        let elsewhere = [kind, &["--executable", "/opt/tools/port-guard"]].concat();
        let (code, unit, _) = run(&elsewhere);
        assert_eq!(code, 0);
        assert!(unit.contains("/opt/tools/port-guard apply"), "{unit}");
        assert!(!unit.contains("/usr/local/bin"), "{unit}");
    }
    for unsafe_path in [
        "port-guard",
        "/opt/my tools/port-guard",
        "/opt/%h/port-guard",
    ] {
        assert_eq!(
            run(&["unit", "--executable", unsafe_path]).0,
            2,
            "{unsafe_path}"
        );
    }
}

/// Each line closes a gap in which ports would be open. Losing one would go unnoticed
/// until the next restart.
#[test]
fn unit_files_leave_no_gap() {
    let unit = run(&["unit"]).1;
    let addition = run(&["unit", "--nftables"]).1;
    for (text, needed) in [
        (&unit, "WantedBy=sysinit.target"),
        (&unit, "Wants=network-pre.target"),
        (&unit, "Before=network-pre.target shutdown.target"),
        (&unit, "After=systemd-remount-fs.service nftables.service"),
        (&unit, "ExecStart=/usr/local/bin/port-guard apply"),
        (&addition, "After=systemd-remount-fs.service"),
        (&addition, "ExecStartPost=-/usr/local/bin/port-guard apply"),
        (&addition, "ExecReload=-/usr/local/bin/port-guard apply"),
        (&addition, "ExecStopPost=-/usr/local/bin/port-guard apply"),
    ] {
        assert!(
            text.lines().any(|line| line == needed),
            "no {needed}:\n{text}"
        );
    }
    assert!(
        !unit.lines().any(|line| line.starts_with("ExecStop")),
        "stopping the unit must not expose anything:\n{unit}"
    );
}

/// A unit that dropped these options would load something else at the next start.
#[test]
fn unit_files_keep_the_chosen_directories() {
    let options = ["--config", "/srv/guard", "--state", "/var/lib/port-guard-2"];
    for kind in [&["unit"][..], &["unit", "--nftables"]] {
        let (code, unit, _) = run(&[&options, kind].concat());
        assert_eq!(code, 0);
        let command = "port-guard --config /srv/guard --state /var/lib/port-guard-2 apply";
        assert!(unit.contains(command), "{unit}");
    }
    let (_, unit, _) = run(&[&options[..], &["unit"]].concat());
    let paths = "RequiresMountsFor=/srv/guard /usr/local/bin/port-guard /var/lib/port-guard-2\n";
    assert!(unit.contains(paths), "{unit}");
}

#[test]
fn rejects_what_it_does_not_understand() {
    for args in [
        &["bogus"][..],
        &["render", "443/tcp"],
        &["apply", "443"],
        &["build-info"],
        &["--config", "relative/path", "render"],
    ] {
        let (code, output, message) = run(args);
        assert_eq!(code, 2, "{args:?}: {output}{message}");
        assert!(output.is_empty() && !message.is_empty(), "{args:?}");
    }
}
