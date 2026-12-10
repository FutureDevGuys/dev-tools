use assert_cmd::Command;
use std::{
    fs,
    path::Path,
    process::{Output, Stdio},
    time::Duration,
};
use tempfile::TempDir;

const CONFIG: &str = r#"[updaters]
run_all_detected = false
include = ["local/refresh", "local/report"]
catalogs = ["catalog.toml"]
"#;

const REFRESH: &str = r#"
[tasks."local/refresh"]
command = "fixture-provider-never-dispatched"
depends_on = ["local/report"]
"#;

const REPORT: &str = r#"
[tasks."local/report"]
command = "fixture-provider-never-dispatched"
"#;

fn validate(catalog_text: &str, inline: &str, strict: bool) -> Output {
    let fixture = TempDir::new().unwrap();
    let root = fixture.path();
    let empty = root.join("empty");
    fs::create_dir(&empty).unwrap();
    let config = root.join("config.toml");
    let catalog = root.join("catalog.toml");
    let config_text = format!("{CONFIG}{inline}");
    fs::write(&config, &config_text).unwrap();
    fs::write(&catalog, catalog_text).unwrap();
    let modified = |path: &Path| fs::metadata(path).unwrap().modified().unwrap();
    let paths = [root, &empty, &config, &catalog];
    let before = paths.map(modified);

    let mut process = std::process::Command::new(env!("CARGO_BIN_EXE_update-all"));
    // No installed provider, privilege tool, or caller configuration is available.
    process.env_clear().current_dir(root).stdin(Stdio::null());
    for variable in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TMPDIR",
        "TEMP",
        "TMP",
        "PATH",
    ] {
        process.env(variable, &empty);
    }
    process.args(["config", "validate", "--path"]).arg(&config);
    if strict {
        process.arg("--strict");
    }
    let output = Command::from_std(process)
        .timeout(Duration::from_secs(10))
        .output()
        .unwrap();

    // Validation must not rewrite either input or create run/cache/provider state.
    assert_eq!(paths.map(modified), before);
    assert_eq!(fs::read_to_string(&config).unwrap(), config_text);
    assert_eq!(fs::read_to_string(&catalog).unwrap(), catalog_text);
    assert_eq!(fs::read_dir(root).unwrap().count(), 3);
    assert_eq!(fs::read_dir(empty).unwrap().count(), 0);
    output
}

fn assert_invalid(output: Output, diagnostics: &[&str]) {
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    for diagnostic in diagnostics {
        assert!(stderr.contains(diagnostic), "{stderr}");
    }
}

fn assert_valid(output: Output) {
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("Config OK"));
}

#[test]
fn config_validation_rejects_a_mixed_ordering_and_health_catalog_cycle() {
    let cycle = format!("{REFRESH}{REPORT}after = [\"local/refresh\"]\n");
    for strict in [true, false] {
        assert_invalid(
            validate(&cycle, "", strict),
            &["cycle", "local/refresh", "local/report"],
        );
    }
}

#[test]
fn config_validation_checks_category_cycles_across_external_and_inline_tasks() {
    let catalog = format!("{REFRESH}category = \"fixture-preparation\"\n");
    let inline_report = format!(
        "{}after = [\"fixture-preparation\"]\n",
        REPORT.replace("[tasks.", "[updaters.tasks.")
    );
    assert_invalid(
        validate(&catalog, &inline_report, true),
        &["cycle", "local/refresh", "local/report"],
    );
}

#[test]
fn config_validation_accepts_ordering_and_health_edges_in_the_same_direction() {
    let acyclic = format!("{REFRESH}after = [\"local/report\"]\n{REPORT}");
    for strict in [true, false] {
        assert_valid(validate(&acyclic, "", strict));
    }
}

#[test]
fn config_validation_does_not_order_on_presence_or_a_self_only_category() {
    let acyclic = format!(
        "{REFRESH}{REPORT}category = \"fixture-report\"\nafter = [\"fixture-report\"]\nrequires_selected_any = [\"local/refresh\"]\n"
    );
    for strict in [true, false] {
        assert_valid(validate(&acyclic, "", strict));
    }
}

#[test]
fn config_validation_preserves_unknown_reference_diagnostics() {
    let unknown = format!(
        "{}{REPORT}",
        REFRESH.replace("local/report", "local/missing")
    );
    for strict in [true, false] {
        assert_invalid(
            validate(&unknown, "", strict),
            &[
                "local/refresh.depends_on",
                "references unknown task selector 'local/missing'",
            ],
        );
    }
}
