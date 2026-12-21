#![cfg(target_os = "linux")]
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

struct Fixture {
    directory: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            directory: tempfile::tempdir().unwrap(),
        };
        let output = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args(["--edition=2021", "--crate-name", "upstream_fixture"])
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/upstream.rs"))
            .arg("-o")
            .arg(fixture.home().join("provider"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
        fs::create_dir_all(fixture.home().join(".agents/skills/tracked")).unwrap();
        fs::write(
            fixture.home().join(".agents/skills/tracked/SKILL.md"),
            "original payload\n",
        )
        .unwrap();
        fixture.lock(&["tracked"]);
        fixture
    }
    fn home(&self) -> &Path {
        self.directory.path()
    }
    fn lock(&self, names: &[&str]) {
        let skills: serde_json::Map<String, Value> = names.iter().map(|name| ((*name).into(), json!({"source":"example/skills", "sourceType":"github", "sourceUrl":"https://github.com/example/skills.git", "skillPath":format!("skills/{name}/SKILL.md"), "skillFolderHash":"a".repeat(64)}))).collect();
        fs::write(
            self.home().join(".agents/skills-lock.json"),
            serde_json::to_vec(&json!({"version":3,"skills":skills})).unwrap(),
        )
        .unwrap();
        let alias = self.home().join(".agents/.skill-lock.json");
        if fs::symlink_metadata(&alias).is_err() {
            std::os::unix::fs::symlink("skills-lock.json", alias).unwrap();
        }
    }
    fn run(&self, args: &[&str]) -> Output {
        self.run_with_output(args, "--json")
    }
    fn run_with_output(&self, args: &[&str], format: &str) -> Output {
        self.command(args, format).output().unwrap()
    }
    fn command(&self, args: &[&str], format: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_skills-sync"));
        command
            .env_clear()
            .env("HOME", self.home())
            .env("TMPDIR", self.home())
            .env("PATH", "/nonexistent")
            .current_dir(self.home())
            .args(args)
            .args(["--global", format, "--skills-cmd"])
            .arg(self.home().join("provider"));
        command
    }
    fn payload(&self, args: &[&str]) -> Value {
        let output = self.run(args);
        assert!(output.status.success(), "{:?}", output);
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn calls(&self) -> String {
        fs::read_to_string(self.home().join("provider-calls")).unwrap()
    }
}

#[test]
fn repair_restores_explicit_agent_links_without_reinstalling_payloads() {
    let fixture = Fixture::new();
    fs::write(fixture.home().join("reject-add"), "").unwrap();
    let before = fs::read(fixture.home().join(".agents/skills/tracked/SKILL.md")).unwrap();
    let disabled = fixture.payload(&[
        "repair",
        "--adopt-policy",
        "off",
        "--link-policy",
        "off",
        "--agent-link-policy",
        "off",
        "--agent",
        "claude-code",
        "--dry-run",
    ]);
    assert!(disabled["planned_commands"].as_array().unwrap().is_empty());
    assert!(disabled["planned_agent_repairs"]
        .as_array()
        .unwrap()
        .is_empty());
    let args = [
        "repair",
        "--adopt-policy",
        "off",
        "--link-policy",
        "off",
        "--agent-link-policy",
        "reconcile",
        "--agent",
        "codex",
        "--agent",
        "claude-code",
    ];
    let preview = fixture.payload(&[&args[..], &["--dry-run"]].concat());
    assert!(preview["planned_commands"].as_array().unwrap().is_empty());
    assert_eq!(
        preview["planned_agent_repairs"].as_array().unwrap().len(),
        1
    );
    assert!(!fixture.home().join(".claude").exists());
    let applied = fixture.payload(&args);
    assert_eq!(
        applied["applied_agent_repairs"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        fs::read(fixture.home().join(".agents/skills/tracked/SKILL.md")).unwrap(),
        before
    );
    assert_eq!(
        fs::canonicalize(fixture.home().join(".claude/skills/tracked")).unwrap(),
        fs::canonicalize(fixture.home().join(".agents/skills/tracked")).unwrap()
    );
    let repeat = fixture.payload(&args);
    assert!(repeat["planned_commands"].as_array().unwrap().is_empty());
    assert!(repeat["planned_agent_repairs"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(!fixture.calls().contains("\"add\""));
    assert!(!fixture.calls().contains("\"update\""));
}

#[test]
fn sync_updates_installed_tracking_restores_missing_and_preserves_other_owners() {
    let fixture = Fixture::new();
    fixture.lock(&["tracked", "missing"]);
    let extra = fixture.home().join(".agents/skills/untracked");
    let app = fixture
        .home()
        .join(".codex/plugins/cache/example/skills/app-bundled");
    for path in [&extra, &app] {
        fs::create_dir_all(path).unwrap();
        fs::write(path.join("SKILL.md"), "unowned payload\n").unwrap();
    }
    let args = ["sync", "--agent", "codex", "--agent", "claude-code"];
    let preview = fixture.payload(&[&args[..], &["--dry-run"]].concat());
    assert!(preview["planned_commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|plan| plan["reason"] == "update"));
    assert!(!fixture.calls().contains("\"update\""));
    fixture.payload(&args);
    assert_eq!(
        fs::read_to_string(fixture.home().join(".agents/skills/tracked/SKILL.md")).unwrap(),
        "updated payload\n"
    );
    assert_eq!(
        fs::read_to_string(fixture.home().join(".agents/skills/missing/SKILL.md")).unwrap(),
        "restored payload\n"
    );
    for path in [&extra, &app] {
        assert_eq!(
            fs::read_to_string(path.join("SKILL.md")).unwrap(),
            "unowned payload\n"
        );
    }
    assert!(fixture
        .home()
        .join(".claude/skills/tracked/SKILL.md")
        .is_file());
    assert!(!fixture
        .home()
        .join(".agents/skills/new-from-source")
        .exists());
}

#[test]
fn sync_verbose_json_keeps_provider_progress_off_stdout() {
    const PROGRESS: &str = "Synthetic provider restore progress";
    let fixture = Fixture::new();
    fixture.lock(&["missing"]);
    fs::write(fixture.home().join("restore-progress"), PROGRESS).unwrap();

    let preview = fixture.payload(&["sync", "--verbose", "--dry-run"]);
    assert_eq!(preview["applied"], json!([]));
    assert!(!fixture.calls().contains("\"add\""));

    let output = fixture.run(&["sync", "--verbose"]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!("verbose JSON stdout must contain exactly one JSON document: {error}; {stdout}")
    });
    assert_eq!(report["command"], "sync");
    assert_eq!(report["applied"][0]["reason"], "restore");
    assert_eq!(report["applied"][0]["skills"], json!(["missing"]));
    assert!(!stdout.contains(PROGRESS), "{stdout}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.lines().any(|line| line == PROGRESS), "{stderr}");
    assert!(fixture.calls().contains("\"add\""));
}

#[test]
fn failed_update_stops_before_restore_or_link_mutation() {
    let fixture = Fixture::new();
    fixture.lock(&["tracked", "missing"]);
    fs::write(fixture.home().join("fail-update"), "").unwrap();
    let output = fixture.run(&["sync"]);
    assert!(!output.status.success());
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(payload["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|error| error
            .as_str()
            .unwrap()
            .contains("upstream tracked update failed")));
    assert!(!fixture.home().join(".agents/skills/missing").exists());
    assert!(!fixture.calls().contains("\"add\""));
}

#[test]
fn sync_reports_changed_hashes_and_retains_applied_updates_on_inventory_failure() {
    let fixture = Fixture::new();
    fs::write(fixture.home().join("change-hash"), "").unwrap();
    let changed = fixture.payload(&["sync"]);
    assert_eq!(
        changed["updated_skill_hashes"],
        json!([{"scope":"global","name":"tracked","before":"a".repeat(64),"after":"b".repeat(64)}])
    );
    assert!(fixture
        .payload(&["sync"])
        .get("updated_skill_hashes")
        .is_none());

    let fixture = Fixture::new();
    for flag in ["change-hash", "fail-list-after-update"] {
        fs::write(fixture.home().join(flag), "").unwrap();
    }
    let output = fixture.run(&["sync"]);
    assert!(!output.status.success());
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["applied"][0]["skills"], json!(["tracked"]));
    assert!(payload.get("updated_skill_hashes").is_none());
}

#[test]
fn detached_lock_cannot_redirect_an_upstream_update() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.home().join(".agents/.skill-lock.json")).unwrap();
    fs::write(
        fixture.home().join(".agents/.skill-lock.json"),
        b"{\"version\":3,\"skills\":{}}",
    )
    .unwrap();
    let before = fs::read(fixture.home().join(".agents/skills/tracked/SKILL.md")).unwrap();
    let output = fixture.run(&["sync"]);
    assert!(!output.status.success());
    assert!(!fixture.calls().contains("\"update\""));
    assert_eq!(
        fs::read(fixture.home().join(".agents/skills/tracked/SKILL.md")).unwrap(),
        before
    );
}

#[test]
fn old_provider_is_rejected_before_it_can_ignore_update_selection_flags() {
    let fixture = Fixture::new();
    fs::write(fixture.home().join("provider-version"), "1.0.0\n").unwrap();
    let output = fixture.run(&["sync"]);
    assert!(!output.status.success());
    assert!(!fixture.calls().contains("\"update\""));
}

fn preview_file_state(
    root: &Path,
) -> Vec<(std::path::PathBuf, fs::FileType, std::time::SystemTime)> {
    let call_log = root.join("provider-calls");
    let mut pending = vec![root.to_path_buf()];
    let mut entries = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path == call_log {
                continue;
            }
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                pending.push(path.clone());
            }
            entries.push((path, meta.file_type(), meta.modified().unwrap()));
        }
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    entries
}

#[test]
fn status_uses_the_same_xdg_config_home_for_discovery_and_explicit_agent_links() {
    let fixture = Fixture::new();
    let home = fixture.home();
    let work = home.join("work");
    let relative = work.join("relative");
    let default = home.join(".config");
    let absolute = home.join("alternate-config");
    let missing_absolute = home.join("not-created-yet");
    let env_custom = home.join("custom-skills");
    let cli_custom = Path::new("explicit/skills");
    let agents = [("amp", "agents/skills"), ("opencode", "opencode/skills")];

    // A bad XDG value must not make any of these plausible cwd-relative roots win.
    for base in [&default, &absolute, &work, &relative] {
        for (_, subdirectory) in agents {
            fs::create_dir_all(base.join(subdirectory)).unwrap();
        }
    }
    fs::create_dir_all(&env_custom).unwrap();
    fs::create_dir_all(work.join(cli_custom)).unwrap();
    fs::write(home.join("list-only"), "").unwrap();
    fs::write(home.join("provider-calls"), "").unwrap();
    let initial = preview_file_state(home);
    let canonical_dir = home.join(".agents/skills");
    let cases = [
        ("unset", None, default.as_path(), true),
        ("empty", Some(Path::new("")), default.as_path(), true),
        (
            "relative",
            Some(Path::new("relative")),
            default.as_path(),
            true,
        ),
        (
            "absolute",
            Some(absolute.as_path()),
            absolute.as_path(),
            true,
        ),
        (
            "not-created-yet",
            Some(missing_absolute.as_path()),
            missing_absolute.as_path(),
            false,
        ),
    ];
    for (index, (label, xdg, expected_config, discover_config)) in cases.into_iter().enumerate() {
        let mut command = fixture.command(
            &[
                "status",
                "--dry-run",
                "--agent",
                "amp",
                "--agent",
                "opencode",
            ],
            "--json",
        );
        command
            .current_dir(&work)
            .env("SKILLS_SYNC_AGENT_DIRS", &env_custom)
            .arg("--agent-dir")
            .arg(cli_custom);
        if let Some(xdg) = xdg {
            command.env("XDG_CONFIG_HOME", xdg);
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{label}: {output:?}");
        let payload: Value = serde_json::from_slice(&output.stdout).unwrap();

        let mut observed: Vec<_> = payload["agent_dirs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| Path::new(value.as_str().unwrap()).to_path_buf())
            .collect();
        let mut expected = vec![
            canonical_dir.clone(),
            env_custom.clone(),
            cli_custom.to_path_buf(),
        ];
        if discover_config {
            expected.extend(agents.map(|(_, subdirectory)| expected_config.join(subdirectory)));
        }
        observed.sort();
        expected.sort();
        assert_eq!(observed, expected, "{label}: discovered roots");

        let repairs = payload["planned_agent_repairs"].as_array().unwrap();
        assert_eq!(repairs.len(), agents.len(), "{label}: {repairs:?}");
        for (agent, subdirectory) in agents {
            let directory = expected_config.join(subdirectory);
            let expected = json!({
                "action": "create_missing_symlink",
                "name": "tracked",
                "agent": agent,
                "agent_dir": directory,
                "path": directory.join("tracked"),
                "target": canonical_dir.join("tracked"),
            });
            assert!(
                repairs.contains(&expected),
                "{label}: {expected} missing from {repairs:?}"
            );
        }
        assert_eq!(payload["applied_agent_repairs"], json!([]), "{label}");
        assert_eq!(
            fixture.calls(),
            "\"list\" \"-g\" \"--json\"\n".repeat(index + 1),
            "{label}"
        );
        assert_eq!(preview_file_state(home), initial, "{label}");
    }
}

#[test]
fn status_reports_the_sync_preview_without_applying_or_changing_state() {
    let fixture = Fixture::new();
    let payload_path = fixture.home().join(".agents/skills/tracked/SKILL.md");
    let lock_path = fixture.home().join(".agents/skills-lock.json");
    let alias = fixture.home().join(".agents/.skill-lock.json");
    let payload = fs::read(&payload_path).unwrap();
    let lock = fs::read(&lock_path).unwrap();
    let lock_target = fs::read_link(&alias).unwrap();
    fs::write(fixture.home().join("provider-calls"), "").unwrap();
    let before = preview_file_state(fixture.home());
    let policies = [
        "--adopt-policy",
        "off",
        "--link-policy",
        "off",
        "--agent-link-policy",
        "off",
    ];
    let mut reports = Vec::new();
    let list_call = "\"list\" \"-g\" \"--json\"\n";
    for (index, args) in [
        &["sync", "--dry-run"][..],
        &["status"][..],
        &["status", "--apply"][..],
        &["sync", "--dry-run", "--apply"][..],
    ]
    .into_iter()
    .enumerate()
    {
        let report = fixture.payload(&[args, &policies].concat());
        assert_eq!(report["applied"], json!([]), "{args:?}");
        assert_eq!(report["applied_agent_repairs"], json!([]), "{args:?}");
        assert_eq!(fixture.calls(), list_call.repeat(index + 1), "{args:?}");
        assert_eq!(preview_file_state(fixture.home()), before, "{args:?}");
        assert_eq!(fs::read(&payload_path).unwrap(), payload, "{args:?}");
        assert_eq!(fs::read(&lock_path).unwrap(), lock, "{args:?}");
        assert_eq!(fs::read_link(&alias).unwrap(), lock_target, "{args:?}");
        reports.push(report);
    }
    let sync_preview = &reports[0];
    let plan = sync_preview["planned_commands"].as_array().unwrap();
    assert_eq!(plan.len(), 1);
    assert_eq!(plan[0]["reason"], "update");
    assert_eq!(plan[0]["skills"], json!(["tracked"]));
    assert_eq!(
        plan[0]["argv"],
        json!([
            fixture.home().join("provider"),
            "update",
            "-g",
            "-y",
            "tracked"
        ])
    );
    assert_eq!(sync_preview["global_desired"][0]["name"], "tracked");
    assert_eq!(sync_preview["global_installed"][0]["name"], "tracked");
    for preview in &reports[1..] {
        for key in ["global_desired", "global_installed", "planned_commands"] {
            assert_eq!(
                preview[key], sync_preview[key],
                "{}: {key}",
                preview["command"]
            );
        }
    }
}

#[test]
fn status_warn_reports_broken_agent_links_in_the_terminal_without_applying() {
    let fixture = Fixture::new();
    fixture.lock(&[]);
    let lock = fixture.home().join(".agents/skills-lock.json");
    let installed = fixture.home().join(".agents/skills/tracked/SKILL.md");
    let link = fixture.home().join(".claude/skills/stale-link");
    let target = Path::new("missing-payload");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(target, &link).unwrap();
    fs::write(fixture.home().join("list-only"), "").unwrap();
    fs::write(fixture.home().join("provider-calls"), "").unwrap();
    let lock_bytes = fs::read(&lock).unwrap();
    let payload_bytes = fs::read(&installed).unwrap();
    let before = preview_file_state(fixture.home());
    let mut calls = 0;
    let mut status = |flags: &[&str], format: &str| {
        let args = [
            &["status", "--adopt-policy", "off", "--link-policy", "off"][..],
            flags,
        ]
        .concat();
        let output = fixture.run_with_output(&args, format);
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
        calls += 1;
        assert_eq!(
            fixture.calls(),
            "\"list\" \"-g\" \"--json\"\n".repeat(calls)
        );
        assert_eq!(preview_file_state(fixture.home()), before, "{args:?}");
        assert_eq!(fs::read(&lock).unwrap(), lock_bytes);
        assert_eq!(fs::read(&installed).unwrap(), payload_bytes);
        assert_eq!(fs::read_link(&link).unwrap().as_path(), target);
        String::from_utf8(output.stdout).unwrap()
    };

    let warn = ["--agent-link-policy", "warn"];
    let quiet = status(&[&warn[..], &["--quiet"]].concat(), "--no-color");
    assert!(quiet.is_empty(), "{quiet}");
    let report: Value = serde_json::from_str(&status(&warn, "--json")).unwrap();
    assert_eq!(report["agent_link_policy"], "warn");
    assert_eq!(report["agent_link_issues"].as_array().unwrap().len(), 1);
    assert_eq!(report["agent_link_issues"][0]["kind"], "broken_symlink");
    assert_eq!(report["agent_link_issues"][0]["name"], "stale-link");
    for key in [
        "planned_agent_repairs",
        "applied_agent_repairs",
        "planned_commands",
        "applied",
    ] {
        assert_eq!(report[key], json!([]), "{key}");
    }

    let off = status(&["--agent-link-policy", "off"], "--no-color");
    assert!(
        off.contains("selected scopes already match their lock files"),
        "{off}"
    );
    assert!(!off.contains("stale-link"), "{off}");
    let default = status(&[], "--no-color");
    assert!(
        default.contains("remove-broken-symlink") && default.contains("stale-link"),
        "{default}"
    );

    let plain = status(&warn, "--no-color");
    assert!(
        plain.contains("broken_symlink") && plain.contains("stale-link"),
        "{plain}"
    );
    assert!(!plain.contains("remove-broken-symlink"), "{plain}");
}

#[test]
fn update_deadline_stops_the_provider_before_later_mutations() {
    let fixture = Fixture::new();
    fixture.lock(&["tracked", "missing"]);
    fs::write(fixture.home().join("hang-update"), "").unwrap();
    let output = fixture.run(&["sync", "--command-timeout", "1"]);
    assert!(!output.status.success());
    assert!(
        fixture.home().join("update-entered").is_file(),
        "timeout must reach the provider: {:?}",
        output
    );
    assert!(!fixture.home().join("update-overran").exists());
    assert!(!fixture.home().join(".agents/skills/missing").exists());
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(payload["errors"].to_string().contains("timed out"));
}

#[test]
fn interrupt_running_update_prevents_later_mutations_and_returns_130() {
    let fixture = Fixture::new();
    fixture.lock(&["tracked", "missing"]);
    fs::write(fixture.home().join("hang-update"), "").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_skills-sync"))
        .env_clear()
        .env("HOME", fixture.home())
        .env("PATH", "/nonexistent")
        .current_dir(fixture.home())
        .args(["sync", "--global", "--json", "--skills-cmd"])
        .arg(fixture.home().join("provider"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !fixture.home().join("update-entered").exists() {
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!("provider never entered: {output:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(Command::new("/bin/kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap()
        .success());
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(130), "{output:?}");
    assert!(!fixture.home().join("update-overran").exists());
    assert!(!fixture.home().join(".agents/skills/missing").exists());
    assert!(!fixture.calls().contains("\"add\""));
}

#[test]
fn ambiguous_lock_names_are_rejected_before_any_provider_update() {
    let fixture = Fixture::new();
    fixture.lock(&["tracked", "TRACKED"]);
    let output = fixture.run(&["sync"]);
    assert!(!output.status.success(), "{output:?}");
    assert!(!fixture.calls().contains("\"update\""));
}

#[test]
fn repair_replaces_a_broken_agent_link_in_one_pass_without_upstream_add() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.home().join(".claude/skills")).unwrap();
    std::os::unix::fs::symlink(
        "/nonexistent/skills-sync-fixture",
        fixture.home().join(".claude/skills/tracked"),
    )
    .unwrap();
    fs::write(fixture.home().join("reject-add"), "").unwrap();
    fixture.payload(&[
        "repair",
        "--adopt-policy",
        "off",
        "--agent",
        "codex",
        "--agent",
        "claude-code",
    ]);
    assert!(fixture
        .home()
        .join(".claude/skills/tracked/SKILL.md")
        .is_file());
    assert!(!fixture.calls().contains("\"add\""));
}

#[test]
fn antigravity_clients_share_one_global_link_and_repair_existing_links() {
    for agents in [
        vec!["antigravity"],
        vec!["antigravity-cli"],
        vec!["antigravity", "antigravity-cli"],
    ] {
        let fixture = Fixture::new();
        let mut args = vec!["repair", "--adopt-policy", "off", "--link-policy", "off"];
        for agent in agents {
            args.extend(["--agent", agent]);
        }
        let link = fixture.home().join(".gemini/config/skills/tracked");
        let expected = fixture.home().join(".agents/skills/tracked");
        let result = fixture.payload(&args);
        assert_eq!(result["applied_agent_repairs"].as_array().unwrap().len(), 1);
        assert_eq!(fs::canonicalize(&link).unwrap(), expected);
        assert!(!fixture.home().join(".gemini/antigravity").exists());
        assert!(fixture.payload(&args)["planned_agent_repairs"]
            .as_array()
            .unwrap()
            .is_empty());
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("missing", &link).unwrap();
        fixture.payload(&args);
        assert_eq!(fs::canonicalize(&link).unwrap(), expected);
    }
}
