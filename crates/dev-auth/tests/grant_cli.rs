//! Static and noninteractive controls never enter native administrator approval.
use std::process::{Command, Output, Stdio};
use std::time::Duration;
use wait_timeout::ChildExt;

fn bounded_output(command: &mut Command) -> Output {
    use std::io::Read;
    let mut child = command.spawn().unwrap();
    // Drain both pipes while waiting: output larger than a pipe buffer, such
    // as top-level help, would otherwise block the child until the timeout.
    let drain = |stream: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut stream) = stream {
                stream.read_to_end(&mut bytes).unwrap();
            }
            bytes
        })
    };
    let stdout = drain(
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    let Some(status) = child.wait_timeout(Duration::from_secs(10)).unwrap() else {
        child.kill().unwrap();
        child.wait().unwrap();
        panic!("noninteractive privilege control must return without a prompt");
    };
    Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

fn invoke(arguments: &[&str]) -> Output {
    let directory = tempfile::tempdir().unwrap();
    bounded_output(
        Command::new(env!("CARGO_BIN_EXE_dev-auth"))
            .args(arguments)
            .env_clear()
            .env("PATH", "")
            .env(
                "DEV_AUTH_GRANT_SOCKET",
                directory.path().join("missing.sock"),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
}

#[test]
fn nested_grant_help_exposes_the_lifecycle_and_hides_private_entrypoints() {
    let output = invoke(&["privilege", "grant", "--help"]);
    assert!(output.status.success(), "{:?}", output);
    let help = String::from_utf8(output.stdout).unwrap();
    for command in [
        "request", "status", "inspect", "exec", "delegate", "revoke", "leave", "run",
    ] {
        assert!(help.contains(command), "missing {command}: {help}");
        let output = invoke(&["privilege", "grant", command, "--help"]);
        assert!(output.status.success(), "{command}: {output:?}");
    }
    for private in [
        "grant-daemon",
        "grant-plan-worker",
        "grant-payload",
        "grant-sudo-relay",
    ] {
        assert!(!help.contains(private), "exposed {private}: {help}");
    }
}

#[test]
fn finite_privilege_help_keeps_its_commands_and_adds_the_grant_namespace() {
    let output = invoke(&["privilege", "--help"]);
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    for command in [
        "plan",
        "request",
        "execute",
        "execute-plan",
        "status",
        "revoke",
        "grant",
        "inspect",
        "exec",
        "delegate",
        "leave",
        "run",
    ] {
        assert!(
            help.lines()
                .any(|line| line.split_whitespace().next() == Some(command)),
            "missing {command}: {help}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn direct_grant_alias_help_uses_the_direct_public_invocation() {
    for command in ["inspect", "exec", "delegate", "leave", "run"] {
        let output = invoke(&["privilege", command, "--help"]);
        assert!(output.status.success(), "{command}: {output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(
            help.contains(&format!("dev-auth privilege {command}")),
            "incorrect direct usage: {help}"
        );
        assert!(!help.contains("dev-auth privilege grant"), "{help}");
    }
}

#[cfg(target_os = "linux")]
mod alias_grammar {
    use dev_auth::privilege::grants::{direct_specification, specification, DirectGrantCommand};
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};

    fn raw_arguments(matches: &clap::ArgMatches) -> BTreeMap<String, Vec<OsString>> {
        matches
            .ids()
            .filter_map(|id| {
                matches.get_raw(id.as_str()).map(|values| {
                    (
                        id.as_str().to_owned(),
                        values.map(OsStr::to_os_string).collect(),
                    )
                })
            })
            .collect()
    }

    #[test]
    fn direct_and_nested_aliases_consume_the_same_grant_arguments() {
        for arguments in [
            vec!["inspect", "selected-grant"],
            vec!["inspect", "selected-grant", "--format", "json"],
            vec!["leave", "--format", "json", "--non-interactive"],
            vec![
                "exec",
                "--grant",
                "selected-grant",
                "--",
                "/usr/bin/id",
                "-u",
            ],
            vec![
                "exec",
                "--operation",
                "selected-operation",
                "--result-file",
                "/tmp/result",
            ],
            vec![
                "exec",
                "--plan-sha256",
                "selected-digest",
                "--format",
                "json",
                "--result-file",
                "/tmp/result",
            ],
            vec![
                "delegate",
                "selected-grant",
                "--scope",
                "user",
                "--authority",
                "administrator",
                "--duration",
                "12h",
                "--uses",
                "2",
            ],
            vec![
                "delegate",
                "selected-grant",
                "--scope",
                "workload",
                "--authority",
                "typed",
                "--duration",
                "45m",
                "--operation",
                "first",
                "--operation",
                "second",
                "--idle",
                "30s",
                "--format",
                "json",
            ],
            vec!["run", "--duration", "2h", "--", "/usr/bin/id", "-u"],
            vec![
                "run",
                "--duration",
                "2h",
                "--preserve-env",
                "SSH_AUTH_SOCK",
                "--preserve-env",
                "LANGUAGE",
                "--",
                "converge",
            ],
            vec![
                "run",
                "--duration",
                "30m",
                "--authority",
                "administrator",
                "--format",
                "json",
                "--result-file",
                "/tmp/result",
                "--non-interactive",
                "--",
                "converge",
            ],
            vec![
                "run",
                "--duration",
                "2h",
                "--approval-agent",
                "session",
                "--",
                "/usr/bin/bash",
                "./converge.sh",
            ],
        ] {
            let nested = specification()
                .try_get_matches_from(std::iter::once("grant").chain(arguments.iter().copied()))
                .unwrap();
            let direct = direct_specification()
                .try_get_matches_from(std::iter::once("privilege").chain(arguments.iter().copied()))
                .unwrap();
            let composed = dev_auth::privilege::cli::specification()
                .try_get_matches_from(std::iter::once("privilege").chain(arguments.iter().copied()))
                .unwrap();
            let (nested_name, nested) = nested.subcommand().unwrap();
            let (direct_name, direct) = direct.subcommand().unwrap();
            let (composed_name, composed) = composed.subcommand().unwrap();
            assert_eq!(nested_name, direct_name);
            assert_eq!(nested_name, composed_name);
            assert_eq!(raw_arguments(nested), raw_arguments(direct));
            assert_eq!(raw_arguments(nested), raw_arguments(composed));
        }
    }

    #[test]
    fn direct_and_nested_aliases_reject_the_same_invalid_grant_arguments() {
        for arguments in [
            vec!["inspect"],
            vec!["inspect", "--grant", "selected-grant"],
            vec!["leave", "selected-grant"],
            vec!["exec"],
            vec!["exec", "--session", "selected-session", "--", "/usr/bin/id"],
            vec![
                "exec",
                "--operation",
                "selected-operation",
                "--",
                "/usr/bin/id",
            ],
            vec![
                "exec",
                "--operation",
                "selected-operation",
                "--plan-sha256",
                "selected-digest",
            ],
            vec![
                "delegate",
                "selected-grant",
                "--authority",
                "administrator",
                "--duration",
                "12h",
            ],
            vec![
                "delegate",
                "selected-grant",
                "--scope",
                "user",
                "--duration",
                "12h",
            ],
            vec![
                "delegate",
                "selected-grant",
                "--scope",
                "user",
                "--authority",
                "administrator",
            ],
            vec!["run", "--", "/usr/bin/id"],
            vec!["run", "--duration", "2h"],
            vec![
                "run",
                "--duration",
                "2h",
                "--authority",
                "typed",
                "--",
                "/usr/bin/id",
            ],
            vec![
                "run",
                "--duration",
                "2h",
                "--approval-agent",
                "desktop",
                "--",
                "/usr/bin/id",
            ],
            vec![
                "delegate",
                "selected-grant",
                "--scope",
                "user",
                "--authority",
                "administrator",
                "--duration",
                "12h",
                "--approval-agent",
                "session",
            ],
        ] {
            let nested = specification()
                .try_get_matches_from(std::iter::once("grant").chain(arguments.iter().copied()))
                .unwrap_err();
            let direct = direct_specification()
                .try_get_matches_from(std::iter::once("privilege").chain(arguments.iter().copied()))
                .unwrap_err();
            assert_eq!(nested.kind(), direct.kind(), "{arguments:?}");
        }
    }

    #[test]
    fn direct_alias_selection_is_exact_and_excludes_maintenance_names() {
        for (name, kind) in [
            ("inspect", DirectGrantCommand::Inspect),
            ("exec", DirectGrantCommand::Exec),
            ("delegate", DirectGrantCommand::Delegate),
            ("leave", DirectGrantCommand::Leave),
            ("run", DirectGrantCommand::Run),
        ] {
            assert_eq!(DirectGrantCommand::from_name(OsStr::new(name)), Some(kind));
            assert_eq!(kind.name(), name);
        }
        for name in [
            "plan",
            "request",
            "execute",
            "execute-plan",
            "status",
            "revoke",
            "grant",
            "EXEC",
            "exec ",
        ] {
            assert!(DirectGrantCommand::from_name(OsStr::new(name)).is_none());
        }
        use std::os::unix::ffi::OsStrExt;
        assert!(DirectGrantCommand::from_name(OsStr::from_bytes(b"exec\xff")).is_none());
    }
}

#[test]
fn an_explicit_overnight_noninteractive_request_never_prompts_or_creates_a_grant() {
    let output = invoke(&[
        "privilege",
        "grant",
        "request",
        "--scope",
        "user",
        "--authority",
        "administrator",
        "--duration",
        "12h",
        "--non-interactive",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(3), "{:?}", output);
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["schema"], "dev-auth-administrator-grant-result-v1");
    assert_eq!(result["changed"], false);
    assert_eq!(result["error_kind"], "approval_required");
    assert!(result.get("grant").is_none_or(serde_json::Value::is_null));
}

/// ADR 0145: the choice of approval agent belongs to the two commands that
/// obtain a new administrator grant. `terminal` is the default.
#[test]
fn the_approval_agent_option_is_published_for_request_and_run_only() {
    for arguments in [
        ["privilege", "grant", "request", "--help"].as_slice(),
        &["privilege", "grant", "run", "--help"],
        &["privilege", "run", "--help"],
    ] {
        let output = invoke(arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains("--approval-agent"), "{arguments:?}: {help}");
        assert!(
            help.contains("[default: terminal]"),
            "{arguments:?}: {help}"
        );
        assert!(
            help.contains("[possible values: terminal, session]"),
            "{arguments:?}: {help}"
        );
    }
    for arguments in [
        ["privilege", "grant", "delegate", "--help"].as_slice(),
        &["privilege", "delegate", "--help"],
        &["privilege", "grant", "exec", "--help"],
        &["privilege", "grant", "status", "--help"],
        &["privilege", "grant", "inspect", "--help"],
        &["privilege", "grant", "revoke", "--help"],
        &["privilege", "grant", "leave", "--help"],
    ] {
        let output = invoke(arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(!help.contains("approval-agent"), "{arguments:?}: {help}");
    }
}

#[test]
fn shell_completions_offer_the_approval_agent_values() {
    // A completion script is larger than a pipe buffer, so it goes to a file.
    let directory = tempfile::tempdir().unwrap();
    for shell in ["bash", "fish", "zsh"] {
        let path = directory.path().join(shell);
        let status = Command::new(env!("CARGO_BIN_EXE_dev-auth"))
            .args(["completion", shell])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&path).unwrap())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "{shell}: {status:?}");
        let script = std::fs::read_to_string(&path).unwrap();
        assert!(script.contains("approval-agent"), "{shell}");
        assert!(script.contains("session"), "{shell}");
    }
}

#[test]
fn an_unknown_approval_agent_or_one_on_another_command_is_an_invalid_request() {
    for arguments in [
        vec![
            "privilege",
            "grant",
            "request",
            "--scope",
            "user",
            "--authority",
            "administrator",
            "--duration",
            "1m",
            "--approval-agent",
            "desktop",
        ],
        vec![
            "privilege",
            "grant",
            "request",
            "--scope",
            "user",
            "--authority",
            "administrator",
            "--duration",
            "1m",
            "--approval-agent",
        ],
        vec![
            "privilege",
            "grant",
            "delegate",
            "0123456789abcdef0123456789abcdef",
            "--scope",
            "user",
            "--authority",
            "administrator",
            "--duration",
            "1m",
            "--approval-agent",
            "session",
        ],
    ] {
        let mut arguments = arguments;
        arguments.extend(["--non-interactive", "--format", "json"]);
        let output = invoke(&arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}: {output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["error_kind"], "invalid_request", "{arguments:?}");
        assert_eq!(result["changed"], false);
    }
}

/// `--non-interactive` never reaches an agent, whichever agent is chosen, and
/// the human result carries the guidance of ADR 0145.
#[test]
fn a_noninteractive_request_is_approval_required_with_guidance_for_every_agent_choice() {
    for agent in ["terminal", "session"] {
        let output = invoke(&[
            "privilege",
            "grant",
            "request",
            "--scope",
            "user",
            "--authority",
            "administrator",
            "--duration",
            "1m",
            "--approval-agent",
            agent,
            "--non-interactive",
        ]);
        assert_eq!(output.status.code(), Some(3), "{agent}: {output:?}");
        assert!(output.stdout.is_empty(), "{agent}: {output:?}");
        let message = String::from_utf8(output.stderr).unwrap();
        // The cause is `--non-interactive`, so the advice is to rerun without
        // it from a terminal, and never to choose an agent.
        assert!(
            message.contains("--non-interactive never asks"),
            "{agent}: {message}"
        );
        assert!(
            message.contains("without it from a terminal"),
            "{agent}: {message}"
        );
        assert!(!message.contains("--approval-agent"), "{agent}: {message}");
    }
}

#[test]
fn a_noninteractive_grant_request_requires_scope_authority_and_duration() {
    for extra in [
        vec!["--scope", "user", "--authority", "administrator"],
        vec!["--scope", "user", "--duration", "12h"],
        vec!["--authority", "administrator", "--duration", "12h"],
    ] {
        let mut arguments = vec!["privilege", "grant", "request"];
        arguments.extend(extra);
        arguments.extend(["--non-interactive", "--format", "json"]);
        let output = invoke(&arguments);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["schema"], "dev-auth-administrator-grant-result-v1");
        assert_eq!(result["error_kind"], "invalid_request");
        assert_eq!(result["changed"], false);
        assert!(result.get("grant").is_none_or(serde_json::Value::is_null));
    }
}

#[test]
fn invalid_duration_returns_value_free_json_before_any_approval() {
    let marker = "not-a-duration-private-marker";
    let output = invoke(&[
        "privilege",
        "grant",
        "request",
        "--scope",
        "user",
        "--authority",
        "administrator",
        "--duration",
        marker,
        "--non-interactive",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(marker));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(marker));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["error_kind"], "invalid_request");
    assert_eq!(result["changed"], false);
}

#[cfg(target_os = "linux")]
#[test]
fn grant_policy_template_is_standalone_readable_and_non_authorizing() {
    let output = invoke(&["setup", "template", "administrator-grant-policy"]);
    assert!(output.status.success(), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema"], "dev-auth-administrator-grant-policy-v1");
    assert_eq!(value["subjects"], serde_json::json!([]));
    assert_eq!(value["sudo_program"], "/usr/bin/sudo");
    let policy: dev_auth::privilege::grants::policy::Policy =
        serde_json::from_value(value).unwrap();
    policy.validate().unwrap();
    assert!(dev_auth::privilege::policy::parse_policy(&output.stdout).is_err());
}

#[cfg(unix)]
#[test]
fn grant_policy_template_without_options_is_the_embedded_deny_all_document() {
    let output = invoke(&["setup", "template", "administrator-grant-policy"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        output.stdout,
        include_bytes!("../administrator-grant-policy.example.json")
    );
}

#[cfg(unix)]
#[test]
fn template_help_publishes_the_subject_options_for_every_template() {
    for arguments in [
        ["setup", "template", "--help"].as_slice(),
        &["setup", "template", "administrator-grant-policy", "--help"],
        &["setup", "template", "deployment", "--help"],
        &["--help"],
    ] {
        let output = invoke(arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        for option in [
            "--user",
            "--maximum-duration",
            "--scope",
            "--allow-delegation",
        ] {
            assert!(help.contains(option), "{arguments:?}: missing {option}");
        }
    }
}

#[cfg(target_os = "linux")]
mod grant_policy_subjects {
    use super::bounded_output;
    use dev_auth::privilege::grants::policy::{Account, Policy};
    use dev_auth::privilege::grants::{Authority, GrantScope};
    use nix::unistd::{getuid, User};
    use std::process::{Command, Output, Stdio};

    const DENY_ALL: &[u8] = include_bytes!("../administrator-grant-policy.example.json");

    // A root or unnamed process has no account it may authorize. Those hosts
    // still run the rejection cases that need no valid subject, and the unit
    // tests cover policy construction for any uid.
    fn current_account() -> Option<String> {
        let account = User::from_uid(getuid())
            .unwrap()
            .filter(|user| !user.uid.is_root())
            .map(|user| user.name);
        if account.is_none() {
            eprintln!("skipped: this process has no named non-root account to authorize");
        }
        account
    }

    fn absent_account() -> String {
        (0..)
            .map(|index| format!("dev-auth-absent-{}-{index}", std::process::id()))
            .find(|name| User::from_name(name).unwrap().is_none())
            .unwrap()
    }

    fn subject_template(arguments: &[&str]) -> Output {
        let decoy = absent_account();
        bounded_output(
            Command::new(env!("CARGO_BIN_EXE_dev-auth"))
                .args(["setup", "template", "administrator-grant-policy"])
                .args(arguments)
                .env_clear()
                .env("PATH", "")
                .env("USER", &decoy)
                .env("LOGNAME", &decoy)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )
    }

    fn accepted(arguments: &[&str]) -> Policy {
        let output = subject_template(arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let policy: Policy = serde_json::from_slice(&output.stdout).unwrap();
        policy.validate().unwrap();
        assert!(dev_auth::privilege::policy::parse_policy(&output.stdout).is_err());
        let mut document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let mut deny_all: serde_json::Value = serde_json::from_slice(DENY_ALL).unwrap();
        document["subjects"] = serde_json::Value::Null;
        deny_all["subjects"] = serde_json::Value::Null;
        assert_eq!(document, deny_all, "only the subject differs from deny-all");
        assert_eq!(policy.subjects.len(), 1);
        policy
    }

    fn rejected(arguments: &[&str]) {
        let output = subject_template(arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{arguments:?}: {output:?}");
    }

    #[test]
    fn named_account_becomes_the_only_subject_with_documented_defaults() {
        let Some(user) = current_account() else {
            return;
        };
        let policy = accepted(&["--user", &user, "--maximum-duration", "12h"]);
        let subject = &policy.subjects[0];
        assert_eq!(
            subject.account,
            Account::Unix {
                uid: getuid().as_raw()
            }
        );
        assert_eq!(subject.scopes, [GrantScope::User, GrantScope::Workload]);
        assert_eq!(subject.authorities, [Authority::Administrator]);
        assert_eq!(subject.maximum_duration_seconds, 12 * 60 * 60);
        assert_eq!(subject.idle_timeout_seconds, None);
        assert_eq!(subject.maximum_uses, None);
        assert!(!subject.allow_delegation);
    }

    #[test]
    fn explicit_options_narrow_scope_allow_delegation_and_reach_the_deadline_bound() {
        let Some(user) = current_account() else {
            return;
        };
        // 106751 days is the largest whole-day duration within i64::MAX
        // nanoseconds, the native boot-clock deadline range.
        let policy = accepted(&[
            "--user",
            &user,
            "--maximum-duration",
            "106751d",
            "--scope",
            "workload",
            "--authority",
            "administrator",
            "--allow-delegation",
        ]);
        let subject = &policy.subjects[0];
        assert_eq!(
            subject.account,
            Account::Unix {
                uid: getuid().as_raw()
            }
        );
        assert_eq!(subject.scopes, [GrantScope::Workload]);
        assert_eq!(subject.authorities, [Authority::Administrator]);
        assert_eq!(subject.maximum_duration_seconds, 9_223_286_400);
        assert!(subject.allow_delegation);
    }

    #[test]
    fn the_command_scope_is_emitted_only_when_asked_for() {
        let Some(user) = current_account() else {
            return;
        };
        let scopes = |arguments: &[&str]| {
            let mut options = vec!["--user", &user, "--maximum-duration", "4h"];
            options.extend_from_slice(arguments);
            let output = subject_template(&options);
            assert!(output.status.success(), "{arguments:?}: {output:?}");
            let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            serde_json::from_slice::<Policy>(&output.stdout)
                .unwrap()
                .validate()
                .unwrap();
            document["subjects"][0]["scopes"].clone()
        };
        assert_eq!(scopes(&[]), serde_json::json!(["user", "workload"]));
        assert_eq!(
            scopes(&["--scope", "command"]),
            serde_json::json!(["command"])
        );
        assert_eq!(
            scopes(&["--scope", "user", "--scope", "workload", "--scope", "command"]),
            serde_json::json!(["user", "workload", "command"])
        );
        rejected(&[
            "--user",
            &user,
            "--maximum-duration",
            "4h",
            "--scope",
            "command",
            "--scope",
            "command",
        ]);
    }

    #[test]
    fn subjects_that_cannot_be_resolved_or_authorized_produce_no_policy() {
        let absent = absent_account();
        rejected(&["--user", &absent, "--maximum-duration", "12h"]);
        rejected(&["--maximum-duration", "12h"]);
        rejected(&["--scope", "user"]);
        rejected(&["--authority", "administrator"]);
        rejected(&["--allow-delegation"]);
    }

    #[test]
    fn invalid_subject_limits_produce_no_policy() {
        let Some(user) = current_account() else {
            return;
        };
        rejected(&["--user", &user]);
        for duration in [
            "0h",
            "0s",
            "12",
            "h",
            "1.5h",
            "twelve",
            "106752d",
            "18446744073709552s",
        ] {
            rejected(&["--user", &user, "--maximum-duration", duration]);
        }
        for options in [
            ["--scope", "user", "--scope", "user"].as_slice(),
            &["--scope", "host"],
            &["--authority", "root"],
            &["--authority", "exact-plan"],
            &["--user", &user],
        ] {
            let mut arguments = vec!["--user", &user, "--maximum-duration", "12h"];
            arguments.extend_from_slice(options);
            rejected(&arguments);
        }
    }
}

#[cfg(unix)]
#[test]
fn options_never_change_the_other_templates() {
    for arguments in [
        ["setup", "template", "deployment", "--user", "account-name"].as_slice(),
        &[
            "setup",
            "template",
            "privilege-deployment",
            "--allow-delegation",
        ],
        &["setup", "template", "credential-grant-deployment", "extra"],
    ] {
        let output = invoke(arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{arguments:?}");
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
#[test]
fn grant_policy_subjects_are_unsupported_without_the_linux_grant_backend() {
    let output = invoke(&[
        "setup",
        "template",
        "administrator-grant-policy",
        "--user",
        "account-name",
        "--maximum-duration",
        "12h",
    ]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn privilege_only_deployment_needs_no_credential_provider_or_user_configuration() {
    let output = invoke(&["setup", "template", "privilege-deployment"]);
    assert!(output.status.success(), "{output:?}");
    let document = dev_auth::deployment::parse_deployment_document(&output.stdout).unwrap();
    let intent = dev_auth::deployment::normalize_deployment(
        Some(document),
        dev_auth::deployment::DeploymentCliInput::default(),
    )
    .unwrap();
    let value = serde_json::to_value(intent).unwrap();
    assert_eq!(value["purpose"], "privilege_only");
    assert_eq!(value["mode"], "strong");
    assert_eq!(value["activation"], "inactive");
    assert_eq!(value["users"], serde_json::json!([]));
    assert_eq!(value["credentials"], serde_json::json!([]));
}

#[cfg(unix)]
#[test]
fn combined_deployment_keeps_credential_and_grant_policy_inputs_separate() {
    let output = invoke(&["setup", "template", "credential-grant-deployment"]);
    assert!(output.status.success(), "{output:?}");
    let document = dev_auth::deployment::parse_deployment_document(&output.stdout).unwrap();
    let intent = dev_auth::deployment::normalize_deployment(
        Some(document),
        dev_auth::deployment::DeploymentCliInput::default(),
    )
    .unwrap();
    assert!(intent.has_grants());
    assert!(intent.purpose.is_credentials());
    assert_ne!(
        intent.grant_policy.as_ref().unwrap(),
        &intent.administrator_policy
    );
}

#[cfg(target_os = "linux")]
#[test]
fn independent_setup_approval_rejects_secret_stdin_before_native_authorization() {
    let output = invoke(&[
        "setup",
        "apply",
        "--plan",
        "/run/dev-auth/missing.plan",
        "--sha256",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--authorize",
        "polkit",
        "--credential-stdin",
        "automation",
    ]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("PolicyKit setup authorization cannot forward credential stdin"),
        "{output:?}"
    );
}

#[test]
fn approved_plan_execution_has_an_explicit_selector_and_never_accepts_extra_commands() {
    let output = invoke(&[
        "privilege",
        "grant",
        "exec",
        "--operation",
        "fixture-pipeline",
    ]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    for arguments in [
        vec![
            "privilege",
            "grant",
            "exec",
            "--operation",
            "fixture-pipeline",
            "--",
            "/usr/bin/id",
        ],
        vec![
            "privilege",
            "grant",
            "exec",
            "--operation",
            "fixture-pipeline",
            "--plan-sha256",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ],
    ] {
        assert_eq!(invoke(&arguments).status.code(), Some(2));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn private_graph_worker_rejects_nonroot_before_descriptor_intake() {
    use std::os::unix::process::CommandExt;

    for descriptor in ["not-a-descriptor", "0", "198"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dev-auth"));
        command
            .args(["grant-plan-worker", descriptor])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if nix::unistd::geteuid().is_root() {
            command.uid(65534).gid(65534);
        }
        let output = bounded_output(&mut command);
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(output.stderr.is_empty());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn execution_failure_writes_only_the_separate_metadata_destination() {
    let directory = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let result = directory.path().join("result.json");
    let output = bounded_output(
        Command::new(env!("CARGO_BIN_EXE_dev-auth"))
            .args([
                "privilege",
                "grant",
                "exec",
                "--format",
                "json",
                "--result-file",
            ])
            .arg(&result)
            .args(["--", "test-private-command-never-executed"])
            .env_clear()
            .env("PATH", "")
            .env(
                "DEV_AUTH_GRANT_SOCKET",
                directory.path().join("missing.sock"),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    let bytes = std::fs::read(result).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("test-private-command"));
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["schema"], "dev-auth-administrator-grant-result-v1");
    assert_eq!(value["changed"], false);
    assert_eq!(value["error_kind"], "requires_setup");
}

#[cfg(target_os = "linux")]
#[test]
fn a_private_sudo_relay_never_invokes_native_sudo_when_coordination_is_absent() {
    let directory = tempfile::tempdir().unwrap();
    let output = bounded_output(
        Command::new(env!("CARGO_BIN_EXE_dev-auth"))
            .args([
                "grant-sudo-relay",
                "00000000000000000000000000000000",
                "--",
                "/usr/bin/sudo",
                "--version",
            ])
            .env_clear()
            .env("PATH", "")
            .env(
                "DEV_AUTH_GRANT_SOCKET",
                directory.path().join("missing.sock"),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    assert_eq!(output.status.code(), Some(3));
    assert!(
        output.stdout.is_empty(),
        "native sudo version output would reveal fallback"
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("Sudo version"));
}

#[cfg(target_os = "linux")]
mod privilege_run {
    use super::bounded_output;
    use std::path::Path;
    use std::process::{Command, Output, Stdio};

    fn run_with_path(path: &Path, arguments: &[&str]) -> Output {
        let directory = tempfile::tempdir().unwrap();
        bounded_output(
            Command::new(env!("CARGO_BIN_EXE_dev-auth"))
                .args(["privilege", "run"])
                .args(arguments)
                .env_clear()
                .env("PATH", path)
                .env(
                    "DEV_AUTH_GRANT_SOCKET",
                    directory.path().join("missing.sock"),
                )
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )
    }

    fn json(output: &Output) -> serde_json::Value {
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// A native ELF program on a private PATH, reached through a symlink as
    /// many installed commands are.
    fn native_program_on_path() -> tempfile::TempDir {
        let bin = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            env!("CARGO_BIN_EXE_dev-auth"),
            bin.path().join("fixture-program"),
        )
        .unwrap();
        bin
    }

    #[test]
    fn a_noninteractive_run_needs_approval_and_starts_nothing() {
        let bin = native_program_on_path();
        let output = run_with_path(
            bin.path(),
            &[
                "--duration",
                "2h",
                "--non-interactive",
                "--format",
                "json",
                "--result-file",
                "/nonexistent/result.json",
                "--",
                "fixture-program",
                "setup",
                "template",
                "administrator-grant-policy",
            ],
        );
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        let result = json(&output);
        assert_eq!(result["schema"], "dev-auth-administrator-grant-result-v1");
        assert_eq!(result["operation"], "run");
        assert_eq!(result["error_kind"], "approval_required");
        assert_eq!(result["changed"], false);
        assert!(result.get("grant").is_none_or(serde_json::Value::is_null));
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("subjects"),
            "the program printed its output, so it ran"
        );
    }

    #[test]
    fn a_noninteractive_run_is_approval_required_for_every_agent_choice() {
        let bin = native_program_on_path();
        for agent in ["terminal", "session"] {
            let output = run_with_path(
                bin.path(),
                &[
                    "--duration",
                    "2h",
                    "--approval-agent",
                    agent,
                    "--non-interactive",
                    "--format",
                    "json",
                    "--result-file",
                    "/nonexistent/result.json",
                    "--",
                    "fixture-program",
                ],
            );
            assert_eq!(output.status.code(), Some(3), "{agent}: {output:?}");
            let result = json(&output);
            assert_eq!(result["operation"], "run");
            assert_eq!(result["error_kind"], "approval_required");
            assert_eq!(result["changed"], false);
        }
    }

    #[test]
    fn a_run_without_a_coordinator_requires_setup_and_starts_nothing() {
        let bin = native_program_on_path();
        let results = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(results.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let destination = results.path().join("result.json");
        let output = run_with_path(
            bin.path(),
            &[
                "--duration",
                "2h",
                "--format",
                "json",
                "--result-file",
                destination.to_str().unwrap(),
                "--",
                "fixture-program",
                "setup",
                "template",
                "administrator-grant-policy",
            ],
        );
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert!(output.stdout.is_empty(), "the program ran: {output:?}");
        let result: serde_json::Value =
            serde_json::from_slice(&std::fs::read(destination).unwrap()).unwrap();
        assert_eq!(result["operation"], "run");
        assert_eq!(result["error_kind"], "requires_setup");
        assert_eq!(result["changed"], false);
    }

    #[test]
    fn a_script_or_missing_program_is_refused_before_any_connection() {
        let scripts = tempfile::tempdir().unwrap();
        let script = scripts.path().join("converge.sh");
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let output = run_with_path(
            scripts.path(),
            &[
                "--duration",
                "1h",
                "--format",
                "json",
                "--result-file",
                "/tmp/r",
                "--",
                "converge.sh",
            ],
        );
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(json(&output)["error_kind"], "invalid_request");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("interpreter"),
            "the refusal names the remedy: {output:?}"
        );
        let output = run_with_path(
            scripts.path(),
            &[
                "--duration",
                "1h",
                "--non-interactive",
                "--",
                "absent-program",
            ],
        );
        assert_eq!(output.status.code(), Some(2), "{output:?}");
    }

    #[test]
    fn json_run_results_need_a_separate_destination() {
        let bin = native_program_on_path();
        let output = run_with_path(
            bin.path(),
            &[
                "--duration",
                "1h",
                "--format",
                "json",
                "--",
                "fixture-program",
            ],
        );
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(json(&output)["error_kind"], "invalid_request");
    }

    #[test]
    fn only_administrator_authority_and_a_valid_duration_are_accepted() {
        let bin = native_program_on_path();
        for arguments in [
            ["--duration", "1h", "--authority", "typed"].as_slice(),
            &["--duration", "0m"],
            &["--duration", "forever"],
            &["--duration", "1h", "--preserve-env", "NAME=value"],
            &["--duration", "1h", "--preserve-env", ""],
        ] {
            let mut arguments = arguments.to_vec();
            arguments.extend(["--non-interactive", "--", "fixture-program"]);
            let output = run_with_path(bin.path(), &arguments);
            assert_eq!(output.status.code(), Some(2), "{arguments:?}: {output:?}");
        }
    }
}

#[test]
fn a_remaining_time_check_without_a_coordinator_reports_value_free_json() {
    let output = invoke(&[
        "privilege",
        "grant",
        "status",
        "--require-remaining",
        "10m",
        "--scope",
        "workload",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["operation"], "status");
    assert_eq!(result["error_kind"], "requires_setup");
    assert_eq!(result["changed"], false);
}

#[test]
fn a_remaining_time_check_needs_a_positive_duration_before_its_scope() {
    for arguments in [
        ["--scope", "user"].as_slice(),
        &["--require-remaining", "0m"],
        &["--require-remaining", "10m", "--scope", "host"],
    ] {
        let mut command = vec!["privilege", "grant", "status"];
        command.extend_from_slice(arguments);
        command.extend(["--format", "json"]);
        let output = invoke(&command);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}: {output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["error_kind"], "invalid_request");
    }
}
