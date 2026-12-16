//! Review Arch's read-only checkservices inventory without lending it the terminal.
use super::*;
use crate::ui::{ServiceRestartCandidate, ServiceRestartReason};
use crate::util::process::run_capture_stdout;
use std::num::NonZeroU32;
use uuid::Uuid;

const MAPS: &str = ":: Services with broken maps files";
const BUS: &str = ":: Services missing on the system bus";

#[derive(Default, Debug)]
struct Findings {
    deleted_code: bool,
    missing_bus_name: bool,
}

impl Findings {
    fn reason(&self) -> ServiceRestartReason {
        match (self.deleted_code, self.missing_bus_name) {
            (true, true) => ServiceRestartReason::Both,
            (true, false) => ServiceRestartReason::DeletedExecutableMapping,
            (false, true) => ServiceRestartReason::MissingBusName,
            (false, false) => ServiceRestartReason::Unspecified,
        }
    }
}

fn inventory(output: &str) -> Result<BTreeMap<String, Findings>> {
    let mut counts = 0;
    let mut remaining = 0;
    let mut heading = None;
    let mut section = None;
    let mut rows = BTreeMap::<String, Findings>::new();
    for line in output.lines().map(str::trim) {
        if line.starts_with(":: ") {
            if remaining != 0
                || heading.is_some()
                || !matches!((counts, line), (0, MAPS) | (1, BUS))
            {
                bail!("unexpected checkservices section");
            }
            heading = Some(line);
        } else if let Some(count) = line.strip_prefix("Found: ") {
            if remaining != 0 {
                bail!("incomplete service section");
            }
            // Older headerless inventories are valid but do not prove the reason.
            section = heading.take();
            counts += 1;
            remaining = count.parse::<usize>().context("invalid service count")?;
        } else if line.starts_with('\'') {
            remaining = remaining
                .checked_sub(1)
                .context("unexpected service record")?;
            let unit = line
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .context("incomplete service record")?;
            if !crate::updaters::is_service_unit_name(unit) {
                bail!("invalid service name in checkservices output");
            }
            let findings = rows.entry(unit.to_owned()).or_default();
            findings.deleted_code |= section == Some(MAPS);
            findings.missing_bus_name |= section == Some(BUS);
        } else if !line.is_empty() && !line.starts_with("-------8<") {
            bail!("checkservices reported a diagnostic or unsupported output; review the task log");
        }
    }
    if counts != 2 || remaining != 0 {
        bail!("incomplete checkservices inventory");
    }
    Ok(rows)
}

struct ActiveProcess {
    invocation: Uuid,
    pid: NonZeroU32,
}

impl ActiveProcess {
    fn parse(output: &str) -> Option<Self> {
        let mut invocation = None;
        let mut pid = None;
        let mut active = false;
        for line in output.lines() {
            match line.split_once('=')? {
                ("ActiveState", "active") if !active => active = true,
                ("InvocationID", id) if invocation.is_none() => {
                    invocation = Some(Uuid::parse_str(id).ok()?)
                }
                ("MainPID", value) if pid.is_none() => pid = Some(value.parse().ok()?),
                _ => return None,
            }
        }
        Some(Self {
            invocation: invocation.filter(|id| active && !id.is_nil())?,
            pid: pid?,
        })
    }

    fn observe(unit: &str, policy: &TaskPolicy) -> Option<Self> {
        // A read-only probe needs no elevation. Never replay a request to obtain proof.
        let output = run_capture_stdout(
            "systemctl",
            [
                "show",
                "--property=ActiveState,InvocationID,MainPID",
                "--",
                unit,
            ],
            Some(policy.timeout.min(Duration::from_secs(2))),
        )
        .ok()?;
        Self::parse(&output)
    }

    fn label(&self) -> String {
        format!("PID:{}", self.pid)
    }
}

fn display_manager(unit: &str) -> bool {
    matches!(
        unit,
        "gdm.service"
            | "plasmalogin.service"
            | "sddm.service"
            | "lightdm.service"
            | "lxdm.service"
            | "slim.service"
            | "xdm.service"
            | "greetd.service"
            | "nodm.service"
            | "ly.service"
            | "lemurs.service"
            | "display-manager.service"
    )
}

fn manual_restart_reason(unit: &str, policy: &BTreeSet<String>) -> Option<&'static str> {
    if display_manager(unit) {
        Some("display manager needs manual attention after saving work")
    } else if policy.contains(unit) {
        Some("direct restart disabled by configuration; restart through the owning manager")
    } else {
        None
    }
}

fn check(ctx: &SyncContext, id: &str) -> Result<()> {
    if cancel::is_cancel_requested()
        || ctx
            .runtime_control
            .as_ref()
            .is_some_and(|c| c.should_cancel(id))
    {
        return Err(crate::Cancelled.into());
    }
    ctx.ensure_run_evidence_healthy()
}

fn choose(ctx: &SyncContext, id: &str, units: &[ServiceRestartCandidate]) -> Result<Vec<String>> {
    if !ctx.emit_plain {
        if let Some(tx) = &ctx.event_tx {
            let (reply, receive) = mpsc::channel();
            if tx
                .send(DashboardEvent::ServiceRestartRequested {
                    id: id.into(),
                    units: units.to_vec(),
                    reply,
                })
                .is_ok()
            {
                loop {
                    check(ctx, id)?;
                    match receive.recv_timeout(Duration::from_millis(100)) {
                        Ok(answer) => return Ok(answer),
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
            }
        }
        return Ok(vec![]);
    }
    let _terminal = ctx.terminal_lease(id)?;
    for (i, unit) in units.iter().enumerate() {
        crate::ua_outln!("{}  {}  ({})", i + 1, unit.unit, unit.reason.description());
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Ok(vec![]);
    }
    loop {
        crate::ua_outln!(
            "Restart services? Enter numbers separated by spaces, 0 for all, or Enter to skip."
        );
        let answer = read_answer(ctx, id)?;
        if answer.trim() == "0" {
            return Ok(units.iter().map(|entry| entry.unit.clone()).collect());
        }
        let selected: Option<Vec<_>> = answer
            .split_whitespace()
            .map(|token| {
                units
                    .get(token.parse::<usize>().ok()?.checked_sub(1)?)
                    .map(|entry| entry.unit.clone())
            })
            .collect();
        if let Some(selection) = selected {
            return Ok(selection);
        }
        crate::ua_outln!("Invalid selection. No services have been restarted.");
    }
}

fn read_answer(ctx: &SyncContext, id: &str) -> Result<String> {
    check(ctx, id)?;
    let mut answer = String::new();
    #[cfg(target_os = "linux")]
    loop {
        check(ctx, id)?;
        let mut input = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll borrows one initialized descriptor for this call only.
        #[allow(unsafe_code)]
        let ready = unsafe { libc::poll(&mut input, 1, 100) };
        if ready > 0 {
            if input.revents & libc::POLLIN == 0 {
                return Ok(String::new());
            }
            break;
        }
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }
    }
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer)
}

pub(super) fn run(
    ctx: &SyncContext,
    spec: &TaskSpec,
    cmd: &CommandTask,
    policy: &TaskPolicy,
) -> Result<TaskResult> {
    let execute = |command: &CommandTask| {
        check(ctx, &spec.id)?;
        let (program, args) = build_command_invocation_with_privilege(
            ctx.host_os,
            command,
            ctx.updater_config.privilege_mode,
        );
        ctx.run_command_with_policy_replay(
            &spec.id,
            &program,
            args,
            policy,
            false,
            CommandReplayPolicy::Never,
        )
    };
    let units = inventory(&execute(cmd)?)?;
    let mut result = TaskResult::completed(&spec.label);
    if units.is_empty() {
        result.details.push("No pending service restarts".into());
        return Ok(result);
    }
    for (unit, findings) in &units {
        ctx.log_line(
            &spec.id,
            LogLevel::Info,
            LogStream::Meta,
            format!("{unit}: {}", findings.reason().description()),
        );
    }
    let manual = &ctx.updater_config.manual_service_restarts;
    let eligible: Vec<_> = units
        .iter()
        .filter(|(unit, _)| manual_restart_reason(unit, manual).is_none())
        .map(|(unit, findings)| ServiceRestartCandidate {
            unit: unit.clone(),
            reason: findings.reason(),
        })
        .collect();
    let selected = if eligible.is_empty() {
        vec![]
    } else {
        choose(ctx, &spec.id, &eligible)?
    };
    check(ctx, &spec.id)?;
    if selected
        .iter()
        .any(|selected| !eligible.iter().any(|entry| &entry.unit == selected))
    {
        bail!("selection outside service inventory");
    }
    let mut rows = Vec::new();
    for (unit, findings) in units {
        let mut before = None;
        let mut after = None;
        let (status, note) = if let Some(reason) = manual_restart_reason(&unit, manual) {
            (TaskReportStatus::Skipped, reason.to_owned())
        } else if selected.contains(&unit) {
            let mut restart = cmd.clone();
            restart.program = "systemctl".into();
            restart.args = vec!["try-restart".into(), "--".into(), unit.clone()];
            check(ctx, &spec.id)?;
            before = ActiveProcess::observe(&unit, policy);
            match execute(&restart) {
                Ok(_) => {
                    check(ctx, &spec.id)?;
                    after = ActiveProcess::observe(&unit, policy);
                    if matches!((&before, &after), (Some(a), Some(b)) if a.invocation != b.invocation && a.pid != b.pid)
                    {
                        (
                            TaskReportStatus::Updated,
                            "new active invocation observed".to_owned(),
                        )
                    } else {
                        (
                            TaskReportStatus::Refreshed,
                            "restart requested; new active process not confirmed".to_owned(),
                        )
                    }
                }
                Err(e) if e.is::<crate::Cancelled>() => return Err(e),
                Err(e) => {
                    result.status = TaskStatus::Failed;
                    (TaskReportStatus::Failed, e.to_string())
                }
            }
        } else {
            (TaskReportStatus::Skipped, "left pending".into())
        };
        rows.push(TaskReportRow {
            name: unit,
            status,
            before: before.map(|process| process.label()),
            after: after.map(|process| process.label()),
            note: Some(format!("{}; {note}", findings.reason().description())),
        });
    }
    result.report_sections.push(TaskReportSection {
        key: "arch_update_services".into(),
        title: "Service restarts".into(),
        rows,
    });
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_complete_scan_and_identifies_display_managers() {
        let output="Found: 3\n'alpha.service'\n'alpha.service'\n'sddm.service'\nFound: 1\n'worker@1.service'";
        assert_eq!(
            inventory(output).unwrap().into_keys().collect::<Vec<_>>(),
            ["alpha.service", "sddm.service", "worker@1.service"]
        );
        assert!(display_manager("sddm.service"));
        assert!(inventory("Found: 0\nFound: 0").unwrap().is_empty());
        for bad in [
            "",
            "Found: 1\nFound: 0",
            "Found: 1\nFound: 0\n'x.service'",
            "'x.service'\nFound: 1\nFound: 0",
            "Found: 1\n'--bad.service'\nFound: 0",
            "Found: 1\n'x*.service'\nFound: 0",
            ":: Services missing on the system bus\nFound: 1\n'x.service'\nFound: 0",
            ":: Unknown scanner section\nFound: 1\n'x.service'\nFound: 0",
        ] {
            assert!(inventory(bad).is_err());
        }
    }

    #[test]
    fn restart_observation_requires_an_unambiguous_live_invocation() {
        let active =
            "ActiveState=active\nMainPID=12\nInvocationID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(ActiveProcess::parse(active).unwrap().pid.get(), 12);
        for invalid in [
            active.replace("active", "inactive"),
            active.replace("12", "0"),
            active.replace(&"a".repeat(32), &"0".repeat(32)),
            active.replace(&"a".repeat(32), "not-an-id"),
            format!("{active}\nMainPID=13"),
            "MainPID=13\nActiveState=active".to_string(),
        ] {
            assert!(ActiveProcess::parse(&invalid).is_none(), "{invalid}");
        }
    }
}
