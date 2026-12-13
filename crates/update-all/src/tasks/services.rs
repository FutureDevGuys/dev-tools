//! Review Arch's read-only checkservices inventory without lending it the terminal.
use super::*;

fn inventory(output: &str) -> Result<Vec<String>> {
    let mut counts = 0;
    let mut remaining = 0;
    let mut rows = Vec::new();
    for line in output.lines().map(str::trim) {
        if let Some(count) = line.strip_prefix("Found: ") {
            if remaining != 0 {
                bail!("incomplete service section");
            }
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
            if !unit.ends_with(".service")
                || unit.len() > 255
                || unit.starts_with('-')
                || !unit
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.:@-".contains(&c))
            {
                bail!("invalid service name in checkservices output");
            }
            rows.push(unit.to_owned());
        } else if !line.is_empty() && !line.starts_with(":: ") && !line.starts_with("-------8<") {
            bail!("checkservices reported a diagnostic or unsupported output; review the task log");
        }
    }
    if counts != 2 || remaining != 0 {
        bail!("incomplete checkservices inventory");
    }
    rows.sort();
    rows.dedup();
    Ok(rows)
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

fn choose(ctx: &SyncContext, id: &str, units: &[String]) -> Result<Vec<String>> {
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
        crate::ua_outln!("{}  {}", i + 1, unit);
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
            return Ok(units.to_vec());
        }
        let selected: Option<Vec<_>> = answer
            .split_whitespace()
            .map(|token| {
                units
                    .get(token.parse::<usize>().ok()?.checked_sub(1)?)
                    .cloned()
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
    let eligible: Vec<_> = units
        .iter()
        .filter(|u| !display_manager(u))
        .cloned()
        .collect();
    let selected = if eligible.is_empty() {
        vec![]
    } else {
        choose(ctx, &spec.id, &eligible)?
    };
    check(ctx, &spec.id)?;
    if selected.iter().any(|unit| !eligible.contains(unit)) {
        bail!("selection outside service inventory");
    }
    let mut rows = Vec::new();
    for unit in units {
        let (status, note) = if display_manager(&unit) {
            (
                TaskReportStatus::Skipped,
                "display manager needs manual attention after saving work".to_owned(),
            )
        } else if selected.contains(&unit) {
            let mut restart = cmd.clone();
            restart.program = "systemctl".into();
            restart.args = vec!["try-restart".into(), "--".into(), unit.clone()];
            match execute(&restart) {
                Ok(_) => (
                    TaskReportStatus::Refreshed,
                    "restart requested for active service".to_owned(),
                ),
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
            before: None,
            after: None,
            note: Some(note),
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
            inventory(output).unwrap(),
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
        ] {
            assert!(inventory(bad).is_err());
        }
    }
}
