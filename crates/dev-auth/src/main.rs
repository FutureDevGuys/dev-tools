use anyhow::{bail, Context, Result};
#[cfg(target_os = "linux")]
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(target_os = "linux")]
use base64::Engine as _;
use std::io::{self, Read};
use zeroize::Zeroize;

mod completion;
mod doctor;
mod execution_result;
#[cfg(target_os = "linux")]
mod grant_cli;
#[cfg(target_os = "linux")]
mod linux_input;
mod product_cli;
mod secret_cli;
use dev_auth::secret_execution;
mod update_cli;
mod validation_cli;
mod workload_cli;

const REQUEST_LIMIT: u64 = 64 * 1024;

#[cfg(unix)]
fn exit_status_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .unwrap_or(255)
}

#[cfg(not(unix))]
fn exit_status_code(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(255)
}

#[cfg(target_os = "linux")]
fn workload_status_code(status: std::process::ExitStatus) -> Result<i32> {
    use nix::sys::signal::{raise, sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
    use std::os::unix::process::ExitStatusExt;

    if let Some(code) = status.code() {
        return Ok(code);
    }
    let signal = status
        .signal()
        .context("workload termination did not contain an exit code or signal")?;
    let signal = Signal::try_from(signal).context("workload returned an unsupported signal")?;
    if signal != Signal::SIGKILL {
        // SAFETY: this launcher has finished all cleanup and intentionally
        // restores the terminating signal before unblocking and raising it.
        // SIGKILL already has its immutable terminating disposition.
        unsafe {
            sigaction(
                signal,
                &SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty()),
            )
        }
        .context("restore the workload termination signal")?;
    }
    let mut terminating_signal = SigSet::empty();
    terminating_signal.add(signal);
    terminating_signal
        .thread_unblock()
        .context("unblock the workload termination signal")?;
    raise(signal).context("re-raise the workload termination signal")?;
    bail!("workload termination signal unexpectedly returned")
}

fn base_usage() -> &'static str {
    "Usage:\n  dev-auth build-info\n  dev-auth setup template deployment|administrator-policy|user-only-policy|user-config|privilege-deployment|credential-grant-deployment|administrator-grant-policy|binding-deployment|binding-user-only-policy|binding-user-config\n  dev-auth setup template administrator-grant-policy [--user NAME --maximum-duration DURATION [--scope user|workload]... [--authority administrator] [--allow-delegation]]\n  dev-auth setup discover [--mode strong|user-only] [--administrator-policy PATH] [--user-config USER=PATH]...\n  dev-auth setup readiness [--mode strong|user-only]\n  dev-auth setup verify-release --root PATH --manifest PATH --artifact PATH\n  dev-auth setup plan-release --root PATH --manifest PATH --artifact PATH [--mode strong|user-only] --output PATH\n  dev-auth setup plan [--deployment PATH] [--purpose credentials|privilege-only] [--grant-policy PATH] [--mode strong|user-only] [--channel stable] [--offline] [--accepted-release] [--release-root PATH --release-manifest PATH --release-artifact PATH] [--activation transparent|inactive] [--administrator-policy PATH] [--user-config USER=PATH]... [--user-policy USER=PATH]... [--credential-intent SLOT=preserve|enroll-if-absent|rotate|revoke]... --output PATH [--format human|json]\n  dev-auth setup apply --plan PATH --sha256 HEX [--authorize sudo|polkit] [--credential-stdin SLOT] [--credential-fd SLOT=FD]... [--credential-file SLOT=PATH]... [--format human|json]\n  dev-auth setup verify --plan PATH --sha256 HEX [--format human|json]\n  dev-auth setup migrate-v1-preview --output PATH\n  dev-auth setup migrate-v1 --config PATH --sha256 HEX --v1-sha256 HEX\n  dev-auth setup install-policy --source PATH --sha256 HEX\n  dev-auth setup update-policy --source PATH --sha256 HEX --current-sha256 HEX\n  dev-auth setup install-user-policy --source PATH --sha256 HEX\n  dev-auth setup update-user-policy --source PATH --sha256 HEX --current-sha256 HEX\n  dev-auth setup install-user-config --source PATH --sha256 HEX\n  dev-auth setup update-user-config --source PATH --sha256 HEX --current-sha256 HEX\n  dev-auth setup enroll-system|enroll-user\n  dev-auth setup rotate-system|rotate-user\n  dev-auth setup revoke-system|revoke-user\n  dev-auth setup start-system\n  dev-auth setup stop-system\n  dev-auth setup verify [--mode strong|user-only]\n  dev-auth setup repair [--mode strong|user-only]\n  dev-auth setup rollback [--mode strong|user-only]\n  dev-auth setup deactivate [--mode strong|user-only]\n  dev-auth setup uninstall [--mode strong|user-only]\n  dev-auth setup purge-system-state|purge-user-state\n  dev-auth reconcile plan --source PATH --output PLAN --format json\n  dev-auth reconcile apply --plan PLAN --sha256 HEX --format json\n  dev-auth reconcile verify --source PATH --format json\n  dev-auth broker serve\n  dev-auth sign-release-manifest --profile NAME\n  dev-auth enroll\n  dev-auth validate [--online]\n  dev-auth workspace-status\n  dev-auth exec --profile NAME -- COMMAND [args...]\n  dev-auth agent --profile NAME\n  dev-auth agent-endpoint\n  dev-auth ssh-load --profile NAME\n  dev-auth ssh-public --profile NAME --purpose authentication|signing\n  dev-auth status [--broker]\n  dev-auth explain git|gh\n  dev-auth purge"
}

fn usage() -> String {
    let commands = format!(
        "{}\n\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        base_usage(),
        completion::setup_template_command().render_long_help(),
        doctor::help(),
        workload_cli::help(),
        secret_cli::help(),
        validation_cli::specification().render_long_help(),
        completion::setup_recovery_command().render_long_help(),
        completion::setup_restoration_command().render_long_help(),
        update_cli::specification().render_long_help()
    );
    format!(
        "{}\n  dev-auth --version\n  dev-auth build-info --json\n  dev-auth completion bash|zsh|fish|elvish|powershell\n  dev-auth privilege plan|request|execute|execute-plan|status|revoke [OPTIONS]\n  dev-auth privilege grant request|status|inspect|exec|delegate|revoke|leave [OPTIONS]\n  dev-auth workload bind discover COMMAND [--json]\n  dev-auth workload bind plan NAME --workload WORKLOAD --command-name COMMAND --target current-resolution|structured|pinned-shell [--executable PATH] [--arg VALUE]... [--caller-argument-index N] [--code-trust pinned|mutable] [--desktop-entry] [--shell PATH --source-stdin --acknowledge-public-shell-source] [--source PATH --source-sha256 HEX --user USER] --output PLAN [--json]",
        commands
    )
}

fn run_workload_os() -> Result<i32> {
    let mut arguments = std::env::args_os().skip(2);
    let operation = arguments.next().context("workload operation is required")?;
    if operation != std::ffi::OsStr::new("launch") {
        let operation = operation
            .into_string()
            .map_err(|_| anyhow::anyhow!("workload operation is not UTF-8"))?;
        let arguments = arguments
            .map(|argument| {
                argument
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("workload management argument is not UTF-8"))
            })
            .collect::<Result<Vec<_>>>()?;
        return run_workload_management(std::iter::once(operation).chain(arguments));
    }
    workload_cli::run(arguments.collect())
}

fn run_workload_management(mut arguments: impl Iterator<Item = String>) -> Result<i32> {
    if arguments.next().as_deref() != Some("bind") {
        bail!("workload management requires bind; launch is available on strong Linux")
    }
    dev_auth::binding_cli::run(&arguments.collect::<Vec<_>>())
}

#[cfg(target_os = "linux")]
fn run_workload_alias_os(workload: &str) -> Result<i32> {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    let binding = dev_auth::binding_activation::resolve_current_alias(workload, &arguments)?;
    let (workload, arguments) = match binding.as_ref() {
        Some(binding) => (binding.workload.as_str(), binding.arguments.as_slice()),
        None => (workload, arguments.as_slice()),
    };
    let status = dev_auth::supervisor::run_workload_alias(workload, arguments)?;
    workload_status_code(status)
}

#[cfg(target_os = "linux")]
fn run_supervisor_os() -> Result<i32> {
    let mut arguments = std::env::args_os().skip(2);
    let operation = arguments
        .next()
        .context("supervisor operation is missing")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("supervisor operation is not UTF-8"))?;
    run_supervisor_arguments(&operation, &mut arguments)
}

#[cfg(target_os = "linux")]
fn run_privileged_launcher_os() -> Result<i32> {
    let mut arguments = std::env::args_os().skip(1);
    run_supervisor_arguments("dispatch", &mut arguments)
}

#[cfg(target_os = "linux")]
fn run_supervisor_arguments(
    operation: &str,
    arguments: &mut impl Iterator<Item = std::ffi::OsString>,
) -> Result<i32> {
    if !matches!(operation, "dispatch" | "dispatch-enrolled" | "launch")
        || arguments.next().as_deref() != Some(std::ffi::OsStr::new("--uid"))
    {
        bail!("supervisor requires dispatch or launch with exact public selectors");
    }
    let owner_uid = arguments
        .next()
        .context("supervisor owner UID is missing")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("supervisor owner UID is not UTF-8"))?
        .parse::<u32>()
        .context("supervisor owner UID is invalid")?;
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--workload")) {
        bail!("supervisor workload selector is missing");
    }
    let workload = arguments
        .next()
        .context("supervisor workload name is missing")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("supervisor workload name is not UTF-8"))?;
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--cwd")) {
        bail!("supervisor current-directory selector is missing");
    }
    let cwd = std::path::PathBuf::from(
        arguments
            .next()
            .context("supervisor current directory is missing")?,
    );
    let session_id = if operation == "launch" {
        if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--session")) {
            bail!("supervisor session selector is missing");
        }
        Some(
            arguments
                .next()
                .context("supervisor session identifier is missing")?
                .into_string()
                .map_err(|_| anyhow::anyhow!("supervisor session identifier is not UTF-8"))?,
        )
    } else {
        None
    };
    let tool_bin = if operation == "launch" {
        if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--tool-bin")) {
            bail!("supervisor workload tool-plane selector is missing");
        }
        Some(std::path::PathBuf::from(
            arguments
                .next()
                .context("supervisor workload tool-plane is missing")?,
        ))
    } else {
        None
    };
    let (launcher_pid, environment_socket, boundary_socket) = if operation != "launch" {
        if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--launcher-pid")) {
            bail!("supervisor launcher PID selector is missing");
        }
        let launcher_pid = arguments
            .next()
            .context("supervisor launcher PID is missing")?
            .into_string()
            .map_err(|_| anyhow::anyhow!("supervisor launcher PID is not UTF-8"))?
            .parse::<u32>()
            .context("supervisor launcher PID is invalid")?;
        if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--environment-socket")) {
            bail!("supervisor environment socket selector is missing");
        }
        let environment_socket = std::path::PathBuf::from(
            arguments
                .next()
                .context("supervisor environment socket is missing")?,
        );
        (Some(launcher_pid), Some(environment_socket), None)
    } else {
        if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--boundary-socket")) {
            bail!("supervisor boundary socket selector is missing");
        }
        let boundary_socket = std::path::PathBuf::from(
            arguments
                .next()
                .context("supervisor boundary socket is missing")?,
        );
        (None, None, Some(boundary_socket))
    };
    let mut separator = arguments.next();
    let privilege = if separator.as_deref() == Some(std::ffi::OsStr::new("--privilege-request")) {
        if operation == "dispatch-enrolled" {
            bail!("administrator launch requires independent interactive dispatch");
        }
        let value = arguments
            .next()
            .context("administrator launch request is missing")?;
        let value = value
            .to_str()
            .filter(|value| value.len() <= 16 * 1024)
            .context("administrator launch request is invalid")?;
        let request: dev_auth::privilege::grants::GrantRequest = serde_json::from_str(value)
            .map_err(|_| anyhow::anyhow!("administrator launch request is invalid"))?;
        request
            .validate()
            .map_err(|_| anyhow::anyhow!("administrator launch request is invalid"))?;
        separator = arguments.next();
        Some(request)
    } else {
        None
    };
    if separator.as_deref() != Some(std::ffi::OsStr::new("--")) {
        bail!("supervisor requires -- before workload arguments");
    }
    let arguments = arguments.collect::<Vec<_>>();
    if let Some(session_id) = session_id {
        let status = dev_auth::supervisor::run_root_supervisor_with_grant(
            owner_uid,
            &workload,
            &cwd,
            &session_id,
            tool_bin
                .as_deref()
                .context("strong supervisor tool-plane is missing")?,
            boundary_socket
                .as_deref()
                .context("strong supervisor boundary socket is missing")?,
            dev_auth::supervisor::StrongWorkloadLaunchInputs {
                arguments: &arguments,
                privilege: privilege.as_ref(),
            },
        )?;
        Ok(exit_status_code(status))
    } else {
        let dispatch = if operation == "dispatch-enrolled" {
            dev_auth::supervisor::run_enrolled_dispatcher_with_grant
        } else {
            dev_auth::supervisor::run_root_dispatcher_with_grant
        };
        let status = dispatch(
            owner_uid,
            &workload,
            &cwd,
            launcher_pid.context("privileged dispatcher launcher PID is missing")?,
            environment_socket
                .as_deref()
                .context("privileged dispatcher environment socket is missing")?,
            &arguments,
            privilege.as_ref(),
        )?;
        Ok(exit_status_code(status))
    }
}

#[cfg(target_os = "linux")]
fn take_inherited_startup_descriptor(
    descriptor: std::os::fd::RawFd,
) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    if descriptor < 3 {
        bail!("startup proof descriptor is invalid");
    }
    // SAFETY: this read-only syscall accepts the numeric descriptor, no pointer.
    // No owning Rust handle exists for an inherited entry-point descriptor yet.
    if unsafe { nix::libc::fcntl(descriptor, nix::libc::F_GETFD) } < 0 {
        bail!("startup proof descriptor is unavailable");
    }
    // SAFETY: a private single-threaded process entry point claims this valid
    // inherited descriptor exactly once; it is then owned through cleanup.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(descriptor) })
}

#[cfg(target_os = "linux")]
fn run_supervisor_child_os() -> Result<i32> {
    let mut arguments = std::env::args_os().skip(2);
    let session_id = arguments
        .next()
        .context("supervisor child session is missing")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("supervisor child session is not UTF-8"))?;
    let workload = arguments
        .next()
        .context("supervisor child workload is missing")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("supervisor child workload is not UTF-8"))?;
    let cgroup = std::path::PathBuf::from(
        arguments
            .next()
            .context("supervisor child cgroup is missing")?,
    );
    let launcher = std::path::PathBuf::from(
        arguments
            .next()
            .context("supervisor child launcher is missing")?,
    );
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--sandbox")) {
        bail!("supervisor child sandbox selector is missing");
    }
    let sandbox = match arguments.next().as_deref() {
        Some(value) if value == std::ffi::OsStr::new("none") => None,
        Some(value) if value == std::ffi::OsStr::new("configured") => {
            let executable = std::path::PathBuf::from(
                arguments
                    .next()
                    .context("supervisor child sandbox executable is missing")?,
            );
            let argument_separator = match arguments.next().as_deref() {
                Some(value) if value == std::ffi::OsStr::new("separator") => true,
                Some(value) if value == std::ffi::OsStr::new("direct") => false,
                _ => bail!("supervisor child sandbox separator mode is invalid"),
            };
            let network_namespace = arguments
                .next()
                .context("supervisor child sandbox network-namespace contract is missing")?
                .into_string()
                .map_err(|_| anyhow::anyhow!("sandbox network-namespace contract is not UTF-8"))?;
            let network_namespace =
                dev_auth::policy_v2::SandboxNetworkNamespace::parse(&network_namespace)?;
            let count = arguments
                .next()
                .context("supervisor child sandbox argument count is missing")?
                .into_string()
                .map_err(|_| anyhow::anyhow!("sandbox argument count is not UTF-8"))?
                .parse::<usize>()
                .context("supervisor child sandbox argument count is invalid")?;
            if count > 128 {
                bail!("supervisor child sandbox argument count is oversized");
            }
            let mut adapter_arguments = Vec::with_capacity(count);
            for _ in 0..count {
                adapter_arguments.push(
                    arguments
                        .next()
                        .context("supervisor child sandbox argument is missing")?,
                );
            }
            Some(dev_auth::supervisor::SandboxLaunch {
                executable,
                arguments: adapter_arguments,
                // The admitted native child derives this declaration from its
                // current policy; private argv supplies no template authority.
                inherited_descriptor_arguments: Vec::new(),
                argument_separator,
                network_namespace,
            })
        }
        _ => bail!("supervisor child sandbox selector is invalid"),
    };
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--gate-fd")) {
        bail!("supervisor child admission gate selector is missing");
    }
    let gate_fd = arguments
        .next()
        .context("supervisor child admission gate is missing")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("supervisor child admission gate is not UTF-8"))?
        .parse::<std::os::fd::RawFd>()
        .context("supervisor child admission gate is invalid")?;
    let mut separator = arguments.next();
    let startup_fd = if separator.as_deref() == Some(std::ffi::OsStr::new("--startup-fd")) {
        let value = arguments
            .next()
            .context("supervisor child startup descriptor is missing")?;
        let descriptor = value
            .to_str()
            .context("supervisor child startup descriptor is invalid")?
            .parse::<std::os::fd::RawFd>()
            .context("supervisor child startup descriptor is invalid")?;
        separator = arguments.next();
        Some(take_inherited_startup_descriptor(descriptor)?)
    } else {
        None
    };
    let execution_release_fd = if startup_fd.is_some() {
        if separator.as_deref() != Some(std::ffi::OsStr::new("--exec-release-fd")) {
            bail!("paired execution release descriptor is missing");
        }
        let value = arguments
            .next()
            .context("execution release descriptor is missing")?;
        let raw = value
            .to_str()
            .context("execution release descriptor is invalid")?
            .parse::<std::os::fd::RawFd>()
            .context("execution release descriptor is invalid")?;
        if startup_fd
            .as_ref()
            .is_some_and(|fd| std::os::fd::AsRawFd::as_raw_fd(fd) == raw)
        {
            bail!("execution release aliases startup proof");
        }
        separator = arguments.next();
        Some(take_inherited_startup_descriptor(raw)?)
    } else {
        None
    };
    if separator.as_deref() != Some(std::ffi::OsStr::new("--")) {
        bail!("supervisor child requires -- before workload arguments");
    }
    let arguments = arguments.collect::<Vec<_>>();
    let status = dev_auth::supervisor::run_supervisor_child_with_descriptors(
        &session_id,
        &workload,
        &cgroup,
        &launcher,
        sandbox.as_ref(),
        dev_auth::supervisor::SupervisorChildDescriptors {
            gate: gate_fd,
            startup: startup_fd,
            execution_release: execution_release_fd,
        },
        &arguments,
    )?;
    workload_status_code(status)
}

#[cfg(target_os = "linux")]
fn run_sandbox_adapter_os() -> Result<i32> {
    let mut arguments = std::env::args_os().skip(2);
    let selector = |arguments: &mut std::iter::Skip<std::env::ArgsOs>, name: &str| {
        if arguments.next().as_deref() != Some(std::ffi::OsStr::new(name)) {
            bail!("sandbox intermediate selector is invalid");
        }
        arguments
            .next()
            .context("sandbox intermediate selector value is missing")
    };
    let session = selector(&mut arguments, "--session")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("sandbox intermediate session is not UTF-8"))?;
    let workload = selector(&mut arguments, "--workload")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("sandbox intermediate workload is not UTF-8"))?;
    let launcher = std::path::PathBuf::from(selector(&mut arguments, "--launcher")?);
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--")) {
        bail!("sandbox intermediate requires -- before workload arguments");
    }
    dev_auth::supervisor::run_sandbox_adapter(
        &session,
        &workload,
        &launcher,
        &arguments.collect::<Vec<_>>(),
    )?;
    bail!("sandbox intermediate returned unexpectedly")
}

#[cfg(target_os = "linux")]
fn run_sandbox_child_os() -> Result<i32> {
    let mut arguments = std::env::args_os().skip(2);
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--session")) {
        bail!("sandbox child session selector is missing");
    }
    let session_id = arguments
        .next()
        .context("sandbox child session is missing")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("sandbox child session is not UTF-8"))?;
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--workload")) {
        bail!("sandbox child workload selector is missing");
    }
    let workload = arguments
        .next()
        .context("sandbox child workload is missing")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("sandbox child workload is not UTF-8"))?;
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--launcher")) {
        bail!("sandbox child launcher selector is missing");
    }
    let launcher = std::path::PathBuf::from(
        arguments
            .next()
            .context("sandbox child launcher is missing")?,
    );
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--network-namespace")) {
        bail!("sandbox child network-namespace selector is missing");
    }
    let network_namespace = arguments
        .next()
        .context("sandbox child network-namespace contract is missing")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("sandbox network-namespace contract is not UTF-8"))?;
    let network_namespace =
        dev_auth::policy_v2::SandboxNetworkNamespace::parse(&network_namespace)?;
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--parent-network-namespace")) {
        bail!("sandbox child parent network-namespace selector is missing");
    }
    let parent_network_namespace = arguments
        .next()
        .context("sandbox child parent network namespace is missing")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("parent network namespace is not UTF-8"))?
        .parse::<u64>()
        .context("sandbox child parent network namespace is invalid")?;
    let mut separator = arguments.next();
    let startup_fd = if separator.as_deref() == Some(std::ffi::OsStr::new("--startup-fd")) {
        let value = arguments
            .next()
            .context("sandbox child startup descriptor is missing")?;
        let descriptor = value
            .to_str()
            .context("sandbox child startup descriptor is invalid")?
            .parse::<std::os::fd::RawFd>()
            .context("sandbox child startup descriptor is invalid")?;
        separator = arguments.next();
        Some(take_inherited_startup_descriptor(descriptor)?)
    } else {
        None
    };
    let execution_release_fd = if startup_fd.is_some() {
        if separator.as_deref() != Some(std::ffi::OsStr::new("--exec-release-fd")) {
            bail!("paired execution release descriptor is missing");
        }
        let value = arguments
            .next()
            .context("execution release descriptor is missing")?;
        let raw = value
            .to_str()
            .context("execution release descriptor is invalid")?
            .parse::<std::os::fd::RawFd>()
            .context("execution release descriptor is invalid")?;
        if startup_fd
            .as_ref()
            .is_some_and(|fd| std::os::fd::AsRawFd::as_raw_fd(fd) == raw)
        {
            bail!("execution release aliases startup proof");
        }
        separator = arguments.next();
        Some(take_inherited_startup_descriptor(raw)?)
    } else {
        None
    };
    if separator.as_deref() != Some(std::ffi::OsStr::new("--")) {
        bail!("sandbox child requires -- before workload arguments");
    }
    let arguments = arguments.collect::<Vec<_>>();
    let status = dev_auth::supervisor::run_sandbox_child_with_startup(
        &session_id,
        &workload,
        &launcher,
        network_namespace,
        parent_network_namespace,
        dev_auth::supervisor::WorkloadStartupDescriptors {
            proof: startup_fd,
            release: execution_release_fd,
        },
        &arguments,
    )?;
    workload_status_code(status)
}

#[cfg(target_os = "linux")]
fn run_agent_proxy_os() -> Result<i32> {
    let mut arguments = std::env::args_os().skip(2);
    let selector = |arguments: &mut std::iter::Skip<std::env::ArgsOs>, expected: &str| {
        if arguments.next().as_deref() != Some(std::ffi::OsStr::new(expected)) {
            bail!("broker SSH agent selector is invalid");
        }
        arguments
            .next()
            .context("broker SSH agent selector value is missing")
    };
    let session = selector(&mut arguments, "--session")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("broker SSH agent session is not UTF-8"))?;
    let owner_uid = selector(&mut arguments, "--owner-uid")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("broker SSH agent native owner is not UTF-8"))?
        .parse::<u32>()
        .context("broker SSH agent native owner is invalid")?;
    let profile = selector(&mut arguments, "--profile")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("broker SSH agent profile is not UTF-8"))?;
    let purpose = selector(&mut arguments, "--purpose")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("broker SSH agent purpose is not UTF-8"))?;
    let purpose = match purpose.as_str() {
        "git-signing" => dev_auth::broker_protocol::SshOperationPurpose::GitSigning,
        "authentication" => dev_auth::broker_protocol::SshOperationPurpose::Authentication,
        _ => bail!("broker SSH agent purpose is invalid"),
    };
    let socket = std::path::PathBuf::from(selector(&mut arguments, "--socket")?);
    let broker = std::path::PathBuf::from(selector(&mut arguments, "--broker")?);
    if arguments.next().is_some() {
        bail!("broker SSH agent received trailing arguments");
    }
    dev_auth::broker_agent::run_agent_proxy(
        owner_uid, &session, &profile, purpose, &socket, &broker,
    )?;
    bail!("broker SSH agent stopped unexpectedly")
}

#[cfg(unix)]
fn setup_mode(value: Option<&str>) -> Result<dev_auth::setup::InstallMode> {
    match value.unwrap_or("strong") {
        "strong" => Ok(dev_auth::setup::InstallMode::Strong),
        "user-only" => Ok(dev_auth::setup::InstallMode::UserOnly),
        _ => bail!("setup mode must be strong or user-only"),
    }
}

#[cfg(unix)]
fn setup_paths(mode: dev_auth::setup::InstallMode) -> Result<dev_auth::setup::SetupPaths> {
    match mode {
        dev_auth::setup::InstallMode::Strong => Ok(dev_auth::setup::SetupPaths::strong()),
        dev_auth::setup::InstallMode::UserOnly => {
            let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
                .context("effective user account does not exist")?;
            Ok(dev_auth::setup::SetupPaths::user_only(&user.dir))
        }
    }
}

#[cfg(unix)]
fn apply_setup_plan_v3_with_sources(
    plan: &dev_auth::setup_v3::SetupPlanV3,
    digest: &str,
    credential_sources: &std::collections::BTreeMap<
        String,
        dev_auth::credential_input::CredentialInputSource,
    >,
    format: &str,
) -> Result<i32> {
    let mut allowed_owner_uids = plan
        .accounts
        .iter()
        .map(|account| account.uid)
        .collect::<std::collections::BTreeSet<_>>();
    if plan.intent.mode == dev_auth::deployment::DeploymentMode::Strong {
        allowed_owner_uids.insert(0);
    }
    let mut stdin = std::io::stdin().lock();
    let report = dev_auth::setup_v3::apply_setup_plan_v3_from_sources(
        plan,
        digest,
        credential_sources,
        &dev_auth::credential_input::CredentialInputContext {
            mode: plan.intent.mode,
            allowed_owner_uids,
        },
        &mut stdin,
    )?;
    if format == "json" {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!("changed={}", report.changed);
        println!("verified={}", report.verified);
        println!("next_action={}", report.next_action);
        for slot in &report.input_required {
            println!("input_required={slot}");
        }
        for slot in &report.blocked {
            println!("blocked={slot}");
        }
    }
    Ok(if !report.input_required.is_empty() {
        3
    } else if !report.blocked.is_empty() {
        2
    } else {
        0
    })
}

#[cfg(target_os = "linux")]
fn authorized_setup_exit_code(
    outcome: dev_auth::setup_authorization::StrongSetupApplyAuthorizationOutcome,
) -> Result<i32> {
    use dev_auth::setup_authorization::StrongSetupApplyAuthorizationOutcome;

    match outcome {
        StrongSetupApplyAuthorizationOutcome::HelperExited(termination) => Ok(termination
            .code
            .or_else(|| termination.signal.map(|signal| 128 + signal))
            .unwrap_or(255)),
        StrongSetupApplyAuthorizationOutcome::AuthorizationNotCompleted => {
            bail!("strong setup authorization did not complete")
        }
        StrongSetupApplyAuthorizationOutcome::Unavailable(_) => {
            bail!("the configured strong setup authorization backend is unavailable")
        }
    }
}

#[cfg(target_os = "linux")]
struct ParsedSetupHelperApply {
    plan: std::path::PathBuf,
    digest: String,
    format: String,
    credential_sources:
        std::collections::BTreeMap<String, dev_auth::credential_input::CredentialInputSource>,
    canonical_arguments: Vec<std::ffi::OsString>,
}

#[cfg(target_os = "linux")]
fn parse_setup_helper_apply(
    arguments: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<ParsedSetupHelperApply> {
    use dev_auth::setup_authorization::{SetupApplyCredentialInput, StrongSetupApplyAuthorization};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let supplied_arguments = arguments.into_iter().collect::<Vec<_>>();
    let mut arguments = supplied_arguments.iter().cloned();
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("apply-v3")) {
        bail!("setup helper accepts only the apply-v3 protocol")
    }
    let mut plan = None;
    let mut digest = None;
    let mut format = None;
    let mut credential_sources = std::collections::BTreeMap::new();
    let mut authorization_credentials = Vec::new();
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--plan") if plan.is_none() => {
                plan = Some(std::path::PathBuf::from(
                    arguments.next().context("--plan requires a path")?,
                ));
            }
            Some("--sha256") if digest.is_none() => {
                digest = Some(
                    arguments
                        .next()
                        .context("--sha256 requires a digest")?
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("setup plan digest is not UTF-8"))?,
                );
            }
            Some("--credential-stdin") => {
                let slot = arguments
                    .next()
                    .context("--credential-stdin requires SLOT")?
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("credential slot is not UTF-8"))?;
                if credential_sources
                    .insert(
                        slot.clone(),
                        dev_auth::credential_input::CredentialInputSource::Stdin,
                    )
                    .is_some()
                {
                    bail!("credential input slot was defined more than once");
                }
                authorization_credentials.push(SetupApplyCredentialInput::stdin(slot));
            }
            Some("--credential-file") => {
                let value = arguments
                    .next()
                    .context("--credential-file requires SLOT=PATH")?;
                let bytes = value.as_bytes();
                let separator = bytes
                    .iter()
                    .position(|byte| *byte == b'=')
                    .context("--credential-file requires SLOT=PATH")?;
                let slot = std::str::from_utf8(&bytes[..separator])
                    .context("credential slot is not UTF-8")?
                    .to_owned();
                let path = std::path::PathBuf::from(std::ffi::OsString::from_vec(
                    bytes[separator + 1..].to_vec(),
                ));
                if credential_sources
                    .insert(
                        slot.clone(),
                        dev_auth::credential_input::CredentialInputSource::File(path.clone()),
                    )
                    .is_some()
                {
                    bail!("credential input slot was defined more than once");
                }
                authorization_credentials.push(SetupApplyCredentialInput::file(slot, path));
            }
            Some("--credential-fd") => {
                bail!("setup helper does not accept credential file descriptors")
            }
            Some("--format") if format.is_none() => {
                format = Some(
                    arguments
                        .next()
                        .context("--format requires a value")?
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("setup apply format is not UTF-8"))?,
                );
            }
            _ => bail!("setup helper received an unsupported or duplicate argument"),
        }
    }
    let plan = plan.context("setup helper requires --plan PATH")?;
    let digest = digest.context("setup helper requires --sha256 HEX")?;
    let format = format.context("setup helper requires --format human|json")?;
    let authorization =
        StrongSetupApplyAuthorization::new(&plan, &digest, &format, authorization_credentials)?;
    let canonical_arguments = authorization.native_arguments();
    if supplied_arguments != canonical_arguments {
        bail!("setup helper arguments are not in the canonical protocol form");
    }
    Ok(ParsedSetupHelperApply {
        plan,
        digest,
        format,
        credential_sources,
        canonical_arguments,
    })
}

/// Replace this process with the verified setup candidate as `arg0`, with a
/// cleared environment in the root directory. Returns only the failure.
#[cfg(unix)]
fn exec_setup_candidate<I, S>(
    candidate: &std::path::Path,
    arg0: &str,
    arguments: I,
) -> anyhow::Error
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    use std::os::unix::process::CommandExt;

    let error = std::process::Command::new(candidate)
        .arg0(arg0)
        .args(arguments)
        .env_clear()
        .current_dir("/")
        .exec();
    anyhow::Error::new(error).context(format!(
        "execute verified setup candidate {}",
        candidate.display()
    ))
}

#[cfg(target_os = "linux")]
fn run_setup_helper_os() -> Result<i32> {
    let request = parse_setup_helper_apply(std::env::args_os().skip(1))?;
    let handoff = dev_auth::setup_v3::read_root_setup_plan_handoff_at(&request.plan)
        .context("setup helper accepts only a root-custodied full setup plan")?;
    if !handoff.is_strong() {
        bail!("setup helper accepts only strong setup plans")
    }
    if let Some(candidate) = handoff.candidate(&request.digest)? {
        return Err(exec_setup_candidate(
            &candidate,
            "dev-auth-setup-helper",
            &request.canonical_arguments,
        ));
    }
    let plan = dev_auth::setup_v3::read_root_setup_plan_v3_at(&request.plan)
        .context("setup helper accepts only a root-custodied full setup plan")?;

    let current = std::fs::canonicalize(std::env::current_exe()?)
        .context("resolve running setup helper executable")?;
    let accepted_candidate = std::fs::canonicalize(&plan.installation.request.source_executable)
        .context("resolve accepted setup candidate executable")?;
    if current != accepted_candidate {
        dev_auth::setup::validate_running_setup_helper()?;
    }
    apply_setup_plan_v3_with_sources(
        &plan,
        &request.digest,
        &request.credential_sources,
        &request.format,
    )
}

#[cfg(unix)]
fn run_setup(mut arguments: impl Iterator<Item = String>) -> Result<i32> {
    let operation = arguments.next().context(usage())?;
    match operation.as_str() {
        #[cfg(target_os = "linux")]
        "install-privilege-policy" | "update-privilege-policy" => {
            let mut source = None;
            let mut sha = None;
            let mut current = None;
            while let Some(argument) = arguments.next() {
                match argument.as_str() {
                    "--source" if source.is_none() => {
                        source = Some(arguments.next().context("policy source is required")?)
                    }
                    "--sha256" if sha.is_none() => {
                        sha = Some(arguments.next().context("policy digest is required")?)
                    }
                    "--current-sha256" if current.is_none() => {
                        current = Some(
                            arguments
                                .next()
                                .context("current policy digest is required")?,
                        )
                    }
                    _ => bail!("invalid administrative policy invocation"),
                }
            }
            if (operation == "update-privilege-policy") != current.is_some() {
                bail!("administrative policy update requires exact current authority");
            }
            let source = source.context("policy source is required")?;
            let sha = sha.context("policy digest is required")?;
            let changed = dev_auth::setup::install_privilege_policy(
                std::path::Path::new(&source),
                &sha,
                current.as_deref(),
            )?;
            println!(
                "{}",
                serde_json::json!({"schema":"dev-auth-privilege-policy-result-v1","changed":changed,"granted":false})
            );
            Ok(0)
        }
        "template" => {
            let name = arguments.next().with_context(|| {
                format!(
                    "setup template requires one of: {}",
                    dev_auth::SETUP_TEMPLATE_NAMES.join(", ")
                )
            })?;
            run_setup_template(name, arguments.collect())
        }
        "discover" => {
            let mut mode = None;
            let mut administrator_policy = None;
            let mut user_configurations = Vec::new();
            while let Some(argument) = arguments.next() {
                match argument.as_str() {
                    "--mode" if mode.is_none() => {
                        mode = Some(arguments.next().context("--mode requires a value")?)
                    }
                    "--administrator-policy" if administrator_policy.is_none() => {
                        administrator_policy = Some(std::path::PathBuf::from(
                            arguments
                                .next()
                                .context("--administrator-policy requires a path")?,
                        ));
                    }
                    "--user-config" => {
                        let value = arguments
                            .next()
                            .context("--user-config requires USER=PATH")?;
                        let (user, path) = value
                            .split_once('=')
                            .context("--user-config requires USER=PATH")?;
                        if user.is_empty() || path.is_empty() {
                            bail!("--user-config requires nonempty USER=PATH");
                        }
                        user_configurations.push((user.to_owned(), std::path::PathBuf::from(path)));
                    }
                    _ => bail!("setup discover received an unsupported or duplicate argument"),
                }
            }
            let report = dev_auth::setup::discover_setup_with_configuration(
                setup_mode(mode.as_deref())?,
                administrator_policy.as_deref(),
                &user_configurations,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(0)
        }
        "readiness" => {
            let mut mode = None;
            while let Some(argument) = arguments.next() {
                match argument.as_str() {
                    "--mode" if mode.is_none() => {
                        mode = Some(arguments.next().context("--mode requires a value")?)
                    }
                    _ => bail!("setup readiness received an unsupported or duplicate argument"),
                }
            }
            let report = dev_auth::setup::setup_readiness(setup_mode(mode.as_deref())?)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(if report.next_action == "ready" { 0 } else { 1 })
        }
        "verify-release" => {
            let mut root = None;
            let mut manifest = None;
            let mut artifact = None;
            while let Some(argument) = arguments.next() {
                let destination = match argument.as_str() {
                    "--root" if root.is_none() => &mut root,
                    "--manifest" if manifest.is_none() => &mut manifest,
                    "--artifact" if artifact.is_none() => &mut artifact,
                    _ => bail!("release verification received an unsupported argument"),
                };
                *destination = Some(arguments.next().context("release path is missing")?);
            }
            let path = |value: Option<String>, flag: &str| -> Result<std::path::PathBuf> {
                let path = std::path::PathBuf::from(
                    value.with_context(|| format!("release verification requires {flag} PATH"))?,
                );
                if !path.is_absolute() {
                    bail!("release verification paths must be absolute");
                }
                Ok(path)
            };
            let report = dev_auth::release_manifest::verify_dev_auth_release(
                &path(root, "--root")?,
                &path(manifest, "--manifest")?,
                &path(artifact, "--artifact")?,
            )?;
            println!("{}", serde_json::to_string(&report)?);
            Ok(0)
        }
        "plan-release" => {
            let mut root = None;
            let mut manifest = None;
            let mut artifact = None;
            let mut output = None;
            let mut mode = None;
            while let Some(argument) = arguments.next() {
                match argument.as_str() {
                    "--root" if root.is_none() => {
                        root = Some(arguments.next().context("--root requires a path")?)
                    }
                    "--manifest" if manifest.is_none() => {
                        manifest = Some(arguments.next().context("--manifest requires a path")?)
                    }
                    "--artifact" if artifact.is_none() => {
                        artifact = Some(arguments.next().context("--artifact requires a path")?)
                    }
                    "--output" if output.is_none() => {
                        output = Some(arguments.next().context("--output requires a path")?)
                    }
                    "--mode" if mode.is_none() => {
                        mode = Some(arguments.next().context("--mode requires a value")?)
                    }
                    _ => bail!("release setup planning received an unsupported argument"),
                }
            }
            let absolute = |value: Option<String>, flag: &str| -> Result<std::path::PathBuf> {
                let path = std::path::PathBuf::from(
                    value
                        .with_context(|| format!("release setup planning requires {flag} PATH"))?,
                );
                if !path.is_absolute() {
                    bail!("release setup planning paths must be absolute");
                }
                Ok(path)
            };
            let root = absolute(root, "--root")?;
            let manifest = absolute(manifest, "--manifest")?;
            let artifact = absolute(artifact, "--artifact")?;
            let output = absolute(output, "--output")?;
            let verified =
                dev_auth::release_manifest::verify_dev_auth_release(&root, &manifest, &artifact)?;
            let plan = dev_auth::setup::build_verified_release_plan(
                setup_mode(mode.as_deref())?,
                false,
                verified,
            )?;
            let digest = dev_auth::setup::write_plan_at(&output, &plan)?;
            println!("setup_plan_path={}", output.display());
            println!("setup_plan_sha256={digest}");
            Ok(0)
        }
        "plan" => {
            let supplied = arguments.collect::<Vec<_>>();
            let mut arguments = supplied.iter().cloned();
            let mut deployment = None;
            let mut output = None;
            let mut format = None;
            let mut release_root = None;
            let mut release_manifest = None;
            let mut release_artifact = None;
            let mut accepted_release = false;
            let mut cli = dev_auth::deployment::DeploymentCliInput::default();
            while let Some(argument) = arguments.next() {
                match argument.as_str() {
                    "--deployment" if deployment.is_none() => {
                        deployment = Some(arguments.next().context("--deployment requires a path")?)
                    }
                    "--purpose" if cli.purpose.is_none() => {
                        cli.purpose = Some(match arguments.next().as_deref() {
                            Some("credentials") => dev_auth::deployment::SetupPurpose::Credentials,
                            Some("privilege-only") => {
                                dev_auth::deployment::SetupPurpose::PrivilegeOnly
                            }
                            _ => bail!("setup purpose must be credentials or privilege-only"),
                        });
                    }
                    "--grant-policy" if cli.grant_policy.is_none() => {
                        cli.grant_policy = Some(std::path::PathBuf::from(
                            arguments.next().context("--grant-policy requires a path")?,
                        ));
                    }
                    "--mode" if cli.mode.is_none() => {
                        cli.mode = Some(
                            arguments
                                .next()
                                .context("--mode requires a value")?
                                .parse()?,
                        )
                    }
                    "--channel" if cli.channel.is_none() => {
                        cli.channel = Some(
                            arguments
                                .next()
                                .context("--channel requires a value")?
                                .parse()?,
                        )
                    }
                    "--offline" if cli.offline.is_none() => cli.offline = Some(true),
                    "--accepted-release" if !accepted_release => accepted_release = true,
                    "--release-root" if release_root.is_none() => {
                        release_root =
                            Some(arguments.next().context("--release-root requires a path")?)
                    }
                    "--release-manifest" if release_manifest.is_none() => {
                        release_manifest = Some(
                            arguments
                                .next()
                                .context("--release-manifest requires a path")?,
                        )
                    }
                    "--release-artifact" if release_artifact.is_none() => {
                        release_artifact = Some(
                            arguments
                                .next()
                                .context("--release-artifact requires a path")?,
                        )
                    }
                    "--activation" if cli.activation.is_none() => {
                        cli.activation = Some(
                            arguments
                                .next()
                                .context("--activation requires a value")?
                                .parse()?,
                        )
                    }
                    "--administrator-policy" if cli.administrator_policy.is_none() => {
                        cli.administrator_policy = Some(std::path::PathBuf::from(
                            arguments
                                .next()
                                .context("--administrator-policy requires a path")?,
                        ))
                    }
                    "--user-config" => {
                        let value = arguments
                            .next()
                            .context("--user-config requires USER=PATH")?;
                        let (user, path) = value
                            .split_once('=')
                            .context("--user-config requires USER=PATH")?;
                        cli.user_configs
                            .push((user.into(), std::path::PathBuf::from(path)));
                    }
                    "--user-policy" => {
                        let value = arguments
                            .next()
                            .context("--user-policy requires USER=PATH")?;
                        let (user, path) = value
                            .split_once('=')
                            .context("--user-policy requires USER=PATH")?;
                        cli.user_policies
                            .push((user.into(), std::path::PathBuf::from(path)));
                    }
                    "--credential-intent" => {
                        let value = arguments
                            .next()
                            .context("--credential-intent requires SLOT=INTENT")?;
                        let (slot, intent) = value
                            .split_once('=')
                            .context("--credential-intent requires SLOT=INTENT")?;
                        cli.credential_intents.push((slot.into(), intent.parse()?));
                    }
                    "--output" if output.is_none() => {
                        output = Some(arguments.next().context("--output requires a path")?)
                    }
                    "--format" if format.is_none() => {
                        format = Some(arguments.next().context("--format requires a value")?)
                    }
                    _ => bail!("setup plan received an unsupported or duplicate argument"),
                }
            }
            let output =
                std::path::PathBuf::from(output.context("setup plan requires --output PATH")?);
            if !output.is_absolute() {
                bail!("setup plan output path must be absolute");
            }
            let format = format.as_deref().unwrap_or("human");
            if !matches!(format, "human" | "json") {
                bail!("setup plan format must be human or json");
            }
            let document = deployment
                .map(|value| {
                    dev_auth::deployment::read_deployment_document(&std::path::PathBuf::from(value))
                })
                .transpose()?;
            let intent = dev_auth::deployment::normalize_deployment(document, cli)?;
            let install_mode = match intent.mode {
                dev_auth::deployment::DeploymentMode::Strong => {
                    dev_auth::setup::InstallMode::Strong
                }
                dev_auth::deployment::DeploymentMode::UserOnly => {
                    dev_auth::setup::InstallMode::UserOnly
                }
            };
            let release_storage = dev_auth::stable_release::native_release_storage(install_mode)?;
            let local_release = match (release_root, release_manifest, release_artifact) {
                (None, None, None) => None,
                (Some(root), Some(manifest), Some(artifact)) => {
                    if !intent.offline {
                        bail!("an explicit release bundle requires --offline");
                    }
                    let paths = [
                        std::path::PathBuf::from(root),
                        std::path::PathBuf::from(manifest),
                        std::path::PathBuf::from(artifact),
                    ];
                    if paths.iter().any(|path| !path.is_absolute()) {
                        bail!("explicit release bundle paths must be absolute");
                    }
                    Some(paths)
                }
                _ => bail!(
                    "--release-root, --release-manifest, and --release-artifact must be provided together"
                ),
            };
            let staged = if let Some([root, manifest, artifact]) = local_release {
                dev_auth::stable_release::stage_verified_release_from_paths(
                    &release_storage,
                    &root,
                    &manifest,
                    &artifact,
                )?
            } else {
                dev_auth::stable_release::stage_latest_stable_release(
                    &release_storage,
                    intent.offline || accepted_release,
                )?
            };
            match dev_auth::setup_v3::planning_role(install_mode, &staged.verified)? {
                dev_auth::setup_v3::PlanningRole::Candidate => {}
                dev_auth::setup_v3::PlanningRole::Delegate(_) if accepted_release => {
                    bail!("the accepted Dev Auth release changed after it was selected; run setup plan again")
                }
                dev_auth::setup_v3::PlanningRole::Delegate(candidate) => {
                    return Err(exec_setup_candidate(
                        &candidate,
                        "dev-auth",
                        ["setup", "plan"]
                            .into_iter()
                            .chain(supplied.iter().map(String::as_str))
                            .chain(["--accepted-release"]),
                    ));
                }
            }
            let plan = dev_auth::setup_v3::build_setup_plan_v3_for_verified_release(
                intent,
                staged.verified,
            );
            let result = plan.and_then(|plan| {
                dev_auth::setup_v3::write_setup_plan_v3_at(&output, &plan)
                    .map(|digest| (plan, digest))
            });
            let (plan, digest) = result?;
            match format {
                "human" => {
                    println!("setup_plan_path={}", output.display());
                    println!("setup_plan_sha256={digest}");
                    println!("release_version={}", plan.installation.request.version);
                }
                "json" => println!(
                    "{}",
                    serde_json::json!({
                        "schema": "dev-auth-setup-plan-result-v1",
                        "plan": output,
                        "sha256": digest,
                        "release_version": plan.installation.request.version,
                    })
                ),
                _ => bail!("setup plan format changed after validation"),
            }
            Ok(0)
        }
        "apply" => {
            let mut plan_path = None;
            let mut digest = None;
            let mut format = None;
            let mut authorize = None;
            let mut credential_sources = std::collections::BTreeMap::new();
            #[cfg(target_os = "linux")]
            let mut authorization_credentials = Vec::new();
            while let Some(argument) = arguments.next() {
                match argument.as_str() {
                    "--plan" if plan_path.is_none() => {
                        plan_path = Some(arguments.next().context("--plan requires a path")?)
                    }
                    "--sha256" if digest.is_none() => {
                        digest = Some(arguments.next().context("--sha256 requires a digest")?)
                    }
                    "--authorize" if authorize.is_none() => {
                        authorize = Some(arguments.next().context("--authorize requires a value")?)
                    }
                    "--credential-stdin" => {
                        let slot = arguments
                            .next()
                            .context("--credential-stdin requires SLOT")?;
                        if credential_sources
                            .insert(
                                slot.clone(),
                                dev_auth::credential_input::CredentialInputSource::Stdin,
                            )
                            .is_some()
                        {
                            bail!("credential input slot was defined more than once");
                        }
                        #[cfg(target_os = "linux")]
                        authorization_credentials.push(
                            dev_auth::setup_authorization::SetupApplyCredentialInput::stdin(slot),
                        );
                    }
                    "--credential-fd" => {
                        let value = arguments
                            .next()
                            .context("--credential-fd requires SLOT=FD")?;
                        let (slot, fd) = value
                            .split_once('=')
                            .context("--credential-fd requires SLOT=FD")?;
                        let fd = fd
                            .parse()
                            .context("credential file descriptor is invalid")?;
                        let source = dev_auth::credential_input::CredentialInputSource::Fd(fd);
                        if credential_sources.insert(slot.to_owned(), source).is_some() {
                            bail!("credential input slot was defined more than once");
                        }
                        #[cfg(target_os = "linux")]
                        authorization_credentials.push(
                            dev_auth::setup_authorization::SetupApplyCredentialInput::file_descriptor(
                                slot,
                                fd,
                            ),
                        );
                    }
                    "--credential-file" => {
                        let value = arguments
                            .next()
                            .context("--credential-file requires SLOT=PATH")?;
                        let (slot, path) = value
                            .split_once('=')
                            .context("--credential-file requires SLOT=PATH")?;
                        let path = std::path::PathBuf::from(path);
                        if !path.is_absolute() {
                            bail!("credential file path must be absolute");
                        }
                        let source =
                            dev_auth::credential_input::CredentialInputSource::File(path.clone());
                        if credential_sources.insert(slot.to_owned(), source).is_some() {
                            bail!("credential input slot was defined more than once");
                        }
                        #[cfg(target_os = "linux")]
                        authorization_credentials.push(
                            dev_auth::setup_authorization::SetupApplyCredentialInput::file(
                                slot, path,
                            ),
                        );
                    }
                    "--format" if format.is_none() => {
                        format = Some(arguments.next().context("--format requires a value")?)
                    }
                    _ => bail!("setup apply received an unsupported or duplicate argument"),
                }
            }
            let plan_path =
                std::path::PathBuf::from(plan_path.context("setup apply requires --plan PATH")?);
            if !plan_path.is_absolute() {
                bail!("setup plan path must be absolute");
            }
            let digest = digest.context("setup apply requires --sha256 HEX")?;
            let format = format.as_deref().unwrap_or("json");
            if !matches!(format, "human" | "json") {
                bail!("setup apply format must be human or json");
            }
            if let Some(authorize) = authorize {
                #[cfg(target_os = "linux")]
                {
                    if !matches!(authorize.as_str(), "sudo" | "polkit") {
                        bail!("setup apply authorization must be sudo or polkit");
                    }
                    let request =
                        dev_auth::setup_authorization::StrongSetupApplyAuthorization::new(
                            &plan_path,
                            &digest,
                            format,
                            authorization_credentials,
                        )?;
                    dev_auth::setup::validate_installed_setup_helper().context(
                        "validate the receipt-owned setup helper before requesting privilege; bootstrap strong setup as root when the helper is not installed",
                    )?;
                    if authorize == "polkit" {
                        return authorized_setup_exit_code(
                            dev_auth::setup_authorization::authorize_strong_apply_via_polkit(
                                &request,
                            )?,
                        );
                    }
                    let authorizer = dev_tools_privilege::SudoAuthorizer::new("/usr/bin/sudo")
                        .context(
                            "prepare strong setup authorization; bootstrap the receipt-owned setup helper as root when it is not installed",
                        )?;
                    return authorized_setup_exit_code(
                        dev_auth::setup_authorization::authorize_strong_apply_with(
                            &authorizer,
                            &request,
                        )?,
                    );
                }
                #[cfg(not(target_os = "linux"))]
                bail!("setup apply authorization is unavailable on this platform");
            }
            let handoff = dev_auth::setup_v3::read_setup_plan_handoff_at(&plan_path)
                .context("setup apply accepts only a full setup plan")?;
            if let Some(candidate) = handoff.candidate(&digest)? {
                return Err(exec_setup_candidate(
                    &candidate,
                    "dev-auth",
                    std::env::args_os().skip(1),
                ));
            }
            let plan = dev_auth::setup_v3::read_setup_plan_v3_at(&plan_path)
                .context("setup apply accepts only a full setup plan")?;
            apply_setup_plan_v3_with_sources(&plan, &digest, &credential_sources, format)
        }
        "migrate-v1-preview" => {
            if arguments.next().as_deref() != Some("--output") {
                bail!("setup migrate-v1-preview requires --output PATH");
            }
            let output = std::path::PathBuf::from(
                arguments
                    .next()
                    .context("setup migrate-v1-preview output path is missing")?,
            );
            if !output.is_absolute() || arguments.next().is_some() {
                bail!("setup migrate-v1-preview requires one absolute output path");
            }
            let preview = dev_auth::setup::preview_v1_migration()?;
            let digest = dev_auth::setup::write_v1_migration_preview_at(&output, &preview)?;
            println!("migration_preview_path={}", output.display());
            println!("migration_preview_sha256={digest}");
            Ok(0)
        }
        "migrate-v1" => {
            let mut config = None;
            let mut digest = None;
            let mut v1_digest = None;
            while let Some(argument) = arguments.next() {
                match argument.as_str() {
                    "--config" if config.is_none() => {
                        config = Some(arguments.next().context("--config requires a path")?)
                    }
                    "--sha256" if digest.is_none() => {
                        digest = Some(arguments.next().context("--sha256 requires a digest")?)
                    }
                    "--v1-sha256" if v1_digest.is_none() => {
                        v1_digest = Some(arguments.next().context("--v1-sha256 requires a digest")?)
                    }
                    _ => bail!("v1 migration received an unsupported argument"),
                }
            }
            let config =
                std::path::PathBuf::from(config.context("v1 migration requires --config PATH")?);
            if !config.is_absolute() {
                bail!("v1 migration configuration path must be absolute");
            }
            let report = dev_auth::setup::migrate_v1_configuration(
                &config,
                &digest.context("v1 migration requires --sha256 HEX")?,
                &v1_digest.context("v1 migration requires --v1-sha256 HEX")?,
            )?;
            println!("{}", serde_json::to_string(&report)?);
            Ok(0)
        }
        "enroll-system" | "enroll-user" | "rotate-system" | "rotate-user" => {
            if arguments.next().is_some() {
                bail!("setup credential enrollment accepts no arguments");
            }
            if !cfg!(target_os = "linux") {
                bail!("setup credential enrollment requires a native platform backend");
            }
            let mut value = Vec::new();
            io::stdin()
                .take(REQUEST_LIMIT + 1)
                .read_to_end(&mut value)
                .context("read system service credential from standard input")?;
            if value.len() as u64 > REQUEST_LIMIT {
                value.zeroize();
                bail!("service credential exceeds the size limit");
            }
            let result = match operation.as_str() {
                "enroll-system" => dev_auth::setup::enroll_system_service_credential(&value),
                "enroll-user" => dev_auth::enroll_user_broker_service_token(&value),
                "rotate-system" => dev_auth::setup::rotate_system_service_credential(&value),
                "rotate-user" => dev_auth::rotate_user_broker_service_token(&value),
                _ => bail!("unknown credential enrollment operation"),
            };
            value.zeroize();
            result?;
            if operation.starts_with("rotate-") {
                println!("service_credential_rotated=true");
            } else {
                println!("service_credential_enrolled=true");
            }
            Ok(0)
        }
        "revoke-system" | "revoke-user" => {
            if arguments.next().is_some() {
                bail!("credential revocation accepts no arguments");
            }
            if operation == "revoke-system" {
                dev_auth::setup::revoke_system_service_credential()?;
            } else {
                dev_auth::revoke_user_broker_service_token()?;
            }
            println!("service_credential_revoked=true");
            Ok(0)
        }
        "start-system" | "stop-system" => {
            if arguments.next().is_some() {
                bail!("system broker lifecycle operation accepts no arguments");
            }
            let report = if operation == "start-system" {
                dev_auth::setup::start_system_broker()?
            } else {
                dev_auth::setup::stop_system_broker()?
            };
            println!("{}", serde_json::to_string(&report)?);
            Ok(0)
        }
        "install-policy"
        | "update-policy"
        | "install-user-policy"
        | "update-user-policy"
        | "install-user-config"
        | "update-user-config" => {
            let mut source = None;
            let mut digest = None;
            let mut current_digest = None;
            while let Some(argument) = arguments.next() {
                match argument.as_str() {
                    "--source" if source.is_none() => {
                        source = Some(arguments.next().context("--source requires a path")?)
                    }
                    "--sha256" if digest.is_none() => {
                        digest = Some(arguments.next().context("--sha256 requires a digest")?)
                    }
                    "--current-sha256" if current_digest.is_none() => {
                        current_digest = Some(
                            arguments
                                .next()
                                .context("--current-sha256 requires a digest")?,
                        )
                    }
                    _ => bail!("configuration install received an unsupported argument"),
                }
            }
            let source = std::path::PathBuf::from(
                source.context("configuration install requires --source PATH")?,
            );
            if !source.is_absolute() {
                bail!("configuration source path must be absolute");
            }
            let digest = digest.context("configuration install requires --sha256 HEX")?;
            let is_update = operation.starts_with("update-");
            if is_update != current_digest.is_some() {
                bail!("only configuration updates accept and require --current-sha256 HEX");
            }
            let destination = match operation.as_str() {
                "install-policy" => dev_auth::setup::install_system_policy(&source, &digest)?,
                "update-policy" => dev_auth::setup::update_system_policy(
                    &source,
                    &digest,
                    &current_digest
                        .context("configuration update requires --current-sha256 HEX")?,
                )?,
                "install-user-policy" => dev_auth::setup::install_user_policy(&source, &digest)?,
                "update-user-policy" => dev_auth::setup::update_user_policy(
                    &source,
                    &digest,
                    &current_digest
                        .context("configuration update requires --current-sha256 HEX")?,
                )?,
                "install-user-config" => dev_auth::setup::install_user_config(&source, &digest)?,
                "update-user-config" => dev_auth::setup::update_user_config(
                    &source,
                    &digest,
                    &current_digest
                        .context("configuration update requires --current-sha256 HEX")?,
                )?,
                _ => bail!("unknown configuration install operation"),
            };
            println!("configuration_installed={}", destination.display());
            Ok(0)
        }
        "purge-system-state" | "purge-user-state" => {
            if arguments.next().is_some() {
                bail!("state cleanup accepts no arguments");
            }
            let report = if operation == "purge-system-state" {
                dev_auth::setup::purge_system_state()?
            } else {
                dev_auth::setup::purge_user_state()?
            };
            println!("{}", serde_json::to_string(&report)?);
            Ok(0)
        }
        "verify" => {
            let mut mode = None;
            let mut plan = None;
            let mut digest = None;
            let mut format = None;
            while let Some(argument) = arguments.next() {
                match argument.as_str() {
                    "--mode" if mode.is_none() => {
                        mode = Some(arguments.next().context("--mode requires a value")?)
                    }
                    "--plan" if plan.is_none() => {
                        plan = Some(arguments.next().context("--plan requires a path")?)
                    }
                    "--sha256" if digest.is_none() => {
                        digest = Some(arguments.next().context("--sha256 requires a digest")?)
                    }
                    "--format" if format.is_none() => {
                        format = Some(arguments.next().context("--format requires a value")?)
                    }
                    _ => bail!("setup verify received an unsupported or duplicate argument"),
                }
            }
            if let Some(plan) = plan {
                if mode.is_some() {
                    bail!("desired-state verification cannot mix --plan with --mode");
                }
                let plan = std::path::PathBuf::from(plan);
                if !plan.is_absolute() {
                    bail!("setup verify plan path must be absolute");
                }
                let format = format.as_deref().unwrap_or("json");
                if !matches!(format, "human" | "json") {
                    bail!("setup verify format must be human or json");
                }
                let digest = digest.context("setup verify requires --sha256 HEX with --plan")?;
                let handoff = dev_auth::setup_v3::read_setup_plan_handoff_at(&plan)
                    .context("setup verify accepts only a full setup plan")?;
                if let Some(candidate) = handoff.candidate(&digest)? {
                    return Err(exec_setup_candidate(
                        &candidate,
                        "dev-auth",
                        std::env::args_os().skip(1),
                    ));
                }
                let plan = dev_auth::setup_v3::read_setup_plan_v3_at(&plan)
                    .context("setup verify accepts only a full setup plan")?;
                let report = dev_auth::setup_v3::verify_setup_plan_v3(&plan, &digest)?;
                if format == "json" {
                    println!("{}", serde_json::to_string(&report)?);
                } else {
                    println!("changed={}", report.changed);
                    println!("verified={}", report.verified);
                    println!("next_action={}", report.next_action);
                }
                return Ok(if report.verified { 0 } else { 2 });
            }
            if digest.is_some() || format.is_some() {
                bail!("setup verify --sha256 and --format require --plan");
            }
            let paths = setup_paths(setup_mode(mode.as_deref())?)?;
            let report = dev_auth::setup::verify_at_read_only(&paths)?;
            println!("{}", serde_json::to_string(&report)?);
            Ok(0)
        }
        "recover" => run_setup_recovery(arguments),
        "restore" => run_setup_restoration(arguments),
        "repair" | "rollback" | "deactivate" | "uninstall" => {
            let mut mode = None;
            while let Some(argument) = arguments.next() {
                match argument.as_str() {
                    "--mode" if mode.is_none() => {
                        mode = Some(arguments.next().context("--mode requires a value")?)
                    }
                    _ => bail!("setup operation received an unsupported or duplicate argument"),
                }
            }
            let mode = setup_mode(mode.as_deref())?;
            let paths = setup_paths(mode)?;
            #[cfg(target_os = "linux")]
            if matches!(operation.as_str(), "repair" | "uninstall")
                && dev_auth::setup_v3::full_setup_maintenance_required_at(&paths)
            {
                let report = if operation == "repair" {
                    dev_auth::setup_v3::repair_setup_v3(mode)
                } else {
                    dev_auth::setup_v3::uninstall_setup_v3(mode)
                };
                let code = report.exit_code;
                println!("{}", serde_json::to_string(&report)?);
                return Ok(code);
            }
            if operation == "uninstall" {
                let report = dev_auth::setup::uninstall_native(mode)?;
                println!("{}", serde_json::to_string(&report)?);
                return Ok(0);
            }
            let report = match operation.as_str() {
                "repair" => dev_auth::setup::repair_native(mode)?,
                "rollback" => dev_auth::setup::rollback_native(mode)?,
                "deactivate" => dev_auth::setup::deactivate_transparent_launchers_at(&paths)?,
                _ => bail!("unknown setup operation"),
            };
            println!("{}", serde_json::to_string(&report)?);
            Ok(0)
        }
        _ => bail!("unknown setup operation\n{}", usage()),
    }
}

#[cfg(unix)]
fn run_setup_template(name: String, options: Vec<String>) -> Result<i32> {
    let help = |argument: &String| matches!(argument.as_str(), "--help" | "-h");
    if !help(&name) && !options.iter().any(help) {
        let document = dev_auth::setup::setup_template(&name)?;
        if options.is_empty() {
            print!("{document}");
            return Ok(0);
        }
        if name != "administrator-grant-policy" {
            bail!("setup template accepts options only for administrator-grant-policy");
        }
    }
    let matches = match completion::setup_template_command()
        .try_get_matches_from(["template".to_owned(), name].into_iter().chain(options))
    {
        Ok(matches) => matches,
        Err(error) => {
            let code = error.exit_code();
            error.print()?;
            return Ok(code);
        }
    };
    #[cfg(target_os = "linux")]
    {
        print!("{}", grant_cli::policy_template(&matches)?);
        Ok(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = matches;
        eprintln!("dev-auth: administrator grant policy subjects require the Linux administrator grant backend");
        Ok(3)
    }
}

#[cfg(not(unix))]
fn run_setup(_arguments: impl Iterator<Item = String>) -> Result<i32> {
    bail!("dev-auth setup is not supported on this platform yet")
}

#[cfg(unix)]
fn run_setup_restoration(arguments: impl Iterator<Item = String>) -> Result<i32> {
    let matches = match completion::setup_restoration_command()
        .try_get_matches_from(std::iter::once("restore".to_owned()).chain(arguments))
    {
        Ok(matches) => matches,
        Err(error) => {
            let code = error.exit_code();
            error.print()?;
            return Ok(code);
        }
    };
    let mode = setup_mode(matches.get_one::<String>("mode").map(String::as_str))?;
    let json = matches
        .get_one::<String>("format")
        .is_some_and(|format| format == "json");
    #[cfg(target_os = "linux")]
    {
        let report = dev_auth::setup_v3::restore_setup_v3(mode);
        if json {
            println!("{}", serde_json::to_string(&report)?);
        } else {
            println!(
                "changed={}",
                report
                    .changed
                    .map(|changed| changed.to_string())
                    .unwrap_or_else(|| "unknown".into())
            );
            println!("verified={}", report.verified);
            println!("next_action={}", report.next_action);
            if let Some(executable) = &report.retry_executable {
                println!("retry_executable={}", executable.display());
                let mode = if mode == dev_auth::setup::InstallMode::Strong {
                    "strong"
                } else {
                    "user-only"
                };
                println!("retry_arguments=setup restore --mode {mode} --format json");
            }
        }
        Ok(report.exit_code)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mode;
        if json {
            println!(
                "{}",
                serde_json::json!({"schema": "dev-auth-setup-restore-v1", "changed": false, "verified": false, "next_action": "native_restoration_backend_required", "retry_executable": null, "error_kind": "setup_restoration_blocked", "exit_code": 3})
            );
        } else {
            println!(
                "changed=false\nverified=false\nnext_action=native_restoration_backend_required"
            );
        }
        Ok(3)
    }
}

#[cfg(unix)]
fn run_setup_recovery(arguments: impl Iterator<Item = String>) -> Result<i32> {
    use dev_auth::credential_input::CredentialInputSource;
    let matches = match completion::setup_recovery_command()
        .try_get_matches_from(std::iter::once("recover".to_owned()).chain(arguments))
    {
        Ok(matches) => matches,
        Err(error) => {
            let code = error.exit_code();
            error.print()?;
            return Ok(code);
        }
    };
    let mode = setup_mode(matches.get_one::<String>("mode").map(String::as_str))?;
    let format = matches
        .get_one::<String>("format")
        .context("setup recovery format is absent")?;
    let mut sources = std::collections::BTreeMap::new();
    if let Some(slot) = matches.get_one::<String>("credential-stdin") {
        sources.insert(slot.clone(), CredentialInputSource::Stdin);
    }
    for argument in ["credential-fd", "credential-file"] {
        for value in matches.get_many::<String>(argument).into_iter().flatten() {
            let (slot, value) = value
                .split_once('=')
                .context("credential input requires SLOT=VALUE")?;
            let source = if argument == "credential-fd" {
                CredentialInputSource::Fd(
                    value
                        .parse()
                        .context("credential file descriptor is invalid")?,
                )
            } else {
                let path = std::path::PathBuf::from(value);
                if !path.is_absolute() {
                    bail!("credential file path must be absolute");
                }
                CredentialInputSource::File(path)
            };
            if sources.insert(slot.to_owned(), source).is_some() {
                bail!("credential input slot was defined more than once");
            }
        }
    }
    let report = dev_auth::setup_v3::recover_setup_v3(mode, &sources, &mut std::io::stdin().lock());
    if format == "json" {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!(
            "changed={}",
            report
                .changed
                .map(|changed| changed.to_string())
                .unwrap_or_else(|| "unknown".into())
        );
        println!("verified={}", report.verified);
        println!("next_action={}", report.next_action);
        for slot in &report.input_required {
            println!("input_required={slot}");
        }
        for slot in &report.blocked {
            println!("blocked={slot}");
        }
    }
    Ok(report.exit_code)
}

#[cfg(unix)]
fn run_reconcile(mut arguments: impl Iterator<Item = String>) -> Result<i32> {
    let operation = arguments
        .next()
        .context("reconcile requires plan, apply, or verify")?;
    let mut source = None;
    let mut plan = None;
    let mut output = None;
    let mut digest = None;
    let mut format = None;
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--source" if source.is_none() => {
                source = Some(arguments.next().context("--source requires PATH")?)
            }
            "--plan" if plan.is_none() => {
                plan = Some(arguments.next().context("--plan requires PATH")?)
            }
            "--output" if output.is_none() => {
                output = Some(arguments.next().context("--output requires PATH")?)
            }
            "--sha256" if digest.is_none() => {
                digest = Some(arguments.next().context("--sha256 requires HEX")?)
            }
            "--format" if format.is_none() => {
                format = Some(arguments.next().context("--format requires json")?)
            }
            _ => bail!("reconcile received an unsupported or duplicate argument"),
        }
    }
    if format.as_deref() != Some("json") {
        bail!("reconcile requires --format json");
    }
    let report = match operation.as_str() {
        "plan" => {
            if plan.is_some() || digest.is_some() {
                bail!("reconcile plan accepts only source and output paths");
            }
            let source =
                std::path::PathBuf::from(source.context("reconcile plan requires --source PATH")?);
            let output =
                std::path::PathBuf::from(output.context("reconcile plan requires --output PLAN")?);
            if !source.is_absolute() || !output.is_absolute() {
                bail!("reconcile source and output paths must be absolute");
            }
            match dev_auth::reconcile::plan_user_config_for_protocol(&source)? {
                dev_auth::reconcile::UserConfigPlanOutcome::Ready { plan, result } => {
                    dev_auth::reconcile::write_plan(&output, &plan)?;
                    result
                }
                dev_auth::reconcile::UserConfigPlanOutcome::Deferred(result) => result,
            }
        }
        "apply" => {
            if source.is_some() || output.is_some() {
                bail!("reconcile apply accepts only a plan and digest");
            }
            let plan_path =
                std::path::PathBuf::from(plan.context("reconcile apply requires --plan PLAN")?);
            if !plan_path.is_absolute() {
                bail!("reconcile plan path must be absolute");
            }
            let digest = digest.context("reconcile apply requires --sha256 HEX")?;
            let plan = dev_auth::reconcile::read_plan(&plan_path)?;
            dev_auth::reconcile::apply_user_config(&plan, &digest)?
        }
        "verify" => {
            if plan.is_some() || output.is_some() || digest.is_some() {
                bail!("reconcile verify accepts only a source path");
            }
            let source = std::path::PathBuf::from(
                source.context("reconcile verify requires --source PATH")?,
            );
            if !source.is_absolute() {
                bail!("reconcile source path must be absolute");
            }
            dev_auth::reconcile::verify_user_config(&source)?
        }
        _ => bail!("reconcile requires plan, apply, or verify"),
    };
    println!("{}", serde_json::to_string(&report)?);
    Ok(0)
}

#[cfg(not(unix))]
fn run_reconcile(_arguments: impl Iterator<Item = String>) -> Result<i32> {
    bail!("dev-auth reconciliation is not supported on this platform yet")
}

fn run() -> Result<i32> {
    let mut arguments = std::env::args().skip(1);
    let command = arguments.next().context(usage())?;
    match command.as_str() {
        "--version" => {
            if arguments.next().is_some() {
                bail!("--version accepts no additional arguments");
            }
            Ok(product_cli::print_version())
        }
        "completion" => Ok(completion::run(&arguments.collect::<Vec<_>>())),
        "build-info" => {
            let arguments = arguments.collect::<Vec<_>>();
            if arguments == ["--json"] {
                return Ok(product_cli::print_build_info());
            }
            if !arguments.is_empty() {
                bail!("build-info accepts no arguments or exactly --json");
            }
            println!("{}", serde_json::to_string(&dev_auth::build_info())?);
            Ok(0)
        }
        "setup" => run_setup(arguments),
        "update" => Ok(update_cli::run(
            arguments.map(std::ffi::OsString::from).collect(),
        )),
        "reconcile" => run_reconcile(arguments),
        "workload" => run_workload_management(arguments),
        "broker" => {
            if arguments.next().as_deref() != Some("serve") || arguments.next().is_some() {
                bail!("broker requires the exact operation: serve");
            }
            #[cfg(target_os = "linux")]
            {
                dev_auth::broker_server::serve_systemd_broker()?;
                bail!("system broker stopped unexpectedly")
            }
            #[cfg(not(target_os = "linux"))]
            {
                bail!("the strong workload broker is supported only on Linux")
            }
        }
        "sign-release-manifest" => {
            if arguments.next().as_deref() != Some("--profile") {
                bail!("sign-release-manifest requires --profile NAME");
            }
            let profile = arguments
                .next()
                .context("sign-release-manifest profile name is missing")?;
            if arguments.next().is_some() {
                bail!("sign-release-manifest accepts no additional arguments");
            }
            #[cfg(target_os = "linux")]
            {
                use dev_auth::broker_protocol::{BrokerSessionProbe, LocalSessionClaim};
                let admission = match dev_auth::broker_client::active_claim_and_probe() {
                    Ok(admission) => admission,
                    Err(_) => {
                        eprintln!("dev-auth: release signing admission_invalid");
                        return Ok(4);
                    }
                };
                if !matches!(
                    &admission,
                    (
                        LocalSessionClaim::Present { .. },
                        BrokerSessionProbe::Verified { profile: admitted, .. }
                    ) if admitted == &profile
                ) {
                    eprintln!("dev-auth: release signing requires the selected admitted workload");
                    return Ok(3);
                }
                let payload = match linux_input::read_bounded(
                    &io::stdin(),
                    16 * 1024,
                    std::time::Duration::from_secs(30),
                ) {
                    Ok(payload) => payload,
                    Err(error) => {
                        let (kind, code) = match error.kind() {
                            io::ErrorKind::TimedOut => ("input_timeout", 3),
                            io::ErrorKind::InvalidData => ("invalid_input", 2),
                            _ => ("input_unavailable", 1),
                        };
                        eprintln!("dev-auth: release signing {kind}");
                        return Ok(code);
                    }
                };
                if payload.is_empty() {
                    eprintln!("dev-auth: release signing invalid_input");
                    return Ok(2);
                }
                if !matches!(dev_auth::broker_client::active_claim_and_probe(), Ok(current) if current == admission)
                {
                    eprintln!("dev-auth: release signing admission_invalid");
                    return Ok(4);
                }
                println!(
                    "{}",
                    BASE64.encode(dev_auth::broker_sign_release_manifest(&profile, &payload)?)
                );
                Ok(0)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = profile;
                bail!("broker-backed signing is supported only on Linux")
            }
        }
        "enroll" => {
            if arguments.next().is_some() {
                bail!("enroll accepts no arguments");
            }
            let mut value = Vec::new();
            io::stdin()
                .take(REQUEST_LIMIT + 1)
                .read_to_end(&mut value)
                .context("read service credential from standard input")?;
            if value.len() as u64 > REQUEST_LIMIT {
                value.zeroize();
                bail!("service credential exceeds the size limit");
            }
            let result = dev_auth::enroll_service_account_token(&value);
            value.zeroize();
            result?;
            Ok(0)
        }
        "status" => {
            let broker = match arguments.next().as_deref() {
                None => false,
                Some("--broker") if arguments.next().is_none() => true,
                _ => bail!("status accepts only the optional --broker flag"),
            };
            if broker {
                #[cfg(unix)]
                {
                    println!(
                        "{}",
                        serde_json::to_string(&dev_auth::diagnostics::broker_status()?)?
                    );
                    return Ok(0);
                }
                #[cfg(not(unix))]
                bail!("broker status is not supported on this platform yet");
            }
            let status = dev_auth::runtime_status()?;
            println!(
                "config_ready={} service_token_enrolled={} runtime_ready={} ssh_agent_ready={} cached_installation_tokens={}",
                status.config_ready,
                status.service_token_enrolled,
                status.runtime_ready,
                status.ssh_agent_ready,
                status.cached_installation_tokens
            );
            Ok(
                if status.config_ready
                    && status.service_token_enrolled
                    && status.runtime_ready
                    && status.ssh_agent_ready
                {
                    0
                } else {
                    1
                },
            )
        }
        "explain" => {
            let command = arguments.next().context("explain requires git or gh")?;
            if arguments.next().is_some() {
                bail!("explain accepts exactly one command name");
            }
            #[cfg(unix)]
            {
                println!(
                    "{}",
                    serde_json::to_string(&dev_auth::diagnostics::explain(&command)?)?
                );
                Ok(0)
            }
            #[cfg(not(unix))]
            {
                let _ = command;
                bail!("explain is not supported on this platform yet")
            }
        }
        "workspace-status" => {
            if arguments.next().is_some() {
                bail!("workspace-status accepts no arguments");
            }
            match dev_auth::workspace_status()? {
                dev_auth::WorkspaceContext::Managed => {
                    println!("managed");
                    Ok(0)
                }
                dev_auth::WorkspaceContext::Unmanaged => {
                    println!("unmanaged");
                    Ok(3)
                }
            }
        }
        "purge" => {
            if arguments.next().is_some() {
                bail!("purge accepts no arguments");
            }
            dev_auth::purge_runtime()?;
            Ok(0)
        }
        "exec" => {
            if arguments.next().as_deref() != Some("--profile") {
                bail!("exec requires --profile NAME");
            }
            let profile = arguments.next().context("exec profile name is missing")?;
            if arguments.next().as_deref() != Some("--") {
                bail!("exec requires -- before the command");
            }
            let child: Vec<String> = arguments.collect();
            let status = dev_auth::exec_profile(&profile, &child)?;
            Ok(exit_status_code(status))
        }
        "agent" => {
            if arguments.next().as_deref() != Some("--profile") {
                bail!("agent requires --profile NAME");
            }
            let profile = arguments.next().context("agent profile name is missing")?;
            if arguments.next().is_some() {
                bail!("agent accepts no additional arguments");
            }
            dev_auth::run_agent(&profile)?;
            Ok(0)
        }
        "agent-endpoint" => {
            if arguments.next().is_some() {
                bail!("agent-endpoint accepts no arguments");
            }
            println!("{}", dev_auth::agent_endpoint()?);
            Ok(0)
        }
        "ssh-load" => {
            if arguments.next().as_deref() != Some("--profile") {
                bail!("ssh-load requires --profile NAME");
            }
            let profile = arguments
                .next()
                .context("ssh-load profile name is missing")?;
            if arguments.next().is_some() {
                bail!("ssh-load accepts no additional arguments");
            }
            dev_auth::ssh_load(&profile)?;
            Ok(0)
        }
        "ssh-public" => {
            if arguments.next().as_deref() != Some("--profile") {
                bail!("ssh-public requires --profile NAME --purpose authentication|signing");
            }
            let profile = arguments
                .next()
                .context("ssh-public profile name is missing")?;
            if arguments.next().as_deref() != Some("--purpose") {
                bail!("ssh-public requires --purpose authentication|signing");
            }
            let purpose = match arguments.next().as_deref() {
                Some("authentication") => dev_auth::SshKeyPurpose::Authentication,
                Some("signing") => dev_auth::SshKeyPurpose::Signing,
                _ => bail!("ssh-public purpose must be authentication or signing"),
            };
            if arguments.next().is_some() {
                bail!("ssh-public accepts no additional arguments");
            }
            println!("{}", dev_auth::ssh_public(&profile, purpose)?);
            Ok(0)
        }
        "--help" | "-h" | "help" => {
            println!("{}", usage());
            Ok(0)
        }
        _ => bail!("unknown command\n{}", usage()),
    }
}

fn run_credential_frontend() -> Result<i32> {
    let operation = std::env::args()
        .nth(1)
        .context("credential-helper operation is required")?;
    let mut input = Vec::new();
    io::stdin()
        .take(REQUEST_LIMIT + 1)
        .read_to_end(&mut input)
        .context("read Git credential request")?;
    if input.len() as u64 > REQUEST_LIMIT {
        bail!("Git credential request exceeds the size limit");
    }
    match operation.as_str() {
        "get" => {
            #[cfg(target_os = "linux")]
            let output = match dev_auth::broker_client::active_claim_and_probe()?.0 {
                dev_auth::broker_protocol::LocalSessionClaim::Present { .. } => {
                    dev_auth::broker_credential_get(&input)?
                }
                dev_auth::broker_protocol::LocalSessionClaim::Absent => {
                    dev_auth::credential_get(&input)?
                }
            };
            #[cfg(not(target_os = "linux"))]
            let output = dev_auth::credential_get(&input)?;
            print!("{output}");
        }
        "store" => {}
        "erase" => {
            #[cfg(target_os = "linux")]
            match dev_auth::broker_client::active_claim_and_probe()?.0 {
                dev_auth::broker_protocol::LocalSessionClaim::Present { .. } => {
                    dev_auth::broker_credential_erase(&input)?
                }
                dev_auth::broker_protocol::LocalSessionClaim::Absent => {
                    dev_auth::credential_erase(&input)?
                }
            }
            #[cfg(not(target_os = "linux"))]
            dev_auth::credential_erase(&input)?;
        }
        _ => bail!("unsupported credential-helper operation"),
    }
    Ok(0)
}

fn run_gh_frontend() -> Result<i32> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let status = dev_auth::run_gh(&arguments)?;
    Ok(exit_status_code(status))
}

fn run_git_frontend() -> Result<i32> {
    let arguments: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let status = dev_auth::run_git(&arguments)?;
    Ok(exit_status_code(status))
}

fn run_native_git_frontend() -> Result<i32> {
    let arguments: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        {
            let (claim, probe) = dev_auth::broker_client::active_claim_and_probe()?;
            match claim {
                dev_auth::broker_protocol::LocalSessionClaim::Absent => {}
                claim @ dev_auth::broker_protocol::LocalSessionClaim::Present { .. } => {
                    match dev_auth::broker_protocol::decide_routing(&claim, probe) {
                        dev_auth::broker_protocol::RoutingDecision::BrokerSession { .. } => {
                            dev_auth::exec_broker_git(&arguments)?;
                            bail!("broker-authorized Git exec returned unexpectedly")
                        }
                        dev_auth::broker_protocol::RoutingDecision::Deny { reason } => {
                            bail!(reason)
                        }
                        dev_auth::broker_protocol::RoutingDecision::NativePassthrough => {
                            bail!("admitted workload cannot fall back to native human Git")
                        }
                    }
                }
            }
        }
        dev_auth::exec_native_git(&arguments)?;
        bail!("native Git exec returned unexpectedly")
    }
    #[cfg(not(unix))]
    {
        let status = dev_auth::run_native_git(&arguments)?;
        Ok(exit_status_code(status))
    }
}

fn run_native_gh_frontend() -> Result<i32> {
    let arguments: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        {
            let (claim, probe) = dev_auth::broker_client::active_claim_and_probe()?;
            match claim {
                dev_auth::broker_protocol::LocalSessionClaim::Absent => {}
                claim @ dev_auth::broker_protocol::LocalSessionClaim::Present { .. } => {
                    match dev_auth::broker_protocol::decide_routing(&claim, probe) {
                        dev_auth::broker_protocol::RoutingDecision::BrokerSession {
                            session_id,
                            ..
                        } => {
                            dev_auth::exec_broker_gh(&arguments, &session_id)?;
                            bail!("broker-authorized GitHub CLI exec returned unexpectedly")
                        }
                        dev_auth::broker_protocol::RoutingDecision::Deny { reason } => {
                            bail!(reason)
                        }
                        dev_auth::broker_protocol::RoutingDecision::NativePassthrough => {
                            bail!("admitted workload cannot fall back to native human GitHub CLI")
                        }
                    }
                }
            }
        }
        dev_auth::exec_native_gh(&arguments)?;
        bail!("native GitHub CLI exec returned unexpectedly")
    }
    #[cfg(not(unix))]
    {
        let status = dev_auth::run_native_gh(&arguments)?;
        Ok(exit_status_code(status))
    }
}

fn run_ssh_keygen_frontend() -> Result<i32> {
    #[cfg(target_os = "linux")]
    {
        let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
        let (claim, probe) = dev_auth::broker_client::active_claim_and_probe()?;
        if matches!(
            claim,
            dev_auth::broker_protocol::LocalSessionClaim::Present { .. }
        ) {
            if !matches!(
                probe,
                dev_auth::broker_protocol::BrokerSessionProbe::Verified { .. }
            ) {
                bail!("workload broker session is invalid or unavailable");
            }
            dev_auth::exec_broker_ssh_keygen(&arguments)?;
            bail!("broker ssh-keygen adapter returned unexpectedly");
        }
    }
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let status = dev_auth::run_ssh_keygen(&arguments)?;
    Ok(exit_status_code(status))
}

fn run_gh_git_child_frontend() -> Result<i32> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let status = dev_auth::run_gh_git_child(&arguments)?;
    Ok(exit_status_code(status))
}

fn run_gh_pager_frontend() -> Result<i32> {
    if std::env::args().nth(1).is_some() {
        bail!("the internal gh pager accepts no file arguments");
    }
    io::copy(&mut io::stdin().lock(), &mut io::stdout().lock())
        .context("forward bounded gh output")?;
    Ok(0)
}

fn is_core_frontend(frontend: &str) -> bool {
    frontend == "dev-auth"
        || dev_auth::release_manifest::target_id().is_ok_and(|target| {
            frontend == format!("dev-auth-{}-{target}", env!("CARGO_PKG_VERSION"))
        })
}

#[cfg(target_os = "linux")]
fn launcher_invocation() -> Option<std::ffi::OsString> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: Linux supplies AT_EXECFN as a process-lifetime NUL-terminated
    // string. getauxval returns zero when it is unavailable. It records the
    // executed path independently of shell-controlled argv[0].
    let pointer = unsafe { nix::libc::getauxval(nix::libc::AT_EXECFN) } as *const nix::libc::c_char;
    if pointer.is_null() {
        return None;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(pointer) }.to_bytes();
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(bytes));
    let normalized = path.file_name()?.to_str()?.to_ascii_lowercase();
    let name = normalized.strip_suffix(".exe").unwrap_or(&normalized);
    // Unknown candidate filenames and descriptor executions intentionally use
    // explicit argv[0] in validated internal handoffs. Only public launcher
    // names have a stable kernel-path dispatch contract here.
    if !is_core_frontend(name)
        && !matches!(
            name,
            "git"
                | "gh"
                | "sudo-rs"
                | "git-dev-auth"
                | "gh-dev-auth"
                | "git-credential-dev-auth"
                | "ssh-keygen-dev-auth"
        )
    {
        return None;
    }
    // Core and descriptor invocations deliberately select internal helpers via
    // argv[0]; their existing receipt/descriptor checks remain authoritative.
    let explicit_helper = std::env::args_os().next().is_some_and(|arg| {
        matches!(
            arg.to_str(),
            Some("dev-auth-provider-exec" | "dev-auth-setup-helper")
        )
    });
    if (is_core_frontend(name) && explicit_helper)
        || path.starts_with("/proc/self/fd")
        || path.starts_with("/dev/fd")
    {
        return None;
    }
    Some(path.as_os_str().to_owned())
}

#[cfg(not(target_os = "linux"))]
fn launcher_invocation() -> Option<std::ffi::OsString> {
    None
}

fn main() {
    // A set-user-ID invocation has exactly one entry point, independent of
    // argv[0], public subcommands, environment hints or helper aliases. The
    // dispatcher rechecks the kernel real UID, fixed receipt-owned executable
    // and explicit enrolled admission policy before any workload can start.
    #[cfg(target_os = "linux")]
    if nix::unistd::getuid() != nix::unistd::geteuid()
        || nix::unistd::getgid() != nix::unistd::getegid()
    {
        let result =
            run_supervisor_arguments("dispatch-enrolled", &mut std::env::args_os().skip(1));
        match result {
            Ok(code) => std::process::exit(code),
            Err(error) => {
                eprintln!(
                    "{}",
                    dev_auth::supervisor::enrolled_dispatch_diagnostic(&error)
                );
                std::process::exit(4);
            }
        }
    }
    let program = launcher_invocation()
        .or_else(|| std::env::args_os().next())
        .and_then(|value| {
            std::path::PathBuf::from(value)
                .file_name()
                .map(|name| name.to_owned())
        })
        .and_then(|value| value.into_string().ok())
        .unwrap_or_else(|| "dev-auth".into());
    let normalized_program = program.to_ascii_lowercase();
    let frontend = normalized_program
        .strip_suffix(".exe")
        .unwrap_or(&normalized_program);
    let gh_child = std::env::var("DEV_AUTH_GH_CHILD").as_deref() == Ok("1");
    let git_child = std::env::var("DEV_AUTH_GIT_CHILD").as_deref() == Ok("1");
    let core_operation = std::env::args_os().nth(1);
    let result = match (frontend, gh_child, git_child) {
        (frontend, false, false)
            if is_core_frontend(frontend)
                && core_operation.as_deref() == Some(std::ffi::OsStr::new("secret")) =>
        {
            secret_cli::run(std::env::args_os().skip(2).collect())
        }
        #[cfg(target_os = "linux")]
        (frontend, false, false)
            if is_core_frontend(frontend)
                && core_operation.as_deref() == Some(std::ffi::OsStr::new("privilege")) =>
        {
            if std::env::args_os().nth(2).as_deref() == Some(std::ffi::OsStr::new("grant")) {
                Ok(grant_cli::run(std::env::args_os().skip(3).collect()))
            } else if std::env::args_os().nth(2).as_deref().is_some_and(|name| {
                dev_auth::privilege::grants::DirectGrantCommand::from_name(name).is_some()
            }) {
                Ok(grant_cli::run_direct(std::env::args_os().skip(2).collect()))
            } else {
                Ok(dev_auth::privilege::cli::run(
                    std::env::args_os().skip(2).collect(),
                ))
            }
        }
        #[cfg(target_os = "linux")]
        (frontend, false, false)
            if is_core_frontend(frontend)
                && core_operation.as_deref() == Some(std::ffi::OsStr::new("grant-plan-worker")) =>
        {
            Ok(dev_auth::privilege::grants::run_plan_worker())
        }
        #[cfg(target_os = "linux")]
        (frontend, false, false)
            if is_core_frontend(frontend)
                && core_operation.as_deref()
                    == Some(std::ffi::OsStr::new("grant-output-relay")) =>
        {
            Ok(dev_auth::privilege::grants::run_output_relay())
        }
        #[cfg(target_os = "linux")]
        (frontend, false, false)
            if is_core_frontend(frontend)
                && core_operation.as_deref() == Some(std::ffi::OsStr::new("grant-daemon")) =>
        {
            Ok(grant_cli::daemon(std::env::args_os().skip(2).collect()))
        }
        #[cfg(target_os = "linux")]
        (frontend, false, false)
            if is_core_frontend(frontend)
                && core_operation.as_deref() == Some(std::ffi::OsStr::new("grant-sudo-relay")) =>
        {
            Ok(grant_cli::sudo_relay(std::env::args_os().skip(2).collect()))
        }
        #[cfg(target_os = "linux")]
        (frontend, false, false)
            if is_core_frontend(frontend)
                && core_operation.as_deref() == Some(std::ffi::OsStr::new("grant-payload")) =>
        {
            Ok(grant_cli::payload(std::env::args_os().skip(2).collect()))
        }
        // The stand-in ignores the private child markers: a git or gh child
        // may run a command that calls sudo-rs (ADR 0147).
        #[cfg(target_os = "linux")]
        ("sudo-rs", _, _) => Ok(dev_auth::privilege::grants::sudo_rs::run()),
        #[cfg(target_os = "linux")]
        ("dev-auth-maintenance-helper", false, false) => Ok(dev_auth::privilege::cli::private(
            std::env::args_os().skip(1).collect(),
        )),
        ("git", true, _) => run_gh_git_child_frontend(),
        ("cat", true, _) => run_gh_pager_frontend(),
        ("false", true, _) => Ok(1),
        ("cat", _, true) => run_gh_pager_frontend(),
        ("false", _, true) => Ok(1),
        ("git-credential-dev-auth", false, true) => run_credential_frontend(),
        ("ssh-keygen-dev-auth", false, true) => run_ssh_keygen_frontend(),
        (_, true, _) | (_, _, true) => Err(anyhow::anyhow!(
            "unrecognized private child launcher identity"
        )),
        ("git", _, _) => run_native_git_frontend(),
        ("gh", _, _) => run_native_gh_frontend(),
        ("git-dev-auth", _, _) => run_git_frontend(),
        ("git-credential-dev-auth", _, _) => run_credential_frontend(),
        ("gh-dev-auth", _, _) => run_gh_frontend(),
        ("ssh-keygen-dev-auth", _, _) => run_ssh_keygen_frontend(),
        (frontend, false, false)
            if is_core_frontend(frontend)
                && core_operation.as_deref() == Some(std::ffi::OsStr::new("update")) =>
        {
            Ok(update_cli::run(std::env::args_os().skip(2).collect()))
        }
        (frontend, false, false)
            if is_core_frontend(frontend)
                && core_operation.as_deref() == Some(std::ffi::OsStr::new("doctor")) =>
        {
            Ok(doctor::run(std::env::args_os().skip(2).collect()))
        }
        (frontend, false, false)
            if is_core_frontend(frontend)
                && core_operation.as_deref() == Some(std::ffi::OsStr::new("validate")) =>
        {
            Ok(validation_cli::run(std::env::args_os().skip(2).collect()))
        }
        #[cfg(target_os = "linux")]
        ("dev-auth", false, false)
            if core_operation.as_deref() == Some(std::ffi::OsStr::new("update-worker")) =>
        {
            Ok(update_cli::worker(std::env::args_os().skip(2).collect()))
        }
        #[cfg(target_os = "linux")]
        ("dev-auth-provider-exec", false, false) => dev_auth::run_provider_exec_child(),
        #[cfg(target_os = "linux")]
        ("dev-auth-setup-helper", false, false) => run_setup_helper_os(),
        #[cfg(target_os = "linux")]
        ("dev-auth-workload-launcher", false, false) => run_privileged_launcher_os(),
        (frontend, false, false)
            if is_core_frontend(frontend)
                && core_operation.as_deref() == Some(std::ffi::OsStr::new("workload")) =>
        {
            run_workload_os()
        }
        #[cfg(target_os = "linux")]
        ("dev-auth", false, false)
            if core_operation.as_deref() == Some(std::ffi::OsStr::new("supervisor")) =>
        {
            run_supervisor_os()
        }
        #[cfg(target_os = "linux")]
        ("dev-auth", false, false)
            if core_operation.as_deref() == Some(std::ffi::OsStr::new("supervisor-child")) =>
        {
            run_supervisor_child_os()
        }
        #[cfg(target_os = "linux")]
        ("dev-auth", false, false)
            if core_operation.as_deref() == Some(std::ffi::OsStr::new("sandbox-adapter")) =>
        {
            run_sandbox_adapter_os()
        }
        #[cfg(target_os = "linux")]
        ("dev-auth", false, false)
            if core_operation.as_deref() == Some(std::ffi::OsStr::new("sandbox-child")) =>
        {
            run_sandbox_child_os()
        }
        #[cfg(target_os = "linux")]
        ("dev-auth", false, false)
            if core_operation.as_deref() == Some(std::ffi::OsStr::new("agent-proxy")) =>
        {
            run_agent_proxy_os()
        }
        (frontend, _, _) if is_core_frontend(frontend) => run(),
        #[cfg(target_os = "linux")]
        (workload, false, false) => run_workload_alias_os(workload),
        #[cfg(not(target_os = "linux"))]
        _ => run(),
    };
    match result {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            if frontend == "git-credential-dev-auth"
                && std::env::args().nth(1).as_deref() == Some("get")
            {
                println!("quit=true");
            }
            eprintln!("{program}: {error:#}");
            std::process::exit(2);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod enrolled_dispatch_tests {
    #[test]
    fn invalid_enrolled_arguments_report_only_the_request_stage() {
        for arguments in [
            vec![],
            vec!["workload", "launch", "private-workload"],
            vec!["--uid", "private-invalid-identity"],
        ] {
            let mut arguments = arguments.into_iter().map(std::ffi::OsString::from);
            let error =
                super::run_supervisor_arguments("dispatch-enrolled", &mut arguments).unwrap_err();
            assert_eq!(
                dev_auth::supervisor::enrolled_dispatch_diagnostic(&error),
                "dev-auth: enrolled workload launch denied: request"
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod termination_signal_tests {
    #[test]
    fn native_termination_preserves_sigkill_and_blocked_sigterm() {
        use nix::sys::signal::{SigSet, Signal};
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Command, ExitStatus, Stdio};
        use std::time::Duration;
        use wait_timeout::ChildExt;

        const CHILD_SIGNAL: &str = "DEV_AUTH_TEST_TERMINATION_SIGNAL";
        if let Ok(value) = std::env::var(CHILD_SIGNAL) {
            let signal = Signal::try_from(value.parse::<i32>().unwrap()).unwrap();
            let mut mask = SigSet::empty();
            mask.add(signal);
            mask.thread_block().unwrap();
            let result = super::workload_status_code(ExitStatus::from_raw(signal as i32));
            panic!("native termination unexpectedly returned: {result:?}");
        }

        for signal in [Signal::SIGKILL, Signal::SIGTERM] {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "termination_signal_tests::native_termination_preserves_sigkill_and_blocked_sigterm",
                ])
                .env_clear()
                .env(CHILD_SIGNAL, (signal as i32).to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let status = match child.wait_timeout(Duration::from_secs(5)) {
                Ok(Some(status)) => status,
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("native termination did not settle: {result:?}");
                }
            };
            assert_eq!(status.signal(), Some(signal as i32));
        }
    }
}
