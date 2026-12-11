//! The `sudo-rs` stand-in that setup installs with the grant component
//! (ADR 0147). sudo-rs loads no plugin, so it cannot carry a grant's approval,
//! audit or deadline. Inside a grant this hands the call, unchanged, to the
//! classic sudo program that grants bind, whose plugin and coordinator decide
//! it. Elsewhere it runs the real sudo-rs. It holds no authority, and it
//! executes only absolute paths, never a `PATH` lookup that could reach itself.

use super::sudo_routing::{beneath, managed_routing, unified_cgroup};
use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::Command;

/// The real sudo-rs, which this stand-in runs outside a grant.
pub const NATIVE_SUDO_RS: &str = "/usr/bin/sudo-rs";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    /// The classic sudo program that the grant policy binds.
    Classic,
    /// The real sudo-rs.
    Native,
}

/// Only an affirmative look routes to classic sudo. A look that fails is
/// treated as no grant, so sudo-rs keeps its own behavior.
fn route(inside_grant: io::Result<bool>) -> Route {
    match inside_grant {
        Ok(true) => Route::Classic,
        Ok(false) | Err(_) => Route::Native,
    }
}

/// Whether managed sudo routing would consider this process: it runs in one
/// of the coordinator's managed jobs, which route without a marker, or a
/// routing marker selects its account or workload (ADR 0136, ADR 0138).
fn inside_grant(runtime: &Path, uid: u32, cgroup: io::Result<Option<String>>) -> io::Result<bool> {
    let coordinator = format!("/system.slice/{}", super::COORDINATOR_UNIT);
    if cgroup?
        .as_deref()
        .is_some_and(|cgroup| beneath(cgroup, &coordinator))
    {
        return Ok(true);
    }
    managed_routing(runtime, uid)
}

/// Run the selected program with this invocation's whole `argv`, `argv[0]`
/// included. `exec` replaces the process and returns only its failure.
fn dispatch(
    route: Route,
    argv: &[OsString],
    classic: &Path,
    native: &Path,
    exec: impl FnOnce(&Path, &[OsString]) -> io::Error,
) -> i32 {
    let program = match route {
        Route::Classic => classic,
        Route::Native => native,
    };
    let error = exec(program, argv);
    match (route, error.kind()) {
        (Route::Native, io::ErrorKind::NotFound) => {
            eprintln!(
                "dev-auth: sudo-rs is not installed at {}; outside a Dev Auth grant `sudo-rs` runs that program",
                native.display()
            );
            127
        }
        (_, io::ErrorKind::NotFound) => {
            eprintln!("dev-auth: cannot run {}: {error}", program.display());
            127
        }
        _ => {
            eprintln!("dev-auth: cannot run {}: {error}", program.display());
            126
        }
    }
}

/// Replace this process with `program`, which keeps the environment.
fn replace(program: &Path, argv: &[OsString]) -> io::Error {
    use std::os::unix::process::CommandExt;
    let mut command = Command::new(program);
    if let Some((zero, arguments)) = argv.split_first() {
        command.arg0(zero).args(arguments);
    }
    command.exec()
}

/// The entry point for an invocation named `sudo-rs`.
pub fn run() -> i32 {
    let runtime = Path::new(super::SYSTEM_SOCKET)
        .parent()
        .unwrap_or(Path::new("/run/dev-auth-grants"));
    let inside = inside_grant(
        runtime,
        nix::unistd::getuid().as_raw(),
        unified_cgroup(Path::new("/proc/self/cgroup")),
    );
    dispatch(
        route(inside),
        &std::env::args_os().collect::<Vec<_>>(),
        Path::new(super::policy::QUALIFIED_SUDO_PROGRAM),
        Path::new(NATIVE_SUDO_RS),
        replace,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLASSIC: &str = "/usr/bin/sudo";
    const NATIVE: &str = "/usr/bin/sudo-rs";

    fn argv() -> Vec<OsString> {
        [
            "sudo-rs",
            "-u",
            "root",
            "--",
            "pacman",
            "-Syu",
            "--noconfirm",
        ]
        .map(OsString::from)
        .to_vec()
    }

    /// What `dispatch` executes for `inside`, and its exit status when that
    /// execution fails with `failure`.
    fn executed(inside: io::Result<bool>, failure: io::ErrorKind) -> (PathBuf, Vec<OsString>, i32) {
        let mut seen = None;
        let status = dispatch(
            route(inside),
            &argv(),
            Path::new(CLASSIC),
            Path::new(NATIVE),
            |program, argv| {
                seen = Some((program.to_path_buf(), argv.to_vec()));
                failure.into()
            },
        );
        let (program, argv) = seen.expect("dispatch always executes one program");
        (program, argv, status)
    }

    use std::path::PathBuf;

    #[test]
    fn inside_a_grant_classic_sudo_receives_the_identical_argv() {
        let (program, executed_argv, _) = executed(Ok(true), io::ErrorKind::PermissionDenied);
        assert_eq!(program, Path::new("/usr/bin/sudo"));
        assert_eq!(executed_argv, argv());
    }

    #[test]
    fn outside_a_grant_or_when_the_look_fails_the_real_sudo_rs_runs() {
        for inside in [
            Ok(false),
            Err(io::ErrorKind::PermissionDenied.into()),
            Err(io::ErrorKind::InvalidData.into()),
            Err(io::ErrorKind::NotFound.into()),
        ] {
            let (program, executed_argv, _) = executed(inside, io::ErrorKind::PermissionDenied);
            assert_eq!(program, Path::new("/usr/bin/sudo-rs"));
            assert_eq!(executed_argv, argv());
        }
    }

    #[test]
    fn a_missing_program_exits_127_and_another_failure_126() {
        assert_eq!(executed(Ok(false), io::ErrorKind::NotFound).2, 127);
        assert_eq!(executed(Ok(true), io::ErrorKind::NotFound).2, 127);
        assert_eq!(executed(Ok(false), io::ErrorKind::PermissionDenied).2, 126);
    }

    #[test]
    fn a_real_exec_of_an_absent_sudo_rs_returns_127_without_replacing_the_process() {
        let directory = tempfile::tempdir().unwrap();
        let absent = directory.path().join("sudo-rs");
        assert_eq!(
            dispatch(Route::Native, &argv(), Path::new(CLASSIC), &absent, replace),
            127
        );
    }

    #[test]
    fn a_job_beneath_the_coordinator_is_inside_a_grant_without_a_marker() {
        let absent = Path::new("/nonexistent-dev-auth-grants/run");
        let job = format!(
            "/system.slice/{}/grant-{:032x}/exec-{:032x}",
            crate::privilege::grants::COORDINATOR_UNIT,
            1,
            2
        );
        assert!(inside_grant(absent, 1000, Ok(Some(job))).unwrap());
        let session = "/user.slice/user-1000.slice/session-1.scope".to_owned();
        assert!(!inside_grant(absent, 1000, Ok(Some(session))).unwrap());
        assert!(!inside_grant(absent, 1000, Ok(None)).unwrap());
        assert!(inside_grant(absent, 1000, Err(io::ErrorKind::InvalidData.into())).is_err());
    }
}
