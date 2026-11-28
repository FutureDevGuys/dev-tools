//! A request-owned native PolicyKit agent for interactive processes without a
//! desktop/session agent. Password I/O belongs only to pkttyagent and /dev/tty.

use super::Failure;
use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use std::fs::File;
use std::io::IsTerminal;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) struct TtyAgent(Child);

/// What a terminal that is not in the foreground means to a request.
#[derive(Clone, Copy)]
enum Background {
    /// The request fails, as workload requests always have.
    Fails,
    /// The process has no usable terminal (ADR 0145).
    HasNoTerminal,
}

impl TtyAgent {
    pub(super) fn for_request() -> Result<Option<Self>, Failure> {
        if !std::io::stdin().is_terminal() {
            return Ok(None);
        }
        Self::for_process(std::process::id(), Background::Fails)
    }

    /// The agent of a new administrator grant request (ADR 0145). It is the
    /// same agent as `for_request` whenever the process has a usable
    /// foreground controlling terminal and at least one of its standard
    /// streams is that terminal, so a script with redirected input in an
    /// interactive terminal still gets it. A process without such a terminal,
    /// or a child of a full-screen program with every stream piped, gets none,
    /// so that the request ends with `approval_required` instead of reaching
    /// another agent or prompting over a program that owns the terminal.
    pub(super) fn for_administrator_request() -> Result<Option<Self>, Failure> {
        Self::for_process(std::process::id(), Background::HasNoTerminal)
    }

    /// Pipe-mode workloads retain their streams while their authenticated
    /// dispatcher owns the native terminal agent for this exact supervisor.
    pub(crate) fn for_workload_request(
        peer: &crate::linux_admission::LinuxPeerEvidence,
        installed_core: &std::path::Path,
    ) -> Result<Option<Self>, Failure> {
        if !std::io::stdin().is_terminal()
            || (std::io::stdout().is_terminal() && std::io::stderr().is_terminal())
        {
            return Ok(None);
        }
        if !nix::unistd::getuid().is_root() || !nix::unistd::geteuid().is_root() || peer.uid == 0 {
            return Err(Failure::AuthorityDenied);
        }
        let image = File::open(installed_core).map_err(|_| Failure::NativeUnavailable)?;
        validate_workload_subject(peer, &image)?;
        let agent = Self::for_process(peer.pid, Background::Fails)?;
        validate_workload_subject(peer, &image)?;
        Ok(agent)
    }

    /// The process's controlling terminal when it is usable: `/dev/tty` opens
    /// and its foreground process group is this process's own. `pkttyagent`
    /// reads and writes `/dev/tty`, so redirected standard streams do not
    /// matter. Under `Background::HasNoTerminal`, which an administrator
    /// request uses, every other case is no terminal. Under
    /// `Background::Fails` a terminal that cannot be opened or is in the
    /// background fails, as workload requests always have, and only a missing
    /// controlling terminal is none.
    fn usable_terminal(background: Background) -> Result<Option<File>, Failure> {
        let terminal = match File::options()
            .read(true)
            .write(true)
            .custom_flags(nix::libc::O_CLOEXEC | nix::libc::O_NOCTTY)
            .open("/dev/tty")
        {
            Ok(terminal) => terminal,
            // Inherited terminal stdin does not give a pipe-mode service a
            // controlling TTY. PolicyKit may use its registered native agent.
            Err(error) if error.raw_os_error() == Some(nix::libc::ENXIO) => return Ok(None),
            Err(_) => {
                return match background {
                    Background::Fails => Err(Failure::NativeUnavailable),
                    Background::HasNoTerminal => Ok(None),
                }
            }
        };
        match nix::unistd::tcgetpgrp(&terminal) {
            // An administrator request also needs one of its own standard
            // streams on that terminal. A child of a full-screen program with
            // all three streams piped shares the terminal's foreground group
            // but is not the program that owns it, and a password prompt on
            // `/dev/tty` would race that program for keystrokes.
            Ok(foreground)
                if foreground == nix::unistd::getpgrp()
                    && (matches!(background, Background::Fails)
                        || standard_stream_is_controlling_terminal()) =>
            {
                Ok(Some(terminal))
            }
            _ => match background {
                Background::Fails => Err(Failure::NativeUnavailable),
                Background::HasNoTerminal => Ok(None),
            },
        }
    }

    fn for_process(pid: u32, background: Background) -> Result<Option<Self>, Failure> {
        let Some(terminal) = Self::usable_terminal(background)? else {
            return Ok(None);
        };
        let program = std::path::Path::new("/usr/bin/pkttyagent");
        crate::setup::validate_root_owned_executable(program, "native PolicyKit terminal agent")
            .map_err(|_| Failure::NativeUnavailable)?;
        let stat =
            super::native::read_bounded(std::path::Path::new(&format!("/proc/{pid}/stat")), 8192)?;
        let start_time = process_start_time(&stat)?;
        let mut command = Command::new(program);
        configure_subject(&mut command, pid, start_time);
        command
            .env_clear()
            .env("LANG", "C.UTF-8")
            .stdin(Stdio::from(
                terminal
                    .try_clone()
                    .map_err(|_| Failure::NativeUnavailable)?,
            ))
            .stdout(Stdio::from(
                terminal
                    .try_clone()
                    .map_err(|_| Failure::NativeUnavailable)?,
            ))
            .stderr(Stdio::from(terminal));
        Self::spawn_ready(command, Duration::from_secs(5)).map(Some)
    }

    fn spawn_ready(mut command: Command, timeout: Duration) -> Result<Self, Failure> {
        let (read, write) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
            .map_err(|_| Failure::NativeUnavailable)?;
        // Keep the source away from fixed child FD 3, regardless of parent FD
        // allocation. Only the child copy survives exec, until native readiness.
        let notify = nix::fcntl::fcntl(&write, nix::fcntl::FcntlArg::F_DUPFD_CLOEXEC(4))
            .map_err(|_| Failure::NativeUnavailable)?;
        use std::os::fd::FromRawFd;
        // SAFETY: successful F_DUPFD_CLOEXEC created one new owned descriptor.
        let notify = unsafe { OwnedFd::from_raw_fd(notify) };
        drop(write);
        let parent = nix::unistd::getpid().as_raw();
        let notify_fd = notify.as_raw_fd();
        // SAFETY: only async-signal-safe raw syscalls run between fork and exec.
        // The parent owns notify through spawn; FD 3 is the child's sole handoff.
        unsafe {
            command.pre_exec(move || {
                if nix::libc::prctl(nix::libc::PR_SET_PDEATHSIG, nix::libc::SIGKILL) != 0
                    || nix::libc::dup2(notify_fd, 3) != 3
                {
                    return Err(std::io::Error::last_os_error());
                }
                if nix::libc::getppid() != parent {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                Ok(())
            });
        }
        let mut agent = Self(command.spawn().map_err(|_| Failure::NativeUnavailable)?);
        drop(notify);
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(Failure::NativeUnavailable)?;
            let mut descriptor = [PollFd::new(read.as_fd(), PollFlags::POLLIN)];
            match poll(
                &mut descriptor,
                PollTimeout::try_from(remaining).map_err(|_| Failure::NativeUnavailable)?,
            ) {
                Err(nix::errno::Errno::EINTR) => continue,
                Ok(ready) if ready > 0 => {
                    let mut byte = [0_u8];
                    if nix::unistd::read(&read, &mut byte)
                        .map_err(|_| Failure::NativeUnavailable)?
                        == 0
                        && agent
                            .0
                            .try_wait()
                            .map_err(|_| Failure::NativeUnavailable)?
                            .is_none()
                    {
                        return Ok(agent);
                    }
                    return Err(Failure::NativeUnavailable);
                }
                _ => return Err(Failure::NativeUnavailable),
            }
        }
    }
}

fn configure_subject(command: &mut Command, pid: u32, start_time: u64) {
    // PolicyKit's fallback lookup exits before selecting a process fallback
    // when no login session exists. Register for this exact process instead;
    // this neither replaces nor modifies another process/session's agent.
    command.args([
        "--process",
        &format!("{pid},{start_time}"),
        "--notify-fd",
        "3",
    ]);
}

impl Drop for TtyAgent {
    fn drop(&mut self) {
        // This is our directly owned native UI process. Killing
        // it neither grants authority nor affects another agent. Reap before
        // returning; PDEATHSIG handles abrupt request-process termination.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn validate_workload_subject(
    peer: &crate::linux_admission::LinuxPeerEvidence,
    expected_image: &File,
) -> Result<(), Failure> {
    if peer.pid == 0
        || !super::native::alive(peer.peer_pidfd())
        || crate::linux_admission::read_unified_cgroup(peer.pid)
            .map_err(|_| Failure::AuthorityDenied)?
            != peer.unified_cgroup
    {
        return Err(Failure::AuthorityDenied);
    }
    let image =
        File::open(format!("/proc/{}/exe", peer.pid)).map_err(|_| Failure::AuthorityDenied)?;
    if !super::native::same_file(&image, expected_image)?
        || !super::native::alive(peer.peer_pidfd())
    {
        return Err(Failure::AuthorityDenied);
    }
    Ok(())
}

/// The device number of the controlling terminal in `/proc/PID/stat`
/// (`tty_nr`, the field after the process group and session), in the kernel's
/// `new_encode_dev` form, or `None` when the process has none.
fn controlling_terminal_number(stat: &[u8]) -> Option<u64> {
    let end = stat.iter().rposition(|byte| *byte == b')')?;
    std::str::from_utf8(&stat[end + 1..])
        .ok()?
        .split_whitespace()
        .nth(4)?
        .parse::<u64>()
        .ok()
        .filter(|number| *number != 0)
}

/// A device number in the kernel's `new_encode_dev` form, which `tty_nr` uses.
fn encoded_device(device: u64) -> u64 {
    let (major, minor) = (
        u64::from(nix::libc::major(device)),
        u64::from(nix::libc::minor(device)),
    );
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

/// Whether the process's standard input, output or error is a character
/// device that is its controlling terminal.
fn standard_stream_is_controlling_terminal() -> bool {
    let Ok(stat) = std::fs::read("/proc/self/stat") else {
        return false;
    };
    let Some(terminal) = controlling_terminal_number(&stat) else {
        return false;
    };
    (0..3).any(|descriptor| {
        // SAFETY: descriptors 0 to 2 are borrowed for this one fstat call and
        // never closed or retained.
        let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(descriptor) };
        nix::sys::stat::fstat(borrowed).is_ok_and(|stat| {
            stat.st_mode & nix::libc::S_IFMT == nix::libc::S_IFCHR
                && encoded_device(stat.st_rdev) == terminal
        })
    })
}

fn process_start_time(stat: &[u8]) -> Result<u64, Failure> {
    let end = stat
        .iter()
        .rposition(|byte| *byte == b')')
        .ok_or(Failure::NativeUnavailable)?;
    std::str::from_utf8(&stat[end + 1..])
        .ok()
        .and_then(|tail| tail.split_whitespace().nth(19))
        .and_then(|value| value.parse().ok())
        .ok_or(Failure::NativeUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_is_process_scoped_and_usable_without_a_login_session() {
        let mut command = Command::new("/usr/bin/pkttyagent");
        configure_subject(&mut command, 42, 9876);
        let arguments: Vec<_> = command.get_args().collect();
        assert_eq!(arguments, ["--process", "42,9876", "--notify-fd", "3"]);
    }

    #[test]
    fn the_controlling_terminal_number_is_read_after_the_command_name() {
        // /proc/PID/stat: pid (comm) state ppid pgrp session tty_nr ...
        let stat = b"42 (name with ) chars) S 1 42 42 34816 42 0";
        assert_eq!(controlling_terminal_number(stat), Some(34816));
        assert_eq!(controlling_terminal_number(b"42 (x) S 1 42 42 0 -1"), None);
        assert_eq!(controlling_terminal_number(b"42 (truncated)"), None);
        // pts/0 is device 136:0, which the kernel encodes as 136 << 8.
        assert_eq!(encoded_device(nix::libc::makedev(136, 0)), 34816);
        assert_eq!(
            encoded_device(nix::libc::makedev(136, 300)),
            (300 & 0xff) | (136 << 8) | ((300 & !0xff) << 12)
        );
    }

    #[test]
    fn process_subject_uses_start_time_despite_parentheses_in_command_name() {
        let stat = format!("42 (name with ) characters) S {} 9876 0", "0 ".repeat(18));
        assert_eq!(process_start_time(stat.as_bytes()), Ok(9876));
        assert!(process_start_time(b"42 (truncated)").is_err());
    }

    #[test]
    fn terminal_input_without_controlling_tty_defers_and_subject_custody_is_retained() {
        use std::os::fd::FromRawFd;
        use std::os::unix::net::{UnixListener, UnixStream};

        const SUBJECT_SOCKET: &str = "DEV_AUTH_TTY_AGENT_SUBJECT_FIXTURE";
        const TEST: &str = "privilege::grants::tty_agent::tests::terminal_input_without_controlling_tty_defers_and_subject_custody_is_retained";
        if let Some(path) = std::env::var_os(SUBJECT_SOCKET) {
            assert!(std::io::stdin().is_terminal());
            assert!(!std::io::stdout().is_terminal());
            assert!(TtyAgent::for_request().unwrap().is_none());
            let mut stream = UnixStream::connect(path).unwrap();
            let _ = std::io::Read::read_exact(&mut stream, &mut [0_u8]);
            return;
        }

        struct Subject(Child);
        impl Drop for Subject {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("subject.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut master = -1;
        let mut slave = -1;
        // SAFETY: openpty initializes these two descriptor outputs, and every
        // optional terminal/name pointer is null. No terminal data is captured.
        assert_eq!(
            unsafe {
                nix::libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        // SAFETY: successful openpty created two new, exclusively owned FDs.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        for descriptor in [&master, &slave] {
            nix::fcntl::fcntl(
                descriptor,
                nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
            )
            .unwrap();
        }
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", TEST])
            .env(SUBJECT_SOCKET, &path)
            .stdin(Stdio::from(slave))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: this isolated child only changes its native session before
        // exec. The already open terminal stdin cannot become its controlling TTY.
        unsafe {
            command.pre_exec(|| {
                if nix::libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut subject = Subject(command.spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "native terminal fallback did not finish"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("accept native subject: {error}"),
            }
        };
        let peer = crate::linux_admission::peer_evidence(&stream).unwrap();
        let image = File::open("/proc/self/exe").unwrap();
        validate_workload_subject(&peer, &image).unwrap();
        let foreign_image = File::open("/usr/bin/true").unwrap();
        assert_eq!(
            validate_workload_subject(&peer, &foreign_image),
            Err(Failure::AuthorityDenied)
        );
        subject.0.kill().unwrap();
        subject.0.wait().unwrap();
        assert_eq!(
            validate_workload_subject(&peer, &image),
            Err(Failure::AuthorityDenied)
        );
    }

    /// A process on a terminal that is not in the foreground has no terminal
    /// that can answer. An administrator request then gets no terminal agent,
    /// so that it ends with `approval_required` (ADR 0145), while the request
    /// of a workload launch fails exactly as it always has.
    #[test]
    fn a_background_terminal_gives_an_administrator_request_no_agent_and_leaves_launches_unchanged()
    {
        use std::os::fd::FromRawFd;
        use std::os::unix::process::CommandExt;

        const ROLE: &str = "DEV_AUTH_TTY_AGENT_BACKGROUND_ROLE";
        const TEST: &str = "privilege::grants::tty_agent::tests::a_background_terminal_gives_an_administrator_request_no_agent_and_leaves_launches_unchanged";
        match std::env::var(ROLE).as_deref() {
            // The session leader keeps the terminal's foreground group and
            // starts the subject in a group of its own, a background group.
            Ok("leader") => {
                let status = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST])
                    .env(ROLE, "subject")
                    .process_group(0)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap();
                std::process::exit(if status.success() { 0 } else { 1 });
            }
            Ok("subject") => {
                assert!(std::io::stdin().is_terminal());
                assert!(TtyAgent::for_administrator_request().unwrap().is_none());
                assert_eq!(
                    TtyAgent::for_request().err(),
                    Some(Failure::NativeUnavailable)
                );
                return;
            }
            _ => {}
        }

        let mut master = -1;
        let mut slave = -1;
        // SAFETY: openpty initializes these two descriptor outputs, and every
        // optional terminal/name pointer is null. No terminal data is captured.
        assert_eq!(
            unsafe {
                nix::libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        // SAFETY: successful openpty created two new, exclusively owned FDs.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        for descriptor in [&master, &slave] {
            nix::fcntl::fcntl(
                descriptor,
                nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
            )
            .unwrap();
        }
        let mut leader = Command::new(std::env::current_exe().unwrap());
        leader
            .args(["--exact", TEST])
            .env(ROLE, "leader")
            .stdin(Stdio::from(slave))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: only async-signal-safe calls run between fork and exec. The
        // child becomes a session leader and takes its terminal stdin as the
        // controlling terminal, so it is the terminal's foreground group.
        unsafe {
            leader.pre_exec(|| {
                if nix::libc::setsid() < 0 || nix::libc::ioctl(0, nix::libc::TIOCSCTTY, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut leader = leader.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = leader.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = leader.kill();
                let _ = leader.wait();
                panic!("the background terminal subject did not finish");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "{status:?}");
        drop(master);
    }

    /// An administrator request judges the terminal by `/dev/tty` and the
    /// foreground group, not by standard input (ADR 0145): a script whose
    /// input is a pipe or a file, in an interactive foreground terminal, keeps
    /// terminal approval. A background group, or a session without a
    /// controlling terminal, has none, under either policy of the check.
    #[test]
    fn the_controlling_terminal_decides_an_administrator_request_whatever_stdin_is() {
        use std::os::fd::FromRawFd;
        use std::os::unix::process::CommandExt;

        const ROLE: &str = "DEV_AUTH_TTY_AGENT_STDIN_ROLE";
        const TEST: &str = "privilege::grants::tty_agent::tests::the_controlling_terminal_decides_an_administrator_request_whatever_stdin_is";
        match std::env::var(ROLE).as_deref() {
            Ok("foreground") => {
                // The `curl ... | sh` shape: input is a pipe, output is the
                // terminal.
                assert!(!std::io::stdin().is_terminal());
                assert!(std::io::stdout().is_terminal());
                assert!(TtyAgent::usable_terminal(Background::HasNoTerminal)
                    .unwrap()
                    .is_some());
                // A launch has the same terminal, and keeps its own rules.
                assert!(TtyAgent::usable_terminal(Background::Fails)
                    .unwrap()
                    .is_some());
                return;
            }
            // A child of a full-screen program: foreground group, but every
            // standard stream is piped. It must not prompt on the shared
            // terminal. A launch keeps its own rule.
            Ok("streams-piped") => {
                assert!(!std::io::stdin().is_terminal());
                assert!(!std::io::stdout().is_terminal());
                assert!(!std::io::stderr().is_terminal());
                assert!(TtyAgent::usable_terminal(Background::HasNoTerminal)
                    .unwrap()
                    .is_none());
                assert!(TtyAgent::usable_terminal(Background::Fails)
                    .unwrap()
                    .is_some());
                return;
            }
            Ok("none") => {
                assert!(!std::io::stdin().is_terminal());
                for background in [Background::HasNoTerminal, Background::Fails] {
                    assert!(TtyAgent::usable_terminal(background).unwrap().is_none());
                }
                return;
            }
            Ok("background-leader") => {
                let status = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST])
                    .env(ROLE, "background")
                    .process_group(0)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap();
                std::process::exit(if status.success() { 0 } else { 1 });
            }
            Ok("background") => {
                assert!(!std::io::stdin().is_terminal());
                assert!(TtyAgent::usable_terminal(Background::HasNoTerminal)
                    .unwrap()
                    .is_none());
                assert_eq!(
                    TtyAgent::usable_terminal(Background::Fails).err(),
                    Some(Failure::NativeUnavailable)
                );
                return;
            }
            _ => {}
        }

        for (role, controlling, output_on_terminal) in [
            ("foreground", true, true),
            ("streams-piped", true, false),
            ("none", false, false),
            ("background-leader", true, false),
        ] {
            let mut master = -1;
            let mut slave = -1;
            // SAFETY: openpty initializes these two descriptor outputs, and
            // every optional pointer is null. No terminal data is captured.
            assert_eq!(
                unsafe {
                    nix::libc::openpty(
                        &mut master,
                        &mut slave,
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                    )
                },
                0
            );
            // SAFETY: successful openpty created two new, exclusively owned FDs.
            let (master, slave) =
                unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
            let slave_fd = slave.as_raw_fd();
            let mut leader = Command::new(std::env::current_exe().unwrap());
            // Standard input is a pipe, never the terminal.
            leader
                .args(["--exact", TEST])
                .env(ROLE, role)
                .stdin(Stdio::piped())
                .stdout(if output_on_terminal {
                    Stdio::from(slave.try_clone().unwrap())
                } else {
                    Stdio::null()
                })
                .stderr(Stdio::null());
            // SAFETY: only async-signal-safe calls run between fork and exec.
            // The child leads a session, and takes the pseudo-terminal slave as
            // its controlling terminal only when the case has one.
            unsafe {
                leader.pre_exec(move || {
                    if nix::libc::setsid() < 0
                        || (controlling && nix::libc::ioctl(slave_fd, nix::libc::TIOCSCTTY, 0) < 0)
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut leader = leader.spawn().unwrap();
            let deadline = Instant::now() + Duration::from_secs(20);
            let status = loop {
                if let Some(status) = leader.try_wait().unwrap() {
                    break status;
                }
                if Instant::now() >= deadline {
                    let _ = leader.kill();
                    let _ = leader.wait();
                    panic!("the {role} subject did not finish");
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            assert!(status.success(), "{role}: {status:?}");
            drop((master, slave));
        }
    }

    #[test]
    fn native_agent_readiness_and_owned_shutdown_are_bounded() {
        let mut ready = Command::new("/usr/bin/sh");
        ready
            .args(["-c", "exec 3>&-; exec /usr/bin/sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let agent = TtyAgent::spawn_ready(ready, Duration::from_secs(2)).unwrap();
        let pid = nix::unistd::Pid::from_raw(agent.0.id() as i32);
        drop(agent);
        assert_eq!(
            nix::sys::wait::waitpid(pid, Some(nix::sys::wait::WaitPidFlag::WNOHANG)),
            Err(nix::errno::Errno::ECHILD)
        );
        let mut unready = Command::new("/usr/bin/sleep");
        unready
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        assert!(TtyAgent::spawn_ready(unready, Duration::from_millis(20)).is_err());
    }
}
