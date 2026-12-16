//! Product-neutral executable discovery, PATH composition, and bounded execution.

mod owned_prepared;
#[cfg(target_os = "linux")]
mod public_file_stdout;
pub use owned_prepared::OwnedPreparedCommand;
#[cfg(target_os = "linux")]
mod terminal_custody;
#[cfg(target_os = "linux")]
pub use terminal_custody::ForegroundTerminal;
mod terminal_graph;
pub use terminal_graph::{run_prepared_terminal_command_graph, TerminalGraphSignalMask};
mod inherited;
pub use inherited::{
    run_prepared_inherited_command, run_prepared_inherited_command_after_spawn,
    InheritedCommandOutput,
};

mod graph;
pub mod windows_path;
pub use graph::{
    run_prepared_command_graph, validate_command_graph_dependencies, CommandGraphNode,
    CommandGraphOutput, GraphDependencies, GraphExitPolicy, MAX_GRAPH_NODES,
};
#[cfg(target_os = "linux")]
pub use public_file_stdout::{
    run_prepared_bounded_command_with_public_file_stdout,
    run_prepared_bounded_command_with_public_file_stdout_and_cancellation,
};

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::io::Read;
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result as AnyhowResult};
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use zeroize::Zeroize;
#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
use zeroize::Zeroizing;

const MAX_OUTPUT_LIMIT: usize = 16 << 20;
const MAX_PUBLIC_INPUT_LIMIT: usize = 16 << 20;
const MONITOR_INTERVAL: Duration = Duration::from_millis(10);
#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
const TERMINATION_GRACE: Duration = Duration::from_millis(100);
const FORCE_TERMINATION_GRACE: Duration = Duration::from_secs(1);
static NEVER_CANCELLED: AtomicBool = AtomicBool::new(false);

pub struct BoundedCommand<'a> {
    pub executable: &'a Path,
    pub arguments: &'a [OsString],
    pub environment: &'a BTreeMap<OsString, OsString>,
    pub cwd: Option<&'a Path>,
    pub timeout: Duration,
    pub output_limit: usize,
}

/// One executable identity held independently of its source pathname.
///
/// Linux is the first accepted backend. Every path component is opened without
/// following links, the executable is retained by descriptor, and child
/// commands execute that descriptor through a validated procfs mount.
#[cfg(target_os = "linux")]
pub struct HeldExecutable {
    executable: OwnedFd,
    execution_path: PathBuf,
    _ancestors: Vec<OwnedFd>,
    _proc_fd_directory: OwnedFd,
}

#[cfg(not(target_os = "linux"))]
pub struct HeldExecutable;

/// Role of a retained path descriptor presented to stricter product validation.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeldComponentKind {
    Directory,
    Executable,
}

#[cfg(target_os = "linux")]
impl AsFd for HeldExecutable {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.executable.as_fd()
    }
}

pub struct HeldCommand<'a> {
    command: Command,
    _held: &'a HeldExecutable,
}

impl std::ops::Deref for HeldCommand<'_> {
    type Target = Command;

    fn deref(&self) -> &Self::Target {
        &self.command
    }
}

impl std::ops::DerefMut for HeldCommand<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.command
    }
}

#[cfg(target_os = "linux")]
impl HeldExecutable {
    pub fn open(path: &Path) -> AnyhowResult<Self> {
        Self::open_with_validation(path, |_, _| Ok(()))
    }

    /// Add product checks to each retained source-path descriptor after the
    /// shared ownership/type/mode checks. Acceptance cannot weaken that baseline.
    /// Descriptors name opened objects; metadata and bytes are not frozen against
    /// an otherwise authorized writer. Rejection stops construction.
    pub fn open_with_validation(
        path: &Path,
        validate: impl FnMut(BorrowedFd<'_>, HeldComponentKind) -> AnyhowResult<()>,
    ) -> AnyhowResult<Self> {
        hold_linux_executable(path, validate)
    }

    /// Open an independent read-only handle to the retained executable inode.
    ///
    /// This never reopens the source pathname. Each handle starts at offset zero
    /// and remains valid after this holder is dropped. Callers own read bounds,
    /// content verification and change detection; holding an inode does not
    /// prevent an authorized writer from modifying its bytes in place.
    pub fn open_read_handle(&self) -> AnyhowResult<fs::File> {
        let descriptor = rustix::fs::openat(
            &self._proc_fd_directory,
            self.executable.as_raw_fd().to_string(),
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        )
        .context("open retained executable for reading")?;
        let retained = rustix::fs::fstat(&self.executable)
            .context("inspect retained executable descriptor")?;
        let opened =
            rustix::fs::fstat(&descriptor).context("inspect retained executable read handle")?;
        if retained.st_dev != opened.st_dev || retained.st_ino != opened.st_ino {
            bail!("retained executable read handle has a different identity");
        }
        Ok(descriptor.into())
    }

    pub fn command<'a>(&'a self, argv0: &OsStr) -> AnyhowResult<HeldCommand<'a>> {
        use std::os::unix::process::CommandExt as _;

        let descriptor = self.executable.as_raw_fd();
        let mut command = Command::new(&self.execution_path);
        command.arg0(argv0);
        // SAFETY: HeldCommand borrows this HeldExecutable through spawn and the
        // synchronous bounded runner. The descriptor is therefore valid in the
        // forked child. fcntl(F_SETFD) is async-signal-safe, and clearing only
        // FD_CLOEXEC lets a script interpreter reopen the already-held identity.
        unsafe {
            command.pre_exec(move || {
                // SAFETY: the HeldCommand borrow above keeps this descriptor
                // open until the child-only callback has completed.
                let descriptor = BorrowedFd::borrow_raw(descriptor);
                rustix::io::fcntl_setfd(descriptor, rustix::io::FdFlags::empty())
                    .map_err(io::Error::from)
            });
        }
        Ok(HeldCommand {
            command,
            _held: self,
        })
    }

    /// Consume the complete held identity into a configured command owner.
    ///
    /// The command retains the executable, source ancestors and validated
    /// procfs directory through every spawn or exec attempt. The execution
    /// descriptor is duplicated above standard streams, and the command
    /// uses that retained procfs identity with the caller-selected argv[0].
    /// Callers retain argument, environment, I/O and process-lifetime policy;
    /// this does not freeze bytes against an authorized in-place writer.
    pub fn into_command(self, argv0: &OsStr) -> AnyhowResult<Command> {
        self.into_command_above(argv0, 3)
    }

    /// Keep executable ownership above a caller's separately owned descriptor
    /// slots. The foundation accepts the floor; the product defines its layout.
    pub fn into_command_above(
        self,
        argv0: &OsStr,
        minimum_descriptor: i32,
    ) -> AnyhowResult<Command> {
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::process::CommandExt as _;

        if minimum_descriptor < 3 {
            bail!("owned executable descriptor floor must preserve standard streams");
        }
        let execution_descriptor =
            rustix::io::fcntl_dupfd_cloexec(&self.executable, minimum_descriptor)
                .context("duplicate retained executable above low descriptor slots")?;
        let descriptor_name = execution_descriptor.as_raw_fd().to_string();
        let retained = rustix::fs::fstat(&self.executable)
            .context("inspect retained executable descriptor")?;
        {
            let checked_descriptor = rustix::fs::openat(
                &self._proc_fd_directory,
                &descriptor_name,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .context("open duplicated executable through retained procfs directory")?;
            let checked = rustix::fs::fstat(&checked_descriptor)
                .context("inspect duplicated executable procfs identity")?;
            if retained.st_dev != checked.st_dev || retained.st_ino != checked.st_ino {
                bail!("duplicated executable procfs handle has a different identity");
            }
        }
        let execution_path = self.execution_path.with_file_name(descriptor_name);
        let execution_metadata = fs::metadata(&execution_path)
            .context("inspect duplicated executable through process file-descriptor path")?;
        if execution_metadata.dev() != retained.st_dev
            || execution_metadata.ino() != retained.st_ino
        {
            bail!("duplicated executable descriptor identity is inconsistent");
        }
        let mut command = Command::new(&execution_path);
        command.arg0(argv0);
        // SAFETY: the closure captures the whole HeldExecutable and the new
        // owned descriptor, keeping both live for as long as Command stores the
        // callback and through a forked child's exec or Command::exec in the
        // current process.
        // The callback only borrows that owner and calls async-signal-safe
        // fcntl; it allocates and destroys nothing. Clearing FD_CLOEXEC lets a
        // script interpreter reopen the same retained identity. A spawn changes
        // only child flags; Command::exec changes the current process's flags.
        unsafe {
            command.pre_exec(move || {
                let _held = &self;
                rustix::io::fcntl_setfd(&execution_descriptor, rustix::io::FdFlags::empty())
                    .map_err(io::Error::from)
            });
        }
        Ok(command)
    }

    pub fn is_cloexec(&self) -> bool {
        rustix::io::fcntl_getfd(&self.executable)
            .is_ok_and(|flags| flags.contains(rustix::io::FdFlags::CLOEXEC))
    }
}

#[cfg(not(target_os = "linux"))]
impl HeldExecutable {
    pub fn open(_path: &Path) -> AnyhowResult<Self> {
        bail!("held executable identity is not accepted on this platform")
    }

    pub fn open_read_handle(&self) -> AnyhowResult<fs::File> {
        bail!("held executable identity is not accepted on this platform")
    }

    pub fn command<'a>(&'a self, _argv0: &OsStr) -> AnyhowResult<HeldCommand<'a>> {
        bail!("held executable identity is not accepted on this platform")
    }

    pub fn into_command(self, _argv0: &OsStr) -> AnyhowResult<Command> {
        bail!("held executable identity is not accepted on this platform")
    }

    pub fn into_command_above(
        self,
        _argv0: &OsStr,
        _minimum_descriptor: i32,
    ) -> AnyhowResult<Command> {
        bail!("held executable identity is not accepted on this platform")
    }
}

#[derive(Debug)]
pub struct BoundedCommandOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

struct CaptureBuffer {
    bytes: Vec<u8>,
}

impl CaptureBuffer {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
        }
    }

    fn len(&self) -> usize {
        self.bytes.len()
    }

    #[cfg(all(
        unix,
        not(any(
            target_os = "cygwin",
            target_os = "horizon",
            target_os = "openbsd",
            target_os = "redox",
            target_os = "wasi"
        ))
    ))]
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }
}

impl Drop for CaptureBuffer {
    fn drop(&mut self) {
        #[cfg(all(
            test,
            unix,
            not(any(
                target_os = "cygwin",
                target_os = "horizon",
                target_os = "openbsd",
                target_os = "redox",
                target_os = "wasi"
            ))
        ))]
        let byte_count = self.bytes.len();
        self.bytes.as_mut_slice().zeroize();
        #[cfg(all(
            test,
            unix,
            not(any(
                target_os = "cygwin",
                target_os = "horizon",
                target_os = "openbsd",
                target_os = "redox",
                target_os = "wasi"
            ))
        ))]
        record_capture_zeroization(byte_count, self.bytes.iter().all(|byte| *byte == 0));
        self.bytes.clear();
    }
}

#[cfg(all(
    test,
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
#[derive(Clone, Copy, Default)]
struct CaptureZeroizationAudit {
    buffers: usize,
    bytes: usize,
    all_zero: bool,
}

#[cfg(all(
    test,
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
thread_local! {
    static CAPTURE_ZEROIZATION_AUDIT: std::cell::Cell<Option<CaptureZeroizationAudit>> = const {
        std::cell::Cell::new(None)
    };
}

#[cfg(all(
    test,
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn record_capture_zeroization(byte_count: usize, all_zero: bool) {
    if byte_count == 0 {
        return;
    }
    CAPTURE_ZEROIZATION_AUDIT.with(|audit| {
        if let Some(mut current) = audit.get() {
            current.buffers += 1;
            current.bytes += byte_count;
            current.all_zero &= all_zero;
            audit.set(Some(current));
        }
    });
}

#[cfg(all(
    test,
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn observe_capture_zeroization<T>(operation: impl FnOnce() -> T) -> (T, CaptureZeroizationAudit) {
    CAPTURE_ZEROIZATION_AUDIT.with(|audit| {
        assert!(audit
            .replace(Some(CaptureZeroizationAudit {
                all_zero: true,
                ..CaptureZeroizationAudit::default()
            }))
            .is_none());
    });
    let result = operation();
    let audit = CAPTURE_ZEROIZATION_AUDIT.with(|audit| audit.take().unwrap_or_default());
    (result, audit)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundedCommandStream {
    Stdout,
    Stderr,
}

impl fmt::Display for BoundedCommandStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundedCommandErrorKind {
    InvalidExecutable,
    InvalidResourceLimits,
    InvalidWorkingDirectory,
    InvalidPublicInput,
    Start,
    Wait,
    Cancelled,
    TimedOut,
    OutputLimit(BoundedCommandStream),
    Capture(BoundedCommandStream),
    Cleanup,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundedCommandCleanupOperation {
    TerminateDomain,
    KillChild,
    WaitChild,
    Drain(BoundedCommandStream),
    Join(BoundedCommandStream),
}

#[derive(Debug)]
pub struct BoundedCommandCleanupFailure {
    operation: BoundedCommandCleanupOperation,
    source: Option<io::Error>,
}

impl BoundedCommandCleanupFailure {
    fn io(operation: BoundedCommandCleanupOperation, source: io::Error) -> Self {
        Self {
            operation,
            source: Some(source),
        }
    }

    fn marker(operation: BoundedCommandCleanupOperation) -> Self {
        Self {
            operation,
            source: None,
        }
    }

    pub fn operation(&self) -> BoundedCommandCleanupOperation {
        self.operation
    }

    pub fn io_error(&self) -> Option<&io::Error> {
        self.source.as_ref()
    }
}

#[derive(Debug)]
pub struct BoundedCommandError {
    kind: BoundedCommandErrorKind,
    source: Option<io::Error>,
    cleanup_failures: Vec<BoundedCommandCleanupFailure>,
}

impl BoundedCommandError {
    fn new(kind: BoundedCommandErrorKind) -> Self {
        Self {
            kind,
            source: None,
            cleanup_failures: Vec::new(),
        }
    }

    fn with_source(kind: BoundedCommandErrorKind, source: io::Error) -> Self {
        Self {
            kind,
            source: Some(source),
            cleanup_failures: Vec::new(),
        }
    }

    fn with_cleanup_failures(
        mut self,
        cleanup_failures: Vec<BoundedCommandCleanupFailure>,
    ) -> Self {
        self.cleanup_failures = cleanup_failures;
        self
    }

    pub fn kind(&self) -> BoundedCommandErrorKind {
        self.kind
    }

    pub fn io_error(&self) -> Option<&io::Error> {
        self.source.as_ref()
    }

    pub fn cleanup_failures(&self) -> &[BoundedCommandCleanupFailure] {
        &self.cleanup_failures
    }
}

impl fmt::Display for BoundedCommandError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            BoundedCommandErrorKind::InvalidExecutable => {
                formatter.write_str("bounded command executable is not an absolute executable file")
            }
            BoundedCommandErrorKind::InvalidResourceLimits => {
                formatter.write_str("bounded command resource limits are invalid")
            }
            BoundedCommandErrorKind::InvalidWorkingDirectory => {
                formatter.write_str("bounded command working directory must be absolute")
            }
            BoundedCommandErrorKind::InvalidPublicInput => {
                formatter.write_str("bounded command public input exceeds the size limit")
            }
            BoundedCommandErrorKind::Start => formatter.write_str("start bounded command"),
            BoundedCommandErrorKind::Wait => formatter.write_str("wait for bounded command"),
            BoundedCommandErrorKind::Cancelled => {
                formatter.write_str("bounded command was cancelled")
            }
            BoundedCommandErrorKind::TimedOut => formatter.write_str("bounded command timed out"),
            BoundedCommandErrorKind::OutputLimit(stream) => {
                write!(
                    formatter,
                    "bounded command {stream} exceeds the output limit"
                )
            }
            BoundedCommandErrorKind::Capture(stream) => {
                write!(formatter, "capture bounded command {stream}")
            }
            BoundedCommandErrorKind::Cleanup => formatter.write_str("clean up bounded command"),
        }
    }
}

impl Error for BoundedCommandError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_ref()
            .map(|source| source as &(dyn Error + 'static))
    }
}

/// Run an exact executable with a cleared, explicitly supplied environment.
///
/// On supported Unix targets, the exact child starts a new process group and
/// both output pipes are drained nonblockingly into independent bounded
/// buffers. Timeout or overflow closes those read handles and terminalizes the
/// owned process group without waiting on pipe EOF. Children must not detach
/// from that group; a process which deliberately does so is outside the
/// admitted process domain, but inherited output handles cannot hold this call
/// open. Safe process-group ownership requires a platform `waitid` interface
/// with non-reaping observation; Unix targets without it use the direct-child
/// behavior described below.
///
/// On other platforms, the standard library only provides direct-child
/// termination. Those builds use polled temporary files and callers must not
/// launch detached descendants until this crate has an equivalent job
/// boundary; output can transiently exceed the requested limit between polling
/// passes.
pub fn run_bounded_command(
    request: &BoundedCommand<'_>,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    run_bounded_command_with_cancellation(request, &NEVER_CANCELLED)
}

/// Run a bounded command while observing a caller-owned cancellation flag.
///
/// Cancellation is cooperative at the controller boundary: the child never
/// receives the flag. Once observed, the runner terminalizes and reaps the
/// same owned process domain used for timeout and output-limit failures before
/// returning [`BoundedCommandErrorKind::Cancelled`].
pub fn run_bounded_command_with_cancellation(
    request: &BoundedCommand<'_>,
    cancelled: &AtomicBool,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    validate_bounded_command(request)?;
    let mut command = Command::new(request.executable);
    command
        .args(request.arguments)
        .env_clear()
        .envs(request.environment);
    if let Some(cwd) = request.cwd {
        command.current_dir(cwd);
    }
    run_prepared_bounded_command_with_cancellation(
        &mut command,
        request.timeout,
        request.output_limit,
        cancelled,
    )
}

/// Run an exact executable with bounded, explicitly public standard input.
///
/// The input is staged in an anonymous temporary file so a child that never
/// reads cannot block the controller or require an auxiliary writer process.
/// Callers must not use this API for secrets because the operating system may
/// back that anonymous file with persistent storage.
pub fn run_bounded_command_with_public_input(
    request: &BoundedCommand<'_>,
    input: &[u8],
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    run_bounded_command_with_public_input_and_cancellation(request, input, &NEVER_CANCELLED)
}

/// Run with bounded public input and caller-owned cancellation.
///
/// Input is limited to 16 MiB and must not contain secrets; see
/// [`run_bounded_command_with_public_input`]. Invalid requests and oversized
/// input are rejected before cancellation is evaluated. Pre-cancellation
/// prevents input staging and spawn. Once spawned, cancellation uses the same
/// process-domain cleanup and error contract as closed-input execution.
pub fn run_bounded_command_with_public_input_and_cancellation(
    request: &BoundedCommand<'_>,
    input: &[u8],
    cancelled: &AtomicBool,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    run_bounded_command_with_public_input_using(request, input, cancelled, stage_public_input)
}

/// Linux bounded public input with anonymous, sealed descriptor storage.
///
/// Never consults the process's temporary-directory selection. Input is
/// still explicitly public and size-bound, and the standard runner owns
/// cancellation, capture, and descendant cleanup. If anonymous staging is
/// unavailable, return an error without spawning or falling back to disk.
#[cfg(target_os = "linux")]
pub fn run_bounded_command_with_anonymous_public_input_and_cancellation(
    request: &BoundedCommand<'_>,
    input: &[u8],
    cancelled: &AtomicBool,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    run_bounded_command_with_public_input_using(
        request,
        input,
        cancelled,
        stage_anonymous_public_input,
    )
}

fn run_bounded_command_with_public_input_using(
    request: &BoundedCommand<'_>,
    input: &[u8],
    cancelled: &AtomicBool,
    stage: fn(&[u8]) -> io::Result<fs::File>,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    validate_bounded_command(request)?;
    if input.len() > MAX_PUBLIC_INPUT_LIMIT {
        return Err(BoundedCommandError::new(
            BoundedCommandErrorKind::InvalidPublicInput,
        ));
    }
    let mut command = Command::new(request.executable);
    command
        .args(request.arguments)
        .env_clear()
        .envs(request.environment);
    if let Some(cwd) = request.cwd {
        command.current_dir(cwd);
    }
    run_prepared_bounded_command_with_public_input_using(
        &mut command,
        input,
        request.timeout,
        request.output_limit,
        cancelled,
        stage,
    )
}

/// Run a caller-prepared command with bounded, explicitly public input.
///
/// Program identity, argv, environment, working directory, and child setup
/// remain caller-owned. The input may be backed by persistent storage and must
/// therefore never contain credentials or other secret material.
pub fn run_prepared_bounded_command_with_public_input(
    command: &mut Command,
    input: &[u8],
    timeout: Duration,
    output_limit: usize,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    run_prepared_bounded_command_with_public_input_and_cancellation(
        command,
        input,
        timeout,
        output_limit,
        &NEVER_CANCELLED,
    )
}

/// Run a caller-prepared command with public input and cancellation.
///
/// This retains the caller's executable setup and enforces the input and
/// cancellation contract of [`run_bounded_command_with_public_input_and_cancellation`].
/// The timeout covers child execution; temporary-file staging is synchronous.
/// Cancellation is checked before staging and again before modifying standard
/// I/O or spawning. The runner clears its staged stdin handle before returning.
pub fn run_prepared_bounded_command_with_public_input_and_cancellation(
    command: &mut Command,
    input: &[u8],
    timeout: Duration,
    output_limit: usize,
    cancelled: &AtomicBool,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    run_prepared_bounded_command_with_public_input_using(
        command,
        input,
        timeout,
        output_limit,
        cancelled,
        stage_public_input,
    )
}

fn run_prepared_bounded_command_with_public_input_using(
    command: &mut Command,
    input: &[u8],
    timeout: Duration,
    output_limit: usize,
    cancelled: &AtomicBool,
    stage: fn(&[u8]) -> io::Result<fs::File>,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    validate_resource_limits(timeout, output_limit)?;
    if input.len() > MAX_PUBLIC_INPUT_LIMIT {
        return Err(BoundedCommandError::new(
            BoundedCommandErrorKind::InvalidPublicInput,
        ));
    }
    if cancelled.load(Ordering::Acquire) {
        return Err(BoundedCommandError::new(BoundedCommandErrorKind::Cancelled));
    }
    let input_file = stage(input).map_err(|source| {
        BoundedCommandError::with_source(BoundedCommandErrorKind::InvalidPublicInput, source)
    })?;
    if cancelled.load(Ordering::Acquire) {
        return Err(BoundedCommandError::new(BoundedCommandErrorKind::Cancelled));
    }
    command.stdin(Stdio::from(input_file));
    let result = run_prepared_bounded_command_with_configured_input(
        command,
        timeout,
        output_limit,
        cancelled,
    );
    command.stdin(Stdio::null());
    result
}

fn write_public_input(mut file: fs::File, input: &[u8]) -> io::Result<fs::File> {
    file.write_all(input)?;
    file.rewind()?;
    Ok(file)
}

fn stage_public_input(input: &[u8]) -> io::Result<fs::File> {
    write_public_input(tempfile::tempfile()?, input)
}

#[cfg(target_os = "linux")]
fn stage_anonymous_public_input(input: &[u8]) -> io::Result<fs::File> {
    use rustix::fs::{fchmod, fcntl_add_seals, memfd_create, MemfdFlags, Mode, SealFlags};
    let file = fs::File::from(memfd_create(
        "dev-tools-public-stdin",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    fchmod(&file, Mode::RUSR | Mode::WUSR)?;
    let file = write_public_input(file, input)?;
    fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )?;
    Ok(file)
}

/// Run a caller-prepared command with bounded output and no cancellation.
///
/// The caller's program, argument vector, environment, working directory, and
/// platform-specific child setup remain attached to the same [`Command`]. This
/// function is an execution controller, not an executable-identity validator;
/// the caller remains responsible for admitting the prepared program and its
/// child setup. The runner replaces standard input, output, and error: input is
/// closed and both output streams are captured independently up to
/// `output_limit` bytes. On supported Unix targets it also assigns the child to
/// a new process group; caller-provided child setup must not detach from or
/// reassign that domain. Environment values remain owned by the [`Command`]
/// after this call, so their later clearing or destruction remains the caller's
/// responsibility.
pub fn run_prepared_bounded_command(
    command: &mut Command,
    timeout: Duration,
    output_limit: usize,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    run_prepared_bounded_command_with_cancellation(command, timeout, output_limit, &NEVER_CANCELLED)
}

/// Run a caller-prepared command while observing a cancellation flag.
///
/// Unlike [`run_bounded_command_with_cancellation`], this entry point does not
/// rebuild the [`Command`] or copy its environment. This is required when a
/// caller has bound execution to an already-open executable identity using a
/// platform-specific child transition. The runner validates resource limits
/// and observes pre-cancellation before modifying standard I/O or spawning.
pub fn run_prepared_bounded_command_with_cancellation(
    command: &mut Command,
    timeout: Duration,
    output_limit: usize,
    cancelled: &AtomicBool,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    validate_resource_limits(timeout, output_limit)?;
    if cancelled.load(Ordering::Acquire) {
        return Err(BoundedCommandError::new(BoundedCommandErrorKind::Cancelled));
    }
    command.stdin(Stdio::null());
    run_prepared_bounded_command_with_configured_input(command, timeout, output_limit, cancelled)
}

fn run_prepared_bounded_command_with_configured_input(
    command: &mut Command,
    timeout: Duration,
    output_limit: usize,
    cancelled: &AtomicBool,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(all(
        unix,
        not(any(
            target_os = "cygwin",
            target_os = "horizon",
            target_os = "openbsd",
            target_os = "redox",
            target_os = "wasi"
        ))
    ))]
    {
        run_prepared_bounded_command_unix(
            command,
            timeout,
            output_limit,
            cancelled,
            #[cfg(target_os = "linux")]
            None,
        )
    }
    #[cfg(any(
        not(unix),
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))]
    {
        run_prepared_bounded_command_direct_child(command, timeout, output_limit, cancelled)
    }
}

fn validate_resource_limits(
    timeout: Duration,
    output_limit: usize,
) -> std::result::Result<(), BoundedCommandError> {
    if timeout.is_zero() || output_limit == 0 || output_limit > MAX_OUTPUT_LIMIT {
        return Err(BoundedCommandError::new(
            BoundedCommandErrorKind::InvalidResourceLimits,
        ));
    }
    Ok(())
}

fn validate_bounded_command(
    request: &BoundedCommand<'_>,
) -> std::result::Result<(), BoundedCommandError> {
    if !request.executable.is_absolute() || !is_executable_file(request.executable) {
        return Err(BoundedCommandError::new(
            BoundedCommandErrorKind::InvalidExecutable,
        ));
    }
    validate_resource_limits(request.timeout, request.output_limit)?;
    if request.cwd.is_some_and(|cwd| !cwd.is_absolute()) {
        return Err(BoundedCommandError::new(
            BoundedCommandErrorKind::InvalidWorkingDirectory,
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn hold_linux_executable(
    path: &Path,
    mut validate: impl FnMut(BorrowedFd<'_>, HeldComponentKind) -> AnyhowResult<()>,
) -> AnyhowResult<HeldExecutable> {
    use std::path::Component;

    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        bail!("held executable path must be absolute");
    }
    let names = components
        .map(|component| match component {
            Component::Normal(name) => Ok(name.to_os_string()),
            _ => bail!("held executable path is not canonical"),
        })
        .collect::<AnyhowResult<Vec<_>>>()?;
    let (file_name, directory_names) = names
        .split_last()
        .context("held executable path has no file name")?;
    let directory_flags = rustix::fs::OFlags::PATH
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC;
    let current_uid = rustix::process::geteuid().as_raw();
    let root = rustix::fs::open("/", directory_flags, rustix::fs::Mode::empty())
        .context("open held executable filesystem root")?;
    validate_held_component(
        &rustix::fs::fstat(&root).context("inspect held executable filesystem root")?,
        rustix::fs::FileType::Directory,
        current_uid,
        true,
    )?;
    validate(root.as_fd(), HeldComponentKind::Directory)?;
    let mut ancestors = vec![root];
    for name in directory_names {
        let directory = rustix::fs::openat(
            ancestors
                .last()
                .context("held executable ancestor chain is empty")?,
            name,
            directory_flags,
            rustix::fs::Mode::empty(),
        )
        .context("open held executable ancestor without following links")?;
        validate_held_component(
            &rustix::fs::fstat(&directory).context("inspect held executable ancestor")?,
            rustix::fs::FileType::Directory,
            current_uid,
            true,
        )?;
        validate(directory.as_fd(), HeldComponentKind::Directory)?;
        ancestors.push(directory);
    }
    let executable = rustix::fs::openat(
        ancestors
            .last()
            .context("held executable ancestor chain is empty")?,
        file_name,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .context("open held executable without following links")?;
    let executable_metadata =
        rustix::fs::fstat(&executable).context("inspect held executable identity")?;
    validate_held_component(
        &executable_metadata,
        rustix::fs::FileType::RegularFile,
        current_uid,
        false,
    )?;
    if executable_metadata.st_mode & 0o111 == 0 {
        bail!("held executable is not executable");
    }
    validate(executable.as_fd(), HeldComponentKind::Executable)?;
    let proc_fd_directory =
        rustix::fs::open("/proc/self/fd", directory_flags, rustix::fs::Mode::empty())
            .context("open process file-descriptor directory")?;
    if rustix::fs::fstatfs(&proc_fd_directory)
        .context("inspect process file-descriptor filesystem")?
        .f_type as u64
        != 0x0000_9fa0
    {
        bail!("process file-descriptor directory is not procfs");
    }
    let execution_path = PathBuf::from(format!("/proc/self/fd/{}", executable.as_raw_fd()));
    let execution_metadata = fs::metadata(&execution_path)
        .context("inspect held executable through process file-descriptor path")?;
    use std::os::unix::fs::MetadataExt as _;
    if execution_metadata.dev() != executable_metadata.st_dev
        || execution_metadata.ino() != executable_metadata.st_ino
    {
        bail!("held executable descriptor identity is inconsistent");
    }
    Ok(HeldExecutable {
        executable,
        execution_path,
        _ancestors: ancestors,
        _proc_fd_directory: proc_fd_directory,
    })
}

#[cfg(target_os = "linux")]
fn validate_held_component(
    metadata: &rustix::fs::Stat,
    expected_type: rustix::fs::FileType,
    current_uid: u32,
    allow_root_sticky_directory: bool,
) -> AnyhowResult<()> {
    if rustix::fs::FileType::from_raw_mode(metadata.st_mode) != expected_type
        || (metadata.st_uid != 0 && metadata.st_uid != current_uid)
    {
        bail!("held executable path has unsafe ownership or object type");
    }
    let writable_by_others = metadata.st_mode & 0o022 != 0;
    let protected_shared_directory =
        allow_root_sticky_directory && metadata.st_uid == 0 && metadata.st_mode & 0o1000 != 0;
    if writable_by_others && !protected_shared_directory {
        bail!("held executable path is writable by another user");
    }
    Ok(())
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn run_prepared_bounded_command_unix(
    command: &mut Command,
    timeout: Duration,
    output_limit: usize,
    cancelled: &AtomicBool,
    #[cfg(target_os = "linux")] stdout_file: Option<fs::File>,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    configure_process_domain(command);
    let mut child = command.spawn().map_err(|source| {
        BoundedCommandError::with_source(BoundedCommandErrorKind::Start, source)
    })?;
    let domain = ProcessDomain::for_child(&child);
    #[cfg(target_os = "linux")]
    let has_file = stdout_file.is_some();
    #[cfg(not(target_os = "linux"))]
    let has_file = false;
    let stdout = match child.stdout.take() {
        Some(stdout) => Some(stdout),
        None if has_file => None,
        None => {
            let cleanup = terminate_process_domain(&mut child, domain);
            return Err(BoundedCommandError::new(BoundedCommandErrorKind::Capture(
                BoundedCommandStream::Stdout,
            ))
            .with_cleanup_failures(cleanup));
        }
    };
    let stderr = match child.stderr.take() {
        Some(stderr) => stderr,
        None => {
            drop(stdout);
            let cleanup = terminate_process_domain(&mut child, domain);
            return Err(BoundedCommandError::new(BoundedCommandErrorKind::Capture(
                BoundedCommandStream::Stderr,
            ))
            .with_cleanup_failures(cleanup));
        }
    };
    if let Err(source) = stdout.as_ref().map(set_nonblocking).transpose() {
        drop(stdout);
        drop(stderr);
        let cleanup = terminate_process_domain(&mut child, domain);
        return Err(BoundedCommandError::with_source(
            BoundedCommandErrorKind::Capture(BoundedCommandStream::Stdout),
            source,
        )
        .with_cleanup_failures(cleanup));
    }
    if let Err(source) = set_nonblocking(&stderr) {
        drop(stdout);
        drop(stderr);
        let cleanup = terminate_process_domain(&mut child, domain);
        return Err(BoundedCommandError::with_source(
            BoundedCommandErrorKind::Capture(BoundedCommandStream::Stderr),
            source,
        )
        .with_cleanup_failures(cleanup));
    }

    let mut stdout = stdout;
    let mut stderr = stderr;
    let mut stdout_buffer = CaptureBuffer::with_capacity(output_limit.min(8 * 1024));
    let mut stderr_buffer = CaptureBuffer::with_capacity(output_limit.min(8 * 1024));
    let mut stdout_closed = false;
    let mut stderr_closed = false;
    let mut leader_exited = false;
    let started = Instant::now();
    let primary = loop {
        let mut progressed = false;
        if cancelled.load(Ordering::Acquire) {
            break Some(BoundedCommandError::new(BoundedCommandErrorKind::Cancelled));
        }
        #[cfg(target_os = "linux")]
        if let Some(file) = &stdout_file {
            if let Err(error) = public_file_stdout::check_size(file, output_limit) {
                break Some(error);
            }
        }
        if let Some(stdout) = stdout.as_mut().filter(|_| !stdout_closed) {
            match drain_available(
                stdout,
                &mut stdout_buffer,
                output_limit,
                BoundedCommandStream::Stdout,
            ) {
                Ok(DrainProgress::Pending) => {}
                Ok(DrainProgress::Read) => progressed = true,
                Ok(DrainProgress::Closed) => {
                    stdout_closed = true;
                    progressed = true;
                }
                Err(error) => break Some(error),
            }
        }
        if !stderr_closed {
            match drain_available(
                &mut stderr,
                &mut stderr_buffer,
                output_limit,
                BoundedCommandStream::Stderr,
            ) {
                Ok(DrainProgress::Pending) => {}
                Ok(DrainProgress::Read) => progressed = true,
                Ok(DrainProgress::Closed) => {
                    stderr_closed = true;
                    progressed = true;
                }
                Err(error) => break Some(error),
            }
        }
        if !leader_exited {
            match process_exit_observed(domain) {
                Ok(observed) => leader_exited = observed,
                Err(source) => {
                    break Some(BoundedCommandError::with_source(
                        BoundedCommandErrorKind::Wait,
                        source,
                    ));
                }
            }
        }
        if leader_exited && (stdout_closed || has_file) && stderr_closed {
            break None;
        }

        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break Some(BoundedCommandError::new(BoundedCommandErrorKind::TimedOut));
        }
        if !progressed {
            thread::sleep(remaining.min(MONITOR_INTERVAL));
        }
    };

    if let Some(primary) = primary {
        drop(stdout);
        drop(stderr);
        let cleanup = terminate_process_domain(&mut child, domain);
        return Err(primary.with_cleanup_failures(cleanup));
    }

    drop(stdout);
    drop(stderr);
    let (status, cleanup) = terminate_lingering_domain(&mut child, domain);
    if !cleanup.is_empty() {
        return Err(BoundedCommandError::new(BoundedCommandErrorKind::Cleanup)
            .with_cleanup_failures(cleanup));
    }
    let status = status.ok_or_else(|| BoundedCommandError::new(BoundedCommandErrorKind::Wait))?;
    #[cfg(target_os = "linux")]
    if let Some(file) = stdout_file {
        stdout_buffer = public_file_stdout::finish(file, output_limit)?;
    }
    Ok(BoundedCommandOutput {
        status,
        stdout: stdout_buffer.into_vec(),
        stderr: stderr_buffer.into_vec(),
    })
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
enum DrainProgress {
    Pending,
    Read,
    Closed,
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn set_nonblocking(pipe: &impl std::os::fd::AsFd) -> io::Result<()> {
    let flags = rustix::fs::fcntl_getfl(pipe)
        .map_err(|source| io::Error::from_raw_os_error(source.raw_os_error()))?;
    rustix::fs::fcntl_setfl(pipe, flags | rustix::fs::OFlags::NONBLOCK)
        .map_err(|source| io::Error::from_raw_os_error(source.raw_os_error()))
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn drain_available(
    reader: &mut impl Read,
    output: &mut CaptureBuffer,
    limit: usize,
    stream: BoundedCommandStream,
) -> std::result::Result<DrainProgress, BoundedCommandError> {
    let mut buffer = Zeroizing::new([0_u8; 8 * 1024]);
    let mut read_any = false;
    loop {
        let remaining = limit.saturating_sub(output.len());
        let read_limit = remaining.saturating_add(1).min(buffer.len());
        match reader.read(&mut buffer[..read_limit]) {
            Ok(0) => return Ok(DrainProgress::Closed),
            Ok(count) if count > remaining => {
                output.extend_from_slice(&buffer[..remaining]);
                return Err(BoundedCommandError::new(
                    BoundedCommandErrorKind::OutputLimit(stream),
                ));
            }
            Ok(count) => {
                output.extend_from_slice(&buffer[..count]);
                read_any = true;
            }
            Err(source) if source.kind() == io::ErrorKind::Interrupted => {}
            Err(source) if source.kind() == io::ErrorKind::WouldBlock => {
                return Ok(if read_any {
                    DrainProgress::Read
                } else {
                    DrainProgress::Pending
                });
            }
            Err(source) => {
                return Err(BoundedCommandError::with_source(
                    BoundedCommandErrorKind::Capture(stream),
                    source,
                ));
            }
        }
    }
}

#[cfg(any(
    not(unix),
    target_os = "cygwin",
    target_os = "horizon",
    target_os = "openbsd",
    target_os = "redox",
    target_os = "wasi"
))]
fn run_prepared_bounded_command_direct_child(
    command: &mut Command,
    timeout: Duration,
    output_limit: usize,
    cancelled: &AtomicBool,
) -> std::result::Result<BoundedCommandOutput, BoundedCommandError> {
    let mut stdout = tempfile::tempfile().map_err(|source| {
        BoundedCommandError::with_source(
            BoundedCommandErrorKind::Capture(BoundedCommandStream::Stdout),
            source,
        )
    })?;
    let mut stderr = tempfile::tempfile().map_err(|source| {
        BoundedCommandError::with_source(
            BoundedCommandErrorKind::Capture(BoundedCommandStream::Stderr),
            source,
        )
    })?;
    command
        .stdout(Stdio::from(stdout.try_clone().map_err(|source| {
            BoundedCommandError::with_source(
                BoundedCommandErrorKind::Capture(BoundedCommandStream::Stdout),
                source,
            )
        })?))
        .stderr(Stdio::from(stderr.try_clone().map_err(|source| {
            BoundedCommandError::with_source(
                BoundedCommandErrorKind::Capture(BoundedCommandStream::Stderr),
                source,
            )
        })?));
    let mut child = command.spawn().map_err(|source| {
        BoundedCommandError::with_source(BoundedCommandErrorKind::Start, source)
    })?;
    let mut status = None;
    let started = Instant::now();
    let primary = loop {
        if cancelled.load(Ordering::Acquire) {
            break Some(BoundedCommandError::new(BoundedCommandErrorKind::Cancelled));
        }
        match file_exceeds_limit(&stdout, output_limit, BoundedCommandStream::Stdout) {
            Ok(true) => {
                break Some(BoundedCommandError::new(
                    BoundedCommandErrorKind::OutputLimit(BoundedCommandStream::Stdout),
                ));
            }
            Ok(false) => {}
            Err(error) => break Some(error),
        }
        match file_exceeds_limit(&stderr, output_limit, BoundedCommandStream::Stderr) {
            Ok(true) => {
                break Some(BoundedCommandError::new(
                    BoundedCommandErrorKind::OutputLimit(BoundedCommandStream::Stderr),
                ));
            }
            Ok(false) => {}
            Err(error) => break Some(error),
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(observed) => status = observed,
                Err(source) => {
                    break Some(BoundedCommandError::with_source(
                        BoundedCommandErrorKind::Wait,
                        source,
                    ));
                }
            }
        }
        if status.is_some() {
            break None;
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break Some(BoundedCommandError::new(BoundedCommandErrorKind::TimedOut));
        }
        thread::sleep(remaining.min(MONITOR_INTERVAL));
    };

    if let Some(primary) = primary {
        let cleanup = terminate_direct_child(&mut child, &mut status);
        return Err(primary.with_cleanup_failures(cleanup));
    }
    let stdout = read_bounded_file(&mut stdout, output_limit, BoundedCommandStream::Stdout)?;
    let stderr = read_bounded_file(&mut stderr, output_limit, BoundedCommandStream::Stderr)?;
    let status = status.ok_or_else(|| BoundedCommandError::new(BoundedCommandErrorKind::Wait))?;
    Ok(BoundedCommandOutput {
        status,
        stdout: stdout.into_vec(),
        stderr: stderr.into_vec(),
    })
}

#[cfg(any(
    not(unix),
    target_os = "cygwin",
    target_os = "horizon",
    target_os = "openbsd",
    target_os = "redox",
    target_os = "wasi"
))]
fn file_exceeds_limit(
    file: &std::fs::File,
    limit: usize,
    stream: BoundedCommandStream,
) -> std::result::Result<bool, BoundedCommandError> {
    file.metadata()
        .map(|metadata| metadata.len() > limit as u64)
        .map_err(|source| {
            BoundedCommandError::with_source(BoundedCommandErrorKind::Capture(stream), source)
        })
}

#[cfg(any(
    not(unix),
    target_os = "cygwin",
    target_os = "horizon",
    target_os = "openbsd",
    target_os = "redox",
    target_os = "wasi"
))]
fn read_bounded_file(
    file: &mut std::fs::File,
    limit: usize,
    stream: BoundedCommandStream,
) -> std::result::Result<CaptureBuffer, BoundedCommandError> {
    file.rewind().map_err(|source| {
        BoundedCommandError::with_source(BoundedCommandErrorKind::Capture(stream), source)
    })?;
    let mut output = CaptureBuffer::with_capacity(limit.min(8 * 1024));
    file.take(limit as u64 + 1)
        .read_to_end(&mut output.bytes)
        .map_err(|source| {
            BoundedCommandError::with_source(BoundedCommandErrorKind::Capture(stream), source)
        })?;
    if output.len() > limit {
        return Err(BoundedCommandError::new(
            BoundedCommandErrorKind::OutputLimit(stream),
        ));
    }
    Ok(output)
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
#[derive(Clone, Copy)]
struct ProcessDomain {
    group: Option<rustix::process::Pid>,
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
impl ProcessDomain {
    fn for_child(child: &Child) -> Self {
        Self {
            group: i32::try_from(child.id())
                .ok()
                .and_then(rustix::process::Pid::from_raw),
        }
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn configure_process_domain(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn process_exit_observed(domain: ProcessDomain) -> io::Result<bool> {
    let leader = domain.group.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "process-group leader PID is unavailable",
        )
    })?;
    let options = rustix::process::WaitIdOptions::EXITED
        | rustix::process::WaitIdOptions::NOHANG
        | rustix::process::WaitIdOptions::NOWAIT;
    rustix::process::waitid(rustix::process::WaitId::Pid(leader), options)
        .map(|status| status.is_some())
        .map_err(|source| io::Error::from_raw_os_error(source.raw_os_error()))
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn wait_for_process_exit(domain: ProcessDomain, deadline: Instant) -> io::Result<bool> {
    loop {
        if process_exit_observed(domain)? {
            return Ok(true);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        thread::sleep(remaining.min(MONITOR_INTERVAL));
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn terminate_process_domain(
    child: &mut Child,
    domain: ProcessDomain,
) -> Vec<BoundedCommandCleanupFailure> {
    let mut failures = Vec::new();

    // A successful non-reaping observation proves that the leader PID still
    // names our child. Keep it waitable until every real group signal has been
    // issued so the numeric PID/PGID cannot be recycled underneath cleanup.
    if let Err(source) = process_exit_observed(domain) {
        failures.push(BoundedCommandCleanupFailure::io(
            BoundedCommandCleanupOperation::WaitChild,
            source,
        ));
        return failures;
    }
    signal_process_group(domain, rustix::process::Signal::TERM, &mut failures);

    let identity_reserved = match wait_for_process_exit(domain, Instant::now() + TERMINATION_GRACE)
    {
        Ok(_) => true,
        Err(source) => {
            failures.push(BoundedCommandCleanupFailure::io(
                BoundedCommandCleanupOperation::WaitChild,
                source,
            ));
            false
        }
    };
    if identity_reserved {
        signal_process_group(domain, rustix::process::Signal::KILL, &mut failures);
        kill_child_before_reap(child, &mut failures);
    }

    let force_deadline = Instant::now() + FORCE_TERMINATION_GRACE;
    match wait_for_child_reap(child, force_deadline) {
        Ok(Some(_)) => {}
        Ok(None) => failures.push(BoundedCommandCleanupFailure::marker(
            BoundedCommandCleanupOperation::WaitChild,
        )),
        Err(source) => failures.push(BoundedCommandCleanupFailure::io(
            BoundedCommandCleanupOperation::WaitChild,
            source,
        )),
    }
    record_process_group_exit(domain, force_deadline, &mut failures);
    failures
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn wait_for_child_reap(child: &mut Child, deadline: Instant) -> io::Result<Option<ExitStatus>> {
    // All real group signals precede this reaping boundary. Polling avoids a
    // process-global SIGCHLD handler and remains valid while that signal is blocked.
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        thread::sleep(remaining.min(MONITOR_INTERVAL));
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn kill_child_before_reap(child: &mut Child, failures: &mut Vec<BoundedCommandCleanupFailure>) {
    if let Err(source) = child.kill() {
        if source.kind() != io::ErrorKind::InvalidInput {
            failures.push(BoundedCommandCleanupFailure::io(
                BoundedCommandCleanupOperation::KillChild,
                source,
            ));
        }
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn signal_process_group(
    domain: ProcessDomain,
    signal: rustix::process::Signal,
    failures: &mut Vec<BoundedCommandCleanupFailure>,
) {
    let Some(group) = domain.group else {
        failures.push(BoundedCommandCleanupFailure::marker(
            BoundedCommandCleanupOperation::TerminateDomain,
        ));
        return;
    };
    if let Err(source) = rustix::process::kill_process_group(group, signal) {
        if source != rustix::io::Errno::SRCH {
            failures.push(BoundedCommandCleanupFailure::io(
                BoundedCommandCleanupOperation::TerminateDomain,
                io::Error::from_raw_os_error(source.raw_os_error()),
            ));
        }
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn terminate_lingering_domain(
    child: &mut Child,
    domain: ProcessDomain,
) -> (Option<ExitStatus>, Vec<BoundedCommandCleanupFailure>) {
    let mut failures = Vec::new();

    match process_exit_observed(domain) {
        Ok(true) => {}
        Ok(false) => {
            failures.push(BoundedCommandCleanupFailure::marker(
                BoundedCommandCleanupOperation::WaitChild,
            ));
            return (None, failures);
        }
        Err(source) => {
            failures.push(BoundedCommandCleanupFailure::io(
                BoundedCommandCleanupOperation::WaitChild,
                source,
            ));
            return (None, failures);
        }
    }

    // The leader is already exited, so waiting for group extinction while it
    // remains unreaped would wait on the leader's zombie. Issue both cleanup
    // signals while that zombie reserves the PGID, then reap exactly once.
    signal_process_group(domain, rustix::process::Signal::TERM, &mut failures);
    signal_process_group(domain, rustix::process::Signal::KILL, &mut failures);
    kill_child_before_reap(child, &mut failures);

    let force_deadline = Instant::now() + FORCE_TERMINATION_GRACE;
    let status = match wait_for_child_reap(child, force_deadline) {
        Ok(Some(status)) => Some(status),
        Ok(None) => {
            failures.push(BoundedCommandCleanupFailure::marker(
                BoundedCommandCleanupOperation::WaitChild,
            ));
            None
        }
        Err(source) => {
            failures.push(BoundedCommandCleanupFailure::io(
                BoundedCommandCleanupOperation::WaitChild,
                source,
            ));
            None
        }
    };
    record_process_group_exit(domain, force_deadline, &mut failures);
    (status, failures)
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn record_process_group_exit(
    domain: ProcessDomain,
    deadline: Instant,
    failures: &mut Vec<BoundedCommandCleanupFailure>,
) {
    // The leader may have been reaped, so this PGID could now be reused. The
    // probe uses signal 0 and cannot affect a reused group; reuse can only make
    // cleanup conservatively wait and report failure instead of claiming that
    // the owned descendants reached their terminal boundary.
    match wait_for_process_group_exit(domain, deadline) {
        Ok(true) => {}
        Ok(false) => failures.push(BoundedCommandCleanupFailure::marker(
            BoundedCommandCleanupOperation::TerminateDomain,
        )),
        Err(failure) => failures.push(failure),
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn wait_for_process_group_exit(
    domain: ProcessDomain,
    deadline: Instant,
) -> std::result::Result<bool, BoundedCommandCleanupFailure> {
    let Some(group) = domain.group else {
        return Err(BoundedCommandCleanupFailure::marker(
            BoundedCommandCleanupOperation::TerminateDomain,
        ));
    };
    loop {
        match process_group_exists(group) {
            Ok(false) => return Ok(true),
            Ok(true) => {}
            Err(source) => {
                return Err(BoundedCommandCleanupFailure::io(
                    BoundedCommandCleanupOperation::TerminateDomain,
                    source,
                ));
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        thread::sleep(remaining.min(MONITOR_INTERVAL));
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
fn process_group_exists(group: rustix::process::Pid) -> io::Result<bool> {
    match rustix::process::test_kill_process_group(group) {
        Ok(()) => Ok(true),
        Err(source) if source == rustix::io::Errno::SRCH => Ok(false),
        Err(source) => Err(io::Error::from_raw_os_error(source.raw_os_error())),
    }
}

#[cfg(any(
    not(unix),
    target_os = "cygwin",
    target_os = "horizon",
    target_os = "openbsd",
    target_os = "redox",
    target_os = "wasi"
))]
fn terminate_direct_child(
    child: &mut Child,
    status: &mut Option<ExitStatus>,
) -> Vec<BoundedCommandCleanupFailure> {
    let mut failures = Vec::new();
    if status.is_none() {
        if let Err(source) = child.kill() {
            if source.kind() != io::ErrorKind::InvalidInput {
                failures.push(BoundedCommandCleanupFailure::io(
                    BoundedCommandCleanupOperation::KillChild,
                    source,
                ));
            }
        }
        match wait_timeout::ChildExt::wait_timeout(child, FORCE_TERMINATION_GRACE) {
            Ok(Some(observed)) => *status = Some(observed),
            Ok(None) => failures.push(BoundedCommandCleanupFailure::marker(
                BoundedCommandCleanupOperation::WaitChild,
            )),
            Err(source) => failures.push(BoundedCommandCleanupFailure::io(
                BoundedCommandCleanupOperation::WaitChild,
                source,
            )),
        }
    }
    failures
}

/// Return executable candidates in the same order as the supplied PATH entries.
pub fn executable_candidates(path_entries: &[PathBuf], command: &str) -> Vec<PathBuf> {
    path_entries
        .iter()
        .flat_map(|directory| command_candidates(directory, command))
        .filter(|candidate| is_executable_file(candidate))
        .collect()
}

/// Return the first executable candidate in the supplied PATH entries.
pub fn first_executable(path_entries: &[PathBuf], command: &str) -> Option<PathBuf> {
    executable_candidates(path_entries, command)
        .into_iter()
        .next()
}

/// Compare two command paths by filename and canonical parent directory.
pub fn same_path_location(left: &Path, right: &Path) -> bool {
    left.file_name() == right.file_name()
        && left.parent().and_then(|path| fs::canonicalize(path).ok())
            == right.parent().and_then(|path| fs::canonicalize(path).ok())
}

/// Prepend an absolute directory to an optional PATH using native encoding.
pub fn prepend_path(directory: &Path, existing: Option<&OsStr>) -> AnyhowResult<OsString> {
    if !directory.is_absolute() {
        bail!("command directory must be absolute");
    }
    let entries = std::iter::once(directory.to_path_buf()).chain(
        existing
            .into_iter()
            .flat_map(env::split_paths)
            .collect::<Vec<_>>(),
    );
    env::join_paths(entries).context("command directory cannot be represented in PATH")
}

#[cfg(not(windows))]
pub fn command_candidates(directory: &Path, command: &str) -> Vec<PathBuf> {
    vec![directory.join(command)]
}

#[cfg(windows)]
pub fn command_candidates(directory: &Path, command: &str) -> Vec<PathBuf> {
    [".COM", ".EXE", ".BAT", ".CMD"]
        .into_iter()
        .map(|extension| directory.join(format!("{command}{extension}")))
        .collect()
}

#[cfg(unix)]
pub fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(windows)]
pub fn is_executable_file(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return false;
    }

    let Some(extension) = path.extension().and_then(OsStr::to_str) else {
        return false;
    };
    let extension = format!(".{extension}");
    [".COM", ".EXE", ".BAT", ".CMD"]
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(&extension))
}

#[cfg(not(any(unix, windows)))]
pub fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

#[cfg(all(
    test,
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi"
    ))
))]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn owned_held_command_keeps_the_original_executable_after_path_replacement() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("program");
        fs::copy("/usr/bin/printf", &source).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o700)).unwrap();
        let held = HeldExecutable::open(&source).unwrap();
        let mut command = held
            .into_command_above(OsStr::new("owned-fixture"), 6)
            .unwrap();
        let descriptor = Path::new(command.get_program())
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<i32>()
            .unwrap();
        assert!(descriptor >= 6);
        command
            .env_clear()
            .args(["%s", "original-held-image"])
            .current_dir(root.path());

        fs::rename(&source, root.path().join("retained-original")).unwrap();
        fs::copy("/usr/bin/false", &source).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o700)).unwrap();
        let output = run_prepared_bounded_command(&mut command, Duration::from_secs(2), 64)
            .expect("owned command must execute its retained identity");
        assert!(output.status.success());
        assert_eq!(output.stdout, b"original-held-image");
        assert!(output.stderr.is_empty());
    }

    #[test]
    fn discarded_capture_buffers_are_zeroized_on_failure() {
        let timeout_arguments = [
            OsString::from("-c"),
            OsString::from("printf secret; printf private >&2; sleep 1"),
        ];
        let (timeout_result, timeout_audit) = observe_capture_zeroization(|| {
            run_bounded_command(&BoundedCommand {
                executable: Path::new("/bin/sh"),
                arguments: &timeout_arguments,
                environment: &BTreeMap::new(),
                cwd: None,
                timeout: Duration::from_millis(50),
                output_limit: 32,
            })
        });
        assert_eq!(
            timeout_result.unwrap_err().kind(),
            BoundedCommandErrorKind::TimedOut
        );
        assert_eq!(timeout_audit.buffers, 2);
        assert!(timeout_audit.bytes >= b"secretprivate".len());
        assert!(timeout_audit.all_zero);

        let limit_arguments = [OsString::from("-c"), OsString::from("printf 123456789")];
        let (limit_result, limit_audit) = observe_capture_zeroization(|| {
            run_bounded_command(&BoundedCommand {
                executable: Path::new("/bin/sh"),
                arguments: &limit_arguments,
                environment: &BTreeMap::new(),
                cwd: None,
                timeout: Duration::from_secs(1),
                output_limit: 8,
            })
        });
        assert_eq!(
            limit_result.unwrap_err().kind(),
            BoundedCommandErrorKind::OutputLimit(BoundedCommandStream::Stdout)
        );
        assert!(limit_audit.buffers > 0);
        assert_eq!(limit_audit.bytes, 8);
        assert!(limit_audit.all_zero);
    }

    #[test]
    fn observing_child_exit_does_not_reap_the_process_group_leader() {
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args(["-c", "exit 23"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_process_domain(&mut command);
        let mut child = command.spawn().unwrap();
        let domain = ProcessDomain::for_child(&child);
        let deadline = Instant::now() + Duration::from_secs(2);

        loop {
            if process_exit_observed(domain).unwrap() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "child did not exit before the test deadline"
            );
            thread::sleep(MONITOR_INTERVAL);
        }

        assert!(
            process_exit_observed(domain).unwrap(),
            "the first observation reaped the process-group leader"
        );
        assert_eq!(child.wait().unwrap().code(), Some(23));
    }
}
