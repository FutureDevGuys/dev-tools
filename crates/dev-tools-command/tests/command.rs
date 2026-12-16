use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use dev_tools_command::{
    prepend_path, run_bounded_command, same_path_location, BoundedCommand, BoundedCommandErrorKind,
};

#[cfg(windows)]
#[test]
fn windows_executable_validation_requires_a_native_command_regular_file() {
    let root = tempfile::tempdir().unwrap();
    let executable = root.path().join("tool.ExE");
    let text = root.path().join("tool.txt");
    fs::write(&executable, b"fixture").unwrap();
    fs::write(&text, b"fixture").unwrap();

    assert!(dev_tools_command::is_executable_file(&executable));
    assert!(!dev_tools_command::is_executable_file(&text));
}

#[cfg(unix)]
use dev_tools_command::{
    executable_candidates, first_executable, run_bounded_command_with_public_input,
    run_prepared_bounded_command, BoundedCommandStream,
};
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
use dev_tools_command::{
    run_bounded_command_with_cancellation, run_prepared_bounded_command_with_cancellation,
};
#[cfg(target_os = "linux")]
use dev_tools_command::{run_prepared_bounded_command_with_public_input, HeldExecutable};
#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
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
use std::sync::atomic::{AtomicBool, Ordering};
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
use std::sync::{mpsc, Arc};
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
use std::thread;

#[cfg(unix)]
fn executable(path: &Path) {
    fs::write(path, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[test]
fn bounded_command_capture_is_environment_explicit_size_bounded_and_timed() {
    let output = run_bounded_command(&BoundedCommand {
        executable: Path::new("/usr/bin/printf"),
        arguments: &["%s".into(), "hello".into()],
        environment: &Default::default(),
        cwd: None,
        timeout: Duration::from_secs(1),
        output_limit: 32,
    })
    .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"hello");
    assert!(output.stderr.is_empty());

    let oversized = run_bounded_command(&BoundedCommand {
        executable: Path::new("/usr/bin/printf"),
        arguments: &["%033d".into(), "1".into()],
        environment: &Default::default(),
        cwd: None,
        timeout: Duration::from_secs(1),
        output_limit: 32,
    });
    assert_eq!(
        oversized.unwrap_err().kind(),
        BoundedCommandErrorKind::OutputLimit(BoundedCommandStream::Stdout)
    );

    let timed_out = run_bounded_command(&BoundedCommand {
        executable: Path::new("/usr/bin/sleep"),
        arguments: &["2".into()],
        environment: &Default::default(),
        cwd: None,
        timeout: Duration::from_millis(10),
        output_limit: 32,
    });
    assert_eq!(
        timed_out.unwrap_err().kind(),
        BoundedCommandErrorKind::TimedOut
    );
}

#[cfg(unix)]
#[test]
fn bounded_command_preserves_exact_environment_and_null_stdin() {
    let environment = BTreeMap::from([(OsString::from("ONLY_VAR"), OsString::from("present"))]);
    let output = run_bounded_command(&BoundedCommand {
        executable: Path::new("/usr/bin/env"),
        arguments: &[],
        environment: &environment,
        cwd: None,
        timeout: Duration::from_secs(1),
        output_limit: 64,
    })
    .unwrap();
    assert_eq!(output.stdout, b"ONLY_VAR=present\n");

    let arguments = [
        OsString::from("-c"),
        OsString::from("if IFS= read -r value; then printf unexpected; else printf eof; fi"),
    ];
    let output = run_bounded_command(&BoundedCommand {
        executable: Path::new("/bin/sh"),
        arguments: &arguments,
        environment: &BTreeMap::new(),
        cwd: None,
        timeout: Duration::from_secs(1),
        output_limit: 16,
    })
    .unwrap();
    assert_eq!(output.stdout, b"eof");
}

#[cfg(unix)]
#[test]
fn bounded_command_with_input_preserves_exact_bytes_without_a_writer_process() {
    let arguments = [OsString::from("-")];
    let output = run_bounded_command_with_public_input(
        &BoundedCommand {
            executable: Path::new("/usr/bin/cat"),
            arguments: &arguments,
            environment: &BTreeMap::new(),
            cwd: None,
            timeout: Duration::from_secs(1),
            output_limit: 32,
        },
        b"exact\0input\n",
    )
    .expect("run command with bounded input");

    assert!(output.status.success());
    assert_eq!(output.stdout, b"exact\0input\n");
    assert!(output.stderr.is_empty());
}

#[test]
fn public_input_cancellation_rejects_before_spawn() {
    use dev_tools_command::{
        run_bounded_command_with_public_input_and_cancellation,
        run_prepared_bounded_command_with_public_input_and_cancellation,
    };
    let cancelled = std::sync::atomic::AtomicBool::new(true);
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("never-spawn-this");
    let executable = std::env::current_exe().unwrap();
    let error = run_bounded_command_with_public_input_and_cancellation(
        &BoundedCommand {
            executable: &executable,
            arguments: &["--list".into()],
            environment: &BTreeMap::new(),
            cwd: None,
            timeout: Duration::from_secs(1),
            output_limit: 32,
        },
        b"public\0input",
        &cancelled,
    )
    .unwrap_err();
    assert_eq!(error.kind(), BoundedCommandErrorKind::Cancelled);

    let mut command = std::process::Command::new(&missing);
    let error = run_prepared_bounded_command_with_public_input_and_cancellation(
        &mut command,
        b"public\0input",
        Duration::from_secs(1),
        32,
        &cancelled,
    )
    .unwrap_err();
    assert_eq!(error.kind(), BoundedCommandErrorKind::Cancelled);
}

#[cfg(unix)]
#[test]
fn cancellable_public_input_preserves_bytes_bounds_and_releases_staged_handle() {
    use dev_tools_command::run_prepared_bounded_command_with_public_input_and_cancellation;
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    let mut command = std::process::Command::new("/usr/bin/cat");
    command.arg("/dev/stdin").env_clear();
    for input in [Vec::new(), b"exact\0input\n".to_vec(), vec![42; 16 << 20]] {
        let output = run_prepared_bounded_command_with_public_input_and_cancellation(
            &mut command,
            &input,
            Duration::from_secs(5),
            16 << 20,
            &cancelled,
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, input);
        assert!(output.stderr.is_empty());
        // Reusing the caller-owned command cannot reuse the staged descriptor,
        // even if the previous child could seek in it.
        let output = command.output().unwrap();
        assert!(output.status.success());
        assert!(output.stdout.is_empty());
    }
    let error = run_prepared_bounded_command_with_public_input_and_cancellation(
        &mut command,
        &vec![0; (16 << 20) + 1],
        Duration::from_secs(1),
        32,
        &cancelled,
    )
    .unwrap_err();
    assert_eq!(error.kind(), BoundedCommandErrorKind::InvalidPublicInput);
}

#[cfg(target_os = "linux")]
#[test]
fn anonymous_public_input_is_sealed_bounded_and_independent_of_ambient_temp() {
    use dev_tools_command::run_bounded_command_with_anonymous_public_input_and_cancellation;
    const FIXTURE: &str = "DEV_TOOLS_CHECK_ANONYMOUS_PUBLIC_INPUT";
    if std::env::var_os(FIXTURE).is_none() {
        let root = tempfile::tempdir().unwrap();
        let not_directory = root.path().join("replaced-temp");
        fs::write(&not_directory, b"not a directory").unwrap();
        for bad_temp in [root.path().join("missing-temp"), not_directory] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "anonymous_public_input_is_sealed_bounded_and_independent_of_ambient_temp",
                    "--nocapture",
                ])
                .env(FIXTURE, "1")
                .env("TMPDIR", bad_temp)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }
        return;
    }

    // In this separate process the legacy staging backend actually fails.
    let executable = Path::new("/usr/bin/sh");
    let args = [
        "-c".into(),
        r#"case "$(/usr/bin/readlink /proc/$$/fd/0)" in /memfd:dev-tools-public-stdin*) ;; *) exit 29;; esac; if (: > /proc/self/fd/0) 2>/dev/null; then exit 30; fi; exec /usr/bin/cat"#.into(),
    ];
    let env = BTreeMap::new();
    let request = BoundedCommand {
        executable,
        arguments: &args,
        environment: &env,
        cwd: None,
        timeout: Duration::from_secs(5),
        output_limit: 32,
    };
    let data = b"exact\0public input\n";
    let cancelled = AtomicBool::new(false);
    let legacy = run_bounded_command_with_public_input(&request, data).unwrap_err();
    assert_eq!(legacy.kind(), BoundedCommandErrorKind::InvalidPublicInput);
    let output = run_bounded_command_with_anonymous_public_input_and_cancellation(
        &request, data, &cancelled,
    )
    .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, data);
    assert!(output.stderr.is_empty());

    cancelled.store(true, Ordering::Release);
    let error = run_bounded_command_with_anonymous_public_input_and_cancellation(
        &request, data, &cancelled,
    )
    .unwrap_err();
    assert_eq!(error.kind(), BoundedCommandErrorKind::Cancelled);
    let error = run_bounded_command_with_anonymous_public_input_and_cancellation(
        &request,
        &vec![0; (16 << 20) + 1],
        &cancelled,
    )
    .unwrap_err();
    assert_eq!(error.kind(), BoundedCommandErrorKind::InvalidPublicInput);
    cancelled.store(false, Ordering::Release);
    let limited = BoundedCommand {
        output_limit: 4,
        ..request
    };
    let error = run_bounded_command_with_anonymous_public_input_and_cancellation(
        &limited, data, &cancelled,
    )
    .unwrap_err();
    assert_eq!(
        error.kind(),
        BoundedCommandErrorKind::OutputLimit(BoundedCommandStream::Stdout)
    );
    assert!(
        !fs::read_dir("/proc/self/fd").unwrap().flatten().any(|fd| {
            fs::read_link(fd.path()).is_ok_and(|target| {
                target
                    .as_os_str()
                    .as_encoded_bytes()
                    .starts_with(b"/memfd:dev-tools-public-stdin")
            })
        }),
        "staged public input descriptor survived completion"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn held_executable_read_handles_follow_the_held_inode_not_the_replaced_path() {
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("program");
    fs::write(&source, b"original executable bytes").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o700)).unwrap();
    let original = fs::metadata(&source).unwrap();
    let held = HeldExecutable::open(&source).unwrap();
    fs::remove_file(&source).unwrap();
    fs::write(&source, b"replacement bytes").unwrap();

    let mut first = held.open_read_handle().unwrap();
    assert!(rustix::io::fcntl_getfd(&first)
        .unwrap()
        .contains(rustix::io::FdFlags::CLOEXEC));
    let metadata = first.metadata().unwrap();
    assert_eq!(
        (metadata.dev(), metadata.ino()),
        (original.dev(), original.ino())
    );
    let mut bytes = Vec::new();
    first.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"original executable bytes");
    assert!(first.write_all(b"cannot write").is_err());

    let mut second = held.open_read_handle().unwrap();
    drop(held);
    bytes.clear();
    second.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"original executable bytes");
    assert_eq!(fs::read(source).unwrap(), b"replacement bytes");
}

#[cfg(target_os = "linux")]
#[test]
fn held_script_execution_exposes_a_descriptor_path_to_the_interpreter() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("script");
    fs::write(&source, b"#!/bin/sh\nprintf '%s' \"$0\"\n").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o700)).unwrap();
    let direct = std::process::Command::new(&source).output().unwrap();
    assert!(direct.status.success());
    use std::os::unix::ffi::OsStrExt;
    assert_eq!(direct.stdout, source.as_os_str().as_bytes());

    let held = HeldExecutable::open(&source).unwrap();
    let mut command = held.command(source.as_os_str()).unwrap();
    command.env_clear();
    let output = run_prepared_bounded_command(&mut command, Duration::from_secs(3), 4096).unwrap();
    assert!(output.status.success());
    assert!(output.stdout.starts_with(b"/proc/self/fd/"));
    assert_ne!(output.stdout, direct.stdout);
}

#[cfg(target_os = "linux")]
#[test]
fn prepared_command_preserves_held_executable_identity_and_configuration() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("held-script");
    fs::write(
        &source,
        b"#!/bin/sh\nread line\nprintf '%s\\n%s\\n%s\\n' \"$1\" \"$ONLY_VAR\" \"$line\"\npwd\n",
    )
    .unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
    let held = HeldExecutable::open(&source).expect("hold executable identity");

    fs::remove_file(&source).unwrap();
    fs::write(&source, b"#!/bin/sh\nprintf replacement\n").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();

    let mut command = held
        .command(source.as_os_str())
        .expect("prepare held executable command");
    command
        .arg("argument")
        .env_clear()
        .env("ONLY_VAR", "present")
        .current_dir(root.path());

    let output = run_prepared_bounded_command_with_public_input(
        &mut command,
        b"public-input\n",
        Duration::from_secs(1),
        4096,
    )
    .expect("run the caller-prepared held executable");
    assert!(output.status.success());
    assert_eq!(
        output.stdout,
        format!(
            "argument\npresent\npublic-input\n{}\n",
            root.path().display()
        )
        .into_bytes()
    );
    assert!(output.stderr.is_empty());
    assert!(
        held.is_cloexec(),
        "child execution changed the parent descriptor"
    );
}

#[cfg(unix)]
#[test]
fn prepared_command_preserves_a_child_setup_failure_as_a_typed_start_error() {
    use std::os::unix::process::CommandExt;

    let mut command = std::process::Command::new("/bin/true");
    // SAFETY: this test callback performs no mutation and returns one fixed OS
    // error immediately, exercising the caller-owned child setup boundary.
    unsafe {
        command.pre_exec(|| Err(std::io::Error::from_raw_os_error(1)));
    }

    let error = run_prepared_bounded_command(&mut command, Duration::from_secs(1), 32)
        .expect_err("the prepared child setup must prevent spawn");
    assert_eq!(error.kind(), BoundedCommandErrorKind::Start);
    assert_eq!(
        error.io_error().and_then(std::io::Error::raw_os_error),
        Some(1)
    );
    assert!(error.cleanup_failures().is_empty());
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
#[test]
fn prepared_command_rejects_invalid_limits_and_precancellation_before_spawn() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("spawned");
    let script = root.path().join("command");
    fs::write(&script, format!("#!/bin/sh\n: > '{}'\n", marker.display())).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let mut invalid_limits = std::process::Command::new(&script);
    let error = run_prepared_bounded_command(&mut invalid_limits, Duration::ZERO, 1).unwrap_err();
    assert_eq!(error.kind(), BoundedCommandErrorKind::InvalidResourceLimits);
    assert!(!marker.exists());

    let cancelled = AtomicBool::new(true);
    let mut cancelled_command = std::process::Command::new(&script);
    let error = run_prepared_bounded_command_with_cancellation(
        &mut cancelled_command,
        Duration::from_secs(1),
        1,
        &cancelled,
    )
    .unwrap_err();
    assert_eq!(error.kind(), BoundedCommandErrorKind::Cancelled);
    assert!(!marker.exists());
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
#[test]
fn cancellation_terminalizes_the_owned_process_group_before_returning() {
    assert_cancellation_terminalizes_process_group(0);
}

#[cfg(target_os = "linux")]
#[test]
fn public_input_cancellation_terminalizes_a_nonreading_child_and_its_descendants() {
    assert_cancellation_terminalizes_process_group(1);
    assert_cancellation_terminalizes_process_group(2);
}

#[cfg(target_os = "linux")]
#[test]
fn public_file_stdout_cancellation_terminalizes_the_owned_descendants() {
    assert_cancellation_terminalizes_process_group(3);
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
fn assert_cancellation_terminalizes_process_group(input_mode: u8) {
    let root = tempfile::tempdir().unwrap();
    let ready = root.path().join("ready");
    let release = root.path().join("release");
    let survived = root.path().join("survived");
    let descendant_pid = root.path().join("descendant-pid");
    let script = format!(
        "( trap '' HUP TERM; touch '{}'; while [ ! -e '{}' ]; do /bin/sleep 0.01; done; touch '{}' ) & \
         descendant=$!; printf '%s' \"$descendant\" > '{}'; \
         while [ ! -e '{}' ]; do /bin/sleep 0.01; done; wait",
        ready.display(),
        release.display(),
        survived.display(),
        descendant_pid.display(),
        ready.display(),
    );
    let cancelled = Arc::new(AtomicBool::new(false));
    let runner_cancelled = Arc::clone(&cancelled);
    let (sender, receiver) = mpsc::sync_channel(1);
    let runner = thread::spawn(move || {
        let arguments = [OsString::from("-c"), OsString::from(script)];
        let request = BoundedCommand {
            executable: Path::new("/bin/sh"),
            arguments: &arguments,
            environment: &BTreeMap::new(),
            cwd: None,
            timeout: Duration::from_secs(30),
            output_limit: 32,
        };
        let input = vec![42; 1 << 20];
        let result = match input_mode {
            0 => run_bounded_command_with_cancellation(&request, &runner_cancelled),
            1 => dev_tools_command::run_bounded_command_with_public_input_and_cancellation(
                &request, &input, &runner_cancelled,
            ),
            2 => {
                let mut command = std::process::Command::new(request.executable);
                command.args(request.arguments).env_clear();
                dev_tools_command::run_prepared_bounded_command_with_public_input_and_cancellation(
                    &mut command, &input, request.timeout, request.output_limit, &runner_cancelled,
                )
            }
            #[cfg(target_os = "linux")]
            3 => {
                let mut command = std::process::Command::new(request.executable);
                command.args(request.arguments).env_clear();
                dev_tools_command::run_prepared_bounded_command_with_public_file_stdout_and_cancellation(
                    command, request.timeout, request.output_limit, &runner_cancelled,
                )
            }
            _ => unreachable!("unknown test input mode"),
        }
        .map(|_| ())
        .map_err(|error| error.kind());
        let _ = sender.send(result);
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !ready.exists() && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        ready.exists(),
        "child did not complete its readiness handshake"
    );
    cancelled.store(true, Ordering::Release);
    let result = receiver
        .recv_timeout(Duration::from_secs(3))
        .expect("cancelled runner did not return within its cleanup bound");
    runner.join().unwrap();

    fs::write(&release, b"release").unwrap();
    for _ in 0..50 {
        if survived.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let escaped = survived.exists();
    if escaped {
        let raw_pid = fs::read_to_string(descendant_pid)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        if let Some(pid) = rustix::process::Pid::from_raw(raw_pid) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
    assert_eq!(result.unwrap_err(), BoundedCommandErrorKind::Cancelled);
    assert!(
        !escaped,
        "a descendant continued running after cancellation"
    );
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
#[test]
fn output_limit_is_enforced_while_child_and_descendant_are_still_running() {
    let root = tempfile::tempdir().unwrap();
    let ready = root.path().join("ready");
    let release = root.path().join("release");
    let survived = root.path().join("survived");
    let descendant_pid = root.path().join("descendant-pid");
    let script = format!(
        "( touch '{}'; while [ ! -e '{}' ]; do /bin/sleep 0.01; done; touch '{}' ) & \
         descendant=$!; printf '%s' \"$descendant\" > '{}'; \
         while [ ! -e '{}' ]; do /bin/sleep 0.01; done; printf xx; wait",
        ready.display(),
        release.display(),
        survived.display(),
        descendant_pid.display(),
        ready.display(),
    );
    let arguments = [OsString::from("-c"), OsString::from(script)];
    let error = run_bounded_command(&BoundedCommand {
        executable: Path::new("/bin/sh"),
        arguments: &arguments,
        environment: &BTreeMap::new(),
        cwd: None,
        timeout: Duration::from_millis(400),
        output_limit: 1,
    })
    .unwrap_err();

    let error_kind = error.kind();

    // Releasing the descendant after the runner returns distinguishes a
    // terminalized process group from the old direct-child-only cleanup.
    fs::write(&release, b"release").unwrap();
    for _ in 0..50 {
        if survived.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let escaped = survived.exists();
    if escaped {
        let raw_pid = fs::read_to_string(descendant_pid)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        if let Some(pid) = rustix::process::Pid::from_raw(raw_pid) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
    assert_eq!(
        error_kind,
        BoundedCommandErrorKind::OutputLimit(BoundedCommandStream::Stdout)
    );
    assert!(!escaped, "a descendant continued running after return");
}

#[test]
fn validation_failures_are_typed() {
    let error = run_bounded_command(&BoundedCommand {
        executable: Path::new("relative/tool"),
        arguments: &[],
        environment: &BTreeMap::new(),
        cwd: None,
        timeout: Duration::from_secs(1),
        output_limit: 1,
    })
    .unwrap_err();
    assert_eq!(error.kind(), BoundedCommandErrorKind::InvalidExecutable);
}

#[cfg(unix)]
#[test]
fn spawn_failures_preserve_the_typed_io_source() {
    let root = tempfile::tempdir().unwrap();
    let invalid = root.path().join("invalid-executable");
    fs::write(&invalid, b"not an executable image").unwrap();
    fs::set_permissions(&invalid, fs::Permissions::from_mode(0o755)).unwrap();

    let error = run_bounded_command(&BoundedCommand {
        executable: &invalid,
        arguments: &[],
        environment: &BTreeMap::new(),
        cwd: None,
        timeout: Duration::from_secs(1),
        output_limit: 1,
    })
    .unwrap_err();
    assert_eq!(error.kind(), BoundedCommandErrorKind::Start);
    assert!(error
        .io_error()
        .and_then(std::io::Error::raw_os_error)
        .is_some());
    assert!(error.cleanup_failures().is_empty());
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
#[test]
fn successful_leader_exit_still_terminalizes_its_process_group() {
    assert_successful_leader_cleanup(false);
}

#[cfg(target_os = "linux")]
#[test]
fn public_file_stdout_leader_exit_terminalizes_descendants_holding_the_file() {
    assert_successful_leader_cleanup(true);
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
fn assert_successful_leader_cleanup(public_file: bool) {
    let root = tempfile::tempdir().unwrap();
    let ready = root.path().join("ready");
    let release = root.path().join("release");
    let survived = root.path().join("survived");
    let descendant_pid = root.path().join("descendant-pid");
    let output_redirect = if public_file {
        "2>/dev/null"
    } else {
        ">/dev/null 2>&1"
    };
    let script = format!(
        "( trap '' HUP TERM; touch '{}'; while [ ! -e '{}' ]; do /bin/sleep 0.01; done; touch '{}' ) \
         </dev/null {output_redirect} & descendant=$!; printf '%s' \"$descendant\" > '{}'; \
         while [ ! -e '{}' ]; do /bin/sleep 0.01; done; exit 0",
        ready.display(),
        release.display(),
        survived.display(),
        descendant_pid.display(),
        ready.display(),
    );
    let arguments = [OsString::from("-c"), OsString::from(script)];
    let request = BoundedCommand {
        executable: Path::new("/bin/sh"),
        arguments: &arguments,
        environment: &BTreeMap::new(),
        cwd: None,
        timeout: Duration::from_secs(1),
        output_limit: 32,
    };
    let result = if public_file {
        #[cfg(target_os = "linux")]
        {
            let mut command = std::process::Command::new(request.executable);
            command.args(request.arguments).env_clear();
            dev_tools_command::run_prepared_bounded_command_with_public_file_stdout(
                command,
                request.timeout,
                request.output_limit,
            )
        }
        #[cfg(not(target_os = "linux"))]
        unreachable!("public file capture is Linux only")
    } else {
        run_bounded_command(&request)
    };

    fs::write(&release, b"release").unwrap();
    for _ in 0..50 {
        if survived.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let escaped = survived.exists();
    if escaped {
        let raw_pid = fs::read_to_string(descendant_pid)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        if let Some(pid) = rustix::process::Pid::from_raw(raw_pid) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
    assert!(result.unwrap().status.success());
    assert!(!escaped, "a descendant continued running after return");
}

#[cfg(target_os = "linux")]
#[test]
fn timeout_return_is_bounded_when_detached_descendant_holds_output_pipes() {
    let root = tempfile::tempdir().unwrap();
    let ready = root.path().join("ready");
    let escaped_pid = root.path().join("escaped-pid");
    let script = format!(
        "/usr/bin/setsid /bin/sh -c 'printf %s \"$$\" > \"$1\"; touch \"$2\"; \
         trap \"\" HUP TERM; while :; do /bin/sleep 1; done' sh '{}' '{}' & \
         while [ ! -e '{}' ]; do /bin/sleep 0.01; done; /bin/sleep 30",
        escaped_pid.display(),
        ready.display(),
        ready.display(),
    );
    let (sender, receiver) = mpsc::sync_channel(1);
    let runner = thread::spawn(move || {
        let arguments = [OsString::from("-c"), OsString::from(script)];
        let result = run_bounded_command(&BoundedCommand {
            executable: Path::new("/bin/sh"),
            arguments: &arguments,
            environment: &BTreeMap::new(),
            cwd: None,
            timeout: Duration::from_millis(200),
            output_limit: 32,
        })
        .map(|_| ())
        .map_err(|error| error.kind());
        let _ = sender.send(result);
    });

    let handshake_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !ready.exists() && std::time::Instant::now() < handshake_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    let ready_seen = ready.exists();
    let first_result = receiver.recv_timeout(Duration::from_secs(2));
    let returned_within_bound = first_result.is_ok();

    let raw_pid = fs::read_to_string(&escaped_pid)
        .ok()
        .and_then(|value| value.trim().parse().ok());
    if let Some(pid) = raw_pid.and_then(rustix::process::Pid::from_raw) {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
    }

    let result = match first_result {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("runner remained blocked after escaped descendant cleanup"),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            panic!("runner result channel disconnected")
        }
    };
    runner.join().unwrap();

    assert!(
        ready_seen,
        "escaped descendant did not complete its handshake"
    );
    assert!(
        returned_within_bound,
        "runner exceeded its bounded return after the public timeout"
    );
    assert_eq!(result.unwrap_err(), BoundedCommandErrorKind::TimedOut);
}

#[cfg(unix)]
#[test]
fn executable_search_preserves_path_order_and_requires_execute_permission() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    fs::write(first.path().join("tool"), b"not executable").unwrap();
    executable(&second.path().join("tool"));
    let path = vec![first.path().to_path_buf(), second.path().to_path_buf()];

    assert_eq!(
        executable_candidates(&path, "tool"),
        vec![second.path().join("tool")]
    );
    assert_eq!(
        first_executable(&path, "tool"),
        Some(second.path().join("tool"))
    );
}

#[test]
fn same_location_accepts_equivalent_parent_paths_but_not_other_names() {
    let root = tempfile::tempdir().unwrap();
    let nested = root.path().join("nested");
    fs::create_dir(&nested).unwrap();
    assert!(same_path_location(
        &nested.join("../nested/tool"),
        &nested.join("tool")
    ));
    assert!(!same_path_location(
        &nested.join("tool"),
        &nested.join("other")
    ));
}

#[test]
fn path_prepend_is_platform_encoded_and_rejects_non_absolute_directory() {
    let root = tempfile::tempdir().unwrap();
    let (session, first, second) = (
        root.path().join("session-bin"),
        root.path().join("usr").join("bin"),
        root.path().join("bin"),
    );
    let inherited = std::env::join_paths([&first, &second]).unwrap();
    let value = prepend_path(&session, Some(OsStr::new(&inherited))).unwrap();
    assert_eq!(
        std::env::split_paths(&value).collect::<Vec<PathBuf>>(),
        vec![session, first, second]
    );
    assert!(prepend_path(Path::new("relative/bin"), None).is_err());
}
