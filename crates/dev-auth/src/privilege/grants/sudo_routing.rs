//! The unprivileged look at whether managed sudo routing selects a caller.
//! The sudo plugin and the `sudo-rs` router compile this one implementation.
//! A positive look grants nothing: the coordinator makes every decision.

use std::fs::File;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Whether a root-owned routing marker under `runtime` selects `uid`, or the
/// workload that this process runs in (ADR 0136).
pub(crate) fn managed_routing(runtime: &Path, uid: u32) -> io::Result<bool> {
    match protected(runtime, true) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    }
    let mut names = vec![format!("user-{uid}")];
    if let Some(path) = unified_cgroup(Path::new("/proc/self/cgroup"))? {
        if let Some(id) = path
            .strip_prefix("/system.slice/dev-auth-workload-")
            .and_then(|tail| tail.strip_suffix(".service"))
        {
            if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(denied());
            }
            let directory = protected(
                &Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/')),
                true,
            )?;
            let metadata = directory.metadata()?;
            let identity = (u128::from(metadata.dev()) << 64) | u128::from(metadata.ino());
            names.insert(0, format!("workload-{uid}-{identity:032x}"));
        }
    }
    for name in names {
        match protected(&runtime.join(name), false) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// Whether `cgroup` lies strictly beneath `ancestor`. Every process beneath
/// the coordinator's own cgroup belongs to one of its managed jobs.
pub(crate) fn beneath(cgroup: &str, ancestor: &str) -> bool {
    cgroup
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// The cgroup v2 path in a `/proc/PID/cgroup` record, if it has one.
pub(crate) fn unified_cgroup(record: &Path) -> io::Result<Option<String>> {
    let membership = std::fs::read_to_string(record)?;
    if membership.len() > 8192 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_owned))
}

/// Open `path` without following it, after checking that it and each
/// ancestor are root-owned and writable only by root.
pub(crate) fn protected(path: &Path, directory: bool) -> io::Result<File> {
    if !path.is_absolute()
        || path.components().any(|component| {
            !matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return Err(denied());
    }
    for ancestor in path.parent().ok_or_else(denied)?.ancestors() {
        let metadata = std::fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(denied());
        }
    }
    let file = File::options()
        .read(true)
        .custom_flags(nix::libc::O_PATH | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    use std::os::unix::fs::FileTypeExt;
    if metadata.uid() != 0
        || (!metadata.file_type().is_socket() && metadata.mode() & 0o022 != 0)
        || metadata.file_type().is_symlink()
        || (directory && !metadata.is_dir())
    {
        return Err(denied());
    }
    Ok(file)
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_cgroup_beneath_the_coordinators_runs_its_jobs() {
        let unit = "/system.slice/example.service";
        assert!(beneath(
            &format!("{unit}/grant-{0:032x}/exec-{0:032x}", 1),
            unit
        ));
        assert!(
            !beneath(unit, unit),
            "the coordinator's own cgroup runs no job"
        );
        assert!(!beneath("/system.slice/example.service-sibling/job", unit));
        assert!(!beneath(
            "/user.slice/user-1000.slice/session-1.scope",
            unit
        ));
    }

    #[test]
    fn an_absent_runtime_selects_nothing_and_an_unprotected_one_is_an_error() {
        assert!(!managed_routing(Path::new("/nonexistent-dev-auth-grants/run"), 1000).unwrap());
        // A runtime that the caller owns cannot carry root's routing markers.
        let owned = tempfile::tempdir().unwrap();
        std::fs::write(owned.path().join("user-1000"), b"").unwrap();
        if !nix::unistd::Uid::effective().is_root() {
            assert_eq!(
                managed_routing(owned.path(), 1000).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }
}
