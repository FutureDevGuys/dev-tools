use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};

use dev_tools_installation::lock_is_contended;

use crate::root::RootHandle;
use crate::util::{now_unix, write_json_atomic};

#[cfg(target_os = "linux")]
mod blocker;

#[cfg(target_os = "linux")]
use blocker::holder_hint;

#[cfg(not(target_os = "linux"))]
fn holder_hint(_: &File) -> String {
    String::new()
}

/// How long a command waits for a collection to let go of one entry. A claim
/// lasts for a rename, or while an sccache server stops, at most 30 seconds.
const ENTRY_WAIT: Duration = Duration::from_secs(60);

/// How long a command waits for a root-wide step inside a collection.
const ROOT_WAIT: Duration = Duration::from_secs(2);

pub struct RootLease {
    file: File,
    control: PathBuf,
    record: Option<(PathBuf, LeaseRecord)>,
    // Shared kernel locks on the entries this command uses, by lock slot.
    entries: BTreeMap<String, HeldLock>,
}

/// Exclusive kernel locks on the entries one collection action removes.
pub(crate) struct EntryClaim {
    _entries: Vec<HeldLock>,
}

/// Admits one applied collection at a time. Commands never take it.
pub(crate) struct CollectorLock {
    _file: HeldLock,
}

/// Coalesces optional post-command work. Grants no collection or entry rights.
pub(crate) struct PostCommandLock {
    _file: HeldLock,
}

/// Unlocks when dropped. Closing the file is not enough: a child process being
/// started can briefly share it, and the lock would outlive this holder.
struct HeldLock(File);

impl Drop for HeldLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

pub struct ActiveLease {
    // Keep root-wide operations excluded while this workload may launch nested
    // setup, and keep its entries out of collection.
    _root_lease: RootLease,
    record: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeaseMode {
    Observe,
    Maintain,
}

#[derive(Deserialize, Serialize)]
struct LeaseRecord {
    schema_version: u32,
    pid: u32,
    started_unix: u64,
    operation: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    resource_ids: Vec<String>,
    /// The writer also holds entry locks, so they decide whether it is live.
    #[serde(default)]
    entry_locks: bool,
}

impl RootLease {
    pub fn shared(root: &RootHandle, operation: &str) -> Result<Self> {
        let started = Instant::now();
        loop {
            if let Some(lease) = Self::try_shared_since(root, operation, Some(started))? {
                return Ok(lease);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn try_shared(root: &RootHandle, operation: &str) -> Result<Option<Self>> {
        Self::try_shared_since(root, operation, None)
    }

    fn try_shared_since(
        root: &RootHandle,
        operation: &str,
        started: Option<Instant>,
    ) -> Result<Option<Self>> {
        let file = lock_file(root)?;
        match FileExt::try_lock_shared(&file) {
            Ok(()) => {}
            Err(error) if lock_is_contended(&error) => {
                if started.is_some_and(|start| start.elapsed() >= ROOT_WAIT) {
                    bail!(
                        "cache root is busy with exclusive maintenance; routed setup did not start; lock: control/root.lock{}",
                        holder_hint(&file)
                    );
                }
                return Ok(None);
            }
            Err(error) => return Err(error).context("acquire shared cache-root setup lease"),
        }
        let id = format!("{}-{}", std::process::id(), uuid::Uuid::new_v4().simple());
        let record = root.control().join("leases").join(format!("{id}.json"));
        // The held root lock excludes root-wide operations throughout setup and
        // activity. Entry locks exclude collection of the entries in use.
        // Publish only the scoped activity record when setup is complete.
        Ok(Some(Self {
            file,
            control: root.control(),
            entries: BTreeMap::new(),
            record: Some((
                record,
                LeaseRecord {
                    schema_version: 1,
                    pid: std::process::id(),
                    started_unix: now_unix(),
                    operation: operation.to_owned(),
                    resource_ids: Vec::new(),
                    entry_locks: true,
                },
            )),
        }))
    }

    /// Hold entries against collection until this lease is dropped. Call it
    /// before creating or using them. A collection removing one of them is
    /// waited for; it holds each entry only while it removes that entry.
    pub(crate) fn hold<'a>(&mut self, ids: impl IntoIterator<Item = &'a String>) -> Result<()> {
        for slot in entry_slots(ids) {
            if self.entries.contains_key(&slot) {
                continue;
            }
            let file = open_entry_lock(&self.control, &slot)?;
            let started = Instant::now();
            let mut announced = false;
            loop {
                match FileExt::try_lock_shared(&file) {
                    Ok(()) => break,
                    Err(error) if lock_is_contended(&error) => {}
                    Err(error) => return Err(error).context("lock a cache entry for use"),
                }
                if started.elapsed() >= ENTRY_WAIT {
                    bail!("timed out waiting for a cache entry; lock: control/entry-locks/{slot}.lock");
                }
                if !announced && started.elapsed() >= Duration::from_secs(2) {
                    eprintln!(
                        "dev-cache: waiting for a cache entry; lock: control/entry-locks/{slot}.lock{}",
                        holder_hint(&file)
                    );
                    announced = true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            share_with_children(&file)?;
            self.entries.insert(slot, HeldLock(file));
        }
        Ok(())
    }

    pub fn into_active(mut self, resource_ids: &[String]) -> Result<ActiveLease> {
        if resource_ids.is_empty() {
            bail!("an active routed lease requires at least one resource");
        }
        self.hold(resource_ids)?;
        let (record_path, mut record) = self
            .record
            .take()
            .context("shared root lease has no activity record")?;
        record.resource_ids = resource_ids.to_vec();
        record.resource_ids.sort();
        record.resource_ids.dedup();
        write_json_atomic(&record_path, &record)?;
        Ok(ActiveLease {
            _root_lease: self,
            record: Some(record_path),
        })
    }

    pub fn exclusive(root: &RootHandle) -> Result<Self> {
        Self::try_exclusive(root)?.context("cache root is busy with another coordinated operation")
    }

    pub fn try_exclusive(root: &RootHandle) -> Result<Option<Self>> {
        Self::try_exclusive_for_maintenance(root)
    }

    pub(crate) fn shared_read_only(root: &RootHandle) -> Result<Self> {
        Self::try_shared_read_only(root)?.context("cache root is busy with exclusive maintenance")
    }

    pub(crate) fn try_shared_read_only(root: &RootHandle) -> Result<Option<Self>> {
        let file = open_lock_file(root, LeaseMode::Observe)
            .context("open existing cache-root coordination; if absent, explicitly run config init-root for this root before previewing collection")?;
        match FileExt::try_lock_shared(&file) {
            Ok(()) => Ok(Some(Self {
                file,
                control: root.control(),
                record: None,
                entries: BTreeMap::new(),
            })),
            Err(error) if lock_is_contended(&error) => Ok(None),
            Err(error) => Err(error).context("acquire shared cache-root observation lease"),
        }
    }

    fn try_exclusive_for_maintenance(root: &RootHandle) -> Result<Option<Self>> {
        let file = lock_file(root)?;
        match file.try_lock_exclusive() {
            Ok(()) => {}
            Err(error) if lock_is_contended(&error) => return Ok(None),
            Err(error) => return Err(error).context("acquire exclusive cache-root lease"),
        }
        clean_stale_lease_records(root)?;
        Ok(Some(Self {
            file,
            control: root.control(),
            record: None,
            entries: BTreeMap::new(),
        }))
    }
}

impl Drop for RootLease {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

impl Drop for ActiveLease {
    fn drop(&mut self) {
        if let Some(path) = self.record.take() {
            let _ = fs::remove_file(path);
        }
    }
}

pub fn active_resource_ids(root: &RootHandle) -> Result<BTreeSet<String>> {
    active_resource_ids_with_mode(root, LeaseMode::Maintain)
}

pub(crate) fn observe_active_resource_ids(root: &RootHandle) -> Result<BTreeSet<String>> {
    active_resource_ids_with_mode(root, LeaseMode::Observe)
}

fn active_resource_ids_with_mode(root: &RootHandle, mode: LeaseMode) -> Result<BTreeSet<String>> {
    let mut active = BTreeSet::new();
    for (path, record) in lease_records(root)? {
        let live = process_alive(record.pid)
            // A reused process ID must not protect an entry forever. The kernel
            // releases entry locks with their owner, so free locks prove it ended.
            && !(mode == LeaseMode::Maintain
                && record.entry_locks
                && EntryClaim::try_new(root, &record.resource_ids)?.is_some());
        if !live {
            if mode == LeaseMode::Maintain {
                remove_if_present(&path)?;
            }
            continue;
        }
        active.extend(record.resource_ids);
    }
    Ok(active)
}

/// Published activity records. Commands start and finish while this reads, so
/// a record that disappears has ended. A leftover from a write that a full disk
/// or a crash cut short carries another extension and is never activity.
fn lease_records(root: &RootHandle) -> Result<Vec<(PathBuf, LeaseRecord)>> {
    let mut records = Vec::new();
    for entry in fs::read_dir(root.control().join("leases"))? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let bytes = match entry.file_type().and_then(|kind| {
            if kind.is_file() {
                fs::read(&path).map(Some)
            } else {
                Ok(None)
            }
        }) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("read lease {}", path.display()))
            }
        };
        // A record nobody can read names no entry to protect. Its command still
        // holds its entry locks, and stopping here would stop every collection.
        if let Ok(record) = serde_json::from_slice::<LeaseRecord>(&bytes) {
            if record.schema_version == 1 && record.pid != 0 {
                records.push((path, record));
            }
        }
    }
    Ok(records)
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(error).with_context(|| format!("remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

impl EntryClaim {
    /// Claim entries for removal, or `None` while any command uses one of them.
    pub(crate) fn try_new<'a>(
        root: &RootHandle,
        ids: impl IntoIterator<Item = &'a String>,
    ) -> Result<Option<Self>> {
        let mut entries = Vec::new();
        for slot in entry_slots(ids) {
            let file = open_entry_lock(&root.control(), &slot)?;
            match file.try_lock_exclusive() {
                Ok(()) => entries.push(HeldLock(file)),
                Err(error) if lock_is_contended(&error) => return Ok(None),
                Err(error) => return Err(error).context("claim a cache entry for collection"),
            }
        }
        Ok(Some(Self { _entries: entries }))
    }
}

impl CollectorLock {
    pub(crate) fn try_new(root: &RootHandle) -> Result<Option<Self>> {
        Ok(
            try_coordination_lock(&root.control().join("gc.lock"))?
                .map(|file| Self { _file: file }),
        )
    }
}

impl PostCommandLock {
    pub(crate) fn try_new(root: &RootHandle) -> Result<Option<Self>> {
        Ok(
            try_coordination_lock(&root.control().join("post-command.lock"))?
                .map(|file| Self { _file: file }),
        )
    }
}

fn try_coordination_lock(path: &Path) -> Result<Option<HeldLock>> {
    let file = open_coordination(path, true)?;
    match file.try_lock_exclusive() {
        Ok(()) => Ok(Some(HeldLock(file))),
        Err(error) if lock_is_contended(&error) => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("acquire coordination at {}", path.display()))
        }
    }
}

/// Let the native tool inherit an entry lock. If only this process is killed,
/// the tool still holds its entries; an orderly end unlocks them explicitly,
/// so a server the tool left behind does not keep them.
#[cfg(unix)]
fn share_with_children(file: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor is owned by `file`, which outlives the call.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) } == -1 {
        return Err(std::io::Error::last_os_error()).context("share a cache entry lock");
    }
    Ok(())
}

#[cfg(not(unix))]
fn share_with_children(_file: &File) -> Result<()> {
    Ok(())
}

/// Entries share a fixed set of 4096 lock files, so lock files never accumulate
/// and never need deleting. Two entries sharing a slot only postpones one.
fn entry_slots<'a>(ids: impl IntoIterator<Item = &'a String>) -> BTreeSet<String> {
    ids.into_iter()
        .map(|id| blake3::hash(id.as_bytes()).to_hex()[..3].to_owned())
        .collect()
}

fn open_entry_lock(control: &Path, slot: &str) -> Result<File> {
    let directory = control.join("entry-locks");
    fs::create_dir_all(&directory)
        .with_context(|| format!("create cache entry locks {}", directory.display()))?;
    open_coordination(&directory.join(format!("{slot}.lock")), true)
}

pub(crate) fn prepare_root_lock(root: &RootHandle) -> Result<()> {
    let _file = lock_file(root)?;
    Ok(())
}

fn lock_file(root: &RootHandle) -> Result<File> {
    open_lock_file(root, LeaseMode::Maintain)
}

fn open_lock_file(root: &RootHandle, mode: LeaseMode) -> Result<File> {
    open_coordination(
        &root.control().join("root.lock"),
        mode == LeaseMode::Maintain,
    )
}

fn open_coordination(path: &Path, writable: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options
        .create(writable)
        .truncate(false)
        .read(true)
        .write(writable);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let metadata = file
        .metadata()
        .context("inspect cache-root coordination handle")?;
    if !metadata.is_file() {
        bail!("cache-root coordination is not a regular file");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!("cache-root coordination is a reparse point");
        }
    }
    Ok(file)
}

fn clean_stale_lease_records(root: &RootHandle) -> Result<()> {
    for (path, record) in lease_records(root)? {
        if !process_alive(record.pid) {
            remove_if_present(&path)?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn process_alive(pid: u32) -> bool {
    PathBuf::from("/proc").join(pid.to_string()).exists()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn process_alive(_pid: u32) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_and_routed_setup_share_coordination_without_unscoped_records() {
        let temp = tempfile::tempdir().unwrap();
        let root = RootHandle::initialize(&temp.path().join("root")).unwrap();
        let observation = RootLease::shared_read_only(&root).unwrap();
        let setup = RootLease::shared(&root, "preview-concurrent-setup").unwrap();
        assert!(RootLease::try_shared_read_only(&root).unwrap().is_some());
        assert!(RootLease::try_exclusive(&root).unwrap().is_none());
        assert_eq!(
            fs::read_dir(root.control().join("leases")).unwrap().count(),
            0
        );
        drop(setup);
        assert!(RootLease::try_exclusive(&root).unwrap().is_none());
        drop(observation);
        assert!(RootLease::try_exclusive(&root).unwrap().is_some());
    }

    #[test]
    fn routed_setup_returns_busy_while_exclusive_maintenance_is_still_held() {
        let temp = tempfile::tempdir().unwrap();
        let root = RootHandle::initialize(&temp.path().join("root")).unwrap();
        let maintenance = RootLease::exclusive(&root).unwrap();
        assert!(RootLease::try_shared_read_only(&root).unwrap().is_none());
        let (send, receive) = std::sync::mpsc::channel();
        let worker_root = root.clone();
        let worker = std::thread::spawn(move || {
            let result = RootLease::shared(&worker_root, "contended-setup")
                .err()
                .map(|error| error.to_string());
            send.send(result).unwrap();
        });
        // A blocking regression is released and joined before this test fails.
        // The successful result must arrive before the exclusive lease is dropped.
        let result = receive.recv_timeout(std::time::Duration::from_secs(5));
        drop(maintenance);
        worker.join().unwrap();
        let message = result
            .expect("setup must not wait for maintenance to finish")
            .expect("contended setup must fail, never run without protection");
        assert!(message.contains("busy with exclusive maintenance"));
        assert_eq!(
            fs::read_dir(root.control().join("leases")).unwrap().count(),
            0
        );
        assert!(RootLease::shared(&root, "after-maintenance").is_ok());
    }
}
