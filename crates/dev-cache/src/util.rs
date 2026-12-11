use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::Serialize;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path.parent().context("JSON target has no parent")?;
    fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    static WRITES: AtomicU64 = AtomicU64::new(0);
    let write = WRITES.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp-{}-{write}", std::process::id()));
    let written = (|| -> Result<()> {
        let mut file =
            fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        serde_json::to_writer_pretty(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))
    })();
    if written.is_err() {
        // A full disk cuts this write short; do not leave the remains behind.
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// Remove what interrupted [`write_json_atomic`] calls left in a directory. A
/// live write lasts milliseconds, so anything an hour old is abandoned.
pub(crate) fn sweep_interrupted_writes(directory: &Path) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let interrupted = path
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value.starts_with("tmp-"))
            && fs::symlink_metadata(&path).is_ok_and(|metadata| {
                metadata.is_file()
                    && metadata
                        .modified()
                        .is_ok_and(|time| time.elapsed().is_ok_and(|age| age.as_secs() >= 3_600))
            });
        if interrupted {
            let _ = fs::remove_file(path);
        }
    }
    Ok(())
}

pub(crate) fn is_storage_full(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        let kind = cause
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind)
            // Writing JSON reports an I/O failure as its own error type.
            .or_else(|| cause.downcast_ref::<serde_json::Error>()?.io_error_kind());
        kind == Some(std::io::ErrorKind::StorageFull)
    })
}

pub fn hash_file(path: &Path) -> Result<(String, u64)> {
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut size = 0;
    let mut buffer = [0_u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }
    Ok((hasher.finalize().to_hex().to_string(), size))
}

pub fn directory_size(path: &Path) -> u64 {
    walkdir::WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.metadata().ok())
        .filter(|meta| meta.is_file())
        .map(|meta| meta.len())
        .sum()
}

/// Join a slash-separated relative path using the platform separator.
pub fn join_slashed(base: &Path, relative: &str) -> PathBuf {
    base.join(relative.split('/').collect::<PathBuf>())
}

/// Canonicalize, dropping the Windows verbatim prefix that other tools reject.
pub fn canonicalize(path: &Path) -> std::io::Result<PathBuf> {
    path.canonicalize()
        .map(dev_tools_command::windows_path::without_verbatim_prefix)
}

pub fn path_from_home(raw: &Path) -> PathBuf {
    let text = raw.to_string_lossy();
    if text == "~" {
        return crate::config::home_dir();
    }
    if let Some(rest) = text.strip_prefix("~/") {
        return crate::config::home_dir().join(rest);
    }
    raw.to_path_buf()
}
