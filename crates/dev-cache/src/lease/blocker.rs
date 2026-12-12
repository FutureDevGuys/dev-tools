//! Linux-only diagnostic evidence, never a reason to grant or release a lock.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;

/// Called only at an existing contention warning or timeout. Use the exact
/// descriptor that failed to lock: looking up its pathname again could report
/// an entirely different file. No process arguments or activity records.
pub(super) fn holder_hint(file: &File) -> String {
    let Some(pid) = observed_holder(file) else {
        return String::new();
    };
    let mut hint = format!("; Linux reports PID {pid}");
    // comm can be set by the process itself. Omit unprintable or ambiguous
    // names instead of forwarding terminal escapes or adding extra lines.
    let mut name = String::new();
    if File::open(format!("/proc/{pid}/comm"))
        .and_then(|file| file.take(64).read_to_string(&mut name))
        .is_ok()
    {
        if let Some(name) = command_name(&name) {
            hint.push_str(&format!(" ({name})"));
        }
    }
    hint
}

fn command_name(comm: &str) -> Option<&str> {
    let name = comm.strip_suffix('\n')?;
    (!name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)))
    .then_some(name)
}

fn observed_holder(file: &File) -> Option<u32> {
    let metadata = file.metadata().ok()?;
    let key = format!(
        "{:02x}:{:02x}:{}",
        libc::major(metadata.dev()),
        libc::minor(metadata.dev()),
        metadata.ino(),
    );
    // The machine-wide table can be large or unavailable. Never walk /proc
    // or search other processes' file descriptors to fill in a missing hint.
    let mut locks = String::new();
    File::open("/proc/locks")
        .ok()?
        .take(256 * 1024)
        .read_to_string(&mut locks)
        .ok()?;
    writer_pid(&locks, &key)
}

fn writer_pid(locks: &str, key: &str) -> Option<u32> {
    // Ignore an incomplete last line, queued waiters ("->"), shared holders
    // and other lock types, even if they name the very same inode.
    let (complete, _) = locks.rsplit_once('\n')?;
    complete.lines().find_map(|line| {
        let mut fields = line.split_ascii_whitespace().skip(1);
        if !fields.by_ref().take(3).eq(["FLOCK", "ADVISORY", "WRITE"]) {
            return None;
        }
        let pid = fields.next()?.parse::<u32>().ok()?;
        (pid != 0 && fields.eq([key, "0", "EOF"])).then_some(pid)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_visible_whole_file_writer_on_this_device_and_inode_qualifies() {
        let key = "fe:10:937";
        let others = "\
            1: FLOCK ADVISORY WRITE 41 fe:11:937 0 EOF\n\
            2: FLOCK ADVISORY WRITE 42 fe:10:938 0 EOF\n\
            3: FLOCK ADVISORY READ 43 fe:10:937 0 EOF\n\
            3: -> FLOCK ADVISORY WRITE 44 fe:10:937 0 EOF\n\
            4: POSIX ADVISORY WRITE 45 fe:10:937 0 EOF\n\
            5: FLOCK ADVISORY WRITE 0 fe:10:937 0 EOF\n\
            6: FLOCK ADVISORY WRITE 46 fe:10:937 0 3\n";
        let table = format!("{others}7: FLOCK  ADVISORY  WRITE 47 fe:10:937 0 EOF");
        assert_eq!(writer_pid("", key), None);
        assert_eq!(writer_pid(&table, key), None);
        assert_eq!(writer_pid(&format!("{table}\n"), key), Some(47));
    }

    #[test]
    fn untrusted_process_names_cannot_inject_diagnostic_text() {
        assert_eq!(command_name("dev-cache\n"), Some("dev-cache"));
        assert_eq!(command_name("c++\n"), Some("c++"));
        for name in ["\n", "no terminator", "bad\nname\n", "\x1b[2J\n", "a) (b\n"] {
            assert_eq!(command_name(name), None);
        }
    }
}
