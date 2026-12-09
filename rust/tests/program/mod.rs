//! Making a file that a test then runs as a program.
//!
//! Linux refuses to run a file ("Text file busy") while any process holds it open for writing.
//! The tests in one binary run on parallel threads, and a child that another thread starts while
//! this one has the file open gets a copy of that write handle and keeps it until the child starts
//! its own program. So a file this process wrote and closed can still be busy a moment later.
//! Here a separate `cp` writes the file, so this process never opens it for writing.
#![allow(dead_code)]
use std::{fs, path::Path};

/// Copies `from` to `to` as a program the owner, group and others may run.
pub fn copy(from: &Path, to: &Path) {
    copy_with_mode(from, to, 0o755);
}

/// Copies `from` to `to` as a program with permission bits `mode` (ignored off Unix).
pub fn copy_with_mode(from: &Path, to: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let status = std::process::Command::new("cp")
            .arg("--")
            .arg(from)
            .arg(to)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "cp {} {}: {status}",
            from.display(),
            to.display()
        );
        fs::set_permissions(to, fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::copy(from, to).unwrap();
    }
}

/// Writes `contents` to `path` as a program the owner, group and others may run.
pub fn write(path: &Path, contents: impl AsRef<[u8]>) {
    write_with_mode(path, contents, 0o755);
}

/// Writes `contents` to `path` as a program with permission bits `mode` (ignored off Unix).
pub fn write_with_mode(path: &Path, contents: impl AsRef<[u8]>, mode: u32) {
    // The draft is never run, so this process may hold it open for writing.
    let mut draft = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut draft, contents.as_ref()).unwrap();
    copy_with_mode(draft.path(), path, mode);
}
