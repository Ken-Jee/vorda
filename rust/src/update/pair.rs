//! On-disk recovery shared with the standalone installers. Only a pending
//! journal can change the live files. Removing that marker commits the pair.
use super::{reports, sibling, UPDATE_ROLLED_BACK};
use crate::{Error, Result};
use std::{
    fs,
    io::{self, Write},
    path::Path,
};

fn stage(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::File::create_new(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(windows)]
fn lock(txn: &Path) -> io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x04000000;
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(sibling(txn, ".lock"))
}

pub(super) fn recover(exe: &Path) -> Result<()> {
    let txn = sibling(exe, ".update");
    if !txn.try_exists()? {
        return Ok(());
    }
    #[cfg(windows)]
    let _lock = lock(&txn)?;
    let owner = txn.join("owner");
    let blocked = || {
        Error::new(format!(
            "cannot identify the update owner. Check that no update is running, then move {} aside and retry the installer.",
            txn.display()
        ))
    };
    if !txn.symlink_metadata()?.is_dir() || !owner.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Err(blocked());
    }
    #[cfg(unix)]
    {
        let pid = fs::read_to_string(owner)
            .map_err(|_| blocked())?
            .trim()
            .parse::<i32>()
            .ok()
            .filter(|id| *id > 0)
            .ok_or_else(blocked)?;
        // SAFETY: signal zero only probes the positive process ID.
        if unsafe { libc::kill(pid, 0) } == 0
            || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
        {
            return Err(Error::new(format!(
                "another update may be in progress. Wait for it to finish and retry. If the owner is stale, move {} aside first.",
                txn.display()
            )));
        }
    }
    let pending = txn.join("pending").try_exists()?;
    restore(exe, &txn)?;
    cleanup(&txn)?;
    if pending {
        // The restored executable may differ from the running one.
        return Err(Error::new(
            "restored the interrupted installation; run vorda update again",
        ));
    }
    Ok(())
}

fn cleanup(txn: &Path) -> io::Result<()> {
    // Windows keeps the original image mapped until its process exits. Leave only
    // that file beside the installation if immediate deletion is not possible.
    #[cfg(windows)]
    for name in ["running", "displaced"] {
        let file = txn.join(name);
        if file.try_exists()? && fs::remove_file(&file).is_err() {
            fs::rename(
                file,
                sibling(txn, &format!(".{name}.{}", std::process::id())),
            )?;
        }
    }
    fs::remove_dir_all(txn)
}

fn restore(exe: &Path, txn: &Path) -> io::Result<()> {
    let marker = txn.join("pending");
    if !marker.try_exists()? {
        return Ok(());
    }
    for (dest, suffix) in [(exe.to_owned(), ""), (sibling(exe, ".minisig"), ".minisig")] {
        let old = txn.join(format!("old{suffix}"));
        let restore_old = old.try_exists()?;
        if restore_old && !old.symlink_metadata()?.is_file() {
            return Err(io::Error::other("invalid update backup"));
        }
        if !restore_old && !txn.join(format!("absent{suffix}")).try_exists()? {
            continue;
        }
        // Even the first install may already be running when it recovers itself.
        #[cfg(windows)]
        if suffix.is_empty() && dest.try_exists()? {
            fs::rename(&dest, txn.join("displaced"))?;
        }
        if restore_old {
            fs::rename(old, dest)?;
        } else if dest.try_exists()? {
            fs::remove_file(dest)?;
        }
    }
    fs::remove_file(marker)
}

pub(super) fn replace(exe: &Path, bytes: &[u8], signature: &[u8], version: &str) -> Result<()> {
    let txn = sibling(exe, ".update");
    #[cfg(windows)]
    let _lock = lock(&txn)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&txn)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(&txn)?;
    let result = swap(exe, &txn, bytes, signature, version);
    if let Err(err) = restore(exe, &txn) {
        return Err(Error::new(format!(
            "could not restore the installation from {}: {err}",
            txn.display()
        )));
    }
    cleanup(&txn)?;
    result
}

fn swap(exe: &Path, txn: &Path, bytes: &[u8], signature: &[u8], version: &str) -> Result<()> {
    stage(
        &txn.join("owner"),
        format!("{}\n", std::process::id()).as_bytes(),
    )?;
    let new = txn.join("new");
    let sidecar = sibling(exe, ".minisig");
    let new_sig = txn.join("new.minisig");
    stage(&new, bytes)?;
    stage(&new_sig, signature)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&new, fs::Permissions::from_mode(0o755))?;
    }
    for (dest, suffix) in [(exe, ""), (sidecar.as_path(), ".minisig")] {
        match dest.symlink_metadata() {
            Ok(meta) if meta.is_file() => {
                fs::copy(dest, txn.join(format!("old{suffix}")))?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && !suffix.is_empty() => {
                stage(&txn.join("absent.minisig"), b"")?;
            }
            Err(e) => return Err(e.into()),
            _ => {
                return Err(Error::new(format!(
                    "not a regular file: {}",
                    dest.display()
                )))
            }
        }
    }
    let keep = txn.join("running");
    #[cfg(not(windows))]
    if fs::hard_link(txn.join("old"), &keep).is_err() {
        fs::copy(txn.join("old"), &keep)?;
    }
    stage(&txn.join("pending"), b"")?;
    #[cfg(windows)]
    fs::rename(exe, &keep)?;
    fs::rename(new, exe)?;
    fs::rename(new_sig, &sidecar)?;
    if fs::read(exe)? != bytes || fs::read(&sidecar)? != signature || !reports(exe, version) {
        return Err(Error::new(UPDATE_ROLLED_BACK.replace("{version}", version)));
    }
    fs::rename(keep, sibling(exe, ".old"))?;
    fs::remove_file(txn.join("pending"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_lock_is_exclusive_and_released_on_close() {
        let root = tempfile::tempdir().unwrap();
        let txn = root.path().join("vorda.exe.update");
        let guard = lock(&txn).unwrap();
        assert!(lock(&txn).is_err());
        drop(guard);
        assert!(!sibling(&txn, ".lock").exists());
        drop(lock(&txn).unwrap());
    }

    #[test]
    fn interrupted_first_install_removes_the_partial_pair() {
        let root = tempfile::tempdir().unwrap();
        let exe = root.path().join("vorda.exe");
        let txn = sibling(&exe, ".update");
        fs::create_dir(&txn).unwrap();
        for marker in ["pending", "absent", "absent.minisig"] {
            fs::write(txn.join(marker), b"").unwrap();
        }
        let sig = sibling(&exe, ".minisig");
        fs::write(&exe, b"new").unwrap();
        fs::write(&sig, b"signature").unwrap();
        restore(&exe, &txn).unwrap();
        assert!(!exe.exists() && !sig.exists());
        #[cfg(windows)]
        assert_eq!(fs::read(txn.join("displaced")).unwrap(), b"new");
        cleanup(&txn).unwrap();
    }

    #[test]
    fn failed_version_check_rolls_back_the_staged_pair() {
        let root = tempfile::tempdir().unwrap();
        let exe = root.path().join("vorda.exe");
        let sig = sibling(&exe, ".minisig");
        fs::write(&exe, b"previous").unwrap();
        fs::write(&sig, b"old signature").unwrap();
        let error = replace(&exe, b"inert", b"new signature", "1.0.0").unwrap_err();
        assert!(
            error.message.contains("previous executable was restored"),
            "{error}"
        );
        assert_eq!(fs::read(&exe).unwrap(), b"previous");
        assert_eq!(fs::read(&sig).unwrap(), b"old signature");
        assert!(!sibling(&exe, ".update").exists());
    }
}
