use super::error;
use crate::Result;
use std::{
    fs::{self, File},
    io::Read,
    path::{Component, Path, PathBuf},
};
pub const MAX_FILE: u64 = 64_000_000;

pub fn absolute(path: &Path) -> Result<PathBuf> {
    let path = if path.starts_with("~") {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .ok_or_else(|| error("home directory is unavailable"))?;
        PathBuf::from(home).join(path.strip_prefix("~").map_err(error)?)
    } else {
        path.to_path_buf()
    };
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir().map_err(error)?.join(path)
    };
    refuse_links(&path)?;
    let mut normalized = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            _ => normalized.push(c.as_os_str()),
        }
    }
    Ok(normalized)
}

fn is_link(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}

pub fn linked(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| is_link(&m))
}

pub(super) fn confirmed_missing(child: &Path) -> bool {
    child
        .ancestors()
        .skip(1)
        .all(|parent| fs::symlink_metadata(parent).is_ok_and(|m| m.is_dir() && !is_link(&m)))
        && fs::symlink_metadata(child).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

pub fn refuse_links(path: &Path) -> Result<()> {
    for p in path.ancestors() {
        if linked(p) {
            return Err(error("skipped path: symbolic link"));
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn open_regular(path: &Path, root: Option<&Path>, limit: u64) -> Result<File> {
    let path = absolute(path)?;
    let root = absolute(root.unwrap_or(Path::new("/")))?;
    let relative = path
        .strip_prefix(&root)
        .map_err(|_| error("skipped path outside the selected folder"))?;
    DirectoryRoot::open(&root)?.open_file(relative, limit)
}

#[cfg(windows)]
fn pin_path(path: &Path) -> Result<Vec<File>> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let mut ancestors = Vec::new();
    let mut parts: Vec<_> = path.ancestors().collect();
    parts.reverse();
    for p in parts {
        let file = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x02200000)
            .open(p)
            .map_err(error)?;
        if file.metadata().map_err(error)?.file_attributes() & 0x400 != 0 {
            return Err(error("skipped path: reparse point"));
        }
        ancestors.push(file);
    }
    Ok(ancestors)
}

#[cfg(windows)]
pub fn open_regular(path: &Path, root: Option<&Path>, limit: u64) -> Result<File> {
    let path = absolute(path)?;
    if let Some(root) = root {
        if !path.starts_with(absolute(root)?) {
            return Err(error("skipped path outside the selected folder"));
        }
    }
    open_pinned_regular(&path, limit)
}

#[cfg(windows)]
fn open_pinned_regular(path: &Path, limit: u64) -> Result<File> {
    use std::os::windows::io::AsRawHandle;
    let mut ancestors = pin_path(path)?;
    let file = ancestors
        .pop()
        .ok_or_else(|| error("skipped path: expected a regular file"))?;
    let info = file.metadata().map_err(error)?;
    #[repr(C)]
    struct Information {
        attributes: u32,
        created: [u32; 2],
        accessed: [u32; 2],
        written: [u32; 2],
        volume: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(handle: *mut std::ffi::c_void, info: *mut Information)
            -> i32;
    }
    let mut by_handle = std::mem::MaybeUninit::<Information>::uninit();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), by_handle.as_mut_ptr()) } == 0 {
        return Err(error(std::io::Error::last_os_error()));
    }
    let by_handle = unsafe { by_handle.assume_init() };
    if !info.is_file() || by_handle.links > 1 {
        return Err(error("skipped path: not an unlinked regular file"));
    }
    if info.len() > limit {
        return Err(error("skipped path: larger than limit"));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
pub fn open_regular(_: &Path, _: Option<&Path>, _: u64) -> Result<File> {
    Err(error("safe file reads are unavailable on this platform"))
}

/// A directory kept open for both enumeration and source reads.
pub(crate) struct DirectoryRoot {
    #[cfg(unix)]
    fd: rustix::fd::OwnedFd,
    #[cfg(windows)]
    path: PathBuf,
    #[cfg(windows)]
    _pins: Vec<File>,
}

#[derive(PartialEq, Eq)]
pub(crate) enum EntryKind {
    Directory,
    File,
    Link,
    Other,
}

type DirectoryEntries = Vec<Result<(PathBuf, EntryKind)>>;

#[cfg(any(unix, windows))]
fn validate_relative(path: &Path) -> Result<()> {
    if !path
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(error("skipped path: expected a relative path"));
    }
    Ok(())
}

#[cfg(unix)]
fn open_directories(start: impl rustix::fd::AsFd, relative: &Path) -> Result<rustix::fd::OwnedFd> {
    use rustix::fs::{openat, Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    validate_relative(relative)?;
    let mut directory = openat(start, ".", flags, Mode::empty()).map_err(error)?;
    for component in relative.components() {
        directory =
            openat(&directory, component.as_os_str(), flags, Mode::empty()).map_err(error)?;
    }
    Ok(directory)
}

impl DirectoryRoot {
    #[cfg(unix)]
    pub(crate) fn open(root: &Path) -> Result<Self> {
        use rustix::fs::{open, Mode, OFlags};
        let relative = root.strip_prefix("/").map_err(error)?;
        let system_root = open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(error)?;
        Ok(Self {
            fd: open_directories(system_root, relative)?,
        })
    }

    #[cfg(unix)]
    pub(crate) fn open_file(&self, relative: &Path, limit: u64) -> Result<File> {
        use rustix::fs::{openat, Mode, OFlags};
        use std::os::unix::fs::MetadataExt;

        let mut parts = relative.components();
        let Some(Component::Normal(name)) = parts.next_back() else {
            return Err(error("skipped path: expected a regular file"));
        };
        let parent = open_directories(&self.fd, parts.as_path())?;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = File::from(openat(&parent, name, flags, Mode::empty()).map_err(error)?);
        let info = file.metadata().map_err(error)?;
        if !info.is_file() {
            return Err(error("skipped path: not a regular file"));
        }
        if info.nlink() > 1 {
            return Err(error("skipped path: hard-linked file"));
        }
        if info.len() > limit {
            return Err(error(format!("skipped path: larger than {limit} bytes")));
        }
        Ok(file)
    }

    #[cfg(windows)]
    pub(crate) fn open_file(&self, relative: &Path, limit: u64) -> Result<File> {
        open_pinned_regular(&self.relative_path(relative)?, limit)
    }

    #[cfg(not(any(unix, windows)))]
    pub(crate) fn open_file(&self, _: &Path, _: u64) -> Result<File> {
        Err(error("safe file reads are unavailable on this platform"))
    }

    pub(crate) fn read_file(&self, relative: &Path, limit: u64) -> Result<Vec<u8>> {
        read_bounded(self.open_file(relative, limit)?, limit, false)
    }

    #[cfg(unix)]
    pub(crate) fn entries(
        &self,
        relative: &Path,
        limit: usize,
    ) -> Result<(Self, DirectoryEntries)> {
        use rustix::fs::{statat, AtFlags, Dir, FileType};
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let fd = open_directories(&self.fd, relative)?;
        let entries = Dir::read_from(&fd).map_err(error)?;
        let listed = entries
            .filter(|entry| {
                !entry
                    .as_ref()
                    .is_ok_and(|e| matches!(e.file_name().to_bytes(), b"." | b".."))
            })
            .take(limit)
            .map(|entry| {
                let entry = entry.map_err(error)?;
                let name = entry.file_name();
                let meta = statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW).map_err(error)?;
                let kind = match FileType::from_raw_mode(meta.st_mode) {
                    FileType::Directory => EntryKind::Directory,
                    FileType::RegularFile => EntryKind::File,
                    FileType::Symlink => EntryKind::Link,
                    _ => EntryKind::Other,
                };
                Ok((PathBuf::from(OsStr::from_bytes(name.to_bytes())), kind))
            })
            .collect();
        Ok((Self { fd }, listed))
    }

    #[cfg(windows)]
    pub(crate) fn open(root: &Path) -> Result<Self> {
        let pins = pin_path(root)?;
        if !pins
            .last()
            .is_some_and(|file| file.metadata().is_ok_and(|info| info.is_dir()))
        {
            return Err(error("skipped path: expected a directory"));
        }
        Ok(Self {
            path: root.to_path_buf(),
            _pins: pins,
        })
    }

    #[cfg(windows)]
    fn relative_path(&self, relative: &Path) -> Result<PathBuf> {
        validate_relative(relative)?;
        if relative.as_os_str().is_empty() {
            return Ok(self.path.clone());
        }
        Ok(self.path.join(relative))
    }

    #[cfg(windows)]
    pub(crate) fn entries(
        &self,
        relative: &Path,
        limit: usize,
    ) -> Result<(Self, DirectoryEntries)> {
        use std::os::windows::fs::MetadataExt;

        let directory = Self::open(&self.relative_path(relative)?)?;
        let listed = fs::read_dir(&directory.path)?
            .take(limit)
            .map(|entry| {
                let entry = entry?;
                let meta = entry.metadata()?;
                let kind = if meta.file_attributes() & 0x400 != 0 {
                    EntryKind::Link
                } else if meta.is_dir() {
                    EntryKind::Directory
                } else if meta.is_file() {
                    EntryKind::File
                } else {
                    EntryKind::Other
                };
                Ok((PathBuf::from(entry.file_name()), kind))
            })
            .collect();
        Ok((directory, listed))
    }

    #[cfg(not(any(unix, windows)))]
    pub(crate) fn open(_: &Path) -> Result<Self> {
        Err(error(
            "safe directory reads are unavailable on this platform",
        ))
    }

    #[cfg(not(any(unix, windows)))]
    pub(crate) fn entries(&self, _: &Path, _: usize) -> Result<(Self, DirectoryEntries)> {
        Err(error(
            "safe directory reads are unavailable on this platform",
        ))
    }
}

pub fn read_regular(path: &Path, root: Option<&Path>, limit: u64, prefix: bool) -> Result<Vec<u8>> {
    let file = open_regular(path, root, if prefix { u64::MAX } else { limit })?;
    read_bounded(file, limit, prefix)
}

fn read_bounded(file: File, limit: u64, prefix: bool) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    file.take(limit.saturating_add(u64::from(!prefix)))
        .read_to_end(&mut data)
        .map_err(error)?;
    if data.len() as u64 > limit {
        return Err(error(format!("skipped path: larger than {limit} bytes")));
    }
    Ok(data)
}
/// Most values in one JSON file from a scanned folder. The parser builds the whole document
/// before anything sees it, at 100 to 200 bytes a value, so a file of `0,0,0,...` would take 50
/// times its size in memory. A real lockfile at the package cap holds a few hundred thousand.
const MAX_JSON_VALUES: usize = 3_000_000;

/// Whether `text` holds more than `MAX_JSON_VALUES` JSON values, each member of an object and each
/// element of an array being one.
fn too_many_values(text: &[u8]) -> bool {
    // Each value takes two bytes or more.
    if text.len() / 2 <= MAX_JSON_VALUES {
        return false;
    }
    let (mut values, mut string, mut escaped) = (0usize, false, false);
    // The open arrays (1) and objects (0), the innermost last. The parser stops at 128.
    let (mut open, mut depth) = (0u128, 0u32);
    // Whether the last character outside a string and not a space opened an array.
    let mut opened = false;
    for &b in text {
        if string {
            string = escaped || b != b'"';
            escaped = !escaped && b == b'\\';
            continue;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        values += usize::from(opened && b != b']');
        opened = b == b'[';
        match b {
            b'"' => string = true,
            b':' => values += 1,
            b',' => values += (open & 1) as usize,
            b'[' | b'{' => {
                open = open << 1 | u128::from(opened);
                depth += 1;
                if depth > 128 {
                    break;
                }
            }
            b']' | b'}' => {
                open >>= 1;
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    values > MAX_JSON_VALUES
}

/// Parses a JSON file from a scanned folder, refusing one that would take too much memory.
pub(super) fn json(text: &[u8]) -> Result<serde_json::Value> {
    if too_many_values(text) {
        return Err(error(format!("File-level: too large to read safely (over {MAX_JSON_VALUES} JSON values); it was not checked; coverage is unknown")));
    }
    Ok(serde_json::from_slice(text)?)
}

pub fn text(path: &Path) -> Result<String> {
    String::from_utf8(read_regular(path, None, MAX_FILE, false)?).map_err(error)
}

#[cfg(test)]
#[test]
fn json_values_are_counted_outside_strings_only() {
    let list = |item: &str, n: usize| format!("[{}0]", item.repeat(n)).into_bytes();
    assert!(json(&list("0,", MAX_JSON_VALUES - 1)).is_ok());
    let refused = json(&list("0,", MAX_JSON_VALUES)).unwrap_err().to_string();
    assert!(refused.contains("too large to read safely"), "{refused}");
    // A member of an object is one value, and so is an empty array.
    let object = |n: usize| format!("{{{}\"a\":0}}", "\"a\":[],".repeat(n)).into_bytes();
    assert!(!too_many_values(&object(MAX_JSON_VALUES - 1)));
    assert!(too_many_values(&object(MAX_JSON_VALUES)));
    // A long text full of the same characters is one value, also after an escaped quote.
    let text = format!(r#"["\"{}\\",0]"#, ",:[{".repeat(MAX_JSON_VALUES));
    assert!(json(text.as_bytes()).is_ok());
}

#[cfg(all(test, unix))]
mod directory_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn directory_enumeration_rejects_linked_ancestors() {
        let lab = tempfile::tempdir().unwrap();
        let root = lab.path().canonicalize().unwrap();
        let directory = DirectoryRoot::open(&root).unwrap();
        for depth in 1..=10 {
            let parent = PathBuf::from_iter((0..depth).map(|n| format!("level-{n}")));
            let target = parent.join("actual");
            fs::create_dir_all(root.join(&target).join("child")).unwrap();
            fs::write(root.join(&target).join("child/note.txt"), "fixture").unwrap();
            let link = parent.join("alias");
            symlink("actual", root.join(&link)).unwrap();

            let (_, entries) = directory.entries(&target.join("child"), 10).unwrap();
            assert_eq!(entries.len(), 1, "{target:?}");
            assert_eq!(entries[0].as_ref().unwrap().0, Path::new("note.txt"));
            assert!(
                directory.entries(&link.join("child"), 10).is_err(),
                "refused linked ancestor at {link:?}"
            );
        }
    }
}

#[cfg(all(test, any(unix, windows)))]
#[test]
fn directory_enumeration_refuses_non_relative_components() {
    let lab = tempfile::tempdir().unwrap();
    let parent = lab.path().canonicalize().unwrap();
    let root = parent.join("project");
    fs::create_dir_all(root.join("src")).unwrap();
    let directory = DirectoryRoot::open(&root).unwrap();
    assert!(directory.entries(Path::new("src"), 1).is_ok());
    for invalid in [
        parent,
        PathBuf::from(".."),
        PathBuf::from("./src"),
        PathBuf::from("src/.."),
    ] {
        assert!(directory.entries(&invalid, 1).is_err(), "{invalid:?}");
    }
    #[cfg(windows)]
    for invalid in [r"\", "C:", "C:src", r"C:\", r"\\?\C:\"] {
        assert!(
            directory.entries(Path::new(invalid), 1).is_err(),
            "{invalid:?}"
        );
    }
}
