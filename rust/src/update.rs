//! `vorda update`: replace this executable with a signed GitHub release, then refresh the
//! offline advisory database when offline mode is saved.
//!
//! Trust comes only from the release key built into the running binary: the release's
//! `SHA256SUMS` must carry a minisign signature from that key, and the downloaded executable
//! must match its SHA-256 line. Nothing else (a key file, a URL, an environment variable) can
//! change which key is trusted.
mod pair;

use crate::cli::outln;
use crate::{Error, Result};
use minisign_verify::{PublicKey, Signature};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const RELEASES: &str = "https://github.com/Ken-Jee/vorda/releases";
/// Larger than any release executable; a bigger response is not a Vorda release.
const MAX_DOWNLOAD: u64 = 256 << 20;

const USAGE: &str = "Usage: vorda update [--check] [--version VERSION]\n\nDownload and install a signed release from https://github.com/Ken-Jee/vorda/releases. Vorda fetches SHA256SUMS and SHA256SUMS.minisig, checks the signature against the release public key built into this executable (key ID 57E5204A70E3811B; no key file, URL or environment variable can change which key is trusted), selects this platform's build (static musl on Linux), downloads the executable, verifies its SHA-256 against the signed list, and verifies the executable's own .minisig signature with the same built-in key.\n\nThe new executable is written beside the current one and renamed into place, keeping the previous executable as vorda.old (vorda.exe.old on Windows) and saving the release signature as vorda.minisig (vorda.exe.minisig on Windows) so vorda verify-self verifies it afterwards. Vorda then runs the new executable with --version and restores the previous executable if that check fails. When offline mode is saved (VORDA_ADVISORIES=offline-db or \"advisories\": \"offline-db\" in config.json), update also runs vorda db update with the new executable (including when already up to date), unless --check is set.\n\n  --check            Report whether a newer signed release is available without changing anything or refreshing the offline advisory database\n  --version VERSION  Install a specific release (for example 0.2.0 or v0.2.0), even if it is older than the running version; without this flag, only a newer release is installed\n\nPackage-manager installs, development builds without a built-in release key, and unsigned releases (such as v0.1.0 and v0.1.1) are refused without changing anything. Exits 0 when updated, already up to date or after --check (or with vorda db update's exit code when refreshing the offline advisory database), 2 on errors or rollback, and 64 on usage errors.";
const UPDATE_NO_KEY: &str = "This executable has no built-in release key (it looks like a development build from source), so it cannot check updates. Reinstall a release with the install script or rebuild from source.";
const UPDATE_NO_RELEASE: &str = "No release checksum file (SHA256SUMS) was found for that release; if you passed --version, that version may not exist. Nothing was changed.";
const UPDATE_UNSIGNED: &str = "This release is not signed (missing .minisig), so vorda update cannot install it (releases v0.1.0 and v0.1.1 are unsigned); nothing was changed. To install an unsigned release, run: curl -fsSL https://github.com/Ken-Jee/vorda/releases/latest/download/install.sh | sh";
const UPDATE_BAD_SIGNATURE: &str = "The release signature does not match the release key built into this executable; nothing was changed";
const UPDATE_NO_TARGET: &str = "This release has no build for {target}, or it does not contain the version requested with --version. Nothing was changed.";
const UPDATE_BAD_CHECKSUM: &str = "The SHA-256 checksum of {name} does not match the signed SHA256SUMS file; nothing was installed.";
const UPDATE_MANAGED: &str = "This executable ({path}) is managed by a package manager. Update Vorda with that package manager instead; nothing was changed.";
const UPDATE_CURRENT: &str = "Vorda {version} is up to date.";
const UPDATE_NEWER: &str =
    "The running version is newer than the latest release ({version}); nothing was changed.";
const UPDATE_AVAILABLE: &str = "Vorda {version} is available. Run vorda update to install it.";
const UPDATE_DONE: &str =
    "Updated to Vorda {version} (signature verified). Previous executable kept at {old}.";
const UPDATE_ROLLED_BACK: &str =
    "The new executable did not run as version {version}, so the previous executable was restored.";
const UPDATE_DB: &str = "Offline mode is saved; running vorda db update.";

/// What `install` did.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The release is this version (or older, when no version was asked for).
    Current(String),
    /// `--check` found this newer version; nothing changed.
    Available(String),
    /// This version now runs from the executable path; the previous one is at the `.old` path.
    Installed(String),
}

/// One release file by name: `Ok(None)` when the release has no such file.
pub type Fetch<'a> = dyn Fn(&str) -> Result<Option<Vec<u8>>> + 'a;

pub fn run(args: &[String], state: &Path) -> Result<i32> {
    let (mut check, mut version) = (false, None);
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                outln(format_args!("{USAGE}"))?;
                return Ok(0);
            }
            "--check" => check = true,
            "--version" => {
                let value = iter
                    .next()
                    .filter(|v| !v.starts_with('-'))
                    .ok_or_else(|| Error::usage("--version requires a value"))?;
                let value = value.strip_prefix('v').unwrap_or(value);
                // It becomes part of the release URL path.
                if release_version(value).is_none() {
                    return Err(Error::usage(format!("invalid --version value: {value}")));
                }
                version = Some(value.to_owned());
            }
            _ => return Err(Error::usage(format!("unrecognized update argument: {arg}"))),
        }
    }
    // Read before anything changes, so a bad config.json stops the update instead of the refresh.
    let refresh_db = !check && crate::scanner::osvdb::configured(state)?;
    let key = crate::release::built_in_key().ok_or_else(|| Error::new(UPDATE_NO_KEY))?;
    let exe = fs::canonicalize(std::env::current_exe()?)?;
    if managed(&exe) {
        return Err(Error::new(
            UPDATE_MANAGED.replace("{path}", &exe.display().to_string()),
        ));
    }
    let base = match &version {
        Some(v) => format!("{RELEASES}/download/v{v}"),
        None => format!("{RELEASES}/latest/download"),
    };
    let outcome = install(
        &|name| download(&format!("{base}/{name}")),
        key,
        &exe,
        env!("CARGO_PKG_VERSION"),
        version.as_deref(),
        check,
    )?;
    match &outcome {
        Outcome::Current(v) if version.is_none() && newer(env!("CARGO_PKG_VERSION"), v) => {
            outln(format_args!("{}", UPDATE_NEWER.replace("{version}", v)))?
        }
        Outcome::Current(v) => outln(format_args!("{}", UPDATE_CURRENT.replace("{version}", v)))?,
        Outcome::Available(v) => {
            outln(format_args!("{}", UPDATE_AVAILABLE.replace("{version}", v)))?
        }
        Outcome::Installed(v) => outln(format_args!(
            "{}",
            UPDATE_DONE
                .replace("{version}", v)
                .replace("{old}", &sibling(&exe, ".old").display().to_string())
        ))?,
    }
    if !refresh_db {
        return Ok(0);
    }
    outln(format_args!("{UPDATE_DB}"))?;
    // The new executable refreshes the database, so its own format and checks apply.
    Ok(Command::new(&exe)
        .args(["db", "update"])
        .status()?
        .code()
        .unwrap_or(2))
}

/// Check the release that `fetch` serves against `key` and, unless `check_only`, install its
/// executable for this platform at `exe`. With `want` unset, only a newer release is installed.
pub fn install(
    fetch: &Fetch,
    key: &str,
    exe: &Path,
    current: &str,
    want: Option<&str>,
    check_only: bool,
) -> Result<Outcome> {
    if !check_only {
        pair::recover(exe)?;
    }
    let sums = fetch("SHA256SUMS")?.ok_or_else(|| Error::new(UPDATE_NO_RELEASE))?;
    let signature = fetch("SHA256SUMS.minisig")?.ok_or_else(|| Error::new(UPDATE_UNSIGNED))?;
    verify(&sums, &signature, key)
        .map_err(|detail| Error::new(format!("{UPDATE_BAD_SIGNATURE} ({detail})")))?;
    let target = target();
    let (expected, name, version) = String::from_utf8_lossy(&sums)
        .lines()
        .find_map(|line| entry(line, target))
        .ok_or_else(|| Error::new(UPDATE_NO_TARGET.replace("{target}", target)))?;
    if want.is_some_and(|w| w != version) {
        return Err(Error::new(UPDATE_NO_TARGET.replace("{target}", target)));
    }
    if want.is_none() && !newer(&version, current) {
        return Ok(Outcome::Current(version));
    }
    if check_only {
        return Ok(Outcome::Available(version));
    }
    let bytes =
        fetch(&name)?.ok_or_else(|| Error::new(UPDATE_NO_TARGET.replace("{target}", target)))?;
    if hex(&Sha256::digest(&bytes)) != expected {
        return Err(Error::new(UPDATE_BAD_CHECKSUM.replace("{name}", &name)));
    }
    // The executable's own signature goes beside it, so `vorda verify-self` checks it later.
    let own = fetch(&format!("{name}.minisig"))?.ok_or_else(|| Error::new(UPDATE_UNSIGNED))?;
    verify(&bytes, &own, key)
        .map_err(|detail| Error::new(format!("{UPDATE_BAD_SIGNATURE} ({detail})")))?;
    pair::replace(exe, &bytes, &own, &version)?;
    Ok(Outcome::Installed(version))
}

fn verify(content: &[u8], signature: &[u8], key: &str) -> std::result::Result<(), String> {
    let key = PublicKey::decode(key).map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(signature).map_err(|e| e.to_string())?;
    let signature = Signature::decode(text).map_err(|e| e.to_string())?;
    key.verify(content, &signature, false)
        .map_err(|e| e.to_string())
}

/// `HEX  vorda-VERSION-TARGET[.exe]` as (hex, file name, version).
fn entry(line: &str, target: &str) -> Option<(String, String, String)> {
    let (digest, name) = line.split_once("  ")?;
    let version = name
        .strip_prefix("vorda-")?
        .strip_suffix(if cfg!(windows) { ".exe" } else { "" })?
        .strip_suffix(target)?
        .strip_suffix('-')?;
    let valid = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
    (valid && release_version(version).is_some()).then(|| {
        (
            digest.to_ascii_lowercase(),
            name.to_owned(),
            version.to_owned(),
        )
    })
}

/// The release build for this platform. Linux releases are static musl builds, which run on
/// any Linux, so a glibc build updates to them too.
fn target() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "x86_64-unknown-linux-musl",
        ("linux", "aarch64") => "aarch64-unknown-linux-musl",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        ("windows", "aarch64") => "aarch64-pc-windows-msvc",
        _ => "unsupported",
    }
}

/// Asset names use canonical SemVer, without the optional tag prefix accepted by the CLI.
fn release_version(value: &str) -> Option<node_semver::Version> {
    if !value.is_ascii() {
        return None;
    }
    let mut version = node_semver::Version::parse(value).ok()?;
    // Build identifiers may have leading zeros and do not participate in precedence.
    version.build.clear();
    let core = value.split('+').next()?;
    // Reject the parser's loose spellings and oversized numeric identifiers it treats as text.
    if version.to_string() != core || version.pre_release.iter().any(|id| {
        matches!(id, node_semver::Identifier::AlphaNumeric(s) if s.bytes().all(|c| c.is_ascii_digit()))
    }) {
        return None;
    }
    Some(version)
}

fn newer(a: &str, b: &str) -> bool {
    matches!((release_version(a), release_version(b)), (Some(a), Some(b)) if a > b)
}

/// Package-manager installs are updated by their package manager.
fn managed(exe: &Path) -> bool {
    let path = exe.to_string_lossy();
    [
        "/usr/bin/",
        "/usr/lib/",
        "/nix/store/",
        "/snap/",
        "/Cellar/",
        "/opt/homebrew/",
    ]
    .iter()
    .any(|p| path.contains(p))
}

fn sibling(exe: &Path, suffix: &str) -> PathBuf {
    let mut name = exe.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// True when `exe --version` runs and prints `vorda VERSION`.
///
/// Running a file that is still open for writing fails with "Text file busy". The new
/// executable was just written, and a child forked meanwhile by another thread of this
/// process keeps a copy of that write handle until it starts its own program, so that
/// error is retried for up to two seconds.
fn reports(exe: &Path, version: &str) -> bool {
    let mut tries = 0;
    let output = loop {
        match Command::new(exe).arg("--version").output() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 100 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            result => break result,
        }
    };
    output.is_ok_and(|o| {
        o.status.success()
            && String::from_utf8_lossy(&o.stdout).trim() == format!("vorda {version}")
    })
}

fn download(url: &str) -> Result<Option<Vec<u8>>> {
    let response = reqwest::blocking::Client::builder()
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .https_only(true)
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| Error::new(e.to_string()))?
        .get(url)
        .header("User-Agent", concat!("vorda/", env!("CARGO_PKG_VERSION")))
        .send()
        .map_err(|e| Error::new(format!("{e}: {url}")))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(Error::new(format!("{url}: HTTP {}", response.status())));
    }
    let mut bytes = Vec::new();
    response
        .take(MAX_DOWNLOAD + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::new(format!("{e}: {url}")))?;
    if bytes.len() as u64 > MAX_DOWNLOAD {
        return Err(Error::new(format!(
            "{url}: larger than any Vorda release file"
        )));
    }
    Ok(Some(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_new_executable_briefly_open_for_writing_still_runs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("vorda");
        fs::write(&exe, "#!/bin/sh\necho 'vorda 9.9.9'\n").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        // A write handle held elsewhere, as a child forked by another thread holds one.
        let writer = fs::OpenOptions::new().append(true).open(&exe).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(writer);
        });
        assert!(reports(&exe, "9.9.9"));
        release.join().unwrap();
    }

    #[test]
    fn versions_compare_numerically_with_prereleases_first() {
        assert!(newer("0.10.0", "0.9.9"));
        assert!(newer("0.2.0", "0.2.0-rc.1"));
        assert!(!newer("0.2.0-rc.1", "0.2.0"));
        assert!(!newer("0.1.1", "0.1.1"));
        assert!(!newer("0.1.0", "0.1.1"));
    }

    #[test]
    fn release_precedence_and_invalid_asset_names() {
        let versions = [
            "0.3.0-0",
            "0.3.0-1",
            "0.3.0-alpha",
            "0.3.0-alpha.1",
            "0.3.0-alpha.beta",
            "0.3.0-beta",
            "0.3.0-beta.2",
            "0.3.0-beta.11",
            "0.3.0-rc.1",
            "0.3.0-rc.2",
            "0.3.0-rc.10",
            "0.3.0",
            "0.3.1-alpha",
        ];
        for pair in versions.windows(2) {
            assert!(newer(pair[1], pair[0]), "{pair:?}");
            assert!(!newer(pair[0], pair[1]));
        }
        for base in ["0.3.0", "0.3.0-rc.2"] {
            assert!(!newer(&format!("{base}+b"), &format!("{base}+a")));
            assert!(!newer(base, &format!("{base}+other")));
        }
        for invalid in [
            "",
            "dev",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.2.3-",
            "1.2.3-01",
            "1.2.3-rc..1",
            "1.2.3+",
            "1.2.3+..",
            "1.2.3+bad/dir",
            "v1.2.3",
        ] {
            let line = format!(
                "{}  vorda-{invalid}-{}{}",
                "a".repeat(64),
                target(),
                std::env::consts::EXE_SUFFIX
            );
            assert!(entry(&line, target()).is_none(), "{invalid}");
        }
    }

    #[test]
    fn only_this_targets_line_is_an_entry() {
        let t = target();
        let digest = "a".repeat(64);
        assert_eq!(
            entry(
                &format!("{digest}  vorda-0.2.0-{t}{}", std::env::consts::EXE_SUFFIX),
                t
            ),
            Some((
                digest.clone(),
                format!("vorda-0.2.0-{t}{}", std::env::consts::EXE_SUFFIX),
                "0.2.0".into()
            ))
        );
        assert_eq!(entry(&format!("{digest}  LICENSE"), t), None);
        assert_eq!(
            entry(&format!("{digest}  vorda-0.2.0-other-target"), t),
            None
        );
        assert_eq!(entry(&format!("short  vorda-0.2.0-{t}"), t), None);
    }
}
