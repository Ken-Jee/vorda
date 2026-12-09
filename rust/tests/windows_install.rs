#![cfg(windows)]
//! `install.ps1` run by Windows PowerShell against an offline release folder.

use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const EXE: &str = "vorda-0.2.0-x86_64-pc-windows-msvc.exe";
const ARTIFACT: &[u8] = b"not really an executable";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

struct Fixture {
    temp: tempfile::TempDir,
    release: PathBuf,
    tools: PathBuf,
}

impl Fixture {
    /// A release folder with a Linux build, the Windows build and their SHA256SUMS.
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let release = temp.path().join("release with spaces");
        let tools = temp.path().join("tools");
        fs::create_dir_all(&release).unwrap();
        fs::create_dir_all(&tools).unwrap();
        let linux = b"linux build";
        fs::write(release.join(EXE), ARTIFACT).unwrap();
        fs::write(release.join("vorda-0.2.0-x86_64-unknown-linux-musl"), linux).unwrap();
        let sums = format!(
            "{:x}  vorda-0.2.0-x86_64-unknown-linux-musl\n{:x}  {EXE}\n",
            Sha256::digest(linux),
            Sha256::digest(ARTIFACT)
        );
        fs::write(release.join("SHA256SUMS"), sums).unwrap();
        Fixture {
            temp,
            release,
            tools,
        }
    }

    /// A stand-in `minisign` that records its arguments and exits with `code`, or `None` for
    /// no minisign on PATH.
    fn minisign(&self, code: Option<i32>) {
        let stub = self.tools.join("minisign.cmd");
        match code {
            Some(code) => fs::write(
                &stub,
                format!(
                    "@echo off\r\necho %*>> \"{}\"\r\nexit /b {code}\r\n",
                    self.calls().display()
                ),
            )
            .unwrap(),
            None => {
                let _ = fs::remove_file(&stub);
            }
        }
    }

    fn calls(&self) -> PathBuf {
        self.temp.path().join("minisign-calls")
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.temp.path().join(name).join("bin")
    }

    fn install(&self, name: &str) -> Output {
        let root = std::env::var("SystemRoot").unwrap();
        let path = format!(
            "{};{root}\\System32;{root}\\System32\\WindowsPowerShell\\v1.0",
            self.tools.display()
        );
        Command::new(format!(
            "{root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        ))
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(repo().join("install.ps1"))
        .env("PATH", path)
        .env("VORDA_INSTALL_FROM", &self.release)
        .env("VORDA_INSTALL_DIR", self.dir(name))
        .env("VORDA_NO_MODIFY_PATH", "1")
        .env_remove("VORDA_VERSION")
        .output()
        .unwrap()
    }
}

fn ok(output: &Output) {
    assert!(
        output.status.success(),
        "stdout {}\nstderr {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn installs_the_windows_build_with_the_sha256_check_alone_without_minisign() {
    let f = Fixture::new();
    let out = f.install("plain");
    ok(&out);
    assert_eq!(
        fs::read(f.dir("plain").join("vorda.exe")).unwrap(),
        ARTIFACT
    );
    assert!(!f.dir("plain").join("vorda.exe.minisig").exists());
    assert!(String::from_utf8_lossy(&out.stdout).contains("SHA-256 checksum only"));

    // Reinstalling replaces the executable and leaves no backup behind.
    ok(&f.install("plain"));
    assert!(!f.dir("plain").join("vorda.exe.old").exists());

    // A changed download is refused and the installed copy is kept.
    fs::write(f.release.join(EXE), b"tampered").unwrap();
    let refused = f.install("plain");
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("checksum check failed"));
    assert_eq!(
        fs::read(f.dir("plain").join("vorda.exe")).unwrap(),
        ARTIFACT
    );
}

#[test]
fn with_minisign_both_signatures_are_required_and_checked_with_the_release_key() {
    let f = Fixture::new();
    f.minisign(Some(0));
    let unsigned = f.install("unsigned");
    assert_eq!(unsigned.status.code(), Some(1));
    assert!(!f.dir("unsigned").join("vorda.exe").exists());

    fs::write(f.release.join("SHA256SUMS.minisig"), b"signature").unwrap();
    let no_exe_sig = f.install("no-exe-sig");
    assert_eq!(no_exe_sig.status.code(), Some(1));
    assert!(!f.dir("no-exe-sig").join("vorda.exe").exists());

    fs::write(f.release.join(format!("{EXE}.minisig")), b"exe signature").unwrap();
    let signed = f.install("signed");
    ok(&signed);
    assert_eq!(
        fs::read(f.dir("signed").join("vorda.exe")).unwrap(),
        ARTIFACT
    );
    assert_eq!(
        fs::read(f.dir("signed").join("vorda.exe.minisig")).unwrap(),
        b"exe signature",
        "verify-self finds the signature beside the executable"
    );
    let calls = fs::read_to_string(f.calls()).unwrap();
    let key = fs::read_to_string(repo().join("rust/release/vorda-release.pub")).unwrap();
    let key = key.lines().nth(1).unwrap();
    let checks: Vec<&str> = calls.lines().filter(|l| l.contains("-V")).collect();
    assert_eq!(checks.len(), 3, "{calls}");
    assert!(
        checks.iter().all(|l| l.contains(&format!("-P {key}"))),
        "{calls}"
    );
    assert!(
        checks.iter().any(|l| l.contains("SHA256SUMS.minisig")),
        "{calls}"
    );
    assert!(
        checks.iter().any(|l| l.contains("vorda.exe.minisig")),
        "{calls}"
    );

    // A failed check installs nothing, and an unsigned reinstall drops the old signature.
    f.minisign(Some(1));
    let bad = f.install("bad");
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("failed signature verification"));
    assert!(!f.dir("bad").join("vorda.exe").exists());
    f.minisign(None);
    fs::remove_file(f.release.join(format!("{EXE}.minisig"))).unwrap();
    ok(&f.install("signed"));
    assert!(!f.dir("signed").join("vorda.exe.minisig").exists());
}
