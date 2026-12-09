//! Shared by the `vorda secrets` tests: a synthetic token generator written independently of
//! Vorda's code, and a runner that fails if any token reaches stdout or stderr.
#![allow(dead_code)]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

pub const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// IEEE CRC-32, written here independently of Vorda's code.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

pub fn base62(mut n: u32) -> String {
    let mut digits = [b'0'; 6];
    for slot in digits.iter_mut().rev() {
        *slot = BASE62[(n % 62) as usize];
        n /= 62;
    }
    String::from_utf8(digits.to_vec()).unwrap()
}

/// `n` in lowercase base36, left-padded with `0` to `width` digits.
pub fn radix36(mut n: u64, width: usize) -> String {
    let mut digits = Vec::new();
    while n > 0 || digits.is_empty() {
        digits.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(n % 36) as usize]);
        n /= 36;
    }
    while digits.len() < width {
        digits.push(b'0');
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

/// Microsoft's Marvin32 (`Marvin.ComputeHash32`), written here independently of Vorda's code.
pub fn marvin32(data: &[u8], seed: u64) -> u32 {
    let (mut p0, mut p1) = (seed as u32, (seed >> 32) as u32);
    let mix = |p0: &mut u32, p1: &mut u32| {
        *p1 ^= *p0;
        *p0 = p0.rotate_left(20).wrapping_add(*p1);
        *p1 = p1.rotate_left(9);
        *p1 ^= *p0;
        *p0 = p0.rotate_left(27).wrapping_add(*p1);
        *p1 = p1.rotate_left(19);
    };
    let whole = data.len() / 4 * 4;
    for word in data[..whole].chunks(4) {
        p0 = p0.wrapping_add(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
        mix(&mut p0, &mut p1);
    }
    let tail = &data[whole..];
    let mut last = 0x80u32 << (8 * tail.len());
    for (i, &b) in tail.iter().enumerate() {
        last |= u32::from(b) << (8 * i);
    }
    p0 = p0.wrapping_add(last);
    mix(&mut p0, &mut p1);
    mix(&mut p0, &mut p1);
    p0 ^ p1
}

pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn entropy(&mut self, len: usize) -> String {
        (0..len)
            .map(|_| BASE62[(self.next() % 62) as usize] as char)
            .collect()
    }

    /// A synthetic, checksum-valid token with this prefix (`ghp_`, `gho_` ...).
    pub fn token(&mut self, prefix: &str) -> String {
        let entropy = self.entropy(30);
        format!("{prefix}{entropy}{}", base62(crc32(entropy.as_bytes())))
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// A synthetic GitLab routable token, built as GitLab's `routable_token.rb` does: 16 random
    /// bytes, a routing payload and its length, base64url without padding, then `.01.` (GitLab
    /// 18 and later; `.` and payload first before that), the payload length in two base36
    /// digits and CRC-32 of everything before in seven.
    pub fn gitlab(&mut self, prefix: &str, versioned: bool) -> String {
        use base64::Engine;
        let user = self.next() % 36u64.pow(6);
        let routing = format!("c:1\no:1\nu:{}", radix36(user, 0));
        let random = self.bytes(16);
        let raw = if versioned {
            [
                random,
                routing.clone().into_bytes(),
                vec![routing.len() as u8],
            ]
            .concat()
        } else {
            [routing.into_bytes(), random, vec![16]].concat()
        };
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let dots = if versioned { ".01." } else { "." };
        let body = format!("{prefix}{b64}{dots}{}", radix36(b64.len() as u64, 2));
        let crc = radix36(u64::from(crc32(body.as_bytes())), 7);
        format!("{body}{crc}")
    }

    /// A synthetic Microsoft identifiable key, built as `GenerateKeyWithAppendedSignatureAndChecksum`
    /// in Microsoft's security-utilities does: `len` random bytes, the base64 signature placed
    /// so it reads at a fixed offset, and Marvin32 of the rest under `seed`, little-endian.
    pub fn azure(&mut self, len: usize, signature: &str, seed: &str, url_safe: bool) -> String {
        use base64::Engine;
        let engine = if url_safe {
            base64::engine::general_purpose::URL_SAFE
        } else {
            base64::engine::general_purpose::STANDARD
        };
        loop {
            let mut key = self.bytes(len);
            let sig = base64::engine::general_purpose::STANDARD
                .decode(signature)
                .unwrap();
            let padding = ((len - 7) * 8) % 6;
            let mask: u32 = match padding {
                2 => 0xFCFF_FFFF,
                4 => 0xF0FF_FFFF,
                _ => u32::MAX,
            };
            let value = ((u32::from(key[len - 8]) << 24) & mask)
                | (u32::from(sig[0]) << (16 + padding))
                | (u32::from(sig[1]) << (8 + padding))
                | (u32::from(sig[2]) << padding);
            key[len - 8..len - 4].copy_from_slice(&value.to_be_bytes());
            let seed = u64::from_be_bytes(seed.as_bytes().try_into().unwrap());
            let sum = marvin32(&key[..len - 4], seed).to_le_bytes();
            key[len - 4..].copy_from_slice(&sum);
            let text = engine.encode(&key);
            // Search keys are base62 only in Microsoft's detector: draw again until it is.
            if signature != "AzSe" || text.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return text;
            }
        }
    }
}

/// The same token with its last checksum character changed.
pub fn broken(token: &str) -> String {
    let mut bytes = token.as_bytes().to_vec();
    let last = bytes.last_mut().unwrap();
    *last = if *last == b'A' { b'B' } else { b'A' };
    String::from_utf8(bytes).unwrap()
}

/// Microsoft identifiable key signatures with the key length and the signature's offset.
pub const AZURE_SIGNATURES: [(&str, usize, usize); 14] = [
    ("+ASt", 88, 76),
    ("ACDb", 88, 76),
    ("+ABa", 88, 76),
    ("+AMC", 88, 76),
    ("APIM", 88, 76),
    ("+ASb", 44, 33),
    ("+AEh", 44, 33),
    ("+ARm", 44, 33),
    ("AIoT", 44, 33),
    ("AzCa", 44, 33),
    ("AZEG", 44, 33),
    ("AzFu", 56, 44),
    ("AzSe", 52, 42),
    ("+ACR", 52, 42),
];

/// The prefix a finding shows: an identifiable key's signature, or everything up to the first
/// `_` or `-` (`ghp_`, `npm_`, `glpat-`).
pub fn prefix(token: &str) -> &str {
    for (signature, len, at) in AZURE_SIGNATURES {
        if token.len() == len && token.get(at..at + 4) == Some(signature) {
            return signature;
        }
    }
    token.find(['_', '-']).map_or("", |i| &token[..=i])
}

pub fn redacted(token: &str) -> String {
    format!("{}…{}", prefix(token), &token[token.len() - 4..])
}

pub fn fingerprint(token: &str) -> String {
    let digest = Sha256::digest(format!("vorda-secret-v1:{token}").as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{}", &hex[..16])
}

/// Fails, without printing anything secret, if any token, its body, or any 6-character
/// window of its random part appears in the output.
pub fn assert_no_leak(output: &[u8], tokens: &[String]) {
    let text = String::from_utf8_lossy(output);
    for (index, token) in tokens.iter().enumerate() {
        assert!(
            !text.contains(token.as_str()),
            "token #{index} leaked whole"
        );
        let shown = redacted(token);
        let body = &token[shown.find('…').unwrap()..];
        assert!(!text.contains(body), "token #{index} body leaked");
        // Any six characters in a row, other than those the redacted form shows.
        for start in 0..=token.len().saturating_sub(6) {
            let piece = &token[start..start + 6];
            assert!(
                shown.contains(piece) || !text.contains(piece),
                "token #{index} leaked a piece at offset {start}"
            );
        }
    }
}

pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Runs `vorda --state STATE secrets ARGS`, checks that nothing leaked, and that the state folder
/// was never created.
pub fn secrets(args: &[&str], tokens: &[String]) -> Run {
    secrets_in(Path::new("."), args, tokens)
}

/// The same, run from the folder `cwd`.
pub fn secrets_in(cwd: &Path, args: &[&str], tokens: &[String]) -> Run {
    let state = tempfile::tempdir().unwrap();
    let state = state.path().join("never-created");
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(cwd)
        .arg("--state")
        .arg(&state)
        .arg("secrets")
        .args(args)
        .output()
        .unwrap();
    assert_no_leak(&output.stdout, tokens);
    assert_no_leak(&output.stderr, tokens);
    assert!(!state.exists(), "secrets created the state folder");
    Run {
        code: output.status.code().unwrap(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

pub fn json(run: &Run) -> Value {
    serde_json::from_str(&run.stdout).unwrap_or_else(|_| panic!("not JSON: {}", run.stdout))
}

pub fn write(root: &Path, relative: &str, contents: impl AsRef<[u8]>) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
}

/// (path relative to the root, line, column, redacted form) of every finding.
pub fn found(result: &Value, root: &Path) -> Vec<(String, u64, u64, String)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let path = PathBuf::from(f["path"].as_str().unwrap());
            let relative = path.strip_prefix(root).unwrap_or(&path);
            (
                relative.to_string_lossy().replace('\\', "/"),
                f["line"].as_u64().unwrap(),
                f["column"].as_u64().unwrap(),
                f["redacted"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

pub fn row(path: &str, line: u64, column: u64, token: &str) -> (String, u64, u64, String) {
    (path.to_string(), line, column, redacted(token))
}

/// Commit time for the next git call, one second later each time, so commit order is fixed.
static CLOCK: AtomicU64 = AtomicU64::new(1_767_225_600);

/// Runs git in `repo` with a fixed identity, increasing commit times and no user or system
/// configuration, and returns its stdout.
pub fn git(repo: &Path, args: &[&str]) -> String {
    let date = format!("@{} +0000", CLOCK.fetch_add(1, Ordering::Relaxed));
    let output = Command::new("git")
        .current_dir(repo)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_AUTHOR_DATE", &date)
        .env("GIT_COMMITTER_DATE", &date)
        .output()
        .unwrap();
    // Git's own messages hold paths and object ids, never file contents; the arguments may hold a
    // token (a commit message), so only the subcommand is named.
    assert!(
        output.status.success(),
        "git {} failed: {}",
        args.first().unwrap_or(&""),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

pub fn repo(root: &Path) {
    git(root, &["init", "-q"]);
}
