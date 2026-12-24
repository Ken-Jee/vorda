//! `vorda secrets`: finds tokens and keys whose built-in checksum is valid (GitHub, npm, GitLab,
//! Azure) and, as pattern findings, secrets that have none (`patterns`). Read-only and offline: it
//! opens files for reading only, keeps no state and has no network code. A secret is never
//! printed; a finding shows a redacted form and a fingerprint.

mod config;
mod decode;
mod patterns;

use super::{baseline, input, sarif};
use crate::{Error, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    rc::Rc,
};

const HELP: &str = "Usage: vorda secrets [PATH ...] [options]
       vorda secrets --staged [options]
       vorda secrets --history [options]

Find leaked tokens and keys without printing them. GitHub, GitLab, npm and Azure
tokens with a valid built-in checksum are verified findings. Private keys, cloud
and API keys, database URLs with a password, config credentials and Docker
registry logins are pattern findings, since they may be examples or revoked.
Encoded secrets (base64, hex, escapes) are decoded and checked too. Read-only
and offline. PATH defaults to the current folder.

Options:
  --staged                 Check only what the next commit would add, from git's
                           index
  --history                Check every file version in the git history, plus
                           file and folder names, commit messages and ref names
  --exclude PATTERN        Leave matching files and folders out (repeatable)
  --verified-only          Report only verified findings
  --format FORMAT          Print text (default), json (the full result) or sarif
                           (a SARIF 2.1.0 log for code scanning)
  --json, --sarif          Same as --format json and --format sarif
  --baseline FILE          Accept the reviewed findings listed in FILE: they
                           still show, marked accepted, and do not count toward
                           the exit code
  --write-baseline FILE    Write current findings to FILE, keeping entries that
                           have a reason; add a reason to an entry to accept it

Examples:
  vorda secrets            Check the current folder
  vorda secrets --staged   Check what you are about to commit
  vorda secrets --history --verified-only
                           Check the whole git history for verified tokens
  vorda secrets --write-baseline secrets-baseline.json
                           Record findings, then add a reason to accept each

Exit codes: 0 no findings (or all accepted), 3 findings, 2 not a clean result (a
file could not be read, or a baseline problem), 64 usage error.
Rules and details:
  https://github.com/Ken-Jee/vorda/blob/main/docs/cli.md#vorda-secrets";

/// Length of a GitHub-format token: a four-character prefix, 30 random base62 characters and a
/// 6-character checksum.
const TOKEN: usize = 40;
/// The longest base64url run a GitLab routable token's payload may be (Gitleaks uses the same).
const GITLAB_RUN: usize = 300;
/// The longest token any rule matches, so a stream keeps enough bytes across reads: a GitLab
/// type prefix, its payload, `.01.`, the length and the checksum.
const MAX_TOKEN: usize = 8 + GITLAB_RUN + 4 + 9;
/// How many bytes past a start any rule looks at, so a stream keeps enough bytes across reads.
const WINDOW: usize = if MAX_TOKEN > patterns::SPAN + 2 {
    MAX_TOKEN
} else {
    patterns::SPAN + 2
};
const CHUNK: usize = 1 << 20;
const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// How a rule's tokens are checked offline.
#[derive(Clone, Copy)]
enum Format {
    /// Prefix, 30 random base62 characters, CRC-32 of them in six base62 digits (GitHub, npm).
    Base62Crc,
    /// Prefix, base64url payload, `.01.` (or `.` before GitLab 18), the payload length in two
    /// base36 digits, CRC-32 of everything before it in seven base36 digits.
    GitLab,
    /// A Microsoft identifiable key: base64 of random bytes, a signature and a Marvin32
    /// checksum of the rest under one of the service's seeds.
    Azure(Shape, &'static [&'static [u8; 8]]),
}

/// Where an identifiable key's signature sits: key length in characters, signature offset, and
/// whether the key uses the URL-safe base64 alphabet.
#[derive(Clone, Copy)]
struct Shape(usize, usize, bool);

const AZURE_64: Shape = Shape(88, 76, false);
const AZURE_32: Shape = Shape(44, 33, false);
const AZURE_39: Shape = Shape(52, 42, false);
const AZURE_FUNCTIONS: Shape = Shape(56, 44, true);
const SEND_LISTEN_MANAGE: &[&[u8; 8]] = &[b"Send0000", b"Listen00", b"Manage00"];

struct Rule {
    /// The token's prefix, or an identifiable key's signature; findings show it.
    prefix: &'static [u8],
    format: Format,
    /// The rule id (the same ids Gitleaks uses where it has the rule).
    id: &'static str,
    /// The kind shown to people.
    kind: &'static str,
}

const fn rule(prefix: &'static [u8], format: Format, id: &'static str, kind: &'static str) -> Rule {
    Rule {
        prefix,
        format,
        id,
        kind,
    }
}

const fn azure(
    signature: &'static [u8; 4],
    shape: Shape,
    seeds: &'static [&'static [u8; 8]],
    id: &'static str,
    kind: &'static str,
) -> Rule {
    rule(signature, Format::Azure(shape, seeds), id, kind)
}

/// Prefixes, checksums and seeds: GitHub's token format blog, npm's token format blog, GitLab's
/// `routable_token.rb` and Microsoft's security-utilities (`IdentifiableSecrets.cs`,
/// `IdentifiableMetadata.cs`, `WellKnownRegexPatterns.cs`).
#[rustfmt::skip]
const RULES: [Rule; 28] = [
    rule(b"ghp_", Format::Base62Crc, "github-pat", "GitHub personal access token"),
    rule(b"gho_", Format::Base62Crc, "github-oauth", "GitHub OAuth access token"),
    rule(b"ghu_", Format::Base62Crc, "github-app-token", "GitHub App user access token"),
    rule(b"ghs_", Format::Base62Crc, "github-app-token", "GitHub App installation token"),
    rule(b"ghr_", Format::Base62Crc, "github-refresh-token", "GitHub refresh token"),
    rule(b"npm_", Format::Base62Crc, "npm-access-token", "npm access token"),
    rule(b"glpat-", Format::GitLab, "gitlab-pat-routable", "GitLab personal access token"),
    rule(b"glrt-", Format::GitLab, "gitlab-runner-authentication-token-routable", "GitLab runner authentication token"),
    rule(b"glrtr-", Format::GitLab, "gitlab-runner-authentication-token-routable", "GitLab runner authentication token"),
    rule(b"glagent-", Format::GitLab, "gitlab-kubernetes-agent-token-routable", "GitLab Kubernetes agent token"),
    rule(b"glwt-", Format::GitLab, "gitlab-workspace-token-routable", "GitLab workspace token"),
    rule(b"gldt-", Format::GitLab, "gitlab-deploy-token-routable", "GitLab deploy token"),
    rule(b"glft-", Format::GitLab, "gitlab-feed-token-routable", "GitLab feed token"),
    rule(b"glrct-", Format::GitLab, "gitlab-runner-controller-token-routable", "GitLab runner controller token"),
    azure(b"+ASt", AZURE_64, &[b"Default0"], "azure-storage-account-key", "Azure Storage account key"),
    azure(b"ACDb", AZURE_64, &[b"Encryp00", b"MastRO00", b"MastRW00", b"Resour00", b"SysAll00", b"SystRO00", b"SystRW00"], "azure-cosmosdb-key", "Azure Cosmos DB key"),
    azure(b"+ABa", AZURE_64, &[b"AbAcct00"], "azure-batch-key", "Azure Batch account key"),
    azure(b"+AMC", AZURE_64, &[b"Classic0"], "azure-ml-classic-key", "Azure Machine Learning web service key"),
    // The subscription key's seed is the IoT Hub one, as in Microsoft's code.
    azure(b"APIM", AZURE_64, &[b"Tenant00", b"IoTHub00", b"Gatewy00", b"GitKey00"], "azure-apim-key", "Azure API Management key"),
    azure(b"+ASb", AZURE_32, SEND_LISTEN_MANAGE, "azure-service-bus-key", "Azure Service Bus key"),
    azure(b"+AEh", AZURE_32, SEND_LISTEN_MANAGE, "azure-event-hubs-key", "Azure Event Hubs key"),
    azure(b"+ARm", AZURE_32, SEND_LISTEN_MANAGE, "azure-relay-key", "Azure Relay key"),
    azure(b"AIoT", AZURE_32, &[b"IoTHub00", b"DpsKey00", b"Device00"], "azure-iot-key", "Azure IoT key"),
    azure(b"AzCa", AZURE_32, &[b"Access00"], "azure-cache-redis-key", "Azure Cache for Redis key"),
    // Microsoft's detector uses SendRecv; its one test key checks under Default0.
    azure(b"AZEG", AZURE_32, &[b"SendRecv", b"Default0"], "azure-event-grid-key", "Azure Event Grid key"),
    azure(b"AzFu", AZURE_FUNCTIONS, &[b"Functi00", b"Master00", b"System00"], "azure-functions-key", "Azure Functions key"),
    azure(b"AzSe", AZURE_39, &[b"Query000", b"PAdmin00"], "azure-search-key", "Azure AI Search key"),
    azure(b"+ACR", AZURE_39, &[b"ACRDflt0"], "azure-container-registry-key", "Azure Container Registry key"),
];

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(0xFFFF_FFFF, |crc, &b| {
        CRC_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8)
    })
}

/// The checksum GitHub appends: CRC-32 of the random part in base62, zero-padded to six digits.
fn checksum(entropy: &[u8]) -> [u8; 6] {
    base62(crc32(entropy))
}

fn base62(mut n: u32) -> [u8; 6] {
    let mut digits = [b'0'; 6];
    for slot in digits.iter_mut().rev() {
        *slot = BASE62[(n % 62) as usize];
        n /= 62;
    }
    digits
}

#[inline]
fn prefixed_token(rest: &[u8]) -> bool {
    matches!(rest.get(..2), Some(b"gh" | b"gl" | b"np"))
}

fn azure_offset(signature: &[u8]) -> Option<usize> {
    Some(match signature.get(..4)? {
        b"+ASb" | b"+AEh" | b"+ARm" | b"AIoT" | b"AzCa" | b"AZEG" => AZURE_32.1,
        b"AzSe" | b"+ACR" => AZURE_39.1,
        b"AzFu" => AZURE_FUNCTIONS.1,
        b"+ASt" | b"ACDb" | b"+ABa" | b"+AMC" | b"APIM" => AZURE_64.1,
        _ => return None,
    })
}

/// Hints used for redacting short text outside the streaming file scanner.
fn token_hints(rest: &[u8]) -> (bool, bool) {
    let signed = [AZURE_32.1, AZURE_39.1, AZURE_FUNCTIONS.1, AZURE_64.1]
        .into_iter()
        .any(|offset| rest.get(offset..).and_then(azure_offset) == Some(offset));
    (prefixed_token(rest), signed)
}

/// The rule and length of a checksum-valid token starting at `at`, given its `token_hints`. No
/// word boundary is required: the checksum alone rules out chance matches, and tokens are often
/// glued to other text (`%3Aghp_…`, `\nghp_…` in an escaped string).
fn token_at(buf: &[u8], at: usize, (prefixed, signed): (bool, bool)) -> Option<(usize, usize)> {
    let rest = buf.get(at..)?;
    if !prefixed && !signed {
        return None;
    }
    RULES.iter().enumerate().find_map(|(rule, r)| {
        let len = match r.format {
            Format::Azure(..) if !signed => None,
            Format::Azure(shape, seeds) => azure_key(rest, r.prefix, shape, seeds),
            _ if !prefixed || !rest.starts_with(r.prefix) => None,
            Format::Base62Crc => base62_crc(rest).then_some(TOKEN),
            Format::GitLab => gitlab_routable(rest, r.prefix.len()),
        }?;
        Some((rule, len))
    })
}

fn base62_crc(rest: &[u8]) -> bool {
    let Some(body) = rest.get(4..TOKEN) else {
        return false;
    };
    body.iter().all(u8::is_ascii_alphanumeric) && checksum(&body[..30]) == body[30..]
}

/// The length of a GitLab routable token whose type prefix is `prefix` bytes long. GitLab
/// itself checks the checksum and finds the payload by the length field; so does this.
fn gitlab_routable(rest: &[u8], prefix: usize) -> Option<usize> {
    let run = rest[prefix..]
        .iter()
        .take(GITLAB_RUN + 1)
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'-' || **b == b'_')
        .count();
    let mut end = prefix + run;
    if run > GITLAB_RUN || rest.get(end) != Some(&b'.') {
        return None;
    }
    end += 1;
    if rest.get(end..end + 3) == Some(b"01.") {
        end += 3;
    }
    let tail = rest.get(end..end + 9)?;
    let length = tail[..2].iter().try_fold(0, |n, &b| {
        let digit = (b as char)
            .to_digit(36)
            .filter(|_| !b.is_ascii_uppercase())?;
        Some(n * 36 + digit as usize)
    })?;
    ((27..=run).contains(&length) && base36(crc32(&rest[..end + 2])) == tail[2..])
        .then_some(end + 9)
}

/// Seven lowercase base36 digits, zero-padded, as GitLab writes its checksum.
fn base36(mut n: u32) -> [u8; 7] {
    let mut digits = [b'0'; 7];
    for slot in digits.iter_mut().rev() {
        *slot = b"0123456789abcdefghijklmnopqrstuvwxyz"[(n % 36) as usize];
        n /= 36;
    }
    digits
}

/// The length of a Microsoft identifiable key with this signature and shape: the signature sits
/// at its place, the text is canonical base64, and its last four bytes are the little-endian
/// Marvin32 checksum of the rest under one of the seeds.
fn azure_key(
    rest: &[u8],
    signature: &[u8],
    Shape(len, at, url_safe): Shape,
    seeds: &[&[u8; 8]],
) -> Option<usize> {
    use base64::Engine;
    if rest.get(at..at + 4)? != signature {
        return None;
    }
    let text = rest.get(..len)?;
    let engine = if url_safe {
        base64::engine::general_purpose::URL_SAFE
    } else {
        base64::engine::general_purpose::STANDARD
    };
    let key = engine.decode(text).ok()?;
    let (body, sum) = key.split_at(key.len() - 4);
    seeds
        .iter()
        .any(|seed| marvin32(body, u64::from_be_bytes(**seed)).to_le_bytes() == sum)
        .then_some(len)
}

/// Microsoft's Marvin32 hash (`Marvin.ComputeHash32` in security-utilities).
fn marvin32(data: &[u8], seed: u64) -> u32 {
    fn block(p0: &mut u32, p1: &mut u32) {
        *p1 ^= *p0;
        *p0 = p0.rotate_left(20).wrapping_add(*p1);
        *p1 = p1.rotate_left(9) ^ *p0;
        *p0 = p0.rotate_left(27).wrapping_add(*p1);
        *p1 = p1.rotate_left(19);
    }
    let (mut p0, mut p1) = (seed as u32, (seed >> 32) as u32);
    let (words, tail) = data.as_chunks::<4>();
    for word in words {
        p0 = p0.wrapping_add(u32::from_le_bytes(*word));
        block(&mut p0, &mut p1);
    }
    let last = tail
        .iter()
        .rev()
        .fold(0u32, |n, &b| (n << 8) | u32::from(b));
    p0 = p0.wrapping_add((0x80 << (8 * tail.len())) | last);
    block(&mut p0, &mut p1);
    block(&mut p0, &mut p1);
    p0 ^ p1
}

/// The rule's prefix and the token's last four characters, which every rule takes from the
/// checksum alone, so they do not help recover the token.
fn redacted(rule: usize, token: &[u8]) -> String {
    format!(
        "{}…{}",
        String::from_utf8_lossy(RULES[rule].prefix),
        String::from_utf8_lossy(&token[token.len() - 4..])
    )
}

fn fingerprint(token: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"vorda-secret-v1:");
    hash.update(token);
    let hex: String = hash.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// A secret found at a place: its rule id and kind, whether it is a pattern match (not verified
/// by a checksum), where it starts (at or after the place looked at), its length, its redacted
/// form and its fingerprint. `key` tells secrets apart where the fingerprint leaves part of one
/// out (a database URL's password); it is never shown or written.
struct Match {
    id: &'static str,
    kind: &'static str,
    pattern: bool,
    start: usize,
    len: usize,
    redacted: String,
    fingerprint: String,
    key: String,
    suppressed: bool,
}

/// How many bytes before a start the pattern rules look at.
const BEHIND: usize = patterns::BEHIND;

/// The `token_hints` at `rest` if any rule of either tier may start there. Most bytes start none,
/// so this is checked before anything else.
#[inline]
fn may_start(rest: &[u8]) -> Option<(bool, bool)> {
    let hints = token_hints(rest);
    (hints.0 || hints.1 || patterns::may_start(rest)).then_some(hints)
}

/// Every secret of either tier found from `buf[at]` on, given `may_start`'s hints there.
/// `behind` is up to `BEHIND` bytes just before `at`.
fn matches_at(buf: &[u8], at: usize, behind: &[u8], hints: (bool, bool)) -> Vec<Match> {
    let mut found = Vec::new();
    if let Some((rule, len)) = token_at(buf, at, hints) {
        let token = &buf[at..at + len];
        found.push(Match {
            id: RULES[rule].id,
            kind: RULES[rule].kind,
            pattern: false,
            start: at,
            len,
            redacted: redacted(rule, token),
            fingerprint: fingerprint(token),
            key: fingerprint(token),
            suppressed: false,
        });
    }
    patterns::at(buf, at, behind, &mut found);
    found
}

/// Replaces every valid token in `text` with its redacted form, for anything printed that did not
/// come from Vorda itself: paths, arguments and error messages.
pub fn redact(text: &str) -> String {
    redact_cut(text, usize::MAX)
}

/// The first `max` characters of `text`, redacted, cut again to `max` characters. A token that
/// starts in them is redacted whole, and nothing past it is read, so a long value costs no more
/// than a short one.
pub fn redact_cut(text: &str, max: usize) -> String {
    let end = text.char_indices().nth(max).map_or(text.len(), |(i, _)| i);
    let window = &text.as_bytes()[..text.len().min(end + WINDOW)];
    let mut out = String::new();
    let (mut copied, mut i) = (0, 0);
    while i < end {
        if let Some(hints) = may_start(&window[i..]) {
            for found in matches_at(window, i, &window[i.saturating_sub(BEHIND)..i], hints) {
                if found.suppressed {
                    continue;
                }
                // Secrets start and end on ASCII bytes, so both ends fall on character
                // boundaries. A token can start in the last characters of the one before it;
                // each is redacted on its own.
                if found.start > copied {
                    out.push_str(&text[copied..found.start]);
                }
                out.push_str(&found.redacted);
                copied = copied.max(found.start + found.len);
            }
        }
        i += 1;
    }
    if end > copied {
        out.push_str(&text[copied..end]);
    }
    if let Some((cut, _)) = out.char_indices().nth(max) {
        out.truncate(cut);
    }
    out
}

#[derive(Clone)]
struct Hit {
    id: &'static str,
    kind: &'static str,
    pattern: bool,
    line: u64,
    column: u64,
    redacted: String,
    fingerprint: String,
    key: String,
    /// A shell assignment that occupies a baseline slot without producing its own finding.
    suppressed: bool,
    /// How the text the secret was found in was decoded, outermost first (empty if it was not).
    decoded: Vec<&'static str>,
}

/// Most findings one file (or one git object) may add before the rest of it is not read, and most
/// one scan lists. A finding takes over a kilobyte, a made-up key in a file 20 bytes, so a file
/// of keys would otherwise take 80 times its size in memory.
const MAX_FILE_FINDINGS: usize = 100_000;
const MAX_FINDINGS: usize = 500_000;

/// Every valid token in the stream, read in fixed-size chunks so a file of any size uses the same
/// memory. Lines and columns (in bytes) are 1-based. A read error, or more than
/// `MAX_FILE_FINDINGS` tokens, ends the stream but keeps the tokens found before it.
fn scan_stream(reader: impl Read) -> (Vec<Hit>, Option<std::io::Error>) {
    scan_chunks(reader, CHUNK, 0)
}

/// Adds a hit for each secret found from `buf[at]` on, given `may_start`'s hints there; `at` is
/// at `line` and `column`. Kept out of `scan_chunks`' loop over every byte, which stays small.
#[inline(never)]
fn add_hits(
    buf: &[u8],
    at: usize,
    hints: (bool, bool),
    (line, column): (u64, u64),
    hits: &mut Vec<Hit>,
) {
    for found in matches_at(buf, at, &buf[at.saturating_sub(BEHIND)..at], hints) {
        // A secret found after a name starts later on, maybe on a later line.
        let (line, column) = advance(&buf[at..found.start], (line, column));
        hits.push(Hit {
            id: found.id,
            kind: found.kind,
            pattern: found.pattern,
            line,
            column,
            redacted: found.redacted,
            fingerprint: found.fingerprint,
            key: found.key,
            suppressed: found.suppressed,
            decoded: Vec::new(),
        });
    }
}

/// The next prefixed or pattern candidate before an Azure candidate or the chunk limit.
#[inline(never)]
fn next_start(buf: &[u8], from: usize, to: usize) -> Option<(usize, bool)> {
    (from..to).find_map(|i| {
        let rest = &buf[i..];
        let prefixed = prefixed_token(rest);
        (prefixed || patterns::may_start(rest)).then_some((i, prefixed))
    })
}

/// Azure signatures sit inside their keys. Search for their leading bytes using memchr,
/// then turn each exact signature into a candidate key start in the undecided range.
fn azure_starts(buf: &[u8], from: usize, to: usize) -> Vec<usize> {
    let mut candidates = Vec::new();
    if from == to {
        return candidates;
    }
    let start = (from + AZURE_32.1).min(buf.len());
    let end = (to + AZURE_64.1).min(buf.len());
    for i in memchr::memchr2_iter(b'+', b'A', &buf[start..end]) {
        let sig = start + i;
        if let Some(at) = azure_offset(&buf[sig..]).and_then(|offset| sig.checked_sub(offset)) {
            if (from..to).contains(&at) {
                candidates.push(at);
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    candidates
}

/// The line and column just after `text`, given those at its start.
fn advance(text: &[u8], (line, column): (u64, u64)) -> (u64, u64) {
    match text.iter().rposition(|&b| b == b'\n') {
        Some(last) => (
            line + text.iter().filter(|&&b| b == b'\n').count() as u64,
            (text.len() - last) as u64,
        ),
        None => (line, column + text.len() as u64),
    }
}

/// How many bytes already scanned are kept before the next ones: to look behind a start, and for
/// the decode layer's spans that start before them.
const KEPT: usize = if BEHIND > decode::MAX {
    BEHIND
} else {
    decode::MAX + 1
};
const _: () = assert!(decode::MAX < WINDOW);

/// `scan_stream` on text that `depth` decodes made (0 for a file's own bytes).
fn scan_chunks(
    mut reader: impl Read,
    size: usize,
    depth: usize,
) -> (Vec<Hit>, Option<std::io::Error>) {
    let mut chunk = vec![0; size];
    let mut buf = Vec::with_capacity(size + WINDOW);
    let (mut line, mut column) = (1, 1);
    let mut hits = Vec::new();
    // Secrets found in decoded spans, each with where its span ends.
    let mut decoded = Vec::new();
    // How many bytes at the start of `buf` were already scanned, where `buf` starts in the stream,
    // and the line and column of `buf[0]`.
    let (mut kept, mut base, mut origin) = (0, 0, (1, 1));
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return (merge(hits, decoded), Some(e)),
        };
        buf.extend_from_slice(&chunk[..n]);
        // A start is decided once a whole token's worth of bytes has arrived (or the stream ended).
        let limit = if n == 0 {
            buf.len()
        } else {
            buf.len().saturating_sub(WINDOW - 1)
        }
        .max(kept);
        // `line` and `column` are those of `buf[counted]`.
        let (mut from, mut counted) = (kept, kept);
        let mut azure = azure_starts(&buf, kept, limit).into_iter().peekable();
        loop {
            let until = azure.peek().copied().unwrap_or(limit);
            let (at, hints) = match next_start(&buf, from, until) {
                Some((at, prefixed)) => (at, (prefixed, false)),
                None => {
                    let Some(at) = azure.next() else { break };
                    (at, (prefixed_token(&buf[at..]), true))
                }
            };
            (line, column) = advance(&buf[counted..at], (line, column));
            add_hits(&buf, at, hints, (line, column), &mut hits);
            (from, counted) = (at + 1, at);
        }
        (line, column) = advance(&buf[counted..limit], (line, column));
        if depth < decode::DEPTH {
            add_decoded(&buf, (base, origin), kept..limit, depth, &mut decoded);
        }
        if n == 0 {
            return (merge(hits, decoded), None);
        }
        if hits.len() + decoded.len() > MAX_FILE_FINDINGS {
            let error =
                format!("over {MAX_FILE_FINDINGS} findings; the rest of it was not checked");
            return (merge(hits, decoded), Some(std::io::Error::other(error)));
        }
        let drop = limit - limit.min(KEPT);
        if drop > 0 {
            origin = place_before(&buf, drop, limit, (line, column), origin);
        }
        (kept, base) = (limit - drop, base + drop as u64);
        buf.drain(..drop);
    }
}

/// The line and column of `buf[at]`, given those of `buf[0]` (`origin`) and of `buf[end]`
/// (`place`), counted back from `end` so the bytes before `at` are read only on its own line.
fn place_before(
    buf: &[u8],
    at: usize,
    end: usize,
    place: (u64, u64),
    origin: (u64, u64),
) -> (u64, u64) {
    let tail = &buf[at..end];
    let lines = tail.iter().filter(|&&b| b == b'\n').count() as u64;
    if lines == 0 {
        return (place.0, place.1 - tail.len() as u64);
    }
    let column = match buf[..at].iter().rposition(|&b| b == b'\n') {
        Some(newline) => (at - newline) as u64,
        None => origin.1 + at as u64,
    };
    (place.0 - lines, column)
}

/// Adds a hit, with where its span ends, for each secret found in a decoded span that
/// `decode::spans` decides at `buf[from]`; `buf[0]` is at `base` in the stream and at `origin`.
/// A hit is placed at its span's start.
#[inline(never)]
fn add_decoded(
    buf: &[u8],
    (base, origin): (u64, (u64, u64)),
    from: std::ops::Range<usize>,
    depth: usize,
    decoded: &mut Vec<(Hit, (u64, u64))>,
) {
    let found: Vec<_> = decode::spans(buf, base, from.start, from.end)
        .into_iter()
        .filter_map(|span| {
            let size = span.text.len().clamp(1, CHUNK);
            let hits = scan_chunks(&span.text[..], size, depth + 1).0;
            (!hits.is_empty()).then_some((span, hits))
        })
        .collect();
    let mut ends: Vec<usize> = found.iter().flat_map(|(s, _)| [s.start, s.end]).collect();
    ends.sort_unstable();
    ends.dedup();
    let (mut at, mut place) = (0, origin);
    let places: Vec<_> = ends
        .iter()
        .map(|&end| {
            place = advance(&buf[at..end], place);
            at = end;
            place
        })
        .collect();
    let place = |i: usize| places[ends.binary_search(&i).unwrap_or_default()];
    for (span, hits) in found {
        let (start, end) = (place(span.start), place(span.end));
        for hit in hits {
            let mut how = vec![span.encoding.name()];
            how.extend(hit.decoded);
            let hit = Hit {
                line: start.0,
                column: start.1,
                decoded: how,
                ..hit
            };
            decoded.push((hit, end));
        }
    }
}

/// Keep decoded hits unless the same rule found a hit in the span or the secret was already
/// found elsewhere. Shell assignments use occurrence baselines, so keep distinct spans.
fn merge(mut hits: Vec<Hit>, decoded: Vec<(Hit, (u64, u64))>) -> Vec<Hit> {
    if hits.iter().any(|hit| hit.id == patterns::SHELL_TOKEN) {
        let specific: std::collections::HashSet<_> = hits
            .iter()
            .chain(decoded.iter().map(|(hit, _)| hit))
            .filter(|hit| hit.id != patterns::SHELL_TOKEN)
            .map(|hit| (hit.line, hit.column))
            .collect();
        for hit in &mut hits {
            hit.suppressed |=
                hit.id == patterns::SHELL_TOKEN && specific.contains(&(hit.line, hit.column));
        }
    }
    if decoded.is_empty() {
        return hits;
    }
    let visible = hits.iter().filter(|h| !h.suppressed);
    let mut keys: HashSet<_> = visible.clone().map(|h| h.key.clone()).collect();
    let mut places: Vec<_> = visible.map(|h| ((h.line, h.column), h.id)).collect();
    places.sort_unstable();
    for (hit, end) in decoded {
        let start = (hit.line, hit.column);
        let first = places.partition_point(|&(place, _)| place < start);
        let in_span = places[first..]
            .iter()
            .take_while(|&&(place, _)| place < end)
            .any(|&(_, id)| id == hit.id);
        if !in_span && (hit.id == patterns::SHELL_TOKEN || keys.insert(hit.key.clone())) {
            hits.push(hit);
        }
    }
    hits.sort_by_key(|h| (h.line, h.column));
    hits
}

/// What makes two findings in different versions the same one: the token (and, for a setting in a
/// file, its numbered fingerprint), the path and `found_in`.
type Place = (String, Option<String>, String, &'static str);

fn place(hit: &Hit, path: &str, found_in: &'static str) -> Place {
    let setting = found_in.is_empty()
        && [config::RULE.0, config::DOCKER_RULE.0, patterns::SHELL_TOKEN].contains(&hit.id);
    (
        hit.key.clone(),
        setting.then(|| hit.fingerprint.clone()),
        path.to_string(),
        found_in,
    )
}

#[derive(Default)]
struct Report {
    findings: Vec<Value>,
    files: u64,
    skipped: Vec<Value>,
    errors: Vec<Value>,
    config_notes: Vec<Value>,
    /// For a history scan: which version each finding is from, in commit order, and its place.
    order: Vec<(usize, Rc<Place>)>,
    /// For a history scan: the first version that has each token at each place, and how many
    /// findings it gave.
    first: HashMap<Rc<Place>, (usize, usize)>,
    /// How many findings an earlier version of the same place has replaced.
    replaced: usize,
    /// Files and folders (or file versions, in a git scan) left out by `--exclude`.
    excluded: u64,
    verified_only: bool,
    /// `MAX_FINDINGS` was reached and is named in `errors`.
    full: bool,
}

/// `--exclude` patterns, a small gitignore-like subset: each is a regex over a `/`-separated path
/// relative to the scan root (or the repository root for a git scan), and whether it matches
/// folders only (a trailing `/`).
#[derive(Default)]
pub struct Excludes(Vec<(regex::Regex, bool)>);

impl Excludes {
    /// `*` and `?` stay within one folder, `**` crosses folders. A pattern with a `/` other than
    /// a trailing one starts at the root; one without matches a name at any depth (so there `**`
    /// is the same as `*`). Empty and `.` folders in it are dropped (`./a//b` is `a/b`).
    fn add(&mut self, pattern: &str) -> Result<()> {
        let folders = pattern.ends_with('/');
        let anchored = pattern.trim_end_matches('/').contains('/');
        let body = pattern
            .split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect::<Vec<_>>()
            .join("/");
        if body.is_empty() {
            return Err(Error::usage("--exclude needs a PATTERN"));
        }
        let mut expression = String::from(if anchored { "^" } else { "(?:^|/)" });
        let mut chars = body.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '*' if anchored && chars.peek() == Some(&'*') => {
                    chars.next();
                    if chars.peek() == Some(&'/') {
                        chars.next();
                        expression.push_str("(?:.*/)?");
                    } else {
                        expression.push_str(".*");
                    }
                }
                '*' => expression.push_str("[^/]*"),
                '?' => expression.push_str("[^/]"),
                _ => expression.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
            }
        }
        expression.push('$');
        let regex = regex::Regex::new(&expression).map_err(|_| {
            Error::usage(format!("--exclude pattern too long: {}", redact(pattern)))
        })?;
        self.0.push((regex, folders));
        Ok(())
    }

    fn matches(&self, relative: &str, folder: bool) -> bool {
        self.0
            .iter()
            .any(|(regex, folders)| (folder || !folders) && regex.is_match(relative))
    }

    /// A file at `relative` in a git scan, or any folder above it, matches.
    fn file(&self, relative: &str) -> bool {
        self.git(relative, false)
    }

    /// A file (or, with `folder`, a folder) at `relative` in a git scan, or any folder above it,
    /// matches.
    fn git(&self, relative: &str, folder: bool) -> bool {
        !self.0.is_empty()
            && (relative
                .match_indices('/')
                .any(|(i, _)| self.matches(&relative[..i], true))
                || self.matches(relative, folder))
    }
}

fn shown(path: &Path) -> String {
    redact(&path.display().to_string())
}

pub(super) fn open(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    // Never block on a FIFO or follow a link swapped in after the walk looked.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(file)
}

fn scan_file(path: &Path, report: &mut Report) {
    let format = (!report.verified_only)
        .then(|| config::format(path))
        .flatten();
    let (hits, error) = match (open(path), format) {
        (Ok(file), Some(format)) => {
            let mut capture = config::Capture::default();
            let (mut hits, error) = scan_stream(capture.read(file));
            let checked = capture.check(format, &hits);
            hits.extend(checked.hits);
            if let Some(reason) = checked.incomplete {
                config_note(&shown(path), None, reason, checked.unknown, report);
            }
            (hits, error)
        }
        (Ok(file), None) => scan_stream(file),
        (Err(error), _) => (Vec::new(), Some(error)),
    };
    record(&shown(path), None, 0, hits, error, report);
}

/// Adds one file's findings, and either counts it as scanned or lists its read error.
fn record(
    path: &str,
    commit: Option<&Value>,
    seq: usize,
    hits: Vec<Hit>,
    error: Option<std::io::Error>,
    report: &mut Report,
) {
    add_findings(path, commit, seq, hits, report);
    match error {
        None => report.files += 1,
        Some(error) => record_error(path, commit, error, report),
    }
}

fn config_note(
    path: &str,
    commit: Option<&Value>,
    reason: &str,
    unknown: bool,
    report: &mut Report,
) {
    if unknown {
        record_error(
            path,
            commit,
            std::io::Error::other(format!(
                "{reason}; credential-like assignment could not be checked"
            )),
            report,
        );
        return;
    }
    let mut entry = json!({"path": path, "reason": reason});
    if let Some(commit) = commit {
        entry["commit"] = commit.clone();
    }
    report.config_notes.push(entry);
}

fn record_error(path: &str, commit: Option<&Value>, error: std::io::Error, report: &mut Report) {
    let mut entry = json!({"path": path, "error": redact(&error.to_string())});
    if let Some(commit) = commit {
        entry["commit"] = commit.clone();
    }
    report.errors.push(entry);
}

fn number_occurrences<'a>(hits: impl Iterator<Item = &'a mut Hit>) {
    let mut counts = HashMap::new();
    for hit in hits {
        // A raw assignment and a decoded one cannot take each other's baseline slots.
        let name = if hit.id == patterns::SHELL_TOKEN {
            let encoding = hit.decoded.join(" then ");
            format!("shell:{}:{encoding}", hit.fingerprint)
        } else {
            hit.fingerprint.clone()
        };
        let count = counts.entry(name.clone()).or_insert(0usize);
        *count += 1;
        hit.fingerprint = fingerprint(format!("{name}:{count}").as_bytes());
    }
}

/// `commit` is set for a history scan (null for an object no commit has), and `seq` is where this
/// version appears in commit order.
fn add_findings(
    path: &str,
    commit: Option<&Value>,
    seq: usize,
    hits: Vec<Hit>,
    report: &mut Report,
) {
    add_at(("", path), commit, seq, false, hits, report);
}

/// `again` is set for a second look at a version, which adds only tokens not yet found there.
fn add_at(
    (found_in, path): (&'static str, &str),
    commit: Option<&Value>,
    seq: usize,
    again: bool,
    mut hits: Vec<Hit>,
    report: &mut Report,
) {
    if hits.iter().any(|hit| hit.id == patterns::SHELL_TOKEN) {
        let config_places: HashSet<_> = hits
            .iter()
            .filter(|hit| hit.id == config::RULE.0)
            .map(|hit| (hit.line, hit.column))
            .collect();
        number_occurrences(
            hits.iter_mut()
                .filter(|hit| hit.id == patterns::SHELL_TOKEN),
        );
        hits.retain(|hit| {
            hit.id != patterns::SHELL_TOKEN
                || (!hit.suppressed && !config_places.contains(&(hit.line, hit.column)))
        });
    }
    // A token an earlier version already has at this place is no new finding, so it does not count
    // toward the limit. Two in the same version (two lines of one file) both do.
    if commit.is_some() {
        hits.retain(|hit| {
            let first = report.first.get(&place(hit, path, found_in));
            first.is_none_or(|&(first, _)| !again && seq <= first)
        });
    }
    let room = MAX_FINDINGS - (report.findings.len() - report.replaced);
    if hits.len() > room {
        hits.truncate(room);
        if !std::mem::replace(&mut report.full, true) {
            let error =
                format!("over {MAX_FINDINGS} findings; the ones from here on are not listed");
            record_error(path, commit, std::io::Error::other(error), report);
        }
    }
    for hit in hits {
        let mut finding = json!({
            "rule": hit.id,
            "kind": hit.kind,
            "confidence": if hit.pattern { "pattern" } else { "verified" },
            "path": path,
            "line": hit.line,
            "column": hit.column,
            "redacted": hit.redacted,
            "fingerprint": hit.fingerprint,
        });
        if !hit.decoded.is_empty() {
            finding["decoded"] = json!(hit.decoded.join(" then "));
        }
        if let Some(commit) = commit {
            finding["commit"] = commit.clone();
            let place = Rc::new(place(&hit, path, found_in));
            let first = report.first.entry(place.clone()).or_insert((seq, 0));
            // Versions are not read in commit order: a copy is read with its original.
            if seq < first.0 {
                report.replaced += first.1;
                *first = (seq, 0);
            }
            first.1 += 1;
            report.order.push((seq, place));
        }
        if !found_in.is_empty() {
            finding["found_in"] = json!(found_in);
        }
        report.findings.push(finding);
    }
    if report.replaced >= MAX_FINDINGS {
        first_per_path(report);
    }
}

/// Puts history findings in commit order and keeps, for each token and path, only those from the
/// first version that has it there, so a token kept through later edits, or brought back to a
/// path by a later copy, is one finding at the commit where it first appeared at that path.
fn first_per_path(report: &mut Report) {
    let order = std::mem::take(&mut report.order);
    let findings = std::mem::take(&mut report.findings);
    let mut kept: Vec<_> = order.into_iter().zip(findings).collect();
    kept.retain(|((seq, place), _)| report.first[place].0 == *seq);
    kept.sort_by_key(|((seq, _), _)| *seq);
    (report.order, report.findings) = kept.into_iter().unzip();
    report.replaced = 0;
}

/// Adds findings from something other than a file's content: `found_in` is `name` (a file or
/// folder name), `commit-message`, `ref-name` or `tag-message`. They come after content findings.
fn add_other(
    found_in: &'static str,
    path: &str,
    commit: &Value,
    (hits, error): (Vec<Hit>, Option<std::io::Error>),
    report: &mut Report,
) {
    let at = (found_in, path);
    add_at(at, Some(commit), usize::MAX, false, hits, report);
    if let Some(error) = error {
        record_error(path, Some(commit), error, report);
    }
}

fn scan_text(text: &[u8]) -> (Vec<Hit>, Option<std::io::Error>) {
    scan_chunks(text, text.len().clamp(1, CHUNK), 0)
}

/// A symbolic link, or on Windows any reparse point such as a junction.
pub(super) fn link(kind: fs::FileType, path: &Path) -> bool {
    kind.is_symlink() || (cfg!(windows) && input::linked(path))
}

/// Git's object store: compressed, so a byte scan finds nothing there; history is its own scan.
fn git_objects(path: &Path) -> bool {
    let is = |name: Option<&std::ffi::OsStr>, want: &str| {
        name.and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(want))
    };
    is(path.file_name(), "objects") && is(path.parent().and_then(Path::file_name), ".git")
}

/// Other projects' files the user cannot fix: the folders `vorda iac` skips, plus installed
/// Python packages. Listed as skipped in a folder walk; checked when named as a PATH.
fn vendored(path: &Path) -> bool {
    path.file_name().is_some_and(|name| {
        super::iac::VENDORED
            .iter()
            .chain(&["site-packages", "dist-packages"])
            .any(|v| name == *v)
    })
}

const VENDORED_REASON: &str = "vendored folder (pass it as a PATH to check it)";

/// Depth-first and in name order, without recursion so a deep tree cannot exhaust the stack.
/// `others` holds the real path of every other root walked on its own, which this walk skips.
fn walk(root: &Path, others: &[PathBuf], excludes: &Excludes, report: &mut Report) {
    let real = match others.is_empty() {
        true => None,
        false => fs::canonicalize(root).ok(),
    };
    // Entries still to visit, the next one last; a folder is replaced by its sorted contents.
    let mut pending = vec![(
        root.to_path_buf(),
        fs::symlink_metadata(root).map(|m| m.file_type()),
    )];
    while let Some((path, kind)) = pending.pop() {
        // Folders above an entry were checked before it was listed, so only its own path is.
        if path != root && (!others.is_empty() || !excludes.0.is_empty()) {
            let relative = path.strip_prefix(root).unwrap_or(&path);
            if real
                .as_ref()
                .is_some_and(|r| others.contains(&r.join(relative)))
            {
                continue;
            }
            if !excludes.0.is_empty() {
                let relative = relative
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                let folder = kind.as_ref().is_ok_and(|k| k.is_dir() && !link(*k, &path));
                if excludes.matches(&relative, folder) {
                    report.excluded += 1;
                    continue;
                }
            }
        }
        match kind {
            Ok(kind) if link(kind, &path) => report
                .skipped
                .push(json!({"path": shown(&path), "reason": "symbolic link"})),
            Ok(kind) if kind.is_dir() => {
                if path != root && git_objects(&path) {
                    continue;
                }
                if path != root && vendored(&path) {
                    report
                        .skipped
                        .push(json!({"path": shown(&path), "reason": VENDORED_REASON}));
                    continue;
                }
                match fs::read_dir(&path)
                    .and_then(|entries| entries.collect::<std::io::Result<Vec<_>>>())
                {
                    Ok(mut entries) => {
                        entries.sort_by_cached_key(fs::DirEntry::file_name);
                        pending.extend(entries.iter().rev().map(|e| (e.path(), e.file_type())));
                    }
                    Err(error) => report
                        .errors
                        .push(json!({"path": shown(&path), "error": redact(&error.to_string())})),
                }
            }
            Ok(kind) if kind.is_file() => scan_file(&path, report),
            Ok(_) => report
                .skipped
                .push(json!({"path": shown(&path), "reason": "not a regular file"})),
            Err(error) => report
                .errors
                .push(json!({"path": shown(&path), "error": redact(&error.to_string())})),
        }
    }
}

/// Scans each root (a folder or a file) and returns the result object.
fn scan(roots: &[PathBuf], excludes: &Excludes, verified_only: bool) -> Result<Value> {
    let mut is_dir = Vec::with_capacity(roots.len());
    for root in roots {
        let problem = match fs::symlink_metadata(root) {
            Ok(meta) if link(meta.file_type(), root) => "symbolic link".to_string(),
            Ok(meta) if meta.is_dir() || meta.is_file() => {
                is_dir.push(meta.is_dir());
                continue;
            }
            Ok(_) => "not a regular file or folder".to_string(),
            Err(e) if e.kind() == ErrorKind::NotFound => "file or folder not found".to_string(),
            Err(e) => redact(&e.to_string()),
        };
        return Err(Error::new(format!(
            "{}: {problem}; nothing was scanned",
            shown(root)
        )));
    }
    // A root inside another one (`./a` and `a`, or `a` and `a/b`) is scanned once, as part of
    // the outer one, or the first one given when they are the same folder. One under the outer
    // root's `.git/objects` or a vendored folder is scanned on its own, as the outer walk skips
    // that folder. With
    // `--exclude`, one strictly inside another is scanned on its own too, so it is never left out
    // and its patterns match from it; the outer walk skips it.
    let apart = !excludes.0.is_empty();
    let real: Vec<_> = roots.iter().map(|r| fs::canonicalize(r).ok()).collect();
    let inner = |i: usize| {
        real.iter()
            .enumerate()
            .any(|(j, outer)| match (&real[i], outer) {
                (Some(path), Some(outer)) => {
                    let mut dirs = path
                        .ancestors()
                        .take_while(|a| a != outer)
                        .skip(usize::from(!is_dir[i]));
                    path.starts_with(outer)
                        && (path != outer || j < i)
                        && (!apart || path == outer)
                        // The outer walk skips `.git/objects` and vendored folders, so a root in
                        // one (or a vendored folder itself, not a regular file of that name) is
                        // walked on its own.
                        && !dirs.any(|a| git_objects(a) || vendored(a))
                }
                _ => false,
            })
    };
    let walked: Vec<usize> = (0..roots.len()).filter(|&i| !inner(i)).collect();
    let mut report = Report {
        verified_only,
        ..Report::default()
    };
    for &i in &walked {
        let others: Vec<PathBuf> = walked
            .iter()
            .filter(|&&j| j != i)
            .filter_map(|&j| real[j].clone())
            .collect();
        walk(&roots[i], &others, excludes, &mut report);
    }
    Ok(finish(report))
}

fn finish(report: Report) -> Value {
    let mut result = json!({
        "status": null,
        "findings": report.findings,
        "files_scanned": report.files,
        "excluded": report.excluded,
        "skipped": report.skipped,
        "errors": report.errors,
        "config_notes": report.config_notes,
    });
    result["status"] = json!(status(&result));
    result
}

/// Findings win, as in scan: a found token is certain even if other files went unread. A
/// finding a baseline accepts does not count.
fn status(result: &Value) -> &'static str {
    let list = |key: &str| {
        result[key]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
    };
    if list("findings").iter().any(|f| f["accepted"] != true) {
        "secrets-found"
    } else if !list("errors").is_empty() {
        "unknown"
    } else {
        "no-secrets-found"
    }
}

const BASELINE: baseline::Kind = baseline::Kind {
    schema: "vorda-secrets-baseline/v1",
    name: "secrets",
    status,
};

/// Read-only git plumbing: no pager, hooks or file-system monitor, no locks taken, no lazy fetch
/// of missing objects in a partial clone (and, for git older than 2.44, which ignores
/// `GIT_NO_LAZY_FETCH`, no transport protocol allowed at all), and replace refs ignored. What
/// the repository's own files say about its history is not believed either: a graft file or a
/// written commit-graph can name other parents than the commits do and so leave commits out, and
/// a log output encoding can garble messages. The caller's `GIT_DIR` and `GIT_INDEX_FILE` are
/// kept, so in a pre-commit hook it reads the index being committed.
fn git(args: &[&str]) -> Command {
    let mut command = Command::new("git");
    let nothing = if cfg!(windows) { "NUL" } else { "/dev/null" };
    command
        .args(["--no-pager", "-c", "core.fsmonitor=false"])
        .args(["-c", "core.commitGraph=false"])
        .args(["-c", "i18n.logOutputEncoding=UTF-8", "-c"])
        .arg(format!("core.hooksPath={nothing}"))
        .args(args)
        .env("GIT_GRAFT_FILE", nothing)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "none")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::piped());
    command
}

fn no_git(error: std::io::Error) -> Error {
    Error::new(format!(
        "could not run git: {}; nothing was scanned",
        redact(&error.to_string())
    ))
}

/// Runs a git command to completion; a failure stops the run with git's error line.
fn git_output(args: &[&str]) -> Result<Option<Vec<u8>>> {
    let output = git(args).stdout(Stdio::piped()).output().map_err(no_git)?;
    if output.status.success() {
        return Ok(Some(output.stdout));
    }
    if output.status.code() == Some(1) && output.stderr.is_empty() {
        return Ok(None);
    }
    Err(git_failed(&output.stderr))
}

fn git_failed(stderr: &[u8]) -> Error {
    let message = String::from_utf8_lossy(stderr);
    // The cause, not a warning printed before it.
    let message = message
        .lines()
        .find(|line| line.starts_with("fatal:") || line.starts_with("error:"))
        .or_else(|| message.lines().next())
        .unwrap_or("git failed")
        .trim();
    Error::new(format!("{}; nothing was scanned", redact(message)))
}

/// Runs a git command and hands each `end`-terminated record of its output to `each` as it
/// arrives, so git's output is never buffered whole. A failure stops the run.
fn git_records(args: &[&str], end: u8, each: impl FnMut(&[u8])) -> Result<()> {
    git_records_of(String::new(), args, end, each)
}

/// `git_records` for a command that reads `input`.
fn git_records_of(
    input: String,
    args: &[&str],
    end: u8,
    mut each: impl FnMut(&[u8]),
) -> Result<()> {
    let mut child = git(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(no_git)?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    // Written from another thread so a full output pipe cannot block it. If git stops reading, its
    // exit status tells.
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let mut stderr = child.stderr.take().expect("piped stderr");
    // Drained on its own thread so a chatty stderr cannot block the output.
    let errors = std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = stderr.read_to_end(&mut text);
        text
    });
    let mut out = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut record = Vec::new();
    let read = loop {
        record.clear();
        match out.read_until(end, &mut record) {
            Ok(0) => break Ok(()),
            Ok(_) => each(record.strip_suffix(&[end]).unwrap_or(&record)),
            Err(error) => break Err(error),
        }
    };
    drop(out);
    let _ = writer.join();
    let status = child.wait().map_err(no_git)?;
    let stderr = errors.join().unwrap_or_default();
    if !status.success() {
        return Err(git_failed(&stderr));
    }
    read.map_err(no_git)
}

/// Scans the staged copy of every file the next commit would add or change, in the repository
/// around the current folder. Paths are relative to the repository root.
fn scan_staged(excludes: &Excludes, verified_only: bool) -> Result<Value> {
    // Before the first commit, everything staged is new.
    let base = match git_output(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])? {
        Some(head) => head,
        None => git_output(&["hash-object", "-t", "tree", "--stdin"])?.unwrap_or_default(),
    };
    let base = String::from_utf8_lossy(&base).trim().to_string();
    let diff = git_output(&[
        "diff-index",
        "--cached",
        "--raw",
        "-z",
        "--no-renames",
        "--no-abbrev",
        "--ita-invisible-in-index",
        &base,
        "--",
    ])?
    .unwrap_or_default();
    let mut report = Report {
        verified_only,
        ..Report::default()
    };
    let mut blobs = Vec::new();
    // Each change is `:MODE MODE OBJECT OBJECT STATUS` then the path, both NUL-terminated.
    let mut fields = diff.split(|&b| b == 0);
    while let (Some(meta), Some(path)) = (fields.next(), fields.next()) {
        let meta = String::from_utf8_lossy(meta);
        let raw = String::from_utf8_lossy(path);
        let path = redact(&raw);
        let parts: Vec<&str> = meta.split(' ').collect();
        let [_, mode, _, object, status] = parts[..] else {
            continue;
        };
        match (status, mode) {
            ("D", _) => {}
            _ if excludes.file(&raw) => report.excluded += 1,
            ("U", _) => report
                .skipped
                .push(json!({"path": path, "reason": "unresolved conflict"})),
            (_, "160000") => report
                .skipped
                .push(json!({"path": path, "reason": "submodule"})),
            _ => blobs.push(Blob {
                path,
                format: config::format(Path::new(&*raw)),
                object: object.to_string(),
                commit: None,
                seq: 0,
                also: Vec::new(),
            }),
        }
    }
    if !blobs.is_empty() {
        read_blobs(&blobs, &mut report)?;
    }
    Ok(finish(report))
}

/// Scans every file version reachable from any branch, tag or other ref, each object once, in
/// the repository around the current folder. Commits are read oldest first, so a token is
/// reported at the first commit that has it at each path. Memory grows with the number of
/// (version, path) pairs listed, not with file sizes.
fn scan_history(excludes: &Excludes, verified_only: bool) -> Result<Value> {
    let mut report = Report {
        verified_only,
        ..Report::default()
    };
    // Commits before the shallow boundary are not here, so the result cannot be clean.
    if git_output(&["rev-parse", "--is-shallow-repository"])?
        .is_some_and(|out| out.starts_with(b"true"))
    {
        report.errors.push(json!({
            "path": ".",
            "error": "shallow clone; older commits are not in this repository",
        }));
    }
    // Each commit's changes against its first parent (all files for a root commit) hold every
    // version in its tree that is new, including a merge's own changes.
    // Each object's place in `blobs`.
    let mut listed = HashMap::new();
    let mut blobs = Vec::new();
    let mut commit = Value::Null;
    // A commit id, then for each change `:MODE MODE OBJECT OBJECT STATUS` and the path, all
    // NUL-terminated; each commit id after the first starts with a newline.
    let mut change: Option<String> = None;
    // Each version's place in commit order, at each path it appears at.
    let mut seq = 0;
    // Each file and folder path seen, and the tokens in names, at the first commit that has them.
    let mut seen = std::collections::HashSet::new();
    let mut names = Vec::new();
    // Objects seen only at excluded paths so far, so the object listing below skips them.
    let mut left_out = std::collections::HashSet::new();
    git_records(
        &[
            "log",
            "--all",
            "--date-order",
            "--reverse",
            "--root",
            "--diff-merges=first-parent",
            "--raw",
            "-z",
            "--no-renames",
            "--no-relative",
            "--no-abbrev",
            "--format=%H",
            // Signature checks would run the repository's configured gpg program.
            "--no-show-signature",
        ],
        0,
        |field| {
            if let Some(meta) = change.take() {
                // `field` is the path this change is at. Each folder above it and the file itself
                // are checked once, by their own name.
                let ends = field.iter().enumerate().filter(|(_, &b)| b == b'/');
                for end in ends.map(|(i, _)| i).chain([field.len()]) {
                    let prefix = &field[..end];
                    // A name --exclude leaves out is not checked: the file itself, or a folder. This
                    // comes first, so a path left out as a folder can still be checked as a file.
                    if excludes.git(&String::from_utf8_lossy(prefix), end < field.len()) {
                        continue;
                    }
                    if !seen.insert(prefix.to_vec()) {
                        continue;
                    }
                    let start = prefix.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
                    let (mut hits, error) = scan_text(&prefix[start..]);
                    if hits.is_empty() {
                        continue;
                    }
                    for hit in &mut hits {
                        if hit.line == 1 {
                            hit.column += start as u64;
                        }
                    }
                    names.push((
                        redact(&String::from_utf8_lossy(prefix)),
                        commit.clone(),
                        (hits, error),
                    ));
                }
                let parts: Vec<&str> = meta.split(' ').collect();
                if let [_, mode, _, object, status] = parts[..] {
                    if status != "D" && mode != "160000" {
                        let raw = String::from_utf8_lossy(field);
                        if excludes.file(&raw) {
                            report.excluded += 1;
                            left_out.insert(object.to_string());
                            return;
                        }
                        let path = redact(&raw);
                        let format = config::format(Path::new(&*raw));
                        seq += 1;
                        match listed.get(object) {
                            // The same content at another path, such as a copy or a rename.
                            Some(&at) => {
                                let blob: &mut Blob = &mut blobs[at];
                                blob.also.push((path, commit.clone(), seq, format));
                            }
                            None => {
                                listed.insert(object.to_string(), blobs.len());
                                blobs.push(Blob {
                                    path,
                                    format,
                                    object: object.to_string(),
                                    commit: Some(commit.clone()),
                                    seq,
                                    also: Vec::new(),
                                });
                            }
                        }
                    }
                }
                return;
            }
            let field = field.strip_prefix(b"\n").unwrap_or(field);
            if field.starts_with(b":") {
                change = Some(String::from_utf8_lossy(field).into_owned());
            } else if !field.is_empty() && field.iter().all(u8::is_ascii_hexdigit) {
                commit = json!(String::from_utf8_lossy(field));
            }
        },
    )?;
    // Every reachable object, to add file objects no commit has, such as those in a tree a tag
    // points at (shown by their object ids). `?` marks one missing from the repository. Not
    // filtered to file objects: that filter also hides a missing tree under a tagged tree. The
    // rest stream into a type check that keeps file objects.
    let mut types = FileObjects::start()?;
    git_records(
        &[
            "rev-list",
            "--all",
            "--objects",
            "--no-object-names",
            "--missing=print",
        ],
        b'\n',
        |line| {
            let line = String::from_utf8_lossy(line);
            match line.strip_prefix('?') {
                // A missing file object a commit has is reported with that commit when read.
                Some(object) if !listed.contains_key(object) && !left_out.contains(object) => {
                    record(
                        object,
                        Some(&Value::Null),
                        usize::MAX,
                        Vec::new(),
                        Some(std::io::Error::other(
                            "git object missing from the repository",
                        )),
                        &mut report,
                    )
                }
                None if !listed.contains_key(&*line) && !left_out.contains(&*line) => {
                    types.check(&line)
                }
                _ => {}
            }
        },
    )?;
    for object in types.finish()? {
        listed.insert(object.clone(), blobs.len());
        blobs.push(Blob {
            path: object.clone(),
            format: None,
            object,
            commit: Some(Value::Null),
            seq: usize::MAX,
            also: Vec::new(),
        });
    }
    if !blobs.is_empty() {
        read_blobs(&blobs, &mut report)?;
    }
    for (path, commit, hits) in names {
        add_other("name", &path, &commit, hits, &mut report);
    }
    commit_messages(&mut report)?;
    refs_and_tag_messages(&mut report)?;
    first_per_path(&mut report);
    Ok(finish(report))
}

/// Checks the message of every commit reachable from any ref, oldest first. Each finding's path
/// is its commit id. `git log -z` ends each commit with a NUL. Git shows a message only up to a
/// NUL byte in it (git refuses to make such a commit, but one can be built by hand), so the rest
/// of such a message is not checked (and named if its commit names an encoding).
fn commit_messages(report: &mut Report) -> Result<()> {
    let mut encoded = Vec::new();
    git_records(
        &[
            "log",
            "--all",
            "--date-order",
            "--reverse",
            "--format=%H%n%e%n%B",
            "-z",
            "--no-show-signature",
        ],
        0,
        |record| {
            let mut parts = record.splitn(3, |&b| b == b'\n');
            let (Some(id), Some(encoding), Some(message)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return;
            };
            let id = String::from_utf8_lossy(id).into_owned();
            let found = scan_text(message);
            add_other("commit-message", &id, &json!(id), found, report);
            if !encoding.is_empty() {
                encoded.push(id);
            }
        },
    )?;
    stored_messages(&encoded, report)
}

/// Checks the messages of these commits, which name an encoding, once more as they are stored.
/// Git converts such a message to UTF-8 from whatever encoding the commit names, right or wrong,
/// which can turn a token into other characters. Only what the converted message did not show is
/// added.
fn stored_messages(commits: &[String], report: &mut Report) -> Result<()> {
    if commits.is_empty() {
        return Ok(());
    }
    let list = commits.join("\n") + "\n";
    // Git converts the whole commit, so an encoding that does not keep ASCII (EBCDIC, UTF-16) also
    // garbles its first line, `tree` and an id. Git then takes the first empty line it can make out
    // for the end of the header and shows only what follows, if anything. It also stops at a NUL,
    // which a message in UTF-16 is full of.
    let mut readable = Vec::new();
    git_records_of(
        list.clone(),
        &[
            "log",
            "--stdin",
            "--no-walk=unsorted",
            "--format=raw",
            "-z",
            "--no-color",
            "--no-show-signature",
        ],
        0,
        |record| {
            let first = record.split(|&b| b == b'\n').nth(1);
            readable.push(first.is_some_and(|line| line.starts_with(b"tree ")));
        },
    )?;
    let mut read = 0;
    let mut child = git(&["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(no_git)?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    // Written from another thread so a full output pipe cannot block the list.
    let writer = std::thread::spawn(move || stdin.write_all(list.as_bytes()));
    let mut out = BufReader::new(child.stdout.take().expect("piped stdout"));
    for (id, readable) in commits.iter().zip(&readable) {
        let mut header = String::new();
        let _ = out.read_line(&mut header);
        let size = header.trim_end().rsplit_once(' ');
        let Some(size) = size.and_then(|(_, size)| size.parse::<u64>().ok()) else {
            break;
        };
        let mut object = Vec::new();
        let _ = (&mut out).take(size).read_to_end(&mut object);
        if object.len() as u64 != size || out.read_exact(&mut [0]).is_err() {
            break;
        }
        // The message starts after the first empty line.
        let start = object.windows(2).position(|pair| pair == b"\n\n");
        let mut message = object.split_off(start.map_or(object.len(), |at| at + 2));
        let commit = json!(id);
        if message.contains(&0) || (!readable && std::str::from_utf8(&message).is_err()) {
            let error = "git cannot convert all of this message from the encoding its commit names; it could not be checked";
            record_error(id, Some(&commit), std::io::Error::other(error), report);
        }
        // The second time without the escape sequences that switch character sets in encodings such
        // as ISO-2022-JP, whose last letter would otherwise be read as part of the token.
        for _ in 0..2 {
            let (hits, error) = scan_text(&message);
            let path = ("commit-message", id.as_str());
            add_at(path, Some(&commit), usize::MAX, true, hits, report);
            if let Some(error) = error {
                record_error(id, Some(&commit), error, report);
            }
            if !blank_escapes(&mut message) {
                break;
            }
        }
        read += 1;
    }
    drop(out);
    let _ = writer.join();
    let _ = child.wait();
    if read < commits.len() {
        return Err(Error::new(
            "git failed while reading commit messages; the scan is not complete",
        ));
    }
    Ok(())
}

/// Writes spaces over each escape sequence (ESC, any of space to `/`, then one more character) and
/// returns whether there were any.
fn blank_escapes(text: &mut [u8]) -> bool {
    let (mut found, mut i) = (false, 0);
    while let Some(at) = text[i..].iter().position(|&b| b == 0x1b) {
        found = true;
        i += at;
        let middle = text[i + 1..]
            .iter()
            .take_while(|b| (b' '..=b'/').contains(b));
        let end = (i + 2 + middle.count()).min(text.len());
        text[i..end].fill(b' ');
        i = end;
    }
    found
}

/// Checks the name of every ref (branches, tags, remote branches, the stash, notes) and the
/// message of each annotated tag a ref points at. Each finding's path is the ref's name. Ref names
/// cannot hold a NUL, and git shows a tag message only up to a NUL byte in it.
fn refs_and_tag_messages(report: &mut Report) -> Result<()> {
    // Per ref: its object type, its name and (for a tag) its message, each ending with a NUL; each
    // ref after the first starts with a newline.
    let mut fields: Vec<Vec<u8>> = Vec::new();
    git_records(
        &[
            "for-each-ref",
            "--format=%(objecttype)%00%(refname)%00%(if:equals=tag)%(objecttype)%(then)%(contents)%(end)%00",
        ],
        0,
        |record| {
            let record = match fields.is_empty() {
                true => record.strip_prefix(b"\n").unwrap_or(record),
                false => record,
            };
            fields.push(record.to_vec());
            if let [kind, name, message] = &fields[..] {
                let path = redact(&String::from_utf8_lossy(name));
                add_other("ref-name", &path, &Value::Null, scan_text(name), report);
                if kind == b"tag" {
                    add_other("tag-message", &path, &Value::Null, scan_text(message), report);
                }
                fields.clear();
            }
        },
    )
}

/// A `git cat-file --batch-check` fed object ids as they arrive, which keeps the file objects
/// (the rest are commits, trees and tags), in order. Its output is read on another thread, so
/// neither pipe can fill and block.
struct FileObjects {
    child: std::process::Child,
    input: Option<std::io::BufWriter<std::process::ChildStdin>>,
    found: std::thread::JoinHandle<Vec<String>>,
}

impl FileObjects {
    fn start() -> Result<Self> {
        let mut child = git(&["cat-file", "--batch-check=%(objecttype) %(objectname)"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(no_git)?;
        let input = std::io::BufWriter::new(child.stdin.take().expect("piped stdin"));
        let out = BufReader::new(child.stdout.take().expect("piped stdout"));
        let found = std::thread::spawn(move || {
            out.lines()
                .map_while(std::result::Result::ok)
                .filter_map(|line| line.strip_prefix("blob ").map(str::to_string))
                .collect()
        });
        Ok(Self {
            child,
            input: Some(input),
            found,
        })
    }

    /// A failed write means git stopped; `finish` then reports it.
    fn check(&mut self, object: &str) {
        if let Some(input) = &mut self.input {
            if writeln!(input, "{object}").is_err() {
                self.input = None;
            }
        }
    }

    fn finish(mut self) -> Result<Vec<String>> {
        let complete = self
            .input
            .take()
            .is_some_and(|mut input| input.flush().is_ok());
        let found = self.found.join().unwrap_or_default();
        let status = self.child.wait().map_err(no_git)?;
        if !complete || !status.success() {
            return Err(Error::new(
                "git cat-file failed while listing objects; nothing was scanned",
            ));
        }
        Ok(found)
    }
}

/// A file object to read from git: the path shown for it, its id, for a history scan the commit
/// that first has it and its place in commit order, and each later place it appears at.
struct Blob {
    path: String,
    format: Option<config::Format>,
    object: String,
    commit: Option<Value>,
    seq: usize,
    also: Vec<(String, Value, usize, Option<config::Format>)>,
}

/// Streams each object through the detector with one `git cat-file --batch`, so a blob of any
/// size uses the same memory.
fn read_blobs(blobs: &[Blob], report: &mut Report) -> Result<()> {
    let mut child = git(&["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(no_git)?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let list: String = blobs
        .iter()
        .map(|blob| format!("{}\n", blob.object))
        .collect();
    // Written from another thread so a full output pipe cannot block the list.
    let writer = std::thread::spawn(move || stdin.write_all(list.as_bytes()));
    let mut out = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut blobs = blobs.iter();
    let stopped = || std::io::Error::other("git stopped before this file");
    for blob in blobs.by_ref() {
        let unread = |error: std::io::Error, report: &mut Report| {
            record(
                &blob.path,
                blob.commit.as_ref(),
                blob.seq,
                Vec::new(),
                Some(error),
                report,
            )
        };
        let mut header = String::new();
        if out.read_line(&mut header).unwrap_or(0) == 0 {
            unread(stopped(), report);
            break;
        }
        let size = match header.trim_end().rsplit_once(' ') {
            Some((kind, size)) if kind.ends_with(" blob") => size.parse::<u64>().ok(),
            _ => None,
        };
        let Some(size) = size else {
            let error = if header.trim_end().ends_with(" missing") {
                "git object missing from the repository"
            } else {
                "not a file object"
            };
            unread(std::io::Error::other(error), report);
            continue;
        };
        let mut content = (&mut out).take(size);
        let mut capture = (!report.verified_only
            && (blob.format.is_some() || blob.also.iter().any(|other| other.3.is_some())))
        .then(config::Capture::default);
        let (mut hits, error) = match capture.as_mut() {
            Some(capture) => scan_stream(capture.read(&mut content)),
            None => scan_stream(&mut content),
        };
        // What the scan left unread, so the next object starts at its own header.
        let _ = std::io::copy(&mut content, &mut std::io::sink());
        let complete = content.limit() == 0 && out.read_exact(&mut [0]).is_ok();
        let copies = (!blob.also.is_empty()).then(|| hits.clone());
        let mut config_hits = HashMap::new();
        if let Some(capture) = &capture {
            let formats = blob
                .format
                .into_iter()
                .chain(blob.also.iter().filter_map(|other| other.3));
            for format in formats {
                config_hits
                    .entry(format)
                    .or_insert_with(|| capture.check(format, &hits));
            }
            if let Some(format) = blob.format {
                hits.extend(config_hits[&format].hits.iter().cloned());
            }
        }
        if let Some(reason) = blob
            .format
            .and_then(|format| config_hits.get(&format))
            .and_then(|checked| checked.incomplete)
        {
            config_note(
                &blob.path,
                blob.commit.as_ref(),
                reason,
                config_hits[&blob.format.unwrap()].unknown,
                report,
            );
        }
        record(
            &blob.path,
            blob.commit.as_ref(),
            blob.seq,
            hits,
            error.or_else(|| {
                (!complete).then(|| std::io::Error::other("git stopped partway through this file"))
            }),
            report,
        );
        for (path, commit, seq, format) in &blob.also {
            let mut hits = copies.clone().unwrap_or_default();
            if let Some(extra) = format.and_then(|format| config_hits.get(&format)) {
                hits.extend(extra.hits.iter().cloned());
                if let Some(reason) = extra.incomplete {
                    config_note(path, Some(commit), reason, extra.unknown, report);
                }
            }
            add_findings(path, Some(commit), *seq, hits, report);
        }
        if !complete {
            break;
        }
    }
    for blob in blobs {
        record(
            &blob.path,
            blob.commit.as_ref(),
            blob.seq,
            Vec::new(),
            Some(stopped()),
            report,
        );
    }
    drop(out);
    let _ = writer.join();
    let _ = child.wait();
    Ok(())
}

/// `text` made safe to print as part of one line: control characters (such as a newline or the
/// escape that starts a terminal sequence) and bidirectional format characters are written as
/// Rust escapes (`\n`, `\u{1b}`), so a file name cannot start a new line, rewrite the screen or
/// reorder what is shown. The second `#` of `##` is written `\u{23}` too: CI runners read
/// `##[command]` (GitHub Actions) and `##vso[` (Azure Pipelines) anywhere in a line. JSON output
/// needs no such step.
pub(crate) fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let format = matches!(
            c,
            '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        if c.is_control() || format {
            out.extend(c.escape_default());
        } else if c == '#' && out.ends_with('#') {
            out.push_str("\\u{23}");
        } else {
            out.push(c);
        }
    }
    out
}

/// The text output; with `terminal` (`Some(color)`, unused: secrets have no severity) the
/// version for a person, which counts them as findings like the other commands.
fn text(result: &Value, terminal: Option<bool>) -> String {
    let mut out = String::new();
    let list = |key: &str| result[key].as_array().cloned().unwrap_or_default();
    let mut accepted = 0;
    for finding in list("findings") {
        let commit = finding["commit"]
            .as_str()
            .map_or(String::new(), |c| format!("{}:", c.get(..12).unwrap_or(c)));
        let mut mark = String::new();
        if finding["confidence"] == "pattern" {
            mark.push_str(" (pattern, not verified)");
        }
        if let Some(how) = finding["decoded"].as_str() {
            mark.push_str(&format!(" (decoded: {how})"));
        }
        if finding["accepted"] == true {
            accepted += 1;
            mark.push_str(" (accepted)");
        }
        let mut path = plain(finding["path"].as_str().unwrap_or(""));
        // The commit id is already shown before a commit message.
        match finding["found_in"].as_str() {
            Some("commit-message") => path = "(commit message)".to_string(),
            Some("name") => path.push_str(" (file or folder name)"),
            Some("ref-name") => path.push_str(" (ref name)"),
            Some("tag-message") => path.push_str(" (tag message)"),
            _ => {}
        }
        // A line starting with `::` is a GitHub Actions workflow command.
        if commit.is_empty() && path.trim_start().starts_with("::") {
            path.insert_str(0, "./");
        }
        out.push_str(&format!(
            "{commit}{path}:{}:{}: {} {}{mark}\n",
            finding["line"],
            finding["column"],
            finding["kind"].as_str().unwrap_or(""),
            finding["redacted"].as_str().unwrap_or(""),
        ));
    }
    let mut scanned = match result["files_scanned"].as_u64().unwrap_or(0) {
        1 => "1 scanned file".to_string(),
        files => format!("{files} scanned files"),
    };
    match result["excluded"].as_u64().unwrap_or(0) {
        0 => {}
        n => scanned.push_str(&format!(" ({n} left out by --exclude)")),
    }
    let unread = match list("errors").len() {
        1 => "1 file or folder".to_string(),
        n => format!("{n} files or folders"),
    };
    // An incomplete result never reads as clean.
    let summary = match (list("findings").len() - accepted, result["status"].as_str(), terminal) {
        (0, Some("unknown"), Some(_)) => format!("Not a clean result (exit 2): no findings in {scanned}, but {unread} could not be read (listed below)"),
        (0, Some("unknown"), None) => format!("Not a clean result (exit 2): no secrets found in {scanned}, but {unread} could not be read (listed below)"),
        (0, _, Some(_)) => format!("No findings in {scanned}"),
        (0, _, None) => format!("No secrets found in {scanned}"),
        (1, _, Some(_)) => format!("1 finding in {scanned}"),
        (n, _, Some(_)) => format!("{n} findings in {scanned}"),
        (1, _, None) => format!("1 secret found in {scanned}"),
        (n, _, None) => format!("{n} secrets found in {scanned}"),
    };
    out.push_str(&match accepted {
        0 => format!("{summary}.\n"),
        1 => format!("{summary}; 1 more accepted by the baseline.\n"),
        n => format!("{summary}; {n} more accepted by the baseline.\n"),
    });
    out
}

/// The result as a SARIF 2.1.0 log (`--sarif`). Every rule is listed; a rule id shared by two
/// kinds is described by both. Columns are left out because findings count them in bytes.
fn sarif_log(result: &Value) -> Value {
    let mut rules: Vec<(&str, String)> = Vec::new();
    for rule in &RULES {
        match rules.iter_mut().find(|(id, _)| *id == rule.id) {
            Some((_, description)) if !description.contains(rule.kind) => {
                description.push_str(" or ");
                description.push_str(rule.kind);
            }
            Some(_) => {}
            None => rules.push((rule.id, rule.kind.to_string())),
        }
    }
    for (id, kind) in patterns::rules()
        .into_iter()
        .chain([config::RULE, config::DOCKER_RULE])
    {
        rules.push((id, format!("{kind} (pattern, not verified)")));
    }
    let rules: Vec<sarif::Rule> = rules
        .iter()
        .map(|(id, description)| sarif::Rule { id, description })
        .collect();
    let text = |value: &Value, key: &str| value[key].as_str().unwrap_or("").to_string();
    let list = |key: &str| result[key].as_array().cloned().unwrap_or_default();
    let findings: Vec<sarif::Finding> = list("findings")
        .iter()
        .map(|finding| {
            let mut properties = serde_json::Map::new();
            if let Some(commit) = finding.get("commit") {
                properties.insert("commit".into(), commit.clone());
            }
            if let Some(found_in) = finding.get("found_in") {
                properties.insert("found_in".into(), found_in.clone());
            }
            if let Some(how) = finding.get("decoded") {
                properties.insert("decoded".into(), how.clone());
            }
            properties.insert("confidence".into(), finding["confidence"].clone());
            sarif::Finding {
                rule: text(finding, "rule"),
                level: if finding["confidence"] == "pattern" {
                    sarif::Level::Warning
                } else {
                    sarif::Level::Error
                },
                message: format!("{} {}", text(finding, "kind"), text(finding, "redacted")),
                path: text(finding, "path"),
                line: finding["line"].as_u64(),
                end_line: None,
                column: None,
                fingerprint: Some(baseline::place(
                    "vorda-secret-place-v1:",
                    &text(finding, "fingerprint"),
                    &text(finding, "path"),
                )),
                accepted: (finding["accepted"] == true).then(|| text(finding, "reason")),
                properties,
            }
        })
        .collect();
    let problems: Vec<String> = list("errors")
        .iter()
        .map(|error| format!("{}: {}", text(error, "path"), text(error, "error")))
        .collect();
    let mut log = sarif::log(&rules, &findings, &problems);
    if let Some(notifications) =
        log["runs"][0]["invocations"][0]["toolExecutionNotifications"].as_array_mut()
    {
        notifications.extend(list("config_notes").iter().map(|note| json!({
            "level": "note",
            "message": {"text": format!("Config check skipped {}: {}", text(note, "path"), text(note, "reason"))}
        })));
    }
    log
}

/// `vorda secrets [PATH ...] [--json | --sarif]`: returns the exit code.
pub fn command(args: &[String]) -> Result<i32> {
    let mut roots = Vec::new();
    let mut output = super::findings_cli::Outputs::default();
    let (mut staged, mut history) = (false, false);
    let mut verified_only = false;
    // The baseline file, and whether it is to be written.
    let mut baseline: Option<(PathBuf, bool)> = None;
    let mut excludes = Excludes::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                crate::cli::print_help(HELP)?;
                return Ok(0);
            }
            _ if output.read(arg, &mut args)? => {}
            flag @ ("--baseline" | "--write-baseline") => {
                let Some(file) = args.next().filter(|f| !f.starts_with('-')) else {
                    return Err(Error::usage(format!("{flag} needs a FILE")));
                };
                if baseline.is_some() {
                    return Err(Error::usage(
                        "pass --baseline or --write-baseline once, not both",
                    ));
                }
                baseline = Some((PathBuf::from(file), flag == "--write-baseline"));
            }
            "--exclude" => match args.next().filter(|p| !p.starts_with('-')) {
                Some(pattern) => excludes.add(pattern)?,
                None => return Err(Error::usage("--exclude needs a PATTERN")),
            },
            "--staged" => staged = true,
            "--history" => history = true,
            "--verified-only" => verified_only = true,
            _ if !arg.starts_with('-') => roots.push(PathBuf::from(arg)),
            _ => {
                return Err(Error::usage(format!(
                    "unrecognized secrets argument: {}",
                    redact(arg)
                )))
            }
        }
    }
    if staged && !roots.is_empty() {
        return Err(Error::usage(
            "--staged takes no PATH; it scans the git repository around the current folder",
        ));
    }
    if history && (staged || !roots.is_empty()) {
        return Err(Error::usage(
            "--history takes no PATH and cannot be combined with --staged; it scans the git history of the repository around the current folder",
        ));
    }
    let output = output.resolve()?;
    if roots.is_empty() {
        roots.push(PathBuf::from("."));
    }
    let entries = match &baseline {
        Some((file, write)) => Some(baseline::load(&BASELINE, file, *write)?),
        None => None,
    };
    let mut result = if staged {
        scan_staged(&excludes, verified_only)?
    } else if history {
        scan_history(&excludes, verified_only)?
    } else {
        scan(&roots, &excludes, verified_only)?
    };
    if verified_only {
        if let Some(findings) = result["findings"].as_array_mut() {
            findings.retain(|finding| finding["confidence"] != "pattern");
        }
        result["status"] = json!(status(&result));
    }
    let mut written = None;
    if let (Some((file, write)), Some(mut entries)) = (&baseline, entries) {
        // With --verified-only no pattern finding is looked at, so a pattern entry matches
        // nothing: it is written back as it is and not reported as stale.
        let set_aside = |e: &baseline::Entry| verified_only && e.rule().starts_with("pattern/");
        if *write {
            let (kept, rest): (Vec<_>, Vec<_>) = entries.into_iter().partition(set_aside);
            entries = baseline::updated(rest, &result, staged);
            entries.extend(kept);
            baseline::sort(&mut entries);
            baseline::write(&BASELINE, file, &entries)?;
            written = Some(entries.len());
        }
        entries.retain(|e| !set_aside(e));
        baseline::apply(&BASELINE, &mut result, &entries, file, !staged);
    }
    if output == super::findings_cli::Output::Sarif {
        let log = sarif_log(&result);
        crate::cli::emit(&format!("{}\n", serde_json::to_string_pretty(&log)?))?;
    } else if output == super::findings_cli::Output::Json {
        crate::cli::emit(&crate::cli::json_output(&result)?)?;
    } else {
        crate::cli::emit(&text(&result, super::findings_cli::terminal()))?;
        if baseline.is_some() {
            baseline::notes(&result, written);
        }
        let skipped = result["skipped"].as_array().map_or(&[][..], Vec::as_slice);
        let (folders, others): (Vec<&Value>, Vec<&Value>) =
            skipped.iter().partition(|s| s["reason"] == VENDORED_REASON);
        for folder in folders {
            eprintln!(
                "Skipped {}: {VENDORED_REASON}",
                plain(folder["path"].as_str().unwrap_or(""))
            );
        }
        match (others.len(), staged) {
            (0, _) => {}
            (1, false) => {
                eprintln!("Skipped 1 symbolic link or special file (not followed or opened).")
            }
            (n, false) => {
                eprintln!("Skipped {n} symbolic links or special files (not followed or opened).")
            }
            (1, true) => {
                eprintln!("Skipped 1 submodule or unresolved conflict (not scanned).")
            }
            (n, true) => {
                eprintln!("Skipped {n} submodules or unresolved conflicts (not scanned).")
            }
        }
        for note in result["config_notes"].as_array().into_iter().flatten() {
            eprintln!(
                "Config check skipped {}: {}",
                plain(note["path"].as_str().unwrap_or("")),
                plain(note["reason"].as_str().unwrap_or(""))
            );
        }
        for error in result["errors"].as_array().into_iter().flatten() {
            eprintln!(
                "Could not read {}: {}",
                plain(error["path"].as_str().unwrap_or("")),
                plain(error["error"].as_str().unwrap_or(""))
            );
        }
    }
    Ok(match result["status"].as_str() {
        Some("unknown") => 2,
        Some("secrets-found") => 3,
        _ => 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_matches_the_published_vectors() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(&base62(0xFFFF_FFFF), b"4gfFC3");
    }

    #[test]
    fn marvin32_matches_microsofts_vectors() {
        // security-utilities `marvin_tests.rs`: 64-bit hashes; Marvin32 XORs the halves.
        let seed = 0x004F_B61A_001B_DBCC;
        for (hash, data) in [
            (0x30ED_35C1_00CD_3C7Du64, &[][..]),
            (0xF0B0_7C78_9B8C_F7E8, &[55, 244, 149][..]),
            (0x6F04_BF1A_5EA2_4060, &[9, 50, 230, 36, 108, 71][..]),
        ] {
            assert_eq!(marvin32(data, seed), (hash >> 32) as u32 ^ hash as u32);
        }
        assert_eq!(&base36(u32::MAX), b"1z141z3");
    }

    /// The longest token a rule accepts: a GitLab token with a 300-character payload.
    fn longest_gitlab_token() -> Vec<u8> {
        let mut token = b"glagent-".to_vec();
        token.extend_from_slice(&[b'A'; GITLAB_RUN]);
        token.extend_from_slice(b".01.8c");
        let crc = base36(crc32(&token));
        token.extend_from_slice(&crc);
        assert_eq!(token.len(), MAX_TOKEN);
        assert_eq!(
            token_at(&token, 0, token_hints(&token)),
            Some((9, MAX_TOKEN))
        );
        token
    }

    #[test]
    fn pattern_secrets_are_redacted_in_printed_text_and_across_a_cut() {
        let id = format!("AKIA{}", "Q".repeat(4) + "W2E3R4T5Y6U7");
        let secret = ["Zq3vT8wKp1Lm9sRb2Xc7", "Ny4Hd6Fg0Je5Ua+Wo/Ik"].concat();
        let text = format!("key {id},{secret} end");
        assert_eq!(redact(&text), "key AKIA…,… end");
        assert_eq!(redact_cut(&text, 10), "key AKIA…,");
        let body: String = (0..64)
            .map(|n| BASE62[(n * 37 + 11) % 62] as char)
            .collect();
        let pem =
            format!("x -----BEGIN EC PRIVATE KEY-----\\n{body}\\n-----END EC PRIVATE KEY-----"); // gitleaks:allow (fake test key)
        assert_eq!(redact_cut(&pem, 5), "x ---");
        assert_eq!(
            redact(&pem),
            "x -----BEGIN EC PRIVATE KEY-----…-----END EC PRIVATE KEY-----"
        );
        // A JSON writer that escapes slashes: the key is found by its first 64 characters and
        // redacted whole, past the first `\/`.
        let escaped = pem.replacen("\\n-----END", &format!("\\/{body}\\n-----END"), 1);
        assert_eq!(
            redact(&escaped),
            "x -----BEGIN EC PRIVATE KEY-----…-----END EC PRIVATE KEY-----"
        );
    }

    #[test]
    fn redact_cut_keeps_the_head_and_redacts_a_token_across_the_cut_whole() {
        let token = String::from_utf8(longest_gitlab_token()).unwrap();
        let head = "a".repeat(180);
        let text = format!("{head}{token}{}", "b".repeat(100_000));
        assert_eq!(redact_cut(&text, 200), format!("{head}{}", redact(&token)));
        // Redacted tokens are shorter, but nothing raw from past the cut fills the space.
        let cut = redact_cut(&token.repeat(3), 200);
        assert_eq!(cut, redact(&token));
    }

    #[test]
    fn overlapping_tokens_are_each_redacted() {
        let token = |entropy: &[u8]| {
            let mut token = b"ghp_".to_vec();
            token.extend_from_slice(entropy);
            token.extend_from_slice(&checksum(entropy));
            token
        };
        // Find a first token whose checksum ends in `gh`, so a second can start inside it.
        let first = (0u32..)
            .map(|n| token(format!("{n:030}").as_bytes()))
            .find(|t| t.ends_with(b"gh"))
            .unwrap();
        let second = token(b"abcdefghijABCDEFGHIJ0123456789");
        let mut text = first.clone();
        text.truncate(TOKEN - 2);
        text.extend_from_slice(&second);
        text.extend_from_slice(b" end");
        let out = redact(std::str::from_utf8(&text).unwrap());
        assert_eq!(
            out,
            format!("{}{} end", redacted(0, &first), redacted(0, &second))
        );
    }

    #[test]
    fn a_root_under_another_roots_git_objects_is_scanned() {
        let temp = tempfile::tempdir().unwrap();
        let objects = temp.path().join(".git").join("objects");
        fs::create_dir_all(&objects).unwrap();
        let entropy = b"abcdefghijABCDEFGHIJ0123456789";
        let mut token = b"ghp_".to_vec();
        token.extend_from_slice(entropy);
        token.extend_from_slice(&checksum(entropy));
        fs::write(objects.join("plain"), &token).unwrap();
        let result = scan(
            &[temp.path().to_path_buf(), objects],
            &Excludes::default(),
            false,
        )
        .unwrap();
        assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn hits_after_several_lines_get_their_line_and_column() {
        let entropy = b"abcdefghijABCDEFGHIJ0123456789";
        let mut token = b"ghp_".to_vec();
        token.extend_from_slice(entropy);
        token.extend_from_slice(&checksum(entropy));
        let token = String::from_utf8(token).unwrap();
        let text = format!("a\r\nbb\n\nxyz {token}\nq {token} {token}\n");
        let places: Vec<_> = scan_text(text.as_bytes())
            .0
            .iter()
            .map(|hit| (hit.line, hit.column))
            .collect();
        let third = 4 + token.len() as u64;
        assert_eq!(places, [(4, 5), (5, 3), (5, third)]);
    }

    #[test]
    fn a_token_at_any_offset_around_a_read_boundary_is_found_once() {
        let entropy = b"abcdefghijABCDEFGHIJ0123456789";
        let mut token = b"ghp_".to_vec();
        token.extend_from_slice(entropy);
        token.extend_from_slice(&checksum(entropy));
        let long = longest_gitlab_token();
        let starts = (CHUNK - TOKEN - 2..CHUNK + 2).map(|start| (start, &token));
        let long_starts =
            [MAX_TOKEN + 1, MAX_TOKEN, MAX_TOKEN - 1, 1].map(|before| (CHUNK - before, &long));
        for (start, token) in starts.chain(long_starts) {
            let mut data = vec![b'.'; start];
            data.extend_from_slice(token);
            data.extend_from_slice(b"\nend");
            let (hits, error) = scan_stream(std::io::Cursor::new(data));
            assert!(error.is_none());
            assert_eq!(hits.len(), 1, "start {start}");
            assert_eq!((hits[0].line, hits[0].column), (1, start as u64 + 1));
        }
    }

    #[test]
    fn a_pattern_secret_at_any_offset_around_a_read_boundary_is_found_once() {
        let text = |len: usize, alphabet: &[u8], step: usize| -> String {
            (0..len)
                .map(|n| alphabet[(n * step + 3) % alphabet.len()] as char)
                .collect()
        };
        let body = (0..4)
            .map(|line| text(64, &BASE62[line..], 37))
            .collect::<Vec<_>>()
            .join("\n");
        let id = format!("AKIA{}", text(16, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 7));
        let secret = text(40, BASE62, 37);
        // (text, rule found, where the finding starts in the text); `x` glued to a key ID
        // makes it part of a longer word, so it is not one.
        let cases = [
            (
                format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"),
                Some(("pattern/private-key", 0)),
            ),
            (
                format!("aws_secret_access_key = {secret}"),
                Some(("pattern/aws-secret-access-key", 24)),
            ),
            (format!("|{id}"), Some(("pattern/aws-access-key-id", 1))),
            (format!("x{id}"), None),
            (
                format!(
                    "={}{}-{}-{}",
                    ["xo", "xb-"].concat(),
                    text(12, b"0123456789", 7),
                    text(13, b"0123456789", 3),
                    text(24, BASE62, 37)
                ),
                Some(("pattern/slack-token", 1)),
            ),
            (
                format!(
                    "https://{}services/T{}/B{}/{}",
                    ["hooks.", "slack.com/"].concat(),
                    text(10, &BASE62[..36], 7),
                    text(10, &BASE62[..36], 11),
                    text(24, BASE62, 37)
                ),
                Some(("pattern/slack-webhook-url", 8)),
            ),
            (
                format!("=\"{}{}\"", ["AI", "za"].concat(), text(35, BASE62, 37)),
                Some(("pattern/google-api-key", 2)),
            ),
            // The email after the key makes it a service account key, wherever the read ends.
            (
                format!(
                    "{{\"private_key\": \"-----BEGIN PRIVATE KEY-----\\n{}\\n-----END PRIVATE KEY-----\\n\", \"client_email\": \"a@b.iam.gserviceaccount.com\"}}",
                    body.replace('\n', "\\n")
                ),
                Some(("pattern/gcp-service-account-key", 17)),
            ),
            (
                format!("={}{}", ["sk-", "proj-"].concat(), text(156, BASE62, 37)),
                Some(("pattern/openai-api-key", 1)),
            ),
            (
                format!("={}{}AA", ["sk-", "ant-api03-"].concat(), text(93, BASE62, 37)),
                Some(("pattern/anthropic-api-key", 1)),
            ),
            (
                format!("={}{}", ["github", "_pat_"].concat(), text(82, BASE62, 37)),
                Some(("pattern/github-fine-grained-pat", 1)),
            ),
            (
                format!("={}{}", ["gl", "pat-"].concat(), text(20, BASE62, 37)),
                Some(("pattern/gitlab-token", 1)),
            ),
            (
                format!("x{}{}", ["gl", "pat-"].concat(), text(20, BASE62, 37)),
                None,
            ),
            (
                format!("%3D{}{}", ["sk-", "proj-"].concat(), text(156, BASE62, 37)),
                Some(("pattern/openai-api-key", 3)),
            ),
            (
                format!("={}{}@db.corp/app", ["postgres:", "//app:"].concat(), text(24, BASE62, 37)),
                Some(("pattern/database-url", 1)),
            ),
            (
                format!(
                    "={}.{}.{}",
                    ["eyJhbGciOiJ", "IUzI1NiJ9"].concat(),
                    ["eyJzdWIiOiI", "0MiJ9"].concat(),
                    text(43, BASE62, 37)
                ),
                Some(("pattern/jwt", 1)),
            ),
            // A long provider token from the token table.
            (
                format!("={}{}", ["hv", "s."].concat(), text(100, BASE62, 37)),
                Some(("pattern/vault-token", 1)),
            ),
        ];
        // The first read is scanned up to `limit`; the bytes after it are scanned after the
        // second read, with `KEPT` bytes kept before them.
        let limit = CHUNK - (WINDOW - 1);
        let starts = (limit - 6..limit + 3).chain(CHUNK - 6..CHUNK + 3);
        for start in starts {
            for (case, want) in &cases {
                let mut data = vec![b'.'; start];
                data.extend_from_slice(case.as_bytes());
                data.push(b'\n');
                data.resize(data.len() + 2 * WINDOW, b'.');
                let (hits, error) = scan_stream(std::io::Cursor::new(data));
                assert!(error.is_none());
                let got: Vec<_> = hits.iter().map(|h| (h.id, h.line, h.column)).collect();
                let want: Vec<_> = want
                    .iter()
                    .map(|&(id, at)| (id, 1, (start + at) as u64 + 1))
                    .collect();
                assert_eq!(got, want, "start {start}, {case}");
            }
        }
    }

    fn github_token() -> String {
        let entropy = b"abcdefghijABCDEFGHIJ0123456789";
        let mut token = b"ghp_".to_vec();
        token.extend_from_slice(entropy);
        token.extend_from_slice(&checksum(entropy));
        String::from_utf8(token).unwrap()
    }

    fn b64(text: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(text)
    }

    /// The text cases of the decode layer: each holds the GitHub token once, encoded, and says
    /// where its finding starts (line, column) and how it was decoded.
    fn encoded_cases(token: &str) -> Vec<(String, (u64, u64), &'static str)> {
        let percent: String = token.bytes().map(|b| format!("%{b:02X}")).collect();
        let (head, tail) = token.split_at(20);
        vec![
            (
                format!(
                    "Authorization: Basic {}",
                    b64(format!("x:{token}").as_bytes())
                ),
                (1, 22),
                "base64",
            ),
            (
                format!("a\nk = {}", b64(format!("next={percent}").as_bytes())),
                (2, 5),
                "base64 then percent",
            ),
            (
                format!("const t = \"{head}\" +\n  \"{tail}\";"),
                (1, 1),
                "joined strings",
            ),
            (
                format!(r#"{{"t": "\u0067{}"}}"#, &token[1..]),
                (1, 8),
                "escapes",
            ),
        ]
    }

    #[test]
    fn a_secret_in_encoded_text_is_found_where_the_encoding_starts() {
        let token = github_token();
        let raw = &scan_text(token.as_bytes()).0[0];
        for (text, place, how) in encoded_cases(&token) {
            let hits = scan_text(text.as_bytes()).0;
            assert_eq!(hits.len(), 1, "{text}");
            assert_eq!((hits[0].line, hits[0].column), place, "{text}");
            assert_eq!(hits[0].decoded.join(" then "), how);
            // The same fingerprint as the token written as it is, so a baseline accepts both.
            assert_eq!(
                (hits[0].id, &hits[0].fingerprint),
                (raw.id, &raw.fingerprint)
            );
        }
    }

    #[test]
    fn a_secret_also_written_as_it_is_is_found_once() {
        let token = github_token();
        for (text, _, _) in encoded_cases(&token) {
            let text = format!("{token}\n{text}");
            let hits = scan_text(text.as_bytes()).0;
            assert_eq!(hits.len(), 1, "{text}");
            assert!(hits[0].decoded.is_empty());
        }
    }

    #[test]
    fn a_secret_in_base64_of_bytes_that_are_not_text_is_not_looked_for() {
        let token = github_token();
        let binary = [b"\x00\x01".as_slice(), token.as_bytes()].concat();
        assert!(scan_text(b64(&binary).as_bytes()).0.is_empty());
    }

    #[test]
    fn a_decoded_secret_at_any_offset_around_a_read_boundary_is_found_once() {
        let token = github_token();
        let limit = CHUNK - (WINDOW - 1);
        // Each case starts a line, after spaces that end any span before it.
        for start in (limit - 10..limit + 3).chain(CHUNK - 10..CHUNK + 3) {
            for (text, (line, column), how) in encoded_cases(&token) {
                let mut data = vec![b' '; start - 1];
                data.push(b'\n');
                data.extend_from_slice(text.as_bytes());
                data.resize(data.len() + 2 * WINDOW, b' ');
                let (hits, error) = scan_stream(std::io::Cursor::new(data));
                assert!(error.is_none());
                let got: Vec<_> = hits
                    .iter()
                    .map(|h| (h.line, h.column, h.decoded.join(" then ")))
                    .collect();
                let want = [(line + 1, column, how.to_string())];
                assert_eq!(got, want, "start {start}, {text}");
            }
        }
    }

    /// A GitHub token of its own for each `n`, so the tokens' fingerprints differ.
    fn github_token_number(n: usize) -> String {
        let mut entropy = b"abcdefghijABCDEFGHIJ0123456789".to_vec();
        let len = entropy.len();
        entropy.rotate_left(n % len);
        let mut token = b"ghp_".to_vec();
        token.extend_from_slice(&entropy);
        token.extend_from_slice(&checksum(&entropy));
        String::from_utf8(token).unwrap()
    }

    #[test]
    fn decoded_secrets_are_placed_right_after_earlier_text_is_let_go_at_any_read_size() {
        // Short lines, then one line far longer than the bytes kept between reads, then short
        // lines again, with a base64 and an escaped secret on each part.
        let mut text = String::new();
        let mut want = Vec::new();
        let mut put = |text: &mut String, n: usize| {
            let token = github_token_number(n);
            let (case, delta) = if n.is_multiple_of(2) {
                let b = b64(format!("x:{token}").as_bytes());
                (format!("Authorization: Basic {b}"), 21)
            } else {
                (format!(r#"{{"t": "\u0067{}"}}"#, &token[1..]), 7)
            };
            let line = 1 + text.bytes().filter(|&b| b == b'\n').count() as u64;
            let column = 1 + (text.len() - text.rfind('\n').map_or(0, |at| at + 1)) as u64;
            want.push((line, column + delta, token));
            text.push_str(&case);
        };
        for i in 0..1_500 {
            text.push_str(&format!("line {i} of the notes\n"));
            if i % 400 == 399 {
                put(&mut text, i / 400);
                text.push('\n');
            }
        }
        for i in 0..3 {
            text.push_str(&"w ".repeat(3_000));
            put(&mut text, 10 + i);
            text.push(' ');
        }
        text.push('\n');
        for i in 0..1_000 {
            text.push_str(&format!("more {i}\n"));
            if i % 300 == 299 {
                put(&mut text, 20 + i / 300);
                text.push('\n');
            }
        }
        want.sort();
        for size in [977, 4_096, 65_536, text.len()] {
            let mut got: Vec<_> = scan_chunks(text.as_bytes(), size, 0)
                .0
                .into_iter()
                .map(|h| (h.line, h.column, h.key))
                .collect();
            got.sort();
            let want: Vec<_> = want
                .iter()
                .map(|(line, column, token)| {
                    (*line, *column, scan_text(token.as_bytes()).0[0].key.clone())
                })
                .collect();
            assert_eq!(got, want, "read size {size}");
        }
    }

    #[test]
    fn a_base64_run_across_a_read_limit_is_found_once_whatever_the_reads_sampling_phase() {
        // Read sizes whose first drop leaves every remainder by the 12-byte sample step, and a
        // bare run starting from well before the first read's limit to just after it.
        let token = github_token();
        let run = b64(format!("x:{token}").as_bytes());
        for size in 20_000..20_012 {
            let limit = size - (WINDOW - 1);
            for start in limit - 30..limit + 4 {
                let mut data = vec![b' '; start];
                data.extend_from_slice(run.as_bytes());
                data.resize(2 * size, b' ');
                let got: Vec<_> = scan_chunks(&data[..], size, 0)
                    .0
                    .iter()
                    .map(|h| (h.line, h.column, h.decoded.join(" then ")))
                    .collect();
                let want = [(1, start as u64 + 1, "base64".to_string())];
                assert_eq!(got, want, "read size {size}, run at {start}");
            }
        }
    }

    #[test]
    fn a_secret_is_decoded_through_two_encodings_but_not_three() {
        let token = github_token();
        let twice = b64(b64(token.as_bytes()).as_bytes());
        let hits = scan_text(twice.as_bytes()).0;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].decoded.join(" then "), "base64 then base64");
        assert!(scan_text(b64(twice.as_bytes()).as_bytes()).0.is_empty());
    }

    #[test]
    fn a_decoded_secret_is_dropped_only_for_a_finding_of_its_rule_inside_its_span() {
        let (one, two) = (github_token_number(1), github_token_number(2));
        let escaped = |token: &str| {
            format!(
                "{}\\x{:02x}{}",
                &token[..8],
                token.as_bytes()[8],
                &token[9..]
            )
        };
        let found = |text: &str| -> Vec<(u64, u64, String)> {
            let mut hits: Vec<_> = scan_text(text.as_bytes())
                .0
                .into_iter()
                .map(|h| (h.line, h.column, h.decoded.join(" then ")))
                .collect();
            hits.sort();
            hits
        };
        // The same rule found as written where the escaped span starts: the decoded one is left out.
        assert_eq!(
            found(&format!("{one},{}", escaped(&two))),
            [(1, 1, String::new())]
        );
        // A finding of the rule on an earlier line, or right where a span ends, is outside it.
        assert_eq!(
            found(&format!("{one}\n{}", escaped(&two))),
            [(1, 1, String::new()), (2, 1, "escapes".to_string())]
        );
        let (head, tail) = two.split_at(20);
        assert_eq!(
            found(&format!("\"{head}\" + \"{tail}\"{one}")),
            [
                (1, 1, "joined strings".to_string()),
                (1, 28 + tail.len() as u64, String::new())
            ]
        );
    }
}
