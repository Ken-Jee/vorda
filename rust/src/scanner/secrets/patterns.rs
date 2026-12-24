//! The pattern tier of `vorda secrets`: secrets with no checksum to check, found by their shape
//! and, where the shape alone is weak, by the name they are given and how random they look. A
//! pattern finding is likely a secret but not verified, so its confidence says `pattern`.

use super::{fingerprint, Match};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

mod tokens;

/// Each pattern rule's id and the kind shown to people. Ids start with `pattern/`, so they never
/// collide with a checksum rule's id.
pub(super) const RULES: [(&str, &str); 18] = [
    (PRIVATE_KEY, "private key"),
    (AWS_KEY_ID, "AWS access key ID"),
    (AWS_SECRET, "AWS secret access key"),
    (SLACK_TOKEN, "Slack token"),
    (SLACK_WEBHOOK, "Slack webhook URL"),
    (STRIPE_SECRET, "Stripe secret key"),
    (STRIPE_RESTRICTED, "Stripe restricted key"),
    (STRIPE_WEBHOOK, "Stripe webhook signing secret"),
    (GOOGLE_API_KEY, "Google API key"),
    (GCP_SERVICE_ACCOUNT, "Google Cloud service account key"),
    (OPENAI_KEY, "OpenAI API key"),
    (ANTHROPIC_KEY, "Anthropic API key"),
    (GITHUB_PAT, "fine-grained GitHub token"),
    (GITLAB_TOKEN, "GitLab token"),
    (DATABASE_URL, "database URL with a password"),
    (JWT, "JSON Web Token"),
    (PASETO, "PASETO token"),
    (SHELL_TOKEN, SHELL_KIND),
];
const PRIVATE_KEY: &str = "pattern/private-key";
const AWS_KEY_ID: &str = "pattern/aws-access-key-id";
const AWS_SECRET: &str = "pattern/aws-secret-access-key";
const SLACK_TOKEN: &str = "pattern/slack-token";
const SLACK_WEBHOOK: &str = "pattern/slack-webhook-url";
const STRIPE_SECRET: &str = "pattern/stripe-secret-key";
const STRIPE_RESTRICTED: &str = "pattern/stripe-restricted-key";
const STRIPE_WEBHOOK: &str = "pattern/stripe-webhook-secret";
const GOOGLE_API_KEY: &str = "pattern/google-api-key";
const GCP_SERVICE_ACCOUNT: &str = "pattern/gcp-service-account-key";
const OPENAI_KEY: &str = "pattern/openai-api-key";
const ANTHROPIC_KEY: &str = "pattern/anthropic-api-key";
const GITHUB_PAT: &str = "pattern/github-fine-grained-pat";
const GITLAB_TOKEN: &str = "pattern/gitlab-token";
const DATABASE_URL: &str = "pattern/database-url";
const JWT: &str = "pattern/jwt";
const PASETO: &str = "pattern/paseto";
pub(super) const SHELL_TOKEN: &str = "pattern/shell-credential";
const SHELL_KIND: &str = "literal shell credential";

/// How far past a key's header its body is read, and how many body characters are kept for the
/// fingerprint (a 4096-bit RSA key has about 3,200).
const KEY_WINDOW: usize = 8192;
const KEY_BODY: usize = 4096;
/// The shortest body a private key has: an Ed25519 key in PKCS #8 is 64 base64 characters.
const KEY_MIN: usize = 64;
/// The longest label between `-----BEGIN ` and `-----`, and the longest armor header line.
const LABEL: usize = 40;
const HEADER: usize = 128;
/// The longest name a secret is assigned to, and the most quotes and spaces around `=` or `:`.
const NAME: usize = 64;
const GAP: usize = 16;
const AWS_SECRET_LEN: usize = 40;
/// How far past the end of a private key a Google service account's other fields are looked for.
const ACCOUNT_TAIL: usize = 512;
/// The most characters after a Slack token's prefix (a configuration token has about 170), after
/// a Slack webhook's path kind, and after a Stripe key's prefix.
const SLACK_MAX: usize = 256;
const WEBHOOK_MAX: usize = 128;
const STRIPE_MAX: usize = 255;
/// A Google API key: `AIza` and 35 more characters.
const GOOGLE_LEN: usize = 39;

/// The most bytes any pattern looks at from where it starts.
pub(super) const SPAN: usize = 11 + LABEL + 5 + KEY_WINDOW + ACCOUNT_TAIL;
const _: () = assert!(tokens::SPAN <= SPAN);

/// The most bytes before a start any pattern looks at: `aws` and a separator before `secret`,
/// the base64 text before a `/` that a provider token may not follow, and the rest of a shell
/// variable name before its suffix.
pub(super) const BEHIND: usize = 80;
const _: () = assert!(BEHIND > tokens::BASE64_RUN);

/// The first two bytes of every pattern: `--`, AWS key IDs (`AK`, `AS`, `AB`, `AC`, `A3`), Google
/// API keys (`AI`), `secret` in any case, Stripe (`sk`, `rk`, `wh`), Slack (`xo`, `xa`, `xw`,
/// `ho`), OpenAI and Anthropic (`sk`), GitHub (`gi`), GitLab (`gl`, `GR`), database URLs (`po`,
/// `my`, `ma`, `mo`, `re`, `am`) and JWTs (`ey`). Each rule checks the rest of its start itself.
const PAIRS: [&[u8; 2]; 36] = [
    b"--", b"AK", b"AS", b"AB", b"AC", b"A3", b"AI", b"se", b"sE", b"Se", b"SE", b"sk", b"rk",
    b"wh", b"xo", b"xa", b"xw", b"ho", b"gi", b"gl", b"GR", b"po", b"my", b"ma", b"mo", b"re",
    b"am", b"ey", b"jd", b"v1", b"v2", b"v3", b"v4", b"_T", b"_A", b"_S",
];

/// One bit for each pair of bytes, set for the pairs in `PAIRS`.
static STARTS: [u64; 1024] = {
    let mut bits = [0u64; 1024];
    let mut i = 0;
    while i < PAIRS.len() {
        let pair = (PAIRS[i][0] as usize) << 8 | PAIRS[i][1] as usize;
        bits[pair >> 6] |= 1 << (pair & 63);
        i += 1;
    }
    bits
};

/// What may start at each pair of bytes: nothing (`0`), a hand-written rule (`1`) or only a
/// provider token (`2`). One byte per pair, so the loop over every byte makes one load and one
/// compare whatever the number of rules.
static KIND: [u8; 1 << 16] = {
    let mut kind = [0u8; 1 << 16];
    let mut pair = 0;
    while pair < 1 << 16 {
        let (word, bit) = (pair >> 6, pair & 63);
        kind[pair] = if STARTS[word] >> bit & 1 == 1 {
            1
        } else if tokens::STARTS[word] >> bit & 1 == 1 {
            2
        } else {
            0
        };
        pair += 1;
    }
    kind
};

/// Whether a pattern may start at `rest`, by its first two bytes: most places start none. A pair
/// that only a provider token starts is checked further, out of line: a whole token must be there.
#[inline]
pub(super) fn may_start(rest: &[u8]) -> bool {
    match rest {
        [a, b, ..] => match KIND[(*a as usize) << 8 | *b as usize] {
            0 => false,
            1 => true,
            _ => token_may_start(rest),
        },
        _ => false,
    }
}

/// Whether a provider token starts at `rest`: first by its first four bytes, then checked whole.
#[inline(never)]
fn token_may_start(rest: &[u8]) -> bool {
    let q = match rest {
        [a, b, c, d, ..] => tokens::quad(*a, *b, *c, *d),
        _ => return tokens::starts(rest),
    };
    tokens::QUADS[q >> 6] >> (q & 63) & 1 == 1 && tokens::starts(rest)
}

/// Every pattern rule's id and kind: the hand-written rules, then the provider token table's.
pub(super) fn rules() -> Vec<(&'static str, &'static str)> {
    RULES.into_iter().chain(tokens::rules()).collect()
}

/// Adds every pattern secret that starts at `at`. `behind` is up to `BEHIND` bytes just before
/// `at`.
pub(super) fn at(buf: &[u8], at: usize, behind: &[u8], found: &mut Vec<Match>) {
    let rest = &buf[at..];
    match rest.first() {
        Some(b'-') => private_key(rest, at, found),
        Some(b'A') if rest.get(1) == Some(&b'I') => google_api_key(rest, behind, at, found),
        Some(b'A') if !glued(behind, b"") => aws_key_id(rest, at, found),
        Some(b's') if rest.starts_with(b"sk-ant-") => anthropic_key(rest, behind, at, found),
        Some(b's') if rest.starts_with(b"sk-") => openai_key(rest, behind, at, found),
        Some(b's' | b'r') if rest.get(1) == Some(&b'k') => stripe_key(rest, behind, at, found),
        Some(b'g') if rest.get(1) == Some(&b'i') => github_pat(rest, behind, at, found),
        Some(b'g' | b'G') => gitlab_token(rest, behind, at, found),
        Some(b's' | b'S') => aws_secret_by_name(rest, behind, at, found),
        Some(b'x') => slack_token(rest, behind, at, found),
        Some(b'h') => slack_webhook(rest, behind, at, found),
        Some(b'w') => stripe_webhook_secret(rest, behind, at, found),
        Some(b'e') => jwt(rest, behind, at, found),
        Some(b'j') => jdbc_url(rest, behind, at, found),
        Some(b'v') => paseto(rest, behind, at, found),
        Some(b'_') => shell_credential(rest, behind, at, found),
        Some(b'p' | b'm' | b'r' | b'a') => database_url(rest, behind, at, found),
        _ => {}
    }
    tokens::at(rest, behind, at, found);
}

#[inline]
fn name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn add(found: &mut Vec<Match>, id: &str, start: usize, len: usize, shown: String, value: &[u8]) {
    add_keyed(found, id, start, len, shown, value, value);
}

/// `add` for a secret whose fingerprinted `value` leaves part of it out: `key` is the whole
/// secret, so two that differ only in that part are still told apart in a history scan.
fn add_keyed(
    found: &mut Vec<Match>,
    id: &str,
    start: usize,
    len: usize,
    shown: String,
    value: &[u8],
    key: &[u8],
) {
    let (id, kind) = RULES[RULES.iter().position(|r| r.0 == id).unwrap_or(0)];
    found.push(Match {
        id,
        kind,
        pattern: true,
        start,
        len,
        redacted: shown,
        fingerprint: fingerprint(value),
        key: fingerprint(key),
        suppressed: false,
    });
}

/// Shannon entropy in bits per character.
pub(super) fn entropy(text: &[u8]) -> f64 {
    let mut counts = [0u32; 256];
    for &b in text {
        counts[b as usize] += 1;
    }
    let n = text.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum()
}

fn base64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

/// A PEM or OpenSSH private key: `-----BEGIN <label>PRIVATE KEY-----` (or `PRIVATE KEY BLOCK` for
/// PGP), optional armor headers such as `Proc-Type:`, then at least 64 base64 characters that look
/// random. Line breaks may be real or written as `\n` (a key inside a JSON string). The body, not
/// the header, is the fingerprinted value, so the same key gets the same fingerprint in a key file
/// and in a JSON file. A key whose body was replaced by dots or a placeholder is not reported.
fn private_key(rest: &[u8], at: usize, found: &mut Vec<Match>) {
    let Some(after) = rest.strip_prefix(b"-----BEGIN ") else {
        return;
    };
    let label = after
        .iter()
        .take(LABEL + 1)
        .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || **b == b' ')
        .count();
    let name = &after[..label];
    if label > LABEL
        || !(name.ends_with(b"PRIVATE KEY") || name.ends_with(b"PRIVATE KEY BLOCK"))
        || after.get(label..label + 5) != Some(&b"-----"[..])
    {
        return;
    }
    let mut i = 11 + label + 5;
    let end = rest.len().min(i + KEY_WINDOW);
    let mut body = Vec::new();
    let mut line_start = true;
    while i < end && body.len() < KEY_BODY {
        match rest[i] {
            b'\n' => (i, line_start) = (i + 1, true),
            b'\\' if matches!(rest.get(i + 1), Some(b'n')) => (i, line_start) = (i + 2, true),
            b'\\' if matches!(rest.get(i + 1), Some(b'r')) => i += 2,
            b' ' | b'\t' | b'\r' => i += 1,
            // An armor header line (`Proc-Type: 4,ENCRYPTED`, `Version: ...`) before the body.
            // A longer line, or one with `-----` in it, is not a header, so a crafted line of
            // repeated headers costs no more than a short one each.
            b if line_start
                && body.is_empty()
                && b.is_ascii_alphabetic()
                && header(&rest[i..end]) =>
            {
                let stop = end.min(i + HEADER);
                while i < stop && rest[i] != b'\n' && !rest[i..].starts_with(b"\\n") {
                    if rest[i..].starts_with(b"-----") {
                        return;
                    }
                    i += 1;
                }
                if i == stop && i < end && rest[i] != b'\n' && !rest[i..].starts_with(b"\\n") {
                    return;
                }
            }
            b if base64_char(b) || b == b'=' => {
                body.push(b);
                (i, line_start) = (i + 1, false);
            }
            _ => break,
        }
    }
    if body.len() >= KEY_MIN && entropy(&body) >= 4.5 {
        // Only the first `KEY_BODY` characters are fingerprinted, but the match runs to the end
        // of the body, so a redacted path or error never shows the rest of a long key, also when
        // a JSON writer escaped its slashes (`\/`) after the part that was read.
        while i < rest.len() {
            match rest[i] {
                b'\\' if matches!(rest.get(i + 1), Some(b'n' | b'r' | b'/')) => i += 2,
                b if base64_char(b) || matches!(b, b'=' | b'\n' | b'\r' | b' ' | b'\t') => i += 1,
                _ => break,
            }
        }
        // A key in a Google Cloud service account file (JSON) is followed by the account's email
        // address, or by `"type": "service_account"` when the fields are sorted by name. Only a key
        // that ends within `SPAN` is looked past, so the result never depends on where a read ends.
        let tail = &rest[i.min(rest.len())..rest.len().min(i + ACCOUNT_TAIL)];
        let account = i <= SPAN - ACCOUNT_TAIL
            && name == b"PRIVATE KEY"
            && [&b"gserviceaccount.com\""[..], b"\"service_account\""]
                .iter()
                .any(|word| tail.windows(word.len()).any(|w| w == *word));
        let rule = if account {
            GCP_SERVICE_ACCOUNT
        } else {
            PRIVATE_KEY
        };
        let shown = format!("-----BEGIN {}-----…", String::from_utf8_lossy(name));
        add(found, rule, at, i, shown, &body);
    }
}

/// `Name-With-Dashes:` at the start of a line.
fn header(line: &[u8]) -> bool {
    let name = line
        .iter()
        .take(32)
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'-')
        .count();
    name > 0 && line.get(name) == Some(&b':')
}

/// An AWS access key ID: `AKIA` (or `ASIA` for a temporary one, `ABIA`, `ACCA`, or the older
/// `A3T` and one more character) and 16 base32 characters, as a whole word, as in AWS's
/// identifier prefixes and Gitleaks' rule. AWS's documentation example (ending in `EXAMPLE`) and
/// IDs with few distinct characters (entropy under 3, as in Gitleaks) are left out. A
/// 40-character secret access key right after it on the same line (as in the CSV file AWS offers
/// for download) is reported too.
fn aws_key_id(rest: &[u8], at: usize, found: &mut Vec<Match>) {
    let Some(id) = rest.get(..20) else {
        return;
    };
    let base32 = |b: &u8| b.is_ascii_uppercase() || (b'2'..=b'7').contains(b);
    let legacy =
        id.starts_with(b"A3T") && id[3].is_ascii_alphanumeric() && !id[3].is_ascii_lowercase();
    if !(legacy || matches!(&id[..4], b"AKIA" | b"ASIA" | b"ABIA" | b"ACCA"))
        || !id[4..].iter().all(base32)
        || rest.get(20).is_some_and(u8::is_ascii_alphanumeric)
        || id.ends_with(b"EXAMPLE")
        || entropy(id) < 3.0
    {
        return;
    }
    let shown = format!("{}…", String::from_utf8_lossy(&id[..4]));
    add(found, AWS_KEY_ID, at, 20, shown, id);
    let gap = rest[20..]
        .iter()
        .take(GAP + 1)
        .take_while(|b| {
            matches!(
                b,
                b' ' | b'\t' | b',' | b':' | b';' | b'|' | b'=' | b'"' | b'\''
            )
        })
        .count();
    if (1..=GAP).contains(&gap) {
        aws_secret(rest, at, 20 + gap, found);
    }
}

/// A 40-character AWS secret access key assigned to a name that ends in `secret_access_key`,
/// `aws_secret_key` or `aws_secret` in any case, with or without `_`, `-` or `.` (such as
/// `AWS_SECRET_ACCESS_KEY=`, `aws_secret_access_key = ` or `"SecretAccessKey": "`), or to
/// `Secret Access Key` written as words, as AWS labels it, also in bold Markdown. It is matched
/// from the `secret` in the name, so a name is matched once.
fn aws_secret_by_name(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    if !rest
        .get(..6)
        .is_some_and(|w| w.eq_ignore_ascii_case(b"secret"))
    {
        return;
    }
    const WORDS: &[u8] = b"secret access key";
    let words = rest
        .get(..WORDS.len())
        .is_some_and(|words| words.eq_ignore_ascii_case(WORDS));
    let len = if words {
        WORDS.len()
    } else {
        rest.iter()
            .take(NAME + 1)
            .take_while(|b| name_char(**b))
            .count()
    };
    if len > NAME {
        return;
    }
    let tail: Vec<u8> = rest[6..len]
        .iter()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(u8::to_ascii_lowercase)
        .collect();
    let aws = behind
        .strip_suffix(b"_")
        .or_else(|| behind.strip_suffix(b"-"))
        .or_else(|| behind.strip_suffix(b"."))
        .unwrap_or(behind);
    let aws = aws.len() >= 3 && aws[aws.len() - 3..].eq_ignore_ascii_case(b"aws");
    if !(tail == b"accesskey" || (aws && (tail == b"key" || tail.is_empty()))) {
        return;
    }
    let quotes = |from: usize| {
        rest[from..]
            .iter()
            .take(GAP)
            .take_while(|b| {
                matches!(b, b' ' | b'\t' | b'"' | b'\'' | b'`') || (words && **b == b'*')
            })
            .count()
    };
    let mut i = len + quotes(len);
    match rest.get(i..i + 2) {
        Some(b":=" | b"=>") => i += 2,
        Some([b'=' | b':', ..]) => i += 1,
        _ => return,
    }
    i += quotes(i);
    aws_secret(rest, at, i, found);
}

/// A secret access key at `rest[from..]`: 40 base64 characters that look random (a 40-character
/// hex string does not), as a whole word, and not AWS's documentation example.
fn aws_secret(rest: &[u8], at: usize, from: usize, found: &mut Vec<Match>) {
    let Some(value) = rest.get(from..from + AWS_SECRET_LEN) else {
        return;
    };
    let after = rest.get(from + AWS_SECRET_LEN).copied();
    if value.iter().all(|&b| base64_char(b))
        && !after.is_some_and(|b| base64_char(b) || b == b'=')
        && !value.windows(7).any(|w| w == b"EXAMPLE")
        && entropy(value) >= 4.3
    {
        add(
            found,
            AWS_SECRET,
            at + from,
            AWS_SECRET_LEN,
            "…".to_string(),
            value,
        );
    }
}

/// Whether a secret looks like a placeholder: few distinct characters (entropy under `min`) or a
/// run of six characters counting up (`abcdef`, `123456`).
fn placeholder(value: &[u8], min: f64) -> bool {
    entropy(value) < min
        || value
            .windows(6)
            .any(|w| w.windows(2).all(|p| p[1] == p[0] + 1))
}

/// Whether a value is a documentation example, known by its fingerprint so no example value is
/// written here.
fn example(value: &[u8], examples: &[&str]) -> bool {
    examples.contains(&fingerprint(value).as_str())
}

/// Whether `behind` ends in a byte that could be part of the same word. A percent escape (`%3D`)
/// or a backslash escape (`\n`) just before is a word boundary, as in an encoded or escaped string.
fn glued(behind: &[u8], more: &[u8]) -> bool {
    let escaped = match behind {
        [.., b'%', a, b] => a.is_ascii_hexdigit() && b.is_ascii_hexdigit(),
        [.., b'\\', b'n' | b'r' | b't'] => true,
        _ => false,
    };
    !escaped
        && behind
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || more.contains(b))
}

/// Slack's documentation examples (`xoxp-111-222-333-` and a 6, 10 or 32-character secret).
const SLACK_EXAMPLES: [&str; 3] = [
    "sha256:521750beb107b81b",
    "sha256:682f300051648c5b",
    "sha256:73c7821d4b62abc6",
];
/// The example key in Google Cloud's API key documentation.
const GOOGLE_EXAMPLES: [&str; 1] = ["sha256:9caf288ff6a47551"];

/// A Slack token: `xoxb-` (bot), `xoxp-` (user), `xapp-` (app-level), `xoxe.xapp-` (rotating
/// app-level) or `xwfp-` (workflow), as in Slack's token documentation, or `xoxe-`, `xoxe.xoxb-`,
/// `xoxe.xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` or `xoxo-`, as in Gitleaks' rules. Sections of
/// letters and digits separated by `-` follow, one of them all digits (a team or user ID; for
/// `xoxa-`, `xoxr-` and `xwfp-`, whose shape is not documented, a digit anywhere). The last section
/// is the secret: at least 6 characters (tokens made before August 2016 have 6 or 10, in hex) that
/// look random for their length, since a short secret cannot have many bits per character. A
/// secret under 20 characters must be hex, so a word such as `faketoken` after real-looking IDs
/// is not one, and one under 10 needs at least 20 characters after the prefix. Slack's
/// documentation examples are left out.
fn slack_token(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    const PREFIXES: [&[u8]; 12] = [
        b"xoxe.xoxb-",
        b"xoxe.xoxp-",
        b"xoxe.xapp-",
        b"xoxb-",
        b"xoxp-",
        b"xoxe-",
        b"xoxa-",
        b"xoxr-",
        b"xoxs-",
        b"xoxo-",
        b"xapp-",
        b"xwfp-",
    ];
    let Some(prefix) = PREFIXES.iter().find(|p| rest.starts_with(p)) else {
        return;
    };
    if glued(behind, b"_-.") {
        return;
    }
    let body = rest[prefix.len()..]
        .iter()
        .take(SLACK_MAX + 1)
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'-')
        .count();
    let value = &rest[prefix.len()..prefix.len() + body];
    let trimmed = value.len() - value.iter().rev().take_while(|b| **b == b'-').count();
    let value = &value[..trimmed];
    let secret = value.rsplit(|b| *b == b'-').next().unwrap_or(value);
    let len = prefix.len() + trimmed;
    let ids = &value[..value.len() - secret.len()];
    let numbered = if matches!(&prefix[..], b"xoxa-" | b"xoxr-" | b"xwfp-") {
        value.iter().any(u8::is_ascii_digit)
    } else {
        ids.split(|b| *b == b'-')
            .any(|s| !s.is_empty() && s.iter().all(u8::is_ascii_digit))
    };
    if body > SLACK_MAX
        || trimmed < 16
        || secret.len() < 6
        || (secret.len() < 10 && trimmed < 20)
        || (secret.len() < 20 && !secret.iter().all(u8::is_ascii_hexdigit))
        || !numbered
        || placeholder(secret, (secret.len() as f64).log2().min(4.5) - 1.5)
        || example(&rest[..len], &SLACK_EXAMPLES)
    {
        return;
    }
    let shown = format!("{}…", String::from_utf8_lossy(prefix));
    add(found, SLACK_TOKEN, at, len, shown, &rest[..len]);
}

/// A Slack webhook URL: `hooks.slack.com/` (or `hooks.slack-gov.com/` for GovSlack), then
/// `services/`, `workflows/`, `triggers/` or nothing, then IDs and a secret separated by `/`. The
/// last part is the secret, at least 20 characters that look random, so the documentation
/// example (`XXXX…`) is left out. The fingerprint covers the part after the host, so the same
/// webhook gets the same fingerprint with and without `https://`.
fn slack_webhook(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    let Some(host) = [&b"hooks.slack.com/"[..], b"hooks.slack-gov.com/"]
        .into_iter()
        .find(|h| rest.starts_with(h))
    else {
        return;
    };
    if glued(behind, b"_-.") {
        return;
    }
    let after = &rest[host.len()..];
    let kind = [&b"services/"[..], b"workflows/", b"triggers/"]
        .into_iter()
        .find(|k| after.starts_with(k))
        .map_or(0, <[u8]>::len);
    let path = after[kind..]
        .iter()
        .take(WEBHOOK_MAX + 1)
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'/' || **b == b'+')
        .count();
    let value = &after[kind..kind + path];
    let secret = value.rsplit(|b| *b == b'/').next().unwrap_or(value);
    if !(40..=WEBHOOK_MAX).contains(&path)
        || value.iter().filter(|b| **b == b'/').count() < 2
        || secret.len() < 20
        || placeholder(secret, 3.0)
    {
        return;
    }
    let len = host.len() + kind + path;
    let shown = format!(
        "{}{}…",
        String::from_utf8_lossy(host),
        String::from_utf8_lossy(&after[..kind])
    );
    add(found, SLACK_WEBHOOK, at, len, shown, &rest[host.len()..len]);
}

/// A Stripe secret key (`sk_live_`, `sk_test_`, or `sk_org_` for an organization key) or
/// restricted key (`rk_live_`, `rk_test_`), as in Stripe's API key documentation, and at least 16
/// letters and digits that look random, as a whole word. Publishable keys (`pk_`) are meant to
/// be public and are not looked for. Test keys are reported too: the prefix in the redacted form
/// says which mode a key is for.
fn stripe_key(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    let Some(prefix) = [
        &b"sk_live_"[..],
        b"sk_test_",
        b"sk_org_",
        b"rk_live_",
        b"rk_test_",
    ]
    .into_iter()
    .find(|p| rest.starts_with(p)) else {
        return;
    };
    if glued(behind, b"_") {
        return;
    }
    let body = rest[prefix.len()..]
        .iter()
        .take(STRIPE_MAX + 1)
        .take_while(|b| b.is_ascii_alphanumeric())
        .count();
    let len = prefix.len() + body;
    let value = &rest[prefix.len()..len];
    if !(16..=STRIPE_MAX).contains(&body) || rest.get(len) == Some(&b'_') || placeholder(value, 3.0)
    {
        return;
    }
    let rule = if prefix[0] == b's' {
        STRIPE_SECRET
    } else {
        STRIPE_RESTRICTED
    };
    let shown = format!("{}…", String::from_utf8_lossy(prefix));
    add(found, rule, at, len, shown, &rest[..len]);
}

/// A Stripe webhook signing secret: `whsec_` (as in Stripe's webhook documentation) and at least
/// 24 letters and digits that look random, as a whole word.
fn stripe_webhook_secret(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    if !rest.starts_with(b"whsec_") || glued(behind, b"_") {
        return;
    }
    let body = rest[6..]
        .iter()
        .take(STRIPE_MAX + 1)
        .take_while(|b| b.is_ascii_alphanumeric())
        .count();
    let len = 6 + body;
    if !(24..=STRIPE_MAX).contains(&body)
        || rest.get(len) == Some(&b'_')
        || placeholder(&rest[6..len], 3.0)
    {
        return;
    }
    add(
        found,
        STRIPE_WEBHOOK,
        at,
        len,
        "whsec_…".to_string(),
        &rest[..len],
    );
}

/// A Google API key: `AIza` and 35 letters, digits, `_` or `-` that look random, as a whole word,
/// as in Google Cloud's API key documentation example and Gitleaks' rule. The documentation
/// example is left out.
fn google_api_key(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-';
    let Some(key) = rest.get(..GOOGLE_LEN) else {
        return;
    };
    if !key.starts_with(b"AIza")
        || !key[4..].iter().all(word)
        || rest.get(GOOGLE_LEN).is_some_and(word)
        || glued(behind, b"_-")
        || placeholder(&key[4..], 3.5)
        || example(key, &GOOGLE_EXAMPLES)
    {
        return;
    }
    add(
        found,
        GOOGLE_API_KEY,
        at,
        GOOGLE_LEN,
        "AIza…".to_string(),
        key,
    );
}

/// Counts the bytes at the start of `text` that `ok` accepts, stopping one past `max`.
fn run(text: &[u8], max: usize, ok: fn(u8) -> bool) -> usize {
    text.iter().take(max + 1).take_while(|b| ok(**b)).count()
}

fn url64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Whether a value has at least `kinds` of: digits, capital letters, small letters. A random
/// value of 20 or more characters almost always has all three; a word or a placeholder rarely
/// does.
fn mixed(value: &[u8], kinds: usize) -> bool {
    [
        u8::is_ascii_digit,
        u8::is_ascii_uppercase,
        u8::is_ascii_lowercase,
    ]
    .iter()
    .filter(|class| value.iter().any(class))
    .count()
        >= kinds
}

/// `OpenAI` in base64, which older OpenAI keys carry in the middle (Gitleaks' keyword for them).
const OPENAI_MARK: &[u8] = b"T3BlbkFJ";
/// The most characters after an OpenAI or Anthropic key's prefix.
const AI_MAX: usize = 255;

/// An OpenAI API key: `sk-proj-` (project), `sk-svcacct-` (service account), `sk-admin-` (admin,
/// as in OpenAI's admin key reference) or `sk-None-` (a user key with no project, as seen in OpenAI's
/// community forum; OpenAI documents no format), then at least 40 letters, digits, `_` or `-` that look
/// random, as a whole word; or an older key, `sk-` and 20 letters and digits, `T3BlbkFJ` and 20
/// more, as in Gitleaks' rule. Gitleaks wants `T3BlbkFJ` in the newer keys too; Vorda does not,
/// since their prefix is OpenAI's own. Without `T3BlbkFJ`, one character in 20 must be a digit
/// (a random key has about one in six), so words joined by `-` after the prefix are not a key.
fn openai_key(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    if glued(behind, b"_-") {
        return;
    }
    let prefix = [&b"sk-proj-"[..], b"sk-svcacct-", b"sk-admin-", b"sk-None-"]
        .into_iter()
        .find(|p| rest.starts_with(p));
    let (prefix, len) = if let Some(prefix) = prefix {
        let body = run(&rest[prefix.len()..], AI_MAX, url64);
        let value = &rest[prefix.len()..prefix.len() + body];
        let marked = value.windows(OPENAI_MARK.len()).any(|w| w == OPENAI_MARK);
        let digits = value.iter().filter(|b| b.is_ascii_digit()).count();
        if !(40..=AI_MAX).contains(&body)
            || !mixed(value, 3)
            || placeholder(value, 3.5)
            || (!marked && digits * 20 < body)
        {
            return;
        }
        (prefix, prefix.len() + body)
    } else {
        let body = run(&rest[3..], 48, |b| b.is_ascii_alphanumeric());
        if body != 48 || &rest[23..31] != OPENAI_MARK || matches!(rest.get(51), Some(b'_' | b'-')) {
            return;
        }
        let halves = [&rest[3..23], &rest[31..51]].concat();
        if !mixed(&halves, 3) || placeholder(&halves, 3.5) {
            return;
        }
        (&b"sk-"[..], 51)
    };
    let shown = format!("{}…", String::from_utf8_lossy(prefix));
    add(found, OPENAI_KEY, at, len, shown, &rest[..len]);
}

/// An Anthropic key: `sk-ant-`, a kind of up to 8 small letters and two digits (`api03` for an API
/// key and `admin01` for an Admin API key, as in Anthropic's API documentation and Gitleaks'
/// rules), `-`, then at least 80 letters, digits, `_` or `-` that look random, as a whole word.
/// Gitleaks wants exactly 93 and then `AA`; Vorda takes other lengths and kinds, since GitHub's
/// secret scanning lists more kinds of Anthropic key than those two.
fn anthropic_key(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    let Some(after) = rest.strip_prefix(b"sk-ant-") else {
        return;
    };
    if glued(behind, b"_-") {
        return;
    }
    let letters = after
        .iter()
        .take(9)
        .take_while(|b| b.is_ascii_lowercase())
        .count();
    let kind = letters + 3;
    match after.get(letters..kind) {
        Some([a, b, b'-'])
            if (1..=8).contains(&letters) && a.is_ascii_digit() && b.is_ascii_digit() => {}
        _ => return,
    }
    let body = run(&after[kind..], AI_MAX, url64);
    let value = &after[kind..kind + body];
    if !(80..=AI_MAX).contains(&body) || !mixed(value, 3) || placeholder(value, 3.5) {
        return;
    }
    let len = 7 + kind + body;
    let shown = format!("{}…", String::from_utf8_lossy(&rest[..7 + kind]));
    add(found, ANTHROPIC_KEY, at, len, shown, &rest[..len]);
}

/// A fine-grained GitHub personal access token: `github_pat_` and 82 letters, digits or `_` that
/// look random, as a whole word, as in Gitleaks' rule. GitHub's documentation does not give the
/// format, and Vorda knows of no checksum in it, so it is a pattern finding.
fn github_pat(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    const LEN: usize = 82;
    if !rest.starts_with(b"github_pat_") || glued(behind, b"_-") {
        return;
    }
    let body = run(&rest[11..], LEN, |b| b.is_ascii_alphanumeric() || b == b'_');
    let value = &rest[11..11 + body];
    if body != LEN
        || rest.get(11 + body) == Some(&b'-')
        || !mixed(value, 3)
        || placeholder(value, 3.5)
    {
        return;
    }
    let len = 11 + LEN;
    add(
        found,
        GITHUB_PAT,
        at,
        len,
        "github_pat_…".to_string(),
        &rest[..len],
    );
}

/// GitLab's older tokens, from before its routable format: a prefix from GitLab's token
/// documentation (or `GR1348941` for a runner registration token) and a fixed number of letters,
/// digits, `_` or `-` (lowercase hex for a pipeline trigger token), as in Gitleaks' rules, as a
/// whole word that looks random. GitLab's documentation says a personal access token is 20
/// characters. Routable tokens carry a checksum and a `.` after their body, so they are verified
/// findings instead (or, with a wrong checksum, not findings). CI/CD job tokens (`glcbt-`) end with their job, so they are not looked for.
const GITLAB: [(&[u8], usize); 11] = [
    (b"glpat-", 20),
    (b"gldt-", 20),
    (b"glrt-", 20),
    (b"glft-", 20),
    (b"glsoat-", 20),
    (b"glffct-", 20),
    (b"glimt-", 25),
    (b"glagent-", 50),
    (b"gloas-", 64),
    (b"glptt-", 40),
    (b"GR1348941", 20),
];

fn gitlab_token(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    let Some(&(prefix, want)) = GITLAB.iter().find(|(p, _)| rest.starts_with(p)) else {
        return;
    };
    if glued(behind, b"_-") {
        return;
    }
    let body = run(&rest[prefix.len()..], want, url64);
    let value = &rest[prefix.len()..prefix.len() + body];
    let hex = |b: &u8| b.is_ascii_digit() || (b'a'..=b'f').contains(b);
    let end = prefix.len() + body;
    // A `.` and more after the body is a routable token's separator: that token is the checksum
    // rule's, verified or not, and never this rule's.
    let routable =
        rest.get(end) == Some(&b'.') && rest.get(end + 1).is_some_and(u8::is_ascii_alphanumeric);
    if body != want
        || routable
        || (prefix == b"glptt-" && !value.iter().all(hex))
        || !mixed(value, 2)
        || placeholder(value, 3.0)
    {
        return;
    }
    let len = prefix.len() + want;
    let shown = format!("{}…", String::from_utf8_lossy(prefix));
    add(found, GITLAB_TOKEN, at, len, shown, &rest[..len]);
}

/// Database URL schemes, longest first where one starts another.
const DATABASES: [&[u8]; 11] = [
    b"postgresql",
    b"postgres",
    b"mysql2",
    b"mysql",
    b"mariadb",
    b"mongodb+srv",
    b"mongodb",
    b"rediss",
    b"redis",
    b"amqps",
    b"amqp",
];
/// The most characters in a URL's `user:password` and in its host list.
const USERINFO: usize = 256;
const HOSTS: usize = 255;

/// Passwords that stand for one: placeholders, defaults and words from documentation.
const NOT_PASSWORDS: [&str; 20] = [
    "pass", "pwd", "test", "user", "username", "admin", "root", "guest", "postgres", "mysql",
    "mariadb", "mongo", "mongodb", "redis", "rabbitmq", "foo", "bar", "foobar", "dbpass", "none",
];
/// Words that make a password a placeholder wherever they appear in it.
const PLACEHOLDER_WORDS: [&str; 7] = [
    "password", "passwd", "secret", "changeme", "changeit", "example", "your",
];

/// A database URL with a password: `postgres://`, `postgresql://`, `mysql://`, `mysql2://`,
/// `mariadb://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`, `amqp://` or `amqps://`,
/// optionally with a driver (`postgresql+psycopg2://`), then `user:password@` and a host, as in
/// the PostgreSQL, MySQL, MongoDB and Redis URL formats. A password that is a placeholder, a
/// template (`${DB_PASSWORD}`, `<password>`, `{{ pass }}`, also percent-encoded), a default word
/// or the user name is left out, as is a URL whose host is an example domain, and one to this
/// computer (`localhost`, `127.0.0.1`) unless its password looks random. A password given as
/// `?password=` on JDBC URLs is handled by `jdbc_url`.
///
/// The fingerprint is taken over the scheme, user and host, never the password: a weak password
/// could be guessed back from an unsalted fingerprint in a baseline or SARIF file, and a salt
/// kept beside it would not stop that. So a new password at the same address keeps matching an
/// earlier baseline entry, though a history scan reports it as a new finding.
fn database_url(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    if glued(behind, b"_-+.") {
        return;
    }
    let Some(name) = DATABASES.iter().find(|n| rest.starts_with(n)) else {
        return;
    };
    let mut i = name.len();
    if rest.get(i) == Some(&b'+') && !name.contains(&b'+') {
        let driver = run(&rest[i + 1..], 20, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
        });
        if !(1..=20).contains(&driver) {
            return;
        }
        i += 1 + driver;
    }
    let scheme = &rest[..i];
    if !rest[i..].starts_with(b"://") {
        return;
    }
    let auth = i + 3;
    let userinfo = run(&rest[auth..], USERINFO, |b| {
        b.is_ascii_graphic()
            && !matches!(b, b'@' | b'/' | b'?' | b'#' | b'"' | b'\'' | b'`' | b'\\')
    });
    if userinfo > USERINFO || rest.get(auth + userinfo) != Some(&b'@') {
        return;
    }
    let info = &rest[auth..auth + userinfo];
    let Some(colon) = info.iter().position(|&b| b == b':') else {
        return;
    };
    let (user, password) = (&info[..colon], &info[colon + 1..]);
    let from = auth + userinfo + 1;
    let mut hosts = run(&rest[from..], HOSTS, database_host_char);
    if hosts > HOSTS {
        return;
    }
    while hosts > 0 && matches!(rest[from + hosts - 1], b'.' | b':' | b',') {
        hosts -= 1;
    }
    let host = &rest[from..from + hosts];
    let random = password.len() >= 12 && mixed(password, 2) && entropy(password) >= 3.0;
    if host.is_empty()
        || not_a_password(user, password)
        || example_host(host)
        || (local_host(host) && !random)
    {
        return;
    }
    let len = from + hosts;
    let place = [scheme, b"://", user, b"@", host].concat();
    let shown = format!("{}://…", String::from_utf8_lossy(scheme));
    add_keyed(found, DATABASE_URL, at, len, shown, &place, &rest[..len]);
}

fn database_host_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']' | b',')
}

/// JDBC connection URLs with the password in the query, as in pgJDBC and Connector/J.
fn jdbc_url(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    const URL_MAX: usize = 2048;
    let Some(jdbc) = rest.strip_prefix(b"jdbc:") else {
        return;
    };
    if glued(behind, b"_-+.") {
        return;
    }
    let Some(prefix) = [b"postgresql://".as_slice(), b"mysql://", b"mariadb://"]
        .into_iter()
        .find(|prefix| jdbc.starts_with(prefix))
    else {
        return;
    };
    let data = &jdbc[prefix.len()..];
    let len = run(data, URL_MAX, |b| {
        b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'`' | b'\\' | b'#')
    });
    if len > URL_MAX {
        return;
    }
    let data = &data[..len];
    let Some(query) = data.iter().position(|&b| b == b'?') else {
        return;
    };
    let (address, params) = (&data[..query], &data[query + 1..]);
    let host = address.split(|&b| b == b'/').next().unwrap_or_default();
    // Driver-specific host property blocks can carry credentials of their own.
    if host.is_empty() || !host.iter().copied().all(database_host_char) || example_host(host) {
        return;
    }
    let param = |name: &[u8]| {
        params
            .split(|&b| b == b'&')
            .filter_map(|p| p.strip_prefix(name))
            .next_back()
    };
    let Some(password) = param(b"password=") else {
        return;
    };
    let user = param(b"user=").unwrap_or_default();
    let random = password.len() >= 12 && mixed(password, 2) && entropy(password) >= 3.0;
    if not_a_password(user, password) || (local_host(host) && !random) {
        return;
    }
    let len = b"jdbc:".len() + prefix.len() + data.len();
    add_keyed(
        found,
        DATABASE_URL,
        at,
        len,
        format!("jdbc:{}…", String::from_utf8_lossy(prefix)),
        &[b"jdbc:".as_slice(), prefix, address, b"?user=", user].concat(),
        &rest[..len],
    );
}

fn not_a_password(user: &[u8], password: &[u8]) -> bool {
    let lower = password.to_ascii_lowercase();
    let text = String::from_utf8_lossy(&lower);
    password.is_empty()
        || entropy(password) < 1.0
        || password.eq_ignore_ascii_case(user)
        || [
            &b"$"[..],
            b"%(",
            b"%s",
            b"%3c",
            b"%24",
            b"%7b",
            b"%5b",
            b"{",
            b"<",
            b"[",
            b"*",
            b"...",
        ]
        .iter()
        .any(|p| lower.starts_with(p))
        || NOT_PASSWORDS.contains(&text.as_ref())
        || PLACEHOLDER_WORDS.iter().any(|w| text.contains(w))
}

/// The first host's name, without its port.
fn first_host(hosts: &[u8]) -> Vec<u8> {
    let host = hosts.split(|&b| b == b',').next().unwrap_or(hosts);
    let host = match host.strip_prefix(b"[") {
        Some(v6) => v6.split(|&b| b == b']').next().unwrap_or(v6),
        None => host.split(|&b| b == b':').next().unwrap_or(host),
    };
    host.to_ascii_lowercase()
}

fn local_host(hosts: &[u8]) -> bool {
    let host = first_host(hosts);
    host == b"localhost"
        || host.ends_with(b".localhost")
        || host.starts_with(b"127.")
        || host == b"0.0.0.0"
        || host == b"::1"
}

/// A host in a reserved example or test domain, or with `example` as one of its names
/// (`cluster0.example.mongodb.net` in MongoDB's documentation).
fn example_host(hosts: &[u8]) -> bool {
    let host = first_host(hosts);
    host.split(|&b| b == b'.').any(|label| label == b"example")
        || [&b".test"[..], b".invalid"]
            .iter()
            .any(|t| host.ends_with(t))
}

/// The most characters in a JWT's header, payload and signature.
const JWT_HEADER: usize = 1024;
const JWT_PAYLOAD: usize = 6144;
const JWT_SIGNATURE: usize = 1024;
const _: () = assert!(JWT_HEADER + JWT_PAYLOAD + JWT_SIGNATURE + 5 <= SPAN);

/// The example tokens in RFC 7519 and on jwt.io.
const JWT_EXAMPLES: [&str; 2] = ["sha256:d6dfe8e1ad34037a", "sha256:56c99e6f6c17335d"];

/// A signed JSON Web Token: a header and a payload in base64url, each a JSON object (so starting
/// `eyJ`), the header naming its `alg`, and a signature of at least 32 characters that look
/// random, joined by `.`, as in RFC 7519, as a whole word. A token with no signature (`alg` `none`)
/// is not one: anyone can make it. Expiry is not checked, so a result does not change with the
/// date; an expired token still shows its claims and can be tried against a weak signing key.
fn jwt(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    if !rest.starts_with(b"eyJ") || glued(behind, b"_-.") {
        return;
    }
    let header = run(rest, JWT_HEADER, url64);
    if !(16..=JWT_HEADER).contains(&header) || rest.get(header) != Some(&b'.') {
        return;
    }
    let p = header + 1;
    let payload = run(&rest[p..], JWT_PAYLOAD, url64);
    if !rest[p..].starts_with(b"eyJ")
        || !(16..=JWT_PAYLOAD).contains(&payload)
        || rest.get(p + payload) != Some(&b'.')
    {
        return;
    }
    let s = p + payload + 1;
    let signature = run(&rest[s..], JWT_SIGNATURE, url64);
    if !(32..=JWT_SIGNATURE).contains(&signature) || placeholder(&rest[s..s + signature], 3.5) {
        return;
    }
    let names_alg = base64url(&rest[..header])
        .is_some_and(|h| h.starts_with(b"{") && h.windows(5).any(|w| w == b"\"alg\""));
    let len = s + signature;
    if !names_alg || example(&rest[..len], &JWT_EXAMPLES) {
        return;
    }
    add(found, JWT, at, len, "eyJ…".to_string(), &rest[..len]);
}

/// PASETO versions 1–4. The encoded body must hold both the cryptographic overhead
/// for its version and purpose and a nonempty message. The token includes any footer.
fn paseto(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    const MAX_BODY: usize = 6144;
    const MAX_FOOTER: usize = 1024;
    let Some((start, overhead)) = (match rest.get(..9) {
        Some(b"v1.local." | b"v3.local.") => Some((9, 80)),
        Some(b"v2.local.") => Some((9, 40)),
        Some(b"v4.local.") => Some((9, 64)),
        _ => match rest.get(..10) {
            Some(b"v1.public.") => Some((10, 256)),
            Some(b"v2.public." | b"v4.public.") => Some((10, 64)),
            Some(b"v3.public.") => Some((10, 96)),
            _ => None,
        },
    }) else {
        return;
    };
    if glued(behind, b"_-.") {
        return;
    }
    let body = run(&rest[start..], MAX_BODY, url64);
    if body <= overhead * 4 / 3 || body > MAX_BODY {
        return;
    }
    let body_end = start + body;
    let body = &rest[start..body_end];
    let Ok(decoded) = URL_SAFE_NO_PAD.decode(body) else {
        return;
    };
    if decoded.len() <= overhead {
        return;
    }
    // Public bodies end in a signature. The preceding message can be repetitive plaintext.
    let is_placeholder = if rest[..start].ends_with(b".public.") {
        let signature = &decoded[decoded.len() - overhead..];
        placeholder(URL_SAFE_NO_PAD.encode(signature).as_bytes(), 3.5)
    } else {
        placeholder(body, 3.5)
    };
    if is_placeholder {
        return;
    }
    let mut len = body_end;
    if rest.get(len) == Some(&b'.') && rest.get(len + 1).is_some_and(|&b| url64(b)) {
        let footer = run(&rest[len + 1..], MAX_FOOTER, url64);
        if footer > MAX_FOOTER
            || URL_SAFE_NO_PAD
                .decode(&rest[len + 1..len + 1 + footer])
                .is_err()
        {
            return;
        }
        len += 1 + footer;
    }
    if rest
        .get(len)
        .is_some_and(|&b| matches!(b, b'=' | b'+' | b'/'))
    {
        return;
    }
    let shown = format!("{}…", String::from_utf8_lossy(&rest[..start]));
    add(found, PASETO, at, len, shown, &rest[..len]);
}

/// A literal assignment to a credential-shaped environment variable on its own line.
fn shell_credential(rest: &[u8], behind: &[u8], at: usize, found: &mut Vec<Match>) {
    let Some(prefix) = [b"_TOKEN=".as_slice(), b"_API_KEY=", b"_SECRET_KEY="]
        .into_iter()
        .find(|prefix| rest.starts_with(prefix))
    else {
        return;
    };
    let statement = behind.rsplit(|&b| b == b'\n').next().unwrap_or_default();
    let Ok(statement) = std::str::from_utf8(statement) else {
        return;
    };
    let statement = statement.trim_start_matches([' ', '\t']);
    let name = statement
        .strip_prefix("export ")
        .or_else(|| statement.strip_prefix("export\t"))
        .map_or(statement, |name| name.trim_start_matches([' ', '\t']));
    if name.len() > 50
        || !name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        || !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return;
    }
    let mut start = prefix.len();
    let quote = rest
        .get(start)
        .copied()
        .filter(|&b| matches!(b, b'"' | b'\''));
    start += usize::from(quote.is_some());
    let value = shell_value(&rest[start..], quote);
    let name = [
        b"shell:".as_slice(),
        name.as_bytes(),
        &prefix[..prefix.len() - 1],
    ]
    .concat();
    // Reserve the name's occurrence even when the value cannot be a generic finding.
    found.push(Match {
        id: SHELL_TOKEN,
        kind: SHELL_KIND,
        pattern: true,
        start: at + start,
        len: value.map_or(0, <[u8]>::len),
        redacted: "…".to_string(),
        fingerprint: fingerprint(&name),
        key: value.map_or_else(String::new, fingerprint),
        suppressed: value.is_none(),
    });
}

fn shell_value(text: &[u8], quote: Option<u8>) -> Option<&[u8]> {
    let len = run(text, 128, |b| url64(b) || b"+.!/%=".contains(&b));
    if !(20..=128).contains(&len) {
        return None;
    }
    let (value, mut tail) = text.split_at(len);
    if let Some(q) = quote {
        tail = tail.strip_prefix(&[q])?;
    }
    let whitespace = run(tail, 128, |b| matches!(b, b' ' | b'\t'));
    let boundary = tail.get(whitespace);
    let standalone = matches!(boundary, None | Some(b'\n' | b'\r'))
        || (whitespace > 0 && boundary == Some(&b'#'));
    (standalone && mixed(value, 3) && !shell_placeholder(value)).then_some(value)
}

fn shell_placeholder(value: &[u8]) -> bool {
    let lower = value.to_ascii_lowercase();
    let text = String::from_utf8_lossy(&lower);
    value.starts_with(b"/")
        || value.iter().filter(|&&b| b == b'.').nth(1).is_some()
        || PLACEHOLDER_WORDS
            .iter()
            .chain(&["placeholder", "replaceme", "goeshere"])
            .any(|word| text.contains(word))
        || placeholder(value, 3.5)
}

/// Decodes unpadded base64url; `None` if a character is not in its alphabet.
fn base64url(text: &[u8]) -> Option<Vec<u8>> {
    let value = |b: u8| match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut n) = (0u32, 0);
    for &b in text {
        bits = (bits << 6 | u32::from(value(b)?)) & 0xFFFF;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(&'static str, usize, usize)> {
        let bytes = text.as_bytes();
        let mut all = Vec::new();
        for i in 0..bytes.len() {
            at(bytes, i, &bytes[i.saturating_sub(BEHIND)..i], &mut all);
        }
        all.iter().map(|m| (m.id, m.start, m.len)).collect()
    }

    /// Random-looking text from a fixed seed, made at run time so no key-shaped text is in the
    /// source.
    fn random(len: usize, alphabet: &[u8], mut n: u64) -> String {
        (0..len)
            .map(|_| {
                n ^= n << 13;
                n ^= n >> 7;
                n ^= n << 17;
                alphabet[(n % alphabet.len() as u64) as usize] as char
            })
            .collect()
    }

    const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn secret() -> String {
        random(40, BASE64, 0x9E37_79B9_7F4A_7C15)
    }

    fn id() -> String {
        format!("AKIA{}", random(16, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 7))
    }

    #[test]
    fn the_secret_and_key_id_shapes_pass_their_own_gates() {
        assert!(entropy(secret().as_bytes()) >= 4.3);
        assert_eq!(found(&id()), vec![(AWS_KEY_ID, 0, 20)]);
        let legacy = format!("A3TX{}", &id()[4..]);
        assert_eq!(found(&legacy), vec![(AWS_KEY_ID, 0, 20)]);
    }

    #[test]
    fn a_secret_is_found_after_its_name_in_common_forms() {
        let secret = secret();
        for line in [
            format!("aws_secret_access_key = {secret}"),
            format!("export AWS_SECRET_ACCESS_KEY=\"{secret}\""),
            format!("\"SecretAccessKey\": \"{secret}\","),
            format!("secretAccessKey: '{secret}'"),
            format!("prod.aws-secret-key := {secret};"),
            format!("AWS Secret Access Key: {secret}"),
            format!("secret access key = '{secret}'"),
            format!("- **Secret Access Key:** {secret}"),
            format!("**AWS secret access key**: `{secret}`"),
        ] {
            let start = line.find(&secret).unwrap();
            assert_eq!(found(&line), vec![(AWS_SECRET, start, 40)], "{line}");
        }
    }

    #[test]
    fn a_secret_right_after_a_key_id_is_found() {
        let (secret, id) = (secret(), id());
        let line = format!("deploy,{id},{secret}\n");
        assert_eq!(
            found(&line),
            vec![(AWS_KEY_ID, 7, 20), (AWS_SECRET, 28, 40)]
        );
    }

    #[test]
    fn look_alikes_are_not_secrets() {
        let (secret, id) = (secret(), id());
        let hex = "0123456789abcdef0123456789abcdef01234567";
        // AWS's documentation examples, split so no whole one is in the source.
        let docs_id = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
        let docs_secret = ["wJalrXUtnFEMI/K7MDENG/", "bPxRfiCY", "EXAMPLEKEY"].concat();
        for text in [
            format!("aws_secret_access_key = {hex}"),
            format!("aws_secret_access_key = {docs_secret}"),
            format!("aws_secret_access_key = {secret}x"),
            format!("my_secret_access_key_id = {secret}"),
            format!("AWS Secret Access Key: {docs_secret}"),
            format!("the secret access keys: {secret}"),
            format!("secret access key {secret}"),
            format!("**Secret Access Key:** {docs_secret}"),
            format!("**Secret Access Key** {secret}"),
            format!("aws_secret_access_key = **{secret}**"),
            format!("x{id}"),
            format!("{id}9"),
            docs_id,
            format!("AKIA{}", "A".repeat(16)),
            format!("token = {secret}"),
        ] {
            assert_eq!(found(&text), vec![], "{text}");
        }
    }

    fn key_body(lines: usize) -> String {
        // A fixed, random-looking body made here; not a real key.
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut n: u64 = 0x2545_F491_4F6C_DD1D;
        (0..lines)
            .map(|_| {
                (0..64)
                    .map(|_| {
                        n ^= n << 13;
                        n ^= n >> 7;
                        n ^= n << 17;
                        alphabet[(n % 64) as usize] as char
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn private_keys_are_found_in_files_and_json_strings_with_one_fingerprint() {
        let body = key_body(4);
        let pem =
            format!("-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n"); // gitleaks:allow (fake test key)
        let json = format!(
            "{{\"private_key\": \"-----BEGIN PRIVATE KEY-----\\n{}\\n-----END PRIVATE KEY-----\\n\"}}",
            body.replace('\n', "\\n")
        );
        let encrypted = format!(
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00FF\n\n{body}\n-----END" // gitleaks:allow (fake test key)
        );
        let mut prints = Vec::new();
        for text in [&pem, &json, &encrypted] {
            let mut all = Vec::new();
            let start = text.find("-----BEGIN").unwrap();
            at(text.as_bytes(), start, &[], &mut all);
            assert_eq!(all.len(), 1, "{text}");
            assert_eq!(all[0].id, PRIVATE_KEY);
            prints.push(all[0].fingerprint.clone());
        }
        assert!(prints.iter().all(|p| *p == prints[0]));
        assert_eq!(found(&pem).len(), 1);
    }

    #[test]
    fn key_headers_without_a_random_body_are_not_keys() {
        let short = &key_body(1)[..40];
        for text in [
            "const HEADER = \"-----BEGIN RSA PRIVATE KEY-----\";".to_string(),
            "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----".to_string(), // gitleaks:allow (fake test key)
            "-----BEGIN PRIVATE KEY-----\n<your key here>\n-----END PRIVATE KEY-----".to_string(),
            format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END", "A".repeat(256)), // gitleaks:allow (fake test key)
            format!("-----BEGIN PRIVATE KEY-----\n{short}\n-----END PRIVATE KEY-----"),
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
                key_body(4)
            ),
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
                key_body(4)
            ),
        ] {
            assert_eq!(found(&text), vec![], "{text}");
        }
    }

    #[test]
    fn a_long_key_matches_to_the_end_of_its_body() {
        let body = key_body(100);
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"); // gitleaks:allow (fake test key)
        let end = pem.find("-----END").unwrap();
        assert!(body.len() > KEY_BODY);
        assert_eq!(found(&pem), vec![(PRIVATE_KEY, 0, end)]);
    }

    #[test]
    fn header_lines_too_long_or_holding_another_header_are_not_keys() {
        let line = format!(
            "{}\n{}\n-----END",
            "-----BEGIN PRIVATE KEY-----A:".repeat(100),
            key_body(4)
        );
        // Only the last header line is a header: the others hold the next `-----BEGIN`.
        let starts: Vec<_> = found(&line).iter().map(|f| (f.0, f.1)).collect();
        assert_eq!(starts, vec![(PRIVATE_KEY, 99 * 29)]);
        let long = format!(
            "-----BEGIN PRIVATE KEY-----\nComment: {}\n{}\n-----END",
            "x".repeat(HEADER),
            key_body(4)
        );
        assert_eq!(found(&long), vec![]);
        // A header line of exactly `HEADER` characters is still a header.
        let longest = long.replacen(&"x".repeat(HEADER), &"x".repeat(HEADER - 9), 1);
        assert_eq!(found(&longest).len(), 1);
    }

    const BASE62: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const DIGITS: &[u8] = b"0123456789";
    const HEX: &[u8] = b"0123456789abcdef";

    /// Each `(text, rule, prefix)`: the text holds one secret of that rule, starting with the
    /// prefix after the first `=`. Prefixes are joined here so no whole token is in the source.
    fn slack_stripe_google() -> Vec<(String, &'static str)> {
        let r = |len, alphabet, seed| random(len, alphabet, seed);
        let url64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
        let xox = |kind: &str| ["xo", "x", kind, "-"].concat();
        vec![
            (
                format!(
                    "SLACK={}{}-{}-{}",
                    xox("b"),
                    r(12, DIGITS, 1),
                    r(13, DIGITS, 2),
                    r(24, BASE62, 3)
                ),
                SLACK_TOKEN,
            ),
            (
                format!(
                    "t={}{}-{}-{}-{}",
                    xox("p"),
                    r(11, DIGITS, 4),
                    r(11, DIGITS, 5),
                    r(12, DIGITS, 6),
                    r(32, HEX, 7)
                ),
                SLACK_TOKEN,
            ),
            (
                format!(
                    "t={}1-A{}-{}-{}",
                    ["xa", "pp-"].concat(),
                    r(10, BASE62, 8),
                    r(13, DIGITS, 9),
                    r(64, HEX, 10)
                ),
                SLACK_TOKEN,
            ),
            (
                format!("t={}1-{}", ["xoxe.", "xapp-"].concat(), r(146, BASE62, 11)),
                SLACK_TOKEN,
            ),
            (
                format!("t={}1-{}", ["xoxe.", "xoxp-"].concat(), r(165, BASE62, 12)),
                SLACK_TOKEN,
            ),
            (
                format!("t={}1-{}", xox("e"), r(146, BASE62, 13)),
                SLACK_TOKEN,
            ),
            // User tokens made before August 2016 have a 6 or 10-character secret.
            (
                format!(
                    "t={}{}-{}-{}-{}",
                    xox("p"),
                    r(10, DIGITS, 26),
                    r(10, DIGITS, 27),
                    r(10, DIGITS, 28),
                    r(6, HEX, 29)
                ),
                SLACK_TOKEN,
            ),
            (
                format!(
                    "t={}{}-{}-{}-{}",
                    xox("p"),
                    r(9, DIGITS, 30),
                    r(9, DIGITS, 31),
                    r(10, DIGITS, 32),
                    r(10, HEX, 33)
                ),
                SLACK_TOKEN,
            ),
            (
                format!(
                    "url=https://{}services/T{}/B{}/{}",
                    ["hooks.", "slack.com/"].concat(),
                    r(10, BASE62, 14),
                    r(10, BASE62, 15),
                    r(24, BASE62, 16)
                ),
                SLACK_WEBHOOK,
            ),
            (
                format!(
                    "url={}T{}/B{}/{}",
                    ["hooks.", "slack-gov.com/"].concat(),
                    r(10, BASE62, 17),
                    r(10, BASE62, 18),
                    r(24, BASE62, 19)
                ),
                SLACK_WEBHOOK,
            ),
            (
                format!("key={}{}", ["sk_", "live_"].concat(), r(24, BASE62, 20)),
                STRIPE_SECRET,
            ),
            (
                format!("key='{}{}'", ["sk_", "test_"].concat(), r(99, BASE62, 21)),
                STRIPE_SECRET,
            ),
            (
                format!("key={}{}", ["sk_", "org_"].concat(), r(40, BASE62, 22)),
                STRIPE_SECRET,
            ),
            (
                format!("key=\"{}{}\"", ["rk_", "live_"].concat(), r(99, BASE62, 23)),
                STRIPE_RESTRICTED,
            ),
            (
                format!("key={}{}", ["wh", "sec_"].concat(), r(32, BASE62, 24)),
                STRIPE_WEBHOOK,
            ),
            (
                format!("key=\"{}{}\"", ["AI", "za"].concat(), r(35, url64, 25)),
                GOOGLE_API_KEY,
            ),
        ]
    }

    #[test]
    fn slack_stripe_and_google_secrets_are_found_whole_with_their_prefix_shown() {
        for (text, rule) in slack_stripe_google() {
            let start = text.find('=').unwrap() + 1;
            let start = start + usize::from(matches!(text.as_bytes()[start], b'\'' | b'"'));
            let start = text.find("hooks.").unwrap_or(start);
            let end = text.trim_end_matches(['\'', '"']).len();
            let bytes = text.as_bytes();
            let mut all = Vec::new();
            for i in 0..bytes.len() {
                at(bytes, i, &bytes[i.saturating_sub(BEHIND)..i], &mut all);
            }
            assert_eq!(all.len(), 1, "{text}");
            assert_eq!(
                (all[0].id, all[0].start, all[0].len),
                (rule, start, end - start),
                "{text}"
            );
            let shown = &all[0].redacted;
            assert!(shown.ends_with('…') && shown.len() < 40, "{shown}");
            // Only the prefix (and a webhook's host) is shown.
            assert!(
                text[start..].starts_with(shown.trim_end_matches('…')),
                "{shown}"
            );
        }
    }

    #[test]
    fn slack_stripe_and_google_look_alikes_are_not_secrets() {
        let r = |len, alphabet, seed| random(len, alphabet, seed);
        let xoxb = ["xo", "xb-"].concat();
        let sk = ["sk_", "live_"].concat();
        let aiza = ["AI", "za"].concat();
        let hooks = ["hooks.", "slack.com/services/"].concat();
        for text in [
            // Slack's documentation examples and common placeholders.
            ["xoxp-111-222-333-", "d6bc768412"].concat(),
            ["xoxp-111-222-333-", "d6bc768406e5c2e6958cfc399b438004"].concat(),
            ["xoxp-111-222-333-", "d6bc76"].concat(),
            format!("{xoxb}your-bot-token-here"),
            // Words after a loose prefix: no section of digits.
            ["xo", "xo-dark-floral-background"].concat(),
            ["xo", "xo-gossip-girl-season-two-soundtrack"].concat(),
            ["xo", "xs-", "abcd-efgh-ijkl-mnopqrstuv"].concat(),
            ["xo", "xo-2019-dark-floral-backgrounds"].concat(),
            // Placeholders after real-looking IDs, and a short hex secret after short IDs.
            format!(
                "{}{}-{}-faketoken",
                ["xo", "xp-"].concat(),
                r(11, DIGITS, 12),
                r(11, DIGITS, 13)
            ),
            format!(
                "{}{}-{}-{}-notarealtoken",
                ["xo", "xp-"].concat(),
                r(10, DIGITS, 14),
                r(10, DIGITS, 15),
                r(10, DIGITS, 16)
            ),
            format!(
                "{xoxb}{}-{}-REPLACEME",
                r(12, DIGITS, 17),
                r(13, DIGITS, 18)
            ),
            ["xo", "xp-123-456-789-abc123"].concat(),
            format!(
                "{xoxb}{}-{}-{}",
                "x".repeat(12),
                "x".repeat(13),
                "x".repeat(24)
            ),
            format!("{xoxb}1234567890-1234567890123-abcdefghijklmnopqrstuvwx"),
            format!(
                "my{xoxb}{}-{}-{}",
                r(12, DIGITS, 1),
                r(13, DIGITS, 2),
                r(24, BASE62, 3)
            ),
            format!("https://{hooks}T00000000/B00000000/{}", "X".repeat(24)),
            format!(
                "https://{hooks}T{}/B{}/short",
                r(10, BASE62, 4),
                r(10, BASE62, 5)
            ),
            // Stripe placeholders, publishable keys, and keys glued to longer words.
            format!("{sk}..."),
            format!("{sk}{}", "x".repeat(24)),
            format!("{}{}", ["pk_", "live_"].concat(), r(24, BASE62, 6)),
            format!("task_{}", &format!("{sk}{}", r(24, BASE62, 7))[3..]),
            format!("{sk}{}_v2", r(24, BASE62, 8)),
            format!("{sk}{}", r(12, BASE62, 9)),
            // Google's documentation example, a key that runs on, and one glued to a word.
            ["AIzaSyDaGmWKa4", "JsXZ-HjGw7ISLn_", "3namBGewQe"].concat(),
            format!("{aiza}{}", r(36, BASE62, 10)),
            format!("x{aiza}{}", r(35, BASE62, 11)),
            format!("{aiza}{}", "A".repeat(35)),
        ] {
            assert_eq!(found(&text), vec![], "{text}");
        }
    }

    fn account_file(sorted: bool) -> String {
        let key = format!(
            "-----BEGIN PRIVATE KEY-----\\n{}\\n-----END PRIVATE KEY-----\\n",
            key_body(4).replace('\n', "\\n")
        );
        let email = "\"client_email\": \"app@demo.iam.gserviceaccount.com\"";
        if sorted {
            format!("{{\"client_email\": \"x\", \"private_key\": \"{key}\", \"private_key_id\": \"{}\", \"project_id\": \"demo\", \"type\": \"service_account\"}}", random(40, HEX, 1))
        } else {
            format!("{{\n  \"type\": \"service_account\",\n  \"private_key\": \"{key}\",\n  {email},\n  \"client_id\": \"1\"\n}}\n")
        }
    }

    #[test]
    fn a_private_key_in_a_service_account_file_is_a_service_account_key_with_the_same_fingerprint()
    {
        let mut prints = Vec::new();
        for (text, rule) in [
            (account_file(false), GCP_SERVICE_ACCOUNT),
            (account_file(true), GCP_SERVICE_ACCOUNT),
            (
                format!(
                    "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                    key_body(4)
                ),
                PRIVATE_KEY,
            ),
            // The email before the key is not looked at, so this one stays a private key.
            (
                account_file(false)
                    .replace("\"type\": \"service_account\"", "\"type\": \"x\"")
                    .replace("gserviceaccount", "example"),
                PRIVATE_KEY,
            ),
        ] {
            let mut all = Vec::new();
            let start = text.find("-----BEGIN").unwrap();
            at(text.as_bytes(), start, &[], &mut all);
            assert_eq!(all.len(), 1, "{text}");
            assert_eq!(all[0].id, rule, "{text}");
            prints.push(all[0].fingerprint.clone());
        }
        assert!(prints.iter().all(|p| *p == prints[0]));
    }

    const URL64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";

    /// One token of each OpenAI, Anthropic, GitHub and GitLab shape, with its rule and the length
    /// of the prefix it shows. Prefixes are joined here so no whole token is in the source.
    fn ai_and_git() -> Vec<(String, &'static str, usize)> {
        let r = |len, alphabet, seed| random(len, alphabet, seed);
        let sk = |kind: &str| ["s", "k-", kind].concat();
        let mark = ["T3Blbk", "FJ"].concat();
        let mut all = vec![
            (sk("proj-") + &r(156, URL64, 21), OPENAI_KEY, 8),
            (
                sk("proj-") + &r(74, URL64, 22) + &mark + &r(74, URL64, 23),
                OPENAI_KEY,
                8,
            ),
            (sk("svcacct-") + &r(124, URL64, 24), OPENAI_KEY, 11),
            (sk("admin-") + &r(124, URL64, 25), OPENAI_KEY, 9),
            (
                sk("") + &r(20, BASE62, 26) + &mark + &r(20, BASE62, 27),
                OPENAI_KEY,
                3,
            ),
            (
                sk("ant-api03-") + &r(93, URL64, 28) + "AA",
                ANTHROPIC_KEY,
                13,
            ),
            (
                sk("ant-admin01-") + &r(93, URL64, 29) + "AA",
                ANTHROPIC_KEY,
                15,
            ),
            (sk("ant-oat01-") + &r(95, URL64, 30), ANTHROPIC_KEY, 13),
            (
                ["github", "_pat_"].concat() + &r(22, BASE62, 31) + "_" + &r(59, BASE62, 32),
                GITHUB_PAT,
                11,
            ),
            (["gl", "ptt-"].concat() + &r(40, HEX, 33), GITLAB_TOKEN, 6),
        ];
        for (i, (prefix, len)) in GITLAB.iter().enumerate() {
            if *prefix != b"glptt-" {
                let prefix = String::from_utf8_lossy(prefix).to_string();
                let token = prefix.clone() + &r(*len, URL64, 40 + i as u64);
                all.push((token, GITLAB_TOKEN, prefix.len()));
            }
        }
        all
    }

    #[test]
    fn openai_anthropic_github_and_gitlab_tokens_are_found_whole_with_their_prefix_shown() {
        for (token, rule, shown) in ai_and_git() {
            for (before, after) in [
                ("", ""),
                ("KEY=", "\n"),
                ("\"key\": \"", "\","),
                ("'", "';"),
                ("KEY=", ". "),
            ] {
                let text = format!("{before}{token}{after}");
                assert_eq!(
                    found(&text),
                    vec![(rule, before.len(), token.len())],
                    "{text}"
                );
            }
            let mut all = Vec::new();
            at(token.as_bytes(), 0, &[], &mut all);
            assert_eq!(all[0].redacted, format!("{}…", &token[..shown]), "{token}");
        }
    }

    #[test]
    fn openai_anthropic_github_and_gitlab_look_alikes_are_not_secrets() {
        let r = |len, alphabet, seed| random(len, alphabet, seed);
        let sk = |kind: &str| ["s", "k-", kind].concat();
        let mark = ["T3Blbk", "FJ"].concat();
        let pat = ["github", "_pat_"].concat();
        let glpat = ["gl", "pat-"].concat();
        for text in [
            // OpenAI: placeholders, the admin key reference's example, too short, glued to a word,
            // and a bare `sk-` key without OpenAI's marker (another vendor's shape).
            sk("proj-") + &"x".repeat(156),
            sk("proj-your-api-key-goes-here-and-stays-a-placeholder"),
            sk("admin-1234abcd"),
            sk("proj-") + &r(39, URL64, 1),
            // Words joined by `-` after the prefix: few digits and no `T3BlbkFJ`.
            sk("proj-Dashboard-Settings-Panel-Header-Toggle-Button-v2"),
            ["ta", &sk("proj-"), &r(156, URL64, 2)].concat(),
            sk("") + &r(48, BASE62, 3),
            sk("") + &r(19, BASE62, 4) + &mark + &r(21, BASE62, 5),
            sk("") + &r(20, BASE62, 6) + &mark + &r(20, BASE62, 7) + "_v2",
            // Anthropic: the truncated hint in its documentation, too short, no digits in the kind,
            // capitals in the kind, one repeated character, glued to a word.
            sk("ant-api03-R2D...igAA"),
            sk("ant-api03-") + &r(79, URL64, 8),
            sk("ant-api-") + &r(95, URL64, 9),
            sk("ant-API03-") + &r(95, URL64, 10),
            sk("ant-api03-") + &"A".repeat(95),
            ["x", &sk("ant-api03-"), &r(95, URL64, 11)].concat(),
            // GitHub: one short, one long, a placeholder, glued to a word, a dash after.
            pat.clone() + &r(81, BASE62, 12),
            pat.clone() + &r(83, BASE62, 13),
            pat.clone() + &"x".repeat(82),
            pat.clone() + "<your-token>",
            ["my", &pat, &r(82, BASE62, 14)].concat(),
            pat.clone() + &r(82, BASE62, 15) + "-x",
            // GitLab: too short or running on (a routable token is a verified finding instead),
            // placeholders, counting up, a trigger token that is not lowercase hex, glued.
            glpat.clone() + &r(19, URL64, 16),
            glpat.clone() + &r(21, URL64, 17),
            glpat.clone() + &r(27, URL64, 18) + ".01.0" + &r(8, HEX, 19),
            // A routable agent token whose body is exactly 50 characters, as an older one has.
            ["gl", "agent-"].concat() + &r(50, URL64, 22) + ".01.0" + &r(8, HEX, 23),
            ["gl", "agent-"].concat() + &r(50, URL64, 24) + "." + &r(9, HEX, 25),
            glpat.clone() + &"x".repeat(20),
            glpat.clone() + "yourpersonaltokenher",
            glpat.clone() + "1234567890abcdefghij",
            ["gl", "ptt-"].concat() + &r(40, HEX, 20).to_uppercase(),
            ["GR134", "8941"].concat() + &"x".repeat(20),
            ["my_", &glpat, &r(20, URL64, 21)].concat(),
        ] {
            assert_eq!(found(&text), vec![], "{text}");
        }
    }

    fn b64url(text: &str) -> String {
        let mut out = String::new();
        for chunk in text.as_bytes().chunks(3) {
            let n =
                chunk.iter().fold(0u32, |n, &b| n << 8 | u32::from(b)) << (8 * (3 - chunk.len()));
            for i in 0..=chunk.len() {
                out.push(URL64[(n >> (18 - 6 * i) & 63) as usize] as char);
            }
        }
        out
    }

    fn token(header: &str, payload: &str, signature: &str) -> String {
        [b64url(header), b64url(payload), signature.to_string()].join(".")
    }

    /// One database URL of each scheme and a few JWTs, with their rule, length and the
    /// fingerprinted text. Test values are made here so no whole one is in the source.
    fn db_and_jwt() -> Vec<(String, &'static str, usize, String)> {
        let r = |len, alphabet, seed| random(len, alphabet, seed);
        let mut all = Vec::new();
        for (i, scheme) in DATABASES.iter().enumerate() {
            let scheme = String::from_utf8_lossy(scheme);
            let password = r(16, BASE62, 60 + i as u64);
            let url = format!("{scheme}://app:{password}@db{i}.internal.corp:5432");
            all.push((
                url.clone(),
                DATABASE_URL,
                url.len(),
                format!("{scheme}://app@db{i}.internal.corp:5432"),
            ));
        }
        // `:/ /` is joined at run time, so no whole URL with a password is in the source.
        for (url, place) in [
            (
                "postgresql+psycopg2:/ /svc:Tr0ub4dor%263@pg.prod.corp/app",
                "postgresql+psycopg2://svc@pg.prod.corp",
            ),
            (
                "redis:/ /:hunter2x@cache.prod.corp:6379/0",
                "redis://@cache.prod.corp:6379",
            ),
            (
                "mongodb:/ /u:K9x!pQ2z@a.corp:27017,b.corp:27017/db",
                "mongodb://u@a.corp:27017,b.corp:27017",
            ),
            (
                "mysql:/ /ro:Zq8wYt3mLp0xVb7n@localhost:3306/app",
                "mysql://ro@localhost:3306",
            ),
        ] {
            let url = url.replace(":/ /", "://");
            let end = url.rfind('/').unwrap_or(url.len());
            all.push((url, DATABASE_URL, end, place.to_string()));
        }
        let sig = |n, seed| r(n, URL64, seed);
        for (header, payload, signature) in [
            (
                r#"{"alg":"HS256","typ":"JWT"}"#,
                r#"{"sub":"42","role":"admin","iat":1700000000}"#,
                sig(43, 70),
            ),
            (
                r#"{"alg":"RS256","kid":"k1"}"#,
                r#"{"iss":"https://auth.corp","exp":1900000000}"#,
                sig(342, 71),
            ),
            (
                r#"{"typ":"JWT", "alg":"ES256"}"#,
                r#"{"scope":"read write"}"#,
                sig(86, 72),
            ),
        ] {
            let t = token(header, payload, &signature);
            all.push((t.clone(), JWT, t.len(), t));
        }
        all
    }

    #[test]
    fn database_urls_and_jwts_are_found_with_only_their_scheme_shown_and_no_password_fingerprinted()
    {
        for (text, rule, len, place) in db_and_jwt() {
            for (before, after) in [
                ("", ""),
                ("URL=", "\n"),
                ("\"url\": \"", "\","),
                ("'", "';"),
                ("a%3D", "&"),
                ("\\n", "\\n"),
            ] {
                let line = format!("{before}{text}{after}");
                assert_eq!(found(&line), vec![(rule, before.len(), len)], "{line}");
            }
            let mut all = Vec::new();
            at(text.as_bytes(), 0, &[], &mut all);
            assert_eq!(all[0].fingerprint, fingerprint(place.as_bytes()), "{text}");
            let shown = match rule {
                JWT => "eyJ…".to_string(),
                _ => format!("{}…", &text[..text.find("://").unwrap() + 3]),
            };
            assert_eq!(all[0].redacted, shown, "{text}");
        }
    }

    #[test]
    fn escapes_before_a_prefix_are_word_boundaries() {
        let key = ["s", "k-proj-"].concat() + &random(156, URL64, 80);
        let user = ["s", "k-None-"].concat() + &random(156, URL64, 81);
        for text in [
            format!("x%3D{key}"),
            format!("\\n{key}"),
            format!("\\t{user}"),
            user.clone(),
        ] {
            let start = text.len() - key.len();
            assert_eq!(found(&text), vec![(OPENAI_KEY, start, key.len())], "{text}");
        }
        assert_eq!(found(&format!("x%3{key}")), vec![]);
    }

    #[test]
    fn database_url_and_jwt_look_alikes_are_not_secrets() {
        let r = |len, alphabet, seed| random(len, alphabet, seed);
        let pw = r(16, BASE62, 90);
        let sig = r(43, URL64, 91);
        let good = (r#"{"alg":"HS256"}"#, r#"{"sub":"42","iat":1700000000}"#);
        for text in [
            // Placeholders, templates, default words, the user name, no password, no host.
            "postgres://user:password@db.corp/app".to_string(), // trufflehog:ignore (fake test URL)
            "postgresql://user:secret@localhost".to_string(), // trufflehog:ignore (fake test URL)
            "mysql://root:root@db.corp".to_string(),
            "postgres://app:${DB_PASSWORD}@db.corp/app".to_string(),
            "postgres://app:$DB_PASS@db.corp/app".to_string(), // trufflehog:ignore (fake test URL)
            "postgres://app:<password>@db.corp/app".to_string(),
            "mongodb+srv://app:%3Cpassword%3E@c0.db.corp".to_string(), // trufflehog:ignore (fake test URL)
            "redis://:{{ redis_pass }}@cache.corp".to_string(),
            "postgres://app:%(password)s@db.corp".to_string(),
            "mysql://app:********@db.corp".to_string(),
            "mysql://app:changeme123@db.corp".to_string(),
            "mongodb://app:your_pass@db.corp".to_string(), // trufflehog:ignore (fake test URL)
            "postgres://app@db.corp/app".to_string(),
            format!("postgres://app:{pw}@/app"),
            // Example and local hosts with a word for a password; a glued or unknown scheme.
            format!("postgres://app:{pw}@db.example.com/app"),
            format!("mongodb+srv://app:{pw}@cluster0.example.mongodb.net/"),
            "postgres://app:devpass1@localhost:5432/app".to_string(),
            "redis://:devpass1@127.0.0.1:6379".to_string(),
            format!("xpostgres://app:{pw}@db.corp"),
            format!("my_postgres://app:{pw}@db.corp"),
            format!("sqlite://app:{pw}@db.corp"),
            format!("postgres+://app:{pw}@db.corp"),
            // Prose and paths that start like a scheme.
            "return postgres; my mongo; redis cache at am".to_string(),
            "https://user:token@git.corp/x".to_string(), // trufflehog:ignore (fake test URL)
            // JWTs: no signature (`alg` `none`), a short or placeholder signature, a header that is
            // not JSON or names no `alg`, a payload not starting `eyJ`, glued after `.`, the RFC
            // 7519 and jwt.io examples.
            token(r#"{"alg":"none"}"#, good.1, ""),
            token(good.0, good.1, &r(31, URL64, 92)),
            token(good.0, good.1, &"x".repeat(43)),
            token(good.0, good.1, "signature-goes-here-signature-goes"),
            token(r#"{"typ":"JWT","kid":"k1"}"#, good.1, &sig),
            ["eyJ", &r(30, URL64, 93), ".", &b64url(good.1), ".", &sig].concat(),
            [b64url(good.0), b64url("[1,2,3,4,5,6,7,8,9,10,11,12]"), sig.clone()].join("."),
            format!("a.{}", token(good.0, good.1, &sig)),
            ["eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9", ".", "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ", ".", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"].concat(),
            ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"].concat(),
        ] {
            assert_eq!(found(&text), vec![], "{text}");
        }
    }
}
