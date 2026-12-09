//! The decode layer of `vorda secrets`: secrets written encoded (base64, base64url, hex, percent or
//! backslash escapes) or split across quoted strings joined in code. Each such span is decoded and
//! scanned again with the same rules, `DEPTH` decodes deep at most. Only text that decodes to
//! printable ASCII is scanned, so base64 of a binary (a font, an image) is never looked into.

/// The longest span decoded, in bytes (a Google Cloud service account key file in base64 is about
/// 3,200), and how many decodes deep a span is looked into (base64 of percent-encoded text is two).
pub(super) const MAX: usize = 8192;
pub(super) const DEPTH: usize = 2;
/// The shortest base64 and hex runs decoded: 18 and 16 bytes, shorter than any token a rule finds.
const BASE64_MIN: usize = 24;
const HEX_MIN: usize = 32;
/// Runs are looked for only at every `STRIDE`th byte of the stream: a run of `BASE64_MIN` or more
/// holds two of them, so most bytes of the shorter words in between are never read.
const STRIDE: usize = BASE64_MIN / 2;
/// The most spaces, tabs, line breaks and `+` between two joined quoted strings, and how much of
/// the line before the first string is kept with them, for rules that look at a secret's name.
const GAP: usize = 16;
const NAME: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Encoding {
    Base64,
    Base64Url,
    Hex,
    Percent,
    Escapes,
    Joined,
}

impl Encoding {
    pub(super) fn name(self) -> &'static str {
        match self {
            Encoding::Base64 => "base64",
            Encoding::Base64Url => "base64url",
            Encoding::Hex => "hex",
            Encoding::Percent => "percent",
            Encoding::Escapes => "escapes",
            Encoding::Joined => "joined strings",
        }
    }
}

/// An encoded span, `buf[start..end]`, and its decoded text.
pub(super) struct Span {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) encoding: Encoding,
    pub(super) text: Vec<u8>,
}

/// Every encoded span in `buf` that is decided by the bytes at `from..to`: a run whose first
/// sampled byte, or an escaped or joined span whose first escape or quote, is there. `base` is
/// where `buf` starts in the stream. The caller keeps `MAX + 1` bytes before `from` (or all of
/// them, near the stream's start) and `MAX` past `to` (or all up to the stream's end), so a span
/// is decided the same way whichever read it falls in, and only once.
pub(super) fn spans(buf: &[u8], base: u64, from: usize, to: usize) -> Vec<Span> {
    let (mut out, mut joins) = (Vec::new(), Vec::new());
    runs(buf, base, from, to, &mut out);
    // Escapes and double quotes in one pass, single quotes (fewer) in another. Escapes and quotes
    // inside a span already decided are skipped.
    let (mut escapes_to, mut quotes_to) = (from, from);
    for at in memchr::memchr3_iter(b'%', b'\\', b'"', &buf[from..to]).map(|k| from + k) {
        if buf[at] == b'"' {
            joined(buf, at, to, &mut quotes_to, &mut joins);
        } else {
            escaped(buf, at, to, &mut escapes_to, &mut out);
        }
    }
    quotes_to = from;
    for at in memchr::memchr_iter(b'\'', &buf[from..to]).map(|k| from + k) {
        joined(buf, at, to, &mut quotes_to, &mut joins);
    }
    joins.sort_by_key(|span: &Span| span.start);
    out.append(&mut joins);
    out
}

/// Base64's and base64url's characters, as a table: runs are what the decode layer reads most.
static RUN: [bool; 256] = {
    let mut table = [false; 256];
    let mut b = 0;
    while b < 256 {
        table[b] =
            (b as u8).is_ascii_alphanumeric() || matches!(b as u8, b'+' | b'/' | b'-' | b'_');
        b += 1;
    }
    table
};

fn run_char(b: u8) -> bool {
    RUN[b as usize]
}

/// Base64, base64url and hex runs: the longest runs of their characters.
fn runs(buf: &[u8], base: u64, from: usize, to: usize, out: &mut Vec<Span>) {
    let sample = |at: usize| at + (STRIDE - (base as usize + at) % STRIDE) % STRIDE;
    let mut i = sample(from);
    while i < to {
        // A run of `BASE64_MIN` or more first sampled here holds every byte up to the next sample,
        // which is then not a sample to look at either if it is not a run's character.
        if !buf.get(i + STRIDE).is_some_and(|&b| run_char(b)) {
            i += 2 * STRIDE;
            continue;
        }
        if !(run_char(buf[i])
            && run_char(buf[i + STRIDE / 2])
            && buf[i + 1..i + STRIDE].iter().all(|&b| run_char(b)))
        {
            i += STRIDE;
            continue;
        }
        let mut start = i;
        while start + STRIDE > i && start > 0 && run_char(buf[start - 1]) {
            start -= 1;
        }
        // Most runs sampled here are words shorter than `BASE64_MIN`, told from the bytes up to it.
        let mut end = i + STRIDE + 1;
        let short = (start + BASE64_MIN).min(buf.len());
        while end < short && run_char(buf[end]) {
            end += 1;
        }
        if end < short {
            i = sample(end);
            continue;
        }
        while end < buf.len() && run_char(buf[end]) {
            end += 1;
        }
        // A run with a sampled byte before this one was decided there; one whose first characters
        // decode to nothing printable (as most words do) is not read on. Either way the rest of
        // the run is skipped: every later sample in it would be decided the same.
        if start + STRIDE > i && printable_start(&buf[start..start + 4]) && end - start <= MAX {
            if let Some((encoding, text)) = decode_run(&buf[start..end]) {
                out.push(Span {
                    start,
                    end,
                    encoding,
                    text,
                });
            }
        }
        i = sample(end);
    }
}

fn printable(b: u8) -> bool {
    matches!(b, b' '..=b'~' | b'\t' | b'\n' | b'\r')
}

fn hex(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'A' + 10,
    }
}

/// The value of a base64 or base64url character.
fn sextet(b: u8) -> u8 {
    match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' | b'-' => 62,
        _ => 63,
    }
}

/// Whether a run starting with these 4 characters may be hex or base64 of printable text.
fn printable_start(head: &[u8]) -> bool {
    let [a, b, c, d] = [head[0], head[1], head[2], head[3]].map(sextet);
    (head[..2].iter().all(u8::is_ascii_hexdigit) && printable(hex(head[0]) << 4 | hex(head[1])))
        || [a << 2 | b >> 4, b << 4 | c >> 2, c << 6 | d]
            .into_iter()
            .all(printable)
}

/// A run's text if it is hex or base64 (either alphabet, unpadded) of printable ASCII. A
/// base64 run with both alphabets' extra characters (`/` and `_`, as in a path) is neither.
fn decode_run(run: &[u8]) -> Option<(Encoding, Vec<u8>)> {
    if run.len() >= HEX_MIN && run.len().is_multiple_of(2) && run.iter().all(u8::is_ascii_hexdigit)
    {
        let text = run.chunks(2).map(|pair| hex(pair[0]) << 4 | hex(pair[1]));
        return collect_printable(text).map(|text| (Encoding::Hex, text));
    }
    if run.len() < BASE64_MIN || run.len() % 4 == 1 {
        return None;
    }
    let encoding = match (
        run.iter().any(|&b| b == b'+' || b == b'/'),
        run.iter().any(|&b| b == b'-' || b == b'_'),
    ) {
        (true, true) => return None,
        (false, true) => Encoding::Base64Url,
        _ => Encoding::Base64,
    };
    let (mut bits, mut held) = (0u32, 0);
    let text = run.iter().filter_map(|&b| {
        bits = bits << 6 | sextet(b) as u32;
        held += 6;
        (held >= 8).then(|| {
            held -= 8;
            (bits >> held) as u8
        })
    });
    collect_printable(text).map(|text| (encoding, text))
}

/// The bytes, read only up to the first that is not printable ASCII (then `None`).
fn collect_printable(bytes: impl Iterator<Item = u8>) -> Option<Vec<u8>> {
    let mut text = Vec::new();
    for b in bytes {
        if !printable(b) {
            return None;
        }
        text.push(b);
    }
    Some(text)
}

/// The characters an escaped span is made of: printable ASCII but spaces and quotes, which end a
/// URL or a string, and `<`, `>`, which end one in markup.
fn span_char(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'`' | b'<' | b'>')
}

/// How long the escape at `buf[at]` is (0 if there is none, or it is not of a printable
/// character): `%` and two hex digits for `Percent`; `\u00` and two, `\x` and two, or `\/` for
/// `Escapes`.
fn escape_len(buf: &[u8], at: usize, encoding: Encoding) -> usize {
    let hex_at = |from: usize, n: usize| {
        buf.get(from..from + n).is_some_and(|digits| {
            digits.iter().all(u8::is_ascii_hexdigit)
                && printable(hex(digits[n - 2]) << 4 | hex(digits[n - 1]))
        })
    };
    match (encoding, buf[at], buf.get(at + 1)) {
        (Encoding::Percent, b'%', _) if hex_at(at + 1, 2) => 3,
        (Encoding::Escapes, b'\\', Some(b'u'))
            if buf[at + 2..].starts_with(b"00") && hex_at(at + 4, 2) =>
        {
            6
        }
        (Encoding::Escapes, b'\\', Some(b'x')) if hex_at(at + 2, 2) => 4,
        (Encoding::Escapes, b'\\', Some(b'/')) => 2,
        _ => 0,
    }
}

/// The percent-encoded or backslash-escaped span decided at `buf[at]`, if any: the longest run of
/// `span_char`s around an escape, with every escape of its kind decoded. `i` is where the spans
/// already decided end.
fn escaped(buf: &[u8], at: usize, to: usize, i: &mut usize, out: &mut Vec<Span>) {
    if at < *i {
        return;
    }
    *i = at + 1;
    // Most `%`s are in format strings (`%d`, `%s`); one that encodes printable text (or a tab or
    // line break) is `%0` or `%2`..`%7`.
    if buf[at] == b'%' && !matches!(buf.get(at + 1), Some(b'0' | b'2'..=b'7')) {
        return;
    }
    let encoding = if buf[at] == b'%' {
        Encoding::Percent
    } else {
        Encoding::Escapes
    };
    if escape_len(buf, at, encoding) == 0 {
        return;
    }
    let start = at
        - buf[..at]
            .iter()
            .rev()
            .take(MAX + 1)
            .take_while(|&&b| span_char(b))
            .count();
    let end = at
        + buf[at..]
            .iter()
            .take(MAX + 1)
            .take_while(|&&b| span_char(b))
            .count();
    *i = (*i).max(end.min(to));
    // A span is decided at its first escape of the kind.
    if end - start > MAX || (start..at).any(|q| escape_len(buf, q, encoding) > 0) {
        return;
    }
    // In a URL that has an `@` before its host, an encoded one is part of the user or password.
    let at_sign = encoding == Encoding::Percent && buf[start..end].contains(&b'@');
    let mut text = Vec::with_capacity(end - start);
    let mut q = start;
    while q < end {
        match escape_len(buf, q, encoding) {
            3 if at_sign && buf[q + 1..q + 3].eq_ignore_ascii_case(b"40") => {
                text.extend_from_slice(&buf[q..q + 3]);
                q += 3;
            }
            0 => {
                text.push(buf[q]);
                q += 1;
            }
            2 => {
                text.push(b'/');
                q += 2;
            }
            n => {
                text.push(hex(buf[q + n - 2]) << 4 | hex(buf[q + n - 1]));
                q += n;
            }
        }
    }
    out.push(Span {
        start,
        end,
        encoding,
        text,
    });
}

/// Where the string after the one closed by the `quote` at `buf[close]` opens, if `+` or white
/// space (`"ab" + "cd"`, `'ab' 'cd'`) joins them.
fn joiner(buf: &[u8], close: usize, quote: u8) -> Option<usize> {
    let mut plus = false;
    let mut j = close + 1;
    while j < buf.len() && j <= close + GAP {
        match buf[j] {
            b' ' | b'\t' | b'\r' | b'\n' => {}
            b'+' if !plus => plus = true,
            _ => break,
        }
        j += 1;
    }
    (buf.get(j) == Some(&quote) && (plus || j > close + 1)).then_some(j)
}

/// Whether a joiner ends just before the string opened at `buf[open]`.
fn joined_before(buf: &[u8], open: usize, quote: u8) -> bool {
    let mut plus = false;
    let mut j = open;
    while j > 0 && j + GAP >= open {
        match buf[j - 1] {
            b' ' | b'\t' | b'\r' | b'\n' => {}
            b'+' if !plus => plus = true,
            b if b == quote => return plus || j < open,
            _ => return false,
        }
        j -= 1;
    }
    false
}

/// Where the string opened at `buf[open]` closes, on the same line and before `limit`.
fn closing(buf: &[u8], open: usize, quote: u8, limit: usize) -> Option<usize> {
    let mut j = open + 1;
    while j < buf.len().min(limit) {
        match buf[j] {
            b'\n' => return None,
            b'\\' => j += 1,
            b if b == quote => return Some(j),
            _ => {}
        }
        j += 1;
    }
    None
}

/// The quoted strings joined in code that the quote at `buf[close]` decides, if a joiner follows
/// it, read as one. `i` is where the spans already decided end.
fn joined(buf: &[u8], close: usize, to: usize, i: &mut usize, out: &mut Vec<Span>) {
    if close < *i || joiner(buf, close, buf[close]).is_none() {
        return;
    }
    *i = close + 1;
    if let Some(span) = opened(buf, close).and_then(|open| chain(buf, open, close)) {
        *i = (*i).max(span.end.min(to));
        out.push(span);
    }
}

/// Where the string that the quote at `buf[close]` closes was opened, pairing quotes from the
/// start of its line (or `MAX` bytes before); `None` if that quote opens a string.
fn opened(buf: &[u8], close: usize) -> Option<usize> {
    let back = close.saturating_sub(MAX);
    let mut j = memchr::memrchr(b'\n', &buf[back..close]).map_or(back, |k| back + k + 1);
    let mut open: Option<usize> = None;
    let closes = |o: usize, at: usize| buf[o] == buf[at] && buf[at - 1] != b'\\';
    while let Some(k) = memchr::memchr2(b'"', b'\'', &buf[j..close]) {
        let at = j + k;
        j = at + 1;
        open = match open {
            None => Some(at),
            Some(o) if closes(o, at) => None,
            same => same,
        };
    }
    open.filter(|&o| closes(o, close))
}

/// The string `buf[open..=close]` and those joined after it, read as one: the line before it (up
/// to `NAME` bytes), then the strings' contents between one pair of quotes. `None` unless a join
/// splits a word (`"sk_live_ab" + "cd"`, not `"Hello, " + "world"`), and for a string joined
/// after another, whose chain is decided at its first string.
fn chain(buf: &[u8], open: usize, close: usize) -> Option<Span> {
    let quote = buf[open];
    let mut next = joiner(buf, close, quote)?;
    if joined_before(buf, open, quote) {
        return None;
    }
    let start = open
        - buf[..open]
            .iter()
            .rev()
            .take(NAME)
            .take_while(|&&b| b != b'\n')
            .count();
    let mut text = buf[start..close].to_vec();
    let (mut end, mut split) = (close, false);
    while let Some(shut) = closing(buf, next, quote, start + MAX) {
        split |= run_char(buf[end - 1]) && run_char(buf[next + 1]);
        text.extend_from_slice(&buf[next + 1..shut]);
        end = shut;
        match joiner(buf, shut, quote) {
            Some(after) => next = after,
            None => break,
        }
    }
    text.push(quote);
    split.then_some(Span {
        start,
        end: end + 1,
        encoding: Encoding::Joined,
        text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(text: &str) -> Vec<(&'static str, String, String)> {
        let buf = text.as_bytes();
        spans(buf, 0, 0, buf.len())
            .into_iter()
            .map(|span| {
                let encoded = String::from_utf8_lossy(&buf[span.start..span.end]).into_owned();
                (
                    span.encoding.name(),
                    encoded,
                    String::from_utf8(span.text).unwrap(),
                )
            })
            .collect()
    }

    fn b64(text: &str, url: bool) -> String {
        use base64::Engine;
        let engine = if url {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
        } else {
            base64::engine::general_purpose::STANDARD_NO_PAD
        };
        engine.encode(text)
    }

    #[test]
    fn each_encoding_is_decoded_back_to_its_text() {
        let plain = "user:a/b+c~d?e=f&g h";
        let hexed: String = plain.bytes().map(|b| format!("{b:02x}")).collect();
        let lower_hex: String = "user:JKLMNOZ[]^_"
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        let cases = [
            (
                "base64",
                format!("Basic {}", b64(plain, false)),
                b64(plain, false),
                plain.to_string(),
            ),
            (
                "base64url",
                format!("t={}.", b64("x?>?>?>?>?>?>?>?>?>~", true)),
                b64("x?>?>?>?>?>?>?>?>?>~", true),
                "x?>?>?>?>?>?>?>?>?>~".to_string(),
            ),
            (
                "hex",
                format!("k={} ", hexed.to_uppercase()),
                hexed.to_uppercase(),
                plain.to_string(),
            ),
            (
                "percent",
                "next=https%3A%2F%2Fa.test%2Fb x".into(),
                "next=https%3A%2F%2Fa.test%2Fb".into(),
                "next=https://a.test/b".into(),
            ),
            (
                "percent",
                "x=%0Ak%3Dv%2F ".into(),
                "x=%0Ak%3Dv%2F".into(),
                "x=\nk=v/".into(),
            ),
            (
                "hex",
                format!("k={} ", lower_hex),
                lower_hex.clone(),
                "user:JKLMNOZ[]^_".to_string(),
            ),
            (
                "base64",
                format!("k={}", b64("user:abcdefghijklm", false)),
                b64("user:abcdefghijklm", false),
                "user:abcdefghijklm".to_string(),
            ),
            (
                "percent",
                "%41b%40c%2F ".into(),
                "%41b%40c%2F".into(),
                "Ab@c/".into(),
            ),
            (
                "percent",
                "u=a:b%40c%2Fd@h.test".into(),
                "u=a:b%40c%2Fd@h.test".into(),
                "u=a:b%40c/d@h.test".into(),
            ),
            (
                "escapes",
                r#"{"u": "https:\/\/a.test\/b\x63"}"#.into(),
                r"https:\/\/a.test\/b\x63".into(),
                "https://a.test/bc".into(),
            ),
            (
                "escapes",
                r#"{"u": "a\u2041\x4Z\/b\x63"}"#.into(),
                r"a\u2041\x4Z\/b\x63".into(),
                r"a\u2041\x4Z/bc".into(),
            ),
            (
                "joined strings",
                "key = 'ab' + 'cd' 'ef';".into(),
                "key = 'ab' + 'cd' 'ef'".into(),
                "key = 'abcdef'".into(),
            ),
            (
                "joined strings",
                r#"key = "ab" + "cd" "ef";"#.into(),
                r#"key = "ab" + "cd" "ef""#.into(),
                r#"key = "abcdef""#.into(),
            ),
        ];
        for (name, text, encoded, plain) in cases {
            assert_eq!(decoded(&text), [(name, encoded, plain)], "{text}");
        }
    }

    #[test]
    fn joined_strings_are_paired_and_read_as_written() {
        let gap = format!("\"x\"{}\"ab\" + \"cd\"", " ".repeat(GAP + 1));
        let cases = [
            // An escaped quote in a joined string, in a string before, and a quote of the other kind.
            (
                r#"k = "ab" + "c\"d";"#,
                r#"k = "ab" + "c\"d""#,
                r#"k = "abc\"d""#,
            ),
            (
                r#"m = "a\"b"; k = "ab" + "cd";"#,
                r#"m = "a\"b"; k = "ab" + "cd""#,
                r#"m = "a\"b"; k = "abcd""#,
            ),
            (
                r#"m = "don't"; k = "ab" + "cd";"#,
                r#"m = "don't"; k = "ab" + "cd""#,
                r#"m = "don't"; k = "abcd""#,
            ),
            // Quotes are paired from the start of the line, not from a quote left open before it.
            (
                "s = \"\nkey = \"ab\" + \"cd\";",
                r#"key = "ab" + "cd""#,
                r#"key = "abcd""#,
            ),
            // Strings that are not joined before the chain: adjacent, doubled `+`, too far apart.
            (
                r#"x = "ab""cd" + "ef";"#,
                r#"x = "ab""cd" + "ef""#,
                r#"x = "ab""cdef""#,
            ),
            (
                r#""x" + + "ab" + "cd""#,
                r#""x" + + "ab" + "cd""#,
                r#""x" + + "abcd""#,
            ),
            (&gap, &gap, &format!("\"x\"{}\"abcd\"", " ".repeat(GAP + 1))),
            ("  \"ab\" + \"cd\"", "  \"ab\" + \"cd\"", "  \"abcd\""),
        ];
        for (text, encoded, plain) in cases {
            let want = [("joined strings", encoded.to_string(), plain.to_string())];
            assert_eq!(decoded(text), want, "{text}");
        }
        for text in [
            r#"x = "ab" cd "ef";"#,
            r#"x = "ab""cd";"#,
            r#"x = "ab" + + "cd";"#,
            "x = \"ab\" + \"cd\nef\";",
            r#"x = "ab" + "cd"#,
            r#"" "ab" x"#,
        ] {
            assert_eq!(decoded(text), [], "{text}");
        }
    }

    #[test]
    fn text_that_is_not_encoded_printable_text_is_left_alone() {
        let random = b64(&"\u{1}".repeat(20), false);
        // A run one character longer than whole base64, and one with both alphabets' extra characters.
        let ragged = format!("k={}A", b64("user:abcdefghijklm", false));
        let mixed = format!("k={}", b64(&"?".repeat(24), false).replacen('/', "_", 1));
        for text in [
            // Base64 of bytes that are not printable, a 40-digit hash, a path, short runs.
            random.as_str(),
            &ragged,
            &mixed,
            "commit 4b825dc642cb6eb9a060e54bf8d69288fbad4b82",
            "src/scanner/secrets_parity/decode_layer.rs",
            &b64("short", false),
            // A format string, a Windows path, strings in a list, an escaped quote between strings.
            r#"printf("%s %d\n", "%02x", "\temp");"#,
            r#"["ab", "cd"] "#,
            r#"x = "a\" + \"b""#,
            // Spaces and quotes as strings, and strings joined between words.
            r#"s.split(' ').map(|w| w.push_str(" ")) "Hello, " + "world""#,
        ] {
            assert_eq!(decoded(text), [], "{text}");
        }
    }

    #[test]
    fn a_span_is_decided_once_from_wherever_a_read_ends() {
        let plain = "user:a/b+c~d?e=f&g h";
        let text = format!(
            "{} https%3A%2F%2Fa.test %22 \"ab\" \"cd\" + \"ef\" {}",
            b64(plain, false),
            "x".repeat(40)
        );
        let buf = text.as_bytes();
        let whole: Vec<_> = spans(buf, 0, 0, buf.len())
            .iter()
            .map(|s| (s.start, s.end))
            .collect();
        assert_eq!(whole.len(), 4);
        for cut in 0..=buf.len() {
            let mut parts: Vec<_> = spans(buf, 0, 0, cut)
                .into_iter()
                .chain(spans(buf, 0, cut, buf.len()))
                .map(|s| (s.start, s.end))
                .collect();
            parts.sort();
            let mut want = whole.clone();
            want.sort();
            assert_eq!(parts, want, "cut at {cut}");
        }
    }

    #[test]
    fn a_span_longer_than_the_cap_is_not_decoded() {
        let long = b64(&"a".repeat(MAX), false);
        let percent = format!("{}%41", "a".repeat(MAX));
        assert_eq!(decoded(&long), []);
        assert_eq!(decoded(&percent), []);
        assert_eq!(decoded(&format!("{}%41", "a".repeat(MAX - 3))).len(), 1);
        // The same cap counted from the first escape on.
        let fits = format!("%41{}", "a".repeat(MAX - 3));
        assert_eq!(
            decoded(&fits),
            [("percent", fits.clone(), format!("A{}", "a".repeat(MAX - 3)))]
        );
        assert_eq!(decoded(&format!("%41{}", "a".repeat(MAX - 2))), []);
    }

    #[test]
    fn a_run_is_read_on_whatever_printable_text_it_starts_with() {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
        let text: Vec<u8> = (b' '..=b'~').chain(*b"\t\n\r").collect();
        for &a in &text {
            assert!(printable_start(format!("{a:02x}00").as_bytes()), "{a}");
            assert!(printable_start(format!("{a:02X}00").as_bytes()), "{a}");
            for &b in &text {
                for &c in &text {
                    let run = engine.encode([a, b, c]);
                    assert!(printable_start(run.as_bytes()), "{a} {b} {c}");
                }
            }
        }
    }
}
