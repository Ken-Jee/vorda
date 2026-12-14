//! Version ordering and OSV range evaluation for the offline advisory database.
//!
//! Only ecosystems whose ordering is implemented here are matched locally: npm, crates.io and
//! Go (SemVer 2.0), PyPI (PEP 440), RubyGems (RubyGems' own `Gem::Version` ordering), Packagist (the
//! ordering OSV.dev uses for PHP versions), NuGet (OSV.dev's SemVer with a fourth number) and
//! Maven (OSV.dev's port of Maven's `ComparableVersion`). GitHub Actions tags are read as SemVer, Vorda's own
//! choice: OSV.dev orders no GitHub Actions versions, and the advisories in its export (all from GitHub's
//! advisory database) give SemVer releases or their major and minor parts. Anything this module cannot order
//! is reported as unknown, never as "not affected".
use serde_json::{json, Value};

/// Ecosystems the offline database can match.
pub const ECOSYSTEMS: [&str; 9] = [
    "npm",
    "PyPI",
    "crates.io",
    "Go",
    "RubyGems",
    "Packagist",
    "NuGet",
    "Maven",
    "GitHub Actions",
];

/// The most events one range may carry before the record is treated as unreadable.
pub const MAX_EVENTS: usize = 1_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Semver,
    Pep440,
    Gem,
    Php,
    NuGet,
    Maven,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Ident {
    Num(u64),
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    /// major, minor, patch, then "no pre-release" sorts after any pre-release.
    Semver(u64, u64, u64, bool, Vec<Ident>),
    Pep440(Box<Pep>),
    Gem(Gem),
    Php(Vec<PhpPart>),
    /// major, minor, patch, revision (NuGet's fourth number), then "no pre-release" sorts after
    /// any pre-release; build metadata is ignored.
    NuGet(u64, u64, u64, u64, bool, Vec<Ident>),
    Maven(Maven),
}

/// PEP 440 sort key, in the order the specification compares the parts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Pep {
    epoch: u64,
    release: Vec<u64>,
    /// (0, ..) a dev-only release before any pre-release, (1, phase, n) a pre-release, (2, ..) none.
    pre: (u8, u8, u64),
    /// None sorts before any post-release.
    post: Option<u64>,
    /// (0, n) a dev release, (1, 0) none: dev releases sort first.
    dev: (u8, u64),
    /// None sorts before any local label; numeric parts sort after text parts.
    local: Option<Vec<(u8, u64, String)>>,
}

fn scheme(ecosystem: &str, range_type: &str) -> Option<Scheme> {
    match (range_type, ecosystem) {
        ("SEMVER", _) | ("ECOSYSTEM", "npm" | "crates.io" | "Go" | "GitHub Actions") => {
            Some(Scheme::Semver)
        }
        ("ECOSYSTEM", "PyPI") => Some(Scheme::Pep440),
        ("ECOSYSTEM", "RubyGems") => Some(Scheme::Gem),
        ("ECOSYSTEM", "Packagist") => Some(Scheme::Php),
        ("ECOSYSTEM", "NuGet") => Some(Scheme::NuGet),
        ("ECOSYSTEM", "Maven") => Some(Scheme::Maven),
        _ => None,
    }
}

fn number(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn semver(version: &str) -> Option<Key> {
    let v = version.strip_prefix('v').unwrap_or(version);
    let v = v.split('+').next()?;
    let (core, pre) = match v.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (v, None),
    };
    let mut parts: Vec<u64> = core.split('.').map(number).collect::<Option<_>>()?;
    // A partial version such as `0.10` or Go's `1.21` is padded with zeros, as OSV does.
    if (1..3).contains(&parts.len()) {
        parts.resize(3, 0);
    }
    let [major, minor, patch] = parts[..] else {
        return None;
    };
    let pre = match pre {
        None => Vec::new(),
        Some(pre) => pre
            .split('.')
            .map(|p| {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    None
                } else if p.bytes().all(|b| b.is_ascii_digit()) {
                    number(p).map(Ident::Num)
                } else {
                    Some(Ident::Text(p.into()))
                }
            })
            .collect::<Option<_>>()?,
    };
    Some(Key::Semver(major, minor, patch, pre.is_empty(), pre))
}

fn pep440(version: &str) -> Option<Key> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(
            r"(?x)^v?
            (?:(?P<epoch>[0-9]+)!)?
            (?P<release>[0-9]+(?:\.[0-9]+)*)
            (?:[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
            (?:-(?P<post_n1>[0-9]+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?)?
            (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
            (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$",
        )
        .unwrap()
    });
    let lower = version.trim().to_ascii_lowercase();
    let c = re.captures(&lower)?;
    let n = |name: &str| c.name(name).map(|m| number(m.as_str()));
    let epoch = n("epoch").unwrap_or(Some(0))?;
    let mut release: Vec<u64> = c["release"].split('.').map(number).collect::<Option<_>>()?;
    while release.len() > 1 && release.last() == Some(&0) {
        release.pop();
    }
    let pre = match c.name("pre_l").map(|l| l.as_str()) {
        Some(label) => Some((
            match label {
                "alpha" | "a" => 0,
                "beta" | "b" => 1,
                _ => 2,
            },
            n("pre_n").unwrap_or(Some(0))?,
        )),
        None => None,
    };
    let post = match (n("post_n1"), c.name("post_l")) {
        (Some(v), _) => Some(v?),
        (None, Some(_)) => Some(n("post_n2").unwrap_or(Some(0))?),
        _ => None,
    };
    let dev = match c.name("dev_l") {
        Some(_) => Some(n("dev_n").unwrap_or(Some(0))?),
        None => None,
    };
    let pre = match (pre, post, dev) {
        (None, None, Some(_)) => (0, 0, 0),
        (Some((phase, n)), _, _) => (1, phase, n),
        (None, _, _) => (2, 0, 0),
    };
    let local = match c.name("local") {
        Some(l) => Some(
            l.as_str()
                .split(['-', '_', '.'])
                .map(|p| match number(p) {
                    Some(n) => Some((1, n, String::new())),
                    None if p.bytes().all(|b| b.is_ascii_digit()) => None,
                    None => Some((0, 0, p.to_owned())),
                })
                .collect::<Option<_>>()?,
        ),
        None => None,
    };
    Some(Key::Pep440(Box::new(Pep {
        epoch,
        release,
        pre,
        post,
        dev: dev.map_or((1, 0), |d| (0, d)),
        local,
    })))
}

/// A RubyGems version's segments, as `Gem::Version#canonical_segments` (RubyGems 3.6) gives
/// them but for trailing zeros, which compare the same.
#[derive(Clone, Debug)]
struct Gem(Vec<Ident>);

impl Gem {
    fn release(&self) -> Vec<u64> {
        self.0
            .iter()
            .map_while(|s| match s {
                Ident::Num(n) => Some(*n),
                Ident::Text(_) => None,
            })
            .collect()
    }
}

/// `Gem::Version#<=>`: segments compare in turn, a missing one counts as 0, text sorts below
/// any number and text compares byte by byte.
impl Ord for Gem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        let zero = Ident::Num(0);
        for i in 0..self.0.len().max(other.0.len()) {
            let order = match (
                self.0.get(i).unwrap_or(&zero),
                other.0.get(i).unwrap_or(&zero),
            ) {
                (Ident::Text(_), Ident::Num(_)) => Ordering::Less,
                (Ident::Num(_), Ident::Text(_)) => Ordering::Greater,
                (a, b) => a.cmp(b),
            };
            if order != Ordering::Equal {
                return order;
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for Gem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Equal exactly when `<=>` gives 0, as `Gem::Version#==` does.
impl PartialEq for Gem {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Gem {}

/// Parse a version as RubyGems does (`Gem::Version.new`, then `canonical_segments`): the text
/// must match RubyGems' version pattern and `-` reads as `.pre.`. Then the first run of `0`
/// and `.` that starts the text or follows a dot and is followed by a letter is dropped.
/// RubyGems also drops trailing zeros, which `cmp` already treats as missing segments.
/// Segments are runs of digits or of letters.
fn gem(version: &str) -> Option<Gem> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r"^[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")
            .unwrap()
    });
    // Ruby's `\s` and `strip`: no other Unicode spaces.
    let v = version.trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    if !re.is_match(v) {
        return None;
    }
    let mut v = v.replace('-', ".pre.").into_bytes();
    // `sub!(/(?<=\.|\A)[0.]+(?=[a-zA-Z])/, "")`
    let cut = (0..v.len()).find_map(|p| {
        if p > 0 && v[p - 1] != b'.' {
            return None;
        }
        let q = p + v[p..]
            .iter()
            .take_while(|b| matches!(b, b'0' | b'.'))
            .count();
        (q > p && v.get(q).is_some_and(u8::is_ascii_alphabetic)).then_some(p..q)
    });
    if let Some(cut) = cut {
        v.drain(cut);
    }
    let v = String::from_utf8(v).ok()?;
    static SEGMENT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let segment = SEGMENT.get_or_init(|| regex::Regex::new(r"[0-9]+|[a-zA-Z]+").unwrap());
    let segments = segment
        .find_iter(&v)
        .map(|m| match m.as_str() {
            s if s.as_bytes()[0].is_ascii_digit() => s.parse().ok().map(Ident::Num),
            s => Some(Ident::Text(s.to_owned())),
        })
        .collect::<Option<_>>()?;
    Some(Gem(segments))
}

/// One part of a Packagist version, in the order OSV.dev's `PackagistVersion` compares them:
/// text not in PHP's list < `dev` < `alpha` = `a` < `beta` = `b` < `RC` = `rc` < the end of
/// a shorter version < any number < `pl` = `p`. OSV's "0" (below every version) is `Zero`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PhpPart {
    Zero,
    /// 0 any other text, 1 `dev`, 2 `alpha`, 3 `beta`, 4 `RC`.
    Text(u8),
    End,
    /// The number's digits without leading zeros, compared by length and then by digit, so
    /// no size overflows.
    Num(usize, String),
    Pl,
}

/// Parse a Packagist version as OSV.dev does (`PackagistVersion`, osv.dev
/// `ecosystems/packagist.py`, fetched 2026-11-27): one leading `v` dropped, runs of `-`, `_`,
/// `+` and `.` are one separator, and a separator goes between digits and other characters.
/// The text named in PHP's list must match exactly, as OSV notes (PHP's own
/// `version_compare` takes any part starting with it). Texts with `#` (which OSV ranks as a
/// number, so its order is not consistent) or with characters outside ASCII (whose digits
/// OSV reads by Unicode rules) are left unordered.
fn php(version: &str) -> Option<Vec<PhpPart>> {
    if version == "0" {
        return Some(vec![PhpPart::Zero]);
    }
    if !version.is_ascii() || version.contains('#') {
        return None;
    }
    let v = version.strip_prefix('v').unwrap_or(version);
    let mut parts = Vec::new();
    let pieces: Vec<&str> = v.split(['-', '_', '+', '.']).collect();
    for (i, piece) in pieces.iter().enumerate() {
        // A run of separators is one separator, so only an empty text, or a separator at
        // either end, leaves an empty part: text not in the list.
        if piece.is_empty() {
            if i == 0 || i == pieces.len() - 1 {
                parts.push(PhpPart::Text(0));
            }
            continue;
        }
        let bytes = piece.as_bytes();
        let mut start = 0;
        for end in 1..=bytes.len() {
            if end == bytes.len() || bytes[end].is_ascii_digit() != bytes[start].is_ascii_digit() {
                let run = &piece[start..end];
                parts.push(if bytes[start].is_ascii_digit() {
                    let digits = run.trim_start_matches('0');
                    PhpPart::Num(digits.len(), digits.to_owned())
                } else {
                    match run {
                        "dev" => PhpPart::Text(1),
                        "alpha" | "a" => PhpPart::Text(2),
                        "beta" | "b" => PhpPart::Text(3),
                        "RC" | "rc" => PhpPart::Text(4),
                        "pl" | "p" => PhpPart::Pl,
                        _ => PhpPart::Text(0),
                    }
                });
                start = end;
            }
        }
    }
    parts.push(PhpPart::End);
    Some(parts)
}

/// OSV.dev's `semver_index.coerce`: one leading `v` dropped; when the text starts with a number,
/// a missing minor or patch reads as 0, leading zeros are dropped, and in the suffix an empty
/// pre-release or build part reads as `-` and a pre-release number loses its leading zeros. A
/// number over 64 bits gives `None`.
fn nuget_coerce(version: &str) -> Option<String> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r"^([0-9]+)(\.[0-9]+)?(\.[0-9]+)?(.*)$").expect("valid pattern")
    });
    let v = version.strip_prefix('v').unwrap_or(version);
    let Some(m) = re.captures(v) else {
        return Some(v.into());
    };
    let num = |part: Option<regex::Match>| {
        part.map_or(Some(0), |p| number(p.as_str().trim_start_matches('.')))
    };
    let suffix = &m[4];
    let (pre, build, other) = match suffix.strip_prefix('-') {
        Some(r) => match r.split_once('+') {
            Some((p, b)) => (Some(p), Some(b), ""),
            None => (Some(r), None, ""),
        },
        None => match suffix.strip_prefix('+') {
            Some(b) => (None, Some(b), ""),
            None => (None, None, suffix),
        },
    };
    let mut out = format!("{}.{}.{}", num(m.get(1))?, num(m.get(2))?, num(m.get(3))?);
    if let Some(pre) = pre {
        let parts = pre.split('.').map(|c| match c {
            "" => Some("-".into()),
            c if c.bytes().all(|b| b.is_ascii_digit()) => number(c).map(|n| n.to_string()),
            c => Some(c.to_string()),
        });
        out = format!("{out}-{}", parts.collect::<Option<Vec<_>>>()?.join("."));
    }
    if let Some(build) = build {
        let parts = build.split('.').map(|c| if c.is_empty() { "-" } else { c });
        out = format!("{out}+{}", parts.collect::<Vec<_>>().join("."));
    }
    Some(out + other)
}

/// Parse a NuGet version as OSV.dev does (osv.dev `ecosystems/nuget.py` `Version.from_string`
/// and `semver_index.py`, fetched 2026-11-27, comparing with python-semver 3): coerce the text,
/// take a fourth number as the revision, coerce what is left again, then read it as strict
/// SemVer 2.0. The revision orders after the patch and before the pre-release; the
/// pre-release compares in lower case and build metadata is ignored. A text OSV.dev rejects
/// is unknown here (OSV.dev sorts it above every version), as is a text holding a number
/// over 64 bits, a character outside printable ASCII, or a space.
fn nuget(version: &str) -> Option<Key> {
    static REVISION: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static STRICT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    if version == "0" {
        // OSV.dev's "0" sorts below every version: a pre-release with no parts sorts first.
        return Some(Key::NuGet(0, 0, 0, 0, false, Vec::new()));
    }
    if !version.bytes().all(|b| b.is_ascii_graphic())
        || version
            .split(|c: char| !c.is_ascii_digit())
            .any(|n| !n.is_empty() && number(n).is_none())
    {
        return None;
    }
    let revision = REVISION.get_or_init(|| {
        regex::Regex::new(r"^([0-9]+\.[0-9]+\.[0-9]+)\.([0-9]+)(.*)$").expect("valid pattern")
    });
    let coerced = nuget_coerce(version)?;
    let (rest, rev) = match revision.captures(&coerced) {
        Some(m) => (format!("{}{}", &m[1], &m[3]), number(&m[2])?),
        None => (coerced, 0),
    };
    let ident = r"(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)";
    let strict = STRICT.get_or_init(|| {
        regex::Regex::new(&format!(
            r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-({ident}(?:\.{ident})*))?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$"
        ))
        .expect("valid pattern")
    });
    let rest = nuget_coerce(&rest)?;
    let m = strict.captures(&rest)?;
    let pre: Vec<Ident> = m.get(4).map_or(Vec::new(), |p| {
        p.as_str()
            .split('.')
            .map(|c| match number(c) {
                Some(n) => Ident::Num(n),
                None => Ident::Text(c.to_ascii_lowercase()),
            })
            .collect()
    });
    Some(Key::NuGet(
        number(&m[1])?,
        number(&m[2])?,
        number(&m[3])?,
        rev,
        pre.is_empty(),
        pre,
    ))
}

/// One Maven version token: its prefix (`''` first, then `.` or `-`) and value.
#[derive(Clone, Debug, PartialEq, Eq)]
struct MavenToken {
    prefix: u8,
    value: MavenValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MavenValue {
    Num(u64),
    Word(String),
}

/// A Maven version as OSV.dev reads it; no tokens is OSV's "0", below every version.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Maven(Vec<MavenToken>);

const MAVEN_KEYWORDS: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];

impl MavenToken {
    /// OSV.dev's `VersionToken.__lt__`; `null` marks the padding a shorter version gets.
    fn less(&self, null: bool, other: &Self, other_null: bool) -> bool {
        use MavenValue::{Num, Word};
        if self.prefix != other.prefix {
            // ".qualifier" < "-qualifier" < "-number" < ".number"
            let order = |t: &Self| match (&t.value, t.prefix) {
                (Num(_), b'-') => 2,
                (Num(_), _) => 3,
                (Word(_), b'-') => 1,
                (Word(_), _) => 0,
            };
            return order(self) < order(other);
        }
        match (&self.value, &other.value) {
            (Num(a), Num(b)) => return a < b,
            (Num(_), _) if !null => return false,
            (_, Num(_)) if !other_null => return true,
            _ => {}
        }
        // A padded ".0" compares as the text "0", an unknown qualifier.
        let text = |v: &MavenValue| match v {
            Num(_) => "0".to_string(),
            Word(w) => w.clone(),
        };
        let (a, b) = (text(&self.value), text(&other.value));
        let index = |w: &str| MAVEN_KEYWORDS.iter().position(|k| *k == w).unwrap_or(7);
        match (index(&a), index(&b)) {
            (7, 7) => a < b,
            (i, j) => i < j,
        }
    }
}

impl Ord for Maven {
    /// OSV.dev's `Version.__lt__`: the shorter version is padded with "0" before a `.` and
    /// an empty qualifier before a `-`. This is not a total order on every set of versions
    /// (`1.0.0.RC1` < `1` < `1-1` < `1.0.0.RC1`), so `maven_consistent` checks a set before
    /// anything sorts it.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering::{Equal, Greater, Less};
        match (self.0.is_empty(), other.0.is_empty()) {
            (true, true) => return Equal,
            (true, false) => return Less,
            (false, true) => return Greater,
            _ => {}
        }
        let pad = |t: &MavenToken| MavenToken {
            prefix: t.prefix,
            value: if t.prefix == b'.' {
                MavenValue::Num(0)
            } else {
                MavenValue::Word(String::new())
            },
        };
        for i in 0..self.0.len().max(other.0.len()) {
            let (l, ln) = match self.0.get(i) {
                Some(t) => (t.clone(), false),
                None => (pad(&other.0[i]), true),
            };
            let (r, rn) = match other.0.get(i) {
                Some(t) => (t.clone(), false),
                None => (pad(&self.0[i]), true),
            };
            if l != r {
                return if l.less(ln, &r, rn) { Less } else { Greater };
            }
        }
        Equal
    }
}

impl PartialOrd for Maven {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Parse a Maven version as OSV.dev does (osv.dev `ecosystems/maven.py`
/// `Version.from_string`, fetched 2026-11-27): split at `.` and `-` and where digits meet
/// other characters (a `-` prefix there), lower-case, read an empty token as 0, `cr` as `rc`,
/// `ga`, `final` and `release` as an empty qualifier, `a`, `b` and `m` before a number as
/// `alpha`, `beta` and `milestone`, drop leading zeros, then trim the "null" tokens (0 and
/// the empty qualifier) from the end and before each `-`, keeping the first token. A text
/// that is empty, holds a character outside printable ASCII, or a number over 64 bits is
/// unknown here.
fn maven(version: &str) -> Option<Maven> {
    if version == "0" {
        return Some(Maven(Vec::new()));
    }
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let mut tokens = Vec::new();
    let mut offset = 0usize;
    for piece in version.split(['.', '-']) {
        // The delimiter before this piece, if any.
        let prefix = offset.checked_sub(1).map_or(0, |at| version.as_bytes()[at]);
        offset += piece.len() + 1;
        let bytes = piece.as_bytes();
        let mut start = 0;
        for end in 1..=bytes.len().max(1) {
            let last = end >= bytes.len();
            if !last && bytes[end - 1].is_ascii_digit() == bytes[end].is_ascii_digit() {
                continue;
            }
            let mut current = piece[start..end.min(bytes.len())].to_ascii_lowercase();
            if current.is_empty() {
                current = "0".into();
            }
            match current.as_str() {
                "cr" => current = "rc".into(),
                "ga" | "final" | "release" => current.clear(),
                "a" if !last => current = "alpha".into(),
                "b" if !last => current = "beta".into(),
                "m" if !last => current = "milestone".into(),
                _ => {}
            }
            let value = match number(&current) {
                Some(n) => MavenValue::Num(n),
                None if current.bytes().any(|b| b.is_ascii_digit()) => return None,
                None => MavenValue::Word(current),
            };
            tokens.push(MavenToken {
                prefix: if start > 0 { b'-' } else { prefix },
                value,
            });
            start = end;
        }
    }
    let null = |t: &MavenToken| {
        matches!(&t.value, MavenValue::Num(0)) || t.value == MavenValue::Word(String::new())
    };
    let mut i = tokens.len() as isize - 1;
    while i > 0 {
        if null(&tokens[i as usize]) {
            tokens.remove(i as usize);
            i -= 1;
            continue;
        }
        while i >= 0 && tokens[i as usize].prefix != b'-' {
            i -= 1;
        }
        i -= 1;
    }
    Some(Maven(tokens))
}

/// Whether OSV.dev's Maven comparison orders these versions consistently: sorted, every
/// distinct version is below every later one.
fn maven_consistent(versions: &[&Maven]) -> bool {
    let mut sorted: Vec<&Maven> = Vec::with_capacity(versions.len());
    for v in versions {
        if sorted.contains(v) {
            continue;
        }
        let at = sorted.iter().position(|s| *v < *s).unwrap_or(sorted.len());
        sorted.insert(at, v);
    }
    sorted.iter().enumerate().all(|(i, a)| {
        sorted[i + 1..]
            .iter()
            .all(|b| a.cmp(b).is_lt() && b.cmp(a).is_gt())
    })
}

fn parse(scheme: Scheme, version: &str) -> Option<Key> {
    match scheme {
        Scheme::Semver => semver(version),
        Scheme::Pep440 => pep440(version),
        Scheme::Gem => gem(version).map(Key::Gem),
        Scheme::Php => php(version).map(Key::Php),
        Scheme::NuGet => nuget(version),
        Scheme::Maven => maven(version).map(Key::Maven),
    }
}

/// True when `version` can be ordered for this ecosystem's ECOSYSTEM ranges.
pub fn orderable(ecosystem: &str, version: &str) -> bool {
    scheme(ecosystem, "ECOSYSTEM").is_some_and(|s| parse(s, version).is_some())
}

pub(crate) fn same_pypi_release(a: &str, b: &str) -> bool {
    pep440(a).is_some_and(|a| pep440(b) == Some(a))
}

/// The fixed versions an upgrade from `installed` can use, lowest first. Each advisory's
/// fixes count only above `installed`, kept to its release line (same major; for SemVer below
/// 1.0, same minor) when that advisory has a fix there. None when this ecosystem or any of the
/// versions cannot be ordered.
pub fn upgrades<'a>(
    ecosystem: &str,
    installed: &str,
    advisories: &[Vec<&'a str>],
) -> Option<Vec<&'a str>> {
    let scheme = scheme(ecosystem, "ECOSYSTEM")?;
    let own = parse(scheme, installed)?;
    if scheme == Scheme::Maven {
        let keys: Vec<Key> = advisories
            .iter()
            .flatten()
            .map(|v| parse(scheme, v))
            .collect::<Option<_>>()?;
        if !consistent(&own, keys.iter()) {
            return None;
        }
    }
    let mut out = std::collections::BTreeMap::new();
    for fixed in advisories {
        let mut above: Vec<(Key, &str)> = fixed
            .iter()
            .map(|v| parse(scheme, v).map(|key| (key, *v)))
            .collect::<Option<Vec<_>>>()?
            .into_iter()
            .filter(|(key, _)| *key > own)
            .collect();
        if above.iter().any(|(key, _)| line(key) == line(&own)) {
            above.retain(|(key, _)| line(key) == line(&own));
        }
        out.extend(above);
    }
    Some(out.into_values().collect())
}

/// A version an upgrade from an installed version could move to.
#[derive(Debug, PartialEq, Eq)]
pub struct Candidate<'a> {
    pub version: &'a str,
    /// A pre-release (`1.2.0-rc.1`, `2.0b1`, `3.0.0.beta`, `1.0-alpha`).
    pub prerelease: bool,
    /// On another release line than the installed version (another major; below 1.0, another
    /// minor): an upgrade that may break the code using it.
    pub major: bool,
}

/// The `versions` above `installed`, lowest first and each once. None when this ecosystem,
/// the installed version or any of `versions` cannot be ordered, so nothing above it is known.
pub fn candidates<'a>(
    ecosystem: &str,
    installed: &str,
    versions: impl IntoIterator<Item = &'a str>,
) -> Option<Vec<Candidate<'a>>> {
    let scheme = scheme(ecosystem, "ECOSYSTEM")?;
    let own = parse(scheme, installed)?;
    let keyed: Vec<(Key, &str)> = versions
        .into_iter()
        .map(|v| parse(scheme, v).map(|key| (key, v)))
        .collect::<Option<_>>()?;
    if !consistent(&own, keyed.iter().map(|(key, _)| key)) {
        return None;
    }
    let mut above: Vec<(Key, &str)> = keyed.into_iter().filter(|(key, _)| *key > own).collect();
    above.sort_by(|a, b| a.0.cmp(&b.0));
    above.dedup_by(|a, b| a.0 == b.0);
    Some(
        above
            .into_iter()
            .map(|(key, version)| Candidate {
                version,
                prerelease: prerelease(&key),
                major: line(&key) != line(&own),
            })
            .collect(),
    )
}

/// Whether `version` is a pre-release in this ecosystem; None when it cannot be read.
pub fn is_prerelease(ecosystem: &str, version: &str) -> Option<bool> {
    Some(prerelease(&parse(
        scheme(ecosystem, "ECOSYSTEM")?,
        version,
    )?))
}

fn prerelease(key: &Key) -> bool {
    match key {
        Key::Semver(_, _, _, release, _) | Key::NuGet(_, _, _, _, release, _) => !release,
        Key::Pep440(p) => p.pre.0 != 2 || p.dev.0 == 0,
        Key::Gem(g) => g.0.iter().any(|i| matches!(i, Ident::Text(_))),
        Key::Php(parts) => parts.iter().any(|p| matches!(p, PhpPart::Text(1..=4))),
        Key::Maven(m) => m.0.iter().any(|t| {
            matches!(&t.value, MavenValue::Word(w)
                if ["alpha", "beta", "milestone", "rc", "snapshot"].contains(&w.as_str()))
        }),
    }
}

/// The release line a version is on: (epoch, major, minor below 1.0 or `u64::MAX`).
fn line(key: &Key) -> (u64, u64, u64) {
    match key {
        Key::Semver(0, minor, ..) => (0, 0, *minor),
        Key::Semver(major, ..) => (0, *major, u64::MAX),
        Key::Pep440(p) => (p.epoch, p.release.first().copied().unwrap_or(0), u64::MAX),
        Key::Gem(g) => (0, g.release().first().copied().unwrap_or(0), u64::MAX),
        Key::NuGet(0, minor, ..) => (0, 0, *minor),
        Key::NuGet(major, ..) => (0, *major, u64::MAX),
        Key::Maven(m) => match m.0.first() {
            Some(MavenToken {
                value: MavenValue::Num(major),
                ..
            }) => (0, *major, u64::MAX),
            _ => (0, 0, 0),
        },
        Key::Php(parts) => match parts.first() {
            Some(PhpPart::Num(0, _)) => (0, 0, u64::MAX),
            Some(PhpPart::Num(_, digits)) => (0, digits.parse().unwrap_or(u64::MAX), u64::MAX),
            _ => (0, 0, 0),
        },
    }
}

/// An entry from a GitHub advisory whose ranges open with `introduced` and never close, while
/// GitHub's own range ends below a version (`database_specific.last_known_affected_version_range`,
/// `< 3.0.0`): the entry with that end added as `fixed`, and without the listed versions
/// outside it. OSV.dev's export keeps an upper bound GitHub gives without a patched version only
/// in that field, so the open range, and the version list OSV enumerates from it, would cover
/// every later release (GHSA-vqf5-2xx6-9wfm's v2 entry reads as hitting all of v3;
/// GHSA-vgf2-gvx8-xwc3 lists vyper 0.4.1 and later under `< 0.4.1`). A `<= X` end names the
/// last known affected release and no fix, so it is returned as the version after which the
/// entry is unknown rather than closing the range. A listed version that cannot be ordered
/// stays listed.
fn github_bound(ecosystem: &str, entry: &Value) -> Option<(Value, Option<String>)> {
    let bound = entry["database_specific"]["last_known_affected_version_range"].as_str()?;
    let (op, end) = bound.trim().split_once(' ')?;
    let end = end.trim();
    let (event, last) = match op {
        "<" => (json!({"fixed": end}), None),
        "<=" => (json!({"last_affected": end}), Some(end.to_owned())),
        _ => return None,
    };
    let open = |r: &Value| {
        r["type"] != "GIT"
            && r["events"]
                .as_array()
                .is_some_and(|e| e.len() == 1 && e[0].get("introduced").is_some())
    };
    let ranges = entry["ranges"].as_array()?;
    if !ranges.iter().any(open) {
        return None;
    }
    let mut entry = entry.clone();
    for range in entry["ranges"]
        .as_array_mut()?
        .iter_mut()
        .filter(|r| open(r))
    {
        range["events"].as_array_mut()?.push(event.clone());
    }
    let end = scheme(ecosystem, "ECOSYSTEM").and_then(|s| Some((s, parse(s, end)?)));
    if let (Some((scheme, end)), Some(listed)) = (end, entry["versions"].as_array_mut()) {
        listed.retain(|v| {
            v.as_str()
                .and_then(|v| parse(scheme, v))
                .is_none_or(|key| key < end || last.is_some() && key == end)
        });
    }
    Some((entry, last))
}

/// What one advisory says about one installed version.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Affected,
    NotAffected,
    /// Not matched, because the entry gives nothing a version query can match (OSV version
    /// queries do not match it either); the text says why, for a warning.
    Unmatched(String),
    Unknown(String),
}

/// Evaluate one OSV `affected[]` entry (already matched to the package) for `version`,
/// following the OSV schema: an exact `versions` list, SEMVER and ECOSYSTEM ranges with
/// introduced / fixed / last_affected / limit events. A GIT range is ignored when a
/// version list or another range covers the package. An entry with only GIT ranges, or
/// with neither versions nor ranges, cannot match any version. A version is affected if it
/// is listed or in any range, so a range that cannot be read is unknown even when the
/// entry also lists versions: the list alone never clears a version.
pub fn evaluate(ecosystem: &str, version: &str, id: &str, entry: &Value) -> Verdict {
    let Some((bounded, last)) = github_bound(ecosystem, entry) else {
        return matched(ecosystem, version, id, entry);
    };
    let verdict = matched(ecosystem, version, id, &bounded);
    match last {
        Some(last)
            if verdict == Verdict::NotAffected
                && matched(ecosystem, version, id, entry) == Verdict::Affected =>
        {
            Verdict::Unknown(format!(
                "{id}: GitHub names {last} as the last known affected version and no fix, so {version} is not known to be safe"
            ))
        }
        _ => verdict,
    }
}

/// True when GitHub's end of an open range (see `github_bound`) is what clears `version`:
/// the entry read as OSV gives it is affected, and with GitHub's end it is not.
pub fn cleared_by_github_end(ecosystem: &str, version: &str, id: &str, entry: &Value) -> bool {
    github_bound(ecosystem, entry).is_some()
        && evaluate(ecosystem, version, id, entry) == Verdict::NotAffected
        && matched(ecosystem, version, id, entry) == Verdict::Affected
}

fn matched(ecosystem: &str, version: &str, id: &str, entry: &Value) -> Verdict {
    if let Some(line) = moving(ecosystem, version) {
        return in_line(ecosystem, version, id, entry, &line);
    }
    let listed: Vec<&str> = entry["versions"]
        .as_array()
        .map(|v| v.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let own = scheme(ecosystem, "ECOSYSTEM").and_then(|s| parse(s, version));
    let same = |other: &str| {
        other == version
            || own.is_some() && scheme(ecosystem, "ECOSYSTEM").and_then(|s| parse(s, other)) == own
    };
    if listed.iter().any(|v| same(v)) {
        return Verdict::Affected;
    }
    let ranges = entry["ranges"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let mut evaluated = !listed.is_empty();
    let mut git = false;
    for range in ranges {
        let kind = range["type"].as_str().unwrap_or("");
        if kind == "GIT" {
            git = true;
            continue;
        }
        let Some(scheme) = scheme(ecosystem, kind) else {
            return Verdict::Unknown(format!(
                "{} has a {kind:?} range that cannot be evaluated for {ecosystem}",
                id
            ));
        };
        let Some(installed) = parse(scheme, version) else {
            return Verdict::Unknown(format!("version {version:?} cannot be ordered"));
        };
        match in_range(scheme, &installed, range) {
            Ok(true) => return Verdict::Affected,
            Ok(false) => evaluated = true,
            Err(why) => return Verdict::Unknown(format!("{}: {why}", id)),
        }
    }
    if evaluated {
        // A range read around an event that cannot be ordered must still cover every listed
        // version: a listed version it clears shows the event means something else.
        if let Some(value) = ranges.iter().find_map(|r| unorderable(ecosystem, r)) {
            let cleared = |listed: &str| {
                ranges.iter().filter(|r| r["type"] != "GIT").all(|r| {
                    let scheme = scheme(ecosystem, r["type"].as_str().unwrap_or(""));
                    scheme.and_then(|s| Some(in_range(s, &parse(s, listed)?, r))) == Some(Ok(false))
                })
            };
            // Each listed version re-reads every range: bound the work.
            let events: usize = ranges
                .iter()
                .map(|r| r["events"].as_array().map_or(0, Vec::len))
                .sum();
            if listed.len() * events > 100_000 || listed.iter().any(|v| cleared(v)) {
                return Verdict::Unknown(format!("{id}: {}", unordered(value)));
            }
        }
        Verdict::NotAffected
    } else if git {
        Verdict::Unmatched(format!(
            "{id} gives only git commit ranges, so no version can match it"
        ))
    } else {
        Verdict::Unmatched(format!(
            "{id} lists no affected versions or ranges, so no version can match it"
        ))
    }
}

/// The releases a GitHub Actions tag naming only a major (`v4`) or a major and minor (`v4.1`)
/// release can point at: its owner moves it to each new release of that line, and offline
/// there is no telling which one it points at now.
struct Line {
    low: Key,
    /// The first version above the line.
    high: Key,
    /// The releases of `low` and `high`.
    releases: (Vec<u64>, Vec<u64>),
    low_text: String,
    name: String,
}

fn moving(ecosystem: &str, version: &str) -> Option<Line> {
    if ecosystem != "GitHub Actions" {
        return None;
    }
    let v = version.strip_prefix('v').unwrap_or(version);
    let parts: Vec<u64> = v.split('.').map(number).collect::<Option<_>>()?;
    let (low, high) = match parts[..] {
        [major] => ([major, 0, 0], [major.checked_add(1)?, 0, 0]),
        [major, minor] => ([major, minor, 0], [major, minor.checked_add(1)?, 0]),
        _ => return None,
    };
    let text = |p: [u64; 3]| format!("{}.{}.{}", p[0], p[1], p[2]);
    Some(Line {
        low: semver(&text(low))?,
        high: semver(&text(high))?,
        releases: (low.to_vec(), high.to_vec()),
        low_text: text(low),
        name: format!("{v}.x"),
    })
}

/// One advisory for a moving tag: affected or not only when it says the same of every
/// release in the tag's line, else unknown.
fn in_line(ecosystem: &str, version: &str, id: &str, entry: &Value, line: &Line) -> Verdict {
    let mixed = || {
        Verdict::Unknown(format!(
            "{id}: {version} is a moving tag that can point at any {} release, and {id} affects some of them but not others; pin a full version or commit to check it",
            line.name
        ))
    };
    let listed: Vec<&str> = entry["versions"]
        .as_array()
        .map(|v| v.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let bare = |v: &str| v.strip_prefix('v').unwrap_or(v).to_owned();
    // The tag itself listed, as GitHub lists a tag that was moved to a malicious commit.
    if listed.iter().any(|v| bare(v) == bare(version)) {
        return Verdict::Affected;
    }
    // Whether a version may be in the line; `from_low` counts the line's lowest version too.
    let inside = |value: &str, from_low: bool| match semver(value) {
        Some(key) => {
            (if from_low {
                key >= line.low
            } else {
                key > line.low
            }) && key < line.high
        }
        // A text known only by its release (`1.0.0a0`) is somewhere in that release, maybe
        // below it as a pre-release would be, so the release above the line counts too; one
        // without a release could be anywhere.
        None => within(Scheme::Semver, value)
            .is_none_or(|r| r >= line.releases.0 && r <= line.releases.1),
    };
    let ranges = entry["ranges"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    for range in ranges.iter().filter(|r| r["type"] != "GIT") {
        // Anything malformed is left to `evaluate`, which reports it.
        for event in range["events"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
            let Some((kind, value)) = event.as_object().and_then(|o| o.iter().next()) else {
                continue;
            };
            let Some(value) = value.as_str() else {
                continue;
            };
            // `introduced: "0"` is at or below every line's lowest version, so it never counts.
            if kind == "limit" && value == "*" {
                continue;
            }
            // The verdict changes inside the line: just above an introduced, fixed or limit
            // version, and just above a last_affected one, which may be the line's lowest.
            if inside(value, kind == "last_affected") {
                return mixed();
            }
        }
    }
    let listed_inside = listed.iter().any(|v| inside(v, true));
    // `evaluate` reads a range around an event it cannot order only when that range clears no
    // listed version; the check below drops the list, so keep that answer unknown here.
    if !listed.is_empty() {
        if let Some(value) = ranges.iter().find_map(|r| unorderable(ecosystem, r)) {
            return Verdict::Unknown(format!("{id}: {}", unordered(value)));
        }
    }
    let mut ranges_only = entry.clone();
    if let Some(o) = ranges_only.as_object_mut() {
        o.remove("versions");
    }
    match evaluate(ecosystem, &line.low_text, id, &ranges_only) {
        Verdict::Affected => Verdict::Affected,
        _ if listed_inside => mixed(),
        Verdict::Unmatched(_) if !listed.is_empty() => Verdict::NotAffected,
        other => other,
    }
}

fn unordered(value: &str) -> String {
    format!("event version {value:?} cannot be ordered")
}

/// The first event version in an ECOSYSTEM or SEMVER range that cannot be ordered.
fn unorderable<'a>(ecosystem: &str, range: &'a Value) -> Option<&'a str> {
    let scheme = scheme(ecosystem, range["type"].as_str()?)?;
    range["events"]
        .as_array()?
        .iter()
        .filter_map(|e| e.as_object()?.values().next()?.as_str())
        .find(|v| !matches!(*v, "0" | "*") && parse(scheme, v).is_none())
}

fn trimmed(mut release: Vec<u64>) -> Vec<u64> {
    while release.last() == Some(&0) {
        release.pop();
    }
    release
}

/// The release a version belongs to, for comparing with `within`; None with a PEP 440 epoch.
fn release(key: &Key) -> Option<Vec<u64>> {
    match key {
        Key::Semver(major, minor, patch, ..) => Some(vec![*major, *minor, *patch]),
        Key::Pep440(p) if p.epoch == 0 => Some(trimmed(p.release.clone())),
        Key::Pep440(_) => None,
        Key::Gem(g) => Some(trimmed(g.release())),
        // Every ASCII text is a Packagist version, so no event is placed by its release.
        Key::Php(_) => None,
        // `within` places no NuGet event, so no NuGet version is placed by release either.
        Key::NuGet(..) => None,
        // Nor any Maven event or version.
        Key::Maven(_) => None,
    }
}

/// The release named by an event version that cannot be ordered but starts with three or
/// more numbers and then a letter, `-`, `_` or `+`, as `2.6.0-NA`, `2.6.0-cu124` or
/// `9.6.0b1`. However the rest is read in this scheme (a pre-, post- or dev release, a local
/// label, build metadata), the version sorts after every earlier release and before every
/// later one; only versions of that release itself stay undecided.
fn within(scheme: Scheme, value: &str) -> Option<Vec<u64>> {
    let v = value.trim();
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    let (head, rest) = v.split_at(v.find(|c: char| !(c.is_ascii_digit() || c == '.'))?);
    if !rest.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '-' | '_' | '+')) {
        return None;
    }
    let parts: Vec<u64> = head.split('.').map(number).collect::<Option<_>>()?;
    match scheme {
        Scheme::Semver if parts.len() == 3 => Some(parts),
        Scheme::Pep440 if parts.len() >= 3 => Some(trimmed(parts)),
        // A RubyGems version may hold letters anywhere, so a text that is not one has no
        // release to place it in.
        _ => None,
    }
}

/// Where an event version sits: exactly, or somewhere inside one release (`within`).
enum At {
    Exact(Key),
    Within(Vec<u64>),
}

fn in_range(scheme: Scheme, installed: &Key, range: &Value) -> Result<bool, String> {
    let events = range["events"].as_array().ok_or("range without events")?;
    if events.is_empty() || events.len() > MAX_EVENTS {
        return Err(format!("range with {} events", events.len()));
    }
    // (where; None is the "0" introduced event, below every version), kind, version text
    let mut parsed: Vec<(Option<At>, &str, &str)> = Vec::with_capacity(events.len());
    let mut limits = Vec::new();
    for event in events {
        let object = event.as_object().ok_or("event is not an object")?;
        if object.len() != 1 {
            return Err("event with other than one key".into());
        }
        let (kind, value) = object.iter().next().ok_or("empty event")?;
        let value = value.as_str().ok_or("event version is not text")?;
        match kind.as_str() {
            "introduced" if value == "0" => parsed.push((None, "introduced", value)),
            "limit" if value == "*" => {}
            "introduced" | "fixed" | "last_affected" | "limit" => {
                let at = match parse(scheme, value) {
                    Some(key) => At::Exact(key),
                    None => At::Within(within(scheme, value).ok_or_else(|| unordered(value))?),
                };
                if kind == "limit" {
                    limits.push((at, value));
                } else {
                    parsed.push((Some(at), kind, value));
                }
            }
            other => return Err(format!("unknown event {other:?}")),
        }
    }
    let exact = parsed
        .iter()
        .filter_map(|e| e.0.as_ref())
        .chain(limits.iter().map(|l| &l.0))
        .filter_map(|at| match at {
            At::Exact(k) => Some(k),
            At::Within(_) => None,
        });
    if !consistent(installed, exact) {
        return Err("OSV.dev's Maven ordering is not consistent on this range's versions".into());
    }
    // With an event known only by its release, every version is placed by release: the
    // installed one must be of another release than any such event, and an epoch (which
    // sorts above every release) cannot be placed at all.
    let vague = parsed
        .iter()
        .map(|(at, _, value)| (at.as_ref(), *value))
        .chain(limits.iter().map(|(at, value)| (Some(at), *value)))
        .find_map(|(at, value)| matches!(at, Some(At::Within(_))).then_some(value));
    // Several such events of different kinds have no order the readings below agree on.
    let mut kinds = parsed.iter().filter(|e| matches!(e.0, Some(At::Within(_))));
    if let (Some(value), Some(first)) = (vague, kinds.next()) {
        if kinds.any(|e| e.1 != first.1) {
            return Err(unordered(value));
        }
    }
    let own = match vague {
        Some(value) => release(installed).ok_or_else(|| unordered(value))?,
        None => Vec::new(),
    };
    let class = |at: &At, value: &str| -> Result<Vec<u64>, String> {
        match at {
            At::Within(r) if *r == own => Err(unordered(value)),
            At::Within(r) => Ok(r.clone()),
            At::Exact(_) if vague.is_none() => Ok(Vec::new()),
            At::Exact(k) => release(k).ok_or_else(|| unordered(value)),
        }
    };
    // (release, None for the "0" introduced event; exact key; passed; kind; version text)
    let mut placed = Vec::with_capacity(parsed.len());
    for (at, kind, value) in &parsed {
        let Some(at) = at else {
            placed.push((None, None, true, *kind, *value));
            continue;
        };
        let class = class(at, value)?;
        let (key, passed) = match at {
            At::Exact(k) if *kind == "last_affected" => (Some(k), installed > k),
            At::Exact(k) => (Some(k), installed >= k),
            At::Within(r) => (None, *r < own),
        };
        placed.push((Some(class), key, passed, *kind, *value));
    }
    // A stable sort, as the OSV spec says: events at one version keep their input order.
    placed.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    // Events in one release with one known only by its release can come in any order, which
    // gives one answer only when they are all of one kind.
    for group in placed.chunk_by(|a, b| a.0 == b.0) {
        if let Some(value) = group.iter().find(|e| e.1.is_none() && e.0.is_some()) {
            if group.iter().any(|e| e.3 != value.3) {
                return Err(unordered(value.4));
            }
        }
    }
    let mut within_limit = limits.is_empty();
    for (at, value) in &limits {
        class(at, value)?;
        within_limit |= match at {
            At::Exact(l) => installed < l,
            At::Within(r) => own < *r,
        };
    }
    let seq: Vec<(bool, &str)> = placed.iter().map(|e| (e.2, e.3)).collect();
    let affected = walk(&seq) && within_limit;
    // The OSV service sorts such an event below every version. A version is cleared only
    // when that reading clears it too.
    if let (Some(value), false) = (vague, affected) {
        let mut low: Vec<(Option<&Key>, bool, &str)> = parsed
            .iter()
            .map(|(at, kind, _)| match at {
                Some(At::Exact(k)) if *kind == "last_affected" => (Some(k), installed > k, *kind),
                Some(At::Exact(k)) => (Some(k), installed >= k, *kind),
                _ => (None, true, *kind),
            })
            .collect();
        low.sort_by(|a, b| a.0.cmp(&b.0));
        let seq: Vec<(bool, &str)> = low.iter().map(|e| (e.1, e.2)).collect();
        let limit = limits.is_empty()
            || limits
                .iter()
                .any(|(at, _)| matches!(at, At::Exact(l) if installed < l));
        if walk(&seq) && limit {
            return Err(unordered(value));
        }
    }
    Ok(affected)
}

/// False when these are Maven versions that OSV.dev's comparison does not order consistently,
/// so sorting them has no one answer; other schemes are total orders.
fn consistent<'a>(installed: &'a Key, others: impl Iterator<Item = &'a Key>) -> bool {
    let Key::Maven(own) = installed else {
        return true;
    };
    let mut all = vec![own];
    for key in others {
        match key {
            Key::Maven(m) => all.push(m),
            _ => return false,
        }
    }
    maven_consistent(&all)
}

/// Whether the installed version is in the range, given each event's kind and whether the
/// installed version is past it, in event order.
fn walk(events: &[(bool, &str)]) -> bool {
    let opens = |kind: &str| kind == "introduced";
    let mut affected = false;
    let mut i = 0;
    while i < events.len() {
        let (passed, kind) = events[i];
        if opens(kind) {
            affected |= passed;
            i += 1;
            continue;
        }
        // A run of closing events with no introduced between them. With a fixed in it, the
        // first event passed closes the range (the spec); a run of only last_affected
        // matches up to its highest, as osv.dev does.
        let end = events[i..]
            .iter()
            .position(|(_, k)| opens(k))
            .map_or(events.len(), |n| i + n);
        let run = &events[i..end];
        let mut passed = run.iter().map(|(passed, _)| *passed);
        if run.iter().any(|(_, k)| *k == "fixed") {
            affected &= !passed.any(|p| p);
        } else {
            affected &= !passed.all(|p| p);
        }
        i = end;
    }
    affected
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn verdict(ecosystem: &str, version: &str, entry: Value) -> Verdict {
        evaluate(ecosystem, version, "TEST-1", &entry)
    }
    fn range(kind: &str, events: Value) -> Value {
        json!({"ranges":[{"type":kind,"events":events}]})
    }

    #[test]
    fn advisory_ranges_shown_on_the_site() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../fixtures/advisory-ranges.json")).unwrap();
        for case in cases {
            let entry = range("SEMVER", case["events"].clone());
            for (key, expected) in [
                ("affected", Verdict::Affected),
                ("clear", Verdict::NotAffected),
            ] {
                for version in case[key].as_array().unwrap() {
                    assert_eq!(
                        verdict("npm", version.as_str().unwrap(), entry.clone()),
                        expected,
                        "{case} at {version}"
                    );
                }
            }
        }
    }

    #[test]
    fn github_actions_tags_order_as_semver_and_a_moving_tag_needs_its_whole_line() {
        let gha = |version: &str, entry: Value| verdict("GitHub Actions", version, entry);
        // actions/download-artifact, GHSA-cxww-7g56-2vh6.
        let line = range(
            "ECOSYSTEM",
            json!([{"introduced":"4.0.0"},{"fixed":"4.1.3"}]),
        );
        for (version, expected) in [
            ("v4.1.2", Verdict::Affected),
            ("4.1.2", Verdict::Affected),
            ("v4.1.3", Verdict::NotAffected),
            ("v3.0.2", Verdict::NotAffected),
            ("v3", Verdict::NotAffected),
            ("v5", Verdict::NotAffected),
            ("v4.0", Verdict::Affected),
            ("v4.2", Verdict::NotAffected),
        ] {
            assert_eq!(gha(version, line.clone()), expected, "{version}");
        }
        // `v4` may point at 4.0.0 or at 4.1.3: unknown, never cleared.
        for version in ["v4", "4", "v4.1"] {
            let Verdict::Unknown(why) = gha(version, line.clone()) else {
                panic!("{version}");
            };
            assert!(why.contains("moving tag"), "{why}");
        }
        // A fixed major (tj-actions/changed-files fixed in 41) and partial events.
        let major = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"41"}]));
        assert_eq!(gha("v40", major.clone()), Verdict::Affected);
        assert_eq!(gha("v41", major.clone()), Verdict::NotAffected);
        assert_eq!(gha("v40.1.0", major), Verdict::Affected);
        // A last_affected at the line's lowest version affects only that one.
        let last = range(
            "ECOSYSTEM",
            json!([{"introduced":"0"},{"last_affected":"3.0.0"}]),
        );
        assert!(matches!(gha("v3", last.clone()), Verdict::Unknown(_)));
        assert_eq!(gha("v2", last.clone()), Verdict::Affected);
        assert_eq!(gha("v4", last), Verdict::NotAffected);
        // A pre-release of the next major sorts inside the line.
        let pre = range(
            "ECOSYSTEM",
            json!([{"introduced":"0"},{"fixed":"5.0.0-rc.1"}]),
        );
        assert!(matches!(gha("v4", pre), Verdict::Unknown(_)));
        // A limit inside the line changes it too; at its lowest version it clears it.
        let limit = |l: &str| range("ECOSYSTEM", json!([{"introduced":"0"},{"limit":l}]));
        assert!(matches!(gha("v2", limit("2.5.0")), Verdict::Unknown(_)));
        assert_eq!(gha("v2", limit("2.0.0")), Verdict::NotAffected);
        assert_eq!(gha("v1", limit("2.0.0")), Verdict::Affected);
        // An event that cannot be ordered leaves a moving tag unknown.
        let odd = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"next"}]));
        assert!(matches!(gha("v1", odd), Verdict::Unknown(_)));
        // One known only by its release changes only that release's line.
        let vague = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"2.1.0a1"}]));
        assert!(matches!(gha("v2", vague.clone()), Verdict::Unknown(_)));
        assert_eq!(gha("v1", vague.clone()), Verdict::Affected);
        assert_eq!(gha("v3", vague), Verdict::NotAffected);
        // A text in the release just above the line may sort below it, as a pre-release does.
        let above = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"2.0.0a1"}]));
        assert!(matches!(gha("v1", above), Verdict::Unknown(_)));
        // An unbounded limit changes nothing.
        let open = range("ECOSYSTEM", json!([{"introduced":"0"},{"limit":"*"}]));
        assert_eq!(gha("v1", open), Verdict::Affected);
        // An event that cannot be ordered, with a list the range would clear: every 4.x
        // release is unknown, so the tag is too.
        let mut listed = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"3.0.0_x"}]));
        listed["versions"] = json!(["6.0.0"]);
        assert!(matches!(gha("v4.0.0", listed.clone()), Verdict::Unknown(_)));
        assert!(matches!(gha("v4", listed), Verdict::Unknown(_)));
        // Only GitHub Actions tags move: npm pads `4` to 4.0.0, as OSV does.
        assert_eq!(verdict("npm", "4", line), Verdict::Affected);
    }

    #[test]
    fn an_open_github_actions_range_ends_where_github_says_it_does() {
        let gha = |version: &str, entry: &Value| verdict("GitHub Actions", version, entry.clone());
        // github/codeql-action, GHSA-vqf5-2xx6-9wfm: GitHub's range is >= 2.26.11, < 3.0.0.
        let mut open = range("ECOSYSTEM", json!([{"introduced":"2.26.11"}]));
        assert_eq!(gha("v3", &open), Verdict::Affected);
        open["database_specific"] = json!({"last_known_affected_version_range":"< 3.0.0"});
        assert_eq!(gha("v2.28.1", &open), Verdict::Affected);
        assert_eq!(gha("v3", &open), Verdict::NotAffected);
        assert_eq!(gha("v3.0.0", &open), Verdict::NotAffected);
        assert_eq!(gha("v2.26.10", &open), Verdict::NotAffected);
        // `<=` names the last known affected release and no fix: later ones are unknown.
        open["database_specific"] = json!({"last_known_affected_version_range":"<= 2.30.0"});
        assert_eq!(gha("v2.30.0", &open), Verdict::Affected);
        assert!(matches!(gha("v2.30.1", &open), Verdict::Unknown(_)));
        assert_eq!(gha("v2.26.10", &open), Verdict::NotAffected);
        // A closed range keeps its own events.
        let mut closed = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"2.16.0"}]));
        closed["database_specific"] = json!({"last_known_affected_version_range":"<= 2.15.1"});
        assert_eq!(gha("v2.15.5", &closed), Verdict::Affected);
        // Only GitHub's end clearing an affected version counts as cleared by it.
        let cleared = |v: &str, e: &Value| cleared_by_github_end("GitHub Actions", v, "T", e);
        assert!(!cleared("v2.16.0", &closed));
        open["database_specific"] = json!({"last_known_affected_version_range":"< 3.0.0"});
        assert!(cleared("v3.0.0", &open));
        assert!(!cleared("v2.28.1", &open));
    }

    #[test]
    fn an_open_github_range_ends_where_github_says_it_does_in_every_ecosystem() {
        // vyper, GHSA-vgf2-gvx8-xwc3: GitHub's range is < 0.4.1, and OSV lists the versions it
        // enumerated from the open range, 0.4.1 and later included.
        let vyper = json!({"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],
            "versions":["0.4.0","0.4.1","0.4.2","0.5.0a1"],
            "database_specific":{"last_known_affected_version_range":"< 0.4.1"}});
        let pypi = |version: &str| verdict("PyPI", version, vyper.clone());
        assert_eq!(pypi("0.4.0"), Verdict::Affected);
        assert_eq!(pypi("0.4.1"), Verdict::NotAffected);
        assert_eq!(pypi("0.5.0a1"), Verdict::NotAffected);
        // deepseek-tui, GHSA-62f5-cp2p-vq95: a range with no list, GitHub's end < 0.8.41.
        let mut open = range("ECOSYSTEM", json!([{"introduced":"0"}]));
        open["database_specific"] = json!({"last_known_affected_version_range":"< 0.8.41"});
        let crates = |version: &str| verdict("crates.io", version, open.clone());
        assert_eq!(crates("0.8.40"), Verdict::Affected);
        assert_eq!(crates("0.8.41"), Verdict::NotAffected);
        assert_eq!(verdict("npm", "0.9.0", open.clone()), Verdict::NotAffected);
        // A listed version that cannot be ordered stays listed, so it stays affected.
        let odd = json!({"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],
            "versions":["1.0","weird~build"],
            "database_specific":{"last_known_affected_version_range":"< 1.1"}});
        assert_eq!(verdict("PyPI", "weird~build", odd), Verdict::Affected);
        // A `<=` end clears nothing above it in any ecosystem.
        let last = json!({"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],
            "versions":["1.0.0","1.0.1"],
            "database_specific":{"last_known_affected_version_range":"<= 1.0.0"}});
        assert_eq!(
            verdict("RubyGems", "1.0.0", last.clone()),
            Verdict::Affected
        );
        assert!(matches!(
            verdict("RubyGems", "1.0.1", last.clone()),
            Verdict::Unknown(_)
        ));
        assert!(matches!(
            verdict("RubyGems", "2.0.0", last),
            Verdict::Unknown(_)
        ));
    }

    #[test]
    fn a_listed_github_actions_tag_matches_itself_and_other_listed_versions_need_the_line() {
        let gha = |version: &str, entry: Value| verdict("GitHub Actions", version, entry);
        // reviewdog/action-setup, GHSA-qmg3-hpqr-gqvc: the moved `v1` tag itself.
        let tag = json!({"versions":["1"]});
        assert_eq!(gha("v1", tag.clone()), Verdict::Affected);
        assert_eq!(gha("v1.0.0", tag.clone()), Verdict::Affected);
        assert_eq!(gha("v2", tag.clone()), Verdict::NotAffected);
        // Listed releases inside the line, with no range covering all of it.
        let releases = json!({"versions":["v1.14.2","v1.14.1"]});
        assert!(matches!(gha("v1", releases.clone()), Verdict::Unknown(_)));
        assert!(matches!(
            gha("v1.14", releases.clone()),
            Verdict::Unknown(_)
        ));
        assert_eq!(gha("v1.13", releases.clone()), Verdict::NotAffected);
        assert_eq!(gha("v1.14.2", releases.clone()), Verdict::Affected);
        // A range covering the whole line wins over the list.
        let mut covered = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"2.0.0"}]));
        covered["versions"] = json!(["v1.14.2"]);
        assert_eq!(gha("v1", covered), Verdict::Affected);
        // A list holding a text that is not a version leaves the tag unknown, unless the text
        // starts with a release of another line (pypa/gh-action-pypi-publish lists `v1.0.0a0`).
        let odd = json!({"versions":["latest"]});
        assert!(matches!(gha("v1", odd), Verdict::Unknown(_)));
        let vague = json!({"versions":["v1.0.0a0"]});
        assert!(matches!(gha("v1", vague.clone()), Verdict::Unknown(_)));
        assert_eq!(gha("v2", vague), Verdict::NotAffected);
        // A GIT range alone matches nothing, as for any other version.
        let git = range("GIT", json!([{"introduced":"0"},{"fixed":"abc"}]));
        assert!(matches!(gha("v1", git), Verdict::Unmatched(_)));
    }

    #[test]
    fn semver_ranges_follow_precedence_and_event_kinds() {
        let fixed = range("SEMVER", json!([{"introduced":"0"},{"fixed":"1.2.4"}]));
        for (version, expected) in [
            ("1.2.3", Verdict::Affected),
            ("1.2.4-rc.1", Verdict::Affected),
            ("1.2.4", Verdict::NotAffected),
            ("1.2.4+build.7", Verdict::NotAffected),
            ("1.10.0", Verdict::NotAffected),
        ] {
            assert_eq!(
                verdict("npm", version, fixed.clone()),
                expected,
                "{version}"
            );
        }
        let two = range(
            "SEMVER",
            json!([{"introduced":"1.0.0"},{"fixed":"1.5.0"},{"introduced":"2.0.0-alpha.2"},{"last_affected":"2.3.0"}]),
        );
        for (version, expected) in [
            ("0.9.9", Verdict::NotAffected),
            ("1.4.9", Verdict::Affected),
            ("1.5.0", Verdict::NotAffected),
            ("2.0.0-alpha.10", Verdict::Affected),
            ("2.0.0-alpha.1", Verdict::NotAffected),
            ("2.3.0", Verdict::Affected),
            ("2.3.1", Verdict::NotAffected),
        ] {
            assert_eq!(
                verdict("crates.io", version, two.clone()),
                expected,
                "{version}"
            );
        }
        let limited = range("SEMVER", json!([{"introduced":"0"},{"limit":"3.0.0"}]));
        assert_eq!(verdict("npm", "2.9.9", limited.clone()), Verdict::Affected);
        assert_eq!(verdict("npm", "3.0.0", limited), Verdict::NotAffected);
        // A partial version in an advisory is padded with zeros, as OSV does.
        let partial = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"0.10"}]));
        assert_eq!(
            verdict("crates.io", "0.9.1", partial.clone()),
            Verdict::Affected
        );
        assert_eq!(
            verdict("crates.io", "0.10.0", partial),
            Verdict::NotAffected
        );
    }

    #[test]
    fn go_versions_accept_the_v_prefix_pseudo_versions_and_toolchain_releases() {
        let entry = range("SEMVER", json!([{"introduced":"0"},{"fixed":"0.17.0"}]));
        assert_eq!(verdict("Go", "v0.16.0", entry.clone()), Verdict::Affected);
        assert_eq!(
            verdict("Go", "v0.0.0-20230101000000-abcdef123456", entry.clone()),
            Verdict::Affected
        );
        assert_eq!(
            verdict("Go", "v0.17.0+incompatible", entry),
            Verdict::NotAffected
        );
        let stdlib = range(
            "SEMVER",
            json!([{"introduced":"1.21.0"},{"fixed":"1.21.5"}]),
        );
        assert_eq!(verdict("Go", "1.21", stdlib.clone()), Verdict::Affected);
        assert_eq!(verdict("Go", "1.21.5", stdlib), Verdict::NotAffected);
    }

    #[test]
    fn rubygems_ranges_use_gem_version_ordering() {
        let entry = range(
            "ECOSYSTEM",
            json!([{"introduced":"0"},{"fixed":"6.1.7.1"},{"introduced":"7.0.0"},{"fixed":"7.0.4.1"}]),
        );
        for (version, expected) in [
            ("6.1.7", Verdict::Affected),
            ("6.1.7.1.rc1", Verdict::Affected),
            ("6.1.7.1", Verdict::NotAffected),
            ("6.1.7.1.0", Verdict::NotAffected),
            ("6.1.7.10", Verdict::NotAffected),
            ("7.0.0.alpha2", Verdict::NotAffected),
            ("7", Verdict::Affected),
            ("7.0.4", Verdict::Affected),
            ("7.0.4.1", Verdict::NotAffected),
            ("7.1.0", Verdict::NotAffected),
            (" 7.0.4 ", Verdict::Affected),
        ] {
            assert_eq!(
                verdict("RubyGems", version, entry.clone()),
                expected,
                "{version}"
            );
        }
        // Sorted as `Gem::Version` sorts them (Ruby 3.4): text below numbers, `-` as `.pre.`,
        // trailing zeros ignored within the release and within the pre-release.
        let sorted = [
            "0.a", "0", "0.1.a", "0.1", "1.0.a", "1.0.a.1", "1.0.b", "1.0.pre", "1-1", "1.0.rc1",
            "1.0.rc2", "1.0.rc10", "1", "1.0.0.1", "1.1", "1.9", "1.10", "1.10.0.1", "2.A", "2.Z",
            "2.a", "2",
        ];
        let keys: Vec<Gem> = sorted.iter().map(|v| gem(v).unwrap()).collect();
        for pair in keys.windows(2) {
            assert!(pair[0] < pair[1], "{pair:?}");
        }
        for (a, b) in [
            ("1.0", "1"),
            ("1.0.0", "1"),
            ("1.a.0", "1.a"),
            ("1.0.a", "1.a"),
            ("01", "1"),
            ("1.0.a1", "1.0.a.1"),
            // Ruby's strip set: space, tab, newline, return, vertical tab, form feed.
            ("\t1.0\r\n", "1"),
            ("1.0\x0b", "1"),
            ("1.0\x0c", "1"),
        ] {
            assert_eq!(gem(a), gem(b), "{a} = {b}");
        }
        // RubyGems reads "" as "0"; Vorda leaves it unordered (unknown) instead.
        for bad in [
            "",
            "v1.0",
            "1.0-",
            "1..0",
            ".1",
            "1.0+build",
            "1.0_1",
            "1.0 beta",
            "latest",
            "1.0\u{a0}",
            "1.0\u{85}",
            "1.0\0",
            "1.0\n2",
        ] {
            assert_eq!(gem(bad), None, "{bad:?}");
            assert!(!orderable("RubyGems", bad), "{bad:?}");
        }
        assert_eq!(
            verdict("RubyGems", "99999999999999999999", entry),
            Verdict::Unknown("version \"99999999999999999999\" cannot be ordered".into())
        );
        let listed = json!({"versions":["1.0.0","1.1"]});
        assert_eq!(
            verdict("RubyGems", "1.0", listed.clone()),
            Verdict::Affected
        );
        assert_eq!(
            verdict("RubyGems", "1.1.0", listed.clone()),
            Verdict::Affected
        );
        assert_eq!(verdict("RubyGems", "1.2", listed), Verdict::NotAffected);
    }

    /// Differential check against Ruby's own `Gem::Version` on a file that
    /// `benchmark/gem-order.rb` wrote from OSV's RubyGems export:
    /// `VORDA_GEM_ORDER=FILE cargo test gem_order_matches_ruby -- --ignored`.
    #[test]
    #[ignore = "needs VORDA_GEM_ORDER, written by Ruby"]
    fn gem_order_matches_ruby() {
        let path = std::env::var("VORDA_GEM_ORDER").expect("VORDA_GEM_ORDER");
        let text = std::fs::read_to_string(path).unwrap();
        let mut last: Option<Gem> = None;
        for line in text.lines() {
            let mut fields = line.split('\t');
            match fields.next() {
                Some("R") => {
                    let v = fields.next().unwrap();
                    assert_eq!(gem(v), None, "{v:?} is not a RubyGems version");
                }
                Some("G") => {
                    let group: Vec<Gem> = fields.map(|v| gem(v).expect(v)).collect();
                    assert!(group.windows(2).all(|p| p[0] == p[1]), "{line}");
                    if let Some(prev) = &last {
                        assert!(prev < &group[0], "{prev:?} < {line}");
                    }
                    last = group.into_iter().next();
                }
                other => panic!("bad line {other:?}"),
            }
        }
        assert!(last.is_some());
    }

    #[test]
    fn packagist_ranges_use_osv_php_ordering() {
        let entry = range(
            "ECOSYSTEM",
            json!([{"introduced":"0"},{"fixed":"2.4.5"},{"introduced":"3.0.0-beta1"},{"fixed":"3.0.2"}]),
        );
        for (version, expected) in [
            ("2.4.4", Verdict::Affected),
            ("v2.4.4", Verdict::Affected),
            ("2.4.5-RC1", Verdict::Affected),
            ("2.4.5", Verdict::NotAffected),
            ("2.4.5.0", Verdict::NotAffected),
            ("2.4.5-p1", Verdict::NotAffected),
            ("3.0.0-alpha2", Verdict::NotAffected),
            ("3.0.0beta1", Verdict::Affected),
            ("3.0.1", Verdict::Affected),
            ("3.0.2", Verdict::NotAffected),
            ("dev-master", Verdict::Affected),
        ] {
            assert_eq!(
                verdict("Packagist", version, entry.clone()),
                expected,
                "{version}"
            );
        }
        // OSV.dev's own Packagist tests, then PHP's order of special texts: other text < dev
        // < alpha = a < beta = b < RC = rc < a shorter version < any number < pl = p.
        let sorted = [
            "0",
            "string",
            "0.0",
            "1.0-foo",
            "1.0-dev",
            "1.0a",
            "1.0beta",
            "1.0RC1",
            "1.0rc2",
            "1.0",
            "1.0.0",
            "1.0-pl1",
            "1.0p2",
            "1.2-2RC1",
            "1.10-2RC1",
            "4.3-2beta5",
            "4.3-2RC1",
            "4.3-2RC2",
            "4.3-2",
            "18446744073709551616",
        ];
        let keys: Vec<Key> = sorted
            .iter()
            .map(|v| parse(Scheme::Php, v).unwrap())
            .collect();
        for pair in keys.windows(2) {
            assert!(pair[0] < pair[1], "{pair:?}");
        }
        for (a, b) in [
            ("1.0.0rc2", "1.0.0.rc2"),
            ("v1.0", "1.0"),
            ("1--_+0", "1.0"),
            ("1.0-alpha", "1.0.a"),
            ("1.0-beta", "1.0b"),
            ("1.0RC", "1.0rc"),
            ("1.0.pl", "1.0p"),
            ("01.002", "1.2"),
            ("1.0-Alpha", "1.0-foo"),
            ("-1", "_1"),
            ("1.0-", "1.0+"),
        ] {
            assert_eq!(php(a), php(b), "{a} = {b}");
        }
        // A separator at either end leaves an empty part, other text; one inside does not.
        for (low, high) in [("-1", "1"), ("1.0-", "1.0"), ("1-", "1")] {
            assert!(php(low) < php(high), "{low} < {high}");
        }
        for bad in ["1.0\u{e9}", "\u{663}", "1#2"] {
            assert_eq!(php(bad), None, "{bad:?}");
            assert!(!orderable("Packagist", bad), "{bad:?}");
        }
        let listed = json!({"versions":["v1.0.0"]});
        assert_eq!(
            verdict("Packagist", "1.0.0", listed.clone()),
            Verdict::Affected
        );
        assert_eq!(verdict("Packagist", "1.0", listed), Verdict::NotAffected);
    }

    /// Differential check against OSV.dev's own Packagist ordering on a file that
    /// `benchmark/php-order.py` wrote from OSV's Packagist export:
    /// `VORDA_PHP_ORDER=FILE cargo test php_order_matches_osv -- --ignored`.
    #[test]
    #[ignore = "needs VORDA_PHP_ORDER, written by php-order.py"]
    fn php_order_matches_osv() {
        let path = std::env::var("VORDA_PHP_ORDER").expect("VORDA_PHP_ORDER");
        let text = std::fs::read_to_string(path).unwrap();
        let mut last: Option<Vec<PhpPart>> = None;
        let mut groups = 0;
        for line in text.lines() {
            let mut fields = line.split('\t');
            match fields.next() {
                Some("R") => {
                    let v = fields.next().unwrap();
                    assert_eq!(php(v), None, "{v:?} is left unordered");
                }
                Some("G") => {
                    let group: Vec<Vec<PhpPart>> = fields.map(|v| php(v).expect(v)).collect();
                    assert!(group.windows(2).all(|p| p[0] == p[1]), "{line}");
                    if let Some(prev) = &last {
                        assert!(prev < &group[0], "{prev:?} < {line}");
                    }
                    last = group.into_iter().next();
                    groups += 1;
                }
                other => panic!("bad line {other:?}"),
            }
        }
        assert!(groups > 1_000, "{groups} groups");
    }

    #[test]
    fn nuget_ranges_use_osv_nuget_ordering() {
        let entry = range(
            "ECOSYSTEM",
            json!([{"introduced":"0"},{"fixed":"4.5.1"},{"introduced":"5.0.0-preview.1"},{"fixed":"5.0.0.1"}]),
        );
        for (version, expected) in [
            ("4.5.0", Verdict::Affected),
            ("4.5.1-rc.2", Verdict::Affected),
            ("4.5.1", Verdict::NotAffected),
            ("v4.5.1", Verdict::NotAffected),
            ("4.5.1.0", Verdict::NotAffected),
            ("4.5.0.9", Verdict::Affected),
            ("5.0.0-alpha", Verdict::NotAffected),
            ("5.0.0-Preview.2", Verdict::Affected),
            ("5.0.0", Verdict::Affected),
            ("5.0.0.1-beta", Verdict::Affected),
            ("5.0.0.1", Verdict::NotAffected),
        ] {
            assert_eq!(
                verdict("NuGet", version, entry.clone()),
                expected,
                "{version}"
            );
        }
        // Checked against OSV.dev's own NuGet `Version` (python-semver 3): the revision orders
        // after the patch and before the pre-release, so `1.0.0.1-beta` is above `1.0.0`.
        let sorted = [
            "0",
            "0.9",
            "1.0.0-alpha",
            "1.0.0-Beta",
            "1.0.0-beta.2",
            "1.0.0-beta.10",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.0.1-beta",
            "1.0.0.1-beta.1",
            "1.0.0.1",
            "1.0.0.2",
            "1.0.1-rc",
            "1.0.1",
            "1.2",
            "1.10.0",
            "2.0.0.0-alpha",
        ];
        let keys: Vec<Key> = sorted.iter().map(|v| nuget(v).expect(v)).collect();
        for pair in keys.windows(2) {
            assert!(pair[0] < pair[1], "{pair:?}");
        }
        for (a, b) in [
            ("1.0.0", "v1.0"),
            ("vv1.0", "1.0"),
            ("1", "1.0.0"),
            ("01.02.03", "1.2.3"),
            ("1.0.1.0", "1.0.1"),
            ("1.0.0+build.5", "1.0.0"),
            ("1.0.0-beta+x", "1.0.0-beta"),
            ("1.0.0-BETA", "1.0.0-beta"),
            ("1.0.0-beta.01", "1.0.0-beta.1"),
            ("1.0.0.1-beta.01", "1.0.0.1-beta.1"),
            ("1.0.0-beta..1", "1.0.0-beta.-.1"),
            ("1.0.0.1-", "1.0.0.1--"),
        ] {
            assert_eq!(nuget(a), nuget(b), "{a} = {b}");
        }
        for bad in [
            "abc",
            "V1.0",
            "1.0.0beta",
            "1.0.0-be_ta",
            "1.2.3.4.5",
            "1.0.0 beta",
            "1.0.0-\u{e9}",
            "18446744073709551616.0",
            "1.0.0-beta18446744073709551616",
        ] {
            assert_eq!(nuget(bad), None, "{bad:?}");
            assert!(!orderable("NuGet", bad), "{bad:?}");
        }
    }

    /// Differential check against OSV.dev's own NuGet ordering on a file that
    /// `benchmark/nuget-order.py` wrote from OSV's NuGet export:
    /// `VORDA_NUGET_ORDER=FILE cargo test nuget_order_matches_osv -- --ignored`.
    #[test]
    #[ignore = "needs VORDA_NUGET_ORDER, written by nuget-order.py"]
    fn nuget_order_matches_osv() {
        let path = std::env::var("VORDA_NUGET_ORDER").expect("VORDA_NUGET_ORDER");
        let text = std::fs::read_to_string(path).unwrap();
        let mut last: Option<Key> = None;
        let mut groups = 0;
        for line in text.lines() {
            let mut fields = line.split('\t');
            match fields.next() {
                Some("R") => {
                    let v = fields.next().unwrap();
                    assert_eq!(nuget(v), None, "{v:?} is left unordered");
                }
                Some("G") => {
                    let group: Vec<Key> = fields.map(|v| nuget(v).expect(v)).collect();
                    assert!(group.windows(2).all(|p| p[0] == p[1]), "{line}");
                    if let Some(prev) = &last {
                        assert!(prev < &group[0], "{prev:?} < {line}");
                    }
                    last = group.into_iter().next();
                    groups += 1;
                }
                other => panic!("bad line {other:?}"),
            }
        }
        assert!(groups > 1_000, "{groups} groups");
        // The whole export plus 20,000 random texts: a stale or partial file is refused.
        assert!(
            text.lines().count() >= 20_000,
            "{} lines",
            text.lines().count()
        );
    }

    #[test]
    fn maven_ranges_use_osv_maven_ordering() {
        let entry = range(
            "ECOSYSTEM",
            json!([{"introduced":"0"},{"fixed":"2.15.0"},{"introduced":"3.0.0-M1"},{"fixed":"3.0.0.SP2"}]),
        );
        for (version, expected) in [
            ("2.14.1", Verdict::Affected),
            ("2.15.0", Verdict::NotAffected),
            ("2.15.0.Final", Verdict::NotAffected),
            ("2.15.0-GA", Verdict::NotAffected),
            ("2.15.0-RELEASE", Verdict::NotAffected),
            ("2.15", Verdict::NotAffected),
            ("2.15.0-rc1", Verdict::Affected),
            ("2.15.0-CR1", Verdict::Affected),
            ("2.15.0-SNAPSHOT", Verdict::Affected),
            ("2.15.0-sp1", Verdict::NotAffected),
            ("2.15.0-redhat-00001", Verdict::NotAffected),
            ("3.0.0-alpha1", Verdict::NotAffected),
            ("3.0.0-a1", Verdict::NotAffected),
            ("3.0.0-m1", Verdict::Affected),
            ("3.0.0-milestone2", Verdict::Affected),
            ("3.0.0-RC1", Verdict::Affected),
            // OSV.dev pads "3.0.0" with a "0" that sorts above "sp".
            ("3.0.0", Verdict::NotAffected),
            ("3.0.0.SP1", Verdict::Affected),
            ("3.0.0.SP2", Verdict::NotAffected),
            ("3.0.1", Verdict::NotAffected),
        ] {
            assert_eq!(
                verdict("Maven", version, entry.clone()),
                expected,
                "{version}"
            );
        }
        // Tokens split where digits meet letters; leading zeros and case do not matter.
        let at = |v: &str| range("ECOSYSTEM", json!([{"introduced":v},{"fixed":"9"}]));
        assert_eq!(
            verdict("Maven", "1.0RC01", at("1.0-rc-1")),
            Verdict::Affected
        );
        assert_eq!(
            verdict("Maven", "1.0-rc", at("1.0-rc-1")),
            Verdict::NotAffected
        );
        assert_eq!(
            verdict("Maven", "1.0.b2", at("1.0.beta2")),
            Verdict::Affected
        );
        // A lone letter before no number is kept as it is: "1-a" is not "1-alpha".
        let below = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"1-alpha"}]));
        assert_eq!(verdict("Maven", "1-a", below), Verdict::NotAffected);
        // OSV.dev's "0" sorts below every version, even one its comparison puts lower.
        let zero = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"0-alpha"}]));
        assert_eq!(
            verdict("Maven", "0-alpha", zero.clone()),
            Verdict::NotAffected
        );
        assert_eq!(verdict("Maven", "0-1", zero), Verdict::NotAffected);
    }

    #[test]
    fn maven_versions_osv_orders_inconsistently_are_unknown() {
        // 1.0.0.RC1 < 1 < 1-1 < 1.0.0.RC1 in OSV.dev's comparison: no sort of these events
        // has one answer.
        let entry = range(
            "ECOSYSTEM",
            json!([{"introduced":"1.0.0.RC1"},{"fixed":"1-1"}]),
        );
        assert!(matches!(
            verdict("Maven", "1", entry.clone()),
            Verdict::Unknown(_)
        ));
        // Without the cycle the same events order fine.
        assert_eq!(verdict("Maven", "1.0.0.RC2", entry), Verdict::Affected);
        assert_eq!(upgrades("Maven", "1", &[vec!["1-1", "1.0.0.RC1"]]), None);
        assert_eq!(
            upgrades("Maven", "1", &[vec!["1-1", "2.0"]]),
            Some(vec!["1-1"])
        );
        for bad in ["", "1.0\u{663}", "1 0", "1.18446744073709551616"] {
            assert!(!orderable("Maven", bad), "{bad:?}");
        }
    }

    /// Every pair of a fixed list of tricky versions, compared by OSV.dev's own code
    /// (`benchmark/maven-pairs.py`, which wrote `maven-pairs.txt`).
    #[test]
    fn maven_pairs_match_osv() {
        let key = |v: &str| maven(v).unwrap_or_else(|| panic!("{v:?} unordered"));
        let table = include_str!("maven-pairs.txt");
        for line in table.lines() {
            let [a, b, c] = line.split(' ').collect::<Vec<_>>()[..] else {
                panic!("bad line {line:?}");
            };
            let want = match c {
                "-1" => std::cmp::Ordering::Less,
                "0" => std::cmp::Ordering::Equal,
                _ => std::cmp::Ordering::Greater,
            };
            assert_eq!(key(a).cmp(&key(b)), want, "{line}");
            assert_eq!(key(b).cmp(&key(a)), want.reverse(), "{line}");
        }
        assert_eq!(table.lines().count(), 1_128);
    }

    /// Differential check against OSV.dev's own Maven comparison on a file that
    /// `benchmark/maven-order.py` wrote from OSV's Maven export:
    /// `VORDA_MAVEN_ORDER=FILE cargo test maven_order_matches_osv -- --ignored`.
    #[test]
    #[ignore = "needs VORDA_MAVEN_ORDER, written by maven-order.py"]
    fn maven_order_matches_osv() {
        let path = std::env::var("VORDA_MAVEN_ORDER").expect("VORDA_MAVEN_ORDER");
        let text = std::fs::read_to_string(path).unwrap();
        let key = |v: &str| maven(v).unwrap_or_else(|| panic!("{v:?} unordered"));
        let (mut pairs, mut sets, mut cycles) = (0, 0, 0);
        for line in text.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields[..] {
                ["R", v] => assert_eq!(maven(v), None, "{v:?} is left unordered"),
                ["P", a, b, c] => {
                    let want = match c {
                        "-1" => std::cmp::Ordering::Less,
                        "0" => std::cmp::Ordering::Equal,
                        _ => std::cmp::Ordering::Greater,
                    };
                    assert_eq!(key(a).cmp(&key(b)), want, "{line}");
                    assert_eq!(key(a) == key(b), c == "0", "{line}");
                    pairs += 1;
                }
                ["S", flag, ref group @ ..] => {
                    let keys: Vec<Maven> = group.iter().map(|v| key(v)).collect();
                    let refs: Vec<&Maven> = keys.iter().collect();
                    assert_eq!(maven_consistent(&refs), flag == "1", "{line}");
                    sets += 1;
                    cycles += usize::from(flag == "0");
                }
                _ => panic!("bad line {line:?}"),
            }
        }
        // The export's pairs plus 300,000 random ones: a stale or partial file is refused.
        assert!(pairs > 300_000, "{pairs} pairs");
        assert!(sets > 5_000, "{sets} entries");
        eprintln!("{pairs} pairs, {sets} entries, {cycles} not consistent");
    }

    #[test]
    fn pypi_ranges_use_pep_440_ordering_and_normal_forms() {
        let entry = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"2.0"}]));
        for (version, expected) in [
            ("1.9", Verdict::Affected),
            ("2.0rc1", Verdict::Affected),
            ("2.0.dev3", Verdict::Affected),
            ("2.0a1.post2", Verdict::Affected),
            ("2.0.0", Verdict::NotAffected),
            ("2.0.post1", Verdict::NotAffected),
            ("2.0+local.1", Verdict::NotAffected),
            ("1!0.1", Verdict::NotAffected),
            ("10.0", Verdict::NotAffected),
        ] {
            assert_eq!(
                verdict("PyPI", version, entry.clone()),
                expected,
                "{version}"
            );
        }
        let listed = json!({"versions":["1.0.0","1.1"]});
        assert_eq!(verdict("PyPI", "1.0", listed.clone()), Verdict::Affected);
        assert_eq!(verdict("PyPI", "1.1.0", listed.clone()), Verdict::Affected);
        assert_eq!(verdict("PyPI", "1.2", listed), Verdict::NotAffected);
    }

    #[test]
    fn upgrades_stay_on_the_installed_release_line_lowest_first() {
        let up = |eco, installed, fixes: &[&[&'static str]]| {
            upgrades(
                eco,
                installed,
                &fixes.iter().map(|f| f.to_vec()).collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            up("npm", "2.3.0", &[&["1.20.9", "2.4.0"]]),
            Some(vec!["2.4.0"])
        );
        assert_eq!(
            up("npm", "1.19.17", &[&["2.1.3", "1.19.18"], &["2.1.6"]]),
            Some(vec!["1.19.18", "2.1.6"])
        );
        assert_eq!(
            up("npm", "5.3.1", &[&["6.2.1", "6.2.4", "6.2.3"]]),
            Some(vec!["6.2.1", "6.2.3", "6.2.4"])
        );
        assert_eq!(
            up("npm", "0.4.1", &[&["0.5.0", "0.4.3"]]),
            Some(vec!["0.4.3"])
        );
        assert_eq!(
            up("PyPI", "2.31", &[&["2.32.0", "3.0"]]),
            Some(vec!["2.32.0"])
        );
        assert_eq!(
            up("RubyGems", "6.1.7", &[&["7.0.4.1", "6.1.7.1"]]),
            Some(vec!["6.1.7.1"])
        );
        assert_eq!(
            up("Packagist", "v5.4.19", &[&["6.0.20", "5.4.20"]]),
            Some(vec!["5.4.20"])
        );
        assert_eq!(
            up("Packagist", "0.9", &[&["1.0", "0.10"]]),
            Some(vec!["0.10"])
        );
        assert_eq!(
            up("NuGet", "4.5.0.1", &[&["5.0.0", "4.5.0.2"]]),
            Some(vec!["4.5.0.2"])
        );
        assert_eq!(
            up("NuGet", "0.9.1", &[&["0.10.0", "0.9.2-rc.1", "1.0.0"]]),
            Some(vec!["0.9.2-rc.1"])
        );
        // A fix equal to the installed version is no upgrade; a major too long for u64 is its
        // own release line, not major 0.
        assert_eq!(
            up(
                "Packagist",
                "0.9",
                &[&["v0.9", "0.10", "18446744073709551616.0"]]
            ),
            Some(vec!["0.10"])
        );
        assert_eq!(
            up("Packagist", "dev-main", &[&["2.0.0", "1.0.0"]]),
            Some(vec!["1.0.0", "2.0.0"])
        );
        assert_eq!(up("npm", "1.0.0", &[&["next"]]), None);
        assert_eq!(up("Maven", "1.0", &[&["2.0"]]), Some(vec!["2.0"]));
        assert_eq!(up("Hex", "1.0.0", &[&["2.0.0"]]), None);
    }

    #[test]
    fn anything_that_cannot_be_ordered_is_unknown_not_clean() {
        let entry = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"2.0"}]));
        for (ecosystem, version, entry) in [
            ("npm", "latest", entry.clone()),
            ("PyPI", "2004d", entry.clone()),
            (
                "npm",
                "1.0.0",
                range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"next"}])),
            ),
            (
                "npm",
                "1.0.0",
                range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":"1.0.0.1"}])),
            ),
            (
                "npm",
                "1.0.0",
                range("ECOSYSTEM", json!([{"introduced":"0"},{"unfixed":"2.0.0"}])),
            ),
            ("npm", "1.0.0", range("ECOSYSTEM", json!([]))),
            ("npm", "1.0.0", range("CUSTOM", json!([{"introduced":"0"}]))),
        ] {
            assert!(
                matches!(
                    verdict(ecosystem, version, entry.clone()),
                    Verdict::Unknown(_)
                ),
                "{ecosystem} {version} {entry}"
            );
        }
        // A git range next to an evaluable range is ignored.
        let both = json!({"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc"}]},{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]});
        assert_eq!(verdict("npm", "1.0.0", both.clone()), Verdict::Affected);
        assert_eq!(verdict("npm", "1.0.1", both), Verdict::NotAffected);
        // Nothing a version query can match: not a finding, but said in a warning.
        for entry in [
            range("GIT", json!([{"introduced":"0"},{"fixed":"abc"}])),
            json!({}),
        ] {
            assert!(
                matches!(
                    verdict("npm", "1.0.0", entry.clone()),
                    Verdict::Unmatched(_)
                ),
                "{entry}"
            );
        }
        // An event known only by its release decides other releases; its own stays unknown.
        let listed = json!({"versions":["2.9.0rc1"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"last_affected":"2.9.0-NA"}]}]});
        for (version, expected) in [
            ("2.9.0rc1", Some(Verdict::Affected)),
            ("1.10.0", Some(Verdict::Affected)),
            ("2.9.1", Some(Verdict::NotAffected)),
            ("2.9", None),
            ("2.9.0.post1", None),
            ("1!1.0", None),
        ] {
            let got = verdict("PyPI", version, listed.clone());
            match expected {
                Some(expected) => assert_eq!(got, expected, "{version}"),
                None => assert!(matches!(got, Verdict::Unknown(_)), "{version}: {got:?}"),
            }
        }
        let unknown = |ecosystem: &str, version: &str, entry: Value| {
            let got = verdict(ecosystem, version, entry);
            assert!(matches!(got, Verdict::Unknown(_)), "{version}: {got:?}");
        };
        // Two such events of different kinds, listed out of release order.
        unknown(
            "PyPI",
            "3.0",
            range(
                "ECOSYSTEM",
                json!([{"introduced":"5.0.0-NA"},{"fixed":"2.0.0-NA"}]),
            ),
        );
        // Kinds that could come in either order within that release.
        unknown(
            "PyPI",
            "3.0.0",
            range(
                "ECOSYSTEM",
                json!([{"introduced":"0"},{"fixed":"2.0.0-x"},{"introduced":"2.0.0rc1"}]),
            ),
        );
        // A listed version the reading clears: the event means something else.
        unknown(
            "PyPI",
            "3.0.0",
            json!({"versions":["2.0.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"last_affected":"1.0.0-NA"}]}]}),
        );
        // Cleared by release but affected as the OSV service reads it, below every version.
        unknown(
            "PyPI",
            "2.0",
            range(
                "ECOSYSTEM",
                json!([{"introduced":"1.0"},{"fixed":"1.5.0-NA"}]),
            ),
        );
        let redis = range(
            "ECOSYSTEM",
            json!([{"introduced":"9.6.0b1"},{"fixed":"9.6.3"}]),
        );
        for version in ["v9.6.0", "v9.5.0"] {
            unknown("Go", version, redis.clone());
        }
        assert_eq!(verdict("Go", "v9.6.2", redis.clone()), Verdict::Affected);
        assert_eq!(verdict("Go", "v9.16.0", redis), Verdict::NotAffected);
        let limited = range("ECOSYSTEM", json!([{"introduced":"0"},{"limit":"2.0.0-x"}]));
        assert_eq!(verdict("PyPI", "1.0", limited.clone()), Verdict::Affected);
        assert_eq!(verdict("PyPI", "3.0", limited), Verdict::NotAffected);
        // Not a release followed by a suffix, or beside an epoch: no place at all.
        for value in ["2.6.x", "2.6-NA", "next", "1!2.0.0-x"] {
            let entry = range("ECOSYSTEM", json!([{"introduced":"0"},{"fixed":value}]));
            unknown("PyPI", "9.0.0", entry);
        }
        unknown(
            "PyPI",
            "9.0.0",
            range(
                "ECOSYSTEM",
                json!([{"introduced":"1!1.0"},{"last_affected":"2.0.0-x"}]),
            ),
        );
    }

    #[test]
    fn odd_event_sequences_are_affected_or_unknown_never_clean() {
        let check = |events: Value, rows: &[(&str, Option<bool>)]| {
            for (version, expected) in rows {
                let got = verdict("PyPI", version, range("ECOSYSTEM", events.clone()));
                let ok = match expected {
                    Some(true) => got == Verdict::Affected,
                    Some(false) => got == Verdict::NotAffected,
                    None => matches!(got, Verdict::Unknown(_)),
                };
                assert!(ok, "{events} at {version}: {got:?}");
            }
        };
        // Several last_affected after one introduced: OSV matches up to the highest.
        check(
            json!([{"introduced":"0"},{"last_affected":"1.0.0"},{"last_affected":"2.0.0"}]),
            &[
                ("0.5", Some(true)),
                ("1.5.0", Some(true)),
                ("2.0.0", Some(true)),
                ("2.0.1", Some(false)),
            ],
        );
        // A run of closing events with a fixed in it closes at the first one passed.
        for events in [
            json!([{"introduced":"0"},{"fixed":"1.0.0"},{"last_affected":"2.0.0"}]),
            json!([{"introduced":"0"},{"fixed":"1.0.0"},{"fixed":"2.0.0"}]),
            json!([{"introduced":"0"},{"last_affected":"1.0.0"},{"fixed":"2.0.0"}]),
        ] {
            check(
                events,
                &[
                    ("0.5", Some(true)),
                    ("1.5.0", Some(false)),
                    ("2.0.1", Some(false)),
                ],
            );
        }
        // PYSEC-2022-43170 (tryton): the fixed events of each branch come at the end.
        check(
            json!([{"introduced":"5.0.0"},{"fixed":"5.0.12"},{"introduced":"6.0.0"},{"fixed":"6.0.5"},
                   {"introduced":"6.2.0"},{"fixed":"6.2.2"},{"fixed":"6.2.6"},{"fixed":"6.0.16"},{"fixed":"5.0.46"}]),
            &[
                ("5.0.11", Some(true)),
                ("5.0.20", Some(false)),
                ("6.0.10", Some(false)),
                ("6.2.1", Some(true)),
                ("6.2.4", Some(false)),
            ],
        );
        // Several introduced before one fixed, and events in any order.
        for events in [
            json!([{"introduced":"0"},{"introduced":"1.0.0"},{"fixed":"2.0.0"}]),
            json!([{"fixed":"2.0.0"},{"introduced":"1.0.0"},{"introduced":"0"}]),
        ] {
            check(
                events,
                &[
                    ("0.5", Some(true)),
                    ("1.5.0", Some(true)),
                    ("2.0.0", Some(false)),
                ],
            );
        }
        check(
            json!([{"fixed":"2.0.0"},{"introduced":"1.0.0"}]),
            &[
                ("0.5", Some(false)),
                ("1.5.0", Some(true)),
                ("2.0.0", Some(false)),
            ],
        );
        // Events at one version keep their input order, as the OSV spec sorts.
        check(
            json!([{"last_affected":"1.0.0"},{"introduced":"1.0.0"}]),
            &[
                ("0.5", Some(false)),
                ("1.0.0", Some(true)),
                ("1.5.0", Some(true)),
            ],
        );
        check(
            json!([{"introduced":"1.0.0"},{"fixed":"1.0.0"}]),
            &[
                ("0.5", Some(false)),
                ("1.0.0", Some(false)),
                ("1.5.0", Some(false)),
            ],
        );
        // RUSTSEC-2024-0399 (rustls): `introduced X, fixed X` marks an unaffected branch.
        check(
            json!([{"introduced":"0.23.0"},{"fixed":"0.23.0"},{"introduced":"0.23.13"},{"fixed":"0.23.18"}]),
            &[
                ("0.22.4", Some(false)),
                ("0.23.0", Some(false)),
                ("0.23.5", Some(false)),
                ("0.23.13", Some(true)),
                ("0.23.17", Some(true)),
                ("0.23.18", Some(false)),
                ("0.23.20", Some(false)),
            ],
        );
        // PYSEC-2024-258 (scrapy): `fixed X, introduced X` is affected again from X.
        check(
            json!([{"introduced":"0"},{"fixed":"2.0.0"},{"introduced":"2.0.0"},{"fixed":"2.11.2"}]),
            &[
                ("1.8.0", Some(true)),
                ("2.0.0", Some(true)),
                ("2.5.0", Some(true)),
                ("2.11.2", Some(false)),
                ("2.13.3", Some(false)),
            ],
        );
    }
}
