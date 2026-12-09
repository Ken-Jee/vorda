//! `typosquat-uses` for `vorda workflows`: a remote action or reusable workflow whose
//! `owner/repo` is one typo away from a popular repository owned by someone else, such as
//! `acti0ns/checkout` for `actions/checkout`. Anyone can register such a look-alike name.
//!
//! The popular repositories are zizmor 1.33.1's lists (`popular-actions.txt` and
//! `popular-pre-commit-repos.txt`, MIT licensed; see `THIRD_PARTY_NOTICES.md`), and the checks are
//! the ones zizmor runs through the typomania crate 0.2.0: a repeated character, two swapped
//! neighbouring characters, an omitted character, words in another
//! order and a keyboard or look-alike typo. A name in the list is never reported, nor a
//! repository whose owner owns the popular one (`actions/chckout`).

use super::{cut, Mark, Place, Report};
use serde_json::json;
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Each popular repository by its lower-case `owner/repo`: its name as listed and its owner in
/// lower case.
static POPULAR: LazyLock<HashMap<String, (&'static str, String)>> = LazyLock::new(|| {
    include_str!("typosquat/popular-actions.txt")
        .lines()
        .chain(include_str!("typosquat/popular-pre-commit-repos.txt").lines())
        .map(str::trim)
        .filter(|slug| !slug.is_empty())
        .map(|slug| {
            let lower = slug.to_ascii_lowercase();
            let owner = lower.split('/').next().unwrap_or("").to_string();
            (lower, (slug, owner))
        })
        .collect()
});

/// The byte length of the longest listed name.
static LONGEST: LazyLock<usize> =
    LazyLock::new(|| POPULAR.keys().map(String::len).max().unwrap_or(0));

/// Characters an omitted-character check puts back.
const ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz0123456789-_./";

/// Word delimiters for the swapped-words check.
const DELIMITERS: [char; 3] = ['-', '_', '/'];

/// Keyboard neighbours and look-alikes typed in place of each character (zizmor's table).
const TYPOS: &[(char, &[&str])] = &[
    ('1', &["2", "q", "i", "l"]),
    ('2', &["1", "q", "w", "3"]),
    ('3', &["2", "w", "e", "4"]),
    ('4', &["3", "e", "r", "5"]),
    ('5', &["4", "r", "t", "6", "s"]),
    ('6', &["5", "t", "y", "7"]),
    ('7', &["6", "y", "u", "8"]),
    ('8', &["7", "u", "i", "9"]),
    ('9', &["8", "i", "o", "0"]),
    ('0', &["9", "o", "p", "-"]),
    ('-', &["_", "0", "p", ".", ""]),
    ('_', &["-", "0", "p", ".", ""]),
    ('q', &["1", "2", "w", "a"]),
    ('w', &["2", "3", "e", "s", "a", "q", "vv"]),
    ('e', &["3", "4", "r", "d", "s", "w"]),
    ('r', &["4", "5", "t", "f", "d", "e"]),
    ('t', &["5", "6", "y", "g", "f", "r"]),
    ('y', &["6", "7", "u", "h", "t", "i"]),
    ('u', &["7", "8", "i", "j", "y", "v"]),
    ('i', &["1", "8", "9", "o", "l", "k", "j", "u", "y"]),
    ('o', &["9", "0", "p", "l", "i"]),
    ('p', &["0", "-", "o"]),
    ('a', &["q", "w", "s", "z"]),
    ('s', &["w", "d", "x", "z", "a", "5"]),
    ('d', &["e", "r", "f", "c", "x", "s"]),
    ('f', &["r", "g", "v", "c", "d"]),
    ('g', &["t", "h", "b", "v", "f"]),
    ('h', &["y", "j", "n", "b", "g"]),
    ('j', &["u", "i", "k", "m", "n", "h"]),
    ('k', &["i", "o", "l", "m", "j"]),
    ('l', &["i", "o", "p", "k", "1"]),
    ('z', &["a", "s", "x"]),
    ('x', &["z", "s", "d", "c"]),
    ('c', &["x", "d", "f", "v"]),
    ('v', &["c", "f", "g", "b", "u"]),
    ('b', &["v", "g", "h", "n"]),
    ('n', &["b", "h", "j", "m"]),
    ('m', &["n", "j", "k", "rn"]),
    ('.', &["-", "_", ""]),
    ('/', &["-", "_"]),
];

/// The popular repository a lower-case `owner/repo` name resembles and how, in typomania's order
/// of checks (the first match wins, as in zizmor). Adds the bytes of every variant it builds to
/// `work`, which the caller charges to the file's work budget.
fn resembles(name: &str, work: &Cell<u64>) -> Option<(&'static str, &'static str)> {
    if POPULAR.contains_key(name) {
        return None;
    }
    // Each check makes a variant at most one byte shorter than the name (typo replacements are
    // ASCII), so a name longer than that cannot match, and a very long `uses:` would otherwise
    // build millions of long variants.
    if name.len() > *LONGEST + 1 {
        return None;
    }
    let owner = name.split('/').next().unwrap_or("");
    let hit = |variant: &str| -> Option<&'static str> {
        work.set(work.get() + variant.len() as u64 + 1);
        let (shown, popular_owner) = POPULAR.get(variant)?;
        (variant != name && popular_owner != owner).then_some(*shown)
    };
    let chars: Vec<(usize, char)> = name.char_indices().collect();
    let splice =
        |at: usize, len: usize, with: &str| format!("{}{with}{}", &name[..at], &name[at + len..]);
    // A repeated character.
    for pair in chars.windows(2) {
        let ((i, a), (_, b)) = (pair[0], pair[1]);
        if a == b && a.is_ascii() {
            if let Some(found) = hit(&splice(i, 1, "")) {
                return Some((found, "repeats a character of"));
            }
        }
    }
    // Two neighbouring characters swapped.
    for pair in chars.windows(2) {
        let ((i, a), (_, b)) = (pair[0], pair[1]);
        if a != b {
            if let Some(found) = hit(&splice(i, a.len_utf8() + b.len_utf8(), &format!("{b}{a}"))) {
                return Some((found, "swaps two characters of"));
            }
        }
    }
    // typomania's trailing-version-number check is left out: it trims only the repository part,
    // so its result always has the same owner and `hit` could never report it.
    // An omitted character.
    for at in chars.iter().map(|&(i, _)| i).chain([name.len()]) {
        for c in ALPHABET.chars() {
            if let Some(found) = hit(&splice(at, 0, c.encode_utf8(&mut [0; 4]))) {
                return Some((found, "omits a character of"));
            }
        }
    }
    // Words in another order. typomania permutes at most five words; a longer name can only
    // give names of five words joined by one delimiter, and no popular name is one of those.
    let words: Vec<&str> = name.split(DELIMITERS).collect();
    if (2..=5).contains(&words.len()) {
        for order in permutations(words.len()) {
            for delimiter in DELIMITERS {
                let joined = order
                    .iter()
                    .map(|&i| words[i])
                    .collect::<Vec<_>>()
                    .join(&delimiter.to_string());
                if let Some(found) = hit(&joined) {
                    return Some((found, "swaps the words of"));
                }
            }
        }
    }
    // A keyboard neighbour or look-alike.
    for &(i, c) in &chars {
        let Some((_, typos)) = TYPOS.iter().find(|(t, _)| *t == c) else {
            continue;
        };
        for typo in typos.iter() {
            if let Some(found) = hit(&splice(i, c.len_utf8(), typo)) {
                return Some((found, "has a common typo of"));
            }
        }
    }
    None
}

/// Every order of `0..n`, in lexicographic order.
fn permutations(n: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    let mut order: Vec<usize> = (0..n).collect();
    loop {
        out.push(order.clone());
        // The next order: the rightmost rise, its smallest larger successor, then reverse.
        let Some(i) = (1..n).rev().find(|&i| order[i - 1] < order[i]) else {
            return out;
        };
        let j = (i..n).rev().find(|&j| order[j] > order[i - 1]).unwrap_or(i);
        order.swap(i - 1, j);
        order[i..].reverse();
    }
}

impl Report {
    /// `typosquat-uses` for a remote `uses:` value (`target` is the part before any `@`).
    pub(super) fn typosquat(&mut self, place: &Place, mark: Mark, uses: &str, target: &str) {
        let mut parts = target.split('/');
        let (Some(owner), Some(repo)) = (parts.next(), parts.next()) else {
            return;
        };
        if owner.is_empty() || repo.is_empty() {
            return;
        }
        let name = format!("{owner}/{repo}").to_ascii_lowercase();
        // A name is checked once per file and the variants built are charged to its work budget.
        // Reading the `uses:` value already charges each visit, including each one through a YAML
        // alias, so aliases that reuse one step many times cost a map lookup each and end in the
        // file's work limit (not checked), as for every other rule.
        let tree = place.tree;
        let answer = match self.typosquats.get(&name) {
            Some(&answer) => answer,
            None => {
                let work = Cell::new(0);
                let answer = resembles(&name, &work);
                tree.spend(work.get());
                self.typosquats.insert(name, answer);
                answer
            }
        };
        let Some((popular, how)) = answer else {
            return;
        };
        let shown = cut(&format!("{owner}/{repo}"));
        self.finding(
            place,
            mark,
            json!({
                "rule": "typosquat-uses",
                "severity": "high",
                "uses": cut(uses),
                "resembles": popular,
                "message": format!("{shown} {how} the popular {popular}, but another account owns it; check that this is the repository you meant, because anyone can register a look-alike name"),
            }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resembles(name: &str) -> Option<(&'static str, &'static str)> {
        super::resembles(name, &Cell::new(0))
    }

    #[test]
    fn typomania_checks_find_look_alikes_of_popular_repositories() {
        let found = |name: &str| resembles(name).map(|(p, how)| (p.to_string(), how));
        let hit = |popular: &str, how: &'static str| Some((popular.to_string(), how));
        // zizmor's own cases.
        assert_eq!(
            found("action/checkout"),
            hit("actions/checkout", "omits a character of")
        );
        assert_eq!(
            found("cations/checkout"),
            hit("actions/checkout", "swaps two characters of")
        );
        assert_eq!(
            found("acti0ns/checkout"),
            hit("actions/checkout", "has a common typo of")
        );
        assert_eq!(
            found("actiions/checkout"),
            hit("actions/checkout", "repeats a character of")
        );
        assert_eq!(
            found("dokcer/login-action"),
            hit("docker/login-action", "swaps two characters of")
        );
        assert_eq!(
            found("pre-comit/pre-commit-hooks"),
            hit("pre-commit/pre-commit-hooks", "omits a character of")
        );
        assert_eq!(
            found("astarl-sh/ruff-pre-commit"),
            hit("astral-sh/ruff-pre-commit", "swaps two characters of")
        );
        assert_eq!(
            found("a5ottile/pyupgrade"),
            hit("asottile/pyupgrade", "has a common typo of")
        );
        assert_eq!(
            found("psff/black"),
            hit("psf/black", "repeats a character of")
        );
        assert_eq!(found("actions/chckout"), None, "same owner");
        assert_eq!(found("example/totally-different-thing"), None);
        // The other checks: swapped words, a look-alike of two letters, an owner swap.
        assert_eq!(found("psf/black2"), None, "same owner");
        // An added character is not one of typomania's checks.
        assert_eq!(found("psf2/black"), None);
        assert_eq!(found("pdf/black"), hit("psf/black", "has a common typo of"));
        assert_eq!(
            found("pfs/black"),
            hit("psf/black", "swaps two characters of")
        );
        assert_eq!(found("black/psf"), hit("psf/black", "swaps the words of"));
        assert_eq!(
            found("checkout-actions"),
            hit("actions/checkout", "swaps the words of")
        );
        assert_eq!(
            found("azvre/login"),
            hit("azure/login", "has a common typo of")
        );
        assert_eq!(
            found("nikefarah/yq"),
            hit("mikefarah/yq", "has a common typo of")
        );
        assert_eq!(found("pypa/gh-action-pypi-publish1"), None, "same owner");
        assert_eq!(
            found("pyps/gh-action-pypi-publish"),
            hit("pypa/gh-action-pypi-publish", "has a common typo of")
        );
        // Listed names (in any case, as callers lower-case them) and unrelated names are clear.
        assert_eq!(found("actions/checkout"), None);
        assert_eq!(found("swatinem/rust-cache"), None);
        assert_eq!(found("my-org/checkout"), None);
        assert_eq!(found("a-b-c-d-e-f-g-h-i-j-k-l"), None);
    }

    #[test]
    fn names_too_long_to_match_are_rejected_before_any_variant_is_built() {
        // The longest listed name with its first character repeated is one byte longer, and is
        // still found; one more byte cannot match.
        let longest = POPULAR.keys().max_by_key(|k| k.len()).unwrap();
        let first = &longest[..1];
        let shown = POPULAR[longest.as_str()].0;
        assert_eq!(
            resembles(&format!("{first}{longest}")),
            Some((shown, "repeats a character of"))
        );
        assert_eq!(resembles(&format!("{first}{first}{longest}")), None);
        // A 100,000-character owner would otherwise build millions of 100 KB variants.
        let start = std::time::Instant::now();
        assert_eq!(
            resembles(&format!("{}/checkout", "a".repeat(100_000))),
            None
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn repeated_non_ascii_characters_are_not_split() {
        // Removing one byte of a repeated two-byte character would cut it in half.
        assert_eq!(resembles("éé/checkout"), None);
        assert_eq!(resembles("actiöön/checkout"), None);
    }

    #[test]
    fn permutations_are_every_order_once() {
        assert_eq!(permutations(1), vec![vec![0]]);
        let three = permutations(3);
        assert_eq!(three.len(), 6);
        assert_eq!(three[0], vec![0, 1, 2]);
        assert_eq!(three[5], vec![2, 1, 0]);
        let mut five = permutations(5);
        assert_eq!(five.len(), 120);
        five.sort();
        five.dedup();
        assert_eq!(five.len(), 120);
    }
}
