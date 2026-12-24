//! `github-app` for `vorda workflows`: `actions/create-github-app-token` steps that mint a broader
//! GitHub App token than the job needs, with inputs read the way the release the `uses:` ref names
//! reads them (`main.js`, `lib/main.js` and `lib/get-permissions-from-inputs.js` of each tag).
//! Input names match in any case and values are trimmed.
//!
//! - `owner` with no repository listed gives the token every repository of that owner's
//!   installation, unless every permission asked for is an organization-only one. `owner` and
//!   `repositories` are read from v1.3.0, and `repositories` is split on commas and newlines with
//!   empty items dropped from v1.11.0 (before, any text was one list, and a wrong one fails).
//! - No permission input that reaches the action gives the token every permission the
//!   installation has. `permission-<name>` inputs are read from v2.0.4, with an empty value
//!   ignored; v1.12.0 to v2.0.3 read only `permission_<name>`, and v2.0.4 and v2.0.5 send a
//!   hyphenated name such as `pull-requests` unchanged, which may not restrict anything.
//! - `skip-token-revoke` keeps the token valid after the job: read as `true`, `True` or `TRUE`
//!   from v2.0.3 (other text, an explicit empty value included, fails the step before a token
//!   is asked for), and before that any value that is not empty turns revocation off
//!   (`skip_token_revoke` from v1.4.0 to v1.12.0).
//! - `enterprise` (from v3.2.0) asks for an enterprise installation token, which GitHub always
//!   gives every enterprise permission the app was granted and cannot scope down, so no
//!   permission input is asked for; beside a non-empty `owner` or `repositories` the action
//!   refuses the step.
//!
//! A value that is only `${{ }}` expressions may be empty when the step runs. Such an `owner`,
//! `enterprise` (beside `owner`) or `skip-token-revoke` makes its finding one that may apply, at
//! a lower severity. Such a `repositories` or permission value is taken as a restriction, and when
//! the token would be broader without it the step is listed as unchecked instead of clean. A ref
//! that does not name one known release (a branch, or a commit that is not a release commit,
//! whatever its `# vX.Y.Z` comment says) is checked against every release it may be: what holds
//! for all of them is reported, and any difference is listed as unchecked. A `with:` built from one
//! expression is left to `obfuscation`; inputs whose names differ only in case are listed as
//! unchecked.

use super::expr::fences;
use super::triggers::line_mark;
use super::{cut, is_full_sha, Place, Report, FINDING_WORK};
use serde_json::json;

const RULE: &str = "github-app";
const ACTION: &str = "actions/create-github-app-token";

/// A release `major.minor.patch`.
type Version = (u64, u64, u64);

/// Every release tag of the action with its commit, from `git ls-remote --tags` on 2026-12-06.
/// A pre-release reads its inputs as the release it leads to.
const RELEASES: [(&str, &str); 74] = [
    ("v1.0.0", "f45685208fd9b88321d74015b5996fc8c3e43d18"),
    ("v1.0.1", "c08b7942e4f16842e11846de387178fdd8a4dc1a"),
    ("v1.0.2", "847634eeb36664e2d49db18add847e3fe1a183db"),
    ("v1.0.3", "c04bb41e616d2a16422908c7ca1b81930f23079b"),
    ("v1.0.4", "12aa81137bd7fec724cf23ab0c54092261f59830"),
    ("v1.0.5", "cb1fcdda590f1dd2a7c771cfa62e50bb4ac1cfa5"),
    ("v1.1.0", "803e078eb599890256679b164357599b8681de13"),
    ("v1.1.1", "27ab48741c28e6dacb5a36198383bd4cff9595d1"),
    ("v1.1.2", "bc256c234bf48ffdee7ae27409ebc7f9aa3c8ab4"),
    ("v1.1.3", "2540ed49e5d6bea751bf3da363bb5b5a6fcf0c07"),
    ("v1.1.4", "35d8ea9fdbb6820e6377ef8ec809b2e7e38203eb"),
    ("v1.1.5", "17cde8a7d84fe69209226a73af1acac6c76392d5"),
    ("v1.2.0", "c72844caa414e2d425452f9bb8372a514153cc22"),
    ("v1.2.1", "49ce228ea7cddec9f88dd09c5b7740dbac82d7ba"),
    ("v1.2.2", "5804f049e1ab39f8b6e41c4c42f121d2e04c781b"),
    ("v1.3.0", "d400084c451fa94cb8392553d58863d2a2fba09c"),
    ("v1.4.0", "8210939678727129ae3a36a8a361102561481c3b"),
    ("v1.5.0", "9d97a4282b2c51a2f4f0465b9326399f53c890d4"),
    ("v1.5.1", "eaddb9eb7e4226c68cf4b39f167c83e5bd132b3e"),
    ("v1.6.0", "e995b4e40ace2eb5bf13137d9abe242c98f3aab6"),
    ("v1.6.1", "46e4a501e119d39574a54e53a06c9a705efc55c9"),
    ("v1.6.2", "2986852ad836768dfea7781f31828eb3e17990fa"),
    ("v1.6.3", "f04aa94d10cf56334d1c580e077ce2e3569e805d"),
    ("v1.6.4", "c4fa18d55c5d49e6a2793e351ea4938322c61072"),
    ("v1.7.0", "86576b355dd19da0519e0bdb63d8edb5bcf76a25"),
    ("v1.8.0", "f4c6bf6752984b3a29fcc135a5e70eb792c40c6b"),
    ("v1.8.1", "e8e39f73bb84fdf315a015fa3104f314c0a258b4"),
    ("v1.8.2", "bf627a5a4415baceb13b8feb7cdbe1f4b112dc8d"),
    ("v1.9.0", "f2acddfb5195534d487896a656232b016a682f3c"),
    ("v1.9.1", "78e5f2ddc08efcb88fbbee6cfa3fed770ba550c3"),
    ("v1.9.2", "6c406e8a244fdf6bbf79e6cc8a91504a48d2c2ce"),
    ("v1.9.3", "7bfa3a4717ef143a604ee0a99d859b8886a96d00"),
    ("v1.10.0", "a0de6af83968303c8c955486bf9739a57d23c7f1"),
    ("v1.10.1", "c8f55efbd427e7465d6da1106e7979bc8aaee856"),
    ("v1.10.2", "ad38cffc07bac6e3857755914c4c88bfd2db4da4"),
    ("v1.10.3", "31c86eb3b33c9b601a1f60f98dcbfd1d70f379b4"),
    ("v1.10.4", "3378cda945da322a8db4b193e19d46352ebe2de5"),
    ("v1.11.0", "5d869da34e18e7287c1daad50e0b8ea0f506ce69"),
    ("v1.11.1", "c1a285145b9d317df6ced56c09f525b5c2b6f755"),
    ("v1.11.2", "136412a57a7081aa63c935a2cc2918f76c34f514"),
    ("v1.11.3", "67e27a7eb7db372a1c61a7f9bdab8699e9ee57f7"),
    ("v1.11.4", "c14f92a8f9fd9aff60349b9d5bb2f2d9933926bd"),
    ("v1.11.5", "0d564482f06ca65fa9e77e2510873638c82206f2"),
    ("v1.11.6", "21cfef2b496dd8ef5b904c159339626a10ad380e"),
    ("v1.11.7", "af35edadc00be37caa72ed9f3e6d5f7801bfdf09"),
    ("v1.12.0", "d72941d797fd3113feb6b93fd0dec494b13a2547"),
    ("v2.0.0", "064492a9a1762067169d50c792a7dc02bc3d1254"),
    ("v2.0.1", "86e24964d68ec4c8b52e8e73e2592920edeef469"),
    ("v2.0.2", "3ff1caaa28b64c9cc276ce0a02e2ff584f3900c5"),
    ("v2.0.3", "30bf6253fa41bdc8d1501d202ad15287582246b4"),
    ("v2.0.4", "4821f52fa7a8e45784f1d99cdb1c27bec9f00720"),
    ("v2.0.5", "db3cdf40984fe6fd25ae19ac2bf2f4886ae8d959"),
    ("v2.0.6", "df432ceedc7162793a195dd1713ff69aefc7379e"),
    ("v2.1.0", "0f859bf9e69e887678d5bbfbee594437cb440ffe"),
    ("v2.1.1", "a8d616148505b5069dccd32f177bb87d7f39123b"),
    ("v2.1.2", "def152b8a737443d7af6c5722c6389146fe90c90"),
    ("v2.1.3", "1526738aa46502312d4f6ba7779d432c61dc4e36"),
    ("v2.1.4", "67018539274d69449ef7c02e8e71183d1719ab42"),
    ("v2.2.0", "7e473efe3cb98aa54f8d4bac15400b15fad77d94"),
    ("v2.2.1", "29824e69f54612133e76f7eaac726eef6c875baf"),
    ("v2.2.2", "fee1f7d63c2ff003460e3d139729b119787bc349"),
    ("v3.0.0", "f8d387b68d61c58ab83c6c016672934102569859"),
    ("v3.0.0-beta.1", "fb1c7fda2b8e4c84bf45f93f9c0b45525505fa0f"),
    ("v3.0.0-beta.2", "bf559f85448f9380bcfa2899dbdc01eb5b37be3a"),
    ("v3.0.0-beta.3", "d28ad69b67987ea5250d27ac9e84f88f4d5f22fa"),
    ("v3.0.0-beta.4", "a7f885bf4560200d03183ed941cb6fb072e4b343"),
    ("v3.0.0-beta.5", "28bdc1ab050106beb81ba1030e6a5885378a7c49"),
    ("v3.0.0-beta.6", "a0d050558c7a879dddc07b2160b9a07eb0e9ebc7"),
    ("v3.1.0", "7bd03711494f032dfa3be3558f7dc8787b0be333"),
    ("v3.1.1", "1b10c78c7865c340bc4f6099eb2f838309f1e8c3"),
    ("v3.2.0", "bcd2ba49218906704ab6c1aa796996da409d3eb1"),
    ("v3.3.0", "64ab729a6294000f5aa4a4bc0b73d1f32bc45510"),
    ("v3.4.0", "f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc"),
    ("v3.4.0-beta", "305e4aec4e2000ce216527e282f0749f47637923"),
];

/// Permissions (as the action sends them) that reach organization or enterprise settings, not
/// repositories, so a token asking only for these gains nothing from every repository of the
/// installation. Every `organization_*` permission counts too.
const ORG_ONLY: [&str; 3] = [
    "members",
    "custom_properties_for_organizations",
    "enterprise_custom_properties_for_organizations",
];

const OWNER_MESSAGE: &str = "owner: is set and repositories: lists none, so this token can reach every repository of {owner}'s GitHub App installation; list only the repositories the job needs in repositories:";
const MAYBE_OWNER_MESSAGE: &str = "owner: is set and repositories: lists none, so unless an expression here turns out empty this token can reach every repository of the owner's GitHub App installation; list only the repositories the job needs in repositories:";
const OWNER_UNCHECKED: &str = "owner: is set, and what limits this token (repositories: or a permission input) is set only by ${{ }} expressions or written in a form this release of the action may not read; if that turns out empty, the token can reach every repository of the owner's GitHub App installation";
const PERMISSIONS_MESSAGE: &str = "no permission-<name> input is set, so this token gets every permission the GitHub App's installation has; add permission-<name> inputs (for example permission-contents: read) for only what the job needs";
const PERMISSIONS_IGNORED_MESSAGE: &str = "this release of actions/create-github-app-token does not read permission-<name> inputs (they are read from v2.0.4 on), so this token gets every permission the GitHub App's installation has; update the action to v2.0.6 or later and keep the permission-<name> inputs";
const PERMISSIONS_UNCHECKED: &str = "every permission input here is set only by ${{ }} expressions or written in a form this release of the action may not read; if none reaches the action, this token gets every permission the GitHub App's installation has";
const ENTERPRISE_UNCHECKED: &str = "enterprise: is set only by ${{ }} expressions and no permission-<name> input is set: if it turns out empty, this token gets every permission the GitHub App's installation has (add permission-<name> inputs); if not, it is an enterprise installation token, which GitHub always gives every enterprise permission the app was granted";
const REVOKE_MESSAGE: &str = "{name}: true keeps this GitHub App token valid after the job ends, so a copy that leaks from the job stays usable; remove {name}";
const REVOKE_ANY_MESSAGE: &str = "{input} keeps this GitHub App token valid after the job ends, because releases of the action before v2.0.3 read any {name} value that is not empty as true, so a copy that leaks from the job stays usable; remove {name}";
const MAYBE_REVOKE_MESSAGE: &str = "{name} is set by an expression, which may turn token revocation off and keep this GitHub App token valid after the job ends; remove {name}, or make sure the expression never does";
const NEWER_UNCHECKED: &str = "this ref names a release line of actions/create-github-app-token newer than v3, whose inputs Vorda does not know, so this token is not checked";
const RELEASE_UNCHECKED: &str = "the inputs this step sets are read differently by different releases of actions/create-github-app-token, and this ref does not name one release Vorda knows (pin a release tag or a release's own commit SHA; a # vX.Y.Z comment beside another commit is not proof of its release), so only what holds for every release it may be is reported";

/// What an input holds once the action has trimmed it.
#[derive(Clone, Copy, PartialEq)]
enum Held {
    /// Missing, null or blank: the action sees an empty string.
    Empty,
    /// Only `${{ }}` expressions, which may give an empty string.
    Expression,
    /// Text that is not empty whatever the expressions in it give.
    Text,
}

/// What `value` holds; `separators` also count as blank (commas and newlines in
/// `repositories`).
fn held(value: &str, separators: &[char]) -> Held {
    // YAML's null spellings: empty when read as null, and as text no owner, repository or
    // permission level the action accepts.
    if matches!(value.trim(), "~" | "null" | "Null" | "NULL") {
        return Held::Empty;
    }
    let mut rest = String::new();
    let mut from = 0;
    for (start, inner) in fences(value) {
        rest.push_str(&value[from..start]);
        from = start + inner.len() + 5;
    }
    rest.push_str(&value[from..]);
    let blank = |c: char| c.is_whitespace() || separators.contains(&c);
    if !rest.chars().all(blank) {
        Held::Text
    } else if from > 0 {
        Held::Expression
    } else {
        Held::Empty
    }
}

/// The text GitHub passes for `value`: `${{ true }}` and `${{ false }}` become `true` and
/// `false`; anything else is `value` trimmed.
fn literal(value: &str) -> &str {
    let value = value.trim();
    let inner = value
        .strip_prefix("${{")
        .and_then(|v| v.strip_suffix("}}"))
        .map(str::trim);
    match inner {
        Some("true") => "true",
        Some("false") => "false",
        _ => value,
    }
}

/// Whether `uses` names `actions/create-github-app-token` (owner and repository in any case; a
/// path of only empty or `.` segments is the same action, and `..` is left to `obfuscation`).
fn app_token_action(uses: &str) -> bool {
    let Some((action, _)) = uses.trim().split_once('@') else {
        return false;
    };
    let mut parts = action.split('/');
    let name = [parts.next(), parts.next()];
    let [Some(owner), Some(repository)] = name else {
        return false;
    };
    format!("{owner}/{repository}").eq_ignore_ascii_case(ACTION)
        && parts.all(|p| p.is_empty() || p == ".")
}

/// The version of a tag such as `v3.4.0` or `v3.0.0-beta.1`.
fn version(tag: &str) -> Option<Version> {
    let core = tag.strip_prefix('v')?.split('-').next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    let found = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(found)
}

fn known() -> impl Iterator<Item = Version> {
    RELEASES.iter().filter_map(|(tag, _)| version(tag))
}

/// The releases a tag may name (`vN` moves with the newest release of line N). `None` for a line
/// newer than any known release.
fn labelled(label: &str) -> Option<Vec<Version>> {
    let all: Vec<Version> = known().collect();
    if let Some(v) = RELEASES.iter().find(|(tag, _)| *tag == label) {
        return Some(version(v.0).into_iter().collect());
    }
    let major = label.strip_prefix('v').and_then(|rest| {
        let digits = rest.split(['.', '-']).next()?;
        digits.parse::<u64>().ok()
    });
    let Some(major) = major else {
        return Some(all);
    };
    let line: Vec<Version> = all.iter().copied().filter(|v| v.0 == major).collect();
    let Some(&newest) = line.iter().max() else {
        // A line newer than every release, or one that never existed (the step fails).
        return (major < all.iter().map(|v| v.0).min().unwrap_or(0)).then_some(all);
    };
    match version(label) {
        // A later release of a known line reads its inputs as the newest one Vorda knows.
        Some(v) if v > newest => Some(vec![newest]),
        Some(_) => Some(line),
        None if label.strip_prefix('v') == Some(&major.to_string()) => Some(vec![newest]),
        None => Some(line),
    }
}

/// The releases `uses:` ref `reference` may run: a release commit or tag names one; any other
/// commit may be any release, whatever its `# vX.Y.Z` comment says (a stale comment names a
/// release whose inputs may differ). `None` for a line newer than any known release.
fn releases(reference: &str) -> Option<Vec<Version>> {
    if is_full_sha(reference) {
        let commit = RELEASES
            .iter()
            .find(|(_, sha)| sha.eq_ignore_ascii_case(reference));
        return Some(match commit.and_then(|(tag, _)| version(tag)) {
            Some(v) => vec![v],
            None => known().collect(),
        });
    }
    labelled(reference)
}

/// Whether a permission (as the action sends it, `organization_secrets`) is organization-only.
fn org_only(permission: &str) -> bool {
    permission.starts_with("organization_") || ORG_ONLY.contains(&permission)
}

/// One result of a step for one release.
#[derive(Clone, PartialEq)]
enum Outcome {
    Finding {
        node: usize,
        severity: &'static str,
        input: String,
        message: String,
    },
    Unchecked {
        node: usize,
        reason: String,
    },
}

/// What release `v` makes of a step with `inputs` (lower-case names, value nodes and texts;
/// `uses` is the `uses:` node). Empty when the release mints no token.
fn outcomes(inputs: &[(String, usize, &str)], uses: usize, v: Version) -> Vec<Outcome> {
    let value = |name: &str| {
        inputs
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|&(_, node, text)| (node, text))
    };
    let read = |name: &str, on: bool, separators: &[char]| {
        value(name)
            .filter(|_| on)
            .map_or(Held::Empty, |(_, text)| held(text, separators))
    };
    let separators: &[char] = if v >= (1, 11, 0) { &[',', '\n'] } else { &[] };
    let owner = read("owner", v >= (1, 3, 0), &[]);
    let repositories = read("repositories", v >= (1, 3, 0), separators);
    let enterprise = read("enterprise", v >= (3, 2, 0), &[]);
    // The action stops before asking for a token when `enterprise` comes with either.
    if enterprise == Held::Text && (owner == Held::Text || repositories == Held::Text) {
        return Vec::new();
    }
    let mut out = Vec::new();

    let revoke_names: &[&str] = match v {
        v if v < (1, 4, 0) => &[],
        v if v < (1, 5, 0) => &["skip_token_revoke"],
        v if v < (2, 0, 0) => &["skip-token-revoke", "skip_token_revoke"],
        _ => &["skip-token-revoke"],
    };
    // (on for sure, node, name, text) of the input that turns revocation off.
    let mut revoke: Option<(bool, usize, &str, &str)> = None;
    for &name in revoke_names {
        let Some((node, text)) = value(name) else {
            continue;
        };
        let text = text.trim();
        let given = literal(text);
        let on = if v >= (2, 0, 3) {
            // `getBooleanInput`, which throws on any other text before a token is asked for.
            match given {
                "true" | "True" | "TRUE" => Some(true),
                // The runner gives the default `false` only to an input left out: an empty or
                // null value reaches getBooleanInput, which refuses it like other text.
                "false" | "False" | "FALSE" => None,
                _ if given.contains("${{") => Some(false),
                _ => return Vec::new(),
            }
        } else {
            // `Boolean(getInput(...))`: any text that is not empty.
            match held(given, &[]) {
                Held::Empty => None,
                Held::Expression => Some(false),
                Held::Text => Some(true),
            }
        };
        match (on, revoke) {
            (Some(sure), None) | (Some(sure @ true), Some((false, ..))) => {
                revoke = Some((sure, node, name, text));
            }
            _ => {}
        }
    }
    if let Some((sure, node, name, text)) = revoke {
        let input = format!("{name}: {text}");
        let message = if !sure {
            MAYBE_REVOKE_MESSAGE.replace("{name}", name)
        } else if matches!(literal(text), "true" | "True" | "TRUE") {
            REVOKE_MESSAGE.replace("{name}", name)
        } else {
            REVOKE_ANY_MESSAGE
                .replace("{input}", &input)
                .replace("{name}", name)
        };
        out.push(Outcome::Finding {
            node,
            severity: if sure { "medium" } else { "low" },
            input,
            message,
        });
    }

    // Permissions the action sends for sure, those it may not (an expression, or a form this
    // release may not read), and whether `permission-*` inputs were left unread.
    let (mut firm, mut unsure, mut unread) = (Vec::new(), Vec::new(), false);
    for (name, _, text) in inputs {
        let given = held(text, &[]);
        let (written, reads) = if let Some(rest) = name.strip_prefix("permission-") {
            (rest, v >= (2, 0, 4))
        } else if let Some(rest) = name.strip_prefix("permission_") {
            (rest, ((1, 12, 0)..(2, 0, 4)).contains(&v))
        } else {
            continue;
        };
        if !reads {
            unread |= name.starts_with("permission-") && v < (2, 0, 4) && given != Held::Empty;
            continue;
        }
        // v2.0.4 and v2.0.5 send `pull-requests` as written instead of `pull_requests`.
        let as_written = v >= (2, 0, 6) || !written.contains('-');
        let permission = written.replace('-', "_");
        match given {
            Held::Empty if v >= (2, 0, 4) => {}
            Held::Text if as_written => firm.push(permission),
            _ => unsure.push(permission),
        }
    }

    if owner != Held::Empty && enterprise != Held::Text && repositories != Held::Text {
        let firm_org = firm.iter().all(|p| org_only(p));
        // Organization-only when every assumed permission is one; possible either way when
        // permissions that may not reach the action could tip it.
        let blocked = firm_org
            && unsure.iter().all(|p| org_only(p))
            && !(firm.is_empty() && unsure.is_empty());
        let may_block = firm_org && (!firm.is_empty() || unsure.iter().any(|p| org_only(p)));
        let may_pass = !firm_org || firm.is_empty() || unsure.iter().any(|p| !org_only(p));
        let (node, text) = value("owner").unwrap_or((uses, ""));
        let text = text.trim();
        if repositories == Held::Empty && !blocked {
            let sure = owner == Held::Text && enterprise == Held::Empty && !may_block;
            out.push(Outcome::Finding {
                node,
                severity: if sure { "high" } else { "medium" },
                input: format!("owner: {text}"),
                message: if sure {
                    OWNER_MESSAGE.replace("{owner}", &cut(text))
                } else {
                    MAYBE_OWNER_MESSAGE.to_string()
                },
            });
        } else if may_pass {
            out.push(Outcome::Unchecked {
                node,
                reason: OWNER_UNCHECKED.to_string(),
            });
        }
    }

    if enterprise == Held::Text || !firm.is_empty() {
        // An enterprise installation token cannot be scoped down, so no input would help.
    } else if enterprise == Held::Expression {
        let node = value("enterprise").map_or(uses, |(node, _)| node);
        out.push(Outcome::Unchecked {
            node,
            reason: ENTERPRISE_UNCHECKED.to_string(),
        });
    } else if !unsure.is_empty() {
        out.push(Outcome::Unchecked {
            node: uses,
            reason: PERMISSIONS_UNCHECKED.to_string(),
        });
    } else {
        out.push(Outcome::Finding {
            node: uses,
            severity: "medium",
            input: "permission-*".to_string(),
            message: if unread {
                PERMISSIONS_IGNORED_MESSAGE
            } else {
                PERMISSIONS_MESSAGE
            }
            .to_string(),
        });
    }
    out
}

impl Report {
    /// The `github-app` findings of one step that has `uses:` (`uses` is that node).
    pub(super) fn github_app(&mut self, place: Place, step: usize, uses: usize) {
        let tree = place.tree;
        let Some(action) = super::uses_str(tree, uses) else {
            return;
        };
        if !app_token_action(action) {
            return;
        }
        let reference = action.trim().split_once('@').map_or("", |(_, r)| r.trim());
        let Some(candidates) = releases(reference) else {
            return self.app_unchecked(&place, uses, action, NEWER_UNCHECKED);
        };
        // Input names in lower case with their value nodes and texts; the runner matches names
        // in any case. No `with:` is a step with no inputs.
        let mut inputs: Vec<(String, usize, &str)> = Vec::new();
        let mut place = place;
        if let Some(with) = tree.get(step, "with") {
            let (with, alias) = tree.resolve(with);
            place = place.through(alias);
            let Some(entries) = tree.map(with) else {
                return;
            };
            for &(key, value) in entries {
                let Some(name) = tree.str(key).map(str::to_ascii_lowercase) else {
                    return;
                };
                if inputs.iter().any(|(seen, _, _)| *seen == name) {
                    let reason = format!("input {} is given twice (names match in any case), and which one the action reads cannot be checked offline", cut(&name));
                    return self.app_unchecked(&place, key, action, &reason);
                }
                // A value that is not text fails the workflow before the step runs.
                let Some(text) = tree.str(value) else {
                    return;
                };
                inputs.push((name, value, text));
            }
        }

        let each: Vec<Vec<Outcome>> = candidates
            .iter()
            .map(|&v| outcomes(&inputs, uses, v))
            .collect();
        let Some(first) = each.first() else {
            return;
        };
        let common: Vec<&Outcome> = first
            .iter()
            .filter(|o| each.iter().all(|set| set.contains(o)))
            .collect();
        let differs = each.iter().any(|set| set.len() != common.len());
        for outcome in common {
            match outcome {
                Outcome::Finding {
                    node,
                    severity,
                    input,
                    message,
                } => self.finding(
                    &place,
                    line_mark(tree, *node),
                    json!({
                        "rule": RULE,
                        "severity": severity,
                        "uses": cut(action),
                        "input": cut(input),
                        "message": message,
                    }),
                ),
                Outcome::Unchecked { node, reason } => {
                    self.app_unchecked(&place, *node, action, reason);
                }
            }
        }
        if differs {
            self.app_unchecked(&place, uses, action, RELEASE_UNCHECKED);
        }
    }

    /// Lists a `github-app` step (at `node`) as unchecked with `reason`.
    fn app_unchecked(&mut self, place: &Place, node: usize, action: &str, reason: &str) {
        place.tree.spend(FINDING_WORK);
        if place.tree.spent() {
            return;
        }
        let at = Self::line(place, line_mark(place.tree, node));
        self.unchecked.push(json!({
            "rule": RULE,
            "path": place.path,
            "line": at["line"],
            "column": at["column"],
            "job": place.job.map(cut),
            "uses": cut(action),
            "reason": reason,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        app_token_action, held, labelled, org_only, outcomes, version, Held, Outcome, Version,
        RELEASES,
    };

    #[test]
    fn values_are_read_as_the_action_trims_and_splits_them() {
        assert!(held("", &[]) == Held::Empty);
        assert!(held("  \n", &[]) == Held::Empty);
        assert!(held(" , \n,", &[',', '\n']) == Held::Empty);
        assert!(held(" , \n,", &[]) == Held::Text);
        assert!(held("${{ github.repository_owner }}", &[]) == Held::Expression);
        assert!(held(" ${{ a }} ${{ b }} ", &[]) == Held::Expression);
        assert!(held("${{ a }}, ${{ b }}", &[',', '\n']) == Held::Expression);
        assert!(held("repo-${{ a }}", &[',', '\n']) == Held::Text);
        assert!(held("octo/docs", &[]) == Held::Text);
        assert!(held(" ~ ", &[]) == Held::Empty);
        assert!(held("NULL", &[',', '\n']) == Held::Empty);
        assert!(held("nil", &[]) == Held::Text);
        // An expression that never ends is text, which GitHub refuses before the step runs.
        assert!(held("${{ a", &[]) == Held::Text);
    }

    #[test]
    fn the_action_is_matched_by_owner_and_repository_in_any_case() {
        for uses in [
            "actions/create-github-app-token@v2",
            "Actions/Create-GitHub-App-Token@0123456789abcdef0123456789abcdef01234567",
            " actions/create-github-app-token/@v3 ",
            "actions/create-github-app-token/./@v3",
        ] {
            assert!(app_token_action(uses), "{uses}");
        }
        for uses in [
            "actions/create-github-app-token",
            "actions/create-github-app-token-fork@v1",
            "tibdex/github-app-token@v2",
            "actions/create-github-app-token/sub@v1",
            "actions/create-github-app-token/../x@v1",
            "./actions/create-github-app-token",
        ] {
            assert!(!app_token_action(uses), "{uses}");
        }
    }

    #[test]
    fn organization_permissions_are_org_only() {
        assert!(org_only("members"));
        assert!(org_only("organization_secrets"));
        assert!(org_only("organization_copilot_agent_settings"));
        assert!(!org_only("contents"));
        assert!(!org_only("repository_hooks"));
        assert!(!org_only("organization"));
    }

    #[test]
    fn refs_name_the_releases_they_may_run() {
        assert!(RELEASES.iter().all(|(tag, sha)| version(tag).is_some()
            && sha.len() == 40
            && sha.bytes().all(|b| b.is_ascii_hexdigit())));
        assert_eq!(labelled("v3.4.0"), Some(vec![(3, 4, 0)]));
        assert_eq!(labelled("v3.0.0-beta.2"), Some(vec![(3, 0, 0)]));
        // A moving major tag is the newest release of its line; a tag such as v1.2 any of it.
        assert_eq!(labelled("v1"), Some(vec![(1, 12, 0)]));
        assert_eq!(labelled("v2"), Some(vec![(2, 2, 2)]));
        let v1 = labelled("v1.2").unwrap();
        assert!(v1.contains(&(1, 0, 0)) && v1.contains(&(1, 12, 0)) && v1.iter().all(|v| v.0 == 1));
        // A later release of a known line reads as the newest known; a newer line is unknown.
        assert_eq!(labelled("v3.9.1"), Some(vec![(3, 4, 0)]));
        assert_eq!(labelled("v4"), None);
        assert_eq!(labelled("v4.0.0"), None);
        let all = labelled("main").unwrap();
        assert!(all.contains(&(1, 0, 0)) && all.contains(&(3, 4, 0)));
    }

    fn step(with: &[(&str, &str)], v: Version) -> Vec<(String, String)> {
        let inputs: Vec<(String, usize, &str)> = with
            .iter()
            .enumerate()
            .map(|(i, (n, t))| (n.to_string(), i + 1, *t))
            .collect();
        outcomes(&inputs, 0, v)
            .into_iter()
            .map(|o| match o {
                Outcome::Finding {
                    severity, input, ..
                } => (severity.to_string(), input),
                Outcome::Unchecked { node, .. } => ("unchecked".to_string(), node.to_string()),
            })
            .collect()
    }

    fn rows(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn each_release_reads_the_inputs_it_has() {
        let read = [("permission-contents", "read")];
        assert_eq!(step(&read, (1, 10, 4)), rows(&[("medium", "permission-*")]));
        assert_eq!(step(&read, (1, 12, 0)), rows(&[("medium", "permission-*")]));
        assert_eq!(step(&read, (2, 0, 3)), rows(&[("medium", "permission-*")]));
        assert_eq!(step(&read, (2, 0, 4)), rows(&[]));
        assert_eq!(
            step(&[("permission_contents", "read")], (1, 12, 0)),
            rows(&[])
        );
        assert_eq!(
            step(&[("permission_contents", "read")], (3, 4, 0)),
            rows(&[("medium", "permission-*")])
        );
        // v2.0.4 and v2.0.5 send a hyphenated name unchanged.
        let pr = [("permission-pull-requests", "write")];
        assert_eq!(step(&pr, (2, 0, 5)), rows(&[("unchecked", "0")]));
        assert_eq!(step(&pr, (2, 0, 6)), rows(&[]));
        // Before v1.3.0 owner is not read, so the token is for this repository.
        let owner = [("owner", "octo"), ("permission-contents", "read")];
        assert_eq!(step(&owner, (1, 2, 2)), rows(&[("medium", "permission-*")]));
        assert_eq!(
            step(&owner, (1, 3, 0)),
            rows(&[("high", "owner: octo"), ("medium", "permission-*")])
        );
        assert_eq!(step(&owner, (3, 4, 0)), rows(&[("high", "owner: octo")]));
        // Repository lists were one text before v1.11.0.
        let commas = [
            ("owner", "octo"),
            ("repositories", ","),
            ("permission-contents", "read"),
        ];
        assert_eq!(
            step(&commas, (1, 10, 4)),
            rows(&[("medium", "permission-*")])
        );
        assert_eq!(
            step(&commas, (1, 11, 0)),
            rows(&[("high", "owner: octo"), ("medium", "permission-*")])
        );
    }

    #[test]
    fn permission_inputs_a_release_ignores_come_with_update_advice() {
        let message = |inputs: &[(String, usize, &str)], v: Version| match &outcomes(inputs, 0, v)[..]
        {
            [Outcome::Finding { message, .. }] => message.clone(),
            other => panic!("{} outcomes", other.len()),
        };
        let set = [("permission-contents".to_string(), 1, "read")];
        assert!(message(&set, (1, 12, 0)).contains("update the action to v2.0.6 or later"));
        assert!(message(&[], (1, 12, 0)).contains("no permission-<name> input is set"));
    }

    #[test]
    fn revocation_follows_each_release() {
        let p = ("permission-contents", "read");
        let old = ("permission_contents", "read");
        let off = [old, ("skip-token-revoke", "false")];
        assert_eq!(
            step(&off, (2, 0, 2)),
            rows(&[("medium", "skip-token-revoke: false")])
        );
        assert_eq!(step(&off, (2, 0, 3)), rows(&[]));
        let legacy = [old, ("skip_token_revoke", "true")];
        assert_eq!(
            step(&legacy, (1, 12, 0)),
            rows(&[("medium", "skip_token_revoke: true")])
        );
        assert_eq!(step(&legacy, (2, 0, 0)), rows(&[]));
        assert_eq!(
            step(&[p, ("skip-token-revoke", "true")], (1, 4, 0)),
            rows(&[("medium", "permission-*")])
        );
        assert_eq!(
            step(&[p, ("skip-token-revoke", "true")], (1, 3, 0)),
            rows(&[("medium", "permission-*")])
        );
        // Literal expressions are what GitHub passes.
        assert_eq!(
            step(&[p, ("skip-token-revoke", "${{ false }}")], (3, 4, 0)),
            rows(&[])
        );
        assert_eq!(
            step(&[p, ("skip-token-revoke", "${{ true }}")], (3, 4, 0)),
            rows(&[("medium", "skip-token-revoke: ${{ true }}")])
        );
        // getBooleanInput refuses other text, so no token is minted.
        assert_eq!(step(&[("skip-token-revoke", "yes")], (3, 4, 0)), rows(&[]));
    }

    #[test]
    fn enterprise_tokens_are_not_asked_for_permissions() {
        assert_eq!(step(&[("enterprise", "corp")], (3, 4, 0)), rows(&[]));
        assert_eq!(
            step(&[("enterprise", "corp")], (3, 1, 1)),
            rows(&[("medium", "permission-*")])
        );
        assert_eq!(step(&[("enterprise", "corp")], (3, 2, 0)), rows(&[]));
        // Before v3.2.0 enterprise is not read, so owner reaches every repository.
        let both = [
            ("enterprise", "corp"),
            ("owner", "octo"),
            ("permission-contents", "read"),
        ];
        assert_eq!(step(&both, (2, 2, 2)), rows(&[("high", "owner: octo")]));
        assert_eq!(step(&both, (3, 4, 0)), rows(&[]));
        assert_eq!(
            step(&[("enterprise", "${{ inputs.e }}")], (3, 4, 0)),
            rows(&[("unchecked", "1")])
        );
    }

    #[test]
    fn restrictions_set_by_expressions_are_unchecked_when_they_matter() {
        let v = (3, 4, 0);
        let repos = [
            ("owner", "octo"),
            ("repositories", "${{ vars.R }}"),
            ("permission-contents", "read"),
        ];
        assert_eq!(step(&repos, v), rows(&[("unchecked", "1")]));
        let perm = [("permission-contents", "${{ vars.P }}")];
        assert_eq!(step(&perm, v), rows(&[("unchecked", "0")]));
        // One concrete restriction is enough.
        let both = [
            ("permission-contents", "${{ vars.P }}"),
            ("permission-issues", "read"),
        ];
        assert_eq!(step(&both, v), rows(&[]));
        // Organization-only for sure, or only if an expression is empty.
        let org = [
            ("owner", "octo"),
            ("permission-members", "read"),
            ("permission-organization-secrets", "${{ vars.P }}"),
        ];
        assert_eq!(step(&org, v), rows(&[]));
        let tip = [
            ("owner", "octo"),
            ("permission-members", "read"),
            ("permission-contents", "${{ vars.P }}"),
        ];
        assert_eq!(step(&tip, v), rows(&[("medium", "owner: octo")]));
        let maybe_org = [("owner", "octo"), ("permission-members", "${{ vars.P }}")];
        assert_eq!(
            step(&maybe_org, v),
            rows(&[("unchecked", "1"), ("unchecked", "0")])
        );
    }
}
