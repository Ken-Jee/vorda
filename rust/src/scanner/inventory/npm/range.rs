//! npm comparator sets and the interval operations used for Node targets.

use std::{cmp, fmt, sync::LazyLock};

use node_semver::{Identifier, Version};
use regex::Regex;

// A cut lies just before or after a version. An interval includes a version
// when it contains the whole space between that version's two cuts.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Cut {
    Start,
    At(Version, Side),
    End,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Side {
    Before,
    After,
}

use Cut::{At, End, Start};
use Side::{After, Before};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Interval {
    lower: Cut,
    upper: Cut,
}

impl Interval {
    pub(super) const ANY: Self = Self {
        lower: Start,
        upper: End,
    };

    fn new(lower: Cut, upper: Cut) -> Option<Self> {
        (lower < upper).then_some(Self { lower, upper })
    }

    pub(super) fn intersect(&self, other: &Self) -> Option<Self> {
        Self::new(
            cmp::max(&self.lower, &other.lower).clone(),
            cmp::min(&self.upper, &other.upper).clone(),
        )
    }

    pub(super) fn subtract(&self, other: &Self) -> impl Iterator<Item = Self> {
        let Some(shared) = self.intersect(other) else {
            return [Some(self.clone()), None].into_iter().flatten();
        };
        [
            Self::new(self.lower.clone(), shared.lower),
            Self::new(shared.upper, self.upper.clone()),
        ]
        .into_iter()
        .flatten()
    }

    pub(super) fn coalesce(mut intervals: Vec<Self>) -> Vec<Self> {
        intervals.sort_unstable_by(|a, b| a.lower.cmp(&b.lower));
        let mut union: Vec<Self> = Vec::new();
        for interval in intervals {
            if let Some(last) = union.last_mut().filter(|last| interval.lower <= last.upper) {
                last.upper = cmp::max(last.upper.clone(), interval.upper);
            } else {
                union.push(interval);
            }
        }
        union
    }

    // For stable Node targets, prerelease cuts collapse to the next stable
    // version and an inclusive upper cut becomes exclusive at the next patch.
    pub(super) fn stable(&self) -> Option<Self> {
        let stable_cut = |cut: &Cut| match cut {
            At(v, side) => {
                let patch = if *side == After && v.pre_release.is_empty() {
                    v.patch + 1
                } else {
                    v.patch
                };
                let stable = Version::from((v.major, v.minor, patch));
                if stable == Version::from((0, 0, 0)) {
                    Start
                } else {
                    At(stable, Before)
                }
            }
            cut => cut.clone(),
        };
        Self::new(stable_cut(&self.lower), stable_cut(&self.upper))
    }

    fn contains(&self, v: &Version) -> bool {
        self.lower <= At(v.clone(), Before) && At(v.clone(), After) <= self.upper
    }
}

impl fmt::Display for Interval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let lower = match &self.lower {
            At(v, Before) => format!(">={v}"),
            At(v, After) => format!(">{v}"),
            _ => String::new(),
        };
        let upper = match &self.upper {
            At(v, Before) => format!("<{v}"),
            At(v, After) => format!("<={v}"),
            _ => String::new(),
        };
        match (lower.is_empty(), upper.is_empty()) {
            (true, true) => f.write_str("*"),
            (true, false) => f.write_str(&upper),
            (false, true) => f.write_str(&lower),
            (false, false) => write!(f, "{lower} {upper}"),
        }
    }
}

pub(super) struct ComparatorSet {
    pub(super) interval: Interval,
    prereleases: Vec<(u64, u64, u64)>,
}

impl ComparatorSet {
    pub(super) fn satisfies(&self, v: &Version) -> bool {
        self.interval.contains(v)
            && (v.pre_release.is_empty() || self.prereleases.contains(&(v.major, v.minor, v.patch)))
    }
}

pub(super) fn comparator_sets(spec: &str) -> Option<Vec<ComparatorSet>> {
    const PARTIAL: &str = r"v?(?:[0-9]+|[xX*])(?:\.(?:[0-9]+|[xX*])(?:\.(?:[0-9]+|[xX*])(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)?)?";
    static HYPHEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(&format!(r"^({PARTIAL})\s+-\s+({PARTIAL})$")).unwrap());
    static COMPARATOR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(r"^(>=|<=|[<>=^]|~>?)?\s*({PARTIAL})(?:\s+|$)")).unwrap()
    });

    let mut sets = Vec::new();
    for clause in spec.split("||") {
        let mut clause = clause.trim();
        let mut interval = Some(Interval::ANY);
        let mut prereleases = Vec::new();
        let mut apply = |bound: Interval| {
            for cut in [&bound.lower, &bound.upper] {
                if let At(v, _) = cut {
                    if !v.pre_release.is_empty() {
                        prereleases.push((v.major, v.minor, v.patch));
                    }
                }
            }
            interval = interval.take().and_then(|old| old.intersect(&bound));
        };
        if let Some(hyphen) = HYPHEN.captures(clause) {
            apply(comparator(">=", &hyphen[1], false)?);
            apply(comparator("<=", &hyphen[2], false)?);
        } else {
            while !clause.is_empty() {
                let term = COMPARATOR.captures(clause)?;
                let op = term.get(1).map_or("", |m| m.as_str());
                apply(comparator(op, &term[2], !matches!(op, "^" | "~" | "~>"))?);
                clause = &clause[term.get(0)?.end()..];
            }
        }
        if let Some(interval) = interval {
            sets.push(ComparatorSet {
                interval,
                prereleases,
            });
        }
    }
    // npm discards all other alternatives when an unconstrained set matches.
    if let Some(index) = sets.iter().position(|set| set.interval == Interval::ANY) {
        return Some(vec![sets.swap_remove(index)]);
    }
    Some(sets)
}

fn comparator(op: &str, value: &str, strict_wildcards: bool) -> Option<Interval> {
    let value = value.strip_prefix('v').unwrap_or(value);
    let mut parts = value.split(['-', '+']).next()?.split('.');
    let wildcard = |part: &str| matches!(part, "x" | "X" | "*");
    let components: Vec<_> = parts.by_ref().take_while(|part| !wildcard(part)).collect();
    if strict_wildcards && !parts.all(wildcard) {
        return None;
    }
    let count = components.len();
    if count == 0 {
        if matches!(op, "<" | ">") {
            let mut minimum = Version::from((0, 0, 0));
            minimum.pre_release.push(Identifier::Numeric(0));
            return Interval::new(Start, At(minimum, Before));
        }
        return Some(Interval::ANY);
    }
    let mut v = if count == 3 {
        value.parse::<Version>().ok()?
    } else {
        // Reuse Version's numeric limits for partial versions as well.
        format!("{}.{}.0", components[0], components.get(1).unwrap_or(&"0"))
            .parse()
            .ok()?
    };
    v.build.clear();

    let next_major = || Version::from((v.major + 1, 0, 0));
    let next_minor = || Version::from((v.major, v.minor + 1, 0));
    let next_patch = || Version::from((v.major, v.minor, v.patch + 1));
    let next_partial = || {
        if count == 1 {
            next_major()
        } else {
            next_minor()
        }
    };
    let before_prereleases = |mut boundary: Version| {
        boundary.pre_release.push(Identifier::Numeric(0));
        At(boundary, Before)
    };
    let (lower, upper) = match (op, count < 3) {
        (">=", _) => (At(v, Before), End),
        (">", true) => (At(next_partial(), Before), End),
        (">", false) => (At(v, After), End),
        ("<=", true) => (Start, before_prereleases(next_partial())),
        ("<=", false) => (Start, At(v, After)),
        ("<", true) => (Start, before_prereleases(v)),
        ("<", false) => (Start, At(v, Before)),
        ("^", _) => {
            let upper = if count == 1 || v.major != 0 {
                next_major()
            } else if count == 2 || v.minor != 0 {
                next_minor()
            } else {
                next_patch()
            };
            (At(v, Before), before_prereleases(upper))
        }
        ("~" | "~>", _) => {
            let upper = next_partial();
            (At(v, Before), before_prereleases(upper))
        }
        (_, true) => {
            let upper = next_partial();
            (At(v, Before), before_prereleases(upper))
        }
        (_, false) => (At(v.clone(), Before), At(v, After)),
    };
    // npm removes a redundant >=0.0.0 comparator.
    let lower = if lower == At(Version::from((0, 0, 0)), Before) && upper == End {
        Start
    } else {
        lower
    };
    Interval::new(lower, upper)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_operations_match_stable_version_membership() {
        let versions: Vec<_> = (0..4)
            .flat_map(|minor| (0..7).map(move |patch| Version::from((0, minor, patch))))
            .collect();
        let boundaries = [(0, 1), (0, 3), (1, 1), (1, 3), (2, 3)];
        let mut samples = vec![(Interval::ANY, vec![true; versions.len()])];
        for (lower_minor, lower_patch) in boundaries {
            for (upper_minor, upper_patch) in boundaries {
                for (lo, hi) in [(">", "<"), (">=", "<"), (">", "<="), (">=", "<=")] {
                    let text = format!(
                        "{lo}0.{lower_minor}.{lower_patch} {hi}0.{upper_minor}.{upper_patch}"
                    );
                    let expected: Vec<_> = versions
                        .iter()
                        .map(|v| {
                            let v = (v.minor, v.patch);
                            let lower = (lower_minor, lower_patch);
                            let upper = (upper_minor, upper_patch);
                            (v > lower || lo == ">=" && v == lower)
                                && (v < upper || hi == "<=" && v == upper)
                        })
                        .collect();
                    let actual = comparator_sets(&text)
                        .unwrap()
                        .into_iter()
                        .find_map(|set| set.interval.stable());
                    assert_eq!(
                        actual.is_some(),
                        expected.iter().any(|&inside| inside),
                        "{text}"
                    );
                    if let Some(actual) = actual {
                        samples.push((actual, expected));
                    }
                }
            }
        }
        for (a, a_samples) in &samples {
            for (b, b_samples) in &samples {
                let intersection = a.intersect(b);
                let difference: Vec<_> = a.subtract(b).collect();
                let union = Interval::coalesce(vec![a.clone(), b.clone()]);
                for ((v, &in_a), &in_b) in versions.iter().zip(a_samples).zip(b_samples) {
                    assert_eq!(
                        intersection.as_ref().is_some_and(|i| i.contains(v)),
                        in_a && in_b,
                        "{a} intersect {b} at {v}"
                    );
                    assert_eq!(
                        difference.iter().any(|i| i.contains(v)),
                        in_a && !in_b,
                        "{a} minus {b} at {v}"
                    );
                    assert_eq!(
                        union.iter().any(|i| i.contains(v)),
                        in_a || in_b,
                        "{a} union {b} at {v}"
                    );
                }
            }
        }
    }

    #[test]
    fn npm_comparator_sets_keep_exclusive_bounds_and_prerelease_gates() {
        for (spec, version, expected) in [
            ("<2.0.0 <=2.0.0", "2.0.0", false),
            ("<=2.0.0 <2.0.0", "2.0.0", false),
            ("<2.0.0 2.0.0", "2.0.0", false),
            ("2.0.0 <2.0.0", "2.0.0", false),
            ("<2.0.0 <=2.0.0", "1.9.9", true),
            ("< 2.0.0 <= v2.0.0 || 3.x", "3.0.0", true),
            ("18.12.0 - 20.0.0", "20.0.0", true),
            ("18.12.0 - 20", "20.99.99", true),
            ("18.12.0 - 20", "21.0.0", false),
            (">=18.0.0-0 <18.0.0", "18.0.0-rc.1", true),
            (">=18.0.0-0 <18.0.0", "18.0.0", false),
            ("^2.0.0-beta.2 <2.0.0", "2.0.0-beta.3", true),
            ("^2.0.0-beta.2 <2.0.0", "2.0.1-beta.3", false),
            ("^2.0.0-beta.2 || *", "2.0.0-beta.3", false),
            ("<2.x", "2.0.0-rc.1", false),
        ] {
            let v = version.parse().unwrap();
            let sets = comparator_sets(spec).unwrap();
            assert_eq!(
                sets.iter().any(|set| set.satisfies(&v)),
                expected,
                "{spec} at {v}"
            );
        }
    }
}
