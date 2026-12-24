//! Wheel core metadata (PEP 658) for releases whose PyPI JSON leaves `requires_dist` out.
//!
//! PyPI's JSON API reports `requires_dist: null` both for a release with no dependencies
//! and for one whose upload carried no metadata it could index (common before 2020, for
//! example gunicorn 20.1.0, whose wheel requires setuptools). The wheel's own METADATA
//! file settles it. A release with no wheel metadata keeps its dependencies unknown.

use std::collections::BTreeMap;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::scanner::{feeds::osv_name, versions::same_pypi_release};

const FILES_HOST: &str = "https://files.pythonhosted.org/";

#[derive(Clone, Deserialize)]
pub(super) struct File {
    #[serde(default)]
    filename: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    packagetype: String,
    #[serde(default)]
    yanked: bool,
    #[serde(default, rename = "core-metadata")]
    core_metadata: Option<serde_json::Value>,
}

/// Fetch each distinct metadata file once. Line endings and summaries can vary
/// across platforms even when the actual dependencies agree.
fn choose(files: &[File]) -> Option<BTreeMap<String, String>> {
    let mut selected = BTreeMap::new();
    for f in files
        .iter()
        .filter(|f| f.packagetype == "bdist_wheel" && !f.yanked)
    {
        let sha = f
            .core_metadata
            .as_ref()?
            .get("sha256")?
            .as_str()?
            .to_ascii_lowercase();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if f.filename.ends_with(".whl")
            && f.url.starts_with(FILES_HOST)
            && !f.url.contains(['?', '#', '\\'])
            && f.url.rsplit('/').next() == Some(f.filename.as_str())
        {
            selected
                .entry(sha)
                .or_insert_with(|| format!("{}.metadata", f.url));
            // A single release must not consume the whole scan's request budget.
            if selected.len() > 8 {
                return None;
            }
        } else {
            return None;
        }
    }
    (!selected.is_empty()).then_some(selected)
}

/// Never take dependencies specific to one wheel as true for the entire release.
/// This is an optional lookup. A failed or invalid response leaves a named
/// gap on the selected release, preserving independent parts of the solution.
pub(super) fn dependencies(
    files: &[File],
    name: &str,
    version: &str,
    mut read: impl FnMut(&str) -> Result<Vec<u8>, String>,
) -> Option<Vec<String>> {
    let wheels = choose(files)?;
    let mut agreed = None;
    for (sha, url) in wheels {
        let mut deps = requires_dist(&read(&url).ok()?, &sha, name, version).ok()?;
        deps.sort_unstable();
        if agreed.as_ref().is_some_and(|previous| previous != &deps) {
            return None;
        }
        agreed = Some(deps);
    }
    agreed
}

/// `Requires-Dist` values of a METADATA file that hashes to `sha256` and names
/// this release.
fn requires_dist(
    body: &[u8],
    sha256: &str,
    name: &str,
    version: &str,
) -> Result<Vec<String>, String> {
    let digest: String = Sha256::digest(body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if digest != sha256 {
        return Err("the wheel metadata does not match its published hash".into());
    }
    let text = std::str::from_utf8(body).map_err(|_| "the wheel metadata is not UTF-8")?;
    let mut headers: Vec<(String, String)> = vec![];
    for line in text.lines() {
        // Only an empty line ends the headers; a whitespace-only line is a continuation
        // (email.parser compat32, which the core metadata spec follows).
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            let (_, value) = headers
                .last_mut()
                .ok_or("the wheel metadata starts with a continuation line")?;
            value.push(' ');
            value.push_str(line.trim());
            continue;
        }
        let (key, value) = line
            .split_once(':')
            .ok_or("the wheel metadata has a malformed header")?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("the wheel metadata has a malformed header name".into());
        }
        headers.push((key.to_ascii_lowercase(), value.trim().to_string()));
    }
    let field = |key: &str| {
        let mut values = headers.iter().filter(|(k, _)| k == key);
        let value = values.next()?.1.as_str();
        values.next().is_none().then_some(value)
    };
    if field("name").is_none_or(|n| osv_name("PyPI", n) != name)
        || field("version").is_none_or(|v| !same_pypi_release(v, version))
    {
        return Err("the wheel metadata names a different package or version".into());
    }
    if headers
        .iter()
        .any(|(key, value)| key == "requires-dist" && value.is_empty())
    {
        return Err("the wheel metadata has an empty dependency".into());
    }
    Ok(headers
        .into_iter()
        .filter(|(k, _)| k == "requires-dist")
        .map(|(_, v)| v)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(filename: &str, kind: &str, meta: serde_json::Value) -> File {
        File {
            filename: filename.into(),
            url: format!("{FILES_HOST}packages/ab/{filename}"),
            packagetype: kind.into(),
            yanked: false,
            core_metadata: Some(meta),
        }
    }

    fn sha(body: &str) -> String {
        Sha256::digest(body.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    const H: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn chooses_a_hashed_wheel_and_never_an_sdist_or_foreign_host() {
        let hashed = serde_json::json!({ "sha256": H });
        let files = [
            file("p-1.tar.gz", "sdist", hashed.clone()),
            file("p-1-cp39-cp39-win_amd64.whl", "bdist_wheel", hashed.clone()),
            file(
                "p-1-cp39-cp39-manylinux2014_x86_64.whl",
                "bdist_wheel",
                hashed.clone(),
            ),
        ];
        assert_eq!(
            choose(&files).unwrap()[H],
            format!("{FILES_HOST}packages/ab/p-1-cp39-cp39-win_amd64.whl.metadata")
        );
        let mut different = files.to_vec();
        different.push(file(
            "p-1-py3-none-any.whl",
            "bdist_wheel",
            serde_json::json!({"sha256": H.replace('a',"b")}),
        ));
        assert_eq!(choose(&different).unwrap().len(), 2);
        different.last_mut().unwrap().yanked = true;
        assert_eq!(choose(&different).unwrap().len(), 1);
        let mut incomplete = files.to_vec();
        incomplete[2].core_metadata = None;
        assert!(choose(&incomplete).is_none());

        let mut yanked = file("p-1-py3-none-any.whl", "bdist_wheel", hashed.clone());
        yanked.yanked = true;
        let mut elsewhere = file("p-1-py3-none-any.whl", "bdist_wheel", hashed.clone());
        elsewhere.url = "https://example.com/p-1-py3-none-any.whl".into();
        for files in [
            vec![file("p-1.tar.gz", "sdist", hashed.clone())],
            vec![file(
                "p-1-py3-none-any.whl",
                "bdist_wheel",
                serde_json::json!(false),
            )],
            vec![file(
                "p-1-py3-none-any.whl",
                "bdist_wheel",
                serde_json::json!(true),
            )],
            vec![file(
                "p-1-py3-none-any.whl",
                "bdist_wheel",
                serde_json::json!({"sha256": "xyz"}),
            )],
            vec![yanked],
            vec![elsewhere],
            vec![],
        ] {
            assert!(choose(&files).is_none());
        }
    }

    #[test]
    fn checks_every_distinct_dependency_list_before_adding_packages() {
        let first = "Name: p\nVersion: 1\nRequires-Dist: leaf\n";
        for (second, same) in [
            ("Name: p\r\nVersion: 1\r\nRequires-Dist: leaf\r\n", true),
            ("Name: p\nVersion: 1\n", false),
            ("Name: p\nVersion: 1\nRequires-Dist: other\n", false),
        ] {
            let files = [
                file(
                    "a.whl",
                    "bdist_wheel",
                    serde_json::json!({"sha256":sha(first)}),
                ),
                file(
                    "b.whl",
                    "bdist_wheel",
                    serde_json::json!({"sha256":sha(second)}),
                ),
                file(
                    "c.whl",
                    "bdist_wheel",
                    serde_json::json!({"sha256":sha(first)}),
                ),
            ];
            let mut requests = 0;
            let deps = dependencies(&files, "p", "1", |url| {
                requests += 1;
                let text = if url.ends_with("b.whl.metadata") {
                    second
                } else {
                    first
                };
                Ok(text.as_bytes().to_vec())
            });
            assert_eq!(requests, 2);
            assert_eq!(deps, same.then(|| vec!["leaf".to_string()]));
        }
    }

    #[test]
    fn reads_requires_dist_from_verified_metadata() {
        let body = "Metadata-Version: 2.1\nName: gunicorn\nVersion: 20.1.0\nRequires-Python: >=3.5\nRequires-Dist: setuptools (>=3.0)\nRequires-Dist: gevent (>=1.4.0) ; extra == 'gevent'\nrequires-dist: x;\n  python_version < '3.8'\n\nRequires-Dist: not-a-header-in-the-body\n";
        assert_eq!(
            requires_dist(body.as_bytes(), &sha(body), "gunicorn", "20.1").unwrap(),
            [
                "setuptools (>=3.0)",
                "gevent (>=1.4.0) ; extra == 'gevent'",
                "x; python_version < '3.8'"
            ]
        );
        let spaced = "Name: parent\nVersion: 1\nSummary: example\n \t\nRequires-Dist: leaf==1\n";
        assert_eq!(
            requires_dist(spaced.as_bytes(), &sha(spaced), "parent", "1").unwrap(),
            ["leaf==1"]
        );
        let none = "Name: Six\nVersion: 1.16.0\n";
        assert!(requires_dist(none.as_bytes(), &sha(none), "six", "1.16.0")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn refuses_unverified_or_mismatched_metadata() {
        let body = "Name: p\nVersion: 1\nRequires-Dist: q\n";
        assert!(requires_dist(body.as_bytes(), H, "p", "1").is_err());
        assert!(requires_dist(body.as_bytes(), &sha(body), "other", "1").is_err());
        assert!(requires_dist(body.as_bytes(), &sha(body), "p", "2").is_err());
        for bad in ["Version: 1\n", "Name: p\n", " cont\nName: p\n", "Name p\n"] {
            assert!(
                requires_dist(bad.as_bytes(), &sha(bad), "p", "1").is_err(),
                "{bad:?}"
            );
        }
        for suffix in [
            "Name: p",
            "name: other",
            "Version: 2",
            "VERSION: 1",
            "Requires-Dist:",
            "Requires-Dist :",
            "Requires Dist: q",
            ": missing",
            "X Test: a",
            "Missing colon",
        ] {
            let bad = format!("{body}{suffix}\n");
            assert!(
                requires_dist(bad.as_bytes(), &sha(&bad), "p", "1").is_err(),
                "{suffix:?}"
            );
        }
        let binary = [0xff, 0xfe];
        let digest: String = Sha256::digest(binary)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(requires_dist(&binary, &digest, "p", "1").is_err());
    }
}
