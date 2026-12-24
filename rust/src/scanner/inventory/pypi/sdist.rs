//! Some older source distributions carry their published requirements only in
//! setuptools' .egg-info. Treat them as registry metadata, never build a wheel
//! or run setup.py to try to infer a particular installation.
use std::io::Read;

use pep508_rs::{Requirement, VersionOrUrl};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{osv_name, same_pypi_release, MAX_EDGES, MAX_RELEASE};

const EXPANDED_LIMIT: u64 = 8 << 20;
const METADATA_LIMIT: u64 = 128 << 10;

#[derive(Deserialize)]
struct Document {
    urls: Vec<File>,
}
#[derive(Deserialize)]
struct File {
    filename: String,
    packagetype: String,
    yanked: bool,
    size: u64,
    url: String,
    digests: Digests,
}
#[derive(Deserialize)]
struct Digests {
    sha256: String,
}

/// A single non-yanked source file only. Never make a failed wheel verification
/// look complete by quietly using a different distribution.
pub(super) fn dependencies(
    body: &[u8],
    name: &str,
    version: &str,
    download: impl FnOnce(&str) -> Option<Vec<u8>>,
) -> Option<Vec<String>> {
    let doc: Document = serde_json::from_slice(body).ok()?;
    let [file] = doc.urls.as_slice() else {
        return None;
    };
    let root = file.filename.strip_suffix(".tar.gz")?;
    let dist = root.strip_suffix(version)?.strip_suffix('-')?;
    let url = file
        .url
        .strip_prefix("https://files.pythonhosted.org/packages/")?;
    if file.packagetype != "sdist"
        || file.yanked
        || !(1..=MAX_RELEASE).contains(&file.size)
        || !url
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/-._+".contains(&c))
        || url
            .split('/')
            .any(|segment| matches!(segment, "" | "." | ".."))
        || url.rsplit('/').next()? != file.filename
        || osv_name("PyPI", dist) != name
        || file.digests.sha256.len() != 64
        || !file.digests.sha256.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    let wire = download(&file.url)?;
    if wire.len() as u64 != file.size
        || !format!("{:x}", Sha256::digest(&wire)).eq_ignore_ascii_case(&file.digests.sha256)
    {
        return None;
    }
    let mut bytes = Vec::new();
    flate2::read::MultiGzDecoder::new(&wire[..])
        .take(EXPANDED_LIMIT + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > EXPANDED_LIMIT || !bytes.ends_with(&[0; 1024]) {
        return None;
    }
    metadata(&bytes, root, name, version)
}

fn metadata(bytes: &[u8], root: &str, name: &str, version: &str) -> Option<Vec<String>> {
    let mut archive = tar::Archive::new(bytes);
    archive.set_ignore_zeros(true);
    let mut info = None;
    let mut egg_info = None;
    let mut requirements = None;
    let mut egg_dir = None;
    for (index, entry) in archive.entries().ok()?.enumerate() {
        let mut entry = entry.ok()?;
        let kind = entry.header().entry_type();
        let path = entry.path_bytes();
        let path = std::str::from_utf8(&path).ok()?.trim_end_matches('/');
        let mut parts = path.split('/');
        if index >= 4096
            || path.contains(['\\', '\0'])
            || parts.next()? != root
            || parts.clone().any(|part| matches!(part, "" | "." | ".."))
        {
            return None;
        }
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() {
            return None;
        }
        let first = parts.next()?;
        let target = if first == "PKG-INFO" {
            &mut info
        } else if let Some(project) = first.strip_suffix(".egg-info") {
            if osv_name("PyPI", project) != name
                || egg_dir.get_or_insert_with(|| first.to_owned()) != first
            {
                return None;
            }
            match parts.next()? {
                "PKG-INFO" => &mut egg_info,
                "requires.txt" => &mut requirements,
                _ => continue,
            }
        } else {
            continue;
        };
        if parts.next().is_some() || target.is_some() || entry.size() > METADATA_LIMIT {
            return None;
        }
        let mut text = String::new();
        entry.read_to_string(&mut text).ok()?;
        *target = Some(text);
    }
    let info = info?;
    if info != egg_info? || !identity(&info, name, version) {
        return None;
    }
    let mut deps = Vec::new();
    for line in requirements?
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        // Section headers in requires.txt introduce extras or environment
        // conditions. Don't flatten them into unconditional dependencies.
        if line.starts_with('[') || line.len() > 4096 || deps.len() >= MAX_EDGES {
            return None;
        }
        let req: Requirement = line.parse().ok()?;
        if req.marker.contents().is_some()
            || matches!(req.version_or_url, Some(VersionOrUrl::Url(_)))
        {
            return None;
        }
        deps.push(line.to_owned());
    }
    (!deps.is_empty()).then_some(deps)
}

fn identity(info: &str, name: &str, version: &str) -> bool {
    let (mut project, mut release, mut format) = (None, None, None);
    for line in info.lines().take_while(|l| !l.is_empty()) {
        let Some((k, v)) = line.split_once(':') else {
            return false;
        };
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_graphic()) {
            return false;
        }
        let field = match k.to_ascii_lowercase().as_str() {
            "name" => &mut project,
            "version" => &mut release,
            "metadata-version" => &mut format,
            "dynamic" | "requires-dist" | "requires" | "provides-extra" => return false,
            _ => continue,
        };
        if field.replace(v.trim()).is_some() {
            return false;
        }
    }
    matches!(format, Some("1.0" | "1.1" | "1.2" | "2.0" | "2.1"))
        && project.is_some_and(|n| osv_name("PyPI", n) == name)
        && release.is_some_and(|v| same_pypi_release(v, version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use serde_json::{json, Value};
    use std::io::Write;

    const INFO: &str = "Metadata-Version: 2.1\nName: my_lib\nVersion: 1.0\n\nSummary\n";
    const DEPS: &str = "other>=1.2\nthird[extra]\n";

    fn fixture(top: &str, egg: &str, req: &str, extra: Option<(&str, &str)>) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (name, body) in [
            ("PKG-INFO", top),
            ("my_lib.egg-info/PKG-INFO", egg),
            ("my_lib.egg-info/requires.txt", req),
        ]
        .into_iter()
        .chain(extra)
        {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, format!("my-lib-1.0/{name}"), body.as_bytes())
                .unwrap();
        }
        compress(&tar.into_inner().unwrap())
    }

    fn compress(bytes: &[u8]) -> Vec<u8> {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
        gzip.write_all(bytes).unwrap();
        gzip.finish().unwrap()
    }
    fn file(bytes: &[u8]) -> Value {
        json!({"packagetype":"sdist","yanked":false,"filename":"my-lib-1.0.tar.gz","url":"https://files.pythonhosted.org/packages/ab/my-lib-1.0.tar.gz","size":bytes.len(),"digests":{"sha256":format!("{:x}",Sha256::digest(bytes))}})
    }
    fn check(bytes: &[u8]) -> Option<Vec<String>> {
        let doc = json!({"urls":[file(bytes)]});
        dependencies(doc.to_string().as_bytes(), "my-lib", "1.0", |_| {
            Some(bytes.to_vec())
        })
    }

    #[test]
    fn source_lookup_uses_the_release_reader_and_preserves_gaps() {
        let bytes = fixture(INFO, INFO, DEPS, None);
        let mut doc = json!({
            "info":{"name":"my-lib", "version":"1.0","requires_dist":null},
            "urls":[file(&bytes)]
        });
        let parse = |doc: &Value, download: fn(&str) -> Result<Vec<u8>, String>| {
            super::super::Registry::parse_release(
                "my-lib",
                "1.0",
                doc.to_string().as_bytes(),
                download,
            )
            .unwrap()
            .requires_dist
        };
        assert_eq!(
            parse(&doc, |url| {
                assert_eq!(
                    url,
                    "https://files.pythonhosted.org/packages/ab/my-lib-1.0.tar.gz"
                );
                Ok(fixture(INFO, INFO, DEPS, None))
            })
            .unwrap(),
            ["other>=1.2", "third[extra]"]
        );
        assert_eq!(
            parse(&doc, |_| Err("request budget exhausted".into())),
            None
        );
        let no_request =
            |_: &str| -> Result<Vec<u8>, String> { panic!("unexpected archive request") };
        doc["info"]["requires_dist"] = json!([]);
        assert_eq!(parse(&doc, no_request), Some(vec![]));
        doc["info"]["requires_dist"] = json!(["existing"]);
        assert_eq!(parse(&doc, no_request).unwrap(), ["existing"]);
        doc["info"]["requires_dist"] = Value::Null;
        let mut wheel = file(&bytes);
        wheel["packagetype"] = json!("bdist_wheel");
        doc["urls"] = json!([file(&bytes), wheel]);
        assert_eq!(parse(&doc, no_request), None);
    }

    #[test]
    fn reads_only_matching_published_requirements() {
        let bytes = fixture(INFO, INFO, DEPS, None);
        assert_eq!(check(&bytes).unwrap(), vec!["other>=1.2", "third[extra]"]);
        let doc = json!({"urls":[file(&bytes)]}).to_string();
        let try_read = |wire| dependencies(doc.as_bytes(), "my-lib", "1.0", |_| wire);
        assert!(try_read(None).is_none());
        let mut changed = bytes.clone();
        changed[4] ^= 1; // valid gzip with a different timestamp
        assert!(try_read(Some(changed)).is_none());
        assert!(check(&bytes[..bytes.len() - 1]).is_none());
        assert!(check(&compress(&vec![0; EXPANDED_LIMIT as usize + 1])).is_none());
    }

    #[test]
    fn skips_wheels_mixed_files_and_unverifiable_sources_before_download() {
        let f = file(&fixture(INFO, INFO, DEPS, None));
        let mut cases = vec![json!([]), json!([f, f])];
        for (k, v) in [
            ("packagetype", json!("bdist_wheel")),
            ("yanked", json!(true)),
            ("size", json!(MAX_RELEASE + 1)),
            ("digests", json!({"sha256":"bad"})),
            ("filename", json!("other-1.0.tar.gz")),
            (
                "url",
                json!(
                    "https://files.pythonhosted.org@example.invalid/packages/ab/my-lib-1.0.tar.gz"
                ),
            ),
            (
                "url",
                json!("https://files.pythonhosted.org/packages/../my-lib-1.0.tar.gz"),
            ),
            (
                "url",
                json!("https://files.pythonhosted.org/packages/ab/my-lib-1.0.tar.gz?x"),
            ),
        ] {
            let mut bad = f.clone();
            bad[k] = v;
            cases.push(json!([bad]));
        }
        for files in cases {
            assert!(dependencies(
                json!({"urls":files}).to_string().as_bytes(),
                "my-lib",
                "1.0",
                |_| panic!("unexpected request")
            )
            .is_none());
        }
    }

    #[test]
    fn ambiguous_metadata_never_becomes_an_empty_list() {
        for (a, b) in [
            ("my_lib", "some_other"),
            ("1.0", "1.1"),
            ("2.1", "2.2"),
            ("Name:", "Dynamic: Requires-Dist\nName:"),
            ("Name:", "Name: my_lib\nName:"),
            ("Name:", "Requires-Dist: other\nName:"),
        ] {
            let bad = INFO.replace(a, b);
            assert!(check(&fixture(&bad, &bad, DEPS, None)).is_none());
            assert!(check(&fixture(INFO, &bad, DEPS, None)).is_none());
        }
        for req in [
            "",
            "bad @ https://example.invalid/dep.whl",
            "bad>=",
            "conditional; python_version < '3.9'",
            "optional; extra == 'docs'",
            "x\n[test]\ny",
            "a\n[:python_version<'3.8']\nx",
            "-r other.txt",
        ] {
            assert!(check(&fixture(INFO, INFO, req, None)).is_none(), "{req}");
        }
        for file in [
            "my_lib.egg-info/requires.txt",
            "PKG-INFO",
            "other.egg-info/requires.txt",
        ] {
            assert!(check(&fixture(INFO, INFO, DEPS, Some((file, DEPS)))).is_none());
        }
    }
}
