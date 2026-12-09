// Only registry releases are looked up by name. The project itself and its workspace members
// are first-party code, skipped; any other local folder, a VCS checkout or an archive is one
// uncheckable entry. A same-named public package is someone else's, so looking one of these
// up would report its advisories against the project (a false finding).
use serde_json::Value;
use std::{fs, process::Command};

fn inventory(files: &[(&str, &str)]) -> (i32, Value) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    for (name, text) in files {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(temp.path().join("state"))
        .args(["inventory", "--root"])
        .arg(&root)
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

fn packages(data: &Value) -> Vec<String> {
    let mut list: Vec<String> = data["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| format!("{}:{}@{}", p["ecosystem"], p["name"], p["version"]).replace('"', ""))
        .collect();
    list.sort();
    list
}

/// The files read completely, listing exactly `expected`.
fn checked(files: &[(&str, &str)], expected: &[&str]) {
    let (code, data) = inventory(files);
    assert_eq!(code, 0, "{data}");
    assert_eq!(data["status"], "complete", "{data}");
    assert_eq!(packages(&data), expected, "{data}");
}

/// `expected` listed, plus an uncheckable entry naming `source`; never a lookup of it.
fn unchecked(files: &[(&str, &str)], expected: &[&str], source: &str) {
    let (code, data) = inventory(files);
    assert_eq!(code, 2, "{data}");
    assert_eq!(data["status"], "unknown", "{data}");
    assert_eq!(packages(&data), expected, "{data}");
    assert!(
        data["errors"].to_string().contains(source),
        "{source}: {data}"
    );
}

const CRATES: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn cargo_lock(extra: &str) -> String {
    format!("version = 4\n\n[[package]]\nname = \"time\"\nversion = \"0.1.0\"\ndependencies = [\n \"smallvec\",\n]\n\n[[package]]\nname = \"smallvec\"\nversion = \"0.6.0\"\n{extra}")
}

#[test]
fn cargo_root_and_path_crates_are_never_looked_up() {
    let manifest = "[package]\nname = \"time\"\nversion = \"0.1.0\"\n[dependencies]\nsmallvec = { path = \"vendor/smallvec\" }\n";
    // Root crate named like a vulnerable public crate, alone.
    checked(
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"time\"\nversion = \"0.1.0\"\n",
            ),
            (
                "Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"time\"\nversion = \"0.1.0\"\n",
            ),
        ],
        &[],
    );
    // A path crate that is not a workspace member (a vendored copy) is never looked up and
    // never skipped: it is uncheckable.
    let vendored = "a path crate that is not the root package or a workspace member";
    unchecked(
        &[("Cargo.toml", manifest), ("Cargo.lock", &cargo_lock(""))],
        &[],
        vendored,
    );
    // A registry crate beside them is still checked, from either crates.io index.
    for index in [CRATES, "sparse+https://index.crates.io/"] {
        let lock = format!(
            "{}\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"{index}\"\n",
            cargo_lock("")
        );
        unchecked(
            &[("Cargo.toml", manifest), ("Cargo.lock", &lock)],
            &["crates.io:serde@1.0.0"],
            vendored,
        );
    }
    // A git crate or another registry's crate is not a crates.io release.
    for (source, named) in [
        (
            "git+https://github.com/servo/rust-smallvec#0123456789abcdef0123456789abcdef01234567",
            "git+https://github.com/servo/rust-smallvec",
        ),
        (
            "git+https://github.com/servo/rust-smallvec?branch=main#0123456789abcdef0123456789abcdef01234567",
            "git+https://github.com/servo/rust-smallvec?branch=main",
        ),
        ("registry+https://my-intranet:8080/git/index", "my-intranet"),
        ("sparse+https://cargo.cloudsmith.io/acme/crates/", "cloudsmith"),
    ] {
        let lock = cargo_lock(&format!("source = \"{source}\"\n"));
        unchecked(&[("Cargo.toml", manifest), ("Cargo.lock", &lock)], &[], named);
    }
}

const SERDE: &str = "\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

/// A Cargo.lock with the crates.io `serde` and path crates `time` and `smallvec`.
fn cargo_serde(smallvec: &str) -> String {
    format!("{}{SERDE}", cargo_lock(smallvec))
}

#[test]
fn cargo_path_crates_are_first_party_only_as_the_root_or_a_proven_workspace_member() {
    let member = |name: &str, v: &str| format!("[package]\nname = \"{name}\"\nversion = \"{v}\"\n");
    let (time, smallvec) = (member("time", "0.1.0"), member("smallvec", "0.6.0"));
    // Root package plus a member, members as a literal folder or one trailing `*`.
    for members in [
        r#"["crates/smallvec"]"#,
        r#"["crates/*"]"#,
        r#"["./crates/*/"]"#,
        r#"["crates/smallvec/"]"#,
    ] {
        let root = format!("{time}[workspace]\nmembers = {members}\n");
        checked(
            &[
                ("Cargo.toml", &root),
                ("crates/smallvec/Cargo.toml", &smallvec),
                ("Cargo.lock", &cargo_serde("")),
            ],
            &["crates.io:serde@1.0.0"],
        );
    }
    // A virtual workspace: both crates are members.
    checked(
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"time\", \"libs/*\"]\n",
            ),
            ("time/Cargo.toml", &time),
            ("libs/smallvec/Cargo.toml", &smallvec),
            ("Cargo.lock", &cargo_serde("")),
        ],
        &["crates.io:serde@1.0.0"],
    );
    let not_member = "not the root package or a workspace member";
    let pattern = "workspace pattern Vorda does not match";
    let exclude = "[workspace] exclude list";
    for (files, named) in [
        // A `[patch]` copy in vendor/ and a path crate outside the project. Cargo.lock
        // records no path, so both look the same: a path crate no member declares.
        (
            vec![
                ("Cargo.toml", "[package]\nname = \"time\"\nversion = \"0.1.0\"\n[dependencies]\nsmallvec = \"0.6\"\n[patch.crates-io]\nsmallvec = { path = \"vendor/smallvec\" }\n".to_string()),
                ("vendor/smallvec/Cargo.toml", smallvec.clone()),
            ],
            not_member,
        ),
        (
            vec![("Cargo.toml", "[package]\nname = \"time\"\nversion = \"0.1.0\"\n[dependencies]\nsmallvec = { path = \"../smallvec\" }\n".to_string())],
            not_member,
        ),
        // A workspace whose members do not include the vendored folder.
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = [\"crates/*\"]\n")),
                ("vendor/smallvec/Cargo.toml", smallvec.clone()),
            ],
            not_member,
        ),
        // Any exclude list proves no member: Cargo excludes a whole subtree, which Vorda
        // does not model. The `**` + exclude case is tested below.
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/smallvec\"]\n")),
                ("crates/smallvec/Cargo.toml", smallvec.clone()),
            ],
            exclude,
        ),
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = [\"crates/smallvec\"]\nexclude = [\"vendor\"]\n")),
                ("crates/smallvec/Cargo.toml", smallvec.clone()),
            ],
            exclude,
        ),
        // A `**` member pattern, alone or with a trailing slash.
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = [\"crates/**\"]\n")),
                ("crates/smallvec/Cargo.toml", smallvec.clone()),
            ],
            pattern,
        ),
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = [\"crates/smallvec\", \"./libs/**/\"]\n")),
                ("crates/smallvec/Cargo.toml", smallvec.clone()),
            ],
            pattern,
        ),
        // Patterns the workspace-member check does not match against disk, and a wildcard exclude.
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = [\"crates/small*\"]\n")),
                ("crates/smallvec/Cargo.toml", smallvec.clone()),
            ],
            pattern,
        ),
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = [\"crates/*/sub\"]\n")),
                ("crates/smallvec/sub/Cargo.toml", smallvec.clone()),
            ],
            pattern,
        ),
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/x*\"]\n")),
                ("crates/smallvec/Cargo.toml", smallvec.clone()),
            ],
            exclude,
        ),
        // A wildcard exclude is refused too, even one that reaches no member.
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"vendor/*\"]\n")),
                ("crates/smallvec/Cargo.toml", smallvec.clone()),
            ],
            exclude,
        ),
        // Unreadable workspace tables or manifests.
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = \"crates/*\"\n")),
                ("crates/smallvec/Cargo.toml", smallvec.clone()),
            ],
            "[workspace] table Vorda cannot read",
        ),
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = [\"crates/*\"]\n")),
                ("crates/smallvec/Cargo.toml", "[package]\nversion = \"0.1.0\"\n".into()),
            ],
            "no readable [package] name",
        ),
        (
            vec![
                ("Cargo.toml", format!("{time}[workspace]\nmembers = [\"crates/*\"]\n")),
                ("crates/smallvec/Cargo.toml", smallvec.clone()),
                ("crates/other/Cargo.toml", smallvec.clone()),
            ],
            "two workspace crates are named smallvec",
        ),
        (vec![], "no readable Cargo.toml beside it"),
        (vec![("Cargo.toml", "[package\n".to_string())], "no readable Cargo.toml beside it"),
    ] {
        let lock = cargo_serde("");
        let mut all: Vec<(&str, &str)> = files.iter().map(|(n, t)| (*n, t.as_str())).collect();
        all.push(("Cargo.lock", &lock));
        unchecked(&all, &["crates.io:serde@1.0.0"], named);
    }
    // Two path crates sharing a member's name cannot be told apart.
    let lock = format!(
        "{}\n[[package]]\nname = \"smallvec\"\nversion = \"0.5.0\"\n",
        cargo_serde("")
    );
    unchecked(
        &[
            (
                "Cargo.toml",
                &format!("{time}[workspace]\nmembers = [\"crates/*\"]\n"),
            ),
            ("crates/smallvec/Cargo.toml", &smallvec),
            ("Cargo.lock", &lock),
        ],
        &["crates.io:serde@1.0.0"],
        "another path crate shares",
    );
    // A `source` that is not a string is not a path crate.
    for source in [
        "1",
        "123",
        "{ registry = \"x\" }",
        "{ git = \"https://github.com/a/b\" }",
        "[]",
        "true",
    ] {
        let lock = cargo_serde(&format!("source = {source}\n"));
        unchecked(
            &[
                (
                    "Cargo.toml",
                    &format!("{time}[workspace]\nmembers = [\"crates/*\"]\n"),
                ),
                ("crates/smallvec/Cargo.toml", &smallvec),
                ("Cargo.lock", &lock),
            ],
            &["crates.io:serde@1.0.0"],
            "a source Vorda cannot read",
        );
    }
}

const GEM_TAIL: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack!\n  rake\n\nBUNDLED WITH\n   2.5.22\n";

#[test]
fn a_gemspec_project_and_non_registry_gems_are_never_looked_up() {
    let gemfile = "source \"https://rubygems.org\"\ngemspec\n";
    for remote in [".", "./"] {
        let lock = format!(
            "PATH\n  remote: {remote}\n  specs:\n    rack (1.0.0)\n      rake (>= 0)\n\n{GEM_TAIL}"
        );
        checked(
            &[("Gemfile", gemfile), ("Gemfile.lock", &lock)],
            &["RubyGems:rake@13.0.0"],
        );
    }
    for (section, named) in [
        ("PATH\n  remote: vendor/rack\n  specs:\n    rack (1.0.0)\n", "file:vendor/rack"),
        ("PATH\n  remote: ../rack\n  specs:\n    rack (1.0.0)\n", "file:../rack"),
        (
            "GIT\n  remote: https://github.com/rack/rack\n  revision: 0123456789abcdef0123456789abcdef01234567\n  specs:\n    rack (1.0.0)\n",
            "git:https://github.com/rack/rack",
        ),
        (
            "PLUGIN SOURCE\n  remote: https://example.invalid/\n  type: custom\n  specs:\n    rack (1.0.0)\n",
            "PLUGIN SOURCE",
        ),
        // Only `remote: .` is the root.
        ("PATH\n  specs:\n    rack (1.0.0)\n", "PATH with no remote"),
        ("PATH\n  remote: /\n  specs:\n    rack (1.0.0)\n", "file:/"),
        ("PATH\n  remote: ///\n  specs:\n    rack (1.0.0)\n", "file:///"),
        ("PATH\n  remote: /srv/app\n  specs:\n    rack (1.0.0)\n", "file:/srv/app"),
        ("PATH\n  remote: ..\n  specs:\n    rack (1.0.0)\n", "file:.."),
        ("PATH\n  remote: .vendor\n  specs:\n    rack (1.0.0)\n", "file:.vendor"),
    ] {
        let lock = format!("{section}\n{GEM_TAIL}");
        unchecked(&[("Gemfile", gemfile), ("Gemfile.lock", &lock)], &["RubyGems:rake@13.0.0"], named);
    }
}

fn berry(blocks: &[(&str, &str, &str)]) -> String {
    let mut text = "__metadata:\n  version: 8\n  cacheKey: 10c0\n".to_string();
    for (key, version, resolution) in blocks {
        text.push_str(&format!("\n\"{key}\":\n  version: {version}\n  resolution: \"{resolution}\"\n  languageName: node\n  linkType: hard\n"));
    }
    text
}

#[test]
fn yarn_berry_workspaces_and_local_sources_are_never_looked_up() {
    let manifest =
        r#"{"name":"lodash","workspaces":["packages/*"],"dependencies":{"left-pad":"1.3.0"}}"#;
    let member = r#"{"name":"minimist","version":"0.0.8"}"#;
    let root = (
        "lodash@workspace:.",
        "0.0.0-use.local",
        "lodash@workspace:.",
    );
    let ws = (
        "minimist@workspace:packages/minimist",
        "0.0.0-use.local",
        "minimist@workspace:packages/minimist",
    );
    let pad = ("left-pad@npm:1.3.0", "1.3.0", "left-pad@npm:1.3.0");
    let check = |blocks: &[(&str, &str, &str)], expected: &[&str]| {
        let lock = berry(blocks);
        let files = [
            ("package.json", manifest),
            ("packages/minimist/package.json", member),
            ("yarn.lock", &lock),
        ];
        checked(&files, expected);
    };
    let uncheck = |blocks: &[(&str, &str, &str)], named: &str| {
        let lock = berry(blocks);
        let files = [
            ("package.json", manifest),
            ("packages/minimist/package.json", member),
            ("yarn.lock", &lock),
        ];
        unchecked(&files, &["npm:left-pad@1.3.0"], named);
    };
    check(&[root, ws, pad], &["npm:left-pad@1.3.0"]);
    // Scoped workspace and a patched registry package (still the registry release).
    check(
        &[
            ("@acme/app@workspace:apps/app", "0.0.0-use.local", "@acme/app@workspace:apps/app"),
            root,
            (
                "left-pad@patch:left-pad@npm%3A1.3.0#~/.yarn/patches/left-pad.patch",
                "1.3.0",
                "left-pad@patch:left-pad@npm%3A1.3.0#~/.yarn/patches/left-pad.patch::version=1.3.0&hash=0",
            ),
        ],
        &["npm:left-pad@1.3.0"],
    );
    for (block, named) in [
        (
            ("x@workspace:../x", "0.0.0-use.local", "x@workspace:../x"),
            "(outside the project)",
        ),
        (
            (
                "x@portal:./vendor/x",
                "0.0.0-use.local",
                "x@portal:./vendor/x::locator=lodash%40workspace%3A.",
            ),
            "portal:./vendor/x",
        ),
        (
            (
                "x@link:./vendor/x",
                "0.0.0-use.local",
                "x@link:./vendor/x::locator=lodash%40workspace%3A.",
            ),
            "link:./vendor/x",
        ),
        (
            (
                "x@file:./x.tgz",
                "1.0.0",
                "x@file:./x.tgz::locator=lodash%40workspace%3A.",
            ),
            "file:./x.tgz",
        ),
        (
            (
                "x@https://github.com/a/x.git#commit=0123456789abcdef",
                "1.0.0",
                "x@https://github.com/a/x.git#commit=0123456789abcdef",
            ),
            "x.git#commit=",
        ),
        (
            (
                "x@git+ssh://git@github.com/a/x.git",
                "1.0.0",
                "x@git+ssh://git@github.com/a/x.git#commit=0123",
            ),
            "git+ssh",
        ),
        (
            (
                "@acme/x@github:a/x",
                "1.0.0",
                "@acme/x@github:a/x#commit=0123",
            ),
            "github:a/x",
        ),
    ] {
        uncheck(&[root, pad, block], named);
    }
}

#[test]
fn poetry_uv_and_pylock_local_and_vcs_sources_are_never_looked_up() {
    let pyproject =
        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"django\"]\n";
    let poetry = |source: &str| {
        format!("[[package]]\nname = \"django\"\nversion = \"1.0\"\ndescription = \"\"\noptional = false\npython-versions = \"*\"\nfiles = []\n{source}\n[metadata]\nlock-version = \"2.1\"\npython-versions = \"*\"\ncontent-hash = \"0\"\n")
    };
    // Poetry has no workspaces and never lists the root: a path package, even inside the
    // project (such as a vendored `requests`), is never proven first-party.
    let six = "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\ndescription = \"\"\noptional = false\npython-versions = \"*\"\nfiles = []\n\n";
    for url in ["libs/django", "./libs/django", "vendor/requests", "."] {
        let lock = format!(
            "{six}{}",
            poetry(&format!(
                "\n[package.source]\ntype = \"directory\"\nurl = \"{url}\"\n"
            ))
        );
        unchecked(
            &[("pyproject.toml", pyproject), ("poetry.lock", &lock)],
            &["PyPI:six@1.16.0"],
            &format!("directory:{url}"),
        );
    }
    // A missing, empty or unknown source is not a registry release.
    for (source, named) in [
        ("\n[package.source]\ntype = \"directory\"\n", "directory"),
        (
            "\n[package.source]\ntype = \"directory\"\nurl = \"\"\n",
            "directory:",
        ),
        (
            "\n[package.source]\nurl = \"https://github.com/django/django\"\n",
            "a source Vorda cannot read",
        ),
        (
            "\n[package.source]\ntype = \"hg\"\nurl = \"https://example.invalid/django\"\n",
            "hg:https://example.invalid/django",
        ),
        (
            "\n[package.source]\ntype = 1\nurl = \"https://pypi.org/simple\"\n",
            "a source Vorda cannot read",
        ),
        (
            "\n[package.source]\ntype = \"legacy\"\nurl = \"../wheels\"\n",
            "legacy:../wheels",
        ),
        ("\n[package.source]\ntype = \"legacy\"\n", "legacy"),
    ] {
        let lock = format!("{six}{}", poetry(source));
        unchecked(
            &[("pyproject.toml", pyproject), ("poetry.lock", &lock)],
            &["PyPI:six@1.16.0"],
            named,
        );
    }
    let lock = format!("{six}{}", poetry("")).replace(
        "[[package]]\nname = \"django\"",
        "[[package]]\nsource = \"git+https://github.com/django/django\"\nname = \"django\"",
    );
    unchecked(
        &[("pyproject.toml", pyproject), ("poetry.lock", &lock)],
        &["PyPI:six@1.16.0"],
        "a source Vorda cannot read",
    );
    // Outside the project it is not the monorepo's code: uncheckable, even beside a registry
    // package (without one, the lock would be first-party-only and unknown anyway).
    for url in ["../django", "../../shared/django", "/opt/django"] {
        let lock = format!(
            "{six}{}",
            poetry(&format!(
                "\n[package.source]\ntype = \"directory\"\nurl = \"{url}\"\n"
            ))
        );
        unchecked(
            &[("pyproject.toml", pyproject), ("poetry.lock", &lock)],
            &["PyPI:six@1.16.0"],
            url,
        );
    }
    checked(
        &[("pyproject.toml", pyproject), ("poetry.lock", &poetry(""))],
        &["PyPI:django@1.0"],
    );
    checked(
        &[("pyproject.toml", pyproject), ("poetry.lock", &poetry("\n[package.source]\ntype = \"legacy\"\nurl = \"https://pypi.example.invalid/simple\"\nreference = \"mirror\"\n"))],
        &["PyPI:django@1.0"],
    );
    for (kind, url) in [
        ("directory", "../django"),
        ("git", "https://github.com/django/django"),
        ("file", "dist/django-1.0.tar.gz"),
        ("url", "https://example.invalid/django-1.0.tar.gz"),
    ] {
        let lock = poetry(&format!(
            "\n[package.source]\ntype = \"{kind}\"\nurl = \"{url}\"\n"
        ));
        unchecked(
            &[("pyproject.toml", pyproject), ("poetry.lock", &lock)],
            &[],
            url,
        );
    }
    let uv = |source: &str| {
        format!("version = 1\nrevision = 3\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\n\n[[package]]\nname = \"django\"\nversion = \"1.0\"\nsource = {{ {source} }}\n")
    };
    checked(
        &[
            ("pyproject.toml", pyproject),
            ("uv.lock", &uv("registry = \"https://pypi.org/simple\"")),
        ],
        &["PyPI:django@1.0"],
    );
    for (source, named) in [
        ("directory = \"libs/django\"", "file:libs/django"),
        ("editable = \"libs/django\"", "file:libs/django"),
        (
            "git = \"https://github.com/django/django?rev=main#0123\"",
            "git:https://github.com/django/django",
        ),
        (
            "url = \"https://example.invalid/django-1.0.tar.gz\"",
            "url:https://example.invalid",
        ),
        (
            "path = \"dist/django-1.0-py3-none-any.whl\"",
            "path:dist/django",
        ),
    ] {
        unchecked(
            &[("pyproject.toml", pyproject), ("uv.lock", &uv(source))],
            &[],
            named,
        );
    }
    // Non-registry sources and uv's own `find-links` folder: only an `http(s)` index is a registry.
    checked(
        &[
            ("pyproject.toml", pyproject),
            (
                "uv.lock",
                &uv("registry = \"https://download.pytorch.org/whl/cpu\""),
            ),
        ],
        &["PyPI:django@1.0"],
    );
    for (source, named) in [
        ("registry = \"../wheels\"", "registry:../wheels"),
        ("registry = \"wheels\"", "registry:wheels"),
        ("flat = \"./wheels\"", "flat:./wheels"),
        (
            "hg = \"https://example.invalid/django\"",
            "hg:https://example.invalid/django",
        ),
        ("git = 123", "a source Vorda cannot read"),
        ("editable = 1", "a source Vorda cannot read"),
        ("", "a source Vorda cannot read"),
        (
            "registry = \"https://pypi.org/simple\", extra = \"x\"",
            "registry:https://pypi.org/simple",
        ),
        ("editable = \"\"", "file:"),
    ] {
        unchecked(
            &[("pyproject.toml", pyproject), ("uv.lock", &uv(source))],
            &[],
            named,
        );
    }
    for source in ["\"git+https://github.com/django/django\"", "1"] {
        let lock = uv("registry = \"https://pypi.org/simple\"").replace(
            "source = { registry = \"https://pypi.org/simple\" }",
            &format!("source = {source}"),
        );
        unchecked(
            &[("pyproject.toml", pyproject), ("uv.lock", &lock)],
            &[],
            "a source Vorda cannot read",
        );
    }
    let lock = uv("registry = \"https://pypi.org/simple\"")
        .replace("source = { registry = \"https://pypi.org/simple\" }\n", "");
    unchecked(
        &[("pyproject.toml", pyproject), ("uv.lock", &lock)],
        &[],
        "a source Vorda cannot read",
    );
    // An empty directory path is not the root.
    for path in ["", " "] {
        let lock = format!("lock-version = \"1.0\"\ncreated-by = \"pip\"\n\n[[packages]]\nname = \"six\"\nversion = \"1.16.0\"\n\n[[packages]]\nname = \"django\"\ndirectory = {{ path = \"{path}\" }}\n");
        unchecked(
            &[("pyproject.toml", pyproject), ("pylock.toml", &lock)],
            &["PyPI:six@1.16.0"],
            &format!("file:{path}"),
        );
    }
    let pylock = "lock-version = \"1.0\"\ncreated-by = \"pip\"\n\n[[packages]]\nname = \"django\"\nversion = \"1.0\"\ndirectory = { path = \"libs/django\" }\n";
    unchecked(
        &[("pyproject.toml", pyproject), ("pylock.toml", pylock)],
        &[],
        "file:libs/django",
    );
}

#[test]
fn composer_path_and_npm_vcs_packages_are_never_looked_up() {
    let composer = r#"{"require":{"symfony/http-kernel":"*","monolog/monolog":"^3"}}"#;
    let monolog = r#"{"name":"monolog/monolog","version":"3.0.0","dist":{"type":"zip","url":"https://api.github.com/repos/Seldaek/monolog/zipball/abc"},"source":{"type":"git","url":"https://github.com/Seldaek/monolog.git","reference":"abc"}}"#;
    for url in ["packages/http-kernel", "../http-kernel"] {
        let lock = format!(
            r#"{{"packages":[{monolog},{{"name":"symfony/http-kernel","version":"2.0.0","dist":{{"type":"path","url":"{url}","reference":"abc"}}}}],"packages-dev":[]}}"#
        );
        unchecked(
            &[("composer.json", composer), ("composer.lock", &lock)],
            &["Packagist:monolog/monolog@3.0.0"],
            &format!("file:{url}"),
        );
    }
    let manifest = r#"{"name":"demo","dependencies":{"lodash":"*","left-pad":"1.3.0"}}"#;
    let npm = |resolved: &str| {
        format!(
            r#"{{"lockfileVersion":3,"packages":{{"":{{"name":"demo"}},"node_modules/left-pad":{{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}},"node_modules/lodash":{{"version":"4.0.0","resolved":"{resolved}"}}}}}}"#
        )
    };
    checked(
        &[
            ("package.json", manifest),
            (
                "package-lock.json",
                &npm("https://registry.npmjs.org/lodash/-/lodash-4.0.0.tgz"),
            ),
        ],
        &["npm:left-pad@1.3.0", "npm:lodash@4.0.0"],
    );
    for (resolved, named) in [
        (
            "git+ssh://git@github.com/acme/lodash.git#0123456789abcdef",
            "git+ssh://git@github.com/acme/lodash.git",
        ),
        (
            "git+https://github.com/acme/lodash.git#0123",
            "git+https://github.com/acme/lodash.git",
        ),
        ("github:acme/lodash#0123", "github:acme/lodash"),
        (
            "file:vendor/lodash-4.0.0.tgz",
            "file:vendor/lodash-4.0.0.tgz",
        ),
        // Non-registry URLs: only a registry tarball is looked up.
        (
            "ssh://git@gitlab.com/acme/lodash.git#abc",
            "ssh://git@gitlab.com/acme/lodash.git",
        ),
        (
            "https://github.com/acme/lodash.git#abc123",
            "https://github.com/acme/lodash.git",
        ),
        ("gitlab:acme/lodash#abc", "gitlab:acme/lodash"),
        ("bitbucket:acme/lodash#abc", "bitbucket:acme/lodash"),
        (
            "https://codeload.github.com/acme/lodash/tar.gz/0123",
            "https://codeload.github.com/acme/lodash/tar.gz/0123",
        ),
        (
            "https://example.invalid/lodash-4.0.0.tgz",
            "https://example.invalid/lodash-4.0.0.tgz",
        ),
        ("", "Uncheckable package entry"),
    ] {
        unchecked(
            &[
                ("package.json", manifest),
                ("package-lock.json", &npm(resolved)),
            ],
            &["npm:left-pad@1.3.0"],
            named,
        );
    }
    // A registry tarball from any registry, or no `resolved` (npm's
    // `omit-lockfile-registry-resolved`), is a registry release.
    for resolved in [
        "https://registry.npmjs.org/lodash/-/lodash-4.0.0.tgz",
        "https://registry.yarnpkg.com/lodash/-/lodash-4.0.0.tgz?x=1",
        "https://artifactory.example.invalid/api/npm/npm/lodash/-/lodash-4.0.0.tgz",
    ] {
        checked(
            &[
                ("package.json", manifest),
                ("package-lock.json", &npm(resolved)),
            ],
            &["npm:left-pad@1.3.0", "npm:lodash@4.0.0"],
        );
    }
    let lock = npm("x").replace(r#","resolved":"x""#, "");
    checked(
        &[("package.json", manifest), ("package-lock.json", &lock)],
        &["npm:left-pad@1.3.0", "npm:lodash@4.0.0"],
    );
    // A `resolved` field that is not a string.
    for value in ["123", "null", "true", "{}", "[]"] {
        let lock = npm("x").replace(r#""resolved":"x""#, &format!(r#""resolved":{value}"#));
        unchecked(
            &[("package.json", manifest), ("package-lock.json", &lock)],
            &["npm:left-pad@1.3.0"],
            &format!("resolved {value}"),
        );
    }
    // A `path` package named only in `source`.
    let lock = format!(
        r#"{{"packages":[{monolog},{{"name":"symfony/http-kernel","version":"2.0.0","source":{{"type":"path","url":"packages/http-kernel","reference":"abc"}}}}],"packages-dev":[]}}"#
    );
    unchecked(
        &[("composer.json", composer), ("composer.lock", &lock)],
        &["Packagist:monolog/monolog@3.0.0"],
        "file:packages/http-kernel",
    );
}

/// A yarn v1 lock with the registry `left-pad` and one more block.
fn yarn_v1(block: &str) -> String {
    format!("# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\nleft-pad@1.3.0:\n  version \"1.3.0\"\n  resolved \"https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#5b8a3a7765dfe001261dde915589e782f8c94d1e\"\n  integrity sha512-x\n\n{block}")
}

#[test]
fn yarn_entries_are_looked_up_only_as_registry_releases() {
    let manifest = r#"{"name":"demo","dependencies":{"left-pad":"1.3.0","lodash":"*"}}"#;
    // v1: a registry tarball from any registry is a registry release.
    for resolved in [
        "https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz#abc",
        "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz",
        "https://npm.example.invalid/repository/npm/lodash/-/lodash-4.17.15.tgz",
    ] {
        let lock = yarn_v1(&format!(
            "lodash@*:\n  version \"4.17.15\"\n  resolved \"{resolved}\"\n"
        ));
        checked(
            &[("package.json", manifest), ("yarn.lock", &lock)],
            &["npm:left-pad@1.3.0", "npm:lodash@4.17.15"],
        );
    }
    // Yarn v1 git, GitHub, tarball, file or missing sources.
    for (block, named) in [
        (
            "\"lodash@https://github.com/acme/lodash.git\":\n  version \"4.17.15\"\n  resolved \"https://github.com/acme/lodash.git#0123456789abcdef\"\n",
            "https://github.com/acme/lodash.git",
        ),
        (
            "lodash@acme/lodash:\n  version \"4.17.15\"\n  resolved \"https://codeload.github.com/acme/lodash/tar.gz/0123456789abcdef\"\n",
            "https://codeload.github.com/acme/lodash/tar.gz/0123456789abcdef",
        ),
        (
            "\"lodash@git+ssh://git@github.com/acme/lodash.git\":\n  version \"4.17.15\"\n  resolved \"git+ssh://git@github.com/acme/lodash.git#0123\"\n",
            "git+ssh://git@github.com/acme/lodash.git",
        ),
        (
            "\"lodash@https://example.invalid/lodash-4.17.15.tgz\":\n  version \"4.17.15\"\n  resolved \"https://example.invalid/lodash-4.17.15.tgz#abc\"\n",
            "https://example.invalid/lodash-4.17.15.tgz",
        ),
        (
            "\"lodash@file:./vendor/lodash\":\n  version \"4.17.15\"\n",
            "an entry with no resolved URL",
        ),
        (
            "lodash@*:\n  version \"4.17.15\"\n",
            "an entry with no resolved URL",
        ),
    ] {
        unchecked(
            &[("package.json", manifest), ("yarn.lock", &yarn_v1(block))],
            &["npm:left-pad@1.3.0"],
            named,
        );
    }
    // Berry: only `npm:` (or a patch of it) is looked up; non-registry resolutions stay uncheckable.
    let root = ("demo@workspace:.", "0.0.0-use.local", "demo@workspace:.");
    let pad = ("left-pad@npm:1.3.0", "1.3.0", "left-pad@npm:1.3.0");
    let berry_files = |blocks: &[(&str, &str, &str)]| berry(blocks);
    for (block, named) in [
        (
            (
                "lodash@https://example.invalid/custom-lodash-4.17.15.tgz",
                "4.17.15",
                "lodash@https://example.invalid/custom-lodash-4.17.15.tgz",
            ),
            "https://example.invalid/custom-lodash-4.17.15.tgz",
        ),
        (
            (
                "lodash@https://github.com/acme/lodash.git#abc",
                "4.17.15",
                "lodash@https://github.com/acme/lodash.git#abc",
            ),
            "https://github.com/acme/lodash.git#abc",
        ),
        (
            ("evil@workspace:", "0.0.0-use.local", "evil@workspace:"),
            "workspace: (outside the project)",
        ),
        (
            ("lodash@npm:4.17.15", "4.17.15", "not-a-locator"),
            "an unreadable resolution not-a-locator",
        ),
        (
            ("lodash@custom:foo", "4.17.15", "lodash@custom:foo"),
            "custom:foo",
        ),
        (
            (
                "x@exec:./gen.js",
                "1.0.0",
                "x@exec:./gen.js::locator=demo%40workspace%3A.",
            ),
            "exec:./gen.js",
        ),
        (
            (
                "qs@patch:qs@https%3A//github.com/ljharb/qs.git%23commit%3Dabc#./qs.patch",
                "6.0.0",
                "qs@patch:qs@https%3A//github.com/ljharb/qs.git%23commit%3Dabc#./qs.patch::version=6.0.0&hash=0",
            ),
            "patch:qs@https%3A//github.com/ljharb/qs.git%23commit%3Dabc",
        ),
        (
            (
                "x@patch:x@file%3A./x.tgz#./x.patch",
                "1.0.0",
                "x@patch:x@file%3A./x.tgz#./x.patch::version=1.0.0&hash=0",
            ),
            "patch:x@file%3A./x.tgz",
        ),
    ] {
        unchecked(
            &[("package.json", manifest), ("yarn.lock", &berry_files(&[root, pad, block]))],
            &["npm:left-pad@1.3.0"],
            named,
        );
    }
    // A Berry block with no `resolution` line.
    let lock = format!(
        "{}\n\"lodash@workspace:packages/lodash\":\n  version: 0.0.0-use.local\n  languageName: node\n  linkType: soft\n",
        berry(&[root, pad])
    );
    unchecked(
        &[("package.json", manifest), ("yarn.lock", &lock)],
        &["npm:left-pad@1.3.0"],
        "a Berry entry with no resolution",
    );
}

/// `members = ["crates/**"]` with `exclude = ["crates/vendor"]`. Cargo excludes the
/// whole subtree, so the vendored `smallvec` is a path dependency, not a member. Main looked it
/// up (exit 3); it must be unchecked, never skipped as first-party (exit 0).
#[test]
fn a_cargo_exclude_or_double_star_member_proves_no_member() {
    let smallvec = "[package]\nname = \"smallvec\"\nversion = \"0.6.0\"\n";
    let member = "[package]\nname = \"member-a\"\nversion = \"0.1.0\"\n";
    let lock = format!("version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"smallvec\",\n]\n\n[[package]]\nname = \"member-a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"smallvec\"\nversion = \"0.6.0\"\n{SERDE}");
    for (members, exclude) in [
        (r#"["crates/**"]"#, r#"["crates/vendor"]"#),
        (r#"["crates/**"]"#, r#"["crates/vendor/"]"#),
        (r#"["crates/**"]"#, "[]"),
        (r#"["crates/*", "crates/vendor/*"]"#, r#"["crates/vendor"]"#),
        (r#"["crates/member-a"]"#, r#"["crates/vendor/smallvec"]"#),
    ] {
        let root = format!("[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nsmallvec = {{ path = \"crates/vendor/smallvec\" }}\n[workspace]\nmembers = {members}\nexclude = {exclude}\n");
        let (code, data) = inventory(&[
            ("Cargo.toml", &root),
            ("crates/member-a/Cargo.toml", member),
            ("crates/vendor/smallvec/Cargo.toml", smallvec),
            ("Cargo.lock", &lock),
        ]);
        assert_eq!(code, 2, "{members} {exclude}: {data}");
        assert_eq!(data["status"], "unknown", "{data}");
        assert_eq!(packages(&data), ["crates.io:serde@1.0.0"], "{data}");
        let errors = data["errors"].to_string();
        assert!(errors.contains("smallvec"), "{data}");
        assert!(
            errors.contains("workspace pattern Vorda does not match")
                || errors.contains("[workspace] exclude list"),
            "{data}"
        );
    }
}

#[test]
fn cargo_workspace_root_member_is_first_party_and_other_patterns_fail_closed() {
    let member = |name: &str, v: &str| format!("[package]\nname = \"{name}\"\nversion = \"{v}\"\n");
    let (time, smallvec) = (member("time", "0.1.0"), member("smallvec", "0.6.0"));
    let root_only_lock =
        format!("version = 4\n\n[[package]]\nname = \"time\"\nversion = \"0.1.0\"\n{SERDE}");

    // Single-crate workspaces listing the root itself.
    for members in [r#"["."]"#, r#"["./"]"#] {
        let root = format!("{time}[workspace]\nmembers = {members}\n");
        checked(
            &[("Cargo.toml", &root), ("Cargo.lock", &root_only_lock)],
            &["crates.io:serde@1.0.0"],
        );
    }

    // Root listed alongside subdirectory members.
    for members in [r#"[".", "crates/*"]"#, r#"["./", "crates/smallvec"]"#] {
        let root = format!("{time}[workspace]\nmembers = {members}\n");
        checked(
            &[
                ("Cargo.toml", &root),
                ("crates/smallvec/Cargo.toml", &smallvec),
                ("Cargo.lock", &cargo_serde("")),
            ],
            &["crates.io:serde@1.0.0"],
        );
    }

    // An unlisted vendored path crate beside `members = ["."]` stays uncheckable.
    unchecked(
        &[
            (
                "Cargo.toml",
                &format!(
                    "{time}[dependencies]\nsmallvec = {{ path = \"vendor/smallvec\" }}\n[workspace]\nmembers = [\".\"]\n"
                ),
            ),
            ("vendor/smallvec/Cargo.toml", &smallvec),
            ("Cargo.lock", &cargo_serde("")),
        ],
        &["crates.io:serde@1.0.0"],
        "not the root package or a workspace member",
    );

    // A virtual workspace (no [package]) listing "." cannot prove a root crate.
    for members in [r#"["."]"#, r#"["./"]"#, r#"[".", "crates/smallvec"]"#] {
        let root = format!("[workspace]\nmembers = {members}\n");
        unchecked(
            &[
                ("Cargo.toml", &root),
                ("crates/smallvec/Cargo.toml", &smallvec),
                ("Cargo.lock", &cargo_serde("")),
            ],
            &["crates.io:serde@1.0.0"],
            "workspace member .'s Cargo.toml has no readable [package] name",
        );
    }

    // Any [workspace] exclude list still fails closed beside `members = ["."]`.
    unchecked(
        &[
            (
                "Cargo.toml",
                &format!("{time}[workspace]\nmembers = [\".\"]\nexclude = [\"vendor\"]\n"),
            ),
            ("Cargo.lock", &root_only_lock),
        ],
        &["crates.io:serde@1.0.0"],
        "[workspace] exclude list",
    );

    // Every other unmatched pattern alongside or instead of "." stays fail-closed.
    for members in [
        r#"[".", "crates/small*"]"#,
        r#"[".", "crates/**"]"#,
        r#"[".."]"#,
        r#"[""]"#,
        r#"["./."]"#,
        r#"["." , "crates/*/sub"]"#,
    ] {
        let root = format!("{time}[workspace]\nmembers = {members}\n");
        unchecked(
            &[
                ("Cargo.toml", &root),
                ("crates/smallvec/Cargo.toml", &smallvec),
                ("Cargo.lock", &cargo_serde("")),
            ],
            &["crates.io:serde@1.0.0"],
            "workspace pattern Vorda does not match",
        );
    }

    // Vorda's own rust/Cargo.lock (which uses `[workspace] members = ["."]`) scans cleanly.
    let temp = tempfile::tempdir().unwrap();
    let own_lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock");
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(temp.path().join("state"))
        .args(["inventory", "--root"])
        .arg(&own_lock)
        .output()
        .unwrap();
    let data: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code().unwrap(), 0, "{data}");
    assert_eq!(data["status"], "complete", "{data}");
    assert_eq!(data["errors"], serde_json::json!([]), "{data}");
    let pkgs = packages(&data);
    assert!(
        !pkgs.iter().any(|p| p.starts_with("crates.io:vorda@")),
        "root crate vorda must not be looked up: {data}"
    );
    assert!(
        pkgs.iter().any(|p| p.starts_with("crates.io:serde@")),
        "registry dependencies must still be listed: {data}"
    );
}
