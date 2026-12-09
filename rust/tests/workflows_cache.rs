//! `vorda workflows`: caches restored in jobs that release, and cache writes allowed on
//! dangerous triggers (`cache-poisoning`).

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

fn scan(root: &Path) -> (i32, Value) {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        // No advisory database, so results never depend on this machine's cache.
        .env(
            "VORDA_ADVISORY_DB_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/no-advisory-db"),
        )
        .current_dir(root)
        .arg("--state")
        .arg(state.path().join("never-created"))
        .args(["workflows", "--json"])
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

/// (path, line, severity) of every `cache-poisoning` finding, sorted.
fn found(result: &Value) -> Vec<(String, u64, String)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "cache-poisoning")
        .map(|f| {
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            (
                path.rsplit('/').next().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["severity"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn rows(list: &[(&str, u64, &str)]) -> Vec<(String, u64, String)> {
    list.iter()
        .map(|&(p, l, s)| (p.to_string(), l, s.to_string()))
        .collect()
}

#[test]
fn caches_restored_in_release_jobs_are_reported_by_action_version_and_input() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let sha = "41dfa10bad2bb2ae585af6ee5bb4d7d973ad74ed";
    write(
        root,
        ".github/workflows/tags.yml",
        format!(
            r#"on:
  push:
    tags: ["v*"]
permissions: {{}}
jobs:
  build:
    runs-on: x
    steps:
      - uses: actions/setup-go@v5
      - uses: actions/setup-go@v3
      - uses: actions/setup-go@{sha} # v3.5.0
      - uses: actions/setup-go@{sha}
      - uses: actions/setup-node@v4
      - uses: actions/setup-node@v4
        with:
          cache: npm
      - uses: actions/setup-node@v5
      - uses: actions/cache/save@v4
      - uses: actions/cache/restore@v4
      - uses: actions/cache@v4
        with:
          lookup-only: ${{{{ startsWith(github.ref, 'refs/tags/') }}}}
      - if: github.ref_type != 'tag'
        uses: Swatinem/rust-cache@v2
      - uses: astral-sh/setup-uv@v5
      - uses: astral-sh/setup-uv@v10
      - uses: docker/setup-buildx-action@v3
      - uses: docker/setup-buildx-action@v3
        with:
          version: latest
      - uses: actions/setup-python@v5
        with:
          cache: ${{{{ inputs.cache }}}}
  modes:
    runs-on: x
    cache-mode: write-only
    steps:
      - uses: actions/cache@v4
  off:
    runs-on: x
    cache-mode: none
    steps:
      - uses: actions/cache@v4
"#
        ),
    );
    write(
        root,
        ".github/workflows/ci.yml",
        r#"on: [push, pull_request]
permissions: {}
jobs:
  test:
    runs-on: x
    steps:
      - uses: actions/setup-go@v5
      - uses: docker/build-push-action@v6
"#,
    );
    let (code, result) = scan(root);
    assert_eq!(code, 3);
    assert_eq!(
        found(&result),
        rows(&[
            ("tags.yml", 9, "high"),
            ("tags.yml", 12, "medium"),
            ("tags.yml", 14, "high"),
            ("tags.yml", 17, "medium"),
            ("tags.yml", 19, "high"),
            ("tags.yml", 25, "high"),
            ("tags.yml", 28, "high"),
            ("tags.yml", 31, "medium"),
        ])
    );
    let first = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "cache-poisoning" && f["line"] == 9)
        .unwrap();
    assert_eq!(first["uses"], "actions/setup-go@v5");
    assert_eq!(first["job"], "build");
    assert!(first["message"].as_str().unwrap().contains("cache: false"));
}

#[test]
fn jobs_that_publish_and_the_jobs_they_need_count_as_releases() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/publish.yml",
        r#"on: workflow_dispatch
permissions: {}
jobs:
  build:
    runs-on: x
    steps:
      - uses: actions/setup-python@v5
        with:
          cache: pip
  lint:
    runs-on: x
    steps:
      - uses: actions/setup-python@v5
        with:
          cache: pip
  publish:
    needs: [build]
    runs-on: x
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
  npm:
    runs-on: x
    steps:
      - uses: actions/setup-node@v4
        with:
          cache: npm
      - run: |
          npm ci
          npm  publish --access public
  dry:
    runs-on: x
    steps:
      - uses: actions/setup-node@v4
        with:
          cache: npm
      - run: |
          # npm publish runs elsewhere
          npm publish --dry-run
  image:
    runs-on: x
    steps:
      - uses: actions/cache@v4
      - uses: docker/build-push-action@v6
        with:
          push: false
"#,
    );
    write(
        root,
        ".github/workflows/branches.yml",
        r#"on:
  push:
    branches: [main, "releases/**"]
permissions: {}
jobs:
  a:
    runs-on: x
    steps:
      - uses: oven-sh/setup-bun@v2
"#,
    );
    write(
        root,
        ".github/workflows/release.yml",
        r#"on:
  release:
    types: [published]
permissions: {}
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/setup-go@v5
  b:
    if: github.event_name != 'release'
    runs-on: x
    steps:
      - uses: actions/setup-go@v5
"#,
    );
    write(
        root,
        ".github/workflows/list.yml",
        "on: [release]\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/setup-go@v5\n",
    );
    write(
        root,
        ".github/workflows/ignore.yml",
        r#"on:
  push:
    tags-ignore: [nightly]
permissions: {}
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/setup-go@v5
"#,
    );
    // A job left out of release runs by its `if:` still counts when it publishes in other runs.
    write(
        root,
        ".github/workflows/canary.yml",
        r#"on:
  release:
    types: [published]
  push:
    branches: [main]
permissions: {}
jobs:
  canary:
    if: github.event_name == 'push'
    runs-on: x
    steps:
      - uses: actions/setup-node@v4
        with:
          cache: npm
      - run: npm publish --tag canary
  docs:
    if: github.event_name == 'push'
    runs-on: x
    steps:
      - uses: actions/setup-go@v5
"#,
    );
    write(
        root,
        ".github/workflows/nightly.yml",
        r#"on:
  push:
    branches: [main]
    tags: ["v*"]
permissions: {}
jobs:
  nightly:
    runs-on: x
    steps:
      - if: "!startsWith(github.ref, 'refs/tags/')"
        uses: actions/cache@v4
        with:
          path: x
          key: k
      - run: docker push example/app:nightly
"#,
    );
    // A publishing step that runs only in release runs does not make the job publish in the
    // others, unless a trigger such as workflow_dispatch can run on a tag.
    let tag_only = r#"on:
  push:
    branches: [main]
    tags: ["*"]
permissions: {}
jobs:
  build:
    runs-on: x
    steps:
      - if: "!startsWith(github.ref, 'refs/tags/')"
        uses: actions/cache/restore@v4
        with:
          path: x
          key: k
      - if: startsWith(github.ref, 'refs/tags/')
        uses: softprops/action-gh-release@v2
      - if: github.ref_type == 'tag'
        run: npm publish
"#;
    write(root, ".github/workflows/tag-only.yml", tag_only);
    write(
        root,
        ".github/workflows/dispatch.yml",
        tag_only.replace("on:\n", "on:\n  workflow_dispatch:\n"),
    );
    // A push with no ref filter also runs on tags, so a tag-only publish there still counts.
    let push_release = r#"on: [push, release]
permissions: {}
jobs:
  a:
    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/')
    runs-on: x
    steps:
      - uses: actions/cache@v4
        with:
          path: x
          key: k
      - run: npm publish
"#;
    write(root, ".github/workflows/push-release.yml", push_release);
    write(
        root,
        ".github/workflows/push-paths.yml",
        push_release.replace(
            "on: [push, release]",
            "on:\n  push:\n    paths: [src]\n  release:",
        ),
    );
    // Off in release runs, but it may restore in the main pushes that publish.
    write(
        root,
        ".github/workflows/lookup.yml",
        r#"on:
  push:
    branches: [main]
    tags: ["*"]
permissions: {}
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/cache@v4
        with:
          path: x
          key: k
          lookup-only: ${{ startsWith(github.ref, 'refs/tags/') }}
      - run: npm publish
"#,
    );
    assert_eq!(
        found(&scan(root).1),
        rows(&[
            ("branches.yml", 9, "high"),
            ("canary.yml", 12, "high"),
            ("dispatch.yml", 12, "high"),
            ("ignore.yml", 9, "high"),
            ("list.yml", 7, "high"),
            ("lookup.yml", 10, "medium"),
            ("nightly.yml", 11, "high"),
            ("publish.yml", 7, "high"),
            ("publish.yml", 24, "high"),
            ("push-paths.yml", 11, "high"),
            ("push-release.yml", 8, "high"),
            ("release.yml", 9, "high"),
        ])
    );
}

#[test]
fn cache_writes_on_dangerous_triggers_point_at_the_cache_mode_that_allows_them() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/target.yml",
        r#"on: pull_request_target
permissions: {}
cache-mode: write
jobs:
  inherits: &job
    runs-on: x
    steps:
      - run: "true"
  reads:
    runs-on: x
    cache-mode: read
    steps:
      - run: "true"
  saves:
    runs-on: x
    cache-mode: write-only
    steps:
      - run: "true"
  again: *job
"#,
    );
    write(
        root,
        ".github/workflows/comments.yml",
        r#"on: issue_comment
permissions: {}
jobs:
  call:
    uses: ./.github/workflows/ci.yml
    cache-mode: write
"#,
    );
    write(
        root,
        ".github/workflows/push.yml",
        r#"on: push
permissions: {}
cache-mode: write
jobs:
  a:
    runs-on: x
    steps:
      - run: "true"
"#,
    );
    let result = scan(root).1;
    assert_eq!(
        found(&result),
        rows(&[
            ("comments.yml", 6, "high"),
            ("target.yml", 3, "high"),
            ("target.yml", 3, "high"),
            ("target.yml", 16, "high"),
        ])
    );
    let write = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "cache-poisoning" && f["line"] == 3)
        .unwrap();
    assert_eq!(write["trigger"], "pull_request_target");
    assert_eq!(write["cache_mode"], "write");
    assert_eq!(write["job"], "inherits");
}

#[test]
fn cached_buildx_is_reported_only_before_an_enabled_shared_cache_export() {
    let dir = tempfile::tempdir().unwrap();
    for (file, condition, cache) in [
        ("shared.yml", "", "type=gha,mode=max"),
        ("local.yml", "", "type=local,dest=/tmp/cache"),
        ("disabled.yml", "        if: false\n", "type=gha,mode=max"),
    ] {
        write(
            dir.path(),
            &format!(".github/workflows/{file}"),
            format!(
                r#"on: pull_request
permissions: {{}}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/setup-buildx-action@v3
        with:
          version: v0.21.0
      - uses: docker/build-push-action@v6
{condition}        with:
          cache-to: {cache}
"#
            ),
        );
    }
    let (code, data) = scan(dir.path());
    assert_eq!(code, 3);
    assert_eq!(found(&data), rows(&[("shared.yml", 7, "medium")]));
}
