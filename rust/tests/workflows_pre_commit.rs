//! `vorda workflows`: hook repositories in `.pre-commit-config.yaml` go through `archived-uses`
//! and `typosquat-uses`.

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

fn scan_args(root: &Path, args: &[&str]) -> (i32, Value) {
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
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

fn scan(root: &Path) -> (i32, Value) {
    scan_args(root, &[])
}

/// (path relative to the root, line, column, rule, `uses`) of each finding.
fn found(result: &Value) -> Vec<(String, u64, u64, String, String)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            assert!(f["job"].is_null() && f["step"].is_null(), "{f}");
            (
                relative(&f["path"]),
                f["line"].as_u64().unwrap(),
                f["column"].as_u64().unwrap(),
                f["rule"].as_str().unwrap().to_string(),
                f["uses"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// A printed path without the `./` of the default root, with `/` separators.
fn relative(path: &Value) -> String {
    let path = path.as_str().unwrap().replace('\\', "/");
    path.strip_prefix("./").unwrap_or(&path).to_string()
}

fn row(
    path: &str,
    line: u64,
    column: u64,
    rule: &str,
    uses: &str,
) -> (String, u64, u64, String, String) {
    (path.into(), line, column, rule.into(), uses.into())
}

fn list(result: &Value, key: &str) -> Vec<Value> {
    result[key].as_array().unwrap().clone()
}

/// zizmor 1.33.1's test file `typosquat-uses/pre-commit/.pre-commit-config.yaml`.
const ZIZMOR_TYPOSQUAT: &str = "repos:
  # Omission.
  - repo: https://github.com/pre-comit/pre-commit-hooks
    rev: v6.0.0
    hooks:
      - id: check-yaml

  # Transposition.
  - repo: https://github.com/astarl-sh/ruff-pre-commit
    rev: v0.14.0
    hooks:
      - id: ruff-check

  # Homoglyph.
  - repo: https://github.com/a5ottile/pyupgrade
    rev: v3.20.0
    hooks:
      - id: pyupgrade

  # Repetition, case normalization, SSH, and a .git suffix.
  - repo: ssh://git@github.com/PSFF/BLACK.git
    rev: 25.9.0
    hooks:
      - id: black

  # Exact match.
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: v6.0.0
    hooks:
      - id: check-yaml

  # Same owner, ignoring case.
  - repo: https://github.com/PRE-COMMIT/pre-comit-hooks
    rev: v6.0.0
    hooks:
      - id: check-yaml

  # Unrelated repository.
  - repo: https://github.com/example/totally-different-thing
    rev: v1.0.0
    hooks:
      - id: example

  # Non-GitHub hosts are not checked against the GitHub corpus.
  - repo: https://gitlab.com/pre-comit/pre-commit-hooks
    rev: v6.0.0
    hooks:
      - id: check-yaml

  - repo: local
    hooks:
      - id: local-check
        name: local check
        entry: echo
        language: system

  - repo: meta
    hooks:
      - id: check-hooks-apply
";

/// zizmor 1.33.1's test file `archived-uses/pre-commit/.pre-commit-config.yaml`.
const ZIZMOR_ARCHIVED: &str = "repos:
  - repo: https://github.com/pre-commit/mirrors-prettier
    rev: v4.0.0-alpha.8
    hooks:
      - id: prettier

  - repo: git@github.com:pre-commit/mirrors-prettier.git
    rev: v4.0.0-alpha.8
    hooks:
      - id: prettier
";

#[test]
fn zizmor_pre_commit_test_files_are_reported_at_the_repo_value() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "typo/.pre-commit-config.yaml", ZIZMOR_TYPOSQUAT);
    write(
        dir.path(),
        "archived/.pre-commit-config.yaml",
        ZIZMOR_ARCHIVED,
    );
    let (code, result) = scan(dir.path());
    assert_eq!(code, 3, "{result}");
    let t = "typo/.pre-commit-config.yaml";
    let a = "archived/.pre-commit-config.yaml";
    assert_eq!(
        found(&result),
        vec![
            row(
                a,
                2,
                11,
                "archived-uses",
                "https://github.com/pre-commit/mirrors-prettier"
            ),
            row(
                a,
                7,
                11,
                "archived-uses",
                "git@github.com:pre-commit/mirrors-prettier.git"
            ),
            row(
                t,
                3,
                11,
                "typosquat-uses",
                "https://github.com/pre-comit/pre-commit-hooks"
            ),
            row(
                t,
                9,
                11,
                "typosquat-uses",
                "https://github.com/astarl-sh/ruff-pre-commit"
            ),
            row(
                t,
                15,
                11,
                "typosquat-uses",
                "https://github.com/a5ottile/pyupgrade"
            ),
            row(
                t,
                21,
                11,
                "typosquat-uses",
                "ssh://git@github.com/PSFF/BLACK.git"
            ),
        ]
    );
    let resembles: Vec<_> = list(&result, "findings")
        .iter()
        .filter(|f| f["rule"] == "typosquat-uses")
        .map(|f| f["resembles"].as_str().unwrap().to_string())
        .collect();
    let mut resembles = resembles;
    resembles.sort();
    assert_eq!(
        resembles,
        [
            "asottile/pyupgrade",
            "astral-sh/ruff-pre-commit",
            "pre-commit/pre-commit-hooks",
            "psf/black"
        ]
    );
    let archived = &list(&result, "findings")[0];
    assert!(
        archived["message"]
            .as_str()
            .unwrap()
            .ends_with("replace it with a maintained hook repository"),
        "{archived}"
    );
    assert_eq!(result["files_scanned"], 2);
    assert_eq!(list(&result, "unchecked"), Vec::<Value>::new());
    assert_eq!(list(&result, "errors"), Vec::<Value>::new());
}

#[test]
fn every_spelling_of_a_github_repository_is_checked() {
    let dir = tempfile::tempdir().unwrap();
    let repos = [
        "https://github.com/pre-comit/pre-commit-hooks",
        "https://github.com/pre-comit/pre-commit-hooks.git",
        "https://github.com/pre-comit/pre-commit-hooks/",
        "https://GITHUB.com/pre-comit/pre-commit-hooks",
        "https://github.com:443/pre-comit/pre-commit-hooks",
        "http://github.com/pre-comit/pre-commit-hooks",
        "git://github.com/pre-comit/pre-commit-hooks",
        "ssh://git@github.com:22/pre-comit/pre-commit-hooks",
        "git@github.com:pre-comit/pre-commit-hooks",
        "github.com:pre-comit/pre-commit-hooks",
        "'https://github.com/pre-comit/pre-commit-hooks'",
        "\"git@github.com:pre-comit/pre-commit-hooks.git\"",
        "https://github.com./pre-comit/pre-commit-hooks",
        "git@github.com.:pre-comit/pre-commit-hooks",
    ];
    let mut text = String::from("repos:\n");
    for repo in repos {
        text.push_str(&format!(
            "  - repo: {repo}\n    rev: v1\n    hooks: [{{id: x}}]\n"
        ));
    }
    write(dir.path(), ".pre-commit-config.yaml", &text);
    let (code, result) = scan(dir.path());
    assert_eq!(code, 3, "{result}");
    let lines: Vec<u64> = found(&result).iter().map(|r| r.1).collect();
    assert_eq!(
        lines,
        (0..repos.len() as u64)
            .map(|i| 2 + 3 * i)
            .collect::<Vec<_>>()
    );
    assert!(found(&result).iter().all(|r| r.3 == "typosquat-uses"));
}

#[test]
fn other_hosts_paths_and_hooks_defined_in_place_are_not_checked() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".pre-commit-config.yaml",
        "repos:
  - {repo: https://gitlab.com/pre-comit/pre-commit-hooks, rev: v1, hooks: [{id: x}]}
  - {repo: 'git@gitlab.com:pre-comit/pre-commit-hooks', rev: v1, hooks: [{id: x}]}
  - {repo: https://www.github.com/pre-comit/pre-commit-hooks, rev: v1, hooks: [{id: x}]}
  - {repo: https://github.com.example/pre-comit/pre-commit-hooks, rev: v1, hooks: [{id: x}]}
  - {repo: ../pre-comit/pre-commit-hooks, rev: v1, hooks: [{id: x}]}
  - {repo: './x@github.com:pre-comit/pre-commit-hooks', rev: v1, hooks: [{id: x}]}
  - {repo: 'file:///srv/pre-comit/pre-commit-hooks', rev: v1, hooks: [{id: x}]}
  - {repo: local, hooks: [{id: x, name: x, entry: x, language: system}]}
  - {repo: meta, hooks: [{id: check-hooks-apply}]}
  - {repo: builtin, hooks: [{id: trailing-whitespace}]}
  - {repo: https://github.com/pre-commit/pre-commit-hooks, rev: v1, hooks: [{id: x}]}
",
    );
    let (code, result) = scan(dir.path());
    assert_eq!(code, 0, "{result}");
    assert_eq!(result["status"], "no-issues-found");
    assert_eq!(result["files_scanned"], 1);
    assert_eq!(list(&result, "unchecked"), Vec::<Value>::new());
}

#[test]
fn github_values_that_are_not_owner_and_repo_are_unchecked_not_clean() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".pre-commit-config.yaml",
        "repos:
  - {repo: https://github.com/pre-comit, rev: v1, hooks: [{id: x}]}
  - {repo: https://github.com/pre-comit/pre-commit-hooks/tree/main, rev: v1, hooks: [{id: x}]}
  - {repo: 'https://github.com/pre-comit/pre-commit-hooks#x', rev: v1, hooks: [{id: x}]}
  - {repo: https://github.com/pre%2Dcomit/pre-commit-hooks, rev: v1, hooks: [{id: x}]}
  - {repo: https://github.com/pre-comit/pre%2Dcommit-hooks, rev: v1, hooks: [{id: x}]}
  - {repo: 'git@github.com:pre-comit/pre-commit-hooks/x', rev: v1, hooks: [{id: x}]}
",
    );
    let (code, result) = scan(dir.path());
    assert_eq!(code, 0, "{result}");
    assert_eq!(found(&result), vec![]);
    let unchecked = list(&result, "unchecked");
    let mut at: Vec<(u64, String)> = unchecked
        .iter()
        .map(|u| {
            assert!(
                u["reason"].as_str().unwrap().ends_with("; not checked"),
                "{u}"
            );
            (
                u["line"].as_u64().unwrap(),
                u["rule"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    at.sort();
    let mut want = vec![];
    for line in 2..=7 {
        want.push((line, "archived-uses".to_string()));
        want.push((line, "typosquat-uses".to_string()));
    }
    assert_eq!(at, want);
}

#[test]
fn only_the_config_at_a_repository_root_is_read() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    write(dir.path(), ".pre-commit-config.yaml", ZIZMOR_ARCHIVED);
    // pre-commit reads only the root config, so a copy deeper in the tree never runs.
    write(
        dir.path(),
        "vendor/lib/.pre-commit-config.yaml",
        ZIZMOR_TYPOSQUAT,
    );
    // A submodule is its own repository, whose root config runs there.
    std::fs::create_dir_all(dir.path().join("sub/.git")).unwrap();
    write(dir.path(), "sub/.pre-commit-config.yaml", ZIZMOR_ARCHIVED);
    // Other names are not pre-commit configs.
    write(dir.path(), ".pre-commit-config.yml", ZIZMOR_ARCHIVED);
    write(dir.path(), "pre-commit-config.yaml", ZIZMOR_ARCHIVED);
    let (code, result) = scan(dir.path());
    assert_eq!(code, 3, "{result}");
    let paths: Vec<String> = found(&result).into_iter().map(|r| r.0).collect();
    assert_eq!(
        paths,
        [
            ".pre-commit-config.yaml",
            ".pre-commit-config.yaml",
            "sub/.pre-commit-config.yaml",
            "sub/.pre-commit-config.yaml"
        ]
    );
    let skipped = list(&result, "skipped");
    assert_eq!(skipped.len(), 1, "{result}");
    assert_eq!(
        relative(&skipped[0]["path"]),
        "vendor/lib/.pre-commit-config.yaml"
    );
    assert_eq!(
        skipped[0]["reason"],
        "not at the git repository root, so pre-commit ignores it"
    );
}

#[test]
fn a_named_config_file_is_read_as_a_pre_commit_config() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    write(dir.path(), "deep/.pre-commit-config.yaml", ZIZMOR_ARCHIVED);
    let (code, result) = scan_args(dir.path(), &["deep/.pre-commit-config.yaml"]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(found(&result).len(), 2);
    assert!(found(&result).iter().all(|r| r.3 == "archived-uses"));
}

#[test]
fn aliases_are_followed_and_findings_point_at_the_alias() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".pre-commit-config.yaml",
        "x-repo: &url https://github.com/pre-comit/pre-commit-hooks
x-entry: &entry {repo: git@github.com:pre-commit/mirrors-prettier, rev: v1, hooks: [{id: x}]}
repos:
  - repo: *url
    rev: v1
    hooks: [{id: x}]
  - *entry
",
    );
    let (code, result) = scan(dir.path());
    assert_eq!(code, 3, "{result}");
    assert_eq!(
        found(&result),
        vec![
            row(
                ".pre-commit-config.yaml",
                4,
                11,
                "typosquat-uses",
                "https://github.com/pre-comit/pre-commit-hooks"
            ),
            row(
                ".pre-commit-config.yaml",
                7,
                5,
                "archived-uses",
                "git@github.com:pre-commit/mirrors-prettier"
            ),
        ]
    );
}

#[test]
fn alias_bombs_end_in_the_work_limit_not_a_clean_result() {
    let dir = tempfile::tempdir().unwrap();
    // Each visit reads the 100 KB `repo:` text again, so 400 visits pass the file's work budget.
    let long = "a".repeat(100_000);
    let mut text = format!(
        "x: &e {{repo: 'https://github.com/{long}/x', rev: v1, hooks: [{{id: x}}]}}\nrepos:\n"
    );
    for _ in 0..400 {
        text.push_str("  - *e\n");
    }
    write(dir.path(), ".pre-commit-config.yaml", &text);
    let (code, result) = scan(dir.path());
    assert_eq!(code, 2, "{result}");
    let errors = list(&result, "errors");
    assert_eq!(errors.len(), 1, "{result}");
    assert!(
        errors[0]["error"]
            .as_str()
            .unwrap()
            .contains("too much work"),
        "{result}"
    );
}

#[test]
fn repeated_bad_entries_end_in_the_work_limit_not_one_error_each() {
    let dir = tempfile::tempdir().unwrap();
    let mut text = String::from("x: &l [a]\nrepos:\n");
    for _ in 0..20_000 {
        text.push_str("  - *l\n");
    }
    write(dir.path(), ".pre-commit-config.yaml", &text);
    let (code, result) = scan(dir.path());
    assert_eq!(code, 2, "{result}");
    let errors = list(&result, "errors");
    assert_eq!(errors.len(), 1, "{result}");
    assert!(
        errors[0]["error"]
            .as_str()
            .unwrap()
            .contains("too much work"),
        "{result}"
    );
}

#[test]
fn files_pre_commit_refuses_are_errors() {
    for (text, error) in [
        (
            "hooks: []\n",
            "no repos list; not a valid pre-commit config",
        ),
        (
            "repos: {}\n",
            "no repos list; not a valid pre-commit config",
        ),
        (
            "- repo: local\n",
            "no repos list; not a valid pre-commit config",
        ),
        (
            "repos:\n  - rev: v1\n",
            "line 2: a repos entry has no repo: text",
        ),
        (
            "repos:\n  - repo: [a]\n",
            "line 2: a repos entry has no repo: text",
        ),
        (
            "repos:\n  - repo: ''\n",
            "line 2: a repos entry has no repo: text",
        ),
        // pre-commit keeps the last copy of a repeated key; reading the first would check the
        // wrong repository, so any repeated key refuses the file.
        (
            "repos:\n- repo: https://github.com/psf/black\n  repo: https://github.com/pre-commit/mirrors-prettier\n  rev: v1\n  hooks: [{id: x}]\n",
            "line 3: repeats the key repo in one mapping",
        ),
        (
            "repos:\n- repo: local\n  hooks: [{id: x, name: x, entry: x, language: system}]\nrepos:\n- repo: https://github.com/pre-commit/mirrors-prettier\n  rev: v1\n  hooks: [{id: x}]\n",
            "line 4: repeats the key repos in one mapping",
        ),
        (
            "repos:\n- repo: https://github.com/psf/black\n  rev: v1\n  hooks:\n  - {id: x, id: y}\n",
            "line 5: repeats the key id in one mapping",
        ),
        (
            "k: &k repo\nrepos:\n- repo: https://github.com/psf/black\n  *k : https://github.com/pre-commit/mirrors-prettier\n  rev: v1\n  hooks: [{id: x}]\n",
            "line 4: repeats the key repo in one mapping",
        ),
        // An entry reached through an alias points at the alias.
        (
            "x: &bad {rev: v1}\nrepos:\n  - repo: local\n    hooks: [{id: x, name: x, entry: x, language: system}]\n  - *bad\n",
            "line 5: a repos entry has no repo: text",
        ),
        (
            "base: &b {rev: v1, hooks: [{id: x}]}\nrepos:\n- <<: *b\n  repo: https://github.com/psf/black\n",
            "uses a YAML merge key (<<), which this check does not expand",
        ),
        ("repos: [\n", ""),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), ".pre-commit-config.yaml", text);
        let (code, result) = scan(dir.path());
        assert_eq!(code, 2, "{text}: {result}");
        assert_eq!(result["status"], "unknown");
        let errors = list(&result, "errors");
        assert_eq!(errors.len(), 1, "{text}: {result}");
        assert!(
            errors[0]["error"].as_str().unwrap().contains(error),
            "{text}: {result}"
        );
    }
}

#[test]
fn workflow_rules_do_not_apply_to_a_pre_commit_config() {
    let dir = tempfile::tempdir().unwrap();
    // A `rev:` tag is how pre-commit pins; `unpinned-uses` and the step rules are about workflows.
    write(
        dir.path(),
        ".pre-commit-config.yaml",
        "repos:
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: main
    hooks:
      - id: x
        entry: npm install left-pad ${{ github.event.issue.title }}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm install left-pad
",
    );
    let (code, result) = scan(dir.path());
    assert_eq!(code, 0, "{result}");
    assert_eq!(found(&result), vec![]);
    assert_eq!(list(&result, "unchecked"), Vec::<Value>::new());
}

#[cfg(unix)]
#[test]
fn a_linked_config_is_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "real.yaml", ZIZMOR_ARCHIVED);
    std::os::unix::fs::symlink("real.yaml", dir.path().join(".pre-commit-config.yaml")).unwrap();
    let (code, result) = scan(dir.path());
    assert_eq!(code, 2, "{result}");
    assert_eq!(
        list(&result, "errors")[0]["error"],
        "symbolic link (not followed)"
    );
}

#[cfg(unix)]
#[test]
fn a_linked_config_below_the_root_is_skipped_like_a_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    write(dir.path(), "sub/real.yaml", ZIZMOR_ARCHIVED);
    std::os::unix::fs::symlink("real.yaml", dir.path().join("sub/.pre-commit-config.yaml"))
        .unwrap();
    write(dir.path(), ".pre-commit-config.yaml", "repos: []\n");
    let (code, result) = scan(dir.path());
    assert_eq!(code, 0, "{result}");
    let skipped = list(&result, "skipped");
    assert_eq!(skipped.len(), 1, "{result}");
    assert_eq!(relative(&skipped[0]["path"]), "sub/.pre-commit-config.yaml");
}

#[test]
fn a_dot_file_in_the_workflows_folder_is_still_a_workflow() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".github/workflows/.pre-commit-config.yaml",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: acti0ns/checkout@v4\n",
    );
    let (code, result) = scan(dir.path());
    assert_eq!(code, 3, "{result}");
    let rules: Vec<_> = list(&result, "findings")
        .iter()
        .map(|f| f["rule"].as_str().unwrap().to_string())
        .collect();
    assert!(rules.contains(&"unpinned-uses".to_string()), "{result}");
}

#[test]
fn pathless_ssh_and_git_urls_are_unchecked_not_a_crash() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".pre-commit-config.yaml",
        "repos:
  - {repo: 'ssh://git@github.com', rev: v1, hooks: [{id: x}]}
  - {repo: 'git://github.com', rev: v1, hooks: [{id: x}]}
  - {repo: 'git://github.com:22', rev: v1, hooks: [{id: x}]}
  - {repo: 'ssh://git@GitHub.com', rev: v1, hooks: [{id: x}]}
",
    );
    let (code, result) = scan(dir.path());
    assert_eq!(code, 0, "{result}");
    let mut lines: Vec<u64> = list(&result, "unchecked")
        .iter()
        .map(|u| u["line"].as_u64().unwrap())
        .collect();
    lines.sort();
    assert_eq!(lines, [2, 2, 3, 3, 4, 4, 5, 5]);
}

#[test]
fn ssh_and_git_hosts_match_in_any_case() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".pre-commit-config.yaml",
        "repos:
  - {repo: 'ssh://git@GITHUB.COM/pre-commit/mirrors-prettier.git', rev: v1, hooks: [{id: x}]}
  - {repo: 'git://GitHub.COM/pre-comit/pre-commit-hooks', rev: v1, hooks: [{id: x}]}
  - {repo: 'ssh://git@GITHUB.COM./pre-commit/mirrors-prettier.git', rev: v1, hooks: [{id: x}]}
",
    );
    let (code, result) = scan(dir.path());
    assert_eq!(code, 3, "{result}");
    let rules: Vec<(u64, String)> = found(&result).into_iter().map(|r| (r.1, r.3)).collect();
    assert_eq!(
        rules,
        [
            (2, "archived-uses".to_string()),
            (3, "typosquat-uses".to_string()),
            (4, "archived-uses".to_string()),
        ]
    );
}

#[test]
fn a_long_key_reused_by_aliases_ends_in_the_work_limit() {
    let dir = tempfile::tempdir().unwrap();
    // One 400 KB key named again in 600 two-key mappings: 240 MB of key text to compare.
    let mut text = format!("a: &k {}\nb: [\n", "x".repeat(400_000));
    for _ in 0..600 {
        text.push_str("{*k : 1, z: 2},\n");
    }
    text.push_str("]\nrepos: []\n");
    write(dir.path(), ".pre-commit-config.yaml", &text);
    let started = std::time::Instant::now();
    let (code, result) = scan(dir.path());
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    assert_eq!(code, 2, "{result}");
    let errors = list(&result, "errors");
    assert_eq!(errors.len(), 1, "{result}");
    assert!(
        errors[0]["error"]
            .as_str()
            .unwrap()
            .contains("too much work"),
        "{result}"
    );
}

#[test]
fn unchecked_hook_repositories_are_named_in_the_text_summary() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".pre-commit-config.yaml",
        "repos:
  - {repo: https://github.com/psf/black/tree/main, rev: v1, hooks: [{id: x}]}
  - {repo: 'https://[bad', rev: v1, hooks: [{id: x}]}
",
    );
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .env(
            "VORDA_ADVISORY_DB_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/no-advisory-db"),
        )
        .env("NO_COLOR", "1")
        .current_dir(dir.path())
        .arg("--state")
        .arg(state.path().join("never-created"))
        .arg("workflows")
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains(
            "2 pre-commit hook repository addresses could not be read, so they were not checked"
        ),
        "{text}"
    );
    assert!(!text.contains("image"), "{text}");
}

#[test]
fn a_null_repo_is_refused() {
    for value in ["null", "~", "Null"] {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            ".pre-commit-config.yaml",
            format!("repos:\n  - repo: {value}\n    rev: v1\n    hooks: [{{id: x}}]\n"),
        );
        let (code, result) = scan(dir.path());
        assert_eq!(code, 2, "{value}: {result}");
        assert!(
            list(&result, "errors")[0]["error"]
                .as_str()
                .unwrap()
                .contains("a repos entry has no repo: text"),
            "{value}: {result}"
        );
    }
}

#[test]
fn repeated_unclear_repositories_end_in_the_work_limit() {
    let dir = tempfile::tempdir().unwrap();
    let mut text =
        String::from("x: &e {repo: https://github.com/a/b/c, rev: v1, hooks: [{id: x}]}\nrepos:\n");
    for _ in 0..20_000 {
        text.push_str("  - *e\n");
    }
    write(dir.path(), ".pre-commit-config.yaml", &text);
    let (code, result) = scan(dir.path());
    assert_eq!(code, 2, "{result}");
    assert_eq!(list(&result, "unchecked"), Vec::<Value>::new());
    assert!(
        list(&result, "errors")[0]["error"]
            .as_str()
            .unwrap()
            .contains("too much work"),
        "{result}"
    );
}

#[test]
fn a_named_dot_file_in_the_workflows_folder_is_a_workflow() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".github/workflows/.pre-commit-config.yaml",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
    );
    let (code, result) = scan_args(dir.path(), &[".github/workflows/.pre-commit-config.yaml"]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(list(&result, "findings")[0]["rule"], "unpinned-uses");
}
