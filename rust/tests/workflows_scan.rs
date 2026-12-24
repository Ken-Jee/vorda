//! `vorda workflows`: GitHub Actions workflows and actions not pinned to a commit SHA or an image
//! digest, read offline without creating the state folder.

mod secrets_support;
use secrets_support::{assert_no_leak, write, Rng};
use serde_json::Value;
use std::{fs, path::Path, process::Command, time::Instant};

const SHA: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Runs `vorda --state STATE workflows ARGS` in `cwd`, checks that no token leaked and that the
/// state folder was never created.
fn workflows_in(cwd: &Path, args: &[&str], tokens: &[String]) -> Run {
    let state = tempfile::tempdir().unwrap();
    let state = state.path().join("never-created");
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        // No advisory database, so results never depend on this machine's cache.
        .env(
            "VORDA_ADVISORY_DB_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/no-advisory-db"),
        )
        .current_dir(cwd)
        .arg("--state")
        .arg(&state)
        .arg("workflows")
        .args(args)
        .output()
        .unwrap();
    assert_no_leak(&output.stdout, tokens);
    assert_no_leak(&output.stderr, tokens);
    assert!(!state.exists(), "workflows created the state folder");
    Run {
        code: output.status.code().unwrap(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn workflows(root: &Path, args: &[&str]) -> Run {
    workflows_in(root, args, &[])
}

fn json(root: &Path, args: &[&str]) -> (i32, Value) {
    let mut args = args.to_vec();
    args.push("--json");
    let run = workflows(root, &args);
    let value = serde_json::from_str(&run.stdout).unwrap_or_else(|e| panic!("{e}: {}", run.stdout));
    (run.code, value)
}

/// The 1-based line of the first line of `text` that contains `needle`.
fn line_of(text: &str, needle: &str) -> u64 {
    text.lines().position(|l| l.contains(needle)).unwrap() as u64 + 1
}

/// (path from the scanned folder, line, rule, ref_kind) of every non-self-repository finding,
/// in output order.
fn found(result: &Value) -> Vec<(String, u64, String, String)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"].as_str() != Some("self-repository"))
        .map(|f| {
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            (
                path.trim_start_matches("./").to_string(),
                f["line"].as_u64().unwrap(),
                f["rule"].as_str().unwrap().to_string(),
                f["ref_kind"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn row(path: &str, line: u64, rule: &str, kind: &str) -> (String, u64, String, String) {
    (path.into(), line, rule.into(), kind.into())
}

#[test]
fn only_refs_that_are_not_a_full_sha_or_digest_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let digest = format!("sha256:{}", "a".repeat(64));
    let ci = format!(
        "name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    container: node:20
    services:
      db:
        image: postgres
      cache:
        image: redis@{digest}
      queue:
        image: \"rabbitmq:latest\"
    steps:
      - uses: actions/checkout@{SHA} # v7.0.1
      - uses: actions/setup-node@v4
      - name: third party on a branch
        uses: some-org/deploy@main
      - uses: 'Some-Org/deploy/sub@3d3c42e'
      - uses: ./local-action
      - uses: $/.github/actions/self-repo
      - uses: docker://alpine:3.20
      - uses: docker://alpine@{digest}
      - {{uses: \"flow/action@v1\", with: {{image: alpine}}}}
      - uses: some-org/deploy  # no ref
      # - uses: commented/out@v1
      - run: \"echo 'uses: not/a-step@v1'\"
      - uses: Actions/Cache@{}
  call:
    uses: org/repo/.github/workflows/reusable.yml@v1
  local-call:
    uses: ./.github/workflows/reusable.yml
  self-repo-call:
    uses: $/.github/workflows/reusable.yml
  pinned-call:
    uses: org/repo/.github/workflows/reusable.yml@{SHA}
  with-image:
    runs-on: ubuntu-latest
    container:
      image: ghcr.io/org/builder:2.1
      credentials:
        username: me
    steps:
      - run: make
permissions:\n  contents: read\n",
        &SHA[..39]
    );
    write(root, ".github/workflows/ci.yml", &ci);
    let (code, result) = json(root, &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["status"], "issues-found");
    assert_eq!(result["files_scanned"], 1);
    let at = |needle: &str| line_of(&ci, needle);
    let ci_yml = ".github/workflows/ci.yml";
    assert_eq!(
        found(&result),
        [
            row(ci_yml, at("node:20"), "unpinned-images", "tag"),
            row(ci_yml, at("postgres"), "unpinned-images", "none"),
            row(ci_yml, at("rabbitmq"), "unpinned-images", "latest"),
            row(
                ci_yml,
                at("setup-node@v4"),
                "unpinned-uses",
                "tag-or-branch"
            ),
            row(ci_yml, at("deploy@main"), "unpinned-uses", "tag-or-branch"),
            row(ci_yml, at("sub@3d3c42e"), "unpinned-uses", "short-sha"),
            row(ci_yml, at("alpine:3.20"), "unpinned-uses", "tag"),
            row(ci_yml, at("flow/action"), "unpinned-uses", "tag-or-branch"),
            row(ci_yml, at("# no ref"), "unpinned-uses", "none"),
            row(ci_yml, at("Actions/Cache"), "unpinned-uses", "short-sha"),
            row(
                ci_yml,
                at("reusable.yml@v1"),
                "unpinned-uses",
                "tag-or-branch"
            ),
            row(ci_yml, at("builder:2.1"), "unpinned-images", "tag"),
        ]
    );
    let findings: Vec<&Value> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"].as_str() != Some("self-repository"))
        .collect();
    let setup = &findings[3];
    assert_eq!(
        (&setup["job"], &setup["step"], &setup["column"]),
        (&"build".into(), &2.into(), &15.into())
    );
    assert_eq!(
        (
            &setup["owner"],
            &setup["severity"],
            &setup["uses"],
            &setup["ref"]
        ),
        (
            &"first-party".into(),
            &"medium".into(),
            &"actions/setup-node@v4".into(),
            &"v4".into()
        )
    );
    assert_eq!(
        (&findings[5]["owner"], &findings[5]["severity"]),
        (&"third-party".into(), &"high".into())
    );
    assert_eq!(findings[9]["owner"], "first-party");
    assert_eq!(
        (&findings[10]["job"], &findings[10]["step"]),
        (&"call".into(), &Value::Null)
    );

    // Text: one line per finding with its place, then the count.
    let run = workflows(root, &[]);
    assert_eq!(run.code, 3);
    let lines: Vec<_> = run.stdout.lines().collect();
    assert_eq!(lines.len(), 15, "{}", run.stdout);
    let setup_line = format!("./{ci_yml}:{}:15: unpinned-uses: ", at("setup-node@v4"));
    assert!(lines[3].starts_with(&setup_line), "{}", lines[3]);
    assert!(lines[3].contains("actions/setup-node@v4"), "{}", lines[3]);
    assert!(lines[3].ends_with("(job build, step 2)"), "{}", lines[3]);
    assert_eq!(lines[14], "14 issues found in 1 workflow or action file.");
}

#[test]
fn a_literal_matrix_is_expanded_and_other_expressions_are_unchecked() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let digest = format!("sha256:{}", "b".repeat(64));
    let matrix = format!(
        "on: push
jobs:
  test:
    runs-on: ubuntu-latest
    container: ${{{{ matrix.image }}}}
    services:
      db:
        image: ${{{{ inputs.db }}}}
    strategy:
      matrix:
        image: [\"node:20@{digest}\", 'node:22']
        include:
          - image: node:24@{digest}
    steps:
      - uses: actions/checkout@{SHA}
permissions:\n  contents: read\n"
    );
    write(root, ".github/workflows/matrix.yml", &matrix);
    let (code, result) = json(root, &[]);
    assert_eq!(code, 3, "{result}");
    let findings: Vec<&Value> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"].as_str() != Some("self-repository"))
        .collect();
    assert_eq!(findings.len(), 1, "{result}");
    assert_eq!(findings[0]["image"], "node:22");
    assert_eq!(
        (&findings[0]["line"], &findings[0]["ref_kind"]),
        (&line_of(&matrix, "container:").into(), &"tag".into())
    );
    let unchecked = result["unchecked"].as_array().unwrap();
    assert_eq!(unchecked.len(), 1);
    assert_eq!(unchecked[0]["image"], "${{ inputs.db }}");
    assert_eq!(unchecked[0]["line"], 8);
    let run = workflows(root, &[]);
    assert!(
        run.stdout.ends_with(
            "1 issue found in 1 workflow or action file; 1 image set by an expression could not be checked offline (see --json).\n"
        ),
        "{}",
        run.stdout
    );

    // Fully pinned: clean, exit 0.
    write(
        root,
        ".github/workflows/matrix.yml",
        matrix.replace("'node:22'", &format!("'node:22@{digest}'")),
    );
    let run = workflows(root, &[]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(run
        .stdout
        .starts_with("No issues found in 1 workflow or action file;"));
}

#[test]
fn composite_and_docker_actions_and_aliases_are_checked() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let composite = format!(
        "name: setup
runs:
  using: composite
  steps:
    - uses: actions/cache@v4
    - uses: ./.github/actions/inner
    - run: echo hi
      shell: bash
    - uses: other/thing@{SHA}
"
    );
    write(root, ".github/actions/setup/action.yml", &composite);
    write(
        root,
        "action.yaml",
        "name: tool\nruns:\n  using: docker\n  image: docker://ghcr.io/org/tool:1\n",
    );
    write(
        root,
        "built/action.yml",
        "name: built\nruns:\n  using: docker\n  image: docker/Dockerfile.ci\n",
    );
    write(root, "notes/action.yml", "title: not an action\n");
    let aliased = "on: push
jobs:
  a:
    runs-on: x
    steps:
      - &shared
        uses: third/party@v2
  b:
    runs-on: x
    steps:
      - *shared
permissions:\n  contents: read\n";
    write(root, ".github/workflows/aliased.yml", aliased);
    let (code, result) = json(root, &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(
        found(&result),
        [
            row(
                ".github/actions/setup/action.yml",
                5,
                "unpinned-uses",
                "tag-or-branch"
            ),
            row(
                ".github/workflows/aliased.yml",
                7,
                "unpinned-uses",
                "tag-or-branch"
            ),
            row(
                ".github/workflows/aliased.yml",
                11,
                "unpinned-uses",
                "tag-or-branch"
            ),
            row("action.yaml", 4, "unpinned-images", "tag"),
        ]
    );
    let jobs: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "unpinned-uses")
        .skip(1)
        .take(2)
        .map(|f| f["job"].clone())
        .collect();
    assert_eq!(jobs, ["a", "b"]);
    assert_eq!(result["files_scanned"], 4);
    let skipped = result["skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 1, "{result}");
    assert!(skipped[0]["path"]
        .as_str()
        .unwrap()
        .ends_with("notes/action.yml"));
}

#[test]
fn only_files_github_runs_are_checked() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bad = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: a/b@v1\npermissions:\n  contents: read\n";
    fs::create_dir_all(root.join(".git")).unwrap();
    write(root, ".github/workflows/ci.yaml", bad);
    write(root, ".github/workflow-templates/starter.yml", bad);
    // A nested repository's own root workflows run; a plain subfolder's do not.
    write(root, "vendor/nested/.git/HEAD", "ref: refs/heads/main\n");
    write(root, "vendor/nested/.github/workflows/ci.yml", bad);
    write(root, "examples/demo/.github/workflows/ci.yml", bad);
    // Not read by GitHub: a subfolder of workflows, another extension, a look-alike folder, .git.
    write(root, ".github/workflows/old/ci.yml", bad);
    write(root, ".github/workflows/ci.yml.txt", bad);
    write(
        root,
        ".github/workflow-templates/starter.properties.json",
        "{}",
    );
    write(root, "github/workflows/ci.yml", bad);
    write(root, ".git/.github/workflows/ci.yml", bad);
    write(root, ".github/dependabot.yml", "version: 2\n");
    let (code, result) = json(root, &[]);
    assert_eq!(code, 3, "{result}");
    let paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
    assert_eq!(
        paths,
        [
            ".github/workflow-templates/starter.yml",
            ".github/workflows/ci.yaml",
            "vendor/nested/.github/workflows/ci.yml"
        ]
    );
    assert_eq!(result["files_scanned"], 3);
    let skipped = result["skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 1, "{result}");
    assert!(skipped[0]["path"]
        .as_str()
        .unwrap()
        .contains("examples/demo"));

    // Named directly: the workflows folder, from inside it, or one loose file.
    let (code, result) = json(root, &[".github/workflows"]);
    assert_eq!((code, result["files_scanned"].clone()), (3, 1.into()));
    let (code, result) = json(&root.join(".github/workflows"), &[]);
    assert_eq!((code, result["files_scanned"].clone()), (3, 1.into()));
    write(root, "loose.yml", bad);
    let (code, result) = json(root, &["loose.yml"]);
    assert_eq!((code, result["files_scanned"].clone()), (3, 1.into()));
}

#[test]
fn actions_in_test_folders_of_a_repository_are_checked_only_when_used() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    // Each action runs a step with an unpinned remote action, so a checked one has a finding.
    let action = "name: x\nruns:\n  using: composite\n  steps:\n    - uses: a/b@v1\n";
    fs::create_dir_all(root.join(".git")).unwrap();
    // Shaped like this repository: benchmark cases holding a whole `.github` tree each.
    write(
        &root,
        "benchmark/workflows/cases/artipacked/dot-github/actions/a/action.yml",
        action,
    );
    write(&root, "tests/fixtures/actions/b/action.yaml", action);
    write(&root, "examples/demo/action.yml", action);
    // Used by a local `uses: ./…` from a checked workflow, or from a used action: checked.
    write(
        &root,
        "tests/fixtures/used/action.yml",
        action.replace("a/b@v1", "./tests/chained"),
    );
    write(&root, "tests/chained/action.yml", action);
    write(
        &root,
        ".github/workflows/ci.yml",
        format!("on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: ./tests/fixtures/used\n      - uses: ./.github/actions/local\n      - uses: c/d@{SHA}\n"),
    );
    // Always checked: under .github (even inside a folder named `test`), at the repository root,
    // and in other folders (a repository of several actions, like actions/cache's restore/ and save/).
    write(&root, ".github/actions/local/action.yml", action);
    write(&root, ".github/actions/unused/action.yml", action);
    write(&root, ".github/actions/test/action.yml", action);
    write(&root, "action.yml", action);
    write(&root, "restore/action.yml", action);

    let (code, result) = json(&root, &[]);
    assert_eq!(code, 3, "{result}");
    let mut paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            ".github/actions/local/action.yml",
            ".github/actions/test/action.yml",
            ".github/actions/unused/action.yml",
            "action.yml",
            "restore/action.yml",
            "tests/chained/action.yml",
        ],
        "{result}"
    );
    // The workflow, the five actions above, tests/chained and tests/fixtures/used (whose only
    // step is the local use, so it has no finding of its own).
    assert_eq!(result["files_scanned"], 8, "{result}");
    let mut skipped: Vec<(String, String)> = result["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let path = s["path"].as_str().unwrap().replace('\\', "/");
            let path = path.trim_start_matches("./");
            (path.to_string(), s["reason"].as_str().unwrap().to_string())
        })
        .collect();
    skipped.sort();
    let reason = "action in a test, example or benchmark folder that no checked workflow or action uses (pass it as a PATH to check it)";
    assert_eq!(
        skipped,
        [
            "benchmark/workflows/cases/artipacked/dot-github/actions/a/action.yml",
            "examples/demo/action.yml",
            "tests/fixtures/actions/b/action.yaml",
        ]
        .map(|p| (p.to_string(), reason.to_string()))
    );
    let run = workflows(&root, &[]);
    let stderr = run.stderr.replace('\\', "/");
    assert!(
        stderr.contains(&format!("Skipped ./examples/demo/action.yml: {reason}")),
        "{}",
        run.stderr
    );

    // Named as a PATH, the folder or the file is checked: the folder name only counts below
    // the scanned folder.
    let (code, result) = json(&root, &["benchmark/workflows/cases"]);
    assert_eq!(
        (code, result["files_scanned"].clone()),
        (3, 1.into()),
        "{result}"
    );
    let (code, result) = json(&root, &["tests/fixtures/actions/b/action.yaml"]);
    assert_eq!(
        (code, result["files_scanned"].clone()),
        (3, 1.into()),
        "{result}"
    );

    // Outside a git repository there is no telling where its root is, so every action is checked.
    fs::remove_dir(root.join(".git")).unwrap();
    let (code, result) = json(&root, &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["files_scanned"], 11, "{result}");
    assert_eq!(result["skipped"], serde_json::json!([]), "{result}");
}

#[test]
fn self_repo_dollar_slash_local_uses_check_test_folder_actions() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    let action = "name: x\nruns:\n  using: composite\n  steps:\n    - uses: a/b@v1\n";
    fs::create_dir_all(root.join(".git")).unwrap();
    write(
        &root,
        ".github/workflows/ci.yml",
        format!("on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: $/tests/direct\n      - uses: ./tests/first\n      - uses: c/d@{SHA}\n"),
    );
    write(&root, "tests/direct/action.yml", action);
    write(
        &root,
        "tests/first/action.yml",
        action.replace("a/b@v1", "$/tests/chained"),
    );
    write(&root, "tests/chained/action.yml", action);
    write(&root, "examples/unused/action.yml", action);

    let (code, result) = json(&root, &[]);
    assert_eq!(code, 3, "{result}");
    let mut paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
    paths.sort();
    assert_eq!(
        paths,
        ["tests/chained/action.yml", "tests/direct/action.yml"],
        "{result}"
    );
    assert_eq!(result["files_scanned"], 4, "{result}");
    let skipped: Vec<String> = result["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            s["path"]
                .as_str()
                .unwrap()
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string()
        })
        .collect();
    assert_eq!(skipped, ["examples/unused/action.yml"], "{result}");
}

#[test]
fn local_uses_path_variants_and_unresolvable_references_never_hide_test_actions() {
    let action = "name: x\nruns:\n  using: composite\n  steps:\n    - uses: a/b@v1\n";
    // Each local uses: variant that a GitHub runner can execute on Linux, macOS or Windows
    // must match the target test-folder action instead of skipping it.
    let cases = [
        ("double-slash-dot", ".//tests/used", "tests/used/action.yml"),
        (
            "double-slash-dollar",
            "$//tests/used",
            "tests/used/action.yml",
        ),
        ("backslash", r"./tests\used", "tests/used/action.yml"),
        ("case-variant", "./tests/used", "Tests/Used/action.yml"),
        (
            "double-slash-case",
            ".//tests/used",
            "Tests/Used/action.yml",
        ),
        (
            "lexical-parent-missing",
            "./ghost/../tests/used",
            "tests/used/action.yml",
        ),
    ];
    for (label, local_use, action_path) in cases {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        fs::create_dir_all(root.join(".git")).unwrap();
        write(
            &root,
            ".github/workflows/ci.yml",
            format!("on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: {local_use}\n      - uses: c/d@{SHA}\n"),
        );
        write(&root, action_path, action);
        write(&root, "examples/unrelated/action.yml", action);

        let (code, result) = json(&root, &[]);
        assert_eq!(code, 3, "{label}: {result}");
        let paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
        assert_eq!(paths, [action_path], "{label}: {result}");
        assert_eq!(result["files_scanned"], 2, "{label}: {result}");
        let skipped: Vec<String> = result["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                s["path"]
                    .as_str()
                    .unwrap()
                    .replace('\\', "/")
                    .trim_start_matches("./")
                    .to_string()
            })
            .collect();
        assert_eq!(
            skipped,
            ["examples/unrelated/action.yml"],
            "{label}: {result}"
        );
    }

    // Fail closed: an unresolvable local uses: (e.g. escaping the repo root with `..`) must never
    // leave candidate test actions deferred/skipped.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    fs::create_dir_all(root.join(".git")).unwrap();
    write(
        &root,
        ".github/workflows/ci.yml",
        format!("on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./../outside\n      - uses: c/d@{SHA}\n"),
    );
    write(&root, "tests/candidate/action.yml", action);
    let (code, result) = json(&root, &[]);
    assert_eq!(code, 3, "fail-closed unresolvable local uses: {result}");
    let paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
    assert_eq!(paths, ["tests/candidate/action.yml"], "{result}");
    assert_eq!(result["skipped"], serde_json::json!([]), "{result}");
}

#[test]
fn explicit_test_folder_path_alongside_parent_path_is_still_checked() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    let action = "name: x\nruns:\n  using: composite\n  steps:\n    - uses: a/b@v1\n";
    fs::create_dir_all(root.join(".git")).unwrap();
    write(
        &root,
        ".github/workflows/ci.yml",
        format!("on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: c/d@{SHA}\n"),
    );
    write(&root, "examples/demo/action.yml", action);
    write(&root, "tests/other/action.yml", action);

    // Passing `.` and `examples/demo` (or `examples`) in either order checks `examples/demo`
    // exactly once while still skipping unrelated `tests/other`.
    for args in [
        [".", "examples/demo"],
        ["examples/demo", "."],
        [".", "examples"],
        ["examples", "."],
    ] {
        let (code, result) = json(&root, &args);
        assert_eq!(code, 3, "{args:?}: {result}");
        let paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
        assert_eq!(paths, ["examples/demo/action.yml"], "{args:?}: {result}");
        assert_eq!(result["files_scanned"], 2, "{args:?}: {result}");
        let skipped: Vec<String> = result["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                s["path"]
                    .as_str()
                    .unwrap()
                    .replace('\\', "/")
                    .trim_start_matches("./")
                    .to_string()
            })
            .collect();
        assert_eq!(skipped, ["tests/other/action.yml"], "{args:?}: {result}");
    }
}

#[cfg(unix)]
#[test]
fn symlinked_ancestor_explicit_paths_and_local_uses_are_checked() {
    let temp = tempfile::tempdir().unwrap();
    let real_parent = temp.path().join("real");
    let sym_parent = temp.path().join("sym");
    let repo = real_parent.join("repo");
    let repo_unres = real_parent.join("repo-unres");
    let action = "name: x\nruns:\n  using: composite\n  steps:\n    - uses: a/b@v1\n";

    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("sub")).unwrap();
    write(
        &repo,
        ".github/workflows/ci.yml",
        format!("on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./tests/used\n      - uses: c/d@{SHA}\n"),
    );
    write(&repo, "Tests/Used/action.yml", action);
    write(&repo, "examples/demo/action.yml", action);
    write(&repo, "tests/other/action.yml", action);

    fs::create_dir_all(repo_unres.join(".git")).unwrap();
    fs::create_dir_all(repo_unres.join("sub")).unwrap();
    write(
        &repo_unres,
        ".github/workflows/ci.yml",
        format!("on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./../outside\n      - uses: c/d@{SHA}\n"),
    );
    write(&repo_unres, "tests/candidate/action.yml", action);

    std::os::unix::fs::symlink(&real_parent, &sym_parent).unwrap();
    let skipped_paths = |result: &Value| -> Vec<String> {
        let mut s: Vec<String> = result["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                e["path"]
                    .as_str()
                    .unwrap()
                    .replace('\\', "/")
                    .trim_start_matches("./")
                    .to_string()
            })
            .collect();
        s.sort();
        s
    };

    // 1. Single explicit test directory through a symlinked ancestor (relative and absolute).
    let abs_sym_demo = sym_parent.join("repo/examples/demo");
    let abs_sym_demo_str = abs_sym_demo.to_str().unwrap();
    for args in [["sym/repo/examples/demo"], [abs_sym_demo_str]] {
        let (code, result) = json(temp.path(), &args);
        assert_eq!(code, 3, "single explicit {args:?}: {result}");
        assert_eq!(result["files_scanned"], 1, "{args:?}: {result}");
        assert_eq!(
            result["skipped"],
            serde_json::json!([]),
            "{args:?}: {result}"
        );
        let paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
        assert!(
            paths.len() == 1 && paths[0].ends_with("examples/demo/action.yml"),
            "{args:?}: {result}"
        );
    }

    // 2. Scanning the repo via symlinked ancestor (`sym/repo` and `.` inside it): checks used
    //    case-variant action and skips unused test/example actions.
    let (code, result) = json(temp.path(), &["sym/repo"]);
    assert_eq!(code, 3, "sym/repo: {result}");
    let paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
    assert_eq!(paths, ["sym/repo/Tests/Used/action.yml"], "{result}");
    assert_eq!(
        skipped_paths(&result),
        [
            "sym/repo/examples/demo/action.yml",
            "sym/repo/tests/other/action.yml",
        ],
        "{result}"
    );
    let sym_repo = sym_parent.join("repo");
    let (code, result) = json(&sym_repo, &["."]);
    assert_eq!(code, 3, "cwd=sym/repo '.': {result}");
    let paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
    assert_eq!(paths, ["Tests/Used/action.yml"], "{result}");
    assert_eq!(
        skipped_paths(&result),
        ["examples/demo/action.yml", "tests/other/action.yml"],
        "{result}"
    );

    // 3. Combined repo root + explicit test folder through symlinked ancestor (both orders).
    for args in [
        ["sym/repo", "sym/repo/examples/demo"],
        ["sym/repo/examples/demo", "sym/repo"],
    ] {
        let (code, result) = json(temp.path(), &args);
        assert_eq!(code, 3, "combined {args:?}: {result}");
        let mut paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
        paths.sort();
        assert_eq!(
            paths,
            [
                "sym/repo/Tests/Used/action.yml",
                "sym/repo/examples/demo/action.yml",
            ],
            "{args:?}: {result}"
        );
        assert_eq!(result["files_scanned"], 3, "{args:?}: {result}");
        assert_eq!(
            skipped_paths(&result),
            ["sym/repo/tests/other/action.yml"],
            "{args:?}: {result}"
        );
    }

    // 4. Mixed canonical/non-canonical repo paths share the same canonical repo key for both
    //    case-variant local_uses_rel and fail-closed local_uses_unresolved.
    for (args, expected_found, expected_skipped) in [
        (
            ["sym/repo", "sym/repo/sub/../.github/workflows/ci.yml"],
            "sym/repo/Tests/Used/action.yml",
            vec![
                "sym/repo/examples/demo/action.yml",
                "sym/repo/tests/other/action.yml",
            ],
        ),
        (
            ["real/repo", "sym/repo/.github/workflows/ci.yml"],
            "real/repo/Tests/Used/action.yml",
            vec![
                "real/repo/examples/demo/action.yml",
                "real/repo/tests/other/action.yml",
            ],
        ),
    ] {
        let (code, result) = json(temp.path(), &args);
        assert_eq!(code, 3, "mixed rel {args:?}: {result}");
        let paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
        assert_eq!(paths, [expected_found], "{args:?}: {result}");
        assert_eq!(
            skipped_paths(&result),
            expected_skipped,
            "{args:?}: {result}"
        );
    }

    for (args, expected_found) in [
        (
            [
                "sym/repo-unres",
                "sym/repo-unres/sub/../.github/workflows/ci.yml",
            ],
            "sym/repo-unres/tests/candidate/action.yml",
        ),
        (
            ["real/repo-unres", "sym/repo-unres/.github/workflows/ci.yml"],
            "real/repo-unres/tests/candidate/action.yml",
        ),
    ] {
        let (code, result) = json(temp.path(), &args);
        assert_eq!(code, 3, "mixed unresolved {args:?}: {result}");
        let paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
        assert_eq!(paths, [expected_found], "{args:?}: {result}");
        assert_eq!(
            result["skipped"],
            serde_json::json!([]),
            "{args:?}: {result}"
        );
    }
}

#[test]
fn subdirectory_scan_checks_test_folder_actions_without_deferring() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    let action = "name: x\nruns:\n  using: composite\n  steps:\n    - uses: a/b@v1\n";
    let clean_action =
        format!("name: c\nruns:\n  using: composite\n  steps:\n    - uses: c/d@{SHA}\n");

    fs::create_dir_all(root.join(".git")).unwrap();
    write(
        &root,
        ".github/workflows/ci.yml",
        format!(
            "on: push\npermissions:\n  contents: read\njobs:\n  call:\n    uses: ./.github/workflows/reusable.yml\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./packages/pkg/tests/used\n      - uses: ./tests/fixtures/used\n      - uses: c/d@{SHA}\n"
        ),
    );
    write(
        &root,
        ".github/workflows/reusable.yml",
        format!(
            "on: workflow_call\njobs:\n  r:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./packages/pkg/tests/reusable_used\n      - uses: c/d@{SHA}\n"
        ),
    );
    write(&root, "packages/pkg/action.yml", &clean_action);
    write(&root, "packages/pkg/tests/used/action.yml", action);
    write(&root, "packages/pkg/tests/reusable_used/action.yml", action);
    write(&root, "tests/clean/action.yml", &clean_action);
    write(&root, "tests/fixtures/used/action.yml", action);
    write(&root, "examples/unused/action.yml", action);

    // 1. Subdirectory scan from repo root (`vorda workflows packages/pkg`): never walked
    //    `.github/workflows`, so it must fail closed and check every action under `packages/pkg`.
    let (code, result) = json(&root, &["packages/pkg"]);
    assert_eq!(code, 3, "packages/pkg: {result}");
    let mut paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "packages/pkg/tests/reusable_used/action.yml",
            "packages/pkg/tests/used/action.yml",
        ],
        "{result}"
    );
    assert_eq!(result["files_scanned"], 3, "{result}");
    assert_eq!(result["skipped"], serde_json::json!([]), "{result}");

    // 2. Scanning `.` from inside a subdirectory (`cd packages/pkg && vorda workflows .`).
    let (code, result) = json(&root.join("packages/pkg"), &["."]);
    assert_eq!(code, 3, "cd packages/pkg '.': {result}");
    let mut paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
    paths.sort();
    assert_eq!(
        paths,
        ["tests/reusable_used/action.yml", "tests/used/action.yml"],
        "{result}"
    );
    assert_eq!(result["files_scanned"], 3, "{result}");
    assert_eq!(result["skipped"], serde_json::json!([]), "{result}");

    // 3. Explicit `tests` subdirectory containing nested `fixtures/`.
    let (code, result) = json(&root, &["tests"]);
    assert_eq!(code, 3, "tests: {result}");
    let paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
    assert_eq!(paths, ["tests/fixtures/used/action.yml"], "{result}");
    assert_eq!(result["files_scanned"], 2, "{result}");
    assert_eq!(result["skipped"], serde_json::json!([]), "{result}");

    // 4. Caller workflow file + subdirectory (reusable workflow is not walked): still checks both.
    let (code, result) = json(&root, &[".github/workflows/ci.yml", "packages/pkg"]);
    assert_eq!(code, 3, "ci.yml + packages/pkg: {result}");
    let mut paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "packages/pkg/tests/reusable_used/action.yml",
            "packages/pkg/tests/used/action.yml",
        ],
        "{result}"
    );
    assert_eq!(result["files_scanned"], 4, "{result}");
    assert_eq!(result["skipped"], serde_json::json!([]), "{result}");

    // 5. Full repository scan still defers unused actions while checking all used ones.
    let (code, result) = json(&root, &["."]);
    assert_eq!(code, 3, "full repo '.': {result}");
    let mut paths: Vec<_> = found(&result).into_iter().map(|f| f.0).collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "packages/pkg/tests/reusable_used/action.yml",
            "packages/pkg/tests/used/action.yml",
            "tests/fixtures/used/action.yml",
        ],
        "{result}"
    );
    let mut skipped: Vec<String> = result["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            s["path"]
                .as_str()
                .unwrap()
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string()
        })
        .collect();
    skipped.sort();
    assert_eq!(
        skipped,
        ["examples/unused/action.yml", "tests/clean/action.yml"],
        "{result}"
    );
}

#[test]
fn a_matrix_with_any_expression_in_it_is_unchecked_not_guessed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let job = |matrix: &str| {
        format!(
            "on: push\njobs:\n  a:\n    runs-on: x\n    container: ${{{{ matrix.img }}}}\n    strategy:\n      matrix:\n{matrix}    steps:\n      - uses: a/b@{SHA}\npermissions:\n  contents: read\n"
        )
    };
    let digest = format!("sha256:{}", "c".repeat(64));
    for matrix in [
        // A literal list plus an include GitHub fills in at run time.
        format!("        img: ['node:22@{digest}']\n        include: ${{{{ fromJSON(inputs.more) }}}}\n"),
        format!("        img: ['node:22@{digest}']\n        include:\n          - ${{{{ fromJSON(inputs.more) }}}}\n"),
        // An expression written inside a literal value.
        "        img: [\"${{ inputs.image }}\"]\n".to_string(),
    ] {
        write(root, ".github/workflows/m.yml", job(&matrix));
        let (code, result) = json(root, &[]);
        assert_eq!(code, 0, "{matrix}{result}");
        assert_eq!(result["findings"], serde_json::json!([]), "{matrix}");
        assert_eq!(result["unchecked"][0]["image"], "${{ matrix.img }}", "{matrix}");
    }
}

#[test]
fn named_files_and_parent_paths_follow_the_same_rules() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bad = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: a/b@v1\npermissions:\n  contents: read\n";
    let repo = root.join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    write(&repo, "loose.yml", bad);
    write(&repo, "sub/.github/workflows/bad.yml", bad);
    write(&repo, ".github/workflows/ci.yml", bad);
    // A named file is checked even inside a named folder, and once when the folder holds it.
    for (args, files, found) in [
        (vec![".", "loose.yml"], 2, 2),
        (vec![".", "sub/.github/workflows/bad.yml"], 2, 2),
        (vec![".github/workflows/ci.yml", "."], 1, 1),
        (vec![".", ".github/workflows/ci.yml"], 1, 1),
    ] {
        let (code, result) = json(&repo, &args);
        assert_eq!(code, 3, "{args:?} {result}");
        assert_eq!(result["files_scanned"], files, "{args:?} {result}");
        assert_eq!(
            result["findings"].as_array().unwrap().len(),
            found,
            "{args:?}"
        );
    }
    // `..` out of a repository reaches a folder that is not inside it.
    write(root, "other/.github/workflows/ci.yml", bad);
    let (code, result) = json(&repo, &["../other"]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["skipped"], serde_json::json!([]), "{result}");
    // And `..` back into it still applies its root rule.
    let (code, result) = json(&repo.join("sub"), &["../sub"]);
    assert_eq!(code, 2, "{result}");
    assert_eq!(result["skipped"].as_array().unwrap().len(), 1, "{result}");
}

#[test]
fn text_output_escapes_control_characters_and_ci_commands() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/ci.yml",
        "on: push\njobs:\n  \"evil\\e[31m\\nfake\":\n    runs-on: x\n    steps:\n      - uses: \"a/b@##[error]x\"\npermissions:\n  contents: read\n",
    );
    let run = workflows(root, &[]);
    assert_eq!(run.code, 3, "{}", run.stdout);
    assert!(!run.stdout.contains('\u{1b}'), "{}", run.stdout);
    assert!(!run.stdout.contains("##"), "{}", run.stdout);
    assert_eq!(run.stdout.lines().count(), 2, "{}", run.stdout);
    assert!(
        run.stdout.contains("(job evil\\u{1b}[31m\\nfake, step 1)"),
        "{}",
        run.stdout
    );
}

#[test]
fn unreadable_or_invalid_files_make_the_result_unknown_unless_issues_are_found() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let good =
        format!("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: a/b@{SHA}\npermissions:\n  contents: read\n");
    write(root, ".github/workflows/good.yml", &good);
    write(root, ".github/workflows/broken.yml", "jobs: [unclosed\n");
    write(
        root,
        ".github/workflows/huge.yml",
        format!(
            "on: push\n#{}\npermissions:\n  contents: read\n",
            "x".repeat(1 << 20)
        ),
    );
    write(root, ".github/workflows/empty.yml", "");
    write(
        root,
        ".github/workflows/dynamic.yml",
        "on: push\njobs:\n  a:\n    steps:\n      - uses: ${{ inputs.action }}\npermissions:\n  contents: read\n",
    );
    let (code, result) = json(root, &[]);
    assert_eq!(code, 2, "{result}");
    assert_eq!(result["status"], "unknown");
    assert_eq!(result["files_scanned"], 2);
    assert_eq!(result["errors"].as_array().unwrap().len(), 4, "{result}");
    let run = workflows(root, &[]);
    assert_eq!(run.code, 2);
    assert!(
        run.stdout
            .starts_with("Not a clean result (exit 2): no issues found in 2 workflow or action files, but 4 files or folders"),
        "{}",
        run.stdout
    );
    assert!(run.stderr.contains("broken.yml"), "{}", run.stderr);

    // Findings win over files that could not be checked.
    write(root, ".github/workflows/bad.yml", good.replace(SHA, "v1"));
    let (code, result) = json(root, &[]);
    assert_eq!((code, result["status"].clone()), (3, "issues-found".into()));

    // An alias bomb and deep nesting finish quickly as unknown.
    let mut bomb = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
    for i in 1..30 {
        let p = i - 1;
        bomb.push_str(&format!(
            "a{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}]\n"
        ));
    }
    let bombs = temp.path().join("bombs");
    write(
        &bombs,
        ".github/workflows/bomb.yml",
        format!("{bomb}jobs:\n  a:\n    steps: *a29\npermissions:\n  contents: read\n"),
    );
    write(
        &bombs,
        ".github/workflows/deep.yml",
        format!("jobs: {}{}\n", "[".repeat(100_000), "]".repeat(100_000)),
    );
    let started = Instant::now();
    let (code, result) = json(&bombs, &[]);
    assert_eq!(code, 2, "{result}");
    assert!(started.elapsed().as_secs() < 20);
    // The bomb is read without expanding it (aliases share nodes); the nesting is refused.
    assert_eq!(result["files_scanned"], 1, "{result}");
    assert_eq!(result["errors"].as_array().unwrap().len(), 1, "{result}");
}

/// The largest peak memory, in KiB, of any child process this test binary has waited for.
#[cfg(target_os = "linux")]
fn children_peak_kib() -> i64 {
    // SAFETY: getrusage only writes the struct it is given.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, &mut usage) },
        0
    );
    usage.ru_maxrss
}

#[test]
fn alias_reuse_that_multiplies_work_makes_the_file_unknown() {
    // A job of 1500 steps reused by 1500 job aliases is 2.25 million steps from a 40 KB file:
    // long run: lines under a dangerous trigger (time) and unpinned uses: (one finding each, memory).
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let line = "echo word ".repeat(20);
    let jobs: String = (0..1500).map(|i| format!("  b{i}: *a\n")).collect();
    let runs = format!(
        "on: pull_request_target\npermissions: {{}}\njobs:\n  a: &a\n    runs-on: x\n    steps:\n      - run: &x \"{line}\"\n{}{jobs}",
        "      - run: *x\n".repeat(1500)
    );
    let uses = format!(
        "on: push\npermissions: {{}}\njobs:\n  a: &a\n    runs-on: x\n    steps:\n      - &s {{uses: a/b@v1}}\n{}{jobs}",
        "      - *s\n".repeat(1500)
    );
    // One job whose steps reuse one big step: a step with 40000 keys read for its uses: 40000
    // times (pinning rules), and a 25000-line script read 5000 times (trigger rules).
    let keys: String = (0..40000).map(|k| format!("k{k}: x, ")).collect();
    let keys = format!(
        "on: push\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - &s {{{keys}uses: a/b@v1}}\n{}",
        "      - *s\n".repeat(40000)
    );
    let script = |line: &str, lines: usize, reuse: usize| {
        format!(
            "on: pull_request_target\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - &s\n        run: |\n{}{}",
            format!("          {line}\n").repeat(lines),
            "      - *s\n".repeat(reuse)
        )
    };
    // Each of these two is over the budget only through one charge: a 200 KB line read 5000
    // times (bytes read), and 25000 one-letter lines checked 250 times (lines checked).
    // A workflow-level write scope copies its inheriting jobs into each finding: 2000 scopes
    // and 2000 jobs. And one invalid permissions block reused by 1500 job aliases.
    let scopes: String = (0..2000).map(|i| format!("  s{i}: write\n")).collect();
    let inheriting: String = (0..2000)
        .map(|i| format!("  j{i}: {{runs-on: x}}\n"))
        .collect();
    let perms = format!("on: push\npermissions:\n{scopes}jobs:\n{inheriting}");
    let bad: String = (0..2000).map(|i| format!("s{i}: bad, ")).collect();
    let bad_perms =
        format!("on: push\njobs:\n  a: &a {{runs-on: x, permissions: {{{bad}}}}}\n{jobs}");
    let long = script(&"x".repeat(200_000), 1, 5000);
    let lines = script("x", 25000, 250);
    write(root, ".github/workflows/bad-perms.yml", &bad_perms);
    write(root, ".github/workflows/keys.yml", &keys);
    write(root, ".github/workflows/perms.yml", &perms);
    write(root, ".github/workflows/lines.yml", &lines);
    write(root, ".github/workflows/long.yml", &long);
    write(root, ".github/workflows/runs.yml", &runs);
    write(
        root,
        ".github/workflows/script.yml",
        script("echo hi", 25000, 5000),
    );
    write(root, ".github/workflows/uses.yml", &uses);
    let started = Instant::now();
    let (code, result) = json(root, &[]);
    assert!(started.elapsed().as_secs() < 20);
    #[cfg(target_os = "linux")]
    assert!(
        children_peak_kib() < 512 * 1024,
        "peak {} KiB",
        children_peak_kib()
    );
    assert_eq!(code, 2, "{result}");
    assert_eq!(result["status"], "unknown");
    assert_eq!(result["findings"], serde_json::json!([]));
    assert_eq!(result["files_scanned"], 0);
    let errors = result["errors"].as_array().unwrap();
    let names = [
        "bad-perms",
        "keys",
        "lines",
        "long",
        "perms",
        "runs",
        "script",
        "uses",
    ];
    assert_eq!(errors.len(), names.len(), "{result}");
    for (error, name) in errors.iter().zip(names) {
        assert!(
            error["path"]
                .as_str()
                .unwrap()
                .ends_with(&format!("{name}.yml")),
            "{error}"
        );
        assert!(
            error["error"].as_str().unwrap().contains("too much work"),
            "{error}"
        );
    }

    // Every other walk stops too: aliased `on:` events, matrix values, `with:` inputs and
    // permission scopes of a 450 KB value; uses: errors reused 2.25 million times; a script
    // whose 38000 lines are each a checkout; and a 20 KB pinned image built for 2000 matrix values.
    let more = temp.path().join("more");
    let big = "A".repeat(450_000);
    let many = |item: &str, n: usize| item.repeat(n);
    let error_steps = format!(
        "      - &s {{uses: \"${{{{x}}}}\"}}\n{}",
        many("      - *s\n", 1500)
    );
    let shapes = [
        ("errors", format!("on: push\npermissions: {{}}\njobs:\n  a: &j\n    runs-on: x\n    steps:\n{error_steps}{jobs}").replace("*a\n", "*j\n")),
        ("events", format!("name: &a {big}\non: [{}push]\njobs:\n  j:\n    runs-on: x\n    permissions: {{}}\n", many("*a,", 120_000))),
        ("images", format!("on: push\njobs:\n  j:\n    runs-on: x\n    permissions: {{}}\n    container: \"{}${{{{ matrix.os }}}}@sha256:{}\"\n    strategy:\n      matrix:\n        os: [{}b]\n", "X".repeat(20_000), "0".repeat(64), many("a, ", 2000))),
        ("lines", format!("on: pull_request_target\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n{}", many("          gh pr checkout 1\n", 38_000))),
        ("matrix", format!("on: push\njobs:\n  j:\n    runs-on: x\n    permissions: {{}}\n    env:\n      X: &a {big}\n    container: ${{{{ matrix.os }}}}\n    strategy:\n      matrix:\n        os: [{}b]\n", many("*a,", 120_000))),
        ("perms", format!("name: &a {big}\non: push\npermissions: {{{}x: write}}\njobs:\n  j:\n    runs-on: x\n  k:\n    runs-on: x\n", many("*a : write, ", 45_000))),
        ("with", format!("on: pull_request_target\npermissions: {{}}\njobs:\n  a:\n    env:\n      X: &a {big}\n    uses: ./x.yml\n    with: {{{}z: 1}}\n", (0..45_000).map(|k| format!("k{k:x}: *a, ")).collect::<String>())),
    ];
    for (name, text) in &shapes {
        write(&more, &format!(".github/workflows/{name}.yml"), text);
    }
    let started = Instant::now();
    let (code, result) = json(&more, &[]);
    assert!(started.elapsed().as_secs() < 20);
    #[cfg(target_os = "linux")]
    assert!(
        children_peak_kib() < 512 * 1024,
        "peak {} KiB",
        children_peak_kib()
    );
    assert_eq!(code, 2, "{result}");
    assert_eq!(result["findings"], serde_json::json!([]));
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), shapes.len(), "{result}");
    for (error, (name, _)) in errors.iter().zip(&shapes) {
        assert!(
            error["path"]
                .as_str()
                .unwrap()
                .ends_with(&format!("{name}.yml")),
            "{error}"
        );
        assert!(
            error["error"].as_str().unwrap().contains("too much work"),
            "{error}"
        );
    }

    // Findings elsewhere still win, and none come from the file that ran out of work.
    let bad = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: a/b@v1\n";
    write(root, ".github/workflows/bad.yml", bad);
    let (code, result) = json(root, &[]);
    assert_eq!(code, 3, "{result}");
    let paths: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(paths, ["./.github/workflows/bad.yml"], "{result}");

    // A large workflow without that reuse is checked in full: 1000 steps, 1000 findings.
    let big = temp.path().join("big");
    let steps = format!("      - uses: a/b@v1\n        if: github.event_name == 'push'\n      - run: |\n          {line}\n").repeat(1000);
    write(
        &big,
        ".github/workflows/big.yml",
        format!("on: pull_request_target\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    steps:\n{steps}"),
    );
    let (code, result) = json(&big, &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["files_scanned"], 1);
    let unpinned = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "unpinned-uses")
        .count();
    assert_eq!(unpinned, 1000);
}

#[test]
fn nothing_to_check_bad_arguments_and_named_paths() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let run = workflows(root, &[]);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert_eq!(
        run.stdout,
        "Not a clean result (exit 2): no workflow or action files found.\n"
    );
    assert_eq!(workflows(root, &["--typo"]).code, 64);
    let missing = workflows(root, &["missing"]);
    assert_eq!(missing.code, 2);
    assert!(
        missing.stderr.contains("nothing was checked"),
        "{}",
        missing.stderr
    );
    let help = workflows(root, &["--help"]);
    assert_eq!(help.code, 0);
    assert!(help.stdout.starts_with("Usage: vorda workflows"));
}

#[cfg(unix)]
#[test]
fn symbolic_links_are_never_followed_and_make_the_result_unknown() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    let outside = temp.path().join("outside.yml");
    fs::write(
        &outside,
        "on: push\njobs:\n  a:\n    steps:\n      - uses: a/b@v1\npermissions:\n  contents: read\n",
    )
    .unwrap();
    write(
        &root,
        ".github/workflows/real.yml",
        format!("on: push\njobs:\n  a:\n    steps:\n      - uses: a/b@{SHA}\npermissions:\n  contents: read\n"),
    );
    std::os::unix::fs::symlink(&outside, root.join(".github/workflows/linked.yml")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("unrelated.yml")).unwrap();
    let (code, result) = json(&root, &[]);
    assert_eq!(code, 2, "{result}");
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{result}");
    assert_eq!(errors[0]["error"], "symbolic link (not followed)");
    assert!(result["findings"].as_array().unwrap().is_empty());
    std::os::unix::fs::symlink(&root, temp.path().join("linked-root")).unwrap();
    assert_eq!(workflows(temp.path(), &["linked-root"]).code, 2);
}

#[test]
fn a_token_in_a_value_or_a_path_is_never_printed() {
    let temp = tempfile::tempdir().unwrap();
    let mut rng = Rng(0x0057_0F10_0001);
    let [in_uses, in_image, in_path] = ["ghp_", "ghs_", "gho_"].map(|p| rng.token(p));
    let tokens = [in_uses.clone(), in_image.clone(), in_path.clone()];
    let root = temp.path().join(&in_path);
    write(
        &root,
        ".github/workflows/leak.yml",
        format!(
            "on: push\njobs:\n  a:\n    container: registry.example/{in_image}:1\n    steps:\n      - uses: org/{in_uses}@v1\npermissions:\n  contents: read\n"
        ),
    );
    write(
        &root,
        ".github/workflows/broken.yml",
        format!("on: push\njobs:\n  a:\n    steps:\n      - uses: [broken {in_uses}\npermissions:\n  contents: read\n"),
    );
    for args in [&[][..], &["--json"][..]] {
        let run = workflows_in(&root, args, &tokens);
        assert_eq!(run.code, 3, "exit");
    }
    let run = workflows_in(temp.path(), &[root.to_str().unwrap(), "--json"], &tokens);
    assert_eq!(run.code, 3, "exit");
}

#[test]
fn obfuscation_reports_only_simplifiable_scripts_and_opaque_action_syntax() {
    let dir = tempfile::tempdir().unwrap();
    let workflow = r#"on: push
permissions: {}
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ format('{0}', 'hello') }}"
      - run: echo "${{ github.sha || 'x' }}"
      - run: echo "${{ format('{0}{1}', 'a') }}"
      - uses: owner/action/./sub@v1
      - uses: owner/action/sub@v1
      - uses: owner/action@v1
        with: ${{ fromJSON(inputs.options) }}
      - uses: owner/action@v1
        with: {a: "${{ inputs.value }}"}
"#;
    write(dir.path(), ".github/workflows/obfuscation.yml", workflow);
    let (code, data) = json(dir.path(), &[]);
    assert_eq!(code, 3);
    let mut lines = data["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "obfuscation")
        .map(|f| f["line"].as_u64().unwrap())
        .collect::<Vec<_>>();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            line_of(workflow, "format('{0}',"),
            line_of(workflow, "owner/action/./sub"),
            line_of(workflow, "with: ${{ fromJSON"),
        ]
    );
}

#[test]
fn standalone_checkout_reports_only_known_versions_that_persist_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let workflow = r#"on: push
permissions: {}
jobs:
  persists:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
  opts_out:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
  unknown:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@custom
"#;
    write(dir.path(), ".github/workflows/checkout.yml", workflow);
    let (code, data) = json(dir.path(), &[]);
    assert_eq!(code, 3);
    let findings = data["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "artipacked")
        .map(|f| (f["job"].as_str().unwrap(), f["line"].as_u64().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(
        findings,
        [("persists", line_of(workflow, "actions/checkout@v4"))]
    );
}

#[test]
fn block_scalar_and_whitespace_wrapped_uses_are_trimmed_consistently() {
    let dir = tempfile::tempdir().unwrap();
    let digest = format!("sha256:{}", "b".repeat(64));
    let workflow = format!(
        "on: push
permissions: {{}}
jobs:
  pinned:
    runs-on: ubuntu-latest
    steps:
      - uses: |
          actions/checkout@{SHA}
        with:
          persist-credentials: false
      - uses: >
          actions/checkout@{SHA}
        with:
          persist-credentials: false
      - uses: '  actions/checkout@{SHA}  '
        with:
          persist-credentials: false
      - uses: |
          docker://alpine@{digest}
      - uses: |
          ./local-action
      - uses: |
          $/.github/actions/self-repo
  unpinned:
    runs-on: ubuntu-latest
    steps:
      - uses: |
          actions/checkout@v4
        with:
          persist-credentials: false
      - uses: |
          actions/checkout@{SHA}
          extra
        with:
          persist-credentials: false
      - uses: |
          aquasecurity/setup-trivy@{SHA}
  artipacked_block:
    runs-on: ubuntu-latest
    steps:
      - uses: |
          actions/checkout@v4
"
    );
    write(dir.path(), ".github/workflows/block-uses.yml", &workflow);
    let (code, data) = json(dir.path(), &[]);
    assert_eq!(code, 3, "{data:#}");
    let unpinned: Vec<(&str, &str, &str)> = data["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "unpinned-uses")
        .map(|f| {
            (
                f["job"].as_str().unwrap(),
                f["uses"].as_str().unwrap(),
                f["ref"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        unpinned,
        vec![
            ("unpinned", "actions/checkout@v4", "v4"),
            (
                "unpinned",
                &format!("actions/checkout@{SHA}\nextra"),
                &format!("{SHA}\nextra"),
            ),
            ("artipacked_block", "actions/checkout@v4", "v4"),
        ]
    );
    assert!(data["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule"] == "unpinned-tools"
            && f["uses"] == format!("aquasecurity/setup-trivy@{SHA}")));
    assert!(data["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule"] == "artipacked"
            && f["job"] == "artipacked_block"
            && f["uses"] == "actions/checkout@v4"));
}

#[test]
fn trimmed_uses_is_honored_by_every_workflow_rule() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".github/workflows/pr-target.yml",
        format!(
            "on: pull_request_target
permissions: {{}}
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: \" actions/checkout@{SHA}\"
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
          allow-unsafe-pr-checkout: true
"
        ),
    );
    write(
        dir.path(),
        ".github/workflows/release.yml",
        format!(
            "on: release
permissions: {{}}
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: \" actions/setup-node@{SHA}\"
        with:
          cache: npm
      - uses: \" pypa/gh-action-pypi-publish@{SHA}\"
        with:
          password: ${{{{ secrets.PYPI_TOKEN }}}}
      - uses: \" actions/create-github-app-token@v2.0.0\"
        with:
          owner: acme
"
        ),
    );
    write(
        dir.path(),
        ".github/workflows/issues.yml",
        format!(
            "on: issues
permissions: {{}}
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: \" actions/github-script@{SHA}\"
        with:
          script: console.log(\"${{{{ github.event.issue.title }}}}\")
"
        ),
    );
    let (code, data) = json(dir.path(), &[]);
    assert_eq!(code, 3, "{data:#}");
    let findings = data["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["rule"] == "dangerous-triggers" && f["checkout"].is_string()),
        "triggers.rs missed space-prefixed dangerous checkout: {data:#}"
    );
    assert!(
        findings.iter().any(|f| f["rule"] == "unsafe-checkout"),
        "unsafe_checkout.rs missed space-prefixed allow-unsafe-pr-checkout: {data:#}"
    );
    assert!(
        findings.iter().any(|f| f["rule"] == "cache-poisoning"),
        "cache_poisoning.rs missed space-prefixed setup-node cache: {data:#}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["rule"] == "use-trusted-publishing"),
        "trusted_publishing.rs missed space-prefixed pypi publish: {data:#}"
    );
    assert!(
        findings.iter().any(|f| f["rule"] == "github-app"),
        "github_app.rs missed space-prefixed create-github-app-token: {data:#}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["rule"] == "template-injection" && f["sink"] == "script"),
        "injection.rs missed space-prefixed github-script: {data:#}"
    );
}
