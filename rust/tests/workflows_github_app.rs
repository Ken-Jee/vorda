//! `vorda workflows`: `actions/create-github-app-token` steps that mint a broader GitHub App token
//! than the job needs (`github-app`), with inputs read the way the action reads them.

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

fn scan(root: &Path, args: &[&str]) -> (i32, Value, String) {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .env(
            "VORDA_ADVISORY_DB_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/no-advisory-db"),
        )
        .current_dir(root)
        .arg("--state")
        .arg(state.path().join("never-created"))
        .arg("workflows")
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let json = serde_json::from_str(&stdout).unwrap_or(Value::Null);
    (output.status.code().unwrap(), json, stdout)
}

/// (line, severity, input) of every `github-app` finding, sorted.
fn found(result: &Value) -> Vec<(u64, String, String)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "github-app")
        .map(|f| {
            (
                f["line"].as_u64().unwrap(),
                f["severity"].as_str().unwrap().to_string(),
                f["input"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn rows(list: &[(u64, &str, &str)]) -> Vec<(u64, String, String)> {
    list.iter()
        .map(|&(l, s, i)| (l, s.to_string(), i.to_string()))
        .collect()
}

const HEAD: &str =
    "on: push\npermissions: {}\njobs:\n  app:\n    runs-on: ubuntu-latest\n    steps:\n";
/// v3.4.0, the release whose input handling the shared cases follow.
const USES: &str =
    "      - uses: actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0\n";

/// The `github-app` findings of one workflow whose only step is the app token action with
/// `with` (each line indented under `with:`). Line 7 is `uses:`, line 9 the first input.
fn one_step(with: &[&str]) -> Vec<(u64, String, String)> {
    let dir = tempfile::tempdir().unwrap();
    let mut text = format!("{HEAD}{USES}        with:\n");
    for line in with {
        text.push_str(&format!("          {line}\n"));
    }
    write(dir.path(), ".github/workflows/app.yml", text);
    let (_, result, _) = scan(dir.path(), &["--json"]);
    found(&result)
}

const KEY: &str = "client-id: ${{ vars.APP_CLIENT_ID }}";
const PEM: &str = "private-key: ${{ secrets.APP_PRIVATE_KEY }}";

#[test]
fn the_reference_cases_are_reported_where_zizmor_reports_them() {
    let dir = tempfile::tempdir().unwrap();
    let step = |name: &str, with: &[&str]| {
        let mut s = format!(
            "      - name: {name}\n{}        with:\n",
            USES.replacen("      - ", "        ", 1)
        );
        for line in with {
            s.push_str(&format!("          {line}\n"));
        }
        s
    };
    let text = [
        HEAD.to_string(),
        step(
            "revoke-off",
            &[
                "skip-token-revoke: true",
                KEY,
                PEM,
                "permission-issues: write",
            ],
        ),
        step(
            "revoke-maybe",
            &[
                "skip-token-revoke: ${{ github.ref_name == 'main' }}",
                KEY,
                PEM,
                "permission-issues: write",
            ],
        ),
        step(
            "owner-only",
            &["owner: octo", KEY, PEM, "permission-issues: write"],
        ),
        step("owner-no-permissions", &["owner: octo", KEY, PEM]),
        step(
            "owner-with-repositories",
            &[
                "owner: octo",
                "repositories: octo/docs",
                KEY,
                PEM,
                "permission-issues: write",
            ],
        ),
        step(
            "owner-org-only",
            &["owner: octo", KEY, PEM, "permission-members: write"],
        ),
        step(
            "owner-org-and-repo",
            &[
                "owner: octo",
                KEY,
                PEM,
                "permission-members: write",
                "permission-issues: write",
            ],
        ),
    ]
    .concat();
    write(dir.path(), ".github/workflows/app.yml", &text);
    let (code, result, _) = scan(dir.path(), &["--json"]);
    assert_eq!(code, 3);
    assert_eq!(
        found(&result),
        rows(&[
            (10, "medium", "skip-token-revoke: true"),
            (
                17,
                "low",
                "skip-token-revoke: ${{ github.ref_name == 'main' }}"
            ),
            (24, "high", "owner: octo"),
            (29, "medium", "permission-*"),
            (31, "high", "owner: octo"),
            (52, "high", "owner: octo"),
        ])
    );
    let step = &result["findings"].as_array().unwrap()[0];
    assert_eq!(step["job"], "app");
    assert_eq!(step["step"], 1);
    assert!(step["uses"]
        .as_str()
        .unwrap()
        .starts_with("actions/create-github-app-token@"));
}

#[test]
fn owner_counts_only_when_the_action_sees_a_value() {
    for value in [
        "owner: octo",
        "Owner: octo",
        "OWNER: octo",
        "owner: \"octo\"",
        "owner: '  octo  '",
        "owner: octo-${{ inputs.suffix }}",
    ] {
        let shown = format!(
            "owner: {}",
            value
                .split_once(": ")
                .unwrap()
                .1
                .trim_matches(['"', '\''])
                .trim()
        );
        assert_eq!(
            one_step(&[value, "permission-contents: read"]),
            rows(&[(9, "high", &shown)]),
            "{value}"
        );
    }
    for value in [
        "owner: ''",
        "owner: \"   \"",
        "owner:",
        "owner: ~",
        "owner: null",
    ] {
        assert_eq!(
            one_step(&[value, "permission-contents: read"]),
            rows(&[]),
            "{value}"
        );
    }
    assert_eq!(
        one_step(&[
            "owner: ${{ github.repository_owner }}",
            "permission-contents: read"
        ]),
        rows(&[(9, "medium", "owner: ${{ github.repository_owner }}")])
    );
}

#[test]
fn repositories_count_when_any_name_is_left_after_splitting() {
    let scoped =
        |repositories: &str| one_step(&["owner: octo", repositories, "permission-contents: read"]);
    for value in [
        "repositories: docs",
        "Repositories: docs",
        "repositories: \"docs, api\"",
        "repositories: ',docs'",
        "repositories: ${{ github.event.repository.name }}",
        "repositories: ${{ inputs.a }},${{ inputs.b }}",
    ] {
        assert_eq!(scoped(value), rows(&[]), "{value}");
    }
    for value in [
        "repositories: ''",
        "repositories: ' , ,'",
        "repositories:",
        "repositories: ~",
    ] {
        assert_eq!(
            scoped(value),
            rows(&[(9, "high", "owner: octo")]),
            "{value}"
        );
    }
    // A block list of names, and one of only commas and blank lines.
    let dir = tempfile::tempdir().unwrap();
    let text = format!("{HEAD}{USES}        with:\n          owner: octo\n          permission-contents: read\n          repositories: |\n            docs\n            api\n      - uses: actions/create-github-app-token@v2\n        with:\n          owner: octo\n          permission-contents: read\n          repositories: |\n            ,\n\n            ,\n");
    write(dir.path(), ".github/workflows/app.yml", text);
    let (_, result, _) = scan(dir.path(), &["--json"]);
    assert_eq!(found(&result), rows(&[(16, "high", "owner: octo")]));
}

#[test]
fn only_organization_permissions_need_no_repository_list() {
    let owner = rows(&[(9, "high", "owner: octo")]);
    for permissions in [
        &["permission-members: write"][..],
        &["permission-organization-secrets: read"],
        &["permission-organization-copilot-agent-settings: write"],
        &[
            "permission-custom-properties-for-organizations: read",
            "permission-members: read",
        ],
        &["Permission-Members: write"],
        // An empty permission input is ignored, so only the organization one is asked for.
        &["permission-members: write", "permission-contents: ''"],
    ] {
        let mut with = vec!["owner: octo"];
        with.extend_from_slice(permissions);
        assert_eq!(one_step(&with), rows(&[]), "{permissions:?}");
    }
    for permissions in [
        &["permission-members: write", "permission-contents: read"][..],
        &["permission-organization: write"],
        &["permission-repository-hooks: write"],
    ] {
        let mut with = vec!["owner: octo"];
        with.extend_from_slice(permissions);
        assert_eq!(one_step(&with), owner, "{permissions:?}");
    }
    // An empty expression would leave only organization permissions, so it may not apply.
    assert_eq!(
        one_step(&[
            "owner: octo",
            "permission-members: write",
            "permission-issues: ${{ inputs.issues }}",
        ]),
        rows(&[(9, "medium", "owner: octo")])
    );
}

#[test]
fn permissions_count_only_with_the_permission_dash_prefix_and_a_value() {
    let all = rows(&[(7, "medium", "permission-*")]);
    for with in [
        &[KEY][..],
        &[KEY, "permission-contents: ''"],
        &[KEY, "permission-contents:"],
        &[KEY, "permission-contents: ~"],
        &[KEY, "permission_contents: read"],
        &[KEY, "permissions: read"],
    ] {
        assert_eq!(one_step(with), all, "{with:?}");
    }
    for with in [
        &[KEY, "permission-contents: read"][..],
        &[KEY, "Permission-Contents: read"],
        &[KEY, "PERMISSION-CONTENTS: read"],
        &[KEY, "permission-contents: ${{ inputs.access }}"],
        &[
            KEY,
            "permission-pull-requests: write",
            "permission-contents: ''",
        ],
    ] {
        assert_eq!(one_step(with), rows(&[]), "{with:?}");
    }
    // No `with:` at all: this repository, every permission.
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".github/workflows/app.yml",
        format!("{HEAD}{USES}"),
    );
    let (_, result, _) = scan(dir.path(), &["--json"]);
    assert_eq!(found(&result), all);
}

#[test]
fn only_the_spellings_the_action_reads_as_true_skip_revocation() {
    for value in ["true", "True", "TRUE", "'true'", "\"TRUE\"", " true "] {
        let line = format!("skip-token-revoke: {value}");
        let shown = format!(
            "skip-token-revoke: {}",
            value.trim().trim_matches(['"', '\''])
        );
        assert_eq!(
            one_step(&[&line, "permission-contents: read"]),
            rows(&[(9, "medium", &shown)]),
            "{value}"
        );
    }
    assert_eq!(
        one_step(&["Skip-Token-Revoke: true", "permission-contents: read"]),
        rows(&[(9, "medium", "skip-token-revoke: true")])
    );
    // false, the action's default, and values its boolean reader refuses (the step fails).
    for value in ["false", "False", "''", "yes", "on", "1", "tRuE", "~"] {
        let line = format!("skip-token-revoke: {value}");
        assert_eq!(
            one_step(&[&line, "permission-contents: read"]),
            rows(&[]),
            "{value}"
        );
    }
    assert_eq!(
        one_step(&[
            "skip-token-revoke: ${{ inputs.keep }}",
            "permission-contents: read"
        ]),
        rows(&[(9, "low", "skip-token-revoke: ${{ inputs.keep }}")])
    );
    // Left out or false, the action mints a token that is revoked. An explicit empty or null
    // value is not given the default: getBooleanInput refuses it and no token is minted.
    let all = rows(&[(7, "medium", "permission-*"), (9, "high", "owner: example")]);
    assert_eq!(one_step(&["owner: example"]), all);
    assert_eq!(
        one_step(&["owner: example", "skip-token-revoke: false"]),
        all
    );
    for value in ["", "~", "null", "Null", "NULL", "''", "\"\""] {
        let line = format!("skip-token-revoke: {value}");
        assert_eq!(one_step(&["owner: example", &line]), rows(&[]), "{value}");
    }
}

#[test]
fn enterprise_tokens_and_refused_combinations() {
    // GitHub always gives an enterprise installation token every enterprise permission the app
    // was granted and cannot scope it down, so no permission input is asked for.
    assert_eq!(one_step(&["enterprise: octo-corp"]), rows(&[]));
    assert_eq!(
        one_step(&[
            "enterprise: octo-corp",
            "permission-organization-hooks: read"
        ]),
        rows(&[])
    );
    // The action refuses enterprise with owner or repositories, so no token is minted.
    assert_eq!(
        one_step(&["enterprise: octo-corp", "owner: octo"]),
        rows(&[])
    );
    assert_eq!(
        one_step(&[
            "enterprise: octo-corp",
            "repositories: docs",
            "skip-token-revoke: true"
        ]),
        rows(&[])
    );
    // An enterprise expression may be empty, and then owner reaches every repository.
    assert_eq!(
        one_step(&[
            "enterprise: ${{ inputs.enterprise }}",
            "owner: octo",
            "permission-contents: read"
        ]),
        rows(&[(10, "medium", "owner: octo")])
    );
}

#[test]
fn the_action_is_matched_in_any_case_and_only_that_action() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "{HEAD}      - uses: Actions/Create-GitHub-App-Token@v3\n      - uses: actions/create-github-app-token/@v3\n      - uses: octo/create-github-app-token@v1\n      - uses: tibdex/github-app-token@v2\n      - uses: ./create-github-app-token\n      - run: echo actions/create-github-app-token@v3\n"
    );
    write(dir.path(), ".github/workflows/app.yml", text);
    let (_, result, _) = scan(dir.path(), &["--json"]);
    assert_eq!(
        found(&result),
        rows(&[(7, "medium", "permission-*"), (8, "medium", "permission-*")])
    );
}

#[test]
fn composite_actions_aliases_and_expression_inputs() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "token/action.yml",
        "name: token\nruns:\n  using: composite\n  steps:\n    - uses: actions/create-github-app-token@v3\n      with:\n        owner: ${{ inputs.owner }}\n        skip-token-revoke: ${{ inputs.keep }}\n",
    );
    write(
        dir.path(),
        ".github/workflows/app.yml",
        format!("{HEAD}      - uses: actions/create-github-app-token@v3\n        with: &scope\n          owner: octo\n          permission-contents: read\n      - uses: actions/create-github-app-token@v3\n        with: *scope\n      - uses: actions/create-github-app-token@v3\n        with: ${{{{ fromJSON(vars.APP_INPUTS) }}}}\n"),
    );
    let (code, result, _) = scan(dir.path(), &["--json"]);
    assert_eq!(code, 3);
    let mut all: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "github-app" || f["rule"] == "obfuscation")
        .map(|f| {
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            let path = path.trim_start_matches("./").to_string();
            (
                path,
                f["line"].as_u64().unwrap(),
                f["rule"].as_str().unwrap().to_string(),
                f["severity"].as_str().unwrap().to_string(),
                f["job"].clone(),
            )
        })
        .collect();
    all.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    let want = [
        (
            ".github/workflows/app.yml",
            9,
            "github-app",
            "high",
            Value::from("app"),
        ),
        // The reused map reports where it is reused.
        (
            ".github/workflows/app.yml",
            12,
            "github-app",
            "high",
            Value::from("app"),
        ),
        (
            ".github/workflows/app.yml",
            14,
            "obfuscation",
            "low",
            Value::from("app"),
        ),
        ("token/action.yml", 5, "github-app", "medium", Value::Null),
        ("token/action.yml", 7, "github-app", "medium", Value::Null),
        ("token/action.yml", 8, "github-app", "low", Value::Null),
    ];
    let want: Vec<_> = want
        .iter()
        .map(|(p, l, r, s, j)| (p.to_string(), *l, r.to_string(), s.to_string(), j.clone()))
        .collect();
    assert_eq!(all, want);
}

#[test]
fn inputs_named_twice_are_unchecked_not_clean() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".github/workflows/app.yml",
        format!("{HEAD}{USES}        with:\n          owner: octo\n          Owner: ''\n          permission-contents: read\n"),
    );
    let (code, result, _) = scan(dir.path(), &["--json"]);
    assert_eq!(found(&result), rows(&[]));
    let unchecked = result["unchecked"].as_array().unwrap();
    assert_eq!(unchecked.len(), 1);
    assert_eq!(unchecked[0]["rule"], "github-app");
    assert_eq!(unchecked[0]["line"], 10);
    assert!(unchecked[0]["reason"]
        .as_str()
        .unwrap()
        .contains("input owner is given twice"));
    assert_eq!(code, 0, "unchecked entries are listed, as for other rules");
    let (_, _, text) = scan(dir.path(), &[]);
    assert!(
        text.contains("1 GitHub App token step could not be checked offline"),
        "{text}"
    );
}

#[test]
fn fingerprints_follow_the_owner_and_skip_lines_moving() {
    let print = |with: &[&str], above: &str| {
        let dir = tempfile::tempdir().unwrap();
        let mut text = format!("{HEAD}{above}      - id: app-token\n        uses: actions/create-github-app-token@v3\n        with:\n");
        for line in with {
            text.push_str(&format!("          {line}\n"));
        }
        write(dir.path(), ".github/workflows/app.yml", text);
        let (_, result, _) = scan(dir.path(), &["--json"]);
        let mut prints: Vec<String> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule"] == "github-app")
            .map(|f| f["fingerprint"].as_str().unwrap().to_string())
            .collect();
        prints.sort();
        prints
    };
    let base = print(&["owner: octo"], "");
    assert_eq!(base.len(), 2);
    assert_eq!(
        print(&["owner: octo"], "      - run: echo first\n"),
        base,
        "lines moved"
    );
    assert_ne!(
        print(&["owner: other"], ""),
        base,
        "another owner is a new finding"
    );
    assert_ne!(
        base[0], base[1],
        "each kind of finding has its own fingerprint"
    );
}

type Rows = Vec<(u64, String, String)>;

/// The `github-app` findings and (line, reason) of `github-app` unchecked rows for one
/// step `uses: actions/create-github-app-token@REFERENCE` with `with` (line 9 is the first input).
fn pinned(reference: &str, with: &[&str]) -> (Rows, Vec<(u64, String)>) {
    let dir = tempfile::tempdir().unwrap();
    let mut text =
        format!("{HEAD}      - uses: actions/create-github-app-token@{reference}\n        with:\n");
    for line in with {
        text.push_str(&format!("          {line}\n"));
    }
    write(dir.path(), ".github/workflows/app.yml", text);
    let (_, result, _) = scan(dir.path(), &["--json"]);
    let unchecked = result["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| u["rule"] == "github-app")
        .map(|u| {
            (
                u["line"].as_u64().unwrap(),
                u["reason"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    (found(&result), unchecked)
}

const V340: &str = "f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0";

#[test]
fn restrictions_that_may_be_empty_are_unchecked_not_clean() {
    // An unset variable is an empty string, and then the action picks every repository.
    let (findings, unchecked) = pinned(
        V340,
        &[
            KEY,
            PEM,
            "owner: example",
            "repositories: ${{ vars.RELEASE_REPOSITORIES }}",
            "permission-contents: read",
        ],
    );
    assert_eq!(findings, rows(&[]));
    assert_eq!(unchecked.len(), 1);
    assert_eq!(unchecked[0].0, 11);
    assert!(unchecked[0].1.contains("every repository"), "{unchecked:?}");
    // ... or every permission of the installation.
    let (findings, unchecked) = pinned(
        V340,
        &[KEY, PEM, "permission-contents: ${{ vars.APP_CONTENTS }}"],
    );
    assert_eq!(findings, rows(&[]));
    assert_eq!(unchecked.len(), 1);
    assert_eq!(unchecked[0].0, 7);
    assert!(unchecked[0].1.contains("every permission"), "{unchecked:?}");
    // One concrete restriction is a restriction whatever the expressions give.
    let (findings, unchecked) = pinned(
        V340,
        &[
            KEY,
            PEM,
            "owner: example",
            "repositories: docs",
            "permission-contents: ${{ vars.APP_CONTENTS }}",
            "permission-issues: read",
        ],
    );
    assert_eq!((findings, unchecked), (rows(&[]), vec![]));
}

#[test]
fn inputs_are_read_as_the_pinned_release_reads_them() {
    // v1.10.4 has no permission inputs, so the token gets every installation permission.
    let (findings, unchecked) = pinned(
        "3378cda945da322a8db4b193e19d46352ebe2de5",
        &[
            "app-id: ${{ vars.APP_ID }}",
            PEM,
            "permission-contents: read",
        ],
    );
    assert_eq!(
        (findings, unchecked),
        (rows(&[(7, "medium", "permission-*")]), vec![])
    );
    // v1 is v1.12.0, which reads only permission_<name> and any revoke text as true.
    let (findings, _) = pinned(
        "d72941d797fd3113feb6b93fd0dec494b13a2547",
        &[
            "app-id: ${{ vars.APP_ID }}",
            PEM,
            "permission-contents: read",
            "skip-token-revoke: 'false'",
        ],
    );
    assert_eq!(
        findings,
        rows(&[
            (7, "medium", "permission-*"),
            (12, "medium", "skip-token-revoke: false")
        ])
    );
    let (findings, _) = pinned(
        "v1",
        &[
            "app-id: ${{ vars.APP_ID }}",
            PEM,
            "permission_contents: read",
            "skip_token_revoke: true",
        ],
    );
    assert_eq!(findings, rows(&[(12, "medium", "skip_token_revoke: true")]));
    // v2.2.2 has no enterprise input, so owner alone decides the repositories.
    let (findings, _) = pinned(
        "fee1f7d63c2ff003460e3d139729b119787bc349",
        &[
            "app-id: ${{ vars.APP_ID }}",
            PEM,
            "enterprise: example-corp",
            "owner: example",
            "permission-contents: read",
        ],
    );
    assert_eq!(findings, rows(&[(12, "high", "owner: example")]));
    // The same inputs on v3.4.0 are refused, so no token is minted.
    let (findings, _) = pinned(
        V340,
        &[
            KEY,
            PEM,
            "enterprise: example-corp",
            "owner: example",
            "permission-contents: read",
        ],
    );
    assert_eq!(findings, rows(&[]));
}

#[test]
fn a_ref_that_names_no_known_release_is_unchecked_where_releases_differ() {
    let with = [KEY, PEM, "permission-contents: read"];
    // An unknown commit with no comment may be any release: some ignore permission inputs.
    let (findings, unchecked) = pinned("0123456789abcdef0123456789abcdef01234567", &with);
    assert_eq!(findings, rows(&[]));
    assert_eq!(unchecked.len(), 1);
    assert_eq!(unchecked[0].0, 7);
    assert!(
        unchecked[0].1.contains("does not name one release"),
        "{unchecked:?}"
    );
    // A # vX.Y.Z comment proves nothing about the commit, so it is still unchecked; a release
    // commit's own tag beats the comment.
    let commented = "0123456789abcdef0123456789abcdef01234567 # v3.1.1";
    assert_eq!(pinned(commented, &with), (rows(&[]), unchecked));
    let mislabelled = "3378cda945da322a8db4b193e19d46352ebe2de5 # v3.4.0";
    assert_eq!(
        pinned(mislabelled, &with).0,
        rows(&[(7, "medium", "permission-*")])
    );
    // What every release does is still reported: no permission input at all.
    let (findings, unchecked) = pinned("main", &[KEY, PEM]);
    assert_eq!(
        (findings, unchecked),
        (rows(&[(7, "medium", "permission-*")]), vec![])
    );
    // A release line newer than v3 is not checked.
    let (findings, unchecked) = pinned("v4", &[KEY, PEM]);
    assert_eq!(findings, rows(&[]));
    assert_eq!(unchecked.len(), 1);
    // A later release of v3 reads its inputs as v3.4.0.
    assert_eq!(pinned("v3.9.0", &with), (rows(&[]), vec![]));
}

#[test]
fn a_version_comment_never_decides_what_a_commit_runs() {
    // Commits of the action that are not release commits: the parent of v3.4.0 reads
    // permission-contents, the older c3c17c7 ignores it. A stale comment must not clear the
    // step or report what only the release it names would do.
    let unknown = [
        "09c1ab7079f14af5f0d64c9325739c49a8541f56",
        "c3c17c79ccedec31f588e88d6ad5ff9036afe580",
        "09C1AB7079F14AF5F0D64C9325739C49A8541F56",
    ];
    // Release commits: their own tag decides, whatever the comment says.
    let releases = [
        "3378cda945da322a8db4b193e19d46352ebe2de5",
        "f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc",
    ];
    let comments = [
        "# v2.0.3",
        "#v2.0.3",
        "# tag=v2.0.3",
        "# v3.4.0",
        "# tag=v3.4.0",
        "# v1.10.4",
        "# v3.1.1",
        "# v2",
        "# v3",
        "# v4.0.0",
        "# v9",
        "# v3.9.1",
        "# v3.4.0-beta",
        "# main",
    ];
    let inputs: [&[&str]; 4] = [
        &[KEY, PEM, "permission-contents: read"],
        &[KEY, PEM, "owner: example", "permission-contents: read"],
        &[KEY, PEM],
        &[
            KEY,
            PEM,
            "permission-contents: read",
            "skip-token-revoke: 'false'",
        ],
    ];
    for with in inputs {
        for sha in unknown.iter().chain(&releases) {
            let bare = pinned(sha, with);
            for comment in comments {
                let reference = format!("{sha} {comment}");
                assert_eq!(pinned(&reference, with), bare, "{reference} {with:?}");
            }
        }
    }
    // Releases differ on these inputs, so the step is unchecked, never clean
    // and never a finding only an older release would give.
    for reference in [
        "09c1ab7079f14af5f0d64c9325739c49a8541f56 # v2.0.3",
        "c3c17c79ccedec31f588e88d6ad5ff9036afe580 # v3.4.0",
    ] {
        let (findings, unchecked) = pinned(reference, inputs[0]);
        assert_eq!(findings, rows(&[]), "{reference}");
        assert_eq!(unchecked.len(), 1, "{reference}");
        assert!(
            unchecked[0].1.contains("does not name one release"),
            "{unchecked:?}"
        );
    }
}

#[test]
fn enterprise_tokens_get_no_advice_github_cannot_apply() {
    let (findings, unchecked) = pinned(V340, &[KEY, PEM, "enterprise: example-corp"]);
    assert_eq!((findings, unchecked), (rows(&[]), vec![]));
    // Before v3.2.0 the enterprise input is not read: a token for this repository.
    let (findings, _) = pinned("v3.1.1", &[KEY, PEM, "enterprise: example-corp"]);
    assert_eq!(findings, rows(&[(7, "medium", "permission-*")]));
    // An expression may give either kind of token, so the step is unchecked.
    let (findings, unchecked) = pinned(V340, &[KEY, PEM, "enterprise: ${{ inputs.enterprise }}"]);
    assert_eq!(findings, rows(&[]));
    assert_eq!(unchecked.len(), 1);
    assert_eq!(unchecked[0].0, 11);
}
