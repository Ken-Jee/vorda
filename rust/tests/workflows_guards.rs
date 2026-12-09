//! `vorda workflows`: `if:` guards that do not check what they seem to, and pseudo-ternaries
//! that never give their middle value.

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

const SHA: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";

fn scan(root: &Path) -> Value {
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
    serde_json::from_slice(&output.stdout).unwrap()
}

/// (line, rule, severity) of every finding of `rules` in output order.
fn found(result: &Value, rules: &[&str]) -> Vec<(u64, String, String)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| rules.contains(&f["rule"].as_str().unwrap()))
        .map(|f| {
            (
                f["line"].as_u64().unwrap(),
                f["rule"].as_str().unwrap().to_string(),
                f["severity"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn row(line: u64, rule: &str, severity: &str) -> (u64, String, String) {
    (line, rule.into(), severity.into())
}

const GUARD_RULES: [&str; 4] = [
    "bot-conditions",
    "unsound-condition",
    "unsound-contains",
    "unsound-ternary",
];

#[test]
fn unsound_guards_and_ternaries_are_reported_and_sound_look_alikes_are_not() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let text = "on: pull_request_target
permissions: {}
jobs:
  a:
    if: github.actor == 'dependabot[bot]'
    runs-on: x
    steps:
      - if: github.event.pull_request.user.login == 'dependabot[bot]' && github.actor != 'renovate[bot]'
        run: echo author
      - if: startsWith(github.TRIGGERING_ACTOR, 'dependabot') && github.event.pull_request.head.repo.full_name == github.repository
        run: echo prefix
      - if: github['actor_id'] == 49699333 || !(github.actor == 'renovate[bot]')
        run: echo id
      - if: \"!(github.actor == 'dependabot[bot]') && github.actor == 'abbott'\"
        run: echo negated
      - if: |
          ${{ github.ref == 'refs/heads/main' }}
        run: echo block
      - if: |-
          ${{ github.ref == 'refs/heads/main' }}
        run: echo stripped
      - if: |
          github.ref == 'refs/heads/main' &&
          github.event_name == 'push'
        run: echo bare block
      - if: ${{ a }} && ${{ b }}
        run: echo two fences
      - if: \"${{ a }}\"
        run: echo one fence
      - if: contains('main develop', github.head_ref) || contains('a b', github.ref)
        run: echo substring
      - if: contains('r1 r2', runner.name) && contains(fromJSON('[\"main\"]'), github.ref)
        run: echo runner
      - if: contains(github.event.head_commit.message, '[skip ci]')
        run: echo skip
      - run: |
          echo ${{ matrix.os == 'windows' && '' || '--color' }}
          echo ${{ matrix.os == 'windows' && 'win' || 'unix' }} ${{ a || b && '' }}
          echo ${{ true && '' || 'x' }} ${{ a && 0 || 1 }}
        env:
          X: ${{ github.ref == 'refs/heads/main' && null || 'dev' }}
";
    write(root, ".github/workflows/a.yml", text);
    let line = |needle: &str| text.lines().position(|l| l.contains(needle)).unwrap() as u64 + 1;
    let result = scan(root);
    assert_eq!(
        found(&result, &GUARD_RULES),
        [
            row(5, "bot-conditions", "high"),
            row(line("startsWith"), "bot-conditions", "medium"),
            row(line("actor_id"), "bot-conditions", "high"),
            row(line("echo block") - 2, "unsound-condition", "high"),
            row(line("${{ a }} && ${{ b }}"), "unsound-condition", "high"),
            row(line("'main develop'"), "unsound-contains", "high"),
            row(line("'r1 r2'"), "unsound-contains", "low"),
            row(line("'--color'"), "unsound-ternary", "low"),
            row(line("a && 0 || 1"), "unsound-ternary", "low"),
            row(line("&& null ||"), "unsound-ternary", "low"),
        ]
    );
    let findings = result["findings"].as_array().unwrap();
    let contains = findings
        .iter()
        .find(|f| f["rule"] == "unsound-contains")
        .unwrap();
    assert!(
        contains["message"]
            .as_str()
            .unwrap()
            .starts_with("contains('main develop', github.head_ref)"),
        "{contains}"
    );

    // In a workflow outsiders cannot start, and in an action, the same guards are graded lower.
    let push = text.replacen("on: pull_request_target", "on: push", 1);
    write(root, ".github/workflows/a.yml", &push);
    let severities: Vec<String> = found(&scan(root), &GUARD_RULES)
        .into_iter()
        .map(|(_, rule, severity)| format!("{rule} {severity}"))
        .collect();
    assert_eq!(
        severities[..5],
        [
            "bot-conditions low",
            "bot-conditions low",
            "bot-conditions low",
            "unsound-condition medium",
            "unsound-condition medium"
        ]
    );
    std::fs::remove_file(root.join(".github/workflows/a.yml")).unwrap();
    write(
        root,
        "action.yml",
        "runs:\n  using: composite\n  steps:\n    - if: |\n        ${{ runner.os == 'Linux' }}\n      run: echo linux\n      shell: bash\n    - if: github.actor == 'dependabot[bot]'\n      run: echo bot\n      shell: bash\n",
    );
    assert_eq!(
        found(&scan(root), &GUARD_RULES),
        [
            row(4, "unsound-condition", "medium"),
            row(8, "bot-conditions", "low")
        ]
    );
}

#[test]
fn an_always_true_or_one_sided_guard_does_not_lower_a_checkout() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let job = |name: &str, condition: &str| {
        format!(
            "  {name}:\n    if: {condition}\n    runs-on: x\n    steps:\n      - uses: actions/checkout@{SHA}\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n"
        )
    };
    let same = "github.event.pull_request.head.repo.full_name == github.repository";
    let text = format!(
        "on: pull_request_target\npermissions: {{}}\njobs:\n{}{}{}{}{}{}",
        job("block", &format!("|\n      ${{{{ {same} }}}}")),
        job("mixed", &format!("${{{{ {same} }}}} && true")),
        job("either", &format!("{same} || github.event_name == 'push'")),
        job("negated", &format!("\"!({same})\"")),
        job("fenced", &format!("${{{{ {same} }}}}")),
        job(
            "grouped",
            &format!("(github.actor == 'a' || github.actor == 'b') && !github.event.pull_request.head.repo.fork && {same}")
        ),
    );
    write(root, ".github/workflows/t.yml", &text);
    let result = scan(root);
    let checkouts: Vec<(String, String)> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "dangerous-triggers" && f["checkout"].is_string())
        .map(|f| {
            (
                f["job"].as_str().unwrap().to_string(),
                f["severity"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let expected = [
        ("block", "high"),
        ("mixed", "high"),
        ("either", "high"),
        ("negated", "high"),
        ("fenced", "medium"),
        ("grouped", "medium"),
    ]
    .map(|(job, severity)| (job.to_string(), severity.to_string()));
    assert_eq!(checkouts, expected);

    // Without a pull request in the event, a missing `fork` field makes the fork terms always
    // true, so they guard nothing.
    std::fs::remove_file(root.join(".github/workflows/t.yml")).unwrap();
    let fork = "github.event.pull_request.head.repo.fork";
    write(
        root,
        ".github/workflows/c.yml",
        format!(
            "on: issue_comment\npermissions: {{}}\njobs:\n  a:\n    if: ${{{{ !{fork} }}}}\n    runs-on: x\n    steps:\n      - run: gh pr checkout ${{{{ github.event.issue.number }}}}\n      - if: {fork} == false && github.actor == 'dependabot[bot]'\n        run: echo bot\n"
        ),
    );
    let severities: Vec<String> = scan(root)["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{} {}",
                f["rule"].as_str().unwrap(),
                f["severity"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        severities,
        [
            "dangerous-triggers high",
            "dangerous-triggers high",
            "bot-conditions high"
        ]
    );
}

#[test]
fn many_ternaries_in_one_block_end_quickly_as_too_much_work() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let lines = "        ${{ a && '' || b }}\n".repeat(34_000);
    write(
        root,
        ".github/workflows/t.yml",
        format!("on: push\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    env:\n      X: |\n{lines}    steps:\n      - run: echo\n"),
    );
    let started = std::time::Instant::now();
    let result = scan(root);
    assert!(started.elapsed().as_secs() < 3, "{:?}", started.elapsed());
    assert_eq!(result["status"], "unknown");
    assert!(
        result["errors"][0]["error"]
            .as_str()
            .unwrap()
            .contains("too much work"),
        "{result}"
    );
}
