//! `vorda workflows`: `.github/dependabot.yml` (and `.yaml`) checked with `dependabot-cooldown`.

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn scan_args(root: &Path, args: &[&str]) -> (i32, Value) {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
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

fn scan_text(root: &Path, args: &[&str]) -> (i32, String, String) {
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
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn found(result: &Value) -> Vec<(String, u64, String, String, String)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            assert!(f["job"].is_null() && f["step"].is_null(), "{f}");
            assert_eq!(f["severity"], "medium", "{f}");
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            let path = path.strip_prefix("./").unwrap_or(&path).to_string();
            (
                path,
                f["line"].as_u64().unwrap(),
                f["rule"].as_str().unwrap().to_string(),
                f["ecosystem"].as_str().unwrap().to_string(),
                f["setting"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

#[test]
fn zizmor_dependabot_cooldown_cases_match_exact_lines() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "missing/.github/dependabot.yml",
        "version: 2\n\nupdates:\n  - package-ecosystem: pip\n    directory: /\n    schedule:\n      interval: daily\n",
    );
    write(
        root,
        "no-default/.github/dependabot.yml",
        "version: 2\n\nupdates:\n  - package-ecosystem: pip\n    directory: /\n    cooldown: {}\n    schedule:\n      interval: daily\n",
    );
    write(
        root,
        "short/.github/dependabot.yml",
        "version: 2\n\nupdates:\n  - package-ecosystem: pip\n    directory: /\n    cooldown:\n      default-days: 2\n    schedule:\n      interval: daily\n",
    );
    write(
        root,
        "opentofu/.github/dependabot.yml",
        "version: 2\nenable-beta-ecosystems: true\n\nupdates:\n  - package-ecosystem: opentofu\n    directory: /\n    schedule:\n      interval: daily\n",
    );
    write(
        root,
        "ok/.github/dependabot.yaml",
        "version: 2\nmulti-ecosystem-groups:\n  all:\n    schedule:\n      interval: weekly\nupdates:\n  - package-ecosystem: github-actions\n    directory: /\n    cooldown:\n      default-days: 7\n  - package-ecosystem: pip\n    directory: /\n    cooldown:\n      default-days: 14\n",
    );

    let (code, result) = scan_args(root, &[]);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(result["files_scanned"], 5, "{result:#}");
    assert!(
        result["errors"].as_array().unwrap().is_empty(),
        "{result:#}"
    );
    assert_eq!(
        found(&result),
        vec![
            (
                "missing/.github/dependabot.yml".into(),
                4,
                "dependabot-cooldown".into(),
                "pip".into(),
                "cooldown".into(),
            ),
            (
                "no-default/.github/dependabot.yml".into(),
                6,
                "dependabot-cooldown".into(),
                "pip".into(),
                "default-days".into(),
            ),
            (
                "opentofu/.github/dependabot.yml".into(),
                5,
                "dependabot-cooldown".into(),
                "opentofu".into(),
                "cooldown".into(),
            ),
            (
                "short/.github/dependabot.yml".into(),
                7,
                "dependabot-cooldown".into(),
                "pip".into(),
                "default-days".into(),
            ),
        ]
    );
    // Explicit file path works for dependabot.yml and SARIF reports executionSuccessful=true.
    let (sarif_code, sarif_out, _) =
        scan_text(root, &["--sarif", "opentofu/.github/dependabot.yml"]);
    assert_eq!(sarif_code, 3, "{sarif_out}");
    let doc: Value = serde_json::from_str(&sarif_out).unwrap();
    assert_eq!(
        doc["runs"][0]["invocations"][0]["executionSuccessful"],
        true
    );
    assert_eq!(
        doc["runs"][0]["results"][0]["ruleId"],
        "dependabot-cooldown"
    );
    assert_eq!(
        doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        5
    );
}

#[test]
fn semver_cooldowns_follow_ecosystem_support_and_unknown_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // Semver ecosystem with all three >= 7: clean even without default-days (or with short default-days).
    write(
        root,
        "semver-all/.github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: NPM\n    directory: /\n    cooldown:\n      default-days: 1\n      semver-major-days: 14\n      semver-minor-days: 7\n      semver-patch-days: 7\n",
    );
    // Semver ecosystem with one short semver field and all three present: only the short field fires.
    write(
        root,
        "semver-short/.github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n    cooldown:\n      default-days: 1\n      semver-major-days: 2\n      semver-minor-days: 3\n      semver-patch-days: 4\n",
    );
    // Semver ecosystem missing one semver field falls back to default-days.
    write(
        root,
        "semver-partial/.github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: uv\n    directory: /\n    cooldown:\n      semver-major-days: 14\n      semver-minor-days: 2\n",
    );
    // Non-semver ecosystem (docker, opentofu) ignores semver-*-days and still requires default-days >= 7.
    write(
        root,
        "non-semver/.github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: docker\n    directory: /\n    cooldown:\n      semver-major-days: 14\n      semver-minor-days: 14\n      semver-patch-days: 14\n",
    );
    // Unknown future ecosystem with all three semver >= 7 and no default-days: unchecked, never silent clean.
    write(
        root,
        "future/.github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: future-pkg\n    directory: /\n    cooldown:\n      semver-major-days: 14\n      semver-minor-days: 14\n      semver-patch-days: 14\n",
    );

    let (code, result) = scan_args(root, &["semver-all"]);
    assert_eq!(code, 0, "{result:#}");
    assert!(result["findings"].as_array().unwrap().is_empty());

    let (code, result) = scan_args(root, &["semver-short"]);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        found(&result),
        vec![
            (
                "semver-short/.github/dependabot.yml".into(),
                7,
                "dependabot-cooldown".into(),
                "cargo".into(),
                "semver-major-days".into(),
            ),
            (
                "semver-short/.github/dependabot.yml".into(),
                8,
                "dependabot-cooldown".into(),
                "cargo".into(),
                "semver-minor-days".into(),
            ),
            (
                "semver-short/.github/dependabot.yml".into(),
                9,
                "dependabot-cooldown".into(),
                "cargo".into(),
                "semver-patch-days".into(),
            ),
        ]
    );
    // Distinct fingerprints for the three fields on the same ecosystem.
    let fps: Vec<&str> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["fingerprint"].as_str().unwrap())
        .collect();
    assert_ne!(fps[0], fps[1]);
    assert_ne!(fps[1], fps[2]);
    assert_ne!(fps[0], fps[2]);

    let (code, result) = scan_args(root, &["semver-partial"]);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        found(&result),
        vec![
            (
                "semver-partial/.github/dependabot.yml".into(),
                5,
                "dependabot-cooldown".into(),
                "uv".into(),
                "default-days".into(),
            ),
            (
                "semver-partial/.github/dependabot.yml".into(),
                7,
                "dependabot-cooldown".into(),
                "uv".into(),
                "semver-minor-days".into(),
            ),
        ]
    );

    let (code, result) = scan_args(root, &["non-semver"]);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        found(&result),
        vec![(
            "non-semver/.github/dependabot.yml".into(),
            5,
            "dependabot-cooldown".into(),
            "docker".into(),
            "default-days".into(),
        )]
    );

    let (code, result) = scan_args(root, &["future"]);
    assert_eq!(code, 0, "{result:#}");
    assert!(result["findings"].as_array().unwrap().is_empty());
    let unchecked = result["unchecked"].as_array().unwrap();
    assert_eq!(unchecked.len(), 1, "{result:#}");
    assert_eq!(unchecked[0]["rule"], "dependabot-cooldown");
    assert_eq!(unchecked[0]["ecosystem"], "future-pkg");
    let (_, stdout, _) = scan_text(root, &["future"]);
    assert!(
        stdout.contains("1 Dependabot cooldown setting could not be checked offline"),
        "{stdout}"
    );
    assert!(!stdout.contains("image set by an expression"), "{stdout}");
}

#[test]
fn disabled_version_updates_wildcard_exclude_and_adversarial_variants() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Version updates off (open-pull-requests-limit: 0) -> clean, including repo's own dependabot.yml.
    write(
        root,
        "off/.github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n    open-pull-requests-limit: 0\n    schedule:\n      interval: weekly\n",
    );
    let (code, result) = scan_args(root, &["off"]);
    assert_eq!(code, 0, "{result:#}");

    // open-pull-requests-limit: 5 -> still checked.
    write(
        root,
        "on/.github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n    open-pull-requests-limit: 5\n",
    );
    assert_eq!(scan_args(root, &["on"]).0, 3);

    // Boundary values: 0 and 6 fail, 7 passes; null cooldown / null default-days fail; exclude: ["*"] fails.
    write(
        root,
        "variants/.github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: pip\n    cooldown:\n      default-days: 0\n  - package-ecosystem: npm\n    cooldown:\n      default-days: 6\n  - package-ecosystem: gomod\n    cooldown:\n      default-days: 7\n  - package-ecosystem: bundler\n    cooldown:\n  - package-ecosystem: composer\n    cooldown:\n      default-days:\n  - package-ecosystem: maven\n    cooldown:\n      default-days: 14\n      exclude:\n        - '*'\n  - package-ecosystem: gradle\n    cooldown:\n      default-days: 14\n      exclude:\n        - 'org.example:*'\n",
    );
    let (code, result) = scan_args(root, &["variants"]);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        found(&result),
        vec![
            (
                "variants/.github/dependabot.yml".into(),
                5,
                "dependabot-cooldown".into(),
                "pip".into(),
                "default-days".into(),
            ),
            (
                "variants/.github/dependabot.yml".into(),
                8,
                "dependabot-cooldown".into(),
                "npm".into(),
                "default-days".into(),
            ),
            (
                "variants/.github/dependabot.yml".into(),
                13,
                "dependabot-cooldown".into(),
                "bundler".into(),
                "default-days".into(),
            ),
            (
                "variants/.github/dependabot.yml".into(),
                15,
                "dependabot-cooldown".into(),
                "composer".into(),
                "default-days".into(),
            ),
            (
                "variants/.github/dependabot.yml".into(),
                20,
                "dependabot-cooldown".into(),
                "maven".into(),
                "exclude".into(),
            ),
        ]
    );

    // YAML alias points finding at the alias line.
    write(
        root,
        "alias/.github/dependabot.yml",
        "version: 2\nx-short: &short\n  default-days: 3\nupdates:\n  - package-ecosystem: pip\n    cooldown: *short\n",
    );
    let (code, result) = scan_args(root, &["alias"]);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        found(&result),
        vec![(
            "alias/.github/dependabot.yml".into(),
            6,
            "dependabot-cooldown".into(),
            "pip".into(),
            "default-days".into(),
        )]
    );

    // Non-root .github/dependabot.yml inside a git repo is skipped; symlink at root is an error.
    fs::create_dir_all(root.join("repo/.git")).unwrap();
    write(
        root,
        "repo/.github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: pip\n    cooldown:\n      default-days: 7\n",
    );
    write(
        root,
        "repo/sub/.github/dependabot.yml",
        "version: 2\nupdates:\n  - package-ecosystem: pip\n",
    );
    let (code, result) = scan_args(root, &["repo"]);
    assert_eq!(code, 0, "{result:#}");
    assert_eq!(result["files_scanned"], 1);
    assert_eq!(result["skipped"].as_array().unwrap().len(), 1);
    assert!(result["skipped"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("Dependabot ignores it"));

    // A workflow named dependabot.yml inside .github/workflows/ is still checked as a workflow.
    write(
        root,
        "wf/.github/workflows/dependabot.yml",
        "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
    );
    let (code, result) = scan_args(root, &["wf/.github/workflows/dependabot.yml"]);
    assert_eq!(code, 0, "{result:#}");
    assert_eq!(result["files_scanned"], 1);

    // Baseline acceptance works cleanly.
    let baseline = root.join("baseline.json");
    let (code, _) = scan_args(
        root,
        &[
            "on/.github/dependabot.yml",
            "--write-baseline",
            baseline.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 3);
    let mut bl: Value = serde_json::from_str(&fs::read_to_string(&baseline).unwrap()).unwrap();
    bl["accepted"][0]["reason"] = serde_json::json!("accepted for test");
    fs::write(&baseline, serde_json::to_string_pretty(&bl).unwrap()).unwrap();
    let (code, result) = scan_args(
        root,
        &[
            "on/.github/dependabot.yml",
            "--baseline",
            baseline.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{result:#}");
    assert_eq!(result["findings"][0]["accepted"], true);
}

#[test]
fn invalid_dependabot_configs_fail_closed_with_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let bad_cases = [
        ("no-version", "updates:\n  - package-ecosystem: pip\n"),
        ("v1", "version: 1\nupdates:\n  - package-ecosystem: pip\n"),
        ("no-updates", "version: 2\n"),
        ("map-updates", "version: 2\nupdates: {}\n"),
        ("scalar-entry", "version: 2\nupdates:\n  - pip\n"),
        ("no-eco", "version: 2\nupdates:\n  - directory: /\n"),
        (
            "bad-cooldown",
            "version: 2\nupdates:\n  - package-ecosystem: pip\n    cooldown: 7\n",
        ),
        (
            "negative-days",
            "version: 2\nupdates:\n  - package-ecosystem: pip\n    cooldown:\n      default-days: -1\n",
        ),
        (
            "string-days",
            "version: 2\nupdates:\n  - package-ecosystem: pip\n    cooldown:\n      default-days: lol\n",
        ),
        (
            "float-days",
            "version: 2\nupdates:\n  - package-ecosystem: pip\n    cooldown:\n      default-days: 7.5\n",
        ),
        (
            "bad-semver",
            "version: 2\nupdates:\n  - package-ecosystem: npm\n    cooldown:\n      semver-major-days: [7]\n      default-days: 7\n",
        ),
        (
            "repeated-key",
            "version: 2\nupdates:\n  - package-ecosystem: pip\n    cooldown:\n      default-days: 7\n    cooldown:\n      default-days: 1\n",
        ),
        (
            "merge-key",
            "version: 2\nx: &x\n  default-days: 7\nupdates:\n  - package-ecosystem: pip\n    cooldown:\n      <<: *x\n",
        ),
    ];
    for (name, body) in bad_cases {
        let rel = format!("{name}/.github/dependabot.yml");
        write(root, &rel, body);
        let (code, result) = scan_args(root, &[&rel]);
        assert_eq!(code, 2, "{name}: {result:#}");
        assert!(
            !result["errors"].as_array().unwrap().is_empty(),
            "{name}: {result:#}"
        );
    }

    // Repository's own .github/dependabot.yml passes cleanly (all entries have open-pull-requests-limit: 0).
    let own = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/dependabot.yml");
    let (code, result) = scan_args(root, &[own.to_str().unwrap()]);
    assert_eq!(code, 0, "{result:#}");
    assert_eq!(result["files_scanned"], 1);
    assert!(result["errors"].as_array().unwrap().is_empty());

    // Symlinked .github/dependabot.yml at root is refused (exit 2), below root is skipped.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::create_dir_all(root.join("sym/.git")).unwrap();
        fs::create_dir_all(root.join("sym/.github")).unwrap();
        write(
            root,
            "sym/target.yml",
            "version: 2\nupdates:\n  - package-ecosystem: pip\n    cooldown:\n      default-days: 7\n",
        );
        symlink(
            root.join("sym/target.yml"),
            root.join("sym/.github/dependabot.yml"),
        )
        .unwrap();
        let (code, result) = scan_args(root, &["sym"]);
        assert_eq!(code, 2, "{result:#}");
        assert!(result["errors"][0]["error"]
            .as_str()
            .unwrap()
            .contains("symbolic link"));
    }
}
