mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

#[test]
fn trusted_publishing_uses_effective_job_permissions_and_registry() {
    let dir = tempfile::tempdir().unwrap();
    let workflow = r#"on: push
permissions:
  id-token: write
jobs:
  token:
    runs-on: ubuntu-latest
    steps:
      - run: uv publish dist/*
      - uses: pypa/gh-action-pypi-publish@release/v1
        with:
          password: ${{ secrets.PYPI_TOKEN }}
      - uses: pypa/gh-action-pypi-publish@release/v1
        with:
          password: ${{ secrets.PRIVATE_REGISTRY_TOKEN }}
          repository-url: https://packages.example.test/legacy/
  overridden:
    runs-on: windows-latest
    permissions:
      contents: read
    steps:
      - run: |
          cargo +nightly `
            publish
          npm publish --dry-run
          npm publish --registry http://localhost:4873/
          npm --workspace lib publish; Write-Host @'
          a literal ' quote
          cargo publish
          '@ | Set-Content metadata.txt
          npm publish
      - run: npm run publish
      - run: |
          npm install --omit dev
          npm install "$INSTALL_FLAGS"
          npm install eslint
      - shell: bash
        run: |
          npm pub\
          lish
"#;
    let path = dir.path().join(".github/workflows/publish.yml");
    write(dir.path(), ".github/workflows/publish.yml", workflow);
    let report = scan(&path);
    let mut actual: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "use-trusted-publishing")
        .map(|f| (f["job"].as_str().unwrap(), f["line"].as_u64().unwrap()))
        .collect();
    actual.sort_unstable();
    let line = |text| {
        workflow
            .lines()
            .position(|line| line.contains(text))
            .unwrap() as u64
            + 1
    };
    assert_eq!(
        actual,
        [
            ("overridden", 22),
            ("overridden", line("npm --workspace lib publish")),
            (
                "overridden",
                workflow
                    .lines()
                    .position(|line| line.trim() == "npm publish")
                    .unwrap() as u64
                    + 1
            ),
            ("overridden", line("npm pub\\")),
            ("token", 9),
        ]
    );
    let installed: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "adhoc-packages")
        .map(|f| f["line"].as_u64().unwrap())
        .collect();
    assert_eq!(installed, [line("npm install eslint")]);
}

#[test]
fn quoted_executables_report_a_new_baseline_identity_when_the_package_changes() {
    let dir = tempfile::tempdir().unwrap();
    let name = ".github/workflows/install.yml";
    let path = dir.path().join(name);
    let fingerprint = |package| {
        write(
            dir.path(),
            name,
            format!(
                r#"on: push
permissions: {{}}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: n"pm" install {package}
"#
            ),
        );
        let data = scan(&path);
        let findings = data["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["rule"], "adhoc-packages");
        findings[0]["fingerprint"].as_str().unwrap().to_string()
    };
    assert_ne!(fingerprint("alpha"), fingerprint("beta"));
    let shared = format!("{} {} {}", "a".repeat(90), "b".repeat(90), "c".repeat(90));
    assert_ne!(
        fingerprint(&format!("{shared} alpha")),
        fingerprint(&format!("{shared} beta")),
    );
}

fn scan(path: &Path) -> Value {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .env(
            "VORDA_ADVISORY_DB_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/no-advisory-db"),
        )
        .arg("--state")
        .arg(state.path().join("state"))
        .args(["workflows", "--json"])
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn publishing_actions_report_manual_token_inputs_for_supported_registries() {
    let dir = tempfile::tempdir().unwrap();
    let name = ".github/workflows/token-inputs.yml";
    write(
        dir.path(),
        name,
        r#"on: push
permissions: {}
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: rubygems/release-gem@v1
        with:
          setup-trusted-publisher: false
      - uses: rubygems/release-gem@v1
        with:
          setup-trusted-publisher: true
      - uses: rubygems/configure-rubygems-credentials@v1
        with:
          api-token: ${{ secrets.RUBYGEMS_TOKEN }}
      - uses: rubygems/configure-rubygems-credentials@v1
        with:
          api-token: ${{ secrets.PRIVATE_TOKEN }}
          gem-server: https://gems.example.test
      - uses: actions/setup-node@v4
        with:
          always-auth: true
          registry-url: https://registry.npmjs.org/
      - uses: actions/setup-node@v4
        with:
          always-auth: false
      - uses: actions/setup-node@v4
        with:
          always-auth: true
          registry-url: https://npm.pkg.github.com
"#,
    );
    let report = scan(&dir.path().join(name));
    let actual = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "use-trusted-publishing")
        .map(|f| {
            (
                f["step"].as_u64().unwrap(),
                f["permission"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [
            (1, "setup-trusted-publisher"),
            (3, "api-token"),
            (5, "always-auth")
        ]
    );
}

#[test]
fn conditional_package_commands_are_checked_and_dynamic_registries_are_listed() {
    let dir = tempfile::tempdir().unwrap();
    let name = ".github/workflows/conditional.yml";
    write(
        dir.path(),
        name,
        r#"on: push
permissions: {}
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - run: if npm publish; then true; fi
      - run: if npm install eslint; then true; fi
      - run: if npm ci; then true; fi
      - run: npm publish --registry "$REGISTRY"
      - run: npm publish --registry https://npm.pkg.github.com
      - run: npm run publish --registry "$REGISTRY"
      - uses: pypa/gh-action-pypi-publish@release/v1
        with:
          password: ${{ secrets.PYPI_TOKEN }}
          repository-url: ${{ vars.PUBLISH_URL }}
      - run: '"if" npm publish'
"#,
    );
    let report = scan(&dir.path().join(name));
    let actual = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            matches!(
                f["rule"].as_str(),
                Some("use-trusted-publishing" | "adhoc-packages")
            )
        })
        .map(|f| (f["step"].as_u64().unwrap(), f["rule"].as_str().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [(1, "use-trusted-publishing"), (2, "adhoc-packages")]
    );
    let unchecked = report["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| {
            (
                u["step"].as_u64().unwrap(),
                u["rule"].as_str().unwrap(),
                u["registry"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        unchecked,
        [
            (4, "use-trusted-publishing", "--registry"),
            (7, "use-trusted-publishing", "repository-url"),
        ]
    );
}

#[test]
fn npm_install_distinguishes_option_values_from_packages() {
    let dir = tempfile::tempdir().unwrap();
    let name = ".github/workflows/npm-install.yml";
    write(
        dir.path(),
        name,
        r#"on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: if npm install --userconfig ./ci.npmrc; then true; fi
      - run: if npm install --userconfig=./ci.npmrc; then true; fi
      - run: npm --globalconfig ./global.npmrc install --registry https://registry.npmjs.org --prefix ./site --cache ./cache
      - run: npm install --install-strategy linked --fetch-retries 1 --cafile ./ca.pem
      - run: npm install --prefix ./site eslint
      - run: npm install --cache=./cache --ignore-scripts typescript
"#,
    );
    let report = scan(&dir.path().join(name));
    let installed: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "adhoc-packages")
        .map(|f| (f["step"].as_u64().unwrap(), f["package"].as_str().unwrap()))
        .collect();
    assert_eq!(installed, [(5, "npm eslint"), (6, "npm typescript")]);
}

#[test]
fn npm_publish_respects_dry_run_boolean_flags() {
    assert_publishing_steps(
        r#"      - run: if npm publish --dry-run=true; then true; fi
      - run: npm publish --dry-run true
      - run: npm --dry-run true publish
      - run: npm publish --no-dry-run=false
      - run: npm publish --dry-run=false
      - run: npm --dry-run false publish
      - run: npm publish --dry-run --no-dry-run
      - run: npm publish --dry-run=false --dry-run
      - run: npm publish -- --dry-run
"#,
        &[5, 6, 7, 9],
    );
}

#[test]
fn publishing_command_is_found_after_env_and_sudo_options() {
    assert_publishing_steps(
        r#"      - run: env -i FOO=1 npm publish
      - run: env -iu UNUSED -C /tmp npm publish
      - run: env --unset=UNUSED -- npm publish
      - run: sudo -u x -E npm publish
      - run: sudo -nuuser -- env -- npm publish
      - run: env --unset npm publish
      - run: sudo --user npm publish
      - run: sudo -l npm publish
      - run: env -- echo npm publish
"#,
        &[1, 2, 3, 4, 5],
    );
}

fn assert_publishing_steps(steps: &str, expected: &[u64]) {
    let dir = tempfile::tempdir().unwrap();
    let name = ".github/workflows/publish.yml";
    let workflow = format!(
        "on: push\npermissions: {{}}\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n{steps}"
    );
    write(dir.path(), name, workflow);
    let report = scan(&dir.path().join(name));
    let actual = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "use-trusted-publishing")
        .map(|f| f["step"].as_u64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn twine_wrappers_use_the_url_before_the_repository_name() {
    let dir = tempfile::tempdir().unwrap();
    let name = ".github/workflows/twine.yml";
    write(
        dir.path(),
        name,
        r#"on: push
permissions: {}
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - run: python -m twine upload -r private dist/*
      - run: python3 -m twine upload -r "$REGISTRY" dist/*
      - run: twine upload -r private --repository-url https://upload.pypi.org/legacy/ dist/*
      - run: uv run twine upload --repository-url=https://packages.example.test/legacy/ -r pypi dist/*
      - run: pipx run twine upload --repository-url "$UPLOAD_URL" -r private dist/*
      - run: uvx twine upload -r "$REGISTRY" --repository-url https://test.pypi.org/legacy/ dist/*
"#,
    );
    let report = scan(&dir.path().join(name));
    let findings = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "use-trusted-publishing")
        .map(|f| f["step"].as_u64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(findings, [3, 6]);
    let unchecked = report["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| (u["step"].as_u64().unwrap(), u["registry"].as_str().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(unchecked, [(2, "-r"), (5, "--repository-url")]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NpmResult<'a> {
    Quiet,
    Publish,
    PublishOnLastLine,
    Install(&'a str),
    Unchecked,
}

fn assert_npm_commands(cases: &[(&str, NpmResult<'_>)]) {
    assert_package_commands(
        &cases
            .iter()
            .map(|(command, result)| ("bash", *command, *result))
            .collect::<Vec<_>>(),
    );
}

fn scan_package_scripts<'a>(
    cases: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> (Value, Vec<(u64, u64)>) {
    let dir = tempfile::tempdir().unwrap();
    let name = ".github/workflows/npm.yml";
    let mut workflow = String::from(
        "on: push\npermissions: {}\njobs:\n  npm:\n    runs-on: ubuntu-latest\n    steps:\n",
    );
    let mut spans = Vec::new();
    for (shell, cmd) in cases {
        workflow.push_str(&format!("      - shell: {shell}\n        run: |\n"));
        let first_line = workflow.lines().count() as u64 + 1;
        for line in cmd.lines() {
            workflow.push_str("          ");
            workflow.push_str(line);
            workflow.push('\n');
        }
        spans.push((first_line, workflow.lines().count() as u64));
    }
    write(dir.path(), name, workflow);
    (scan(&dir.path().join(name)), spans)
}

fn assert_package_commands(cases: &[(&str, &str, NpmResult<'_>)]) {
    let (report, spans) = scan_package_scripts(cases.iter().map(|&(shell, cmd, _)| (shell, cmd)));
    let mut actual = vec![NpmResult::Quiet; cases.len()];
    for (collection, rule, result) in [
        ("findings", "use-trusted-publishing", NpmResult::Publish),
        ("findings", "adhoc-packages", NpmResult::Install("")),
        ("unchecked", "use-trusted-publishing", NpmResult::Unchecked),
        ("unchecked", "npm-command", NpmResult::Unchecked),
        ("unchecked", "package-command", NpmResult::Unchecked),
    ] {
        for row in report[collection]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule"] == rule)
        {
            let i = row["step"].as_u64().unwrap() as usize - 1;
            assert_eq!(
                actual[i],
                NpmResult::Quiet,
                "duplicate result for {}",
                cases[i].1
            );
            actual[i] = if matches!(result, NpmResult::Install(_)) {
                NpmResult::Install(row["package"].as_str().unwrap())
            } else if cases[i].2 == NpmResult::PublishOnLastLine && result == NpmResult::Publish {
                assert_eq!(row["line"], spans[i].1, "{}", cases[i].1);
                NpmResult::PublishOnLastLine
            } else {
                result
            };
            if result == NpmResult::Unchecked {
                assert!(row["reason"]
                    .as_str()
                    .is_some_and(|reason| !reason.is_empty()));
            }
        }
    }
    for ((_, cmd, expected), actual) in cases.iter().zip(actual) {
        assert_eq!(actual, *expected, "{cmd}");
    }
}

#[test]
fn npm_child_shells_discard_environment_changes() {
    use NpmResult::*;
    assert_package_commands(&[
        (
            "bash",
            "(\nexport NPM_CONFIG_DRY_RUN=true\nnpm publish\n)\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "sh",
            "(export npm_config_dry_run='true'; npm pub)\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "bash",
            "(export NPM_CONFIG_DRY_RUN=true; (npm publish))\nnpx -y npm publish",
            PublishOnLastLine,
        ),
        (
            "bash",
            "(set -a; NPM_CONFIG_DRY_RUN=true; npm publish)\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "bash",
            "(export NPM_CONFIG_DRY_RUN=true) | cat\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "bash",
            "{ export NPM_CONFIG_DRY_RUN=true; npm publish; } | cat\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "bash",
            "echo ready | {\nexport NPM_CONFIG_DRY_RUN=true\nnpm publish\n}\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "bash",
            "echo ready |\nexport NPM_CONFIG_DRY_RUN=true\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "bash",
            "export NPM_CONFIG_DRY_RUN=true |& cat\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "bash",
            "export NPM_CONFIG_DRY_RUN=true &\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "sh",
            "out=$(\nexport NPM_CONFIG_DRY_RUN=true\nnpm publish\n)\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "bash",
            r#"printf '%s\n' "$(export NPM_CONFIG_DRY_RUN='true'; npm publish)"
npm publish"#,
            PublishOnLastLine,
        ),
        (
            "bash",
            "out=`export NPM_CONFIG_DRY_RUN=true; npm publish`\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "bash",
            "export NPM_CONFIG_DRY_RUN=true\n(unset NPM_CONFIG_DRY_RUN; npm publish)",
            PublishOnLastLine,
        ),
        (
            "bash",
            "export NPM_CONFIG_DRY_RUN=true\n(unset NPM_CONFIG_DRY_RUN)\nnpm publish",
            Quiet,
        ),
        (
            "bash",
            "export NPM_CONFIG_DRY_RUN=true\nexport NPM_CONFIG_DRY_RUN=false | cat\nnpm publish",
            Quiet,
        ),
        ("bash", "npm publish | cat", Publish),
        (
            "bash",
            "(set -ae; NPM_CONFIG_DRY_RUN=true; npm publish)\ncommand npm publish",
            PublishOnLastLine,
        ),
        (
            "bash",
            "(\ncase $mode in\nrelease) export NPM_CONFIG_DRY_RUN=true;;\nesac\n)\nnpm publish",
            PublishOnLastLine,
        ),
    ]);
}

#[test]
fn package_commands_explain_opaque_posix_environment_changes() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("preview() { export NPM_CONFIG_DRY_RUN=true; }\nnpm publish", PublishOnLastLine),
        ("preview ( ) { export npm_config_dry_run=true; }\npreview\nnpm publish", Unchecked),
        ("preview(){\nexport NPM_CONFIG_DRY_RUN=true\n}\npreview\nnpm publish", Unchecked),
        ("preview(){ export NPM_CONFIG_DRY_RUN=true; }\nnpm publish", PublishOnLastLine),
        ("function preview { export NPM_CONFIG_DRY_RUN=true; }\npreview\nnpm publish --dry-run", Unchecked),
        ("source ./registry.sh\nexport NPM_CONFIG_DRY_RUN=true\nnpm publish", Unchecked),
        (". ./registry.sh\npython -m twine upload dist/*", Unchecked),
        (r#"eval 'export TWINE_REPOSITORY_URL=https://private.invalid'; twine upload dist/*"#, Unchecked),
        ("export TWINE_REPOSITORY_URL=https://private.invalid\nif ready; then unset TWINE_REPOSITORY_URL; fi\nuv run twine upload --repository-url=https://upload.pypi.org/legacy/ dist/*", Unchecked),
        ("ready && { export NPM_CONFIG_DRY_RUN=true; }\nnpm install demo", Unchecked),
        ("if ready; then NPM_CONFIG_DRY_RUN=true; fi\nnpm publish", Unchecked),
        ("case $mode in release) export NPM_CONFIG_DRY_RUN=true;; esac\nnpm publish", Unchecked),
        ("declare -x NPM_CONFIG_DRY_RUN=true\nnpm pub", Unchecked),
        ("shopt -s lastpipe\ntrue | export NPM_CONFIG_DRY_RUN=true\nnpm publish", Unchecked),
        ("eval \"$settings\"\nenv -i npm publish", Unchecked),
        ("MODE=release builtin eval \"$settings\"\nnpm publish", Unchecked),
        ("export NPM_CONFIG_DRY_RUN=true\nexport -n NPM_CONFIG_DRY_RUN\nnpm publish", Unchecked),
        ("(source ./registry.sh)\nnpm publish", PublishOnLastLine),
    ]);
}

#[test]
fn bash_function_prefix_assignments_are_temporary() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("upload() { npm publish; }\nNPM_CONFIG_DRY_RUN=true upload", Quiet),
        ("upload () { npm pub; }\nnpm_config_dry_run='true' upload", Quiet),
        ("function upload { npm publish; }\nNPM_CONFIG_DRY_RUN=\"true\" upload beta", Quiet),
        ("upload() { npm publish; }\nOTHER=x NPM_CONFIG_DRY_RUN=true upload", Quiet),
        ("upload() { npm publish; }\nNPM_CONFIG_DRY_RUN=false NPM_CONFIG_DRY_RUN=true upload", Quiet),
        ("upload() { npm publish; }\nNPM_CONFIG_REGISTRY=https://private.invalid upload", Quiet),
        ("upload() { command npm publish; }\nNPM_CONFIG_DRY_RUN=true upload", Quiet),
        ("publish_pkg() { npm publish; }\nouter() { publish_pkg; }\nNPM_CONFIG_DRY_RUN=true outer", Quiet),
        ("upload() { python -m twine upload dist/*; }\nTWINE_REPOSITORY_URL=https://private.invalid upload", Quiet),
        ("upload() { twine upload dist/*; }\nTWINE_REPOSITORY=private upload", Quiet),
        ("upload() { npm publish; }\nNPM_CONFIG_DRY_RUN=true upload\nupload", Publish),
        ("upload() { npm publish; }\nNPM_CONFIG_DRY_RUN=true upload\nnpm publish", PublishOnLastLine),
        ("export NPM_CONFIG_DRY_RUN=true\nupload() { npm publish; }\nNPM_CONFIG_DRY_RUN=false upload\nnpm publish", Publish),
        ("upload() { export TWINE_REPOSITORY=private; }\nNPM_CONFIG_DRY_RUN=true upload\ntwine upload dist/*", Unchecked),
        ("if ready; then export NPM_CONFIG_DRY_RUN=true; fi\nupload() { npm publish; }\nNPM_CONFIG_DRY_RUN=true upload\nnpm publish", Unchecked),
        ("NPM_CONFIG_DRY_RUN=false\nupload() { npm publish; }\nNPM_CONFIG_DRY_RUN=true upload\nexport NPM_CONFIG_DRY_RUN\nnpm publish", PublishOnLastLine),
        ("upload() { npm publish; }\nNPM_CONFIG_DRY_RUN=$PREVIEW upload", Unchecked),
        ("upload() { npm publish; }\nNPM_CONFIG_DRY_RUN=true upload &\nwait\nnpm publish", PublishOnLastLine),
    ]);
}

#[test]
fn bash_traps_check_package_effects_without_running_cleanup_inline() {
    use NpmResult::*;
    assert_npm_commands(&[
        (
            r#"trap 'rm -f "$RUNNER_TEMP/release.tgz"' EXIT
npm publish"#,
            PublishOnLastLine,
        ),
        ("trap 'rm -f .npmrc' 0\nnpm pub", PublishOnLastLine),
        (
            "trap 'rm -f .pypirc' ERR\ntwine upload dist/*",
            PublishOnLastLine,
        ),
        (
            "trap 'rm -f release.tgz' INT TERM\nnpm install -g typescript",
            Install("npm typescript"),
        ),
        ("trap 'printf failed' DEBUG\nnpm publish", PublishOnLastLine),
        (
            "trap -- 'echo cleanup' RETURN\npython -m twine upload dist/*",
            PublishOnLastLine,
        ),
        ("trap - EXIT\nnpm publish", PublishOnLastLine),
        ("trap -p ERR\nnpm publish", PublishOnLastLine),
        ("trap -l\nnpm publish", PublishOnLastLine),
        ("trap '' PIPE\nnpm publish", PublishOnLastLine),
        (
            "trap 'echo npm publish' EXIT\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "trap 'export NPM_CONFIG_DRY_RUN=true' DEBUG\nnpm publish",
            Unchecked,
        ),
        (
            "trap 'unset TWINE_REPOSITORY_URL' ERR\ntwine upload dist/*",
            Unchecked,
        ),
        (
            "trap 'NPM_CONFIG_REGISTRY=https://private.invalid' INT\nnpm publish",
            Unchecked,
        ),
        ("trap 'NPM_CONFIG_DRY_RUN=true npm publish' EXIT", Unchecked),
        (
            "trap 'env TWINE_REPOSITORY=private python -m twine upload dist/*' ERR",
            Unchecked,
        ),
        ("trap 'npm --loglevel=verbose publish' EXIT", Unchecked),
        ("cleanup() { rm -f .npmrc; }\ntrap cleanup EXIT\nnpm publish", PublishOnLastLine),
        ("cleanup() { npm publish; }\ntrap 'cleanup release' EXIT", Unchecked),
        ("reset_registry() { unset TWINE_REPOSITORY_URL; }\ncleanup() { reset_registry; }\ntrap cleanup ERR\ntwine upload dist/*", Unchecked),
    ]);
}

fn assert_bash_package_rows(cases: &[(&str, &[u64], &[u64])]) {
    let (report, spans) = scan_package_scripts(cases.iter().map(|&(cmd, _, _)| ("bash", cmd)));
    for (collection, is_unchecked) in [("findings", false), ("unchecked", true)] {
        let mut rows = vec![Vec::new(); cases.len()];
        for row in report[collection].as_array().unwrap() {
            if !matches!(
                row["rule"].as_str(),
                Some(
                    "use-trusted-publishing" | "adhoc-packages" | "npm-command" | "package-command"
                )
            ) {
                continue;
            }
            let step = row["step"].as_u64().unwrap() as usize - 1;
            let line = row["line"].as_u64().unwrap() - spans[step].0 + 1;
            if is_unchecked {
                assert!(row["reason"]
                    .as_str()
                    .is_some_and(|reason| !reason.is_empty()));
            }
            rows[step].push(line);
        }
        for ((cmd, findings, unchecked), mut actual) in cases.iter().zip(rows) {
            actual.sort_unstable();
            let expected = if is_unchecked { unchecked } else { findings };
            assert_eq!(&actual, expected, "{collection}: {cmd}");
        }
    }
}

#[test]
fn bash_exit_traps_do_not_change_foreground_package_settings() {
    assert_bash_package_rows(&[
        (
            "trap 'unset NPM_CONFIG_DRY_RUN' EXIT\nnpm publish",
            &[2],
            &[],
        ),
        ("trap 'unset npm_config_dry_run' 0\nnpm pub", &[2], &[]),
        (
            "trap -- 'echo \"$NPM_CONFIG_REGISTRY\"' 00\ncommand npm publish",
            &[2],
            &[],
        ),
        (
            "builtin trap 'export NPM_CONFIG_DRY_RUN=true' exit\nnpx -y npm publish",
            &[2],
            &[],
        ),
        (
            "trap 'unset TWINE_REPOSITORY_URL' \"EXIT\"\npython -m twine upload dist/*",
            &[2],
            &[],
        ),
        (
            "trap 'export NPM_CONFIG_REGISTRY=https://private.invalid' EXIT\nnpm i -g typescript",
            &[2],
            &[],
        ),
        (
            "trap 'NPM_CONFIG_DRY_RUN=true npm publish' EXIT\nnpm publish",
            &[2],
            &[1],
        ),
        (
            "trap 'npm publish --dry-run=true' 0\nnpm --loglevel warn publish",
            &[2],
            &[1],
        ),
        (
            "trap 'env TWINE_REPOSITORY=private python -m twine upload dist/*' EXIT\nnpm publish",
            &[2],
            &[1],
        ),
        ("trap 'npm i -g typescript' EXIT\nnpm publish", &[2], &[1]),
        ("trap 'uv publish' EXIT\nnpm publish", &[2], &[1]),
        ("trap \"$HANDLER\" EXIT\nnpm publish", &[2], &[1]),
        ("trap \"echo $HANDLER\" EXIT\nnpm publish", &[2], &[1]),
        ("trap '$HANDLER' EXIT\nnpm publish", &[2], &[1]),
        (
            "trap 'unset NPM_CONFIG_DRY_RUN' TERM\nnpm publish",
            &[],
            &[2],
        ),
        (
            "trap 'unset NPM_CONFIG_DRY_RUN' EXIT TERM\nnpm publish",
            &[],
            &[2],
        ),
        (
            "trap 'unset NPM_CONFIG_DRY_RUN' \"$SIGNAL\"\nnpm publish",
            &[],
            &[2],
        ),
    ]);
}

#[test]
fn bash_exit_traps_resolve_functions_when_the_shell_exits() {
    assert_bash_package_rows(&[
        ("trap 'command finish' EXIT\nfinish() { npm publish; }", &[], &[]),
        ("trap 'env finish' EXIT\nfinish() { npm publish; }", &[], &[]),
        ("trap '/opt/bin/finish' EXIT\nfinish() { npm publish; }", &[], &[]),
        ("trap finish EXIT\nif test -f package.json; then finish() { npm publish; }; else finish() { :; }; fi", &[], &[1]),
        ("trap finish EXIT\nfinish() { npm publish; }\nif test -f skip; then finish() { :; }; fi", &[], &[1]),
        ("trap finish EXIT\nfinish() { npm publish; }", &[], &[1]),
        ("finish() { npm publish; }\ntrap finish EXIT", &[], &[2]),
        (
            "trap 'finish release' 0\nfunction finish { npm pub; }",
            &[],
            &[1],
        ),
        (
            "trap -- \"finish\" exit\nfinish() { env NPM_CONFIG_DRY_RUN=true npm publish; }",
            &[],
            &[1],
        ),
        (
            "trap 'finish' EXIT\nfinish() { release; }\nrelease() { twine upload dist/*; }",
            &[],
            &[1],
        ),
        (
            "trap 'echo goodbye; finish' EXIT\nfinish() { npx -y npm publish; }",
            &[],
            &[1],
        ),
        (
            "trap finish EXIT\nfinish() { :; }\nfinish() { npm publish; }",
            &[],
            &[1],
        ),
        (
            "finish() { npm publish; }\ntrap finish EXIT\nfinish() { :; }",
            &[],
            &[],
        ),
        (
            "trap finish EXIT\nfinish() { npm publish; }\ntrap 'echo goodbye' EXIT",
            &[],
            &[],
        ),
        (
            "trap finish EXIT\nfinish() { npm publish; }\ntrap - 0",
            &[],
            &[],
        ),
        (
            "trap finish EXIT\nfinish() { npm publish; }\ntrap '' EXIT",
            &[],
            &[],
        ),
        (
            "trap finish EXIT\nfinish() { npm publish; }\ntrap EXIT",
            &[],
            &[],
        ),
        (
            "trap finish EXIT\nfinish() { npm publish; }\nunset -f finish",
            &[],
            &[],
        ),
        (
            "trap finish EXIT\nfinish() { npm publish; }\nif true; then trap - EXIT; fi",
            &[],
            &[1],
        ),
        (
            "trap finish EXIT\nfinish() { npm publish; }\nexit 0\nfinish() { :; }",
            &[],
            &[1],
        ),
        (
            "trap finish EXIT\nexit 0\nfinish() { npm publish; }",
            &[],
            &[],
        ),
        (
            "(trap finish EXIT; finish() { npm publish; })\nnpm publish",
            &[2],
            &[1],
        ),
        ("trap finish EXIT\n(finish() { npm publish; })", &[], &[]),
        (
            "trap finish EXIT\nfinish() { npm publish; }\n(:)\nnpm publish",
            &[4],
            &[1],
        ),
    ]);
}

#[test]
fn bash_recursive_helpers_keep_uncertainty_with_their_package_commands() {
    assert_bash_package_rows(&[
        ("preview() { if [ \"$1\" = start ]; then preview end; else npm publish; fi; }\nNPM_CONFIG_DRY_RUN=true preview start\nnpm publish", &[3], &[1]),
        ("preview() { preview; \"$RUNNER\" pub; }\npreview\nnpm publish", &[3], &[1]),
        ("preview() { npm pub --dry-run; preview end; }\npreview start\nnpm publish", &[3], &[1]),
        ("preview() { env npm_config_dry_run=true npm publish; preview; }\npreview\nnpm publish", &[3], &[1]),
        ("preview() { inner; }\ninner() { preview; npm publish; }\npreview\nnpm publish", &[4], &[2]),
        ("preview() { (preview); npx -y npm publish; }\npreview\nnpm publish", &[3], &[1]),
        ("preview() { preview & npm publish; }\npreview\nnpm publish", &[3], &[1]),
        ("preview() { preview; twine upload --repository private dist/*; }\npreview\nnpm publish", &[3], &[1]),
        ("preview() { preview; npm i -g typescript; }\npreview\npreview\nnpm publish", &[4], &[1]),
        ("preview() { preview; }\nwrapper() { preview; npm publish; }\nwrapper", &[2], &[]),
        ("visit() { if [ \"$1\" != . ]; then visit .; fi; printf '%s\\n' \"$1\"; }\nvisit dist\nnpm publish", &[3], &[]),
        ("visit() { visit; export TWINE_REPOSITORY=private; }\nvisit\nnpm publish\ntwine upload dist/*", &[3], &[4]),
        ("visit() { visit; export NPM_CONFIG_DRY_RUN=true; }\nvisit\nnpm publish", &[], &[3]),
        ("visit() { visit; export NPM_CONFIG_DRY_RUN=true; }\nNPM_CONFIG_DRY_RUN=false visit\nnpm publish", &[3], &[]),
    ]);
}

#[test]
fn bash_function_definitions_have_no_effect_until_called() {
    use NpmResult::*;
    assert_npm_commands(&[
        (
            "preview() { export NPM_CONFIG_DRY_RUN=true; npm publish; }\nnpm install -g typescript",
            Install("npm typescript"),
        ),
        (
            "preview () { export npm_config_dry_run='true'; }\nnpm pub",
            PublishOnLastLine,
        ),
        (
            "function preview { export NPM_CONFIG_DRY_RUN=true; }\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "function preview () { declare -x NPM_CONFIG_DRY_RUN=true; }\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "preview() { if ready; then export NPM_CONFIG_DRY_RUN=true; fi; }\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "preview() { for NPM_CONFIG_DRY_RUN in true; do :; done; }\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "preview() { printf -v NPM_CONFIG_DRY_RUN true; }\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "preview() { NPM_CONFIG_REGISTRY=https://private.invalid; }\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "preview() { export TWINE_REPOSITORY=private; }\npython -m twine upload dist/*",
            PublishOnLastLine,
        ),
        (
            "preview() { unset TWINE_REPOSITORY_URL; }\ntwine upload dist/*",
            PublishOnLastLine,
        ),
        (
            "outer() { preview() { export NPM_CONFIG_DRY_RUN=true; }; preview; }\nnpm publish",
            PublishOnLastLine,
        ),
        (
            "publish_package() { twine upload dist/*; }\npublish_package",
            Publish,
        ),
        (
            "preview() { export NPM_CONFIG_DRY_RUN=true; }\npreview\nnpm publish",
            Unchecked,
        ),
        (
            "preview() { export TWINE_REPOSITORY=private; }\npreview\ntwine upload dist/*",
            Unchecked,
        ),
    ]);
}

#[test]
fn env_ignore_environment_clears_unknown_package_settings() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("if ready; then export NPM_CONFIG_DRY_RUN=true; fi\nenv -i npm publish", PublishOnLastLine),
        ("if ready; then export TWINE_REPOSITORY=private; fi\nenv -iv twine upload dist/*", PublishOnLastLine),
        ("for NPM_CONFIG_REGISTRY in x; do :; done\nenv --ignore-environment npm publish", PublishOnLastLine),
        ("for TWINE_REPOSITORY in x; do :; done\nenv - twine upload dist/*", PublishOnLastLine),
        ("if ready; then export NPM_CONFIG_DRY_RUN=true; fi\nenv -i NPM_CONFIG_DRY_RUN=true npm publish", Quiet),
        ("if ready; then export NPM_CONFIG_DRY_RUN=true; fi\nenv -v npm publish", Unchecked),
    ]);
}

#[test]
fn twine_step_shell_assignments_resolve_or_explain_destinations() {
    use NpmResult::*;
    assert_package_commands(&[
        ("pwsh", "$env:TWINE_REPOSITORY_URL = \"https://packages.example.org/upload/\"\npython -m twine upload dist/*", Quiet),
        ("powershell", "$Env:TWINE_REPOSITORY_URL='https://private.invalid/'; twine upload dist/*", Quiet),
        ("pwsh", "$env:TWINE_REPOSITORY_URL = 'https://upload.pypi.org/legacy/'\npipx run twine upload dist/*", PublishOnLastLine),
        ("pwsh", "$env:TWINE_REPOSITORY = 'private'\nuvx twine upload dist/*", Quiet),
        ("pwsh", "$env:TWINE_REPOSITORY_URL = 'https://private.invalid'\nuv run twine upload --repository-url=https://test.pypi.org/legacy/ dist/*", PublishOnLastLine),
        ("pwsh", "$env:TWINE_REPOSITORY_URL = $destination\npython -m twine upload dist/*", Unchecked),
        ("pwsh", "$env:TWINE_REPOSITORY_URL = \"$base/upload\"\ntwine upload dist/*", Unchecked),
        ("powershell", "$env:TWINE_REPOSITORY_URL += '/upload'\ntwine upload dist/*", Unchecked),
        ("pwsh", "Set-Item -Path Env:TWINE_REPOSITORY_URL -Value 'https://private.invalid'\ntwine upload dist/*", Unchecked),
        ("pwsh", "if ($ready) {\n$env:TWINE_REPOSITORY_URL = 'https://private.invalid'\n}\ntwine upload dist/*", Unchecked),
        ("pwsh", "if ($ready) { $env:TWINE_REPOSITORY_URL = 'https://private.invalid'; twine upload dist/* }", Unchecked),
        ("pwsh", "(${env:TWINE_REPOSITORY_URL} = 'https://private.invalid')\ntwine upload --repository-url=https://upload.pypi.org/legacy/ dist/*", Unchecked),
        ("pwsh", "$env:NPM_CONFIG_DRY_RUN = $preview\nnpm.cmd publish --dry-run", Unchecked),
        ("cmd", "set TWINE_REPOSITORY_URL=https://private.invalid\npython -m twine upload dist/*", Quiet),
        ("cmd", "@set \"NPM_CONFIG_DRY_RUN=%PREVIEW%\"\n@npm.cmd publish", Unchecked),
        ("cmd", "set TWINE_REPOSITORY_URL=https://private.invalid/it's\npython -m twine ^\n upload dist/*", Quiet),
        ("python", "import os, subprocess\nos.environ['TWINE_REPOSITORY_URL'] = 'https://private.invalid'\nsubprocess.run(['python', '-m', 'twine', 'upload', 'dist/*'])", Unchecked),
    ]);
}

#[test]
fn npm_dry_run_environment_has_cli_precedence_and_wrapper_scope() {
    use NpmResult::*;
    assert_npm_commands(&[
        (
            r#"env -i PATH="$PATH" npm_config_dry_run=true npm publish"#,
            Quiet,
        ),
        (
            r#"env -i PATH="$PATH" npm_config_dry_run=true npm publish --no-dry-run"#,
            Publish,
        ),
        (
            "env --ignore-environment NPM_CONFIG_DRY_RUN=true npm publish",
            Quiet,
        ),
        ("npm_config_dry_run=true npm publish", Quiet),
        ("env npm_config_dry-run=true npm publish", Quiet),
        (
            "NPM_CONFIG_DRY_RUN=false npm --color always publish",
            Publish,
        ),
        ("npm_config_dry_run=true env -i npm publish", Publish),
        (
            "npm_config_dry_run=true env -u npm_config_dry_run npm publish",
            Publish,
        ),
        ("env -iuOLD npm_config_dry_run=false npm publish", Publish),
        (
            "env -- npm_config_dry_run=true npm --dry-run=false publish",
            Publish,
        ),
        (
            "npm_config_dry_run=true npm_config_dry_run=false npm publish",
            Publish,
        ),
        (
            "npm_config_dry_run=true NPM_CONFIG_DRY_RUN=false npm publish",
            Unchecked,
        ),
        (
            r#"env -i npm_config_dry_run="$DRY_RUN" npm publish"#,
            Unchecked,
        ),
        (
            r#"env -i npm_config_dry_run="$DRY_RUN" npm --dry-run=false publish"#,
            Publish,
        ),
        ("env npm_config_dry_run=true npm add eslint", Quiet),
        (
            "NPM_CONFIG_DRY_RUN=true npm i --no-dry-run eslint",
            Install("npm eslint"),
        ),
        ("npm_config_dry_run= npm publish", Publish),
        (
            "sudo -Eu builder /usr/bin/env npm_config_dry_run=true npm publish",
            Quiet,
        ),
    ]);
}

#[test]
fn npm_registry_aliases_and_environment_select_the_destination() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("npm --reg https://private.invalid publish", Quiet),
        ("npm --reg=https://private.invalid publish", Quiet),
        ("npm publish --reg 'https://private.invalid/'", Quiet),
        ("npm --registry https://private.invalid publish", Quiet),
        ("npm --reg https://registry.npmjs.org publish", Publish),
        ("npm publish --reg=https://registry.npmjs.org:443/", Publish),
        ("npm --reg https://private.invalid publish --registry https://registry.npmjs.org/", Publish),
        ("npm --registry https://registry.npmjs.org publish --reg=https://private.invalid", Quiet),
        ("npm --regi https://private.invalid publish", Unchecked),
        ("npm --re https://private.invalid publish", Unchecked),
        ("npm_config_registry=https://private.invalid npm publish", Quiet),
        ("env -i NPM_CONFIG_REGISTRY=https://private.invalid npm publish", Quiet),
        ("NPM_CONFIG_REGISTRY=https://private.invalid npm publish --reg https://registry.npmjs.org/", Publish),
        ("npm_config_registry=https://private.invalid env --unset=npm_config_registry npm publish", Publish),
        (r#"npm publish --reg "$REGISTRY""#, Unchecked),
        ("npm publish --reg not-a-url", Unchecked),
        ("npm publish --userconfig ./private.npmrc", Unchecked),
    ]);
}

#[test]
fn npm_color_optional_value_has_the_same_arity_in_both_audits() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("npm install --color always", Quiet),
        ("npm install --color=always", Quiet),
        ("npm --color always publish", Publish),
        ("npm --color=always publish", Publish),
        ("npm install --color always pkg", Install("npm pkg")),
        ("npm i --color='always' pkg", Install("npm pkg")),
        ("npm --color publish", Publish),
        ("npm --color false publish", Publish),
        ("npm --no-color=true publish", Publish),
        ("npm add --color pkg", Install("npm pkg")),
        ("npm add --color always -- always", Install("npm always")),
        ("npm --color=invalid publish", Unchecked),
        ("npm -color=always install pkg", Install("npm pkg")),
        ("npm --color true i --userconfig ./ci.npmrc pkg", Unchecked),
    ]);
}

#[test]
fn npm_cli_dry_run_values_and_negation_match_install_and_publish() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("if npm publish --dry-run=true; then true; fi", Quiet),
        ("npm publish --dry-run true", Quiet),
        ("npm --dry-run=false publish", Publish),
        ("npm --dry-run true publish", Quiet),
        ("npm publish --no-dry-run=false", Quiet),
        ("npm publish --no-dry-run true", Publish),
        ("npm publish --no-no-dry-run", Quiet),
        ("npm publish --dry-run --no-dry-run", Publish),
        ("npm publish --dry-run=false --dry-run", Quiet),
        ("npm publish -- --dry-run", Publish),
        ("npm --dry-run='true' i eslint", Quiet),
        ("npm install --dry-run false eslint", Install("npm eslint")),
        ("npm --dry-run maybe publish", Unchecked),
        ("npm publish --dry-run=maybe", Unchecked),
    ]);
}

#[test]
fn npm_required_values_and_aliases_do_not_become_package_selectors() {
    use NpmResult::*;
    assert_npm_commands(&[
        (
            "if npm install --userconfig ./ci.npmrc; then true; fi",
            Quiet,
        ),
        (
            "if npm install --userconfig=./ci.npmrc; then true; fi",
            Quiet,
        ),
        (r#"npm --userconfig "fixtures/ci config" i"#, Quiet),
        ("npm i --userconfig ./ci.npmrc eslint", Unchecked),
        (
            "npm add --userconfig=./ci.npmrc --ignore-scripts typescript",
            Unchecked,
        ),
        ("npm --usercon ./ci.npmrc install eslint", Unchecked),
        ("npm install eslint --userconfig", Unchecked),
        (
            "npm install eslint --userconfig --ignore-scripts",
            Unchecked,
        ),
        ("npm_config_userconfig=./ci.npmrc npm install", Quiet),
        (
            "npm -C ./site i --cafile ./ci.pem eslint",
            Install("npm eslint"),
        ),
        ("npm --C=./site i -DS eslint", Install("npm eslint")),
        ("npm -Dg i --userconfig=./ci.npmrc eslint", Unchecked),
        (
            "npm --no-fund --loglevel info add --include dev eslint",
            Install("npm eslint"),
        ),
        ("npm ci --userconfig ./ci.npmrc", Quiet),
        ("npm i --package-lock-only eslint", Quiet),
        ("npm run publish -- --unknown-flag", Quiet),
        ("npm install --unknown-flag value", Unchecked),
        (r#"npm --browser "$BROWSER" publish"#, Unchecked),
        ("npm install --browser --color eslint", Unchecked),
        (
            "npm --browser chromium install eslint",
            Install("npm eslint"),
        ),
        ("bunx npm --color always publish", Publish),
        (
            "bunx --bun npm@11 --reg https://private.invalid publish",
            Quiet,
        ),
        ("bunx npm publish --dry-run=true", Quiet),
        ("bunx npm publish --unknown-flag value", Unchecked),
    ]);
}

#[test]
fn npm_workflow_environment_respects_step_overrides_and_env_reset() {
    let dir = tempfile::tempdir().unwrap();
    let name = ".github/workflows/npm-environment.yml";
    write(
        dir.path(),
        name,
        r#"on: push
permissions: {}
env:
  NPM_CONFIG_REGISTRY: https://private.invalid/
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      NPM_CONFIG_DRY_RUN: true
    steps:
      - run: npm publish
      - run: npm publish --no-dry-run
      - env:
          NPM_CONFIG_REGISTRY: https://registry.npmjs.org/
          NPM_CONFIG_DRY_RUN: false
        run: npm publish
      - run: env -i npm publish
      - shell: pwsh
        run: npm.cmd --no-dry-run --reg https://registry.npmjs.org/ publish
"#,
    );
    let report = scan(&dir.path().join(name));
    let steps: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "use-trusted-publishing")
        .map(|f| f["step"].as_u64().unwrap())
        .collect();
    assert_eq!(steps, [3, 4, 5]);
    assert_eq!(report["unchecked"].as_array().unwrap().len(), 0);
}

#[test]
fn npm_install_retains_static_package_identity() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("npm i -g 'corepack@0.34.7'", Install("npm corepack@0.34.7")),
        (
            "npm --global install '@napi-rs/cli@3.7.2'",
            Install("npm @napi-rs/cli@3.7.2"),
        ),
        (
            r#"npm install --prefix "$RUNNER_TEMP/extractor" --no-save --no-package-lock "@vscode/telemetry-extractor@$version""#,
            Install("npm @vscode/telemetry-extractor@$version"),
        ),
        (
            r#"npm i -g "corepack@${COREPACK_VERSION}""#,
            Install("npm corepack@${COREPACK_VERSION}"),
        ),
        (
            r#"npm --prefix="$DIR" add "demo@1.2.3""#,
            Install("npm demo@1.2.3"),
        ),
        (
            r#"npm i --cache "$CACHE" --loglevel warn demo"#,
            Install("npm demo"),
        ),
        (
            r#"npm i --cafile="$CERT" --workspace "$WORKSPACE" demo"#,
            Install("npm demo"),
        ),
        (
            r#"npm i --registry "$REGISTRY" -g demo"#,
            Install("npm demo"),
        ),
        (
            r#"npm --browser "$BROWSER" install demo"#,
            Install("npm demo"),
        ),
        (r#"npm i --prefix "$DIR" -- demo"#, Install("npm demo")),
        (r#"npm i "$PACKAGE""#, Unchecked),
        (r#"npm add "@scope/$PKG@1.2.3""#, Unchecked),
        (
            r#"npm --prefix "$DIR" install "demo@$VERSION/$PATH""#,
            Unchecked,
        ),
        (r#"npm i --prefix "$DIR""#, Quiet),
    ]);
}

#[test]
fn npm_reads_step_shell_assignments_in_execution_order() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("export NPM_CONFIG_DRY_RUN=true\nnpm publish", Quiet),
        ("export npm_config_dry_run='true'; npm i eslint", Quiet),
        (
            "export NPM_CONFIG_DRY_RUN=false; NPM_CONFIG_DRY_RUN=true; npm publish",
            Quiet,
        ),
        (
            "npm_config_dry_run=true; export npm_config_dry_run; npm publish",
            Quiet,
        ),
        (
            "set -a; npm_config_dry_run=true; set +a; npm publish",
            Quiet,
        ),
        (
            "set -o allexport; NPM_CONFIG_DRY_RUN=true\nnpm add eslint",
            Quiet,
        ),
        (
            "export NPM_CONFIG_DRY_RUN=true; npm --no-dry-run publish",
            Publish,
        ),
        (
            "export NPM_CONFIG_DRY_RUN=true; unset NPM_CONFIG_DRY_RUN; npm publish",
            Publish,
        ),
        ("NPM_CONFIG_DRY_RUN=true; npm publish", Publish),
        ("NPM_CONFIG_DRY_RUN=true echo preview; npm publish", Publish),
        (
            "export NPM_CONFIG_DRY_RUN=true; env -u NPM_CONFIG_DRY_RUN npm publish",
            Publish,
        ),
        (
            "if ready; then export NPM_CONFIG_DRY_RUN=true; fi; npm publish",
            Unchecked,
        ),
        (
            "ready &&\nexport NPM_CONFIG_DRY_RUN=true\nnpm publish",
            Unchecked,
        ),
        (
            "export NPM_CONFIG_REGISTRY=https://private.invalid; npm publish",
            Quiet,
        ),
    ]);
}

#[test]
fn npm_explicit_config_keeps_unread_operations_unchecked() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("npm install --userconfig ./ci.npmrc demo", Unchecked),
        ("npm i -g demo --userconfig=./ci.npmrc", Unchecked),
        ("npm add demo --globalconfig ./global.npmrc", Unchecked),
        (
            "npm publish --userconfig ./ci.npmrc --registry https://registry.npmjs.org/",
            Unchecked,
        ),
        ("npm --globalconfig='./ci config' publish", Unchecked),
        ("NPM_CONFIG_USERCONFIG=./ci.npmrc npm publish", Unchecked),
        (
            "npm_config_globalconfig=./ci.npmrc npm install demo",
            Unchecked,
        ),
        (
            r#"export NPM_CONFIG_USERCONFIG="$CONFIG"; npm install demo"#,
            Unchecked,
        ),
        ("env NPM_CONFIG_USERCONFIG=./ci.npmrc npm i demo", Unchecked),
        ("npx -y npm install demo --userconfig ./ci.npmrc", Unchecked),
        ("npm --userconfig ./ci.npmrc --dry-run publish", Quiet),
        (
            "npm install --package-lock-only demo --userconfig ./ci.npmrc",
            Quiet,
        ),
        (
            "npm i -g demo --userconfig ./ci.npmrc --no-dry-run",
            Unchecked,
        ),
        ("npm ci --userconfig ./ci.npmrc", Quiet),
        ("npm install demo", Install("npm demo")),
    ]);
}

#[test]
fn twine_destination_uses_shell_environment_and_cli_precedence() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("TWINE_REPOSITORY_URL=https://private.invalid/ twine upload dist/*", Quiet),
        ("export TWINE_REPOSITORY_URL='https://private.invalid/'; twine upload dist/*", Quiet),
        ("TWINE_REPOSITORY_URL=https://private.invalid; export TWINE_REPOSITORY_URL\npython -m twine upload dist/*", Quiet),
        ("export TWINE_REPOSITORY_URL=https://upload.pypi.org/legacy/; TWINE_REPOSITORY_URL=https://private.invalid; uv run twine upload dist/*", Quiet),
        ("env TWINE_REPOSITORY_URL=https://private.invalid pipx run twine upload dist/*", Quiet),
        ("TWINE_REPOSITORY_URL=https://private.invalid twine upload -r pypi dist/*", Quiet),
        ("TWINE_REPOSITORY_URL=https://private.invalid twine upload --repository-url https://upload.pypi.org/legacy/ dist/*", Publish),
        ("TWINE_REPOSITORY_URL=https://upload.pypi.org/legacy/ twine upload --repository-url=https://private.invalid dist/*", Quiet),
        ("TWINE_REPOSITORY=private twine upload dist/*", Quiet),
        (r#"TWINE_REPOSITORY_URL="$UPLOAD_URL" twine upload dist/*"#, Unchecked),
        (r#"TWINE_REPOSITORY_URL="$UPLOAD_URL" twine upload --repository-url=https://test.pypi.org/legacy/ dist/*"#, Publish),
        ("export TWINE_REPOSITORY_URL=https://private.invalid; env -i twine upload dist/*", Publish),
        ("TWINE_REPOSITORY_URL=https://private.invalid echo ignored; twine upload dist/*", Publish),
        ("TWINE_REPOSITORY_URL=https://private.invalid twine upload -- --repository-url https://upload.pypi.org/legacy/", Quiet),
        ("if ready; then export TWINE_REPOSITORY_URL=https://private.invalid; fi; twine upload dist/*", Unchecked),
    ]);
}

#[test]
fn npm_wrappers_forward_commands_or_explain_unknown_forms() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("bunx npm install demo", Install("npm demo")),
        (
            "bunx --bun npm@11 i -g demo@1.2.3",
            Install("npm demo@1.2.3"),
        ),
        ("bunx -p npm@11 npm add demo", Install("npm demo")),
        ("npx -y npm install demo", Install("npm demo")),
        ("npx --package=npm@11 -- npm i demo", Install("npm demo")),
        ("pnpm dlx npm i demo", Install("npm demo")),
        (
            "pnpm --package npm@11 dlx npm install demo",
            Install("npm demo"),
        ),
        (
            "yarn dlx --quiet -p npm@11 npm install demo",
            Install("npm demo"),
        ),
        ("pnx npm@11 publish --dry-run", Quiet),
        ("env NPM_CONFIG_DRY_RUN=true yarn dlx npm i demo", Quiet),
        ("npx npm publish --reg https://private.invalid", Quiet),
        ("npx npm publish", Publish),
        ("bunx --future-option npm install demo", Unchecked),
        ("npx --call 'npm install demo'", Unchecked),
        ("pnpm dlx --future-option value npm install demo", Unchecked),
        ("yarn dlx -p other npm install demo", Unchecked),
        ("custom-wrapper npm install demo", Unchecked),
        ("custom-wrapper --mode preview npm i demo", Unchecked),
        ("pnpm --future-option value dlx npm install demo", Unchecked),
        (
            r#"bunx --future-option "npm@$NPM_VERSION" install demo"#,
            Unchecked,
        ),
        ("echo npm install demo", Quiet),
        ("npx other npm install demo", Quiet),
    ]);
}

#[test]
fn unchecked_npm_commands_are_named_in_text_summary() {
    let dir = tempfile::tempdir().unwrap();
    let name = ".github/workflows/npm-text.yml";
    let commands = [
        "npm install --unknown-review-option demo",
        "npm publish --userconfig ./ci.npmrc",
        "npm install \"$PACKAGE\"",
        "npx --call 'npm install demo'",
        "bunx --future-option npm install demo",
        "npm publish --regi https://private.invalid",
        "npm i --globalconfig ./global.npmrc demo",
        "yarn dlx --future-option npm publish",
        "npm install --color=invalid demo",
        "custom-wrapper npm publish",
    ];
    let mut workflow = String::from(
        "on: push\npermissions: {}\njobs:\n  npm:\n    runs-on: ubuntu-latest\n    steps:\n",
    );
    for (i, command) in commands.iter().enumerate() {
        workflow.push_str("      - run: |\n          ");
        workflow.push_str(command);
        workflow.push('\n');
        write(dir.path(), name, &workflow);
        let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
            .arg("--state")
            .arg(dir.path().join("state"))
            .arg("workflows")
            .arg(dir.path().join(name))
            .output()
            .unwrap();
        assert!(output.status.success(), "{command}: {output:?}");
        let summary = String::from_utf8(output.stdout).unwrap();
        let expected = if i == 0 {
            "1 npm command".to_owned()
        } else {
            format!("{} npm commands", i + 1)
        };
        assert!(
            summary.contains(&format!("{expected} could not be checked offline")),
            "{summary}"
        );
        assert!(!summary.contains("image set by"), "{summary}");
        assert!(!summary.contains("images set by"), "{summary}");
    }
}

#[test]
fn bash_stored_package_commands_are_inert_until_invoked() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("release=(npm publish); printf '%s\\n' \"\x24{release[@]}\"", Quiet),
        ("install=(npm install -g prettier)\nnpm publish", PublishOnLastLine),
        ("declare -a release=(npm publish)\ntwine upload dist/*", PublishOnLastLine),
        ("release=(\n  python -m twine upload dist/*\n)\nnpm i demo", Install("npm demo")),
        ("other=(printf 'npm publish')\nprintf '%s' \"\x24{other[@]}\"", Quiet),
        ("release=(npm publish)\n\"\x24{release[@]}\"", Unchecked),
        ("release=(/usr/bin/npm --registry=https://registry.npmjs.org/ pub)\n\x24{release[@]}", Unchecked),
        ("release=(sudo -n npm i demo)\ncommand \"\x24{release[@]}\"", Unchecked),
        ("release=(env WRAPPER=yes python3 -m twine upload)\n\"\x24{release[@]}\" dist/*", Unchecked),
        ("release=()\nrelease+=(npx -y npm publish)\n\"\x24{release[@]}\"", Unchecked),
        ("release=(npm)\nrelease+=(publish)\n\"\x24{release[@]}\"", Unchecked),
        ("args=(publish --dry-run)\nnpm \"\x24{args[@]}\"", Unchecked),
        ("files=(--repository-url https://private.invalid dist/*)\npython -m twine upload \"\x24{files[@]}\"", Unchecked),
        ("release=(npm publish)\ncopy=(\"\x24{release[@]}\")\n\"\x24{copy[@]}\"", Unchecked),
        ("declare -a release=(npm publish)\n\"\x24{release[@]}\"", Unchecked),
        ("release=(npm publish)\nif ready; then release=(echo skip); fi\n\"\x24{release[@]}\"", Unchecked),
        ("release=()\nif ready; then release=(npm publish); fi\n\"\x24{release[@]}\"", Unchecked),
        ("release=(npm publish)\n\"\x24{release[0]}\" publish", Unchecked),
        ("release=(npm publish)\n\"\x24{release[1]}\"", Quiet),
        ("release=(npm publish)\n'\x24{release[@]}'", Quiet),
        ("release=(cargo publish)\n\"\x24{release[@]}\"", Unchecked),
        ("install=(pnpm add chalk)\n\"\x24{install[@]}\"", Unchecked),
        ("release=(npm publish --tag first)\nif ready; then release=(npm pub --tag second); fi\n\"\x24{release[@]}\"", Unchecked),
        ("release=(npm publish)\nunset release\nnpm publish", PublishOnLastLine),
    ]);
}

#[test]
fn bash_loop_targets_invalidate_package_settings() {
    use NpmResult::*;
    let public = "https://upload.pypi.org/legacy/";
    let prefix = "export TWINE_REPOSITORY_URL=https://private.invalid\n";
    let scripts = [
        format!("for TWINE_REPOSITORY_URL in {public}; do twine upload dist/*; done"),
        "for TWINE_REPOSITORY_URL in \"$primary\" \"$mirror\"; do python -m twine upload dist/*; done".to_owned(),
        format!("for TWINE_REPOSITORY_URL in '{public}'; do :; done\nuv run twine upload dist/*"),
        format!("for TWINE_REPOSITORY_URL in {public}\ndo\npipx run twine upload dist/*\ndone"),
        format!("if ready; then for TWINE_REPOSITORY_URL in {public}; do :; done; fi\ncommand twine upload dist/*"),
        format!("for TWINE_REPOSITORY_URL in {public}; do :; done\nsudo -E twine upload dist/*"),
        "for TWINE_REPOSITORY_URL; do uvx twine upload dist/*; done".to_owned(),
        "for TWINE_REPOSITORY_URL in \"\x24{targets[@]}\"; do twine upload dist/*; done".to_owned(),
        format!("select TWINE_REPOSITORY_URL in {public}; do twine upload dist/*; done"),
        format!("for TWINE_REPOSITORY_URL in {public}; do :; done\ntwine upload --repository-url={public} dist/*"),
    ];
    let scripts = scripts.map(|script| format!("{prefix}{script}"));
    let mut cases = scripts
        .each_ref()
        .map(|script| (script.as_str(), Unchecked))
        .to_vec();
    cases.extend([
        ("export TWINE_REPOSITORY=private\nfor TWINE_REPOSITORY in pypi; do twine upload dist/*; done", Unchecked),
        ("export npm_config_dry_run=true\nfor npm_config_dry_run in false; do npm publish; done", Unchecked),
        ("export NPM_CONFIG_DRY_RUN=true\nfor ((NPM_CONFIG_DRY_RUN=0; NPM_CONFIG_DRY_RUN<1; NPM_CONFIG_DRY_RUN++)); do npm publish; done", Unchecked),
        ("export NPM_CONFIG_DRY_RUN=true\nfor NPM_CONFIG_DRY_RUN in false; do :; done\nexport NPM_CONFIG_DRY_RUN=false\nnpm publish", PublishOnLastLine),
        ("export NPM_CONFIG_DRY_RUN=true\nwhile ready; do npm publish; export NPM_CONFIG_DRY_RUN=false; done", Unchecked),
        ("export TWINE_REPOSITORY=private\nuntil ready; do twine upload dist/*; TWINE_REPOSITORY=pypi; done", Unchecked),
        ("(for TWINE_REPOSITORY_URL in https://private.invalid; do :; done)\ntwine upload dist/*", PublishOnLastLine),
    ]);
    assert_npm_commands(&cases);
}

#[test]
fn unrelated_package_environment_preserves_findings() {
    use NpmResult::*;
    assert_package_commands(&[
        ("pwsh", "$env:TWINE_USERNAME = '__token__'\n$env:TWINE_PASSWORD = $env:PYPI_TOKEN\npython -m twine upload dist/*", PublishOnLastLine),
        ("pwsh", "python -m twine upload -u __token__ -p $env:TWINE_PASSWORD dist/*", Publish),
        ("pwsh", "$env:NPM_CONFIG_CACHE = \"$env:RUNNER_TEMP\\npm-cache\"\nnpm.cmd publish", PublishOnLastLine),
        ("pwsh", "$env:NPM_CONFIG_PREFIX = $directory\nnpm install -g foo", Install("npm foo")),
        ("pwsh", "$env:TWINE_REPOSITORY_URL_BACKUP = $destination\ntwine upload dist/*", PublishOnLastLine),
        ("powershell", "Set-Item -Path Env:NPM_CONFIG_CACHE -Value $cache\nnpm pub", PublishOnLastLine),
        ("bash", "if ready; then export NPM_CONFIG_TAG=next; fi\nnpm publish", PublishOnLastLine),
        ("bash", "while ready; do export TWINE_NON_INTERACTIVE=1; done\nuv run twine upload dist/*", PublishOnLastLine),
        ("bash", "export TWINE_PASSWORD=token\nsudo -E npm install -g prettier", Install("npm prettier")),
        ("bash", "if ready; then export NPM_CONFIG_CACHE=$cache; fi\nsudo twine upload dist/*", PublishOnLastLine),
        ("bash", "if ready; then export npm_config_dry_run=true; fi\ntwine upload dist/*", PublishOnLastLine),
        ("bash", "if ready; then export TWINE_REPOSITORY=private; fi\nnpm publish", PublishOnLastLine),
        ("cmd", "set NPM_CONFIG_CACHE=%TEMP%\nnpm.cmd publish", PublishOnLastLine),
        ("cmd", "set \"TWINE_PASSWORD=%PYPI_TOKEN%\"\npython -m twine upload dist/*", PublishOnLastLine),
    ]);
}

#[test]
fn bash_nested_control_flow_preserves_assignment_scope() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("if ready; then if check; then :; fi; export NPM_CONFIG_DRY_RUN=true; fi\nnpm publish", Unchecked),
        ("if ready; then :; else if check; then :; fi; export npm_config_dry_run=true; fi\nnpm pub", Unchecked),
        ("for dir in packages/*; do if skip; then continue; fi; NPM_CONFIG_DRY_RUN=true; done\nnpm publish", Unchecked),
        ("while ready; do if skip; then break; fi; export NPM_CONFIG_DRY_RUN=true; done\nnpm publish", Unchecked),
        ("until ready; do case $mode in x) :;; esac; export npm_config_dry_run=true; done\nnpm publish", Unchecked),
        ("if ready; then case $mode in x) :;; esac; export NPM_CONFIG_REGISTRY=https://private.invalid; fi\nnpm publish", Unchecked),
        ("if ready; then :; elif check; then while ready; do :; done; export TWINE_REPOSITORY=private; fi\npython -m twine upload dist/*", Unchecked),
        ("case $mode in x) if ready; then :; fi; export TWINE_REPOSITORY=private;; esac\ntwine upload dist/*", Unchecked),
        ("(if ready; then case $mode in x) export NPM_CONFIG_DRY_RUN=true;; esac; fi)\nnpm publish", PublishOnLastLine),
        ("out=$(if ready; then case $mode in x) export NPM_CONFIG_DRY_RUN=true;; esac; fi)\nnpm publish", PublishOnLastLine),
        ("{ if ready; then case $mode in x) export NPM_CONFIG_DRY_RUN=true;; esac; fi; } 2>&1 | cat\nnpm publish", PublishOnLastLine),
        ("(for x in y; do case $x in y) export TWINE_REPOSITORY=private;; esac; done)\ntwine upload dist/*", PublishOnLastLine),
        ("if ready; then if check; then :; fi; export NPM_CONFIG_DRY_RUN=true; fi\nexport NPM_CONFIG_DRY_RUN=false\nnpm publish", PublishOnLastLine),
    ]);
}

#[test]
fn bash_empty_arrays_do_not_obscure_package_commands() {
    use NpmResult::*;
    assert_npm_commands(&[
        ("args=()\nnpm publish", PublishOnLastLine),
        ("files=( )\ntwine upload dist/*", PublishOnLastLine),
        ("changed=(\n)\nnpm install -g prettier", Install("npm prettier")),
        ("declare -a args=()\ncommand npm pub", PublishOnLastLine),
        ("typeset -a files=()\npython3 -m twine upload dist/*", PublishOnLastLine),
        ("declare -A flags=()\nenv CI=1 npm publish", PublishOnLastLine),
        ("args=(); args+=();\nnpx -y npm publish", PublishOnLastLine),
        ("if ready; then args=(); else files=(); fi\nnpm i demo", Install("npm demo")),
        ("{ args=(); }\nsudo -E twine upload dist/*", PublishOnLastLine),
        ("args=(); files=()\nnpm --registry=https://registry.npmjs.org/ publish", PublishOnLastLine),
        ("NPM_CONFIG_DRY_RUN=()\nnpm publish", Unchecked),
        ("export TWINE_REPOSITORY=()\npython -m twine upload dist/*", Unchecked),
        ("flags=(true)\nNPM_CONFIG_DRY_RUN=\"\x24{flags[0]}\" npm publish --no-dry-run", Unchecked),
        ("targets=(https://private.invalid)\nexport TWINE_REPOSITORY_URL=\"\x24{targets[0]}\"\ntwine upload dist/*", Unchecked),
    ]);
}
