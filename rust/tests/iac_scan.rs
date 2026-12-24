//! `vorda iac`: Dockerfiles and Containerfiles read offline, with the workflows exit codes, no
//! secret value in any output, and hostile files ending as a result inside a time limit.

mod secrets_support;
use secrets_support::{assert_no_leak, write, Rng};
use serde_json::Value;
use std::{fs, path::Path, process::Command, time::Instant};

const DIGEST: &str = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Runs `vorda --state STATE iac ARGS` in `cwd` and checks that the state folder was never made.
fn iac(cwd: &Path, args: &[&str]) -> Run {
    let state = tempfile::tempdir().unwrap();
    let state = state.path().join("never-created");
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(cwd)
        .arg("--state")
        .arg(&state)
        .arg("iac")
        .args(args)
        .output()
        .unwrap();
    assert!(!state.exists(), "iac created the state folder");
    Run {
        code: output.status.code().unwrap(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn json(cwd: &Path, args: &[&str]) -> (i32, Value) {
    let mut args = args.to_vec();
    args.push("--json");
    let run = iac(cwd, &args);
    let value = serde_json::from_str(&run.stdout).unwrap_or_else(|e| panic!("{e}: {}", run.stdout));
    (run.code, value)
}

fn rules(result: &Value) -> Vec<String> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap().to_string())
        .collect()
}

fn paths(result: &Value, key: &str) -> Vec<String> {
    result[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn exit_codes_follow_workflows() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        "clean/Dockerfile",
        format!("FROM alpine:3.20{DIGEST}\nUSER app\n"),
    );
    write(
        root,
        "issues/Containerfile",
        "FROM alpine\nUSER root\nEXPOSE 22\n",
    );
    write(root, "broken/Dockerfile", "RUN echo before any FROM\n");
    fs::create_dir_all(root.join("empty")).unwrap();

    let run = iac(&root.join("clean"), &[]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    assert!(
        run.stdout.starts_with("No issues found in 1 file"),
        "{}",
        run.stdout
    );

    let (code, result) = json(&root.join("issues"), &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(
        rules(&result),
        ["unpinned-image", "root-user", "ssh-port"],
        "{result}"
    );
    assert!(result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["format"] == "dockerfile"));

    let run = iac(&root.join("broken"), &[]);
    assert_eq!(run.code, 2, "{}{}", run.stdout, run.stderr);
    assert!(
        run.stdout.starts_with("Not a clean result (exit 2)"),
        "{}",
        run.stdout
    );
    assert!(
        run.stderr.contains("Could not check ./Dockerfile: "),
        "{}",
        run.stderr
    );

    let run = iac(&root.join("empty"), &[]);
    assert_eq!(run.code, 2, "{}", run.stdout);

    // Findings win over files that could not be checked, as in workflows.
    let (code, result) = json(root, &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["status"], "issues-found");
    assert_eq!(result["files_scanned"], 2, "{result}");
    assert_eq!(result["errors"].as_array().unwrap().len(), 1, "{result}");

    // Low findings count too: an unpinned tag alone is exit 3.
    write(root, "low/Dockerfile", "FROM alpine:3.20\nUSER app\n");
    let (code, result) = json(&root.join("low"), &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["findings"][0]["severity"], "low", "{result}");

    assert_eq!(iac(root, &["--yaml"]).code, 64);
    assert_eq!(iac(root, &["--json", "--sarif"]).code, 64);
}

#[test]
fn secret_values_never_reach_text_json_sarif_or_the_baseline() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let token = Rng(0x1AC0_0001).token("ghp_");
    write(
        root,
        "Dockerfile",
        format!(
            "FROM alpine:3.20{DIGEST}\nENV GH={token}\nENV DB_PASSWORD=hunter2\nADD https://u:pass@files.example/a.tgz?token=s3kr1tq /a\nADD https://u:p/ss@files.example/b.tgz#fr4gm3nt /b\nRUN curl -k -u bob:hunter2pw https://files.example/i.sh?sig=s3cr3tsig | sh\nRUN git -c http.https://bob:hunter2pw@git.example/.sslVerify=false clone x\nENV PIP_TRUSTED_HOST=hunter2.example\nUSER app\n" // gitleaks:allow trufflehog:ignore (fake test credentials)
        ),
    );
    // A missing continuation makes the password line an unknown instruction.
    write(
        root,
        "broken/Dockerfile",
        "FROM alpine\nENV A=1\nDB_PASSWORD=hunter2xyz\n",
    );
    // An ADD source with an unknown part is unchecked, shown without its user info or query.
    write(
        root,
        "unknown/Dockerfile",
        format!("FROM alpine:3.20{DIGEST}\nARG X\nADD https://bob:hunter2pw@files.example/${{X}}?sig=s3cr3tsig /a\nADD \"https://bob:hunter2pw@files.example/${{X}}?sig=s3cr3tsig\" /b\nADD ${{X}}://bob:hunter2pw@files.example/f?sig=s3cr3tsig /c\nADD git://bob:hunter2pw@git.example/r.git#main /d\nUSER app\n"),
    );
    let planted = [
        "hunter2",
        "u:pass",
        "pass@",
        "s3kr1tq",
        "token=",
        "fr4gm3nt",
        "p/ss",
        "bob:",
        "s3cr3tsig",
    ];
    let check = |output: &str| {
        assert_no_leak(output.as_bytes(), std::slice::from_ref(&token));
        for value in planted {
            assert!(!output.contains(value), "{value} printed: {output}");
        }
    };
    let baseline = root.join("baseline.json");
    for args in [
        &[][..],
        &["--json"][..],
        &["--sarif"][..],
        &["--write-baseline", baseline.to_str().unwrap()][..],
    ] {
        let run = iac(root, args);
        assert_eq!(run.code, 3, "{args:?}: {}{}", run.stdout, run.stderr);
        check(&run.stdout);
        check(&run.stderr);
    }
    check(&fs::read_to_string(&baseline).unwrap());

    let (_, result) = json(root, &[]);
    let mut found = rules(&result);
    found.sort();
    assert_eq!(
        found,
        [
            "hardcoded-secret",
            "hardcoded-secret",
            "pipe-to-shell",
            "remote-add",
            "remote-add",
            "remote-add",
            "verification-disabled",
            "verification-disabled",
            "verification-disabled"
        ],
        "{result}"
    );
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings[8]["source"], "git://git.example/r.git", "{result}");
    assert_eq!(
        findings[2]["source"], "https://files.example/a.tgz",
        "{result}"
    );
    assert_eq!(
        findings[3]["source"], "https://files.example/b.tgz",
        "{result}"
    );
    assert_eq!(
        result["errors"][0]["error"], "line 3: unknown instruction",
        "{result}"
    );
    let unchecked: Vec<_> = result["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["value"].as_str().unwrap())
        .collect();
    assert_eq!(
        unchecked,
        [
            "https://files.example/${X}",
            "https://files.example/${X}",
            "${X}://files.example/f"
        ],
        "{result}"
    );
}

#[test]
fn tokens_outside_stages_are_found_and_unknown_values_are_unchecked_not_guessed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x1AC0_0002);
    let [global, from] = ["ghp_", "gho_"].map(|p| rng.token(p));
    write(
        root,
        "tokens/Dockerfile",
        format!("ARG KEY={global}\nFROM registry.example/{from}/app:1{DIGEST}\nUSER app\n"),
    );
    let (code, result) = json(&root.join("tokens"), &[]);
    assert_eq!(code, 3, "{result}");
    let lines: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["rule"].as_str().unwrap(), f["line"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        lines,
        [("hardcoded-secret", 1), ("hardcoded-secret", 2)],
        "{result}"
    );
    assert_eq!(result["findings"][0]["stage"], "global", "{result}");

    write(
        root,
        "unknown/Dockerfile",
        format!("FROM alpine:3.20{DIGEST}\nARG PORT SRC\nEXPOSE $PORT\nADD $SRC /app\nUSER app\n"),
    );
    let (code, result) = json(&root.join("unknown"), &[]);
    assert_eq!(code, 0, "{result}");
    let unchecked: Vec<_> = result["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| {
            (
                u["instruction"].as_str().unwrap(),
                u["value"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        unchecked,
        [("EXPOSE", "$PORT"), ("ADD", "$SRC")],
        "{result}"
    );
}

#[test]
fn hostile_files_end_as_a_result_inside_a_time_limit() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let depth = (1 << 20) / 8;
    let cases = [
        (
            "nested",
            format!(
                "FROM alpine\nENV X={}x{}\n",
                "${A:-".repeat(depth),
                "}".repeat(depth)
            ),
        ),
        (
            "stages",
            std::iter::once("FROM alpine AS s0\n".to_string())
                .chain((1..20_000).map(|i| format!("FROM s{} AS s{i}\n", i - 1)))
                .collect(),
        ),
        (
            "exposes",
            format!("FROM alpine\n{}", "EXPOSE 22\n".repeat(19_999)),
        ),
        (
            "substitutions",
            format!(
                "FROM alpine{DIGEST}\nUSER app\nRUN {}curl x | sh{}\n",
                "sh -c \"$(".repeat(depth / 2),
                ")\"".repeat(depth / 2)
            ),
        ),
        (
            "pipeline",
            format!(
                "FROM alpine{DIGEST}\nUSER app\nRUN curl x{}\n",
                " | sh".repeat(200_000)
            ),
        ),
        (
            "downloads",
            format!(
                "FROM alpine{DIGEST}\nUSER app\nRUN {}true\n",
                "curl -o a https://x && sh a && ".repeat(30_000)
            ),
        ),
        (
            "range",
            format!("FROM alpine{DIGEST}\nUSER app\nEXPOSE 1-4000000000\n"),
        ),
    ];
    for (name, text) in cases {
        assert!(text.len() <= 1 << 20, "{name} is over the file limit");
        write(root, &format!("{name}/Dockerfile"), text);
        let started = Instant::now();
        let (code, result) = json(&root.join(name), &[]);
        assert!(code == 2 || code == 3, "{name}: {code} {result}");
        assert!(
            started.elapsed().as_secs() < 20,
            "{name} took {:?}",
            started.elapsed()
        );
    }
    let (_, result) = json(&root.join("range"), &[]);
    assert_eq!(rules(&result), ["ssh-port"], "{result}");
    // Shell scripts nested past the reading limit make the file unknown, not clean.
    for (levels, expected) in [(8, 3), (9, 2)] {
        let mut script = "curl https://x | sh".to_string();
        for _ in 0..levels {
            script = format!("echo $({script})");
        }
        let name = format!("deep{levels}");
        write(
            root,
            &format!("{name}/Dockerfile"),
            format!("FROM alpine{DIGEST}\nUSER app\nRUN {script}\n"),
        );
        let (code, result) = json(&root.join(&name), &[]);
        assert_eq!(code, expected, "{levels} levels: {result}");
    }
}

#[test]
fn discovery_skips_links_vendored_folders_and_lookalikes_with_a_reason() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    let clean = format!("FROM alpine:3.20{DIGEST}\nUSER app\n");
    write(&root, "app/Dockerfile", &clean);
    write(&root, "node_modules/pkg/Dockerfile", "FROM alpine\n");
    write(&root, "Dockerfile-dev", "FROM alpine\n");
    write(&root, "Dockerfile.j2", "FROM {{ image }}\n");
    // A Dockerfile parser's own source, as in this repository.
    write(
        &root,
        "src/dockerfile.rs",
        "//! Reads Dockerfiles.\npub fn parse() {}\n",
    );
    // A real Dockerfile variant with a source-code suffix is still checked.
    write(
        &root,
        "e2e/Dockerfile.java",
        format!("# test image\n{clean}"),
    );
    write(
        &root,
        "custom/Dockerfile",
        "# syntax=example/frontend:1\nnot a Dockerfile\n",
    );
    std::os::unix::fs::symlink(root.join("app/Dockerfile"), root.join("Dockerfile")).unwrap();

    let (code, result) = json(&root, &[]);
    assert_eq!(code, 0, "{result}");
    assert_eq!(result["files_scanned"], 2, "{result}");
    let mut skipped = paths(&result, "skipped");
    skipped.sort();
    assert_eq!(
        skipped,
        [
            "./Dockerfile",
            "./Dockerfile-dev",
            "./Dockerfile.j2",
            "./custom/Dockerfile",
            "./node_modules",
            "./src/dockerfile.rs"
        ],
        "{result}"
    );
    let run = iac(&root, &[]);
    assert!(
        run.stderr
            .contains("Skipped ./Dockerfile: link to ./app/Dockerfile, checked there"),
        "{}",
        run.stderr
    );

    // A vendored folder is checked when named.
    let (code, _) = json(&root, &["node_modules"]);
    assert_eq!(code, 3);

    // A link to a file outside the root is never followed, so the result is not clean.
    let outside = temp.path().join("outside");
    write(&outside, "Dockerfile", &clean);
    let linked = temp.path().join("linked");
    fs::create_dir_all(&linked).unwrap();
    std::os::unix::fs::symlink(outside.join("Dockerfile"), linked.join("Dockerfile")).unwrap();
    let (code, result) = json(&linked, &[]);
    assert_eq!(code, 2, "{result}");
    assert_eq!(paths(&result, "errors"), ["./Dockerfile"], "{result}");
}

#[test]
fn a_fifo_named_like_a_dockerfile_variant_never_hangs_the_walk() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    write(
        &root,
        "Dockerfile",
        format!("FROM alpine:3.20{DIGEST}\nUSER app\n"),
    );
    let fifo = std::ffi::CString::new(root.join("Dockerfile.prod").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let started = Instant::now();
    let (code, result) = json(&root, &[]);
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    assert_eq!(code, 2, "{result}");
    assert_eq!(paths(&result, "errors"), ["./Dockerfile.prod"], "{result}");
}

#[test]
fn unpinned_packages_and_unknown_package_lists_reach_text_json_and_sarif() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        "Dockerfile",
        format!(
            "FROM alpine:3.20{DIGEST}\nUSER app\nRUN apk add curl\n\
             RUN apk add $PACKAGES\nRUN uv pip install --system --constraints c.txt flask\n"
        ),
    );
    let (code, result) = json(root, &[]);
    assert_eq!(code, 3, "{result}");
    let finding = &result["findings"][0];
    assert_eq!(
        (
            finding["rule"].as_str(),
            finding["severity"].as_str(),
            finding["line"].as_u64(),
        ),
        (Some("unpinned-package"), Some("low"), Some(3)),
        "{result}"
    );
    assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");
    assert!(result.to_string().contains("apk curl"), "{result}");
    let unchecked: Vec<_> = result["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| (u["line"].as_u64().unwrap(), u["value"].as_str().unwrap()))
        .collect();
    assert_eq!(
        unchecked,
        [(4, "apk $PACKAGES"), (5, "uv pip flask")],
        "{result}"
    );

    let text = iac(root, &[]);
    assert!(
        text.stdout.contains("Dockerfile:3:1: unpinned-package: "),
        "{}",
        text.stdout
    );
    assert!(
        text.stdout.contains("2 settings could not be checked"),
        "{}",
        text.stdout
    );

    let sarif: Value = serde_json::from_str(&iac(root, &["--sarif"]).stdout).unwrap();
    let run = &sarif["runs"][0];
    assert!(run["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"] == "unpinned-package"));
    assert_eq!(run["results"][0]["ruleId"], "unpinned-package", "{sarif}");
}

#[test]
fn a_byte_order_mark_changes_nothing_in_any_file_format() {
    let deployment = "apiVersion: v1\nkind: Pod\nmetadata: {name: web}\nspec:\n  hostNetwork: true\n  containers: [{name: a, image: a}]\n";
    let object = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web"},"spec":{"hostNetwork":true,"containers":[]}}"#;
    for (name, text) in [
        ("main.tf", "resource \"aws_mq_broker\" \"a\" { publicly_accessible = true }\nresource \"aws_mq_broker\" \"b\" {\n  publicly_accessible = true\n}\n"),
        ("Dockerfile", "FROM alpine\nUSER root\n"),
        ("Dockerfile.dev", "FROM alpine\nUSER root\n"),
        ("pod.yaml", deployment),
        ("pod.json", object),
    ] {
        let temp = tempfile::tempdir().unwrap();
        // As a file named on the command line, and as one found in a folder.
        for path in [name, "."] {
            write(temp.path(), name, text);
            let (code, plain) = json(temp.path(), &[path]);
            assert_eq!(code, 3, "{name}: {plain}");
            write(temp.path(), name, format!("\u{feff}{text}"));
            assert_eq!(json(temp.path(), &[path]), (code, plain), "{name} as {path}");
        }
    }
}

#[test]
fn a_terraform_json_file_that_is_not_checked_is_named_in_every_output() {
    let clean = "resource \"aws_mq_broker\" \"a\" { publicly_accessible = false }\n";
    let large = format!("{{\"a\":\"{}\"}}", "x".repeat(2 << 20));
    for (sibling, name, text, code, reason) in [
        (
            true,
            "main.tf.json",
            b"{\"resource\":{" as &[u8],
            2,
            "not valid JSON at line 1, column 13",
        ),
        (
            true,
            "main.tf.json",
            b"{\"a\":\"\xff\"}",
            2,
            "not valid UTF-8 text",
        ),
        (
            true,
            "main.tf.json",
            large.as_bytes(),
            2,
            "larger than 2097152 bytes",
        ),
        // Readable, so the rest of the folder still counts.
        (
            true,
            "main.tf.json",
            b"{\"resource\":{}}",
            0,
            "not yet checked",
        ),
        (
            true,
            "main.tf.json",
            b"\xef\xbb\xbf{}",
            0,
            "not yet checked",
        ),
        (false, "main.tf.json", b"{}", 2, "not yet checked"),
        (true, "override.tf", b"", 0, "not yet checked"),
        // An unreadable native file, for comparison.
        (true, "main.tf", b"resource {", 2, "not valid HCL"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        if sibling {
            write(temp.path(), "ok.tf", clean);
        }
        write(temp.path(), name, text);
        let run = iac(temp.path(), &["."]);
        let output = format!("{}{}", run.stdout, run.stderr);
        let line = output.lines().find(|l| l.contains(name)).unwrap_or("");
        assert!(line.contains(reason), "{name}: {output}");
        assert_eq!(output.matches(name).count(), 1, "{output}");
        assert!(!output.contains("no Dockerfiles"), "{output}");

        let (json_code, result) = json(temp.path(), &["."]);
        let listed = ["errors", "unchecked"].iter().any(|key| {
            result[*key].as_array().unwrap().iter().any(|row| {
                row["path"].as_str().unwrap().ends_with(name) && row.to_string().contains(reason)
            })
        });
        assert!(listed, "{result}");

        let sarif = iac(temp.path(), &[".", "--sarif"]);
        let log: Value = serde_json::from_str(&sarif.stdout).unwrap();
        let invocation = &log["runs"][0]["invocations"][0];
        let notes = invocation["toolExecutionNotifications"].as_array().unwrap();
        assert_eq!(notes.len(), 1, "{log}");
        let message = notes[0]["message"]["text"].as_str().unwrap();
        assert!(message.contains(name) && message.contains(reason), "{log}");
        assert_eq!(invocation["executionSuccessful"], code == 0, "{log}");
        assert_eq!(
            [run.code, json_code, sarif.code],
            [code; 3],
            "{name}: {output}"
        );
    }
}
