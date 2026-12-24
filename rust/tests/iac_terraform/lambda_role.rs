use super::{scan, write};
use serde_json::{json, Value};

const RULE: &str = "tf-aws-lambda-administrative-role";
const FUNCTION: &str = r#"resource "aws_lambda_function" "worker" {
  function_name = "process-orders"
  role = aws_iam_role.runtime.arn
}
"#;
const ROLE: &str = r#"resource "aws_iam_role" "runtime" {
  name = "worker"
}
"#;
const POLICY: &str = r#"resource "aws_iam_role_policy" "write" {
  role = aws_iam_role.runtime.id
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = ["ec2:Describe*", "iam:*"], Resource = "*" }]
  })
}
"#;

fn inspect(function: &str, policies: &str) -> Value {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "function.tf", function);
    write(dir.path(), "policies.tf", policies);
    let (_, report) = scan(dir.path(), &["function.tf"], "--json");
    assert_eq!(report["errors"], json!([]), "{report}");
    report
}

fn hit(function: &str, policies: &str) -> Value {
    let report = inspect(function, policies);
    let hits = report["findings"].as_array().unwrap();
    assert_eq!(hits.len(), 1, "{report}");
    let finding = &hits[0];
    assert_eq!(finding["rule"], RULE);
    assert_eq!(finding["attribute"], "role");
    assert_eq!(finding["path"], "function.tf");
    assert_eq!(finding["line"], 3);
    assert_eq!(finding["end_line"], 3);
    assert_eq!(finding["severity"], "high");
    assert!(finding["fingerprint"].is_string());
    finding["fingerprint"].clone()
}

#[test]
fn execution_role_is_reported_at_the_function_once_across_sibling_files() {
    let policies = format!("{ROLE}{POLICY}");
    let id = hit(FUNCTION, &policies);
    assert_eq!(
        id,
        hit(
            FUNCTION,
            &policies.replace("aws_iam_role.runtime.id", "(aws_iam_role.runtime.name)")
        )
    );
    assert_ne!(id, hit(FUNCTION, &policies.replace("worker", "different")));
    assert_ne!(
        id,
        hit(&FUNCTION.replace("process-orders", "archive"), &policies)
    );
    assert_ne!(id, hit(FUNCTION, &policies.replace("iam:*", "*")));
    let second = POLICY.replace("write", "other");
    let multiple = hit(FUNCTION, &format!("{policies}{second}"));
    assert_ne!(multiple, id);
    assert_eq!(multiple, hit(FUNCTION, &format!("{second}{POLICY}{ROLE}")));
}

#[test]
fn no_role_finding_without_a_concrete_unrestricted_grant_to_that_role() {
    let input = format!("{ROLE}{POLICY}");
    for policies in [
        POLICY.into(),
        ROLE.into(),
        format!("{input}{ROLE}"),
        format!("{input}{POLICY}"),
        input.replace("iam:*", "iam:Get*"),
        input.replace("iam:*", "iam:PassRole"),
        input.replace("iam:*", "s3:*"),
        input.replace("Allow", "Deny"),
        input.replace("Resource =", "Condition = var.condition, Resource ="),
        input.replace("Resource =", "NotResource ="),
        input.replace("Resource = \"*\"", "Resource = var.scope"),
        input.replace(
            "Resource = \"*\"",
            "Resource = \"arn:aws:iam::111122223333:role/dev\"",
        ),
        input.replace("ec2:Describe*\"", "ec2:Describe*\", var.extra"),
        input.replace("runtime.id", "runtime.unique_id"),
        input.replace("role = aws_iam_role.runtime.id", "role = \"worker\""),
        input.replace("runtime.id", "runtime[0].name"),
        input.replace("name =", "provider = aws.remote\n  name ="),
        input.replace("role =", "provider = aws.remote\n  role ="),
        input.replace("name =", "count = 0\n  name ="),
        input.replace("role =", "for_each = {}\n  role ="),
        input.replace("name = \"worker\"", "name = var.worker"),
        format!(
            "{}{}",
            input.replace("runtime.id", "other.id"),
            ROLE.replace("runtime", "other").replace("worker", "other")
        ),
    ] {
        let report = inspect(FUNCTION, &policies);
        assert_eq!(report["findings"], json!([]), "{policies}\n{report}");
        assert!(!report["unchecked"].as_array().unwrap().is_empty());
    }
    for function in [
        FUNCTION.replace("runtime.arn", "runtime.id"),
        FUNCTION.replace("runtime.arn", "missing.arn"),
        FUNCTION.replace("runtime.arn", "runtime[0].arn"),
        FUNCTION.replace("aws_iam_role.runtime.arn", "var.role"),
        FUNCTION.replace("role =", "provider = aws.remote\n  role ="),
        FUNCTION.replace("role =", "count = 0\n  role ="),
        format!("{FUNCTION}{FUNCTION}"),
    ] {
        let report = inspect(&function, &input);
        assert_eq!(report["findings"], json!([]), "{function}\n{report}");
        assert!(!report["unchecked"].as_array().unwrap().is_empty());
    }
}

const ATTACH: &str = r#"resource "aws_iam_role_policy_attachment" "attach" {
  role = aws_iam_role.runtime.name
  policy_arn = aws_iam_policy.all.arn
}
"#;

fn managed() -> String {
    POLICY
        .replace("aws_iam_role_policy", "aws_iam_policy")
        .replace("\"write\"", "\"all\"")
        .replace(
            "role = aws_iam_role.runtime.id",
            "name = \"manage-identity\"",
        )
}

#[test]
fn attached_policies_must_resolve_to_the_same_account_and_role() {
    let document = managed();
    let attached = format!("{ROLE}{document}{ATTACH}");
    let id = hit(FUNCTION, &attached);
    assert_eq!(id, hit(FUNCTION, &attached.replace("all.arn", "all.id")));
    let aggregate = ATTACH
        .replace("role_policy_attachment", "policy_attachment")
        .replace(
            "role = aws_iam_role.runtime.name",
            "name = \"team\"\n  roles = [aws_iam_role.runtime.name]",
        );
    let group = format!("{ROLE}{document}{aggregate}");
    hit(FUNCTION, &group);
    for config in [
        format!("{ROLE}{document}"),
        format!("{ROLE}{ATTACH}"),
        format!("{attached}{document}"),
        format!("{attached}{ATTACH}"),
        attached.replace("all.arn", "unknown.arn"),
        attached.replace("role = ", "provider = aws.other\n  role = "),
        attached.replace(
            "policy = jsonencode",
            "provider = aws.other\n  policy = jsonencode",
        ),
        attached.replace("role = ", "count = 0\n  role = "),
        attached.replace("policy = jsonencode", "count = 0\n  policy = jsonencode"),
        attached.replace("iam:*", "iam:PassRole"),
        attached.replace("runtime.name", "worker.name"),
        attached.replace("aws_iam_policy.all.arn", "var.policy"),
        group.replace("roles =", "users ="),
        group.replace("runtime.name]", "runtime.name, var.unresolved]"),
        group.replace("roles = [aws_iam_role.runtime.name]", "roles = var.roles"),
    ] {
        let report = inspect(FUNCTION, &config);
        assert_eq!(report["findings"], json!([]), "{config}\n{report}");
        assert!(!report["unchecked"].as_array().unwrap().is_empty());
    }
}

#[test]
fn role_embedded_and_aws_managed_admin_policies_are_distinguished_from_lookalikes() {
    let embedded = format!("resource \"aws_iam_role\" \"runtime\" {{\n name = \"worker\"\n inline_policy {{\n name = \"access\"\n {} }}\n",
        &POLICY[POLICY.find("policy = ").unwrap()..]);
    hit(FUNCTION, &embedded);
    let managed = |arn: &str| {
        format!(
            "{ROLE}{}",
            ATTACH.replace("aws_iam_policy.all.arn", &format!("\"{arn}\""))
        )
    };
    let iam = hit(FUNCTION, &managed("arn:aws:iam::aws:policy/IAMFullAccess"));
    let admin = hit(
        FUNCTION,
        &managed("arn:aws:iam::aws:policy/AdministratorAccess"),
    );
    assert_ne!(iam, admin);
    for config in [
        managed("arn:aws:iam::111122223333:policy/AdministratorAccess"),
        managed("arn:aws:iam::aws:policy/ReadOnlyAccess"),
        managed("arn:aws:iam::aws:policy/AdministratorAccess-Extra"),
        embedded.replace(r#""ec2:Describe*""#, "var.action"),
        embedded.replace("iam:*", "iam:List*"),
        embedded.replace("iam:*", "iam:PassRole"),
        embedded.replace("iam:*", "s3:GetObject"),
        embedded.replace("name = \"access\"", "name = var.unknown"),
    ] {
        let report = inspect(FUNCTION, &config);
        assert_eq!(report["findings"], json!([]), "{config}\n{report}");
        assert_eq!(report["unchecked"][0]["value"], "role");
    }
}

#[test]
fn uncertain_calls_do_not_prove_a_lambda_role_grant() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "child/main.tf", format!("{FUNCTION}{ROLE}{POLICY}"));
    let known = "module known { source = \"./child\" }\n";
    let uncertain = "module maybe {\n source = \"./child\"\n count = var.instances\n}";
    for (calls, expected) in [
        (known.to_owned(), 1),
        (uncertain.to_owned(), 0),
        (format!("{known}{uncertain}"), 0),
    ] {
        write(root, "main.tf", calls);
        let (_, out) = scan(root, &["."], "--json");
        assert_eq!(out["errors"], json!([]), "{out}");
        assert_eq!(
            out["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| f["rule"] == RULE)
                .count(),
            expected,
            "{out}"
        );
        if expected == 0 {
            assert!(
                out["unchecked"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|u| u["object"] == "aws_lambda_function.worker" && u["value"] == "role"),
                "{out}"
            );
        }
    }
}

#[test]
fn unreadable_siblings_leave_lambda_grants_unchecked() {
    for (name, contents, errors) in [
        ("override.tf", "", 0),
        ("extra.tf.json", "{}", 0),
        ("broken.tf", "resource {", 1),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "function.tf", FUNCTION);
        write(dir.path(), "policies.tf", format!("{ROLE}{POLICY}"));
        write(dir.path(), name, contents);
        let (_, out) = scan(dir.path(), &["function.tf"], "--json");
        assert_eq!(
            out["errors"].as_array().unwrap().len(),
            errors,
            "{name}: {out}"
        );
        assert_eq!(out["findings"], json!([]), "{name}: {out}");
        assert!(
            out["unchecked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|u| u["object"] == "aws_lambda_function.worker"
                    && u["reason"].as_str().unwrap().contains("folder context")),
            "{name}: {out}"
        );
    }
}
