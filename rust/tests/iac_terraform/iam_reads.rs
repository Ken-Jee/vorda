use super::{scan, write};
use serde_json::{json, Value};

const RULE: &str = "tf-aws-iam-sensitive-read-any-resource";

fn inspect(kind: &str, target: &str, statements: Value) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let policy = json!({"Version":"2012-10-17", "Statement":statements});
    let source = format!("resource {kind} read {{\n{target}\npolicy = <<DOC\n{policy}\nDOC\n}}");
    write(dir.path(), "grant.tf", &source);
    let (code, result) = scan(dir.path(), &["grant.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{result}");
    assert_eq!(
        code,
        if result["findings"] == json!([]) {
            0
        } else {
            3
        }
    );
    result
}

fn grant(action: impl Into<Value>) -> Value {
    json!({"Effect":"Allow","Action":action.into(),"Resource":"*"})
}

fn read(result: &Value) -> &Value {
    assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");
    let row = &result["findings"][0];
    assert_eq!(row["rule"], RULE, "{result}");
    assert_eq!(row["line"], 3);
    row
}

#[test]
fn reports_the_specific_unrestricted_read_grants_in_the_policy() {
    for action in [
        "s3:GetObject",
        "s3:GetObjectVersion",
        "S3:g?tObj*",
        "s3:*",
        "ssm:GetParameter",
        "ssm:GetParameters",
        "ssm:GetParametersByPath",
        "ssm:GetParameterHistory",
        "SSM:GetParamet?rs*",
        "secretsmanager:GetSecretValue",
        "secretsmanager:*",
    ] {
        let policy = grant(action);
        let result = inspect("aws_iam_policy", "name = \"app\"", policy);
        read(&result);
        assert_eq!(result["unchecked"], json!([]));
    }
    let mut statement = grant(json!(["s3:ListBucket", "ssm:GetParameter"]));
    statement["Resource"] = json!(["arn:aws:ssm:us-east-1:111122223333:parameter/app", "*"]);
    for (kind, target) in [
        ("aws_iam_group_policy", "group = \"app\""),
        ("aws_iam_role_policy", "role = \"app\""),
        ("aws_iam_user_policy", "user = \"app\""),
    ] {
        read(&inspect(kind, target, json!([statement, statement])));
    }
}

#[test]
fn unresolved_recipient_keeps_the_policy_warning_and_cannot_be_baselined() {
    let action = grant("ssm:GetParameters");
    for (kind, target, field) in [
        (
            "aws_iam_group_policy",
            "group = aws_iam_group.missing.name",
            "group",
        ),
        ("aws_iam_user_policy", "user = var.name", "user"),
        (
            "aws_iam_role_policy",
            "role = aws_iam_role.service.id",
            "role",
        ),
        ("aws_iam_policy", "name = \"app-${var.stage}\"", "name"),
    ] {
        let result = inspect(kind, target, action.clone());
        let row = read(&result);
        assert_eq!(row["baseline_eligible"], false);
        assert!(
            !row["message"]
                .as_str()
                .unwrap()
                .contains("recipient could not be resolved"),
            "{result}"
        );
        assert_eq!(result["unchecked"][0]["value"], field, "{result}");
    }
}

#[test]
fn changed_read_access_or_recipient_invalidates_prior_approval() {
    let fingerprint = |name: &str, actions: Value| {
        let result = inspect(
            "aws_iam_role_policy",
            &format!("role = \"{name}\""),
            grant(actions),
        );
        read(&result)["fingerprint"].as_str().unwrap().to_owned()
    };
    let original = fingerprint("app", json!(["s3:GetObject", "ssm:GetParameter"]));
    assert_eq!(
        original,
        fingerprint(
            "app",
            json!(["SSM:GetParameter", "s3:GetObject", "s3:GetObject"])
        )
    );
    assert_ne!(original, fingerprint("app", json!("ssm:GetParameter")));
    assert_ne!(
        original,
        fingerprint("ops", json!(["s3:GetObject", "ssm:GetParameter"]))
    );
}

#[test]
fn constrained_or_unproven_access_is_not_an_unrestricted_read() {
    for action in [
        "s3:GetObjectTagging",
        "s3:ListBucket",
        "ssm:DescribeParameters",
        "ssm:GetParam",
        "secretsmanager:DescribeSecret",
        "other:GetSecretValue",
        "s3:GetObject?",
    ] {
        let result = inspect("aws_iam_policy", "name = \"app\"", grant(action));
        assert_eq!(result["findings"], json!([]), "{action} {result}");
    }
    let allow = grant("s3:GetObject");
    let mut deny = allow.clone();
    deny["Effect"] = json!("Deny");
    let mut limited = allow.clone();
    limited["Resource"] = json!("arn:aws:s3:::one/*");
    let mut condition = allow.clone();
    condition["Condition"] = json!({"StringEquals":{"aws:SourceVpc":"vpc-12345678"}});
    for (statements, gap) in [
        (limited, false),
        (deny.clone(), false),
        (json!([allow, deny]), true),
        (condition, true),
    ] {
        let result = inspect("aws_iam_policy", "name = \"app\"", statements);
        assert_eq!(result["findings"], json!([]), "{result}");
        assert_eq!(result["unchecked"] != json!([]), gap, "{result}");
    }
    let broad = inspect(
        "aws_iam_policy",
        "name = \"app\"",
        json!([allow, grant("*")]),
    );
    assert_eq!(broad["findings"].as_array().unwrap().len(), 1);
    assert_eq!(broad["findings"][0]["rule"], "tf-aws-iam-admin-policy");
}

#[test]
fn only_reports_a_policy_document_where_the_role_uses_it() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "document.tf",
        r#"
data "aws_iam_policy_document" "files" {
  statement {
    actions = ["s3:GetObject"]
    resources = ["*"]
  }
}
"#,
    );
    write(
        dir.path(),
        "role.tf",
        r#"resource "aws_iam_role" "reader" {
  name = "reader"
  inline_policy {
    name = "files"
    policy = data.aws_iam_policy_document.files.json
  }
}"#,
    );
    let (code, result) = scan(dir.path(), &["document.tf", "role.tf"], "--json");
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    assert_eq!(result["findings"][0]["rule"], RULE);
    assert_eq!(result["findings"][0]["line"], 5);
    assert_eq!(
        result["findings"][0]["object"],
        "aws_iam_role.reader.inline_policy"
    );
}

const BOUNDARY_POLICY: &str = r#"resource "aws_iam_policy" "read" {
  name = "ShirleyBoundary"
  policy = <<DOC
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","cloudwatch:*","ec2:*"],"Resource":"*"}]}
DOC
}"#;

#[test]
fn permissions_boundaries_limit_access_without_granting_it() {
    let dir = tempfile::tempdir().unwrap();
    let policy = BOUNDARY_POLICY;
    for boundary in [
        r#"resource "aws_iam_user" "shirley" { permissions_boundary = aws_iam_policy.read.arn }"#,
        r#"resource "aws_iam_role" "app" { permissions_boundary = aws_iam_policy.read.id }"#,
        r#"resource "aws_ssoadmin_permissions_boundary_attachment" "limit" {
  instance_arn = "arn:aws:sso:::instance/ssoins-1234567890abcdef"
  permission_set_arn = "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-1234567890abcdef"
  permissions_boundary {
    customer_managed_policy_reference { name = "ShirleyBoundary" }
  }
}"#,
    ] {
        write(dir.path(), "grant.tf", format!("{policy}\n{boundary}\n"));
        let (exit, result) = scan(dir.path(), &["grant.tf"], "--json");
        assert_eq!(exit, 0, "{result}");
        assert_eq!(result["findings"], json!([]));
        assert!(
            result["unchecked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["object"] == "aws_iam_policy.read" && row["value"] == "policy"),
            "{result}"
        );
        for role in ["\"app\"", "var.role"] {
            let attachment = format!(
                r#"resource "aws_iam_role_policy_attachment" "grant" {{
  role = {role}
  policy_arn = aws_iam_policy.read.arn
}}"#
            );
            write(
                dir.path(),
                "grant.tf",
                format!("{policy}\n{boundary}\n{attachment}\n"),
            );
            let (exit, result) = scan(dir.path(), &["grant.tf"], "--json");
            assert_eq!(exit, 3, "{result}");
            assert_eq!(
                read(&result)["baseline_eligible"] == false,
                role == "var.role"
            );
        }
    }
}

#[test]
fn separate_unresolved_allow_keeps_the_read_and_the_coverage_gap() {
    let allow = grant("s3:GetObject");
    let mut other = grant("s3:ListBucket");
    other["Condition"] = json!({"StringEquals":{"aws:SourceVpc":"vpc-12345678"}});
    let clean = inspect("aws_iam_policy", "name = \"app\"", allow.clone());
    let gap = inspect("aws_iam_policy", "name = \"app\"", other.clone());
    let admin = json!([grant("*"), other, allow]);
    let known = inspect("aws_iam_user_policy", "user = \"app\"", admin.clone());
    assert_eq!(known["findings"].as_array().unwrap().len(), 1);
    assert_eq!(known["findings"][0]["rule"], "tf-aws-iam-admin-policy");
    let unknown = inspect("aws_iam_user_policy", "user = var.target", admin);
    assert_eq!(read(&unknown)["baseline_eligible"], false);
    for statements in [
        json!([allow, other]),
        json!([other, allow]),
        json!([allow, other, allow]),
    ] {
        let result = inspect("aws_iam_policy", "name = \"app\"", statements.clone());
        assert_eq!(read(&result), read(&clean));
        assert_eq!(result["unchecked"], gap["unchecked"]);
        let unknown = inspect("aws_iam_user_policy", "user = var.target", statements);
        assert_eq!(read(&unknown)["baseline_eligible"], false);
        let gaps = unknown["unchecked"].as_array().unwrap();
        assert_eq!(gaps.len(), 2, "{unknown}");
        assert_eq!(gaps[0]["value"], "user");
        assert_eq!(gaps[1]["value"], "policy");
        assert!(gaps
            .iter()
            .any(|r| r["reason"] == gap["unchecked"][0]["reason"]));
    }
}

#[test]
fn only_complete_unconditional_statements_contribute_to_the_read_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let scan_policy = |statements: &str| {
        write(
            root,
            "grant.tf",
            format!(
                r#"resource aws_iam_role_policy read {{
role = "app"
policy = jsonencode({{ Statement = [{statements}] }})
}}"#
            ),
        );
        let (_, result) = scan(root, &["grant.tf"], "--json");
        assert_eq!(result["errors"], json!([]), "{result}");
        result
    };
    let clear = r#"{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }"#;
    let clean = scan_policy(clear);
    for fields in [
        r#"Action = ["ssm:GetParameter", var.action], Resource = "*""#,
        r#"Action = "ssm:GetParameter", Resource = ["*", var.arn]"#,
        r#"Action = "ssm:GetParameter", Resource = "*", Condition = var.condition"#,
        r#"Action = var.actions, Resource = "*""#,
        r#"Action = "ssm:GetParameter", Resource = var.resources"#,
        r#"NotAction = "s3:GetObject", Resource = "*""#,
        r#"Action = "ssm:GetParameter", NotResource = "*""#,
    ] {
        let other = format!(r#"{{ Effect = "Allow", {fields} }}"#);
        let alone = scan_policy(&other);
        assert_eq!(alone["findings"], json!([]), "{alone}");
        assert!(!alone["unchecked"].as_array().unwrap().is_empty());
        for mixed in [format!("{clear}, {other}"), format!("{other}, {clear}")] {
            let result = scan_policy(&mixed);
            assert_eq!(read(&result)["fingerprint"], read(&clean)["fingerprint"]);
            assert_eq!(result["unchecked"], alone["unchecked"]);
        }
    }
    let partial = r#"{ Effect = "Allow", Action = ["s3:GetObject", var.action], Resource = "*" }"#;
    let denied = scan_policy(&format!("{partial}, {}", clear.replace("Allow", "Deny")));
    assert_eq!(denied["findings"], json!([]));
    assert_eq!(
        denied["unchecked"][0]["reason"],
        "IAM Deny statements may constrain this grant"
    );
    for effect in [r#""Deny""#, "var.effect"] {
        let other = format!(r#"{{ Effect = {effect}, Action = var.actions, Resource = "*" }}"#);
        for mixed in [format!("{clear}, {other}"), format!("{other}, {clear}")] {
            let result = scan_policy(&mixed);
            assert_eq!(result["findings"], json!([]), "{result}");
            assert_eq!(result["unchecked"][0]["value"], "policy");
        }
    }
}

#[test]
fn unresolved_allow_does_not_resurrect_overridden_or_boundary_only_reads() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (overrides, usage, count) in [
        ("[]", "", 1),
        (
            "[]",
            "resource aws_iam_user app { permissions_boundary = aws_iam_policy.read.arn }",
            0,
        ),
        ("var.overrides", "", 0),
        (
            r#"[jsonencode({ Statement = [{ Sid = "Files", Effect = "Allow", Action = "s3:ListBucket", Resource = "*" }] })]"#,
            "",
            0,
        ),
    ] {
        write(
            root,
            "grant.tf",
            format!(
                r#"data aws_iam_policy_document doc {{
  statement {{
    sid = "Files"
    actions = ["s3:GetObject"]
    resources = ["*"]
  }}
  statement {{
    actions = var.actions
    resources = ["*"]
  }}
  override_policy_documents = {overrides}
}}
resource aws_iam_policy read {{
  name = "app"
  policy = data.aws_iam_policy_document.doc.json
}}
{usage}"#
            ),
        );
        let (_, result) = scan(root, &["grant.tf"], "--json");
        assert_eq!(result["errors"], json!([]), "{result}");
        assert_eq!(
            result["findings"].as_array().unwrap().len(),
            count,
            "{result}"
        );
        let reason = &result["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["object"] == "aws_iam_policy.read" && row["value"] == "policy")
            .expect("the unresolved statement stays unchecked")["reason"];
        if !usage.is_empty() {
            assert_eq!(reason, "computed IAM Action or Resource operand");
        }
    }
}

#[test]
fn baseline_explains_why_a_read_with_an_unknown_recipient_is_excluded() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "grant.tf",
        r#"resource "aws_iam_user_policy" "read" {
  user = var.name
  policy = <<DOC
{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}
DOC
}"#,
    );
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir.path())
        .args(["iac", "grant.tf", "--write-baseline", "baseline.json"])
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains("1 finding was not written: the IAM policy recipient is unknown"),
        "{stderr}"
    );
    assert!(!stderr.contains("public resource policies"), "{stderr}");
}

#[test]
fn boundary_does_not_hide_other_policies_or_attached_grants() {
    let dir = tempfile::tempdir().unwrap();
    let boundary =
        r#"resource "aws_iam_user" "shirley" { permissions_boundary = aws_iam_policy.read.arn }"#;
    for usage in [
        boundary.replace("read.arn", "other.arn"),
        format!(
            r#"{boundary}
resource "aws_ssoadmin_customer_managed_policy_attachment" "grant" {{
  instance_arn = "arn:aws:sso:::instance/ssoins-1234567890abcdef"
  permission_set_arn = "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-1234567890abcdef"
  customer_managed_policy_reference {{ name = aws_iam_policy.read.name }}
}}"#
        ),
        format!(
            r#"{boundary}
resource "aws_iam_user_policy_attachment" "grant" {{
  user = "app"
  policy_arn = "arn:aws:iam::123456789012:policy/ShirleyBoundary"
}}"#
        ),
        format!(
            r#"{boundary}
resource "aws_iam_role" "app" {{
  name = "app"
  managed_policy_arns = [aws_iam_policy.read.id]
}}"#
        ),
    ] {
        write(
            dir.path(),
            "grant.tf",
            format!("{BOUNDARY_POLICY}\n{usage}\n"),
        );
        let (exit, result) = scan(dir.path(), &["grant.tf"], "--json");
        assert_eq!(exit, 3, "{usage}\n{result}");
        read(&result);
    }

    let indirect = r#"resource "aws_iam_user_policy_attachment" "grant" {
  user = "app"
  policy_arn = var.policy
}"#;
    write(
        dir.path(),
        "grant.tf",
        format!("{BOUNDARY_POLICY}\n{boundary}\n{indirect}\n"),
    );
    let (exit, result) = scan(dir.path(), &["grant.tf"], "--json");
    assert_eq!(exit, 0, "{result}");
    assert!(
        result["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["object"] == "aws_iam_policy.read"
                && row["reason"]
                    == "used as a permissions boundary with no direct attachment found"),
        "{result}"
    );
}

#[test]
fn approved_iam_grant_does_not_approve_new_sensitive_reads() {
    for action in ["iam:PassRole", "iam:*"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let source = |statements: Value| {
            format!(
                r#"resource "aws_iam_role_policy" "grant" {{
  role = "app"
  policy = <<DOC
{{"Version":"2012-10-17","Statement":{statements}}}
DOC
}}"#
            )
        };
        write(root, "grant.tf", source(json!([grant(action)])));
        let (code, seed) = scan(
            root,
            &["grant.tf", "--write-baseline", "baseline.json"],
            "--json",
        );
        assert_eq!(code, 3, "{seed}");
        let mut baseline: Value =
            serde_json::from_slice(&std::fs::read(root.join("baseline.json")).unwrap()).unwrap();
        baseline["accepted"][0]["reason"] = "Approved IAM action only".into();
        write(root, "baseline.json", baseline.to_string());
        let args = ["grant.tf", "--baseline", "baseline.json"];
        assert_eq!(scan(root, &args, "--json").0, 0);

        let mut conditional = grant("s3:ListBucket");
        conditional["Condition"] = json!({"StringEquals":{"aws:SourceVpc":"vpc-12345678"}});
        write(
            root,
            "grant.tf",
            source(json!([grant(action), conditional])),
        );
        let (code, before) = scan(root, &args, "--json");
        assert_eq!(code, 0, "{before}");
        assert_eq!(before["unchecked"][0]["value"], "policy");
        write(
            root,
            "grant.tf",
            source(json!([grant(action), conditional, grant("s3:GetObject")])),
        );
        let (code, after) = scan(root, &args, "--json");
        assert_eq!(code, 3, "{after}");
        assert_eq!(after["unchecked"], before["unchecked"]);
        assert_eq!(after["findings"][0], before["findings"][0]);
        assert_eq!(after["findings"][1]["rule"], RULE);
        assert_eq!(after["findings"][1]["accepted"], false);

        let read_action = "secretsmanager:GetSecretValue";
        for statements in [
            json!([grant(action), grant(read_action)]),
            json!([grant(json!([read_action, action]))]),
        ] {
            write(root, "grant.tf", source(statements));
            let (code, result) = scan(root, &args, "--json");
            assert_eq!(code, 3, "{result}");
            let rows = result["findings"].as_array().unwrap();
            assert_eq!(rows.len(), 2, "{result}");
            assert_eq!(rows[0]["fingerprint"], seed["findings"][0]["fingerprint"]);
            assert_eq!(rows[0]["accepted"], true);
            assert_eq!(rows[1]["rule"], RULE);
            assert_ne!(rows[1]["accepted"], true);
            assert_eq!(result["unchecked"], json!([]));
        }
    }
}

#[test]
fn mixed_grants_keep_recipient_and_boundary_uncertainty_visible() {
    let mixed = grant(json!(["iam:PassRole", "s3:GetObject"]));
    let result = inspect("aws_iam_user_policy", "user = var.user", mixed.clone());
    assert_eq!(read(&result)["baseline_eligible"], false);
    assert_eq!(result["unchecked"][0]["value"], "user");

    let dir = tempfile::tempdir().unwrap();
    let source = BOUNDARY_POLICY.replace(
        r#"["s3:*","cloudwatch:*","ec2:*"]"#,
        &mixed["Action"].to_string(),
    );
    write(dir.path(),"grant.tf",format!("{source}\nresource aws_iam_user app {{ permissions_boundary = aws_iam_policy.read.arn }}"));
    let (code, result) = scan(dir.path(), &["grant.tf"], "--json");
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    assert_eq!(
        result["findings"][0]["rule"],
        "tf-aws-iam-passrole-any-resource"
    );
    assert_eq!(result["unchecked"][0]["value"], "policy");
}
