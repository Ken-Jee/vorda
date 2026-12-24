use super::{scan, write};
use serde_json::{json, Value};

fn policies(kind: &str, actions: &[&str]) -> (String, String) {
    let managed = format!(
        r#"resource "aws_iam_{kind}" "app" {{
  name = "app"
}}
resource "aws_iam_{kind}" "other" {{
  name = "other"
}}
resource "aws_iam_policy" "pass" {{
  name = "pass"
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{ Effect = "Allow", Action = "iam:PassRole", Resource = "*" }}]
  }})
}}
resource "aws_iam_policy_attachment" "bind" {{
  name = "bind"
  {kind}s = [aws_iam_{kind}.app.name]
  policy_arn = aws_iam_policy.pass.arn
}}
"#
    );
    let inline = format!(
        r#"resource "aws_iam_{kind}_policy" "service" {{
  name = "service"
  {kind} = aws_iam_{kind}.app.name
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{ Effect = "Allow", Action = {}, Resource = "*" }}]
  }})
}}
"#,
        json!(actions)
    );
    (managed, inline)
}

fn combinations(managed: &str, inline: &str) -> Vec<Value> {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "owner.tf", managed);
    write(dir.path(), "service.tf", inline);
    let (_, result) = scan(dir.path(), &["."], "--json");
    assert_eq!(result["errors"], json!([]), "{result}");
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| {
            row["object"] == "aws_iam_group.app"
                || row["object"] == "aws_iam_role.app"
                || row["object"] == "aws_iam_user.app"
                || row["object"].as_str().unwrap().ends_with(".other")
        })
        .cloned()
        .collect()
}

#[test]
fn both_grants_must_reach_the_same_group_or_role() {
    for kind in ["group", "role"] {
        for (service, actions) in [
            ("cloudformation", &["cloudformation:CreateStack"][..]),
            ("ec2", &["ec2:RunInstances"][..]),
            ("glue", &["glue:CreateDevEndpoint"][..]),
            (
                "lambda",
                &["lambda:CreateFunction", "lambda:InvokeFunction"][..],
            ),
        ] {
            let (managed, inline) = policies(kind, actions);
            let rows = combinations(&managed, &inline);
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0]["rule"], format!("tf-aws-iam-passrole-{service}"));
            assert_eq!(rows[0]["object"], format!("aws_iam_{kind}.app"));
            assert_eq!(rows[0]["line"], 2);
            assert!(combinations(&managed, "").is_empty());
            assert!(
                combinations(&managed.replace("iam:PassRole", "iam:GetRole"), &inline).is_empty()
            );
            assert!(combinations(&managed.replace(".app.", ".other."), &inline).is_empty());
            assert!(combinations(&managed, &inline.replace(".app.", ".other.")).is_empty());
        }
    }
    for action in ["lambda:CreateFunction", "lambda:InvokeFunction"] {
        let (managed, inline) = policies("group", &[action]);
        assert!(combinations(&managed, &inline).is_empty());
    }
}

#[test]
fn approving_a_policy_does_not_approve_the_combination() {
    let (managed, inline) = policies("group", &["ec2:RunInstances", "s3:GetObject"]);
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "owner.tf", managed);
    write(
        root,
        "service.tf",
        inline.replace("ec2:RunInstances", "ec2:DescribeInstances"),
    );
    let (code, seed) = scan(root, &[".", "--write-baseline", "baseline.json"], "--json");
    assert_eq!(code, 3, "{seed}");
    let mut baseline: Value =
        serde_json::from_slice(&std::fs::read(root.join("baseline.json")).unwrap()).unwrap();
    assert_eq!(seed["findings"].as_array().unwrap().len(), 2);
    for entry in baseline["accepted"].as_array_mut().unwrap() {
        entry["reason"] = "Reviewed policy".into();
    }
    write(root, "baseline.json", baseline.to_string());
    let args = [".", "--baseline", "baseline.json"];
    let (code, before) = scan(root, &args, "--json");
    assert_eq!(code, 0, "{before}");
    write(root, "service.tf", inline);
    let (code, after) = scan(root, &args, "--json");
    assert_eq!(code, 3, "{after}");
    let rows = after["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for original in before["findings"].as_array().unwrap() {
        assert_eq!(original["accepted"], true);
        assert!(rows.contains(original));
    }
    assert!(rows
        .iter()
        .any(|r| r["rule"] == "tf-aws-iam-passrole-ec2" && r["accepted"] == false));
}

#[test]
fn uncertain_or_restricted_evidence_cannot_establish_a_pair() {
    let (managed, inline) = policies("role", &["ec2:RunInstances"]);
    for policy in [&managed, &inline] {
        for invalid in [
            policy.replace("Allow", "Deny"),
            policy.replace("Resource = \"*\"", "Resource = var.scope"),
            policy.replace(
                "Resource = \"*\"",
                "Resource = \"arn:aws:iam::123456789012:role/app\"",
            ),
            policy.replace("Effect =", "Condition = {}, Effect ="),
            policy.replace(
                " }]",
                " }, { Effect = \"Allow\", Action = var.actions, Resource = \"*\" }]",
            ),
            policy.replace(
                " }]",
                " }, { Effect = \"Deny\", Action = \"*\", Resource = \"*\" }]",
            ),
            policy.replace(
                " }]",
                " }, { Effect = \"Allow\", Action = \"s3:GetObject\", Resource = \"*\", Condition = {} }]",
            ),
            policy.replace(".app.name", ".app.id"),
            policy.replace("aws_iam_role.app.name", "\"app\""),
        ] {
            let rows = if policy == &managed {
                combinations(&invalid, &inline)
            } else {
                combinations(&managed, &invalid)
            };
            assert!(rows.is_empty(), "{invalid}: {rows:?}");
        }
    }
    for invalid in [
        format!(
            r#"{managed}
resource "aws_iam_role_policy_attachment" "also" {{
  role = aws_iam_role.other.name
  policy_arn = aws_iam_policy.pass.arn
}}"#
        ),
        managed.replace("roles =", "users = [var.unknown]\n  roles ="),
        managed.replace(".app.name]", ".app.name, aws_iam_role.other.name]"),
        managed.replace("[aws_iam_role", "[aws_iam_role.other.name, aws_iam_role"),
        managed.replace("pass.arn", "pass.id"),
        managed.replace("name = \"bind\"", "name = \"bind\"\n  lifecycle {}"),
        managed.replace("name = \"pass\"", "name = \"pass\"\n  lifecycle {}"),
        managed.replace(
            "name = \"app\"",
            "permissions_boundary = var.boundary\n  name = \"app\"",
        ),
        managed.replace("name = \"app\"", "for_each = var.roles\n  name = \"app\""),
        managed.replace("name = \"bind\"", "count = 0\n  name = \"bind\""),
        managed.replace("name = \"pass\"", "count = 0\n  name = \"pass\""),
        managed.replace("aws_iam_policy.pass.arn", "var.policy"),
        format!("{managed}\nresource \"aws_iam_role\" \"app\" {{ name = \"duplicate\" }}"),
    ] {
        assert!(combinations(&invalid, &inline).is_empty(), "{invalid}");
    }
    let (user, inline) = policies("user", &["ec2:RunInstances"]);
    assert!(combinations(&user, &inline).is_empty());
}

#[test]
fn disabled_and_unresolved_modules_do_not_report_combinations() {
    let (managed, inline) = policies("group", &["glue:CreateDevEndpoint"]);
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("child")).unwrap();
    write(root, "child/grants.tf", format!("{managed}{inline}"));
    for count in ["0", "var.count"] {
        write(
            root,
            "main.tf",
            format!("module child {{\n source = \"./child\"\n count = {count}\n}}"),
        );
        let (_, result) = scan(root, &["."], "--json");
        assert_eq!(result["errors"], json!([]));
        assert!(
            !result["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["rule"] == "tf-aws-iam-passrole-glue"),
            "{result}"
        );
    }
}

fn rules(rows: &[Value]) -> Vec<&str> {
    rows.iter()
        .map(|row| row["rule"].as_str().unwrap())
        .collect()
}

#[test]
fn service_actions_match_wildcards_in_any_letter_case() {
    const CLOUDFORMATION: &str = "tf-aws-iam-passrole-cloudformation";
    const EC2: &str = "tf-aws-iam-passrole-ec2";
    const GLUE: &str = "tf-aws-iam-passrole-glue";
    const LAMBDA: &str = "tf-aws-iam-passrole-lambda";
    const CODE: &str = "tf-aws-lambda-unrestricted-code-update";
    const ENDPOINT: &str = "tf-aws-glue-unrestricted-endpoint-update";
    for (actions, expected) in [
        (&["EC2:runinstances"][..], &[EC2][..]),
        (&["ec2:*"], &[EC2]),
        (&["Ec2:rUN*"], &[EC2]),
        (&["ec2:RunInstance?"], &[EC2]),
        (&["cloudformation:*"], &[CLOUDFORMATION]),
        (&["cloudformation:Create*"], &[CLOUDFORMATION]),
        (&["glue:Create*"], &[GLUE]),
        (&["lambda:Create*", "lambda:Invoke*"], &[LAMBDA]),
        (&["lambda:CreateFunction", "lambda:invoke*"], &[LAMBDA]),
        (&["ec2:*", "cloudformation:*"], &[CLOUDFORMATION, EC2]),
        // These already have a finding of their own.
        (&["glue:*"], &[ENDPOINT]),
        (&["glue:*DevEndpoint"], &[ENDPOINT]),
        (&["lambda:*"], &[CODE]),
        (&["glue:*", "glue:CreateDevEndpoint"], &[ENDPOINT, GLUE]),
        (&["*"], &[]),
        // These do not cover the service action.
        (&["ec2:Describe*"], &[]),
        (&["ec2:RunInstances?"], &[]),
        (&["ec2:RunInstance"], &[]),
        (&["ec:*"], &[]),
        (&["s3:*"], &[]),
        (&["lambda:Create*"], &[]),
    ] {
        let (managed, inline) = policies("group", actions);
        let managed = managed.replace("iam:PassRole", "IAM:passrole");
        let rows = combinations(&managed, &inline);
        assert_eq!(rules(&rows), expected, "{actions:?}");
    }
    let (managed, inline) = policies("group", &["ec2:*"]);
    assert!(combinations(&managed.replace("iam:PassRole", "iam:Pass*"), &inline).is_empty());
    for invalid in [
        inline.replace("Effect =", "Condition = {}, Effect ="),
        inline.replace(
            " }]",
            " }, { Effect = \"Deny\", Action = \"ec2:RunInstances\", Resource = \"*\" }]",
        ),
    ] {
        assert!(combinations(&managed, &invalid).is_empty(), "{invalid}");
    }
}

#[test]
fn approval_covers_only_the_reviewed_principal_and_policies() {
    const RULE: &str = "tf-aws-iam-passrole-ec2";
    let (managed, inline) = policies("group", &["ec2:RunInstances"]);
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "owner.tf", &managed);
    write(root, "service.tf", &inline);
    let (code, seed) = scan(root, &[".", "--write-baseline", "baseline.json"], "--json");
    assert_eq!(code, 3, "{seed}");
    let mut baseline: Value =
        serde_json::from_slice(&std::fs::read(root.join("baseline.json")).unwrap()).unwrap();
    for entry in baseline["accepted"].as_array_mut().unwrap() {
        entry["reason"] = "Reviewed".into();
    }
    write(root, "baseline.json", baseline.to_string());
    let second = inline.replace("\"service\"", "\"second\"");
    for (change, owner, service, accepted) in [
        ("nothing", managed.clone(), inline.clone(), true),
        (
            "principal",
            managed.replace("name = \"app\"", "name = \"boss\""),
            inline.clone(),
            false,
        ),
        (
            "managed policy name",
            managed.replace("name = \"pass\"", "name = \"new\""),
            inline.clone(),
            false,
        ),
        (
            "managed policy address",
            managed
                .replace("\"pass\" {", "\"new\" {")
                .replace("policy.pass", "policy.new"),
            inline.clone(),
            false,
        ),
        (
            "attachment address",
            managed.replace("\"bind\" {", "\"new\" {"),
            inline.clone(),
            false,
        ),
        ("inline policy", managed.clone(), second.clone(), false),
        (
            "another inline policy",
            managed.clone(),
            format!("{inline}{second}"),
            false,
        ),
    ] {
        write(root, "owner.tf", owner);
        write(root, "service.tf", service);
        let (_, result) = scan(root, &[".", "--baseline", "baseline.json"], "--json");
        let rows: Vec<_> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["rule"] == RULE)
            .collect();
        assert_eq!(rows.len(), 1, "{change}: {result}");
        assert_eq!(rows[0]["accepted"], accepted, "{change}");
    }
}

#[test]
fn managed_policy_approvals_survive_upgrades() {
    let (managed, _) = policies("group", &[]);
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "owner.tf", managed);
    let (_, result) = scan(dir.path(), &["."], "--json");
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rules(rows), ["tf-aws-iam-passrole-any-resource"]);
    assert_eq!(rows[0]["fingerprint"], "sha256:a97ac3eef2d984f3");
}
