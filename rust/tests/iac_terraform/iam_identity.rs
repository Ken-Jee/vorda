use super::{scan, write};
use serde_json::{json, Value};

const ADMIN: &str = "tf-aws-iam-admin-policy";
const FULL_IAM: &str = "tf-aws-iam-full-iam-access";
const PASS_ROLE: &str = "tf-aws-iam-passrole-any-resource";
const ROLE_ARN: &str = "arn:aws:iam::111122223333:role/app/*";

fn allow(action: impl Into<Value>, resource: impl Into<Value>) -> Value {
    json!({"Effect": "Allow", "Action": action.into(), "Resource": resource.into()})
}

fn policy(statements: Value) -> Value {
    json!({"Version": "2012-10-17", "Statement": statements})
}

fn heredoc(value: &Value) -> String {
    format!("<<-JSON\n  {value}\n  JSON")
}

fn resource(form: usize, address: &str, document: &str) -> String {
    let (kind, target) = match form % 5 {
        0 => ("aws_iam_role_policy", "role = \"app\""),
        1 => ("aws_iam_user_policy", "user = \"app\""),
        2 => ("aws_iam_group_policy", "group = \"app\""),
        3 => ("aws_iam_policy", "name = \"app\""),
        _ => {
            return format!(
                "resource \"aws_iam_role\" \"{address}\" {{\n  name = \"app\"\n  inline_policy {{\n    name = \"runtime\"\n    policy = {document}\n  }}\n}}\n"
            );
        }
    };
    format!("resource \"{kind}\" \"{address}\" {{\n  {target}\n  policy = {document}\n}}\n")
}

fn inspect(source: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", source);
    let (code, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{source}\n{result}");
    (code, result)
}

#[test]
fn identity_policy_grants_match_across_literal_forms() {
    for (expected, actions) in [
        (ADMIN, ["*"; 10]),
        (
            FULL_IAM,
            [
                "iam:*", "IAM:*", "Iam:*", "iAM:*", "iam:**", "iam:*", "IAM:*", "iam:*", "iam:*",
                "iam:*",
            ],
        ),
        (
            PASS_ROLE,
            [
                "iam:PassRole",
                "iam:Pass*",
                "IAM:PASSROLE",
                "iam:?assRole",
                "iam:pass?ole",
                "iam:*Role",
                "iam:*Pass*Role*",
                "iam:pa*sro?e",
                "iam:PassRol?",
                "iam:Pa*",
            ],
        ),
    ] {
        for (index, action) in actions.into_iter().enumerate() {
            let clause = allow(action, "*");
            let list = allow(json!(["s3:GetObject", action]), json!([ROLE_ARN, "*"]));
            let statement =
                format!(r#"{{ Resource = "*", Effect = "Allow", Action = "{action}" }}"#);
            let expression = match index {
                0 => format!("jsonencode({{ Statement = [{statement}] }})"),
                1 => heredoc(&policy(json!([clause]))),
                2 => format!("(jsonencode(({{ \"Statement\" = {statement} }})))"),
                3 => heredoc(&policy(clause)),
                4 => format!("jsonencode({{ Statement = [{{ \"Resource\" = [\"*\"], Action = [\"{action}\"], Effect = \"Allow\", Sid = \"Grant1\" }}], Version = \"2012-10-17\" }})"),
                5 => heredoc(&policy(json!([list, allow("iam:GetRole", ROLE_ARN)]))),
                6 => format!("jsonencode({{\n # statement order is immaterial\n Statement = [{statement}, {{ Effect = \"Allow\", Action = \"s3:GetObject\", Resource = \"*\" }}]\n}})"),
                7 => format!("<<JSON\n{}\nJSON", policy(json!([list]))),
                8 => json!(policy(json!([list])).to_string()).to_string(),
                _ => format!("<<-POLICY\n  {{\"Statement\":{{\"Action\":\"{action}\",\"Resource\":\"\\u002a\",\"Effect\":\"Allow\"}}}}\n  POLICY"),
            };
            let source = resource(index, "granted", &expression);
            let (code, result) = inspect(&source);
            assert_eq!(code, 3, "{source}\n{result}");
            let findings = result["findings"].as_array().unwrap();
            assert_eq!(findings.len(), 1, "{source}\n{result}");
            assert_eq!(findings[0]["rule"], expected);
            assert_eq!(findings[0]["attribute"], "policy");
        }
    }
}

#[test]
fn identity_policy_guards_hold_for_statement_variants() {
    for index in 0..10 {
        let action = ["*", "iam:*", "iam:PassRole", "IAM:*", "iam:Pass*"][index % 5];
        let broad = allow(action, "*");
        let deny = json!({"Effect":"Deny", "Action": action, "Resource":"*"});
        let document = policy(if index % 2 == 0 {
            json!([deny, broad])
        } else {
            json!([broad, deny])
        });
        let (code, result) = inspect(&resource(index, "denied", &heredoc(&document)));
        assert_eq!(code, 0, "{result}");
        assert!(
            result["unchecked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| { row["reason"] == "IAM Deny statements may constrain this grant" }),
            "{result}"
        );
    }

    for (field, replacement) in [
        ("NotAction", "Action"),
        ("NotResource", "Resource"),
        ("Condition", ""),
    ] {
        for (index, operand) in [
            json!("*"),
            json!(["*"]),
            json!(["iam:GetRole", "iam:ListRoles"]),
            json!(ROLE_ARN),
            json!([ROLE_ARN]),
            json!({"StringEquals":{"iam:PassedToService":"ec2.amazonaws.com"}}),
            json!({"StringLikeIfExists":{"iam:PassedToService":["*.amazonaws.com"]}}),
            json!({"Bool":{"aws:MultiFactorAuthPresent":true}}),
            json!({}),
            Value::Null,
        ]
        .into_iter()
        .enumerate()
        {
            let mut statement = allow("*", "*");
            statement.as_object_mut().unwrap().remove(replacement);
            statement[field] = operand;
            let expression = heredoc(&policy(json!([allow("iam:PassRole", "*"), statement])));
            let (code, result) = inspect(&resource(index, "unsupported", &expression));
            assert_eq!(code, 3, "{field} variant {index}\n{result}");
            assert_eq!(result["findings"][0]["rule"], PASS_ROLE);
            assert!(
                result["unchecked"].as_array().unwrap().iter().any(|row| {
                    let reason = row["reason"].as_str().unwrap();
                    if field == "Condition" {
                        reason.contains("Condition operands")
                    } else {
                        reason.contains("NotAction and NotResource")
                    }
                }),
                "{field} variant {index}\n{result}"
            );
        }
    }
}

#[test]
fn identity_policy_reports_unknown_inputs_and_accepts_narrow_policy_shapes() {
    for expression in [
        "data.aws_iam_policy_document.runtime.json",
        "local.policy",
        "file(\"policy.json\")",
        "jsonencode(var.policy)",
        "jsonencode([{Statement = {Effect = \"Allow\", Action = \"*\", Resource = \"*\"}}]...)",
        "jsonencode({ Statement = [{Effect = \"Allow\", Action = \"*\", Resource = var.resource}] })",
        "jsonencode({ Statement = [{Effect = \"Allow\", Action = \"*\", \"Action\" = \"s3:GetObject\", Resource = \"*\"}] })",
        "<<JSON\n{\"Statement\":{\"Effect\":\"Allow\",\"Action\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}}\nJSON",
        "<<JSON\n{\"Statement\":{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"${var.target}\"}}\nJSON",
        "<<JSON\n{\"Statement\":{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\",\"Principal\":\"*\"}}\nJSON",
    ] {
        let (code, result) = inspect(&resource(0, "unknown", expression));
        assert_eq!(code, 0, "{expression}\n{result}");
        assert_eq!(result["findings"], json!([]));
        let rows = result["unchecked"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{expression}\n{result}");
        assert_eq!(rows[0]["object"], "aws_iam_role_policy.unknown");
        assert_eq!(rows[0]["value"], "policy");
    }

    for statement in [
        allow("*", ROLE_ARN),
        allow("iam:*", ROLE_ARN),
        allow("iam:PassRole", ROLE_ARN),
        allow("iam:Get*", "*"),
        allow("iam:PassPolicy", "*"),
        allow("s3:*", "*"),
        json!({"Effect":"Deny", "Action":"*", "Resource":"*"}),
    ] {
        let source = resource(0, "narrow", &heredoc(&policy(statement)));
        let (code, result) = inspect(&source);
        assert_eq!(code, 0, "{source}\n{result}");
        assert_eq!(result["findings"], json!([]));
        assert_eq!(result["unchecked"], json!([]), "{source}\n{result}");
    }
}

#[test]
fn identity_policy_baseline_is_stale_after_recipient_changes() {
    let proof = heredoc(&policy(allow("*", "*")));
    for original in [
        resource(0, "grant", &proof),
        resource(1, "grant", &proof),
        resource(2, "grant", &proof),
        resource(4, "grant", &proof),
        format!(
            "{}resource \"aws_iam_role_policy_attachment\" \"attach\" {{\n  role = \"app\"\n  policy_arn = aws_iam_policy.grant.arn\n}}\n",
            resource(3, "grant", &proof).replace("name = \"app\"", "name = \"shared-policy\""),
        ),
        format!(
            "{}resource \"aws_iam_group_policy_attachments_exclusive\" \"attach\" {{\n  group_name = \"app\"\n  policy_arns = [(aws_iam_policy.grant.id)]\n}}\n",
            resource(3, "grant", &proof).replace("name = \"app\"", "name = \"shared-policy\""),
        ),
        format!(
            "{}resource \"aws_iam_role\" \"target\" {{ name = \"app\" }}\n",
            resource(0, "grant", &proof).replace("role = \"app\"", "role = aws_iam_role.target.name"),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "main.tf", &original);
        let (code, seeded) = scan(root, &["main.tf", "--write-baseline", "baseline.json"], "--json");
        assert_eq!(code, 3, "{seeded}");
        let mut baseline: Value = serde_json::from_slice(&std::fs::read(root.join("baseline.json")).unwrap()).unwrap();
        baseline["accepted"][0]["reason"] = "Approved for app only".into();
        write(root, "baseline.json", baseline.to_string());
        let args = ["main.tf", "--baseline", "baseline.json"];
        write(root, "main.tf", format!("\n{original}"));
        let (code, same) = scan(root, &args, "--json");
        assert_eq!(code, 0, "{same}");
        assert_eq!(same["findings"][0]["accepted"], true);
        write(root, "main.tf", original.replace("\"app\"", "\"other\""));
        let (code, changed) = scan(root, &args, "--json");
        assert_eq!(code, 3, "{original}\n{changed}");
        assert_eq!(changed["baseline"]["stale"][0]["fingerprint"], baseline["accepted"][0]["fingerprint"]);
    }
}

#[test]
fn unsupported_recipients_and_other_iam_documents_stay_unchecked() {
    let proof = heredoc(&policy(allow("*", "*")));
    let source = resource(0, "grant", &proof);
    for (replacement, field) in [
        ("role = var.target", "role"),
        ("role = local.target", "role"),
        ("role = aws_iam_role.missing.name", "role"),
        ("role = aws_iam_role.app[0].name", "role"),
        ("role = aws_iam_user.app.name", "role"),
        ("role = null", "role"),
        ("role = \"invalid name\"", "role"),
        ("role = \"app\"\n  provider = aws.other", "provider"),
        ("role = \"app\"\n  count = 0", "count"),
        ("role = \"app\"\n  for_each = {}", "for_each"),
    ] {
        let (code, result) = inspect(&source.replace("role = \"app\"", replacement));
        assert_eq!(code, 0, "{result}");
        assert_eq!(result["unchecked"][0]["value"], field, "{result}");
    }

    let (code, result) = inspect(&format!(
        r#"
resource "aws_iam_role" "trust" {{
  managed_policy_arns = []
  assume_role_policy = {proof}
}}
resource "aws_kms_grant" "kms" {{}}
data "aws_iam_policy_document" "document" {{}}
"#
    ));
    assert_eq!(code, 0, "{result}");
    assert_eq!(result["findings"], json!([]));
    assert_eq!(result["unchecked"][0]["value"], "assume_role_policy");
    assert_eq!(result["unchecked"][1]["object"], "aws_kms_grant.kms");
    assert_eq!(
        result["unchecked"][2]["object"],
        "data.aws_iam_policy_document.document"
    );
}

#[test]
fn customer_managed_policy_with_uncertain_local_recipients_is_unchecked() {
    let proof = heredoc(&policy(allow("*", "*")));
    let managed = resource(3, "grant", &proof);
    for attachment in [
        "role = var.role\n  policy_arn = aws_iam_policy.grant.arn",
        "role = \"app\"\n  policy_arn = local.policy_arn",
        "role = \"app\"\n  policy_arn = var.policy_arn",
        "role = \"app\"\n  policy_arn = (var.create ? aws_iam_policy.grant.arn : var.fallback)",
        "role = \"app\"\n  policy_arn = module.iam.policy_arn",
        "role = \"app\"\n  policy_arn = aws_iam_policy.grant.policy_id",
        "role = \"app\"\n  policy_arn = \"arn:aws:iam::111122223333:policy/app\"",
        "role = \"app\"\n  policy_arn = aws_iam_policy.grant.arn\n  count = 0",
        "role = \"app\"\n  policy_arn = aws_iam_policy.grant.id\n  for_each = {}",
        "role = \"app\"\n  policy_arn = aws_iam_policy.grant.arn\n  provider = aws.other",
    ] {
        let source = format!(
            "{managed}\nresource \"aws_iam_role_policy_attachment\" \"attach\" {{\n  {attachment}\n}}"
        );
        let (code, result) = inspect(&source);
        assert_eq!(code, 0, "{source}\n{result}");
        assert!(
            result["unchecked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["object"] == "aws_iam_policy.grant"),
            "{result}"
        );
    }
}

#[test]
fn identity_policy_reports_unproven_iam_resource_scope() {
    for arn in [
        "arn:aws:iam::*:role/*",
        "arn:aws:iam::111122223333:role/*",
        "arn:aws:iam::*:*",
        "arn:aws:iam::111122223333:*",
        "arn:aws-us-gov:iam::*:role/*",
        "arn:aws-cn:iam::111122223333:role/**",
        "arn:aws:iam::111122223333:role/?*",
        "arn:aws:iam::111122223333:role//*",
        "arn:aws:iam::111122223333:*/*",
        "arn:aws:iam::111122223333:user/*",
        "arn:aws:iam::1111*:role/app/*",
        "arn:aws:iam::111122223333:r?le/*",
    ] {
        for (action, resources) in [
            ("Iam:Pass*", json!(arn)),
            ("iam:*", json!([ROLE_ARN, arn])),
            ("*", json!([arn])),
        ] {
            let source = resource(0, "scope", &heredoc(&policy(allow(action, resources))));
            let (code, result) = inspect(&source);
            assert_eq!(code, 0, "{source}\n{result}");
            assert_eq!(result["findings"], json!([]));
            assert_eq!(
                result["unchecked"][0]["object"], "aws_iam_role_policy.scope",
                "{source}\n{result}"
            );
        }
    }

    for statement in [
        allow("iam:PassRole", "arn:aws:iam::111122223333:role/my-role"),
        allow("iam:*", ROLE_ARN),
        allow("*", "arn:aws:s3:::my-bucket/*"),
        allow("iam:Get*", "arn:aws:iam::*:role/*"),
        json!({"Effect":"Deny", "Action":"iam:PassRole", "Resource":"arn:aws:iam::*:role/*"}),
    ] {
        let source = resource(0, "narrow", &heredoc(&policy(statement)));
        let (code, result) = inspect(&source);
        assert_eq!(code, 0, "{source}\n{result}");
        assert_eq!(result["findings"], json!([]));
        assert_eq!(result["unchecked"], json!([]), "{source}\n{result}");
    }
    let source = resource(
        0,
        "global",
        &heredoc(&policy(allow(
            "iam:PassRole",
            json!(["arn:aws:iam::*:role/*", "*"]),
        ))),
    );
    let (code, result) = inspect(&source);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["findings"][0]["rule"], PASS_ROLE);
}

#[test]
fn unproven_iam_scope_preserves_confirmed_grants_in_either_order() {
    let variants = [
        (
            0,
            "aws_iam_role_policy.grant",
            "arn:aws:iam::111122223333:role/*",
        ),
        (1, "aws_iam_user_policy.grant", "arn:aws:iam::*:role/app"),
        (
            2,
            "aws_iam_group_policy.grant",
            "arn:aws:iam::1111*:role/app",
        ),
        (3, "aws_iam_policy.grant", "arn:aws:iam::111122223333:*"),
        (
            4,
            "aws_iam_role.grant.inline_policy",
            "arn:aws-cn:iam::111122223333:role/**",
        ),
        (
            0,
            "aws_iam_role_policy.grant",
            "arn:aws-us-gov:iam::*:policy/*",
        ),
        (
            1,
            "aws_iam_user_policy.grant",
            "arn:aws:iam::111122223333:role/?*",
        ),
        (
            2,
            "aws_iam_group_policy.grant",
            "arn:aws:iam::111122223333:role//*",
        ),
        (3, "aws_iam_policy.grant", "arn:aws:iam::111122223333:*/*"),
        (
            4,
            "aws_iam_role.grant.inline_policy",
            "arn:aws:iam::111122223333:user/*",
        ),
    ];
    for (action, expected) in [
        ("*", ADMIN),
        ("iam:*", FULL_IAM),
        ("iam:PassRole", PASS_ROLE),
    ] {
        for (form, object, arn) in variants {
            let unknown = allow("iam:PassRole", json!([ROLE_ARN, arn]));
            let confirmed = allow(action, "*");
            for statements in [json!([unknown, confirmed]), json!([confirmed, unknown])] {
                let mixed = resource(form, "grant", &heredoc(&policy(statements)));
                let other = resource(0, "other", &heredoc(&policy(unknown.clone())));
                let source = format!("{mixed}{other}");
                let (code, result) = inspect(&source);
                assert_eq!(code, 3, "{source}\n{result}");
                let findings = result["findings"].as_array().unwrap();
                assert_eq!(findings.len(), 1, "{source}\n{result}");
                assert_eq!(findings[0]["rule"], expected, "{source}\n{result}");
                assert_eq!(findings[0]["object"], object, "{source}\n{result}");
                let rows = result["unchecked"].as_array().unwrap();
                let mut objects: Vec<_> = rows
                    .iter()
                    .filter(|row| row["value"] == "policy")
                    .map(|row| {
                        assert_eq!(
                            row["reason"], "IAM Resource ARN does not establish a restricted scope",
                            "{source}\n{result}"
                        );
                        row["object"].as_str().unwrap()
                    })
                    .collect();
                objects.sort_unstable();
                let mut expected_objects = [object, "aws_iam_role_policy.other"];
                expected_objects.sort_unstable();
                assert_eq!(objects, expected_objects, "{source}\n{result}");
            }
        }
    }
}

const SSO_INSTANCE: &str = "arn:aws:sso:::instance/ssoins-1234567890abcdef";
const SSO_SET: &str = "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-1234567890abcdef";
const SSO_REF: &str = "customer_managed_policy_reference { name = aws_iam_policy.grant.name }";

fn sso_attachment(form: usize, instance: &str, set: &str, selector: &str) -> String {
    let (kind, selector) = match form {
        0 => (
            "aws_ssoadmin_customer_managed_policy_attachment",
            selector.to_owned(),
        ),
        1 => (
            "aws_ssoadmin_customer_managed_policy_attachments_exclusive",
            selector.to_owned(),
        ),
        _ => (
            "aws_ssoadmin_permissions_boundary_attachment",
            format!("permissions_boundary {{\n{selector}\n}}"),
        ),
    };
    format!(
        "resource \"{kind}\" \"attach\" {{\n  instance_arn = {instance}\n  permission_set_arn = {set}\n  {selector}\n}}\n"
    )
}

#[test]
fn customer_managed_policy_approval_follows_identity_center_recipient() {
    let declaration = resource(3, "grant", &heredoc(&policy(allow("*", "*"))))
        .replace("name = \"app\"", "name = \"app\"\n  path = \"/platform/\"");
    let literal_instance = format!("{SSO_INSTANCE:?}");
    let literal_set = format!("{SSO_SET:?}");
    let other_set = literal_set.replace("ps-1234567890abcdef", "ps-1234567890abcdee");
    let set_declaration = |name: &str| {
        format!(
            "resource \"aws_ssoadmin_permission_set\" \"example\" {{\n  name = {name:?}\n  instance_arn = {literal_instance}\n}}\n"
        )
    };
    for form in 0..3 {
        for selector in [
            "customer_managed_policy_reference {\nname = (aws_iam_policy.grant.name)\npath = \"/platform/\"\n}",
            "customer_managed_policy_reference {\npath = \"/platform/\"\nname = \"APP\"\n}",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            write(root, "policy.tf", &declaration);
            let attach = |instance, set| sso_attachment(form, instance, set, selector);
            let original = attach(&literal_instance, &literal_set);
            write(root, "attachment.tf", &original);
            let (code, seed) = scan(root, &["policy.tf", "--write-baseline", "baseline.json"], "--json");
            assert_eq!(code, 3, "{original}\n{seed}");
            let mut baseline: Value = serde_json::from_slice(
                &std::fs::read(root.join("baseline.json")).unwrap()
            ).unwrap();
            baseline["accepted"][0]["reason"] = "Approved for this permission set only".into();
            write(root, "baseline.json", baseline.to_string());
            let args = ["policy.tf", "--baseline", "baseline.json"];
            write(root, "attachment.tf", format!("\n# Formatting only\n{original}"));
            let (code, same) = scan(root, &args, "--json");
            assert_eq!(code, 0, "{same}");
            assert_eq!(same["findings"][0]["accepted"], true, "{same}");

            for moved in [
                attach(&literal_instance, &other_set),
                original.replace("ssoins-1234567890abcdef", "ssoins-1234567890abcdee"),
            ] {
                write(root, "attachment.tf", &moved);
                let (code, changed) = scan(root, &args, "--json");
                assert_eq!(code, 3, "{moved}\n{changed}");
                assert_eq!(changed["baseline"]["stale"][0]["fingerprint"], baseline["accepted"][0]["fingerprint"]);
            }

            let referenced = attach(
                "aws_ssoadmin_permission_set.example.instance_arn",
                "(aws_ssoadmin_permission_set.example.arn)",
            );
            write(root, "attachment.tf", format!("{}{referenced}", set_declaration("original")));
            let (code, seed) = scan(root, &["policy.tf", "--write-baseline", "ref.json"], "--json");
            assert_eq!(code, 3, "{referenced}\n{seed}");
            let mut baseline: Value = serde_json::from_slice(
                &std::fs::read(root.join("ref.json")).unwrap()
            ).unwrap();
            baseline["accepted"][0]["reason"] = "Approved for the original set".into();
            write(root, "ref.json", baseline.to_string());
            write(root, "attachment.tf", format!("{}{referenced}", set_declaration("different")));
            let (code, changed) = scan(root, &["policy.tf", "--baseline", "ref.json"], "--json");
            assert_eq!(code, 3, "{referenced}\n{changed}");
            assert_eq!(changed["baseline"]["stale"][0]["fingerprint"], baseline["accepted"][0]["fingerprint"]);
        }
    }
}

#[test]
fn customer_managed_policy_with_unknown_identity_center_context_is_unchecked() {
    let declaration = resource(3, "grant", &heredoc(&policy(allow("*", "*"))));
    let instance = format!("{SSO_INSTANCE:?}");
    let set = format!("{SSO_SET:?}");
    let attach = |instance: &str, set: &str, selector| sso_attachment(0, instance, set, selector);
    let supported = attach(&instance, &set, SSO_REF);
    for sibling in [
        attach("var.instance", &set, SSO_REF),
        attach(&instance, "local.set", SSO_REF),
        attach(&instance, "aws_ssoadmin_permission_set.missing.arn", SSO_REF),
        attach(&instance, "aws_ssoadmin_permission_set.set[0].arn", SSO_REF),
        attach(&instance, &set, "customer_managed_policy_reference { name = var.name }"),
        attach(&instance, &set, "customer_managed_policy_reference {\nname = aws_iam_policy.grant.name\npath = local.path\n}"),
        attach(&instance, &set, r#"dynamic "customer_managed_policy_reference" {
  for_each = var.refs
  content { name = customer_managed_policy_reference.value }
}"#),
        attach(&instance, &set, "customer_managed_policy_reference = var.refs"),
        supported.replacen("instance_arn", "count = 1\n  instance_arn", 1),
        supported.replacen("instance_arn", "provider = aws.other\n  instance_arn", 1),
        supported.replacen("instance_arn", "for_each = var.targets\n  instance_arn", 1),
        supported.replacen("instance_arn", "region = var.region\n  instance_arn", 1),
        supported.replacen("ssoins-1234567890abcdef", "ssoins-1234567890abcdee", 1),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "policy.tf", &declaration);
        write(root, "attachment.tf", &sibling);
        let (code, result) = scan(root, &["policy.tf"], "--json");
        assert_eq!(code, 0, "{sibling}\n{result}");
        assert_eq!(result["errors"], json!([]), "{sibling}\n{result}");
        assert_eq!(result["findings"], json!([]), "{sibling}\n{result}");
        assert_eq!(result["unchecked"][0]["object"], "aws_iam_policy.grant", "{sibling}\n{result}");
    }

    let unrelated = attach(
        "var.instance",
        "var.set",
        "customer_managed_policy_reference { name = \"other\" }",
    );
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "policy.tf", &declaration);
    write(dir.path(), "attachment.tf", unrelated);
    let (code, result) = scan(dir.path(), &["policy.tf"], "--json");
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["findings"][0]["rule"], ADMIN);
    assert_eq!(result["unchecked"], json!([]), "{result}");
}
