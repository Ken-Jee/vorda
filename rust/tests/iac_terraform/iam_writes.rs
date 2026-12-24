use super::{scan, write};
use serde_json::{json, Value};

fn declarations(principal: &str, action: &str) -> (String, String) {
    let owner =
        format!("resource \"aws_iam_{principal}\" \"editor\" {{\n  name = \"editor\"\n}}\n");
    let grant = format!(
        r#"resource "aws_iam_{principal}_policy" "grant" {{
  name = "grant"
  {principal} = aws_iam_{principal}.editor.name
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{ Effect = "Allow", Action = ["{action}"], Resource = "*" }}]
  }})
}}
"#
    );
    (owner, grant)
}

fn inspect(owner: &str, grant: &str, path: &str) -> Value {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "owner.tf", owner);
    write(dir.path(), "policies.tf", grant);
    let (_, result) = scan(dir.path(), &[path], "--json");
    assert_eq!(result["errors"], json!([]), "{owner}\n{grant}\n{result}");
    result
}

#[test]
fn inline_policies_identify_the_principal_with_unrestricted_writes() {
    for (rule, actions) in [
        (
            "tf-aws-iam-unrestricted-permission-changes",
            &[
                "iam:AddUserToGroup",
                "iam:AttachGroupPolicy",
                "iam:AttachRolePolicy",
                "iam:AttachUserPolicy",
                "iam:CreatePolicyVersion",
                "iam:PutGroupPolicy",
                "iam:PutRolePolicy",
                "iam:PutUserPolicy",
                "iam:SetDefaultPolicyVersion",
                "iam:UpdateAssumeRolePolicy",
                "IAM:Put*Policy",
                "iam:Attach?serPolicy",
            ][..],
        ),
        (
            "tf-aws-iam-unrestricted-credential-changes",
            &[
                "iam:CreateAccessKey",
                "iam:CreateLoginProfile",
                "Iam:UpdateLoginProfile",
            ][..],
        ),
        (
            "tf-aws-lambda-unrestricted-code-update",
            &["lambda:UpdateFunctionCode", "lambda:UpdateFunction*"][..],
        ),
        (
            "tf-aws-glue-unrestricted-endpoint-update",
            &["glue:UpdateDevEndpoint"][..],
        ),
    ] {
        for (i, action) in actions.iter().enumerate() {
            let kind = ["user", "group", "role"][i % 3];
            let (owner, grant) = declarations(kind, action);
            let result = inspect(&owner, &grant, ".");
            let rows = result["findings"].as_array().unwrap();
            assert_eq!(rows.len(), 1, "{action}\n{result}");
            assert_eq!(rows[0]["rule"], rule, "{result}");
            assert_eq!(rows[0]["severity"], "high");
            assert_eq!(rows[0]["object"], format!("aws_iam_{kind}.editor"));
            assert!(rows[0]["path"].as_str().unwrap().ends_with("owner.tf"));
            assert_eq!(rows[0]["line"], 2);
        }
    }
}

#[test]
fn scoped_and_unresolved_grants_cannot_become_unrestricted_writes() {
    let (owner, grant) = declarations("role", "iam:PutRolePolicy");
    for input in [
        grant.replace("iam:PutRolePolicy", "iam:GetRolePolicy"),
        grant.replace("iam:PutRolePolicy", "iam:List*"),
        grant.replace("iam:PutRolePolicy", "ec2:PutRolePolicy"),
        grant.replace("iam:PutRolePolicy", "iam:PutRolePolicyExtra"),
        grant.replace("Allow", "Deny"),
        grant.replace("\"*\"", "\"arn:aws:iam::111122223333:role/app\""),
        grant.replace("\"*\"", "var.target"),
        grant.replace("\"iam:PutRolePolicy\"", "\"iam:PutRolePolicy\", var.other"),
        grant.replace("\"*\"", "[\"*\", var.target]"),
        grant.replace("Resource =", "NotResource ="),
        grant.replace("Action =", "NotAction ="),
        grant.replace("Action =", "Condition = var.conditions, Action ="),
        grant.replace(
            "Statement = [",
            "Statement = [{ Effect = \"Deny\", Action = \"*\", Resource = \"*\" },",
        ),
        grant.replace("Statement = [", "Statement = [var.other,"),
        grant.replace("role = aws_iam_role.editor.name", "role = \"editor\""),
        grant.replace(".editor.name", ".other.name"),
        grant.replace(".editor.name", ".editor.arn"),
        grant.replace("  name", "  count = 0\n  name"),
        grant.replace("  name", "  provider = aws.west\n  name"),
        grant.replace("  name", "  lifecycle {}\n  name"),
        format!("{grant}{grant}"),
    ] {
        let result = inspect(&owner, &input, ".");
        assert_eq!(result["findings"], json!([]), "{input}\n{result}");
    }
    for input in [
        owner.replace("  name", "  name_prefix"),
        owner.replace("  name = \"editor\"", "  name = var.role"),
        format!("{owner}{owner}"),
        owner.replace("  name", "  count = 0\n  name"),
        owner.replace("  name", "  provider = aws.west\n  name"),
    ] {
        assert_eq!(inspect(&input, &grant, ".")["findings"], json!([]));
    }
}

#[test]
fn named_iam_scans_respect_scope_and_grants_have_stable_identities() {
    let (owner, grant) = declarations("user", "iam:CreateAccessKey");
    let rows = inspect(&owner, &grant, "owner.tf")["findings"].clone();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(
        inspect(&owner, &grant, "policies.tf")["findings"],
        json!([])
    );
    let second = grant.replace("CreateAccessKey", "UpdateLoginProfile");
    assert_ne!(
        rows[0]["fingerprint"],
        inspect(&owner, &second, ".")["findings"][0]["fingerprint"]
    );
    assert_ne!(
        rows[0]["fingerprint"],
        inspect(
            &owner.replace("\"editor\"\n", "\"replacement\"\n"),
            &grant,
            "."
        )["findings"][0]["fingerprint"]
    );
}

#[test]
fn separate_grants_combine_without_approving_new_operations_or_owners() {
    let (owner, grant) = declarations("user", "iam:PutUserPolicy");
    let second = grant
        .replace("\"grant\"", "\"other\"")
        .replace("PutUserPolicy", "PutRolePolicy");
    let both = inspect(&owner, &format!("{grant}{second}"), ".");
    let reversed = inspect(&owner, &format!("{second}{grant}"), ".");
    assert_eq!(both["findings"], reversed["findings"]);
    assert_eq!(both["findings"].as_array().unwrap().len(), 1);
    assert_ne!(
        both["findings"][0]["fingerprint"],
        inspect(&owner, &grant, ".")["findings"][0]["fingerprint"]
    );
    let mixed = grant.replace(
        "\"iam:PutUserPolicy\"",
        "\"iam:PutUserPolicy\", \"iam:CreateAccessKey\"",
    );
    assert_eq!(
        inspect(&owner, &mixed, ".")["findings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    for broad in ["*", "iam:*"] {
        let result = inspect(&owner, &grant.replace("iam:PutUserPolicy", broad), ".");
        assert_eq!(result["findings"].as_array().unwrap().len(), 1);
        assert!(result["findings"][0]["path"]
            .as_str()
            .unwrap()
            .ends_with("policies.tf"));
    }
}

#[test]
fn iam_data_documents_are_resolved_only_for_the_referenced_owner() {
    let (owner, grant) = declarations("group", "iam:PutGroupPolicy");
    let policy = format!(
        "{}  policy = data.aws_iam_policy_document.writes.json\n}}\n",
        grant.split_once("  policy =").unwrap().0
    );
    let document = r#"data "aws_iam_policy_document" "writes" {
  statement {
    actions = ["iam:AttachGroupPolicy"]
    resources = ["*"]
  }
}
"#;
    let owners = format!("{owner}{}", owner.replace("editor", "reader"));
    let result = inspect(&owners, &format!("{policy}{document}"), ".");
    assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");
    assert_eq!(result["findings"][0]["object"], "aws_iam_group.editor");
    for extra in [
        "".to_owned(),
        format!("{document}{document}"),
        document.replace("\"*\"", "var.targets"),
    ] {
        let result = inspect(&owner, &format!("{policy}{extra}"), ".");
        assert_eq!(result["findings"], json!([]), "{result}");
        assert!(!result["unchecked"].as_array().unwrap().is_empty());
    }
}

#[test]
fn iam_grants_need_a_complete_folder_and_the_aws_provider() {
    let (owner, grant) = declarations("user", "iam:CreateAccessKey");
    for (file, sibling) in [
        ("override.tf", r#"resource "aws_iam_user" "editor" {}"#),
        ("extra.tf.json", "{}"),
        (
            "provider.tf",
            "terraform {\n required_providers {\n aws = { source = \"other/aws\" }\n }\n}",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "owner.tf", &owner);
        write(dir.path(), "policies.tf", &grant);
        write(dir.path(), file, sibling);
        let (_, result) = scan(dir.path(), &["."], "--json");
        assert_eq!(result["errors"], json!([]), "{file}: {result}");
        assert_eq!(result["findings"], json!([]), "{file}: {result}");
        assert!(!result["unchecked"].as_array().unwrap().is_empty());
    }
}

#[test]
fn iam_grants_require_a_known_module_deployment() {
    let (owner, grant) = declarations("group", "iam:PutGroupPolicy");
    let single = "module first { source = \"./child\" }";
    let repeated = "module second {\n source = \"./child\"\n count = var.instances\n}";
    for (calls, expected) in [
        (single.to_owned(), 1),
        (repeated.replace("var.instances", "0"), 0),
        (repeated.to_owned(), 0),
        (format!("{single}\n{repeated}"), 0),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("child")).unwrap();
        write(dir.path(), "main.tf", &calls);
        write(dir.path(), "child/owner.tf", &owner);
        write(dir.path(), "child/policies.tf", &grant);
        let (_, result) = scan(dir.path(), &["."], "--json");
        assert_eq!(result["errors"], json!([]), "{calls}: {result}");
        assert_eq!(
            result["findings"].as_array().unwrap().len(),
            expected,
            "{calls}: {result}"
        );
    }
}

#[test]
fn full_iam_access_does_not_cover_writes_to_other_services() {
    let (owner, grant) = declarations("user", "lambda:UpdateFunctionCode");
    let grant = grant.replace(
        r#""lambda:UpdateFunctionCode""#,
        r#""lambda:UpdateFunctionCode", "IAM:PutRolePolicy""#,
    );
    for (broad, expected) in [("iam:*", 2), ("*", 1)] {
        let input = grant.replace(
            "Statement = [",
            &format!(
                "Statement = [{{ Effect = \"Allow\", Action = \"{broad}\", Resource = \"*\" }},"
            ),
        );
        let result = inspect(&owner, &input, ".");
        let rows = result["findings"].as_array().unwrap();
        assert_eq!(rows.len(), expected, "{result}");
        assert_eq!(
            rows.iter()
                .any(|row| row["rule"] == "tf-aws-lambda-unrestricted-code-update"),
            broad == "iam:*",
            "{result}"
        );
    }
}

#[test]
fn role_ids_and_names_identify_the_same_inline_policy_recipient() {
    let (owner, grant) = declarations("role", "iam:PutRolePolicy");
    let by_name = inspect(&owner, &grant, ".");
    let by_id = grant.replace(".editor.name", ".editor.id");
    assert_eq!(by_name["findings"].as_array().unwrap().len(), 1);
    assert_eq!(by_name, inspect(&owner, &by_id, "."));
    for input in [
        owner.replace("  name", "  provider = aws.other\n  name"),
        owner.replace("  name", "  count = 0\n  name"),
        owner.replace("  name = \"editor\"", "  name = var.target"),
        format!("{owner}{owner}"),
    ] {
        assert_eq!(inspect(&input, &by_id, ".")["findings"], json!([]));
    }
    for wrong in [".editor.unique_id", ".editor.arn", ".missing.id"] {
        let input = by_id.replace(".editor.id", wrong);
        assert_eq!(inspect(&owner, &input, ".")["findings"], json!([]));
    }
}

#[test]
fn conditional_and_computed_allows_do_not_constrain_other_grants() {
    let (owner, grant) = declarations("role", "iam:PutRolePolicy");
    let plain = inspect(&owner, &grant, ".");
    let restricted = r#"{ Effect = "Allow", Action = "iam:CreateAccessKey", Resource = "*", Condition = { StringEquals = { "aws:PrincipalTag/team" = "dev" } } }"#;
    let computed = r#"{ Effect = "Allow", Action = "iam:CreateAccessKey", Resource = var.target }"#;
    for other in [restricted, computed] {
        for pair in [
            grant.replace("Statement = [", &format!("Statement = [{other},")),
            grant.replace("}]", &format!("}}, {other}]")),
        ] {
            let mixed = inspect(&owner, &pair, ".");
            assert_eq!(mixed["findings"], plain["findings"], "{mixed}");
            assert!(mixed["unchecked"].as_array().unwrap().iter().any(|row| {
                row["object"] == "aws_iam_role_policy.grant" && row["value"] == "policy"
            }));
        }
        for effect in ["\"Deny\"", "var.effect"] {
            let other = other.replace("\"Allow\"", effect);
            let pair = grant.replace("Statement = [", &format!("Statement = [{other},"));
            assert_eq!(inspect(&owner, &pair, ".")["findings"], json!([]));
        }
    }
}

#[test]
fn wildcard_in_a_list_still_grants_access_and_the_policy_label_matters() {
    let (owner, grant) = declarations("user", "iam:PutRolePolicy");
    let mixed = grant.replace("\"*\"", r#"["arn:aws:iam::111122223333:role/app", "*"]"#);
    let first = inspect(&owner, &mixed, ".");
    let renamed = mixed.replacen("\"grant\"", "\"other\"", 1);
    let second = inspect(&owner, &renamed, ".");
    for result in [&first, &second] {
        assert_eq!(result["findings"].as_array().unwrap().len(), 1);
        assert_eq!(
            result["findings"][0]["rule"],
            "tf-aws-iam-unrestricted-permission-changes"
        );
    }
    assert_ne!(
        first["findings"][0]["fingerprint"],
        second["findings"][0]["fingerprint"]
    );
}

#[test]
fn passing_a_role_uses_only_the_existing_passrole_rule() {
    let (owner, grant) = declarations("role", "iam:PassRole");
    let result = inspect(&owner, &grant, ".");
    assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    assert_eq!(
        result["findings"][0]["rule"],
        "tf-aws-iam-passrole-any-resource"
    );
    assert_eq!(result["findings"][0]["object"], "aws_iam_role_policy.grant");
}

#[test]
fn user_and_group_ids_are_not_role_names() {
    for kind in ["user", "group"] {
        let (owner, grant) = declarations(kind, "iam:PutRolePolicy");
        let result = inspect(&owner, &grant.replace(".editor.name", ".editor.id"), ".");
        assert_eq!(result["findings"], json!([]), "{kind}: {result}");
        assert!(result["unchecked"].as_array().unwrap().iter().any(|r| {
            r["object"] == format!("aws_iam_{kind}_policy.grant") && r["value"] == kind
        }));
    }
}
