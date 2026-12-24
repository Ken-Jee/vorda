use super::{assert_unchecked, scan, write};

const RULE: &str = "tf-aws-iam-admin-managed-policy-attached";
const ADMIN: &str = r#""arn:aws:iam::aws:policy/AdministratorAccess""#;
const FULL_IAM: &str = r#""arn:aws:iam::aws:policy/IAMFullAccess""#;

fn attachment(kind: &str, target: &str, arn: &str, extra: &str) -> String {
    format!(
        "resource \"aws_iam_{kind}_policy_attachment\" \"test\" {{\n  {kind} = {target}\n  policy_arn = {arn}\n{extra}\n}}\n"
    )
}

#[test]
fn reports_named_aws_managed_policies_on_dedicated_attachments() {
    let literal = r#""a_B+01=,.@-""#;
    let admin_china = r#""arn:aws-cn:iam::aws:policy/AdministratorAccess""#;
    let full_gov = r#""arn:aws-us-gov:iam::aws:policy/IAMFullAccess""#;
    let grouped_arn = format!("(({ADMIN}))");
    let grouped_target = format!("(({literal}))");
    for (kind, target, arn, declaration) in [
        ("role", literal, ADMIN, ""),
        ("group", literal, ADMIN, ""),
        ("user", literal, ADMIN, ""),
        ("role", literal, FULL_IAM, ""),
        ("group", literal, FULL_IAM, ""),
        ("user", literal, FULL_IAM, ""),
        ("role", literal, admin_china, ""),
        ("user", literal, full_gov, ""),
        ("group", &grouped_target, &grouped_arn, ""),
        ("role", "aws_iam_role.target.name", ADMIN, "aws_iam_role"),
        ("role", "aws_iam_role.target.id", ADMIN, "aws_iam_role"),
        (
            "group",
            "(aws_iam_group.target.name)",
            FULL_IAM,
            "aws_iam_group",
        ),
        ("user", "aws_iam_user.target.name", ADMIN, "aws_iam_user"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.tf", attachment(kind, target, arn, ""));
        if !declaration.is_empty() {
            write(
                dir.path(),
                "identity.tf",
                format!("resource \"{declaration}\" \"target\" {{ name = {literal} }}"),
            );
        }
        let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
        assert_eq!(exit, 3, "{kind} {target} {arn}: {result}");
        assert_eq!(result["files_scanned"], 1);
        assert_eq!(result["errors"], serde_json::json!([]));
        assert_unchecked(&result, &[]);
        let findings = result["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{result}");
        let finding = &findings[0];
        assert_eq!(finding["rule"], RULE);
        assert_eq!(
            finding["object"],
            format!("aws_iam_{kind}_policy_attachment.test")
        );
        assert_eq!(finding["format"], "terraform");
        assert_eq!(finding["attribute"], "policy_arn");
        assert_eq!(finding["line"], 3);
        assert_eq!(finding["path"], "main.tf");
    }
}

#[test]
fn distinguishes_other_policy_arns_from_admin_attachment() {
    for resource in [
        "aws:policy/ReadOnlyAccess",
        "aws:policy/ViewOnlyAccess",
        "aws:policy/PowerUserAccess",
        "aws:policy/IAMReadOnlyAccess",
        "aws:policy/AmazonEC2FullAccess",
        "aws:policy/service-role/AWSLambdaBasicExecutionRole",
        "aws:policy/job-function/ViewOnlyAccess",
        "aws:policy/service-role/AdministratorAccess",
        "aws:policy/service-role/administratoraccess",
        "aws:policy/MyAdministratorAccess",
        "aws:policy/AdministratorAccessPlus",
        "aws:policy/AdministratorAccess-Amplify",
        "123456789012:policy/AdministratorAccess",
        "123456789012:policy/administratoraccess",
        "000000000001:policy/team/IAMFullAccess",
    ] {
        let arn = format!("\"arn:aws:iam::{resource}\"");
        let source = attachment("role", "\"existing\"", &arn, "");
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.tf", source);
        let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
        assert_eq!(exit, 0, "{arn}: {result}");
        assert_eq!(result["findings"], serde_json::json!([]), "{arn}");
        assert_eq!(result["errors"], serde_json::json!([]), "{arn}");
        assert_unchecked(&result, &[]);
    }
}

#[test]
fn reports_case_variants_of_aws_managed_admin_policies() {
    let dir = tempfile::tempdir().unwrap();
    for partition in ["aws", "aws-cn", "aws-us-gov"] {
        for (kind, name) in [
            ("role", "administratoraccess"),
            ("user", "ADMINISTRATORACCESS"),
            ("group", "Administratoraccess"),
            ("role", "iamfullaccess"),
            ("user", "IAMFULLACCESS"),
            ("group", "IamFullAccess"),
        ] {
            let arn = format!(r#""arn:{partition}:iam::aws:policy/{name}""#);
            write(
                dir.path(),
                "main.tf",
                attachment(kind, r#""existing""#, &arn, ""),
            );
            let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
            assert_eq!(exit, 3, "{arn}: {result}");
            assert_unchecked(&result, &[]);
            let findings = result["findings"].as_array().unwrap();
            assert_eq!(findings.len(), 1, "{arn}: {result}");
            assert_eq!(findings[0]["rule"], RULE);
        }
    }
}

#[test]
fn leaves_empty_policy_path_segments_unchecked() {
    let dir = tempfile::tempdir().unwrap();
    for partition in ["aws", "aws-cn", "aws-us-gov"] {
        for (owner, path) in [
            ("aws", "/AdministratorAccess"),
            ("aws", "service-role//AdministratorAccess"),
            ("aws", "job-function///iamfullaccess"),
            ("aws", "team/IAMFullAccess//"),
            ("123456789012", "/team/IAMFullAccess"),
            ("123456789012", "team//ReadOnlyAccess"),
        ] {
            let arn = format!(r#""arn:{partition}:iam::{owner}:policy/{path}""#);
            write(
                dir.path(),
                "main.tf",
                attachment("role", r#""existing""#, &arn, ""),
            );
            let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
            assert_eq!(exit, 0, "{arn}: {result}");
            assert_eq!(result["status"], "incomplete", "{arn}: {result}");
            assert_eq!(result["findings"], serde_json::json!([]), "{arn}");
            assert_unchecked(
                &result,
                &[("aws_iam_role_policy_attachment.test", "policy_arn")],
            );
        }
    }
}

#[test]
fn baseline_approval_follows_the_policy_and_recipient() {
    for kind in ["role", "user", "group"] {
        let first = format!("aws_iam_{kind}.first.name");
        let second = format!("aws_iam_{kind}.second.name");
        let quoted_reference = format!(r#""{first}""#);
        let declarations = |name: &str| {
            format!(
                "resource \"aws_iam_{kind}\" \"first\" {{ name = {name} }}\n\
                 resource \"aws_iam_{kind}\" \"second\" {{ name = \"deploy\" }}\n"
            )
        };
        let before = declarations(r#""breakglass""#);
        let renamed = declarations(r#""recovery""#);
        let custom_prefix = |prefix: &str| {
            format!("resource \"aws_iam_{kind}\" \"first\" {{ name_prefix = \"{prefix}\" }}")
        };
        let prefix_before = custom_prefix("breakglass-");
        let prefix_after = custom_prefix("deploy-");
        let mut cases = vec![
            (r#""breakglass""#, r#""deploy""#, &before, &before),
            (&first, &second, &before, &before),
            (&first, &first, &before, &renamed),
            (&quoted_reference, &first, &before, &before),
        ];
        if kind == "role" {
            cases.push((&first, &first, &prefix_before, &prefix_after));
            cases.push((&first, &first, &prefix_before, &before));
        }
        for (reviewed, changed, declarations_before, declarations_after) in cases {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            write(root, "identity.tf", declarations_before);
            write(root, "main.tf", attachment(kind, reviewed, ADMIN, ""));
            let (exit, result) = scan(
                root,
                &["main.tf", "--write-baseline", "baseline.json"],
                "--json",
            );
            assert_eq!(exit, 3, "{kind} {reviewed}: {result}");
            let mut baseline: serde_json::Value =
                serde_json::from_slice(&std::fs::read(root.join("baseline.json")).unwrap())
                    .unwrap();
            baseline["accepted"][0]["reason"] = "Approved specific recipient".into();
            write(root, "baseline.json", baseline.to_string());
            let original = &baseline["accepted"][0]["fingerprint"];
            let grouped = format!("(({reviewed}))");
            let cased_arn = r#"("arn:aws:iam::aws:policy/administratoraccess")"#;
            write(
                root,
                "main.tf",
                format!("\n\n{}", attachment(kind, &grouped, cased_arn, "")),
            );
            let args = ["main.tf", "--baseline", "baseline.json"];
            let (exit, stable) = scan(root, &args, "--json");
            assert_eq!(exit, 0, "{kind} {reviewed}: {stable}");
            assert_eq!(stable["findings"][0]["accepted"], true, "{stable}");
            assert_eq!(&stable["findings"][0]["fingerprint"], original);
            assert_eq!(stable["baseline"]["stale"], serde_json::json!([]));

            write(root, "identity.tf", declarations_after);
            write(root, "main.tf", attachment(kind, changed, ADMIN, ""));
            let (exit, retargeted) = scan(root, &args, "--json");
            assert_eq!(exit, 3, "{kind} {reviewed} -> {changed}: {retargeted}");
            assert_eq!(retargeted["findings"][0]["accepted"], false);
            assert_ne!(&retargeted["findings"][0]["fingerprint"], original);
            let stale = retargeted["baseline"]["stale"].as_array().unwrap();
            assert_eq!(stale.len(), 1, "{retargeted}");
            assert_eq!(&stale[0]["fingerprint"], original);
        }
    }
}

#[test]
fn leaves_unsupported_recipient_naming_unchecked() {
    let dir = tempfile::tempdir().unwrap();
    let long_prefix = format!(r#"name_prefix = "{}""#, "a".repeat(39));
    for (kind, naming) in [
        ("user", ""),
        ("group", ""),
        ("user", "name = null"),
        ("group", "name = null"),
        ("user", r#"name_prefix = "prod-""#),
        ("group", r#"name_prefix = "prod-""#),
        ("user", "name = \"prod\"\n  name_prefix = \"prod-\""),
        ("group", "name = \"prod\"\n  name_prefix = \"prod-\""),
        ("role", "name = \"prod\"\n  name_prefix = \"prod-\""),
        ("role", &long_prefix),
    ] {
        let target = format!("aws_iam_{kind}.target.name");
        write(dir.path(), "main.tf", attachment(kind, &target, ADMIN, ""));
        write(
            dir.path(),
            "identity.tf",
            format!("resource \"aws_iam_{kind}\" \"target\" {{\n  {naming}\n}}"),
        );
        let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
        assert_eq!(exit, 0, "{kind} {naming}: {result}");
        assert_eq!(result["status"], "incomplete", "{kind} {naming}: {result}");
        assert_eq!(result["findings"], serde_json::json!([]));
        let object = format!("aws_iam_{kind}_policy_attachment.test");
        assert_unchecked(&result, &[(&object, kind)]);
    }
}

#[test]
fn leaves_unsupported_iam_attachments_unchecked() {
    let name = r#""target""#;
    let cases = [
        ("computed ARN", name, "var.policy", "", "", "policy_arn"),
        (
            "template ARN",
            name,
            r#""arn:${var.partition}:iam::aws:policy/AdministratorAccess""#,
            "",
            "",
            "policy_arn",
        ),
        ("null ARN", name, "null", "", "", "policy_arn"),
        ("empty ARN", name, r#""""#, "", "", "policy_arn"),
        (
            "wildcard",
            name,
            r#""arn:aws:iam::aws:policy/Admin*""#,
            "",
            "",
            "policy_arn",
        ),
        (
            "region",
            name,
            r#""arn:aws:iam:us-east-1:aws:policy/AdministratorAccess""#,
            "",
            "",
            "policy_arn",
        ),
        (
            "unknown partition",
            name,
            r#""arn:example:iam::aws:policy/AdministratorAccess""#,
            "",
            "",
            "policy_arn",
        ),
        (
            "wrong owner",
            name,
            r#""arn:aws:iam::awss:policy/AdministratorAccess""#,
            "",
            "",
            "policy_arn",
        ),
        (
            "wrong type",
            name,
            r#""arn:aws:iam::aws:role/AdministratorAccess""#,
            "",
            "",
            "policy_arn",
        ),
        (
            "trailing slash",
            name,
            r#""arn:aws:iam::aws:policy/AdministratorAccess/""#,
            "",
            "",
            "policy_arn",
        ),
        (
            "padded ARN",
            name,
            r#""arn:aws:iam::aws:policy/AdministratorAccess ""#,
            "",
            "",
            "policy_arn",
        ),
        ("computed target", "local.target", ADMIN, "", "", "role"),
        ("null target", "null", ADMIN, "", "", "role"),
        (
            "target path",
            r#""/service-role/target""#,
            ADMIN,
            "",
            "",
            "role",
        ),
        (
            "wrong attribute",
            "aws_iam_role.target.unique_id",
            ADMIN,
            "",
            "",
            "role",
        ),
        (
            "data source",
            "data.aws_iam_role.target.name",
            ADMIN,
            "",
            "",
            "role",
        ),
        (
            "wrong identity type",
            "aws_iam_user.target.name",
            ADMIN,
            "",
            "",
            "role",
        ),
        (
            "missing declaration",
            "aws_iam_role.target.name",
            ADMIN,
            "",
            "",
            "role",
        ),
        (
            "computed declared name",
            "aws_iam_role.target.name",
            ADMIN,
            "",
            "resource \"aws_iam_role\" \"target\" { name = var.target }",
            "role",
        ),
        (
            "computed declared prefix",
            "aws_iam_role.target.name",
            ADMIN,
            "",
            "resource \"aws_iam_role\" \"target\" { name_prefix = local.prefix }",
            "role",
        ),
        (
            "expanded declaration",
            "aws_iam_role.target.name",
            ADMIN,
            "",
            "resource \"aws_iam_role\" \"target\" { count = 0 }",
            "role",
        ),
        (
            "aliased declaration",
            "aws_iam_role.target.name",
            ADMIN,
            "",
            "resource \"aws_iam_role\" \"target\" { provider = aws.other }",
            "role",
        ),
        (
            "duplicate declaration",
            "aws_iam_role.target.name",
            ADMIN,
            "",
            "resource \"aws_iam_role\" \"target\" {}\nresource \"aws_iam_role\" \"target\" {}",
            "role",
        ),
        ("zero count", name, ADMIN, "  count = 0", "", "count"),
        (
            "empty for_each",
            name,
            ADMIN,
            "  for_each = {}",
            "",
            "for_each",
        ),
        (
            "provider alias",
            name,
            ADMIN,
            "  provider = aws.other",
            "",
            "provider",
        ),
        (
            "lifecycle exception",
            name,
            ADMIN,
            "  lifecycle { ignore_changes = all }",
            "",
            "resource",
        ),
    ];
    for (case, target, arn, extra, declaration, key) in cases {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "main.tf",
            attachment("role", target, arn, extra),
        );
        if !declaration.is_empty() {
            write(dir.path(), "identity.tf", declaration);
        }
        let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
        assert_eq!(exit, 0, "{case}: {result}");
        assert_eq!(result["status"], "incomplete", "{case}");
        assert_eq!(result["findings"], serde_json::json!([]), "{case}");
        assert_eq!(result["errors"], serde_json::json!([]), "{case}");
        let rows = result["unchecked"].as_array().unwrap();
        let attachment = rows
            .iter()
            .filter(|row| row["object"] == "aws_iam_role_policy_attachment.test")
            .collect::<Vec<_>>();
        assert_eq!(attachment.len(), 1, "{case}: {rows:?}");
        assert_eq!(attachment[0]["value"], key, "{case}");
        assert_eq!(attachment[0]["format"], "terraform", "{case}");
        assert!(attachment[0]["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()));
    }
}

const AGGREGATE: &str = "aws_iam_policy_attachment";
const ROLE_ATTACHMENT: &str = "aws_iam_role_policy_attachment";
const ROLE_LIST: &str = "aws_iam_role_policy_attachments_exclusive";
const USER_LIST: &str = "aws_iam_user_policy_attachments_exclusive";
const GROUP_LIST: &str = "aws_iam_group_policy_attachments_exclusive";
const EMBEDDED: &str = "aws_iam_role";
const SSO: &str = "aws_ssoadmin_managed_policy_attachment";
const SSO_LIST: &str = "aws_ssoadmin_managed_policy_attachments_exclusive";
const INSTANCE: &str = r#""arn:aws:sso:::instance/ssoins-1234567890abcdef""#;
const PERMISSION_SET: &str =
    r#""arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-1234567890abcdef""#;
const READ_ONLY: &str = r#""arn:aws:iam::aws:policy/ReadOnlyAccess""#;
const TRUST: &str = r#"assume_role_policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }]
    })"#;

fn resource(kind: &str, body: &str) -> String {
    format!("resource \"{kind}\" \"test\" {{\n{body}\n}}\n")
}

fn sso_target(instance: &str, set: &str) -> String {
    format!("instance_arn = {instance}\npermission_set_arn = {set}")
}

#[test]
fn remaining_attachment_forms_report_only_aws_owned_admin_policy_names() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "identity.tf",
        format!(
            "resource \"aws_iam_role\" \"target\" {{\n{TRUST}\nname_prefix = \"demo-\"\n}}\n\
         resource \"aws_iam_user\" \"target\" {{ name = \"demo\" }}\n\
         resource \"aws_iam_group\" \"target\" {{ name = \"demo\" }}"
        ),
    );
    for (partition, name) in [
        ("aws", "administratoraccess"),
        ("aws", "IAMFULLACCESS"),
        ("aws", "Administratoraccess"),
        ("aws", "IamFullAccess"),
        ("aws-cn", "administratoraccess"),
        ("aws-cn", "IAMFULLACCESS"),
        ("aws-us-gov", "ADMINISTRATORACCESS"),
        ("aws-us-gov", "iamfullaccess"),
    ] {
        let arn = |owner, name: &str| format!(r#""arn:{partition}:iam::{owner}:policy/{name}""#);
        let sso =
            sso_target(INSTANCE, PERMISSION_SET).replace("arn:aws:", &format!("arn:{partition}:"));
        for (kind, target, key, is_list) in [
            (
                AGGREGATE,
                r#"name = "demo"
roles = [(aws_iam_role.target.name), "audit"]
users = [aws_iam_user.target.name]
groups = ["audit", aws_iam_group.target.name]"#
                    .to_owned(),
                "policy_arn",
                false,
            ),
            (
                ROLE_LIST,
                "role_name = aws_iam_role.target.name".to_owned(),
                "policy_arns",
                true,
            ),
            (
                USER_LIST,
                "user_name = aws_iam_user.target.name".to_owned(),
                "policy_arns",
                true,
            ),
            (
                GROUP_LIST,
                "group_name = aws_iam_group.target.name".to_owned(),
                "policy_arns",
                true,
            ),
            (
                EMBEDDED,
                format!("{TRUST}\nname_prefix = \"demo-\""),
                "managed_policy_arns",
                true,
            ),
            (SSO, sso.clone(), "managed_policy_arn", false),
            (SSO_LIST, sso, "managed_policy_arns", true),
        ] {
            for (owner, leaf, expected) in [
                ("aws", name, 3),
                ("aws", "ReadOnlyAccess", 0),
                ("aws", "service-role/AdministratorAccess", 0),
                ("aws", "IAMFullAccess-Suffix", 0),
                ("123456789012", name, 0),
            ] {
                if matches!(kind, SSO | SSO_LIST) && owner != "aws" {
                    continue;
                }
                let policy = arn(owner, leaf);
                let value = if is_list {
                    format!("([({policy}), {}, {policy},])", arn("aws", "SecurityAudit"))
                } else {
                    format!("({policy})")
                };
                write(
                    root,
                    "main.tf",
                    resource(kind, &format!("{target}\n{key} = {value}")),
                );
                let (exit, result) = scan(root, &["main.tf"], "--json");
                assert_eq!(exit, expected, "{kind} {policy}: {result}");
                assert_unchecked(&result, &[]);
                assert_eq!(result["files_scanned"], 1);
                let findings = result["findings"].as_array().unwrap();
                assert_eq!(findings.len(), usize::from(expected == 3), "{result}");
                if let Some(finding) = findings.first() {
                    assert_eq!(finding["rule"], RULE);
                    assert_eq!(finding["object"], format!("{kind}.test"));
                    assert_eq!(finding["attribute"], key);
                    assert_eq!(finding["path"], "main.tf");
                }
            }
        }
    }
}

#[test]
fn remaining_attachment_forms_leave_uncertain_inputs_unchecked() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (kind, key, target) in [
        (
            AGGREGATE,
            "policy_arn",
            "name = \"demo\"\nroles = [\"demo\"]".to_owned(),
        ),
        (ROLE_LIST, "policy_arns", "role_name = \"demo\"".to_owned()),
        (USER_LIST, "policy_arns", "user_name = \"demo\"".to_owned()),
        (
            GROUP_LIST,
            "policy_arns",
            "group_name = \"demo\"".to_owned(),
        ),
        (EMBEDDED, "managed_policy_arns", TRUST.to_owned()),
        (
            SSO,
            "managed_policy_arn",
            sso_target(INSTANCE, PERMISSION_SET),
        ),
        (
            SSO_LIST,
            "managed_policy_arns",
            sso_target(INSTANCE, PERMISSION_SET),
        ),
    ] {
        let valid = if matches!(kind, AGGREGATE | SSO) {
            ADMIN.to_owned()
        } else {
            format!("[{ADMIN}]")
        };
        for (body, reason) in [
            (target.clone(), key),
            (format!("{target}\n{key} = null"), key),
            (format!("{target}\n{key} = var.policies"), key),
            (format!("{target}\n{key} = {valid}\ncount = 0"), "count"),
            (
                format!("{target}\n{key} = {valid}\nfor_each = {{}}"),
                "for_each",
            ),
            (
                format!("{target}\n{key} = {valid}\nprovider = aws.other"),
                "provider",
            ),
            (
                format!("{target}\n{key} = {valid}\nlifecycle {{ ignore_changes = all }}"),
                "resource",
            ),
        ] {
            assert_remaining_unchecked(root, kind, &body, reason);
        }
        if matches!(kind, AGGREGATE | SSO) {
            continue;
        }
        for value in [
            format!("[{ADMIN}, var.arn]"),
            format!("[{ADMIN}, null]"),
            format!("[{ADMIN}, 0]"),
            format!("[{ADMIN}, \"arn:aws:iam::aws:policy//Admin\"]"),
            format!("[{ADMIN}, \"arn:aws:iam::aws:policy/${{local.name}}\"]"),
            format!("toset([{ADMIN}])"),
            format!("{{ admin = {ADMIN} }}"),
        ] {
            assert_remaining_unchecked(root, kind, &format!("{target}\n{key} = {value}"), key);
        }
        write(
            root,
            "main.tf",
            resource(kind, &format!("{target}\n{key} = []")),
        );
        let (exit, result) = scan(root, &["main.tf"], "--json");
        assert_eq!(exit, 0, "{kind}: {result}");
        assert_eq!(result["status"], "no-issues-found", "{kind}: {result}");
        assert_unchecked(&result, &[]);
    }
    for (body, reason) in [
        (
            "name = \"demo\"\nroles = [\"demo\"]\nusers = [var.name]",
            "users",
        ),
        (
            "name = \"demo\"\nroles = [\"demo\"]\ngroups = local.groups",
            "groups",
        ),
        (
            "name = \"demo\"\nroles = [\"demo\"]\nusers = [aws_iam_role.test.name]",
            "users",
        ),
        (
            "name = \"demo\"\nroles = [\"demo\"]\ngroups = [\"/team/demo\"]",
            "groups",
        ),
        ("name = \"demo\"\nroles = []\nusers = null", "resource"),
        (
            "name = \"demo\"\nroles = [aws_iam_role.test[0].name]",
            "roles",
        ),
    ] {
        assert_remaining_unchecked(
            root,
            AGGREGATE,
            &format!("{body}\npolicy_arn = {ADMIN}"),
            reason,
        );
    }
    for (instance, set, arn, field) in [
        ("local.instance", PERMISSION_SET, ADMIN, "instance_arn"),
        (
            INSTANCE,
            "data.aws_ssoadmin_permission_set.test.arn",
            ADMIN,
            "permission_set_arn",
        ),
        (
            INSTANCE,
            "aws_ssoadmin_permission_set.missing.arn",
            ADMIN,
            "permission_set_arn",
        ),
        (
            INSTANCE,
            "aws_ssoadmin_permission_set.test[0].arn",
            ADMIN,
            "permission_set_arn",
        ),
        (
            INSTANCE,
            r#""arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-short""#,
            ADMIN,
            "permission_set_arn",
        ),
        (
            INSTANCE,
            r#""arn:aws:sso:::permissionSet/ssoins-0000000000000000/ps-1234567890abcdef""#,
            ADMIN,
            "instance_arn",
        ),
        (
            INSTANCE,
            r#""arn:aws-cn:sso:::permissionSet/ssoins-1234567890abcdef/ps-1234567890abcdef""#,
            ADMIN,
            "instance_arn",
        ),
        (
            INSTANCE,
            PERMISSION_SET,
            r#""arn:aws-cn:iam::aws:policy/AdministratorAccess""#,
            "managed_policy_arn",
        ),
        (
            INSTANCE,
            PERMISSION_SET,
            r#""arn:aws:iam::123456789012:policy/AdministratorAccess""#,
            "managed_policy_arn",
        ),
    ] {
        let target = sso_target(instance, set);
        assert_remaining_unchecked(
            root,
            SSO,
            &format!("{target}\nmanaged_policy_arn = {arn}"),
            field,
        );
    }
}

fn assert_remaining_unchecked(root: &std::path::Path, kind: &str, body: &str, reason: &str) {
    write(root, "main.tf", resource(kind, body));
    let (exit, result) = scan(root, &["main.tf"], "--json");
    assert_eq!(exit, 0, "{kind} {body}: {result}");
    assert_eq!(result["status"], "incomplete", "{result}");
    assert_eq!(result["findings"], serde_json::json!([]));
    assert_eq!(result["errors"], serde_json::json!([]));
    let object = format!("{kind}.test");
    let unchecked: Vec<_> = result["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["object"] == object && row["value"] != "assume_role_policy")
        .collect();
    assert_eq!(unchecked.len(), 1, "{kind} {body}: {result}");
    assert_eq!(unchecked[0]["format"], "terraform");
    assert_eq!(unchecked[0]["value"], reason);
}

#[test]
fn iam_attachments_leave_unresolved_declaration_paths_unchecked() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (kind, target, principal) in [
        (ROLE_ATTACHMENT, format!("role = aws_iam_role.test.name\npolicy_arn = {ADMIN}"), "aws_iam_role"),
        (ROLE_LIST, format!("role_name = (aws_iam_role.test.name)\npolicy_arns = [{ADMIN}]"), "aws_iam_role"),
        (AGGREGATE, format!("name = \"test\"\nroles = [\"literal\", (aws_iam_role.test.name)]\npolicy_arn = {ADMIN}"), "aws_iam_role"),
        (EMBEDDED, format!("{TRUST}\nmanaged_policy_arns = [{ADMIN}]"), "aws_iam_role"),
        (USER_LIST, format!("user_name = aws_iam_user.test.name\npolicy_arns = [{ADMIN}]"), "aws_iam_user"),
        (GROUP_LIST, format!("group_name = aws_iam_group.test.name\npolicy_arns = [{ADMIN}]"), "aws_iam_group"),
    ] {
        let oversized = format!("path = \"/{}/\"", "a".repeat(511));
        for path in [
            "path = var.path",
            "path = (local.path)",
            "path = format(\"/%s/\", var.team)",
            "path = \"/${var.team}/\"",
            "path = 1",
            "path = \"\"",
            "path = \"//\"",
            "path = \"noslash/\"",
            "path = \"/no-end\"",
            "path = \"/white space/\"",
            "path = \"/é/\"",
            "path = true",
            &oversized,
        ] {
            let identity = format!("name = \"test\"\n{path}");
            if kind == EMBEDDED {
                assert_remaining_unchecked(root, kind, &format!("{target}\n{identity}"), "path");
            } else {
                write(root, "identity.tf", resource(principal, &identity));
                assert_remaining_unchecked(root, kind, &target, "path");
            }
        }
        write(root, "identity.tf", "");
    }
}

#[test]
fn iam_attachment_fingerprints_normalize_default_paths() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let attachment = format!("role_name = aws_iam_role.test.name\npolicy_arns = [{ADMIN}]");
    write(root, "main.tf", resource(ROLE_LIST, &attachment));
    let mut default_fingerprint = None;
    for path in [
        "",
        "path = null",
        "path = ((null))",
        "path = \"/\"",
        "path = (\"/\")",
    ] {
        let role = format!("{TRUST}\nname_prefix = \"deploy-\"\n{path}");
        write(root, "identity.tf", resource(EMBEDDED, &role));
        let (exit, result) = scan(root, &["main.tf"], "--json");
        assert_eq!(exit, 3, "{path}: {result}");
        let fingerprint = &result["findings"][0]["fingerprint"];
        assert_eq!(
            default_fingerprint.get_or_insert_with(|| fingerprint.clone()),
            fingerprint
        );
    }
}

#[test]
fn identity_center_attachment_regions_use_only_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let reference = sso_target(
        "aws_ssoadmin_permission_set.test.instance_arn",
        "aws_ssoadmin_permission_set.test.arn",
    );
    let literal = sso_target(INSTANCE, PERMISSION_SET);
    let declaration = format!("name = \"test\"\ninstance_arn = {INSTANCE}");
    let write_declaration = |region: &str| {
        write(
            root,
            "identity.tf",
            resource(
                "aws_ssoadmin_permission_set",
                &format!("{declaration}\n{region}"),
            ),
        );
    };
    for (kind, policy) in [
        (SSO, format!("managed_policy_arn = {ADMIN}")),
        (SSO_LIST, format!("managed_policy_arns = [{ADMIN}]")),
    ] {
        for target in [&literal, &reference] {
            let mut default_fingerprint = None;
            for region in ["", "region = null", "region = ((null))"] {
                write_declaration(region);
                write(
                    root,
                    "main.tf",
                    resource(kind, &format!("{target}\n{policy}\n{region}")),
                );
                let (exit, result) = scan(root, &["main.tf"], "--json");
                assert_eq!(exit, 3, "{kind} {target} {region}: {result}");
                assert_unchecked(&result, &[]);
                let fingerprint = &result["findings"][0]["fingerprint"];
                assert_eq!(
                    default_fingerprint.get_or_insert_with(|| fingerprint.clone()),
                    fingerprint
                );
            }
        }
        for region in [
            "region = \"us-east-1\"",
            "region = var.region",
            "region = (\"us-west-2\")",
            "region = \" \"",
            "region = 0",
        ] {
            write_declaration("");
            assert_remaining_unchecked(
                root,
                kind,
                &format!("{reference}\n{policy}\n{region}"),
                "region",
            );
            assert_remaining_unchecked(
                root,
                kind,
                &format!("{literal}\n{policy}\n{region}"),
                "region",
            );
            write_declaration(region);
            assert_remaining_unchecked(root, kind, &format!("{reference}\n{policy}"), "region");
        }
    }
}

#[test]
fn remaining_attachment_baselines_are_bound_to_admin_policies_and_recipients() {
    let aggregate = |roles: &str, users: &str, groups: &str, policy: &str| {
        format!(
        "name = \"demo\"\nroles = {roles}\nusers = {users}\ngroups = {groups}\npolicy_arn = {policy}"
    )
    };
    let sso_set = sso_target(INSTANCE, PERMISSION_SET);
    let cased = r#"("arn:aws:iam::aws:policy/administratoraccess")"#;
    let same_aggregate = aggregate(r#"["b", ("a"), "b"]"#, r#"["u"]"#, r#"["g"]"#, cased);
    let original_aggregate = aggregate(r#"["a", "b"]"#, r#"["u"]"#, r#"["g"]"#, ADMIN);

    let baseline_case =
        |kind: &str, original: &str, same: &str, changed: &str, declarations: (&str, &str)| {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            write(root, "identity.tf", declarations.0);
            write(root, "main.tf", resource(kind, original));
            let (exit, before) = scan(
                root,
                &["main.tf", "--write-baseline", "baseline.json"],
                "--json",
            );
            assert_eq!(exit, 3, "{kind}: {before}");
            let mut baseline: serde_json::Value =
                serde_json::from_slice(&std::fs::read(root.join("baseline.json")).unwrap())
                    .unwrap();
            baseline["accepted"][0]["reason"] = "Approved specific grants".into();
            write(root, "baseline.json", baseline.to_string());
            let original_fingerprint = &baseline["accepted"][0]["fingerprint"];
            let args = ["main.tf", "--baseline", "baseline.json"];
            write(root, "main.tf", format!("\n\n{}", resource(kind, same)));
            let (exit, stable) = scan(root, &args, "--json");
            assert_eq!(exit, 0, "{kind}: {stable}");
            assert_eq!(stable["findings"][0]["accepted"], true);
            assert_eq!(stable["baseline"]["stale"], serde_json::json!([]));
            write(root, "main.tf", resource(kind, changed));
            write(root, "identity.tf", declarations.1);
            let (exit, after) = scan(root, &args, "--json");
            assert_eq!(exit, 3, "{kind} {changed}: {after}");
            assert_eq!(after["findings"][0]["accepted"], false);
            assert_eq!(
                &after["baseline"]["stale"][0]["fingerprint"],
                original_fingerprint
            );
        };

    for changed in [
        aggregate(r#"["a", "b", "deploy"]"#, r#"["u"]"#, r#"["g"]"#, ADMIN),
        aggregate(r#"["a", "b"]"#, r#"["new"]"#, r#"["g"]"#, ADMIN),
        aggregate(r#"["a", "b"]"#, r#"["u"]"#, r#"["new"]"#, ADMIN),
        aggregate(r#"["a", "b"]"#, r#"["u"]"#, r#"["g"]"#, FULL_IAM),
    ] {
        baseline_case(
            AGGREGATE,
            &original_aggregate,
            &same_aggregate,
            &changed,
            ("", ""),
        );
    }
    for naming in [
        "name = \"deploy\"",
        "name_prefix = \"deploy-\"",
        "name = null",
    ] {
        let original_role = resource(EMBEDDED, &format!("{naming}\npath = \"/old/\""));
        let replacement_role = resource(EMBEDDED, &format!("{naming}\npath = \"/new/\""));
        for (kind, body) in [
            (
                ROLE_ATTACHMENT,
                format!("role = aws_iam_role.test.name\npolicy_arn = {ADMIN}"),
            ),
            (
                ROLE_LIST,
                format!("role_name = aws_iam_role.test.name\npolicy_arns = [{ADMIN}]"),
            ),
            (
                AGGREGATE,
                aggregate("[aws_iam_role.test.name]", "[\"literal\"]", "null", ADMIN),
            ),
        ] {
            baseline_case(
                kind,
                &body,
                &body,
                &body,
                (&original_role, &replacement_role),
            );
        }
        let original =
            format!("{TRUST}\n{naming}\npath = \"/old/\"\nmanaged_policy_arns = [{ADMIN}]");
        let replacement = original.replace("/old/", "/new/");
        baseline_case(EMBEDDED, &original, &original, &replacement, ("", ""));
    }
    for (kind, field, target, changed_target) in [
        (
            ROLE_LIST,
            "policy_arns",
            r#"role_name = "old""#.to_owned(),
            r#"role_name = "new""#.to_owned(),
        ),
        (
            USER_LIST,
            "policy_arns",
            r#"user_name = "old""#.to_owned(),
            r#"user_name = "new""#.to_owned(),
        ),
        (
            GROUP_LIST,
            "policy_arns",
            r#"group_name = "old""#.to_owned(),
            r#"group_name = "new""#.to_owned(),
        ),
        (
            EMBEDDED,
            "managed_policy_arns",
            format!(
                "{TRUST}\nname_prefix = \"old-\"
path = \"/old/\""
            ),
            format!(
                "{TRUST}\nname_prefix = \"new-\"
path = \"/old/\""
            ),
        ),
        (
            SSO_LIST,
            "managed_policy_arns",
            sso_set.clone(),
            sso_set.replace("ps-1234567890abcdef", "ps-0000000000000000"),
        ),
    ] {
        let before = format!("{target}\n{field} = [{ADMIN}, {READ_ONLY}]");
        let same = format!("{target}\n{field} = ([{READ_ONLY}, {cased}, {ADMIN}])");
        let retargeted = format!("{changed_target}\n{field} = [{ADMIN}]");
        let additional_admin = format!("{target}\n{field} = [{ADMIN}, {FULL_IAM}]");
        for changed in [&retargeted, &additional_admin] {
            baseline_case(kind, &before, &same, changed, ("", ""));
        }
    }
    let sso = |target: &str, arn: &str| format!("{target}\nmanaged_policy_arn = {arn}");
    baseline_case(
        SSO,
        &sso(&sso_set, ADMIN),
        &sso(&sso_set, cased),
        &sso(
            &sso_set.replace("ssoins-1234567890abcdef", "ssoins-0000000000000000"),
            ADMIN,
        ),
        ("", ""),
    );
    let reference = sso_target(
        "aws_ssoadmin_permission_set.target.instance_arn",
        "(aws_ssoadmin_permission_set.target.arn)",
    );
    let declarations = format!("resource \"aws_ssoadmin_permission_set\" \"target\" {{\nname = \"old\"\ninstance_arn = {INSTANCE}\n}}");
    let renamed = declarations.replace("\"old\"", "\"new\"");
    baseline_case(
        SSO,
        &sso(&reference, ADMIN),
        &sso(&reference, cased),
        &sso(&reference, ADMIN),
        (&declarations, &renamed),
    );
}
