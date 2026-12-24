use super::{scan, write};
use serde_json::{json, Value};

const TRUST: &str = "tf-aws-iam-role-trust-public";
const ADMIN: &str = "tf-aws-iam-admin-policy";
const PREFIX: &str = "data.aws_iam_policy_document.";
const PUBLIC: &str =
    r#"{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "*" } }"#;
const BROAD: &str = r#"actions = ["*"]
resources = ["*"]"#;
const NARROW: &str = r#"actions = ["s3:GetObject"]
resources = ["arn:aws:s3:::one/reports/*"]"#;

fn role(expression: &str) -> String {
    format!(
        r#"resource "aws_iam_role" "test" {{
  name = "deploy"
  managed_policy_arns = []
  assume_role_policy = {expression}
}}"#
    )
}

fn identity(expression: &str) -> String {
    format!(
        r#"resource "aws_iam_role_policy" "test" {{
  role = "deploy"
  policy = {expression}
}}"#
    )
}

fn statement(sid: Option<&str>, args: &str) -> String {
    let sid = sid.map_or_else(String::new, |sid| format!("sid = {sid}\n"));
    format!("statement {{\n{sid}{args}\n}}")
}

fn data(name: &str, body: &str) -> String {
    format!("data \"aws_iam_policy_document\" \"{name}\" {{\n{body}\n}}\n")
}

fn verify(source: &str, definitions: &str, rule: Option<&str>, unchecked: Option<&str>) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "consumer.tf", source);
    if !definitions.is_empty() {
        write(dir.path(), "documents.tf", definitions);
    }
    let (exit, output) = scan(dir.path(), &["consumer.tf"], "--json");
    assert_eq!(
        output["errors"],
        json!([]),
        "{source}\n{definitions}\n{output}"
    );
    assert_eq!(
        exit,
        if rule.is_some() { 3 } else { 0 },
        "{source}\n{definitions}\n{output}"
    );
    assert_eq!(
        output["findings"].as_array().unwrap().len(),
        usize::from(rule.is_some()),
        "{output}"
    );
    if let Some(rule) = rule {
        assert_eq!(output["findings"][0]["rule"], rule, "{output}");
    }
    let rows = output["unchecked"].as_array().unwrap();
    assert_eq!(
        rows.len(),
        usize::from(unchecked.is_some()),
        "{source}\n{definitions}\n{output}"
    );
    if let Some(key) = unchecked {
        assert_eq!(rows[0]["value"], key, "{output}");
    }
}

#[test]
fn iam_document_resolves_same_module_aliases_and_sid_precedence() {
    let broad = statement(Some("\"Grant\""), BROAD);
    let narrow = statement(Some("\"Grant\""), NARROW);
    let no_sid = statement(None, BROAD);
    let empty_sid = statement(Some("\"\""), BROAD);
    let other = statement(Some("\"Other\""), NARROW);
    let siblings = format!("{}{}", data("broad", &broad), data("narrow", &narrow));
    let literal = r#"jsonencode({ Statement = [{ Sid = "Grant", Effect = "Allow", Action = "*", Resource = "*" }] })"#;
    let inline = "source_policy_documents";
    let over = "override_policy_documents";
    let reference = format!("{PREFIX}use.json");
    for (body, expected) in [
        (broad.clone(), Some(ADMIN)),
        (format!("{inline} = [{PREFIX}broad.json]"), Some(ADMIN)),
        (
            format!("{inline} = [({PREFIX}broad.json),]\n{narrow}"),
            None,
        ),
        (
            format!("{inline} = [{PREFIX}narrow.json]\n{broad}"),
            Some(ADMIN),
        ),
        (
            format!("{inline} = [{PREFIX}broad.json]\n{over} = [{PREFIX}narrow.json]"),
            None,
        ),
        (
            format!("{narrow}\n{over} = [{PREFIX}narrow.json, {PREFIX}broad.json]"),
            Some(ADMIN),
        ),
        (
            format!("{broad}\n{over} = [{PREFIX}broad.json, {PREFIX}narrow.json]"),
            None,
        ),
        (
            format!("{no_sid}\n{over} = [{PREFIX}narrow.json]"),
            Some(ADMIN),
        ),
        (
            format!("{empty_sid}\n{empty_sid}\n{no_sid}\n{over} = [{PREFIX}narrow.json]"),
            Some(ADMIN),
        ),
        (format!("{inline} = local.from_list\n{other}"), Some(ADMIN)),
        (format!("{inline} = [{literal}]\n{other}"), Some(ADMIN)),
    ] {
        let definitions = format!(
            "{siblings}{}\nlocals {{\n origin = ({PREFIX}broad.json)\n sources = [local.origin]\n from_list = local.sources\n first = ({reference})\n mirror = local.first\n}}",
            data("use", &body),
        );
        verify(&identity("(local.mirror)"), &definitions, expected, None);
    }
}

#[test]
fn iam_document_provider_never_hides_identity_or_trust_grants() {
    // The policy document is built locally, so the provider it names never changes the JSON.
    let broad = statement(Some("\"Grant\""), BROAD);
    let trust = "statement {\nactions = [\"sts:AssumeRole\"]\nprincipals {\ntype = \"AWS\"\nidentifiers = [\"*\"]\n}\n}";
    for provider in [
        "provider = aws",
        "provider = aws.alias",
        "provider = (aws.alias)",
        "provider = \"aws.alias\"",
        "provider = aws.undeclared",
    ] {
        verify(
            &identity(&format!("{PREFIX}use.json")),
            &data("use", &format!("{provider}\n{broad}")),
            Some(ADMIN),
            None,
        );
        verify(
            &identity(&format!("{PREFIX}use.json")),
            &format!(
                "{}{}",
                data("peer", &format!("{provider}\n{broad}")),
                data(
                    "use",
                    &format!("{provider}\nsource_policy_documents = [{PREFIX}peer.json]")
                ),
            ),
            Some(ADMIN),
            None,
        );
        verify(
            &role(&format!("{PREFIX}trust.json")),
            &data("trust", &format!("{provider}\n{trust}")),
            Some(TRUST),
            None,
        );
    }
}

#[test]
fn iam_document_marks_duplicate_or_unresolved_provenance_unchecked() {
    let broad = statement(Some("\"Grant\""), BROAD);
    let peer = data("peer", &broad);
    for body in [
        format!("{broad}\n{broad}"),
        format!("source_policy_documents = [{PREFIX}peer.json, {PREFIX}peer.json]"),
        format!("source_policy_documents = [{PREFIX}peer.json, {PREFIX}use.json]"),
        format!("source_policy_documents = [var.document]\n{broad}"),
        format!("{broad}\noverride_policy_documents = var.documents"),
        format!("{broad}\noverride_policy_documents = [{PREFIX}absent.json]"),
        format!("{broad}\ncount = 1"),
        format!("{broad}\nfor_each = {{}}"),
        format!("{broad}\nsource_json = \"{{}}\""),
        format!("{broad}\nversion = var.version"),
        format!("{broad}\n{}", statement(Some("var.sid"), NARROW)),
        format!(
            "{broad}\ndynamic \"statement\" {{\n  for_each = var.statements\n  content {{}}\n}}"
        ),
    ] {
        verify(
            &identity(&format!("{PREFIX}use.json")),
            &format!("{peer}{}", data("use", &body)),
            None,
            Some("policy"),
        );
    }
    for (expression, definitions) in [
        ("local.a", "locals { a = local.a }".into()),
        (
            "local.a",
            "locals { a = local.b }\nlocals { b = local.a }".into(),
        ),
        (
            "local.a",
            format!("locals {{ a = {PREFIX}peer.json }}\nlocals {{ a = var.a }}\n{peer}"),
        ),
        (
            "local.a",
            format!("locals {{ a = {PREFIX}peer.json }}\n{peer}{peer}"),
        ),
        ("data.aws_iam_policy_document.peer[0].json", peer.clone()),
        (
            "data.aws_iam_policy_document.peer.minified_json",
            peer.clone(),
        ),
        ("data.aws_iam_policy_document[\"peer\"].json", peer.clone()),
        ("module.child.policy", peer.clone()),
        ("local.missing", peer.clone()),
        ("local.a[0]", peer.clone()),
    ] {
        verify(&identity(expression), &definitions, None, Some("policy"));
    }
}

#[test]
fn iam_trust_reports_wildcards_across_principal_and_action_unions() {
    for (principal, action) in [
        (r#"{ AWS = "*" }"#, r#""sts:AssumeRole*""#),
        (r#"{ AWS = ["*"] }"#, r#""StS:*""#),
        (
            r#"{ AWS = ["111122223333", "*"] }"#,
            r#"["sts:TagSession", "sts:ASSUMEROLE"]"#,
        ),
        (r#"{ AWS = ["*", "111122223333"] }"#, r#""sts:AssumeRol?""#),
        (
            r#"{ AWS = ["arn:aws:iam::111122223333:root", "*"] }"#,
            r#"["StS:*Role*", "sts:TagSession"]"#,
        ),
    ] {
        let expression = format!("jsonencode({{ Statement = [{{ Effect = \"Allow\", Action = {action}, Principal = {principal} }}] }})");
        verify(&role(&expression), "", Some(TRUST), None);
    }
    for (wild, expected) in [("*", Some(TRUST)), ("111122223333", None)] {
        let trust = statement(
            None,
            &format!(
                r#"actions = ["sts:AssumeRole"]
principals {{
  type = "AWS"
  identifiers = ["111122223333", "{wild}"]
}}
principals {{
  type = "AWS"
  identifiers = ["222233334444"]
}}
principals {{
  type = "Service"
  identifiers = ["ec2.amazonaws.com"]
}}"#
            ),
        );
        verify(
            &role(&format!("{PREFIX}trust.json")),
            &data("trust", &trust),
            expected,
            None,
        );
    }
}

#[test]
fn iam_trust_checks_conditions_and_keeps_confirmed_siblings() {
    let condition =
        |condition: &str| PUBLIC.replace(" } }", &format!(" }}, Condition = {condition} }}"));
    for operand in [
        "var.condition",
        "{ Unknown = { \"aws:PrincipalOrgID\" = \"o-example\" } }",
        "{ StringEquals = { \"aws:PrincipalOrgID\" = var.org } }",
        "{ StringEquals = { \"aws:PrincipalOrgID\" = [\"o-example\", var.org] } }",
        "{ StringEquals = { (var.key) = \"o-example\" } }",
        "{ StringEquals = { \"aws:PrincipalOrgID\" = null } }",
        "{ StringEqualsIfExists = { \"aws:PrincipalOrgID\" = \"o-example\" } }",
        "{ \"ForAllValues:StringEquals\" = { \"aws:PrincipalOrgPaths\" = \"o-example/r-x/ou-y/\" } }",
        "{ ArnLike = { \"aws:PrincipalArn\" = \"arn:*:iam::*:role/*\" } }",
        "{ StringEquals = { \"aws:PrincipalOrgID\" = [] } }",
        "{ StringLike = { \"aws:SourceArn\" = \"*\" } }",
    ] {
        let unresolved = condition(operand);
        let expression = format!("jsonencode({{ Statement = [{unresolved}] }})");
        verify(&role(&expression), "", None, Some("assume_role_policy"));
        for pair in [format!("{PUBLIC}, {unresolved}"), format!("{unresolved}, {PUBLIC}")] {
            let expression = format!("jsonencode({{ Statement = [{pair}] }})");
            verify(&role(&expression), "", Some(TRUST), Some("assume_role_policy"));
        }
    }
    for operand in [
        "{ StringEquals = { \"aws:PrincipalOrgID\" = [\"o-1111111111\", \"o-2222222222\"] } }",
        "{ ArnLike = { \"aws:PrincipalArn\" = \"arn:aws:iam::111122223333:role/deploy/*\" } }",
        "{ StringLike = { \"aws:PrincipalArn\" = \"arn:aws:iam::111122223333:role/deploy-*\" } }",
    ] {
        let expression = format!("jsonencode({{ Statement = [{}] }})", condition(operand));
        verify(&role(&expression), "", None, None);
    }
    for operand in [
        "{ StringLike = { \"AWS:PrincipalAccount\" = [\"111122223333\", \"**\"] } }",
        "{ StringLikeIfExists = { \"aws:PrincipalOrgID\" = \"*\" } }",
    ] {
        let expression = format!("jsonencode({{ Statement = [{}] }})", condition(operand));
        verify(&role(&expression), "", Some(TRUST), None);
    }
}

#[test]
fn iam_identity_keeps_confirmed_document_grants_alongside_unknown_allows() {
    let public = statement(None, BROAD);
    for arguments in [
        r#"actions = var.actions
resources = ["*"]"#,
        r#"actions = ["*"]
resources = [var.resource]"#,
        r#"actions = ["*"]
resources = ["arn:aws:iam"]"#,
        r#"not_actions = ["iam:PassRole"]
resources = ["*"]"#,
        r#"actions = ["*"]
not_resources = ["*"]"#,
        r#"actions = ["iam:*"]
resources = ["arn:aws:iam::111122223333:role/*"]"#,
        r#"actions = ["*"]
resources = ["*"]
condition {
  test = "StringEquals"
  variable = "aws:PrincipalOrgID"
  values = var.orgs
}"#,
        r#"actions = ["*"]
resources = ["*"]
condition {
  test = var.test
  variable = "aws:PrincipalOrgID"
  values = ["o-example"]
}"#,
        r#"actions = ["*"]
resources = ["*"]
principals {
  type = "AWS"
  identifiers = ["*"]
}"#,
        r#"actions = ["*"]
resources = ["*"]
dynamic "condition" {
  for_each = var.conditions
  content {}
}"#,
    ] {
        let uncertain = statement(Some("\"Other\""), arguments);
        for body in [
            format!("{public}\n{uncertain}"),
            format!("{uncertain}\n{public}"),
        ] {
            verify(
                &identity(&format!("{PREFIX}grant.json")),
                &data("grant", &body),
                Some(ADMIN),
                Some("policy"),
            );
        }
    }
}

#[test]
fn iam_trust_approval_follows_role_recipient() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let original = role(&format!("jsonencode({{ Statement = [{PUBLIC}] }})"));
    write(root, "consumer.tf", &original);
    let (code, seeded) = scan(
        root,
        &["consumer.tf", "--write-baseline", "baseline.json"],
        "--json",
    );
    assert_eq!(code, 3, "{seeded}");
    let mut baseline: Value =
        serde_json::from_slice(&std::fs::read(root.join("baseline.json")).unwrap()).unwrap();
    baseline["accepted"][0]["reason"] = "Approved for deploy only".into();
    write(root, "baseline.json", baseline.to_string());
    let args = ["consumer.tf", "--baseline", "baseline.json"];
    write(root, "consumer.tf", format!("\n{original}"));
    let (code, same) = scan(root, &args, "--json");
    assert_eq!(code, 0, "{same}");
    assert_eq!(same["findings"][0]["accepted"], true);
    for setting in [
        r#"name = "other""#,
        r#"name_prefix = "deploy""#,
        "name = \"deploy\"\npath = \"/other/\"",
    ] {
        write(
            root,
            "consumer.tf",
            original.replace("name = \"deploy\"", setting),
        );
        let (code, moved) = scan(root, &args, "--json");
        assert_eq!(code, 3, "{moved}");
        assert_eq!(moved["findings"][0]["rule"], TRUST, "{moved}");
        assert_ne!(moved["findings"][0]["accepted"], true, "{moved}");
    }
}

#[test]
fn iam_trust_keeps_deny_and_unknown_effect_coverage() {
    for statement in [
        PUBLIC.replace("\"Allow\"", "\"Deny\""),
        PUBLIC.replace("\"Allow\"", "var.effect"),
        PUBLIC.replace("\"Allow\"", "null"),
        PUBLIC.replace("Effect = \"Allow\", ", ""),
        PUBLIC
            .replace("\"Allow\"", "\"Deny\"")
            .replace(" } }", " }, Condition = var.conditions }"),
    ] {
        for pair in [
            format!("{PUBLIC}, {statement}"),
            format!("{statement}, {PUBLIC}"),
        ] {
            let expression = format!("jsonencode({{ Statement = [{pair}] }})");
            verify(&role(&expression), "", None, Some("assume_role_policy"));
        }
    }
}

#[test]
fn iam_trust_data_conditions_union_values_by_operator_and_key() {
    let declarations = r#"actions = ["sts:AssumeRole"]
principals {
  type = "AWS"
  identifiers = ["*"]
}"#;
    let optional = |value: &str| {
        format!(
            r#"condition {{
  test = "StringLikeIfExists"
  variable = "aws:PrincipalOrgID"
  values = [{value}]
}}"#
        )
    };
    let public = statement(
        Some("\"Trust\""),
        &format!(
            "{declarations}\n{}\n{}",
            optional("\"o-1111111111\""),
            optional("\"*\"")
        ),
    );
    let narrow = statement(
        Some("\"Trust\""),
        &format!(
            r#"{declarations}
condition {{
  test = "StringEquals"
  variable = "aws:PrincipalOrgID"
  values = ["o-1111111111"]
}}"#
        ),
    );
    let unknown = statement(
        Some("\"Unknown\""),
        &format!("{declarations}\n{}", optional("var.org")),
    );
    for (document, expected, unchecked) in [
        (public.clone(), Some(TRUST), None),
        (narrow.clone(), None, None),
        (
            format!("{public}\n{unknown}"),
            Some(TRUST),
            Some("assume_role_policy"),
        ),
        (
            format!("{unknown}\n{public}"),
            Some(TRUST),
            Some("assume_role_policy"),
        ),
        (
            format!("source_policy_documents = [{PREFIX}base.json]\n{narrow}"),
            None,
            None,
        ),
        (
            format!("{public}\noverride_policy_documents = [{PREFIX}restricted.json]"),
            None,
            None,
        ),
    ] {
        let definitions = format!(
            "{}{}{}",
            data("base", &public),
            data("restricted", &narrow),
            data("trust", &document)
        );
        verify(
            &role(&format!("{PREFIX}trust.json")),
            &definitions,
            expected,
            unchecked,
        );
    }
}

#[test]
fn iam_trust_rejects_unsupported_principals() {
    for principal in [
        r#""*""#,
        r#"["*"]"#,
        r#"{ "*" = "*" }"#,
        r#"{ "*" = ["*"] }"#,
        r#"{ "*" = "*", AWS = "*" }"#,
        r#"{ AWS = ["*", "arn:aws:iam::111122223333:role/*"] }"#,
        r#"{ AWS = ["*", "11112222333"] }"#,
        r#"{ AWS = "*", Service = "*" }"#,
        r#"{ AWS = "*", CanonicalUser = "example" }"#,
        r#"{ AWS = "*", Federated = "arn:aws:iam::111122223333:role/wrong" }"#,
        r#"{ aws = "*" }"#,
        r#"{ AWS = "*" , Service = "not-a-hostname" }"#,
    ] {
        let expression = format!("jsonencode({{ Statement = [{{ Effect = \"Allow\", Action = \"sts:AssumeRole\", Principal = {principal} }}] }})");
        verify(&role(&expression), "", None, Some("assume_role_policy"));
    }
    let trust = statement(
        None,
        r#"actions = ["sts:AssumeRole"]
principals {
  type = "*"
  identifiers = ["*"]
}"#,
    );
    verify(
        &role(&format!("{PREFIX}trust.json")),
        &data("trust", &trust),
        None,
        Some("assume_role_policy"),
    );
}

#[test]
fn iam_trust_requires_an_action_for_the_principal_type() {
    for principal in [
        r#"{ AWS = "*" }"#,
        r#"{ AWS = ["*"] }"#,
        r#"{ AWS = "*", Service = "ec2.amazonaws.com" }"#,
        r#"{ Service = ["ec2.amazonaws.com"], AWS = ["*"] }"#,
        r#"{ AWS = ["111122223333", "*"] }"#,
    ] {
        for action in [
            r#""sts:AssumeRoleWithWebIdentity""#,
            r#""sts:AssumeRoleWithSAML""#,
            r#"["STS:AssumeRoleWith*", "sts:TagSession"]"#,
        ] {
            let expression = format!("jsonencode({{ Statement = [{{ Effect = \"Allow\", Action = {action}, Principal = {principal} }}] }})");
            verify(&role(&expression), "", None, Some("assume_role_policy"));
        }
    }
    for (kind, action) in [
        ("saml", "AssumeRoleWithSAML"),
        ("oidc", "AssumeRoleWithWebIdentity"),
    ] {
        let federated =
            format!(r#"Federated = "arn:aws:iam::111122223333:{kind}-provider/example""#);
        let mixed = format!(r#"AWS = "*", {federated}"#);
        let session = format!(r#""sts:{action}""#);
        for (principal, action, rule, unchecked) in [
            (federated.as_str(), session.clone(), None, None),
            (
                mixed.as_str(),
                session.clone(),
                None,
                Some("assume_role_policy"),
            ),
            (
                mixed.as_str(),
                format!(r#"["sts:AssumeRole", {session}]"#),
                Some(TRUST),
                None,
            ),
        ] {
            let expression = format!(
                r#"jsonencode({{ Statement = [{{ Effect = "Allow",
                Action = {action}, Principal = {{ {principal} }}
            }}] }})"#
            );
            verify(&role(&expression), "", rule, unchecked);
        }
    }
}

#[test]
fn iam_operand_lists_keep_confirmed_grants_alongside_computed_members() {
    let passrole = Some("tf-aws-iam-passrole-any-resource");
    for computed in [
        "var.member",
        "local.member",
        "(var.member)",
        "var.members[0]",
        "lower(var.member)",
    ] {
        for reverse in [false, true] {
            let list = |known: &str| {
                if reverse {
                    format!("[{computed}, \"{known}\"]")
                } else {
                    format!("[\"{known}\", {computed}]")
                }
            };
            let actions = list("iam:PassRole");
            let resources = list("*");
            for (action, resource) in [
                (r#""iam:PassRole""#, resources.as_str()),
                (actions.as_str(), r#""*""#),
                (actions.as_str(), resources.as_str()),
            ] {
                let expression = format!(
                    r#"jsonencode({{ Statement = [{{ Effect = "Allow", Action = {action}, Resource = {resource} }}] }})"#
                );
                verify(&identity(&expression), "", passrole, Some("policy"));
            }
            let actions = list("sts:AssumeRole");
            for (action, principal) in [
                (actions.as_str(), r#""*""#),
                (r#""sts:AssumeRole""#, resources.as_str()),
                (actions.as_str(), resources.as_str()),
            ] {
                let expression = format!(
                    r#"jsonencode({{ Statement = [{{ Effect = "Allow", Action = {action}, Principal = {{ AWS = {principal} }} }}] }})"#
                );
                verify(
                    &role(&expression),
                    "",
                    Some(TRUST),
                    Some("assume_role_policy"),
                );
            }
        }
    }
    let policy = statement(
        None,
        r#"actions = ["iam:PassRole", var.action]
resources = ["*", var.resource]"#,
    );
    verify(
        &identity(&format!("{PREFIX}grant.json")),
        &data("grant", &policy),
        passrole,
        Some("policy"),
    );
    for member in ["null", "false", "42", "[]", r#""invalid""#] {
        let expression = format!(
            r#"jsonencode({{ Statement = [{{ Effect = "Allow", Action = "iam:PassRole", Resource = ["*", {member}] }}] }})"#
        );
        verify(&identity(&expression), "", None, Some("policy"));
        let expression = format!(
            r#"jsonencode({{ Statement = [{{ Effect = "Allow", Action = "sts:AssumeRole", Principal = {{ AWS = ["*", {member}] }} }}] }})"#
        );
        verify(&role(&expression), "", None, Some("assume_role_policy"));
    }
}

#[test]
fn iam_trust_external_id_does_not_scope_the_caller() {
    for values in [
        json!("ab"),
        json!("tenant/example"),
        json!("example_+=,.@:/-42"),
        json!(["tenant-a", "tenant-b"]),
    ] {
        for (operator, key) in [
            ("StringEquals", "sts:ExternalId"),
            ("StringEqualsIgnoreCase", "STS:EXTERNALID"),
            ("StringLike", "sts:externalid"),
        ] {
            verify_trust_condition(json!({(operator):{(key):values}}), Some(TRUST), None);
        }
    }
    for operator in ["StringLike", "StringLikeIfExists"] {
        verify_trust_condition(
            json!({(operator):{"sts:ExternalId":["tenant/*", "org-?"]}}),
            Some(TRUST),
            None,
        );
    }
    for (key, value) in [
        ("aws:PrincipalAccount", "111122223333"),
        ("aws:PrincipalOrgID", "o-1111111111"),
        ("aws:PrincipalArn", "arn:aws:iam::111122223333:role/Deploy"),
    ] {
        verify_trust_condition(
            json!({"StringEquals":{"sts:ExternalId":"tenant/example",(key):value}}),
            None,
            None,
        );
    }
    let trust = statement(
        None,
        r#"actions = ["sts:AssumeRole"]
principals {
  type = "AWS"
  identifiers = ["*"]
}
condition {
  test = "StringEquals"
  variable = "sts:ExternalId"
  values = ["tenant/example"]
}"#,
    );
    verify(
        &role(&format!("{PREFIX}trust.json")),
        &data("trust", &trust),
        Some(TRUST),
        None,
    );
}

#[test]
fn iam_trust_keeps_a_wildcard_beside_computed_principal_operands() {
    let unchecked = Some("assume_role_policy");
    for (kind, computed) in [
        ("Service", "var.service"),
        ("Service", "(local.service)"),
        ("Service", "var.services[0]"),
        ("Service", "lower(var.service)"),
        ("Service", r#""preview.${var.suffix}""#),
        ("Federated", "var.provider"),
        ("Federated", "local.provider"),
    ] {
        for value in [computed.to_owned(), format!("[{computed}]")] {
            let sibling = format!("{kind} = {value}");
            for (principals, rule) in [
                (format!("AWS = \"*\", {sibling}"), Some(TRUST)),
                (format!("{sibling}, AWS = [\"*\"]"), Some(TRUST)),
                (sibling, None),
            ] {
                let expression = format!(
                    "jsonencode({{ Statement = {{ Effect = \"Allow\", Action = \"sts:AssumeRole\", Principal = {{ {principals} }} }} }})"
                );
                verify(&role(&expression), "", rule, unchecked);
            }
        }
    }
    for (kind, value) in [
        ("Service", "null"),
        ("Service", r#""*""#),
        ("Unknown", "var.member"),
    ] {
        let expression = format!(
            "jsonencode({{ Statement = {{ Effect = \"Allow\", Action = \"sts:AssumeRole\", Principal = {{ AWS = \"*\", {kind} = {value} }} }} }})"
        );
        verify(&role(&expression), "", None, unchecked);
    }
    for identifiers in ["var.services", "[var.service]"] {
        let trust = statement(
            None,
            &format!(
                r#"actions = ["sts:AssumeRole"]
principals {{
  type = "AWS"
  identifiers = ["*"]
}}
principals {{
  type = "Service"
  identifiers = {identifiers}
}}"#
            ),
        );
        verify(
            &role(&format!("{PREFIX}trust.json")),
            &data("trust", &trust),
            Some(TRUST),
            unchecked,
        );
    }
}

#[test]
fn iam_computed_scalar_and_list_operands_are_both_unchecked() {
    for operand in ["var.operand", "[var.operand]"] {
        for (action, resource) in [(operand, r#""*""#), (r#""iam:PassRole""#, operand)] {
            let expression = format!(
                "jsonencode({{ Statement = {{ Effect = \"Allow\", Action = {action}, Resource = {resource} }} }})"
            );
            verify(&identity(&expression), "", None, Some("policy"));
        }
        for (action, condition) in [
            (operand, String::new()),
            (
                r#""sts:AssumeRole""#,
                format!(
                    r#", Condition = {{ StringEquals = {{ "aws:PrincipalAccount" = {operand} }} }}"#
                ),
            ),
            (
                r#""sts:AssumeRole""#,
                format!(r#", Condition = {{ StringEquals = {{ "sts:ExternalId" = {operand} }} }}"#),
            ),
        ] {
            let expression = format!(
                "jsonencode({{ Statement = {{ Effect = \"Allow\", Action = {action}, Principal = {{ AWS = \"*\" }}{condition} }} }})"
            );
            verify(&role(&expression), "", None, Some("assume_role_policy"));
        }
    }
}

#[test]
fn iam_trust_mfa_never_scopes_a_wildcard_to_a_caller() {
    for flag in ["true", "false"] {
        for operand in [
            flag.to_owned(),
            format!("\"{flag}\""),
            format!("[\"{flag}\"]"),
        ] {
            let expression = format!(
                r#"jsonencode({{ Statement = [{{ Effect = "Allow", Action = "sts:AssumeRole",
                Principal = {{ AWS = "*" }}, Condition = {{ Bool = {{ "aws:MultiFactorAuthPresent" = {operand} }} }}
            }}] }})"#
            );
            verify(&role(&expression), "", Some(TRUST), None);
        }
        let expression = format!(
            "<<EOF\n{}\nEOF\n",
            json!({"Statement":[{
                "Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"*"},
                "Condition":{"Bool":{"aws:MultiFactorAuthPresent":flag}}
            }]})
        );
        verify(&role(&expression), "", Some(TRUST), None);
        let trust = statement(
            None,
            &format!(
                r#"actions = ["sts:AssumeRole"]
principals {{
  type = "AWS"
  identifiers = ["*"]
}}
condition {{
  test = "Bool"
  variable = "aws:MultiFactorAuthPresent"
  values = ["{flag}"]
}}"#
            ),
        );
        verify(
            &role(&format!("{PREFIX}trust.json")),
            &data("trust", &trust),
            Some(TRUST),
            None,
        );
        verify_trust_condition(
            json!({
                "Bool":{"aws:MultiFactorAuthPresent":flag},
                "StringEquals":{"aws:PrincipalOrgID":"o-1111111111"}
            }),
            None,
            None,
        );
    }
}

fn verify_trust_condition(condition: Value, rule: Option<&str>, unchecked: Option<&str>) {
    let expression = format!(
        "<<EOF\n{}\nEOF\n",
        json!({"Statement":{
            "Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"*"},"Condition":condition
        }})
    );
    verify(&role(&expression), "", rule, unchecked);
}

#[test]
fn iam_trust_only_accepts_proven_condition_scope() {
    let unchecked = Some("assume_role_policy");
    for (key, value) in [
        ("AWS:PrincipalAccount", "111122223333"),
        ("aws:PrincipalOrgID", "o-1111111111"),
    ] {
        verify_trust_condition(json!({"StringEquals":{(key):value}}), None, None);
        verify_trust_condition(
            json!({"StringEqualsIfExists":{(key):value}}),
            None,
            unchecked,
        );
        verify_trust_condition(
            json!({"StringLike":{(key):[value,"????????????"]}}),
            None,
            unchecked,
        );
    }
    for (key, value) in [
        ("aws:PrincipalAccount", "anonymous"),
        ("aws:SourceAccount", "111122223333"),
        ("aws:SourceOrgID", "o-1111111111"),
        ("aws:PrincipalOrgID", "o-short"),
        ("sts:ExternalId", "bad id"),
        ("aws:PrincipalArn", "arn:aws:iam::111122223333:role/*"),
        (
            "aws:SourceArn",
            "arn:aws:lambda:us-east-1:111122223333:function:deploy",
        ),
        ("aws:RequestedRegion", "us-east-1"),
        ("aws:PrincipalTag/team", "example"),
        ("sts:RoleSessionName", "example"),
        ("aws:MultiFactorAuthPresent", "true"),
    ] {
        verify_trust_condition(json!({"StringEquals":{(key):value}}), None, unchecked);
    }
    verify_trust_condition(
        json!({"Bool":{"aws:SecureTransport":false}}),
        None,
        unchecked,
    );
}

#[test]
fn iam_trust_arn_globs_are_scoped_by_operator() {
    let unchecked = Some("assume_role_policy");
    let key = "aws:PrincipalArn";
    for arn in [
        "arn:aws:lambda:*:111122223333:function:*",
        "arn:aws:iam:?:111122223333:role/*",
        "arn:aws:s3:us-*:111122223333:*",
        "arn:aws-*:iam::111122223333:role/*",
        "arn:aws:iam?::111122223333:role/*",
    ] {
        verify_trust_condition(json!({"StringLike":{(key):arn}}), None, unchecked);
        for operator in ["ArnLike", "ArnEquals"] {
            verify_trust_condition(json!({(operator):{(key):arn}}), None, None);
        }
    }
    for arn in [
        "arn:aws:iam::111122223333:role/*",
        "arn:aws:lambda:us-east-1:111122223333:function:*",
    ] {
        verify_trust_condition(json!({"StringLike":{(key):arn}}), None, None);
        verify_trust_condition(
            json!({"StringLike":{(key):[arn,"arn:aws:s3:*:111122223333:*"]}}),
            None,
            unchecked,
        );
    }
    for operator in ["ArnLike", "ArnEquals", "StringLike"] {
        verify_trust_condition(
            json!({(operator):{"aws:SourceArn":"arn:aws:lambda:us-east-1:111122223333:function:*"}}),
            None,
            unchecked,
        );
    }
}

#[test]
fn iam_standalone_managed_policy_retains_unchecked_allow() {
    for statement in [
        r#"Action = "iam:PassRole", Resource = "arn:aws:iam::111122223333:role/*""#,
        r#"Action = "iam:*", Resource = "arn:aws:iam::*:role/*""#,
        r#"Action = "iam:PassRole", Resource = var.resources"#,
        r#"Action = "iam:PassRole", Resource = [var.resource]"#,
        r#"Action = var.actions, Resource = "*""#,
        r#"Action = [var.action], Resource = "*""#,
        r#"Action = "iam:PassRole", Resource = "*", Condition = var.condition"#,
        r#"Action = "iam:PassRole", Resource = "*", Condition = { Bool = { "aws:MultiFactorAuthPresent" = true } }"#,
        r#"Action = "iam:PassRole", NotResource = "*""#,
        r#"NotAction = "iam:PassRole", Resource = "*""#,
    ] {
        let source = format!(
            r#"resource "aws_iam_policy" "test" {{
            name = "deploy"
            policy = jsonencode({{ Statement = [{{ Effect = "Allow", {statement} }}] }})
        }}"#
        );
        verify(&source, "", None, Some("policy"));
    }
}
