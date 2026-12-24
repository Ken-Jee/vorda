use super::{iam_resource, scan, write};
use serde_json::{json, Value};

const TOPIC: &str = r#"module "events" {
  source = "terraform-aws-modules/sns/aws"
  version = "~> 6.0"
  name = "events"
  topic_policy_statements = [{
    sid = "Publish"
    effect = "Allow"
    actions = ["sns:Publish"]
    principals = [{ type = "AWS", identifiers = ["*"] }]
  }]
}
"#;

fn inspect(source: &str) -> Value {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", source);
    let (_, result) = scan(dir.path(), &["."], "--json");
    assert_eq!(result["errors"], json!([]), "{source}\n{result}");
    assert!(
        result["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["object"] == "module.events"),
        "{source}\n{result}"
    );
    result
}

#[test]
fn checks_public_sns_module_statements_and_preserves_unknown_coverage() {
    for source in [
        TOPIC.to_owned(),
        TOPIC.replace("  name", "  create = (true)\n  name")
            .replace("[\"sns:Publish\"]", "([\"sns:Publish\"])"),
        format!("{TOPIC}resource \"aws_ebs_encryption_by_default\" \"account\" {{ enabled = true }}\n"),
        TOPIC.replace("sns:Publish", "SNS:Subscribe").replace("~> 6.0", "6.2.1"),
        TOPIC.replace("sns:Publish", "sns:*").replace("type = \"AWS\"", "type = \"*\""),
        TOPIC.replace("= [{\n", "= {publish = {\n").replace("  }]\n", "  }}\n")
            .replace("terraform-aws-modules/", "registry.terraform.io/terraform-aws-modules/"),
        TOPIC.replace("    sid", "    condition = { StringEquals = { \"aws:SourceAccount\" = \"123456789012\" } }\n    sid"),
    ] {
        let result = inspect(&source);
        let rows = result["findings"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{source}\n{result}");
        assert_eq!(rows[0]["rule"], "tf-aws-sns-policy-public");
        assert_eq!(rows[0]["line"], source.lines().position(|line| line.contains("principals =")).unwrap()+1);
        assert!(rows[0]["message"].as_str().unwrap().contains("trusted"));
    }
}

#[test]
fn a_baseline_cannot_hide_a_public_sns_module_grant() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", TOPIC);
    let (exit, result) = scan(
        dir.path(),
        &["main.tf", "--write-baseline", "baseline.json"],
        "--json",
    );
    assert_eq!(exit, 3, "{result}");
    let baseline: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("baseline.json")).unwrap()).unwrap();
    assert_eq!(baseline["accepted"], json!([]), "{baseline}");
    assert_eq!(result["findings"][0]["baseline_eligible"], false);

    iam_resource::forge_baseline(dir.path(), &result);
    iam_resource::assert_never_accepted(dir.path(), &["main.tf"], TOPIC);
}

#[test]
fn unsupported_or_restricted_sns_module_calls_stay_unchecked() {
    let statement = TOPIC
        .split_once("statements = [")
        .unwrap()
        .1
        .split_once("]\n}")
        .unwrap()
        .0;
    for source in [
        TOPIC.replace("~> 6.0", ">= 6.0"),
        TOPIC.replace("~> 6.0", "7.0.0"),
        TOPIC.replace("~> 6.0", "6.bad"),
        TOPIC.replace("sns/aws", "sns/aws//modules/topic"),
        TOPIC.replace("sns:Publish", "sns:GetTopicAttributes"),
        TOPIC.replace("sns:Publish", "sqs:*"),
        TOPIC.replace("\"*\"", "\"arn:aws:iam::123456789012:root\""),
        TOPIC.replace("\"*\"", "var.principal"),
        TOPIC.replace("\"AWS\"", "\"Service\""),
        TOPIC.replace("\"Allow\"", "\"Deny\""),
        TOPIC.replace("\"Publish\"", "\"DefaultStatementID\""),
        TOPIC.replace("    sid", "    not_actions = [\"sns:Subscribe\"]\n    sid"),
        TOPIC.replace("    sid", "    not_principals = var.excluded\n    sid"),
        TOPIC.replace("    sid", "    not_resources = [var.other]\n    sid"),
        TOPIC.replace("    sid", "    conditions = [{test = \"StringEquals\", variable = \"aws:SourceAccount\", values = [\"123456789012\"]}]\n    sid"),
        TOPIC.replace("    sid", "    resources = [var.other]\n    sid"),
        TOPIC.replace("    sid", "    (var.key) = []\n    sid"),
        TOPIC.replace("    sid", "    \"effect\" = \"Deny\"\n    sid"),
        TOPIC.replace(statement, &format!("{statement}, {statement}")),
        TOPIC.replace(statement, &format!("{statement}, {}", statement.replace("Allow", "Deny").replace("sid = \"Publish\"", "sid = \"Deny\""))),
        format!("{TOPIC}{TOPIC}"),
    ].into_iter().chain([
        "create = false", "create = var.on", "create = (false)", "create_topic_policy = false", "count = 1",
        "for_each = var.topics", "providers = { aws = aws.west }", "lifecycle { prevent_destroy = true }",
        "source_topic_policy_documents = var.policies", "override_topic_policy_documents = [var.extra]",
    ].map(|arg| TOPIC.replace("  name", &format!("  {arg}\n  name")))) {
        assert_eq!(inspect(&source)["findings"], json!([]), "{source}");
    }
}
