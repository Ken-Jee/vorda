use super::{assert_unchecked, scan, write};
use serde_json::json;

const OBJECT: &str = "aws_lambda_permission.invoke";
const RULE: &str = "tf-aws-lambda-permission-public";

#[derive(Clone, Copy)]
enum Outcome {
    Public,
    Restricted,
    Unchecked(&'static str),
}

use Outcome::{Public, Restricted, Unchecked};

fn cases(declarations: &str, cases: &[(&str, Outcome)]) {
    let dir = tempfile::tempdir().unwrap();
    if !declarations.is_empty() {
        write(dir.path(), "sources.tf", declarations);
    }
    for &(settings, outcome) in cases {
        let (principal, rest) = if settings.starts_with("principal =") {
            ("", settings)
        } else {
            ("principal = \"*\"\n", settings)
        };
        write(
            dir.path(),
            "permission.tf",
            format!(
                "resource \"aws_lambda_permission\" \"invoke\" {{\n  action = \"lambda:InvokeFunction\"\n  function_name = \"sample-function\"\n  {principal}{rest}\n}}\n"
            ),
        );
        let (exit, result) = scan(dir.path(), &["permission.tf"], "--json");
        assert_eq!(result["errors"], json!([]), "{settings}\n{result}");
        assert_eq!(result["files_scanned"], 1, "{settings}\n{result}");
        let (expected_exit, status) = match outcome {
            Public => (3, "issues-found"),
            Restricted => (0, "no-issues-found"),
            Unchecked(_) => (0, "incomplete"),
        };
        assert_eq!(
            (exit, result["status"].as_str()),
            (expected_exit, Some(status)),
            "{settings}\n{result}"
        );
        match outcome {
            Public => {
                assert_unchecked(&result, &[]);
                let rows = result["findings"].as_array().unwrap();
                assert_eq!(rows.len(), 1, "{settings}\n{result}");
                for (field, value) in [
                    ("rule", RULE),
                    ("object", OBJECT),
                    ("attribute", "principal"),
                    ("format", "terraform"),
                ] {
                    assert_eq!(rows[0][field], value, "{settings}\n{result}");
                }
                assert_eq!(rows[0]["line"], 4, "{settings}\n{result}");
            }
            Restricted => {
                assert_unchecked(&result, &[]);
                assert_eq!(result["findings"], json!([]), "{settings}\n{result}");
            }
            Unchecked(key) => {
                assert_eq!(result["findings"], json!([]), "{settings}\n{result}");
                assert_unchecked(&result, &[(OBJECT, key)]);
                assert!(result["unchecked"][0]["reason"].is_string());
            }
        }
    }
}

#[test]
fn distinguishes_s3_bucket_names_from_object_patterns() {
    let unchecked = Unchecked("source_arn");
    cases(
        "",
        &[
            (r#"source_arn = "arn:aws:s3:::fixed-bucket""#, Restricted),
            (r#"source_arn = "arn:aws:s3:::team.assets""#, Restricted),
            (
                r#"source_arn = "arn:aws-us-gov:s3:::fixed-bucket""#,
                Restricted,
            ),
            (r#"source_arn = "arn:aws:s3:::*""#, Public),
            (r#"source_arn = "arn:aws:s3:::team-*""#, Public),
            (r#"source_arn = "arn:aws:s3:::team-?""#, Public),
            (r#"source_arn = "arn:aws:s3:::team-*/upload/*""#, unchecked),
            (r#"source_arn = "arn:aws:s3:::*/fixed/key""#, unchecked),
            (
                r#"source_arn = "arn:aws:s3:::ingest-*/incoming/*""#,
                unchecked,
            ),
            (r#"source_arn = "arn:aws:s3:::logs-?/2026/11/*""#, unchecked),
            (r#"source_arn = "arn:aws:s3:::archive*/""#, unchecked),
            (r#"source_arn = "arn:aws:s3:::*/report.csv""#, unchecked),
            (
                r#"source_arn = "arn:aws:s3:::audit-*/events/part-??""#,
                unchecked,
            ),
            (r#"source_arn = "arn:aws-cn:s3:::team-*/path/*""#, unchecked),
            (
                r#"source_arn = ("arn:aws-us-gov:s3:::team-?/key")"#,
                unchecked,
            ),
            (r#"source_arn = "arn:aws:s3:::team-*//upload""#, unchecked),
            (r#"source_arn = "arn:aws:s3:::fixed-bucket/*""#, unchecked),
            (r#"source_arn = "arn:aws:s3:::fixed-bucket/a?c""#, unchecked),
            (
                r#"source_arn = "arn:aws:s3:::fixed-bucket/fixed/key""#,
                unchecked,
            ),
            (
                r#"source_arn = "arn:aws-cn:s3:::team.assets/path/*""#,
                unchecked,
            ),
            (
                "source_arn = \"arn:aws:s3:::*/key\"\nsource_account = \"012345678901\"",
                unchecked,
            ),
            (r#"source_arn = "arn:aws:s3:::""#, unchecked),
            (r#"source_arn = "arn:aws:s3:::/*""#, unchecked),
            (r#"source_arn = "arn:aws:s3:::/fixed/key""#, unchecked),
            (r#"source_arn = "arn:aws:s3:::not_a_bucket/*""#, unchecked),
        ],
    );
}

#[test]
fn requires_a_fixed_account_and_resource_for_other_arns() {
    cases(
        "",
        &[
            (
                r#"source_arn = "arn:aws:sns:us-east-1:012345678901:topic""#,
                Restricted,
            ),
            (
                r#"source_arn = "arn:aws:sqs:us-west-2:012345678901:*""#,
                Restricted,
            ),
            (
                r#"source_arn = "arn:aws-cn:execute-api:cn-north-1:012345678901:id/*/*""#,
                Restricted,
            ),
            (
                r#"source_arn = "arn:aws:iam::012345678901:role/sender""#,
                Restricted,
            ),
            (
                r#"source_arn = "arn:aws:events:us-east-1:01234567890:rule/tick""#,
                Unchecked("source_arn"),
            ),
            (
                r#"source_arn = "arn:aws:events:us-east-1:0123456789012:rule/tick""#,
                Unchecked("source_arn"),
            ),
            (
                r#"source_arn = "arn:aws:sqs:us-east-1:01234567890x:queue""#,
                Unchecked("source_arn"),
            ),
            (
                r#"source_arn = "arn:aws:sns:us-east-1:*:topic""#,
                Unchecked("source_arn"),
            ),
            (
                r#"source_arn = "arn:aws:sns:us-east-1::topic""#,
                Unchecked("source_arn"),
            ),
            (
                r#"source_arn = "arn:aws:iam::012345678901:""#,
                Unchecked("source_arn"),
            ),
            (
                r#"source_arn = "arn:aws:sns:us-east-1:012345678901: ""#,
                Unchecked("source_arn"),
            ),
            (
                r#"source_arn = "arn:other:sns:us-east-1:012345678901:topic""#,
                Unchecked("source_arn"),
            ),
            (
                r#"source_arn = "arn:aws:sns:*:012345678901:topic""#,
                Unchecked("source_arn"),
            ),
        ],
    );
}

#[test]
fn requires_provenance_for_source_arn_references() {
    let sources = r#"
resource "aws_s3_bucket" "events" { bucket = "lambda-events" }
resource "aws_sns_topic" "events" { name = "lambda-events" }
resource "aws_sqs_queue" "events" { name = "lambda-events" }
resource "aws_api_gateway_rest_api" "rest" { name = "lambda-api" }
resource "aws_apigatewayv2_api" "http" {
  name = "lambda-api"
  protocol_type = "HTTP"
}
resource "aws_ssm_parameter" "events" {
  name = "/event/source"
  type = "String"
  value = var.payload
}
resource "aws_s3_bucket" "many" { count = 2 }
resource "aws_s3_bucket" "alias" { provider = aws.other }
resource "aws_s3_bucket" "duplicate" {}
resource "aws_s3_bucket" "duplicate" {}
data "aws_s3_bucket" "events" { bucket = var.bucket }
"#;
    cases(
        sources,
        &[
            ("source_arn = aws_s3_bucket.events.arn", Restricted),
            ("source_arn = (aws_s3_bucket.events.arn)", Restricted),
            ("source_arn = aws_sns_topic.events.arn", Restricted),
            ("source_arn = aws_sqs_queue.events.arn", Restricted),
            (
                "source_arn = aws_api_gateway_rest_api.rest.execution_arn",
                Restricted,
            ),
            (
                "source_arn = aws_apigatewayv2_api.http.execution_arn",
                Restricted,
            ),
            (
                "source_arn = aws_ssm_parameter.events.value",
                Unchecked("source_arn"),
            ),
            (
                "source_arn = aws_s3_bucket.events.id",
                Unchecked("source_arn"),
            ),
            (
                "source_arn = aws_api_gateway_rest_api.rest.arn",
                Unchecked("source_arn"),
            ),
            (
                "source_arn = aws_s3_bucket.undeclared.arn",
                Unchecked("source_arn"),
            ),
            (
                "source_arn = aws_s3_bucket.duplicate.arn",
                Unchecked("source_arn"),
            ),
            (
                "source_arn = aws_s3_bucket.alias.arn",
                Unchecked("source_arn"),
            ),
            (
                "source_arn = data.aws_s3_bucket.events.arn",
                Unchecked("source_arn"),
            ),
            (
                "source_arn = aws_s3_bucket.many.arn",
                Unchecked("source_arn"),
            ),
            (
                "source_arn = aws_s3_bucket.many[0].arn",
                Unchecked("source_arn"),
            ),
            (
                "source_arn = aws_s3_bucket.many[*].arn",
                Unchecked("source_arn"),
            ),
            ("source_arn = module.storage.arn", Unchecked("source_arn")),
            (
                r#"source_arn = "${aws_s3_bucket.events.arn}/*""#,
                Unchecked("source_arn"),
            ),
        ],
    );
}

#[test]
fn separates_empty_restrictions_from_unresolved_ones() {
    cases(
        "",
        &[
            ("", Public),
            (r#"principal = ("*")"#, Public),
            (r#"principal = "s3.amazonaws.com""#, Restricted),
            (r#"principal = "012345678901""#, Restricted),
            ("principal = var.allow_from", Unchecked("principal")),
            (r#"principal = """#, Unchecked("principal")),
            (r#"principal = " * ""#, Unchecked("principal")),
            (
                r#"principal = "arn:aws:iam::012345678901:role/*""#,
                Unchecked("principal"),
            ),
            (r#"source_arn = """#, Public),
            (r#"source_account = """#, Unchecked("source_account")),
            (r#"principal_org_id = """#, Public),
            (
                "source_arn = null\nsource_account = null\nprincipal_org_id = null",
                Public,
            ),
            (r#"source_account = "012345678901""#, Restricted),
            (r#"principal_org_id = "o-0123456789""#, Restricted),
            (
                r#"source_account = "not-an-id!""#,
                Unchecked("source_account"),
            ),
            (
                r#"principal_org_id = "o-short""#,
                Unchecked("principal_org_id"),
            ),
            (
                "source_account = var.account_id",
                Unchecked("source_account"),
            ),
            (
                r#"source_account = "${var.account_prefix}123456""#,
                Unchecked("source_account"),
            ),
            (
                r#"source_account = trimspace(local.owner)"#,
                Unchecked("source_account"),
            ),
            (
                r#"source_arn = "arn:aws:s3:::${var.bucket}""#,
                Unchecked("source_arn"),
            ),
            (
                r#"source_arn = "arn:aws:events:us-east-1:012345678901:${var.resource}""#,
                Unchecked("source_arn"),
            ),
            (
                r#"source_arn = "arn:aws:s3:::bucket-$${policy_variable}""#,
                Unchecked("source_arn"),
            ),
            (
                "source_arn = var.wild ? null : local.arn",
                Unchecked("source_arn"),
            ),
            ("source_arn = false", Unchecked("source_arn")),
            (
                "source_arn = \"arn:aws:s3:::*\"\nsource_account = var.account_id",
                Unchecked("source_account"),
            ),
            (
                "source_arn = \"arn:aws:s3:::*\"\nsource_account = \"012345678901\"",
                Restricted,
            ),
            (
                "source_arn = var.arn\nprincipal_org_id = \"o-0123456789\"",
                Unchecked("source_arn"),
            ),
            (r#"function_url_auth_type = "NONE""#, Public),
            (
                r#"function_url_auth_type = "AWS_IAM""#,
                Unchecked("function_url_auth_type"),
            ),
            (
                "function_url_auth_type = var.authorization",
                Unchecked("function_url_auth_type"),
            ),
            (
                r#"function_url_auth_type = """#,
                Unchecked("function_url_auth_type"),
            ),
            ("invoked_via_function_url = false", Public),
            (
                "invoked_via_function_url = true",
                Unchecked("invoked_via_function_url"),
            ),
            (
                "event_source_token = var.token",
                Unchecked("event_source_token"),
            ),
            (
                "source_account = \"012345678901\"\nfunction_url_auth_type = var.authorization",
                Unchecked("function_url_auth_type"),
            ),
        ],
    );
}

#[test]
fn leaves_ambiguous_permission_declarations_unchecked() {
    cases(
        "",
        &[
            ("count = 0", Unchecked("count")),
            ("for_each = {}", Unchecked("for_each")),
            ("provider = aws.alias", Unchecked("provider")),
        ],
    );
    cases(
        r#"resource "aws_lambda_permission" "invoke" {}"#,
        &[("", Unchecked("resource"))],
    );
}

#[test]
fn leaves_permissions_with_lifecycle_rules_unchecked() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "permission.tf",
        r#"resource "aws_lambda_permission" "invoke" {
  action = "lambda:InvokeFunction"
  function_name = "sample-function"
  principal = "*"
  source_arn = "arn:aws:s3:::team-*"
  lifecycle {
    ignore_changes = [source_arn]
  }
}
"#,
    );
    let (exit, result) = scan(dir.path(), &["permission.tf"], "--json");
    assert_eq!(exit, 0, "{result}");
    assert_eq!(result["status"], "incomplete", "{result}");
    assert_eq!(result["errors"], json!([]), "{result}");
    assert_eq!(result["findings"], json!([]), "{result}");
    assert_unchecked(
        &result,
        &[
            (OBJECT, "lifecycle"),
            (&format!("{OBJECT}.lifecycle"), "lifecycle"),
        ],
    );
}
