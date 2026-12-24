use super::{
    direct_resource_attribute, setting, unexpanded_default_resource, unparen, MatchedSetting,
    Resources, Unchecked,
};
use hcl_edit::{expr::Expression, structure::Body};
use regex::Regex;
use std::sync::LazyLock;

static SOURCE_ARN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\Aarn:aws(?:-[a-z]+)*:([a-z0-9-]+):((?:[a-z]{2}(?:-[a-z]+)+-[0-9]+)?):([0-9]{12})?:([^\s${}]+)\z",
    )
    .unwrap()
});

pub(super) fn check<'a>(
    body: &'a Body,
    resources: &Resources<'_>,
) -> Result<Option<MatchedSetting<'a>>, Unchecked> {
    let principal = setting(body, "principal")?.ok_or(("principal", "expected a principal"))?;
    let value = unparen(&principal.value)
        .as_str()
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_whitespace))
        .ok_or(("principal", "expected a literal principal"))?;
    if value != "*" {
        return if value.contains(['*', '?', '$', '{', '}']) {
            Err(("principal", "unsupported principal pattern"))
        } else {
            Ok(None)
        };
    }

    let mut restricted = false;
    for (key, allow_empty, valid) in [
        ("source_account", false, account_id as fn(&str) -> bool),
        ("principal_org_id", true, organization_id),
    ] {
        if let Some(expr) = optional(body, key)? {
            if allow_empty && expr.as_str() == Some("") {
                continue;
            }
            if !expr.as_str().is_some_and(valid) {
                return Err((key, "expected a fixed AWS identifier"));
            }
            restricted = true;
        }
    }
    if let Some(expr) = optional(body, "source_arn")?.filter(|expr| expr.as_str() != Some("")) {
        restricted |= if let Some(value) = expr.as_str() {
            fixed_source(value).ok_or(("source_arn", "unsupported Lambda source ARN"))?
        } else {
            arn_reference(expr, resources).ok_or((
                "source_arn",
                "expected a literal ARN or a supported resource ARN reference",
            ))?;
            true
        };
    }
    if optional(body, "event_source_token")?.is_some() {
        return Err((
            "event_source_token",
            "token-constrained Lambda permissions are not yet checked",
        ));
    }
    if let Some(expr) = optional(body, "function_url_auth_type")? {
        if expr.as_str() != Some("NONE") {
            return Err((
                "function_url_auth_type",
                "expected explicit NONE URL authorization",
            ));
        }
    }
    if let Some(expr) = optional(body, "invoked_via_function_url")? {
        if expr.as_bool() != Some(false) {
            return Err((
                "invoked_via_function_url",
                "URL-only invocation depends on the function URL configuration",
            ));
        }
    }
    if body
        .blocks()
        .any(|block| block.ident.as_str() == "lifecycle")
    {
        return Err((
            "lifecycle",
            "Lambda permission lifecycle settings are not yet checked",
        ));
    }
    Ok((!restricted).then_some(MatchedSetting {
        attribute: principal,
        fingerprint_value: value.into(),
        message: None,
        baseline_eligible: true,
    }))
}

fn optional<'a>(body: &'a Body, key: &'static str) -> Result<Option<&'a Expression>, Unchecked> {
    Ok(setting(body, key)?
        .map(|attribute| unparen(&attribute.value))
        .filter(|expression| !expression.is_null()))
}

fn account_id(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn organization_id(value: &str) -> bool {
    value.strip_prefix("o-").is_some_and(|id| {
        (10..=32).contains(&id.len())
            && id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    })
}

fn fixed_source(value: &str) -> Option<bool> {
    let arn = SOURCE_ARN.captures(value)?;
    if &arn[1] != "s3" {
        return arn.get(3).map(|_| true);
    }
    if !arn[2].is_empty() || arn.get(3).is_some() {
        return None;
    }
    // S3 supplies a bucket ARN when invoking Lambda.
    let bucket = &arn[4];
    if bucket.contains('/') {
        return None;
    }
    if bucket.is_empty()
        || !bucket.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-*?".contains(&byte)
        })
    {
        return None;
    }
    if bucket.contains(['*', '?']) {
        return Some(false);
    }
    let endpoints = [bucket.as_bytes().first()?, bucket.as_bytes().last()?];
    ((3..=63).contains(&bucket.len())
        && endpoints.into_iter().all(u8::is_ascii_alphanumeric)
        && !bucket.contains("..")
        && bucket.parse::<std::net::Ipv4Addr>().is_err())
    .then_some(true)
}

fn arn_reference(expression: &Expression, resources: &Resources<'_>) -> Option<()> {
    let (kind, name, attribute) = direct_resource_attribute(expression)?;
    // Only attributes whose provider schema guarantees a bucket or account in the ARN.
    if !matches!(
        (kind, attribute),
        ("aws_s3_bucket" | "aws_sns_topic" | "aws_sqs_queue", "arn")
            | (
                "aws_api_gateway_rest_api" | "aws_apigatewayv2_api",
                "execution_arn"
            )
    ) {
        return None;
    }
    unexpanded_default_resource(resources, kind, name).map(|_| ())
}
