//! SNS needs an explicit key. SQS can also use service-managed encryption,
//! and an omitted queue switch can be computed from an existing queue.
use super::{
    encryption::{rule, Spot},
    iam_resource::kms_key_id_or_arn,
    setting, unparen, Body, Rule, Unchecked,
};

const TOPIC: &str = "aws_sns_topic";
const QUEUE: &str = "aws_sqs_queue";
const KEY: &str = "kms_master_key_id";
const MANAGED: &str = "sqs_managed_sse_enabled";

const SNS: Rule = rule(
    "tf-aws-sns-not-encrypted",
    "does not set a KMS key. AWS encrypts the disk by default, but SNS does not encrypt messages separately before storage. Set kms_master_key_id to enable message encryption.",
    &[TOPIC],
);
const SQS: Rule = rule(
    "tf-aws-sqs-not-encrypted",
    "disables SQS-managed encryption without a KMS key. AWS encrypts the disk by default, but SQS does not encrypt messages separately before storage. Set sqs_managed_sse_enabled = true, or remove sqs_managed_sse_enabled and choose a KMS key with kms_master_key_id.",
    &[QUEUE],
);

pub(super) const RULES: [&Rule; 2] = [&SNS, &SQS];

pub(super) fn supports(kind: &str) -> bool {
    matches!(kind, TOPIC | QUEUE)
}

fn valid_key(kind: &str, value: &str) -> bool {
    if value.starts_with("alias/aws/") {
        return (kind == TOPIC && value == "alias/aws/sns")
            || (kind == QUEUE && value == "alias/aws/sqs");
    }
    kms_key_id_or_arn(value)
        || value.strip_prefix("alias/").is_some_and(|alias| {
            !alias.is_empty()
                && value.len() <= 256
                && alias
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'/'))
        })
}

pub(super) fn check<'a>(
    kind: &str,
    body: &'a Body,
) -> Result<Option<(&'static Rule, Spot<'a>)>, Unchecked> {
    if body.blocks().any(|b| b.ident.as_str() == "lifecycle") {
        return Err(("lifecycle", "message encryption settings may be ignored"));
    }
    let key = setting(body, KEY)?;
    if kind == QUEUE {
        if let Some(flag) = setting(body, MANAGED)? {
            if key.is_some() {
                return Err((KEY, "expected only one queue encryption option"));
            }
            return match unparen(&flag.value).as_bool() {
                Some(true) => Ok(None),
                Some(false) => Ok(Some((&SQS, Spot::Setting(flag)))),
                None => Err((MANAGED, "expected an explicit queue encryption switch")),
            };
        }
    }
    match key {
        Some(attr) => match unparen(&attr.value).as_str() {
            Some("") if kind == TOPIC => Ok(Some((&SNS, Spot::Setting(attr)))),
            Some(value) if valid_key(kind, value) => Ok(None),
            _ => Err((KEY, "expected a literal encryption key ID, ARN or alias")),
        },
        None if kind == TOPIC => Ok(Some((&SNS, Spot::Missing(KEY)))),
        None => Err((MANAGED, "the queue may use service-managed encryption")),
    }
}
