//! AWS stream encryption. Defaults differ between Kinesis, direct Firehose
//! delivery, and MSK connections. A key setting alone never proves encryption.
use super::{
    iam_resource::kms_key_id_or_arn,
    resource_context,
    s3::{Assessment, Match},
    setting, single_block, unparen, Block, Body, Resources, Span, Unchecked,
};

const KINESIS: (&str, &str) = (
    "tf-aws-kinesis-not-encrypted",
    "does not request encryption for stored stream records. Someone with a copy could read them. Turn on stream encryption and select the default Kinesis key or a key you manage.",
);
const FIREHOSE: (&str, &str) = (
    "tf-aws-firehose-not-encrypted",
    "does not request encryption for records waiting for delivery. Someone with a copy could read them. Turn on server-side encryption for the delivery stream.",
);
const CLIENT: (&str, &str) = (
    "tf-aws-msk-client-plaintext",
    "allows apps to send messages over an unencrypted connection. Someone on the network could read them. Switch the apps to encrypted connections and require TLS for client traffic.",
);
const INTERNAL: (&str, &str) = (
    "tf-aws-msk-internal-plaintext",
    "turns off encryption between servers in this cluster. Someone on the network could read the messages. Plan a migration to a cluster with encryption between servers enabled.",
);

pub(super) const RULES: [(&str, &str); 4] = [KINESIS, FIREHOSE, CLIENT, INTERNAL];

const STREAM: &str = "aws_kinesis_stream";
const DELIVERY: &str = "aws_kinesis_firehose_delivery_stream";
const CLUSTER: &str = "aws_msk_cluster";

pub(super) fn supports(kind: &str) -> bool {
    matches!(kind, STREAM | DELIVERY | CLUSTER)
}

pub(super) fn check<'a>(
    block: &'a Block,
    address: (&str, &str),
    aws: bool,
    resources: &Resources<'_>,
) -> Result<Assessment<'a>, Unchecked> {
    resource_context(block, address, aws, resources)?;
    let mut result = Assessment::default();
    match address.0 {
        STREAM => stream(block, &mut result)?,
        DELIVERY => delivery(block, &mut result)?,
        CLUSTER => cluster(&block.body, &mut result)?,
        _ => unreachable!("checked stream resource"),
    }
    Ok(result)
}

fn finding(
    rule: (&'static str, &'static str),
    key: &'static str,
    at: &impl Span,
    value: &str,
) -> Match {
    Match {
        rule,
        attribute: key,
        span: at.span().expect("parsed Terraform has source spans"),
        identity: value.to_owned(),
    }
}

fn stream(block: &Block, result: &mut Assessment<'_>) -> Result<(), Unchecked> {
    const MODE: &str = "encryption_type";
    let key = setting(&block.body, "kms_key_id")?;
    let disabled = match setting(&block.body, MODE)? {
        None => finding(KINESIS, MODE, block, "unset"),
        Some(attr) if unparen(&attr.value).as_str() == Some("NONE") => {
            finding(KINESIS, MODE, attr, "NONE")
        }
        Some(attr) if unparen(&attr.value).as_str() == Some("KMS") => {
            if key
                .and_then(|a| unparen(&a.value).as_str())
                .is_some_and(|s| s == "alias/aws/kinesis" || kms_key_id_or_arn(s))
            {
                return Ok(());
            }
            return Err(("kms_key_id", "expected a literal stream encryption key"));
        }
        _ => return Err((MODE, "expected NONE or KMS")),
    };
    if key.is_some() {
        return Err((
            "kms_key_id",
            "a key is set without an encryption mode that uses it",
        ));
    }
    result.matches.push(disabled);
    Ok(())
}

fn delivery<'a>(block: &'a Block, result: &mut Assessment<'a>) -> Result<(), Unchecked> {
    // The provider forbids server_side_encryption with either source.
    for source in ["kinesis_source_configuration", "msk_source_configuration"] {
        if single_block(&block.body, source)?.is_some() {
            return Err((source, "check the source stream's encryption separately"));
        }
    }
    const SSE: &str = "server_side_encryption";
    let Some(sse) = single_block(&block.body, SSE)? else {
        result.matches.push(finding(FIREHOSE, SSE, block, "unset"));
        return Ok(());
    };
    let body = &sse.body;
    if body.blocks().next().is_some() {
        return Err((SSE, "unexpected nested encryption settings"));
    }
    result.consumed = Some(sse);
    let enabled = setting(body, "enabled")?;
    let key = setting(body, "key_arn")?;
    match setting(body, "key_type")?.map(|a| unparen(&a.value).as_str()) {
        Some(Some("CUSTOMER_MANAGED_CMK")) => {
            if !key.is_some_and(|a| {
                unparen(&a.value)
                    .as_str()
                    .is_some_and(|s| s.starts_with("arn:") && kms_key_id_or_arn(s))
            }) {
                return Err(("key_arn", "expected a literal customer key address"));
            }
        }
        None | Some(Some("AWS_OWNED_CMK")) if key.is_some() => {
            return Err((
                "key_arn",
                "an AWS-owned key does not take a customer key address",
            ));
        }
        None | Some(Some("AWS_OWNED_CMK")) => {}
        _ => return Err(("key_type", "expected an AWS-owned or customer-managed key")),
    }
    match enabled {
        None => result
            .matches
            .push(finding(FIREHOSE, SSE, sse, "enabled:unset")),
        Some(attr) => match unparen(&attr.value).as_bool() {
            Some(true) => {}
            Some(false) => result
                .matches
                .push(finding(FIREHOSE, "enabled", attr, "false")),
            None => return Err(("enabled", "expected a literal encryption flag")),
        },
    }
    Ok(())
}

fn cluster<'a>(body: &'a Body, result: &mut Assessment<'a>) -> Result<(), Unchecked> {
    // Both connections are encrypted by default. Check the two overrides independently.
    let Some(info) = single_block(body, "encryption_info")? else {
        return Ok(());
    };
    let transit = single_block(&info.body, "encryption_in_transit")?;
    if info
        .body
        .blocks()
        .any(|b| b.ident.as_str() != "encryption_in_transit")
        || transit.is_some_and(|b| b.body.blocks().next().is_some())
    {
        return Err(("encryption_info", "unexpected nested encryption settings"));
    }
    result.consumed = Some(info);
    let Some(transit) = transit else {
        return Ok(());
    };
    if let Some(attr) = setting(&transit.body, "client_broker")? {
        match unparen(&attr.value).as_str() {
            Some(mode @ ("PLAINTEXT" | "TLS_PLAINTEXT")) => {
                result
                    .matches
                    .push(finding(CLIENT, "client_broker", attr, mode))
            }
            Some("TLS") => {}
            _ => {
                result.unchecked.insert((
                    "client_broker",
                    "expected a supported client connection mode",
                ));
            }
        }
    }
    if let Some(attr) = setting(&transit.body, "in_cluster")? {
        match unparen(&attr.value).as_bool() {
            Some(false) => result
                .matches
                .push(finding(INTERNAL, "in_cluster", attr, "false")),
            Some(true) => {}
            None => {
                result
                    .unchecked
                    .insert(("in_cluster", "expected a literal encryption flag"));
            }
        }
    }
    Ok(())
}
