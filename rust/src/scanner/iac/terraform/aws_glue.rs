//! Glue has separate switches for stored metadata, passwords returned to
//! callers, job progress and logs. An encryption key alone enables none of them.
use super::{
    direct_resource_attribute, label, resource_context,
    s3::{Assessment, Match},
    setting, unparen, Block, Body, Resources, Span, Unchecked,
};

const CATALOG: &str = "aws_glue_data_catalog_encryption_settings";
const JOB: &str = "aws_glue_security_configuration";
const PASSWORD: (&str, &str) = (
    "tf-aws-glue-readable-password",
    "allows Glue to return readable connection passwords. Someone who can read the connection could copy its password. Set return_connection_password_encrypted to true and give only the intended jobs access to the key.",
);
const METADATA: (&str, &str) = (
    "tf-aws-glue-catalog-encryption-disabled",
    "turns off encryption for stored Glue catalog data. A copy could reveal table and connection details. Enable encryption at rest for the catalog and select a key.",
);
const LOGS: (&str, &str) = (
    "tf-aws-glue-log-encryption-disabled",
    "leaves Glue logs without encryption under a key you control. Someone with access to the logs could read them without permission to use your key. Enable log encryption in the Glue security configuration and select a key.",
);
const BOOKMARKS: (&str, &str) = (
    "tf-aws-glue-bookmark-encryption-disabled",
    "leaves saved Glue job progress unencrypted. A copy could reveal where private data is stored. Enable encryption for job bookmarks and select a key.",
);
pub(super) const RULES: [(&str, &str); 4] = [PASSWORD, METADATA, LOGS, BOOKMARKS];

pub(super) fn supports(kind: &str) -> bool {
    matches!(kind, CATALOG | JOB)
}

fn required<'a>(body: &'a Body, key: &'static str) -> Result<&'a Block, Unchecked> {
    let err = (key, "expected one literal Glue settings block");
    let mut items = body.blocks().filter(|b| b.ident.as_str() == key);
    let item = items.next().ok_or(err)?;
    if !item.labels.is_empty()
        || items.next().is_some()
        || setting(body, key)?.is_some()
        || body
            .blocks()
            .any(|b| b.ident.as_str() == "dynamic" && label(b, 0) == Some(key))
    {
        return Err(err);
    }
    Ok(item)
}

struct Control {
    block: &'static str,
    key: &'static str,
    encrypted_mode: Option<&'static str>,
    rule: (&'static str, &'static str),
}

const JOB_CONTROLS: [Control; 2] = [
    Control {
        block: "cloudwatch_encryption",
        key: "cloudwatch_encryption_mode",
        encrypted_mode: Some("SSE-KMS"),
        rule: LOGS,
    },
    Control {
        block: "job_bookmarks_encryption",
        key: "job_bookmarks_encryption_mode",
        encrypted_mode: Some("CSE-KMS"),
        rule: BOOKMARKS,
    },
];
const CATALOG_CONTROLS: [Control; 2] = [
    Control {
        block: "connection_password_encryption",
        key: "return_connection_password_encrypted",
        encrypted_mode: None,
        rule: PASSWORD,
    },
    Control {
        block: "encryption_at_rest",
        key: "catalog_encryption_mode",
        encrypted_mode: Some("SSE-KMS"),
        rule: METADATA,
    },
];

fn check_control(parent: &Body, control: &Control, job: bool) -> Result<Option<Match>, Unchecked> {
    let block = required(parent, control.block)?;
    let body = &block.body;
    let key = control.key;
    let err = (key, "expected a supported literal Glue encryption setting");
    if body.blocks().next().is_some() {
        return Err(err);
    }
    let mut span = block.span();
    let value = match setting(body, key)? {
        None if job => "unset", // Both optional job modes default to DISABLED.
        None => return Err(err),
        Some(attr) => {
            span = attr.span();
            let v = unparen(&attr.value);
            if let Some(encrypted) = control.encrypted_mode {
                let mode = v.as_str().ok_or(err)?;
                if mode == encrypted {
                    return if job {
                        key_check(body, "kms_key_arn", true)
                    } else {
                        key_check(body, "sse_aws_kms_key_id", false)
                    };
                }
                if mode != "DISABLED" {
                    return Err(err);
                }
                mode
            } else {
                if v.as_bool().ok_or(err)? {
                    return key_check(body, "aws_kms_key_id", false);
                }
                "false"
            }
        }
    };
    Ok(Some(Match {
        rule: control.rule,
        attribute: key,
        span: span.ok_or(err)?,
        identity: value.to_owned(),
    }))
}

fn key_check(body: &Body, key: &'static str, required: bool) -> Result<Option<Match>, Unchecked> {
    match setting(body, key)? {
        None if !required => Ok(None),
        Some(attr)
            if matches!(
                direct_resource_attribute(&attr.value),
                Some(("aws_kms_key", _, "arn"))
            ) =>
        {
            Ok(None)
        }
        Some(attr)
            if unparen(&attr.value).as_str().is_some_and(|v| {
                v.starts_with("arn:") && super::iam_resource::kms_key_id_or_arn(v)
            }) =>
        {
            Ok(None)
        }
        _ => Err((
            key,
            "expected a KMS key ARN or a direct reference to an AWS KMS key ARN",
        )),
    }
}

pub(super) fn check<'a>(
    block: &'a Block,
    address: (&str, &str),
    aws: bool,
    resources: &Resources<'_>,
) -> Result<Assessment<'a>, Unchecked> {
    resource_context(block, address, aws, resources)?;
    if block.body.blocks().any(|b| b.ident.as_str() == "lifecycle") {
        return Err(("lifecycle", "Glue lifecycle settings were not evaluated"));
    }
    let job = address.0 == JOB;
    let (nested, controls) = if job {
        ("encryption_configuration", &JOB_CONTROLS)
    } else {
        ("data_catalog_encryption_settings", &CATALOG_CONTROLS)
    };
    let parent = required(&block.body, nested)?;
    let mut result = Assessment {
        consumed: Some(parent),
        ..Default::default()
    };
    for block in parent.body.blocks() {
        let name = block.ident.as_str();
        let known = controls.iter().any(|control| control.block == name);
        if !(known || job && name == "s3_encryption") {
            result
                .unchecked
                .insert((nested, "unrecognized Glue encryption block"));
        }
    }
    for control in controls {
        match check_control(&parent.body, control, job) {
            Ok(Some(hit)) => result.matches.push(hit),
            Ok(None) => {}
            Err(reason) => {
                result.unchecked.insert(reason);
            }
        }
    }
    if job {
        let s3 = required(&parent.body, "s3_encryption")
            .and_then(|b| setting(&b.body, "s3_encryption_mode"));
        if !matches!(s3, Ok(Some(a)) if unparen(&a.value).as_str() == Some("SSE-S3")) {
            result.unchecked.insert((
                "s3_encryption",
                "bucket encryption and key settings were not evaluated",
            ));
        }
    }
    Ok(result)
}
