//! aws_alb and aws_lb use the same schema. Request logs apply to application
//! load balancers. A network load balancer can log only TLS listeners.
use super::{
    direct_resource_attribute, label, resource_context,
    s3::{Assessment, Match},
    setting, unparen, Block, Resources, Span, Unchecked,
};

const PROTECTION: (&str, &str) = (
    "tf-aws-lb-deletion-unprotected",
    "does not turn on deletion protection. An accidental deletion could take the service offline. Enable deletion protection on this load balancer.",
);
const LOGS: (&str, &str) = (
    "tf-aws-alb-access-logs-disabled",
    "does not enable request logs for this load balancer. Investigators may have no record of who sent a request. Choose a log bucket and turn on access logging.",
);
pub(super) const RULES: [(&str, &str); 2] = [PROTECTION, LOGS];

pub(super) fn supports(kind: &str) -> bool {
    matches!(kind, "aws_alb" | "aws_lb")
}

pub(super) fn check<'a>(
    block: &'a Block,
    address: (&str, &str),
    aws: bool,
    resources: &Resources<'_>,
) -> Result<Assessment<'a>, Unchecked> {
    resource_context(block, address, aws, resources)?;
    if has_block(block, "load_balancer_type") {
        return Err((
            "load_balancer_type",
            "expected a literal load balancer type",
        ));
    }
    let application =
        match setting(&block.body, "load_balancer_type")?.map(|a| unparen(&a.value).as_str()) {
            None | Some(Some("application")) => true,
            Some(Some("network" | "gateway")) => false,
            _ => return Err(("load_balancer_type", "expected a known load balancer type")),
        };
    let mut result = Assessment::default();
    flag(&mut result, block, PROTECTION, "enable_deletion_protection");
    if application {
        match access_logs(block) {
            Ok(Some(logs)) => {
                result.consumed = Some(logs);
                flag(&mut result, logs, LOGS, "enabled");
            }
            Ok(None) => result.matches.push(Match {
                rule: LOGS,
                attribute: "access_logs",
                span: block.span().expect("parsed Terraform has source spans"),
                identity: "unset".into(),
            }),
            Err(reason) => {
                result.unchecked.insert(reason);
            }
        }
    }
    Ok(result)
}

// Both provider flags default to false. Unknown flags are independent gaps.
fn flag(
    result: &mut Assessment<'_>,
    block: &Block,
    rule: (&'static str, &'static str),
    key: &'static str,
) {
    if has_block(block, key) {
        result
            .unchecked
            .insert((key, "expected a literal true or false"));
        return;
    }
    let (span, value) = match setting(&block.body, key) {
        Ok(None) => (block.span(), "unset"),
        Ok(Some(attr)) if unparen(&attr.value).as_bool() == Some(false) => (attr.span(), "false"),
        Ok(Some(attr)) if unparen(&attr.value).as_bool() == Some(true) => return,
        _ => {
            result
                .unchecked
                .insert((key, "expected a literal true or false"));
            return;
        }
    };
    result.matches.push(Match {
        rule,
        attribute: key,
        span: span.expect("parsed Terraform has source spans"),
        identity: value.into(),
    });
}

fn has_block(block: &Block, key: &str) -> bool {
    block.body.blocks().any(|b| {
        b.ident.as_str() == key || (b.ident.as_str() == "dynamic" && label(b, 0) == Some(key))
    })
}

fn access_logs(block: &Block) -> Result<Option<&Block>, Unchecked> {
    const KEY: &str = "access_logs";
    let invalid = (
        KEY,
        "expected a single access logging block with a destination bucket",
    );
    let mut logs = block.body.blocks().filter(|b| b.ident.as_str() == KEY);
    let first = logs.next();
    if setting(&block.body, KEY)?.is_some()
        || logs.next().is_some()
        || block
            .body
            .blocks()
            .any(|b| b.ident.as_str() == "dynamic" && label(b, 0) == Some(KEY))
    {
        return Err(invalid);
    }
    let Some(first) = first else { return Ok(None) };
    if !first.labels.is_empty() || first.body.blocks().next().is_some() {
        return Err(invalid);
    }
    let bucket = unparen(&setting(&first.body, "bucket")?.ok_or(invalid)?.value);
    if bucket.as_str().is_none_or(|name| name.trim().is_empty())
        && !matches!(
            direct_resource_attribute(bucket),
            Some(("aws_s3_bucket", _, "id" | "bucket"))
        )
    {
        return Err(invalid);
    }
    Ok(Some(first))
}
