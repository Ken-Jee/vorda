//! Report the literal request, without inferring the deployed service state.
use super::{
    direct_resource_attribute, json, label, setting, single_block, unexpanded_default_resource,
    unparen, Attribute, Body, Resources, Unchecked,
};
use std::collections::BTreeMap;

type Rule = (&'static str, &'static str);
const DETECTOR: Rule = (
    "tf-aws-guardduty-suspended",
    "This configuration suspends GuardDuty monitoring for the detector.",
);
const EBS: Rule = (
    "tf-aws-ebs-default-encryption-disabled",
    "This configuration turns off EBS encryption by default in this region.",
);
const PROTOCOLS: Rule = (
    "tf-aws-elb-legacy-protocols",
    "This Classic ELB policy enables legacy protocols",
);
const CIPHER: Rule = (
    "tf-aws-elb-3des",
    "This Classic ELB policy enables 3DES ciphers",
);
// Custom policy names from the Classic ELB SSL ciphers list, separate from
// the back-end cipher suite. https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-ssl-security-policy.html
const TRIPLE_DES: &[&str] = &[
    "ADH-DES-CBC3-SHA",
    "DES-CBC3-MD5",
    "DES-CBC3-SHA",
    "EDH-DSS-DES-CBC3-SHA",
    "EDH-RSA-DES-CBC3-SHA",
    "KRB5-DES-CBC3-MD5",
    "KRB5-DES-CBC3-SHA",
    "PSK-3DES-EDE-CBC-SHA",
];

fn uncovered(name: &str) -> bool {
    !TRIPLE_DES.contains(&name)
        && (name == "Protocol-SSLv2"
            || name.split(['-', '_']).any(|part| {
                matches!(
                    part,
                    "EXP"
                        | "EXPORT"
                        | "ADH"
                        | "anon"
                        | "NULL"
                        | "RC2"
                        | "RC4"
                        | "ARCFOUR"
                        | "DES"
                        | "3DES"
                        | "IDEA"
                        | "SEED"
                        | "MD5"
                )
            }))
}

const VERSION: Rule = (
    "tf-aws-s3-versioning-off",
    "This bucket’s versioning status is set to",
);
const API: Rule = (
    "tf-aws-api-gateway-tls-1-0",
    "This API Gateway domain requests the TLS 1.0 security policy.",
);
const VIEWER: Rule = (
    "tf-aws-cloudfront-sslv3",
    "This distribution requests SSLv3 as its minimum viewer protocol.",
);
pub(super) const RULES: [Rule; 7] = [DETECTOR, EBS, PROTOCOLS, CIPHER, VERSION, API, VIEWER];

pub(super) struct Hit<'a> {
    pub id: &'static str,
    pub severity: &'static str,
    pub message: String,
    pub attr: &'a Attribute,
    pub identity: String,
}

fn attr<'a>(body: &'a Body, key: &'static str) -> Option<&'a Attribute> {
    if body.blocks().any(|b| {
        b.ident.as_str() == key || (b.ident.as_str() == "dynamic" && label(b, 0) == Some(key))
    }) {
        return None;
    }
    setting(body, key).ok()?
}

fn text<'a>(body: &'a Body, key: &'static str) -> Option<&'a str> {
    unparen(&attr(body, key)?.value)
        .as_str()
        .filter(|s| !s.is_empty() && !s.contains(char::is_whitespace))
}

fn target<'a>(body: &'a Body, key: &'static str, resources: &Resources<'a>) -> Option<&'a str> {
    if let Some(name) = text(body, key) {
        return Some(name);
    }
    let (kind, name, field) = direct_resource_attribute(&attr(body, key)?.value)?;
    let (key, prefix) = match (key, kind, field) {
        ("bucket", "aws_s3_bucket", "id" | "bucket") => ("bucket", "bucket_prefix"),
        ("load_balancer_name", "aws_elb", "name") => ("name", "name_prefix"),
        _ => return None,
    };
    let source = unexpanded_default_resource(resources, kind, name)?;
    if source.get_attribute(prefix).is_some()
        || source.get_attribute("region").is_some()
        || body.get_attribute("region").is_some()
    {
        return None;
    }
    text(source, key)
}

pub(super) fn checked_block(kind: &str, block: &str) -> bool {
    matches!(
        (kind, block),
        ("aws_s3_bucket_versioning", "versioning_configuration")
            | ("aws_load_balancer_policy", "policy_attribute")
            | ("aws_cloudfront_distribution", "viewer_certificate")
    )
}

pub(super) fn supports(kind: &str) -> bool {
    matches!(
        kind,
        "aws_guardduty_detector"
            | "aws_ebs_encryption_by_default"
            | "aws_s3_bucket_versioning"
            | "aws_api_gateway_domain_name"
            | "aws_load_balancer_policy"
            | "aws_cloudfront_distribution"
    )
}

pub(super) fn check<'a>(
    kind: &str,
    body: &'a Body,
    resources: &Resources<'a>,
    region: &str,
) -> Option<(Vec<Hit<'a>>, Option<Unchecked>)> {
    let mut gap = None;
    let mut hits = Vec::new();
    let mut report =
        |rule: Rule, attr: &'a Attribute, message: String, value: serde_json::Value| {
            hits.push(Hit {
                id: rule.0,
                severity: if rule == VERSION { "medium" } else { "high" },
                attr,
                message,
                identity: json!([region, value]).to_string(),
            });
        };
    match kind {
        "aws_guardduty_detector" | "aws_ebs_encryption_by_default" => {
            let (rule, key) = if kind == "aws_guardduty_detector" {
                (DETECTOR, "enable")
            } else {
                (EBS, "enabled")
            };
            let flag = attr(body, key)?;
            if !unparen(&flag.value).as_bool()? {
                report(rule, flag, rule.1.into(), json!(false));
            }
        }
        "aws_api_gateway_domain_name" => {
            let domain = text(body, "domain_name")?;
            let policy = attr(body, "security_policy")?;
            if unparen(&policy.value).as_str()? == "TLS_1_0" {
                report(API, policy, API.1.into(), json!([domain, "TLS_1_0"]));
            }
        }
        "aws_s3_bucket_versioning" => {
            let bucket = target(body, "bucket", resources)?;
            let config = &single_block(body, "versioning_configuration").ok()??.body;
            let status = attr(config, "status")?;
            let value = unparen(&status.value).as_str()?;
            if matches!(value, "Disabled" | "Suspended") {
                report(
                    VERSION,
                    status,
                    format!("{} {value}.", VERSION.1),
                    json!([bucket, value]),
                );
            }
        }
        "aws_load_balancer_policy" => {
            if text(body, "policy_type_name")? != "SSLNegotiationPolicyType" {
                return None;
            }
            let lb = target(body, "load_balancer_name", resources)?;
            let name = text(body, "policy_name")?;
            let enabled = policy_attributes(body)?;
            if enabled.keys().any(|key| uncovered(key)) {
                gap = Some((
                    "policy_attribute",
                    "an enabled legacy ELB option is not yet checked",
                ));
            }
            // The map orders each set independently of declaration order.
            for (rule, names) in [
                (CIPHER, TRIPLE_DES),
                (
                    PROTOCOLS,
                    &["Protocol-SSLv3", "Protocol-TLSv1", "Protocol-TLSv1.1"][..],
                ),
            ] {
                let selected: Vec<_> = enabled
                    .keys()
                    .copied()
                    .filter(|key| names.contains(key))
                    .collect();
                if let Some(first) = selected.first() {
                    report(
                        rule,
                        enabled[first],
                        format!("{} {}.", rule.1, selected.join(", ")),
                        json!([lb, name, selected]),
                    );
                }
            }
        }
        "aws_cloudfront_distribution" => {
            let viewer = &single_block(body, "viewer_certificate").ok()??.body;
            let version = attr(viewer, "minimum_protocol_version")?;
            let protocol = unparen(&version.value).as_str()?;
            if matches!(protocol, "TLSv1" | "TLSv1_2016" | "TLSv1.1_2016") {
                gap = Some((
                    "minimum_protocol_version",
                    "this legacy CloudFront viewer policy is not yet checked",
                ));
            } else if protocol == "SSLv3" {
                let certificate = custom_certificate(viewer)?;
                report(
                    VIEWER,
                    version,
                    VIEWER.1.into(),
                    json!([certificate, "vip", "SSLv3"]),
                );
            }
        }
        _ => return None,
    }
    Some((hits, gap))
}

fn policy_attributes(body: &Body) -> Option<BTreeMap<&str, &Attribute>> {
    if body.get_attribute("policy_attribute").is_some() {
        return None;
    }
    let mut entries = BTreeMap::new();
    for block in body.blocks() {
        if block.ident.as_str() == "dynamic" && label(block, 0) == Some("policy_attribute") {
            return None;
        }
        if block.ident.as_str() != "policy_attribute" {
            continue;
        }
        if !block.labels.is_empty() || block.body.blocks().next().is_some() {
            return None;
        }
        let name = text(&block.body, "name")?;
        if name == "Reference-Security-Policy" {
            return None;
        }
        let value = attr(&block.body, "value")?;
        let expr = unparen(&value.value);
        let enabled = match expr.as_str() {
            Some("true") => true,
            Some("false") => false,
            _ => expr.as_bool()?,
        };
        if entries.insert(name, (value, enabled)).is_some() {
            return None;
        }
    }
    Some(
        entries
            .into_iter()
            .filter_map(|(k, (v, on))| on.then_some((k, v)))
            .collect(),
    )
}

fn custom_certificate(body: &Body) -> Option<&str> {
    if body.blocks().next().is_some() || text(body, "ssl_support_method")? != "vip" {
        return None;
    }
    if let Some(flag) = setting(body, "cloudfront_default_certificate").ok()? {
        if unparen(&flag.value).as_bool()? {
            return None;
        }
    }
    match (
        setting(body, "iam_certificate_id").ok()?,
        setting(body, "acm_certificate_arn").ok()?,
    ) {
        (Some(_), None) => text(body, "iam_certificate_id").filter(|id| {
            id.starts_with("ASCA")
                && id.bytes().all(|c| c.is_ascii_alphanumeric())
                && (16..=128).contains(&id.len())
        }),
        (None, Some(_)) => {
            static ACM: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
                regex::Regex::new(r"\Aarn:aws:acm:us-east-1:[0-9]{12}:certificate/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z").unwrap()
            });
            text(body, "acm_certificate_arn").filter(|arn| ACM.is_match(arn))
        }
        _ => None,
    }
}
