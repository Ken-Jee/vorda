use super::{
    aws_scope::{partition_for_region, valid_region, Providers},
    direct_resource_attribute,
    iam_attachment::configured_value,
    iam_document::{invalid_resource_sid, operands, Provenance, RECIPIENT_ARN},
    iam_identity::{finding, matches_action, valid_action},
    iam_trust::{
        bool_condition, caller_scope, condition_test, literal_text, narrowing_condition,
        principal_types, ConditionKind,
    },
    setting, unexpanded, unparen, Anchor, Check, Checked, Resources, Rule, Unchecked,
};
use hcl_edit::structure::Body;
use regex::Regex;
use serde_json::{json, Value};
use std::{collections::BTreeSet, sync::LazyLock};

const POLICY: &str = "policy";

pub(super) const ECR: Rule = Rule {
    id: "tf-aws-ecr-policy-public",
    message: "declares an ECR repository policy granting image access to a wildcard principal without a caller restriction",
    resources: &["aws_ecr_repository_policy"],
    anchor: Anchor::Attribute,
    check: Check::IamResource,
};
pub(super) const SQS: Rule = Rule {
    id: "tf-aws-sqs-policy-public",
    message: "declares an SQS queue policy granting message or queue access to a wildcard principal without a caller restriction",
    resources: &["aws_sqs_queue_policy", "aws_sqs_queue"],
    anchor: Anchor::Attribute,
    check: Check::IamResource,
};
pub(super) const SNS: Rule = Rule {
    id: "tf-aws-sns-policy-public",
    message: "declares an SNS topic policy granting publish or subscribe access to a wildcard principal without a caller restriction",
    resources: &["aws_sns_topic_policy", "aws_sns_topic"],
    anchor: Anchor::Attribute,
    check: Check::IamResource,
};
pub(super) const KMS: Rule = Rule {
    id: "tf-aws-kms-key-policy-public",
    message: "declares a KMS key policy granting cross-account key access to a wildcard principal without a caller restriction",
    resources: &["aws_kms_key_policy", "aws_kms_key"],
    anchor: Anchor::Attribute,
    check: Check::IamResource,
};

struct Service {
    namespace: &'static str,
    target_kind: &'static str,
    attachment_field: &'static str,
    target_fields: &'static [&'static str],
    identity_fields: &'static [(usize, &'static str)],
    actions: &'static [&'static str],
}

const SERVICES: [Service; 4] = [
    Service {
        namespace: "ecr",
        target_kind: "aws_ecr_repository",
        attachment_field: "repository",
        target_fields: &["name", "id"],
        identity_fields: &[(0, "name")],
        actions: &[
            "batchchecklayeravailability",
            "batchdeleteimage",
            "batchgetimage",
            "completelayerupload",
            "getdownloadurlforlayer",
            "initiatelayerupload",
            "putimage",
            "uploadlayerpart",
        ],
    },
    Service {
        namespace: "sqs",
        target_kind: "aws_sqs_queue",
        attachment_field: "queue_url",
        target_fields: &["id", "url"],
        identity_fields: &[(4, "name"), (5, "name_prefix")],
        actions: &[
            "changemessagevisibility",
            "deletemessage",
            "getqueueattributes",
            "getqueueurl",
            "purgequeue",
            "receivemessage",
            "sendmessage",
        ],
    },
    Service {
        namespace: "sns",
        target_kind: "aws_sns_topic",
        attachment_field: "arn",
        target_fields: &["arn", "id"],
        identity_fields: &[(4, "name"), (5, "name_prefix")],
        actions: &["publish", "subscribe"],
    },
    Service {
        namespace: "kms",
        target_kind: "aws_kms_key",
        attachment_field: "key_id",
        target_fields: &["id", "key_id", "arn"],
        identity_fields: &[(3, "arn")],
        actions: &["creategrant", "describekey", "listgrants", "revokegrant"],
    },
];

const TARGETS: [&str; 6] = [
    r"[a-z0-9][a-z0-9._/-]+",
    r"https://sqs[.][a-z0-9-]+[.]amazonaws[.]com(?:[.]cn)?/[0-9]{12}/[A-Za-z0-9_-]+(?:[.]fifo)?",
    r"arn:aws(?:-[a-z0-9-]+)?:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]+(?:[.]fifo)?",
    r"(?:arn:aws(?:-[a-z0-9-]+)?:kms:[a-z0-9-]+:[0-9]{12}:key/)?(?:mrk-[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})",
    r"[A-Za-z0-9_-]+(?:[.]fifo)?",
    r"[A-Za-z0-9_-]+",
];
static TARGET_PATTERNS: LazyLock<[Regex; 6]> =
    LazyLock::new(|| TARGETS.map(|pattern| Regex::new(&format!(r"\A{pattern}\z")).unwrap()));

/// The KMS target can be a key ID or a key ARN with a matching region and partition.
pub(super) fn kms_key_id_or_arn(value: &str) -> bool {
    TARGET_PATTERNS[3].is_match(value) && literal_region(3, value).is_some()
}

pub(super) fn check<'a, 'context>(
    rule: &'static Rule,
    body: &'a Body,
    (kind, name): (&str, &str),
    resources: &Resources<'context>,
    provenance: &Provenance<'_>,
    providers: &Providers<'context>,
) -> Result<Checked<'a>, Unchecked>
where
    'a: 'context,
{
    let index = match kind {
        "aws_ecr_repository_policy" => 0,
        "aws_sqs_queue_policy" | "aws_sqs_queue" => 1,
        "aws_sns_topic_policy" | "aws_sns_topic" => 2,
        "aws_kms_key_policy" | "aws_kms_key" => 3,
        _ => unreachable!("resource policy rule"),
    };
    let service = &SERVICES[index];
    let inline = kind == service.target_kind;
    let attribute = setting(body, POLICY)?;
    let attribute = if inline {
        let Some(attribute) = attribute.filter(|attribute| !unparen(&attribute.value).is_null())
        else {
            return Ok(Checked::default());
        };
        attribute
    } else {
        attribute.ok_or((POLICY, "expected a resource policy"))?
    };
    if body
        .blocks()
        .any(|block| block.ident.as_str() == "lifecycle")
        || (index == 0 && body.get_attribute("registry_id").is_some())
    {
        return Err((POLICY, "unsupported resource policy lifecycle or registry"));
    }
    let (reference, literal, declaration) = if inline {
        (Some((kind, name)), None, Some(body))
    } else {
        let key = service.attachment_field;
        let unresolved = (key, "expected a literal or direct local policy recipient");
        let target = setting(body, key)?.ok_or(unresolved)?;
        let expression = unparen(&target.value);
        if let Some(value) = expression
            .as_str()
            .filter(|value| TARGET_PATTERNS[index].is_match(value))
        {
            (None, Some(value), None)
        } else {
            let (kind, name, field) = direct_resource_attribute(expression).ok_or(unresolved)?;
            if kind != service.target_kind || !service.target_fields.contains(&field) {
                return Err(unresolved);
            }
            let target = resources
                .get(&(kind, name))
                .and_then(|target| *target)
                .ok_or(unresolved)?;
            unexpanded(target, (kind, name), resources).map_err(|_| unresolved)?;
            let declaration = &target.body;
            if declaration
                .blocks()
                .any(|block| block.ident.as_str() == "lifecycle")
            {
                return Err((key, "referenced policy recipient uses lifecycle settings"));
            }
            (Some((kind, name)), None, Some(declaration))
        }
    };
    // The region only matters to KMS detection: SM2 keys exist only in the China partition.
    let (recipient, region) =
        if let (Some((kind, name)), Some(declaration)) = (reference, declaration) {
            let field = if inline {
                POLICY
            } else {
                service.attachment_field
            };
            let unresolved = (field, "unresolved declared policy recipient identity");
            let mut identity = None;
            for &(pattern, key) in service.identity_fields {
                if let Some(value) = configured_value(declaration, key).map_err(|_| unresolved)? {
                    let value = value
                        .as_str()
                        .filter(|value| {
                            TARGET_PATTERNS[pattern].is_match(value)
                                && (key != "arn" || value.starts_with("arn:"))
                        })
                        .ok_or(unresolved)?;
                    if identity.replace((key, value)).is_some() {
                        return Err(unresolved);
                    }
                }
            }
            if index == 0 && identity.is_none() {
                return Err(unresolved);
            }
            let arn_region = match identity {
                Some(("arn", arn)) => literal_region(index, arn).ok_or(unresolved)?,
                _ => None,
            };
            (
                json!(["reference", kind, name, identity]),
                arn_region.or_else(|| providers.region(declaration)),
            )
        } else {
            let literal = literal.expect("literal policy recipient");
            literal_region(index, literal).ok_or((
                service.attachment_field,
                "the policy recipient ARN or queue URL has no valid region",
            ))?;
            // A literal recipient leaves no key declaration to read, so its region is not needed.
            (json!(["literal", service.target_kind, literal]), None)
        };
    let key_capabilities = if index == 3 {
        kms_capabilities(declaration, region)?
    } else {
        0
    };
    let literal_arn = literal.filter(|_| index == 2);
    let statements = provenance
        .resource_statements(&attribute.value, reference.filter(|_| index != 3))
        .map_err(|reason| (POLICY, reason))?;
    let mut public_actions = BTreeSet::new();
    let mut deny = false;
    let mut unchecked = None;
    for statement in statements {
        match statement.get("Effect").and_then(Value::as_str) {
            Some("Allow") if invalid_resource_sid(&statement) => {
                unchecked = Some((POLICY, "computed, invalid or duplicate resource policy Sid"));
            }
            Some("Allow") => {
                match service.public_actions(&statement, literal_arn, key_capabilities) {
                    Ok((exposed, partial)) => {
                        public_actions.extend(exposed);
                        if let Some(reason) = partial {
                            unchecked = Some((POLICY, reason));
                        }
                    }
                    Err(reason) => unchecked = Some((POLICY, reason)),
                }
            }
            Some("Deny") => {
                deny = true;
                unchecked = Some((POLICY, "Deny statements are not evaluated"));
            }
            _ => {
                return Err((
                    POLICY,
                    "unknown resource policy effect may constrain the grant",
                ))
            }
        }
    }
    if deny && !public_actions.is_empty() {
        return Err((
            POLICY,
            "Deny statements may constrain this public resource policy grant",
        ));
    }
    let mut finding = finding(
        (!public_actions.is_empty()).then_some(rule),
        attribute,
        json!([recipient, public_actions]),
    );
    // A public grant is always shown: no baseline entry can accept it.
    if let Some((_, setting)) = &mut finding {
        setting.baseline_eligible = false;
    }
    Ok(Checked {
        finding,
        unchecked: unchecked.into_iter().collect(),
        ..Default::default()
    })
}

/// The region a literal ARN or queue URL names, `Some(None)` for a plain name and `None` when the
/// ARN or URL is malformed.
fn literal_region(service: usize, target: &str) -> Option<Option<&str>> {
    if target.starts_with("arn:") {
        let mut parts = target.splitn(6, ':').skip(1);
        let partition = parts.next()?;
        let region = parts.nth(1).filter(|value| valid_region(value))?;
        return (partition == partition_for_region(region)).then_some(Some(region));
    }
    if service == 1 {
        let (host, _) = target.strip_prefix("https://sqs.")?.split_once('/')?;
        let (region, domain) = host.split_once('.')?;
        if !valid_region(region) {
            return None;
        }
        let china = partition_for_region(region) == "aws-cn";
        return (domain.ends_with(".cn") == china).then_some(Some(region));
    }
    Some(None)
}

const ENCRYPT: u16 = 1;
const SIGN: u16 = 2;
const MAC: u16 = 4;
const AGREE: u16 = 8;
const DATA_KEY: u16 = 16;
const PUBLIC_KEY: u16 = 32;
const DATA_PAIR: u16 = 64;
const ROTATION_STATUS: u16 = 128;
const ENCAPSULATION: u16 = 256;

const KMS_OPERATIONS: &[(&str, u16)] = &[
    ("decrypt", ENCRYPT),
    ("encrypt", ENCRYPT),
    ("reencryptfrom", ENCRYPT),
    ("reencryptto", ENCRYPT),
    ("sign", SIGN),
    ("verify", SIGN),
    ("generatemac", MAC),
    ("verifymac", MAC),
    ("derivesharedsecret", AGREE),
    ("generatedatakey", DATA_KEY),
    ("generatedatakeywithoutplaintext", DATA_KEY),
    ("generatedatakeypair", DATA_PAIR),
    ("generatedatakeypairwithoutplaintext", DATA_PAIR),
    ("getpublickey", PUBLIC_KEY),
    ("getkeyrotationstatus", ROTATION_STATUS),
    ("encapsulate", ENCAPSULATION),
    ("decapsulate", ENCAPSULATION),
];

const AWS_KMS: u8 = 1;
const EXTERNAL: u8 = 2;
const CLOUD_HSM: u8 = 4;
const EXTERNAL_STORE: u8 = 8;
const STANDARD: u8 = AWS_KMS | EXTERNAL;
const CUSTOM: u8 = CLOUD_HSM | EXTERNAL_STORE;

// AWS KMS key spec reference and CreateKey origin constraints.
const KMS_KEY_TYPES: &[(&[&str], u16, u8, u16)] = &[
    (
        &["SYMMETRIC_DEFAULT"],
        ENCRYPT,
        AWS_KMS,
        DATA_KEY | DATA_PAIR | ROTATION_STATUS,
    ),
    (
        &["SYMMETRIC_DEFAULT"],
        ENCRYPT,
        EXTERNAL,
        DATA_KEY | DATA_PAIR,
    ),
    (&["SYMMETRIC_DEFAULT"], ENCRYPT, CUSTOM, DATA_KEY),
    (
        &["RSA_2048", "RSA_3072", "RSA_4096"],
        ENCRYPT | SIGN,
        STANDARD,
        PUBLIC_KEY,
    ),
    (
        &["ECC_NIST_P256", "ECC_NIST_P384", "ECC_NIST_P521"],
        SIGN | AGREE,
        STANDARD,
        PUBLIC_KEY,
    ),
    (
        &["ECC_SECG_P256K1", "ECC_NIST_EDWARDS25519"],
        SIGN,
        STANDARD,
        PUBLIC_KEY,
    ),
    (
        &["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"],
        SIGN,
        AWS_KMS,
        PUBLIC_KEY,
    ),
    (
        &["ML_KEM_512", "ML_KEM_768", "ML_KEM_1024"],
        ENCAPSULATION,
        AWS_KMS,
        PUBLIC_KEY,
    ),
    (&["SM2"], ENCRYPT | SIGN | AGREE, STANDARD, PUBLIC_KEY),
    (
        &["HMAC_224", "HMAC_256", "HMAC_384", "HMAC_512"],
        MAC,
        STANDARD,
        0,
    ),
];

fn kms_capabilities(declaration: Option<&Body>, region: Option<&str>) -> Result<u16, Unchecked> {
    const UNKNOWN: Unchecked = (
        POLICY,
        "unresolved or incompatible KMS key spec, usage or origin",
    );
    let Some(declaration) = declaration else {
        return Ok(0);
    };
    let text = |key, default| {
        configured_value(declaration, key)?
            .map_or(Ok(default), |value| value.as_str().ok_or(UNKNOWN))
    };
    let spec = text("customer_master_key_spec", "SYMMETRIC_DEFAULT")?;
    if spec == "SM2" && region.is_none_or(|region| partition_for_region(region) != "aws-cn") {
        return Err(UNKNOWN);
    }
    let usage = match text("key_usage", "ENCRYPT_DECRYPT")? {
        "ENCRYPT_DECRYPT" => ENCRYPT,
        "SIGN_VERIFY" => SIGN,
        "GENERATE_VERIFY_MAC" => MAC,
        "KEY_AGREEMENT" => AGREE,
        "ENCAPSULATE_DECAPSULATE" => ENCAPSULATION,
        _ => return Err(UNKNOWN),
    };
    let custom_store = text("custom_key_store_id", "")?;
    let external_key = text("xks_key_id", "")?;
    let origin = match text("origin", "")? {
        "" if !external_key.is_empty() && !custom_store.is_empty() => EXTERNAL_STORE,
        "" if !custom_store.is_empty() => CLOUD_HSM,
        "" if external_key.is_empty() => AWS_KMS,
        "AWS_KMS" if custom_store.is_empty() && external_key.is_empty() => AWS_KMS,
        "EXTERNAL" if custom_store.is_empty() && external_key.is_empty() => EXTERNAL,
        "AWS_CLOUDHSM" if !custom_store.is_empty() && external_key.is_empty() => CLOUD_HSM,
        "EXTERNAL_KEY_STORE" if !custom_store.is_empty() && !external_key.is_empty() => {
            EXTERNAL_STORE
        }
        _ => return Err(UNKNOWN),
    };
    if origin & CUSTOM != 0
        && configured_value(declaration, "multi_region")?
            .is_some_and(|value| value.as_bool() != Some(false))
    {
        return Err(UNKNOWN);
    }
    KMS_KEY_TYPES
        .iter()
        .find_map(|&(specs, usages, origins, extras)| {
            (specs.contains(&spec) && usages & usage != 0 && origins & origin != 0)
                .then_some(usage | extras)
        })
        .ok_or(UNKNOWN)
}

impl Service {
    fn public_actions(
        &self,
        statement: &Value,
        literal_target: Option<&str>,
        key_capabilities: u16,
    ) -> Result<(BTreeSet<&'static str>, Option<&'static str>), &'static str> {
        let fields = statement
            .as_object()
            .ok_or("expected a resource policy statement")?;
        if fields.keys().any(|key| {
            !matches!(
                key.as_str(),
                "Sid" | "Effect" | "Action" | "Principal" | "Condition" | "Resource"
            )
        }) {
            return Err("unsupported or negated resource policy fields");
        }
        let (actions, computed_action) = operands(fields.get("Action"), |action| {
            valid_action(action)
                && (action == "*"
                    || action
                        .split_once(':')
                        .is_some_and(|(service, _)| service.eq_ignore_ascii_case(self.namespace)))
        })
        .ok_or("unsupported resource policy Action")?;
        let candidates = self
            .actions
            .iter()
            .copied()
            .chain(KMS_OPERATIONS.iter().filter_map(|&(name, required)| {
                (self.namespace == "kms" && key_capabilities & required != 0).then_some(name)
            }));
        let mut applicable = BTreeSet::new();
        let mut unsupported_action = false;
        for action in &actions {
            let matches = |name: &str| {
                *action == "*"
                    || action
                        .split_once(':')
                        .is_some_and(|(_, operation)| matches_action(operation, name.as_bytes()))
            };
            let mut matched = false;
            for name in candidates.clone().filter(|name| matches(name)) {
                matched = true;
                applicable.insert(name);
            }
            unsupported_action |= !matched
                || (self.namespace == "kms"
                    && key_capabilities == 0
                    && KMS_OPERATIONS.iter().any(|(name, _)| matches(name)));
        }

        let principal = fields
            .get("Principal")
            .ok_or("expected a resource policy Principal")?;
        let (wildcard, computed_principal) = if principal == "*" {
            (true, false)
        } else {
            let (_, wildcard, computed) =
                principal_types(Some(principal)).ok_or("unsupported resource policy Principal")?;
            if principal.get("Federated").is_some() {
                return Err("federated resource policy principals are not checked");
            }
            (wildcard, computed)
        };

        let (resource_matches, computed_resource) = match fields.get("Resource") {
            None if self.namespace == "ecr" => (true, false),
            resource => {
                let (resources, computed) = operands(resource, |value| {
                    value == "*"
                        || (self.namespace != "kms"
                            && (value == RECIPIENT_ARN
                                || (value.starts_with("arn:")
                                    && literal_text(value)
                                    && !value.chars().any(char::is_whitespace))))
                })
                .ok_or("unsupported resource policy Resource")?;
                let matches = resources.iter().any(|value| {
                    *value == "*"
                        || (self.namespace != "kms" && *value == RECIPIENT_ARN)
                        || (self.namespace == "sns" && Some(*value) == literal_target)
                });
                (
                    matches,
                    computed
                        || resources.iter().any(|value| {
                            *value != "*"
                                && *value != RECIPIENT_ARN
                                && Some(*value) != literal_target
                        }),
                )
            }
        };
        let narrowed = match fields.get("Condition") {
            None => false,
            Some(condition) => narrowing_condition(condition, |operator, key, value| {
                self.condition(principal, &actions, operator, key, value)
            })
            .ok_or("unsupported or unresolved resource policy Condition")?,
        };
        let partial = if computed_action || computed_principal {
            Some("computed resource policy Action or Principal")
        } else if computed_resource {
            Some("unresolved resource policy Resource")
        } else if wildcard && unsupported_action {
            Some("resource policy Action could not be confirmed for this recipient")
        } else {
            None
        };
        if !wildcard || !resource_matches || narrowed {
            applicable.clear();
        }
        Ok((applicable, partial))
    }

    fn condition(
        &self,
        principal: &Value,
        actions: &[&str],
        operator: &str,
        key: &str,
        value: &Value,
    ) -> Option<bool> {
        if matches!(key, "aws:securetransport" | "aws:multifactorauthpresent") {
            let expected = bool_condition(value)?;
            return (operator == "Bool" && (key != "aws:securetransport" || expected))
                .then_some(false);
        }
        if matches!(key, "aws:sourceaccount" | "aws:sourcearn") {
            let fields = principal.as_object()?;
            if fields.len() != 1 {
                return None;
            }
            let (services, false) = operands(fields.get("Service"), literal_text)? else {
                return None;
            };
            let [service] = services.as_slice() else {
                return None;
            };
            let source = match (self.namespace, *service) {
                ("ecr", "codebuild.amazonaws.com") => (
                    "codebuild",
                    &["batchgetimage", "getdownloadurlforlayer"][..],
                ),
                ("sqs", "sns.amazonaws.com") => ("sns", &["sendmessage"][..]),
                ("sqs", "s3.amazonaws.com") => ("s3", &["sendmessage"][..]),
                ("sns", "s3.amazonaws.com") => ("s3", &["publish"][..]),
                ("sns", "cloudtrail.amazonaws.com") => ("cloudtrail", &["publish"][..]),
                ("kms", "cloudtrail.amazonaws.com") => (
                    "cloudtrail",
                    &["generatedatakey", "generatedatakey*", "decrypt"][..],
                ),
                _ => return None,
            };
            if actions.is_empty()
                || !actions.iter().all(|action| {
                    action.split_once(':').is_some_and(|(_, operation)| {
                        source
                            .1
                            .iter()
                            .any(|name| operation.eq_ignore_ascii_case(name))
                    })
                })
            {
                return None;
            }
            let (values, false) = operands(Some(value), literal_text)? else {
                return None;
            };
            return match key {
                "aws:sourceaccount" => caller_scope(operator, ConditionKind::Account, &values),
                _ if source.0 == "s3" => {
                    // S3 bucket ARNs omit the account. SourceAccount is evaluated separately.
                    (matches!(
                        operator,
                        "ArnEquals" | "ArnLike" | "StringEquals" | "StringLike"
                    ) && values.iter().all(|value| {
                        value.strip_prefix("arn:aws:s3:::").is_some_and(|bucket| {
                            !bucket.is_empty()
                                && bucket.bytes().all(|byte| {
                                    byte.is_ascii_lowercase()
                                        || byte.is_ascii_digit()
                                        || b".-".contains(&byte)
                                })
                        })
                    }))
                    .then_some(false)
                }
                _ if !values
                    .iter()
                    .all(|value| value.split(':').nth(2) == Some(source.0)) =>
                {
                    None
                }
                _ => caller_scope(operator, ConditionKind::Arn, &values),
            };
        }
        if key == "kms:calleraccount" && self.namespace == "kms" {
            let (values, false) = operands(Some(value), literal_text)? else {
                return None;
            };
            return caller_scope(operator, ConditionKind::Account, &values);
        }
        if key == "sts:externalid" {
            return None;
        }
        condition_test(operator, key, value)
    }
}
