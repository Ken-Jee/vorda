//! Google Cloud data, storage, KMS, and BigQuery resource checks:
//! - `google_storage_bucket`: uniform bucket-level access, object versioning, access logging
//! - `google_storage_bucket_iam_{binding,member,policy}`: public access (`allUsers` / `allAuthenticatedUsers`)
//! - `google_kms_crypto_key`: automatic key rotation period <= 90 days for symmetric keys
//! - `google_kms_crypto_key_iam_{binding,member,policy}`: public access (`allUsers` / `allAuthenticatedUsers`)
//! - `google_bigquery_dataset` and `google_bigquery_dataset_iam_{binding,member,policy}`: public access

use super::google::{
    attribute, blocks, boolean, direct_data_attribute, single, span, string, Assessment,
    IamPolicies, Rule,
};
use super::{label, unparen};
use hcl_edit::{
    expr::{Expression, ObjectKey},
    structure::{Block, Body},
};

pub(super) fn supported(kind: &str) -> bool {
    matches!(
        kind,
        "google_storage_bucket"
            | "google_storage_bucket_iam_binding"
            | "google_storage_bucket_iam_member"
            | "google_storage_bucket_iam_policy"
            | "google_kms_crypto_key"
            | "google_kms_crypto_key_iam_binding"
            | "google_kms_crypto_key_iam_member"
            | "google_kms_crypto_key_iam_policy"
            | "google_bigquery_dataset"
            | "google_bigquery_dataset_iam_binding"
            | "google_bigquery_dataset_iam_member"
            | "google_bigquery_dataset_iam_policy"
    )
}

const MAX_KMS_ROTATION_SECONDS: f64 = 7_776_000.0; // 90 days

const UNIFORM_ACCESS: Rule = Rule {
    id: "tf-gcp-storage-bucket-uniform-access-disabled",
    message: "This storage bucket does not enforce uniform bucket-level access, allowing per-object permissions that can accidentally expose files. Set uniform_bucket_level_access to true.",
    severity: "high",
};
const VERSIONING: Rule = Rule {
    id: "tf-gcp-storage-bucket-versioning-disabled",
    message: "This storage bucket does not have object versioning turned on, so earlier versions of overwritten or deleted files are kept only for the soft-delete window (7 days by default). Add a versioning block with enabled set to true.",
    severity: "medium",
};
const BUCKET_LOGGING: Rule = Rule {
    id: "tf-gcp-storage-bucket-logging-disabled",
    message: "This storage bucket does not record access logs, making it harder to detect unauthorized downloads or changes. Add a logging block with log_bucket set to a destination bucket.",
    severity: "medium",
};
const BUCKET_PUBLIC: Rule = Rule {
    id: "tf-gcp-storage-bucket-public-access",
    message: "This storage bucket grants access to everyone on the internet or to any Google account, exposing stored files to unauthorized users. Replace allUsers and allAuthenticatedUsers with specific users, groups, or service accounts.",
    severity: "high",
};
const KMS_ROTATION: Rule = Rule {
    id: "tf-gcp-kms-key-rotation-disabled",
    message: "This encryption key either never rotates automatically or rotates less often than every 90 days, increasing the impact if key material is exposed. Set rotation_period to 7776000s (90 days) or less.",
    severity: "medium",
};
const KMS_PUBLIC: Rule = Rule {
    id: "tf-gcp-kms-key-public-access",
    message: "This encryption key grants access to everyone on the internet or to any Google account, letting unauthorized users use or inspect the key. Replace allUsers and allAuthenticatedUsers with specific authorized identities.",
    severity: "high",
};
const BIGQUERY_PUBLIC: Rule = Rule {
    id: "tf-gcp-bigquery-dataset-public",
    message: "This BigQuery dataset grants access to everyone on the internet or to any Google account, exposing stored data publicly. Remove allUsers and allAuthenticatedUsers and grant access only to trusted identities.",
    severity: "high",
};

pub(super) static RULES: [&Rule; 7] = [
    &UNIFORM_ACCESS,
    &VERSIONING,
    &BUCKET_LOGGING,
    &BUCKET_PUBLIC,
    &KMS_ROTATION,
    &KMS_PUBLIC,
    &BIGQUERY_PUBLIC,
];

pub(super) fn check(
    resource: &Block,
    kind: &str,
    iam_policies: &IamPolicies<'_>,
    out: &mut Assessment,
) {
    match kind {
        "google_storage_bucket" => storage_bucket(resource, out),
        "google_storage_bucket_iam_binding" | "google_storage_bucket_iam_member" => {
            iam_binding_or_member(&resource.body, &BUCKET_PUBLIC, out);
        }
        "google_storage_bucket_iam_policy" => {
            iam_policy(&resource.body, &BUCKET_PUBLIC, iam_policies, out);
        }
        "google_kms_crypto_key" => kms_crypto_key(resource, out),
        "google_kms_crypto_key_iam_binding" | "google_kms_crypto_key_iam_member" => {
            iam_binding_or_member(&resource.body, &KMS_PUBLIC, out);
        }
        "google_kms_crypto_key_iam_policy" => {
            iam_policy(&resource.body, &KMS_PUBLIC, iam_policies, out);
        }
        "google_bigquery_dataset" => bigquery_dataset(&resource.body, out),
        "google_bigquery_dataset_iam_binding" | "google_bigquery_dataset_iam_member" => {
            iam_binding_or_member(&resource.body, &BIGQUERY_PUBLIC, out);
        }
        "google_bigquery_dataset_iam_policy" => {
            iam_policy(&resource.body, &BIGQUERY_PUBLIC, iam_policies, out);
        }
        _ => {}
    }
}

fn storage_bucket(resource: &Block, out: &mut Assessment) {
    let body = &resource.body;
    uniform_bucket_level_access(resource, body, out);
    bucket_versioning(resource, body, out);
    bucket_logging(resource, body, out);
}

fn uniform_bucket_level_access(resource: &Block, body: &Body, out: &mut Assessment) {
    match attribute(body, "uniform_bucket_level_access") {
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(true) => {}
            Some(false) => {
                out.report(&UNIFORM_ACCESS, "uniform_bucket_level_access", span(attr));
            }
            None => {
                out.unchecked.insert((
                    "uniform_bucket_level_access",
                    "expected a literal true or false",
                ));
            }
        },
        Ok(None) => match attribute(body, "bucket_policy_only") {
            Ok(Some(attr)) => match boolean(&attr.value) {
                Some(true) => {}
                Some(false) => out.report(&UNIFORM_ACCESS, "bucket_policy_only", span(attr)),
                None => {
                    out.unchecked
                        .insert(("bucket_policy_only", "expected a literal true or false"));
                }
            },
            Ok(None) => {
                out.report(
                    &UNIFORM_ACCESS,
                    "uniform_bucket_level_access",
                    span(resource),
                );
            }
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn bucket_versioning(resource: &Block, body: &Body, out: &mut Assessment) {
    let before = out.matches.len();
    versioning_setting(resource, body, out);
    if out.matches.len() == before {
        return;
    }
    // Object Versioning is not supported on buckets with hierarchical namespace.
    let hierarchical = single(body, "hierarchical_namespace").and_then(|block| match block {
        None => Ok(false),
        Some(block) => attribute(&block.body, "enabled")?
            .and_then(|attr| boolean(&attr.value))
            .ok_or(("hierarchical_namespace", "expected a literal true or false")),
    });
    match hierarchical {
        Ok(false) => {}
        Ok(true) => out.matches.truncate(before),
        Err(reason) => {
            out.matches.truncate(before);
            out.unchecked.insert(reason);
        }
    }
}

fn versioning_setting(resource: &Block, body: &Body, out: &mut Assessment) {
    let has_dynamic = body
        .blocks()
        .any(|block| block.ident.as_str() == "dynamic" && label(block, 0) == Some("versioning"));
    if has_dynamic {
        out.unchecked
            .insert(("versioning", "dynamic blocks are not yet checked"));
        return;
    }

    let attr = match attribute(body, "versioning") {
        Ok(attr) => attr,
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    let blocks: Vec<_> = body
        .blocks()
        .filter(|block| block.ident.as_str() == "versioning")
        .collect();

    if attr.is_some() && !blocks.is_empty() {
        out.unchecked
            .insert(("versioning", "expected either a block or an attribute"));
        return;
    }

    if let Some(attr) = attr {
        let Expression::Object(object) = unparen(&attr.value) else {
            out.unchecked
                .insert(("versioning", "expected a literal versioning object"));
            return;
        };
        let mut enabled = None;
        for (key, value) in object.iter() {
            let name = match key {
                ObjectKey::Ident(id) => Some(id.as_str()),
                ObjectKey::Expression(expr) => expr.as_str(),
            };
            match name {
                Some("enabled") => {
                    if enabled.is_some() {
                        out.unchecked
                            .insert(("versioning", "duplicate enabled key in versioning object"));
                        return;
                    }
                    enabled = Some(value.expr());
                }
                Some(_) => {}
                None => {
                    out.unchecked
                        .insert(("versioning", "computed key in versioning object"));
                    return;
                }
            }
        }
        match enabled {
            None => out.report(&VERSIONING, "versioning.enabled", span(attr)),
            Some(expr) if unparen(expr).is_null() => {
                out.report(&VERSIONING, "versioning.enabled", span(attr));
            }
            Some(expr) => match boolean(expr) {
                Some(true) => {}
                Some(false) => out.report(&VERSIONING, "versioning.enabled", span(attr)),
                None => {
                    out.unchecked
                        .insert(("versioning", "expected a literal true or false"));
                }
            },
        }
        return;
    }

    match blocks.as_slice() {
        [] => out.report(&VERSIONING, "versioning", span(resource)),
        [block] if block.labels.is_empty() => match attribute(&block.body, "enabled") {
            Ok(None) => out.report(&VERSIONING, "versioning.enabled", span(*block)),
            Ok(Some(attr)) => match boolean(&attr.value) {
                Some(true) => {}
                Some(false) => out.report(&VERSIONING, "versioning.enabled", span(attr)),
                None => {
                    out.unchecked
                        .insert(("enabled", "expected a literal true or false"));
                }
            },
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        },
        [_] => {
            out.unchecked
                .insert(("versioning", "expected an unlabelled block"));
        }
        _ => {
            out.unchecked
                .insert(("versioning", "expected at most one block"));
        }
    }
}

fn bucket_logging(resource: &Block, body: &Body, out: &mut Assessment) {
    match single(body, "logging") {
        Ok(Some(_)) => {}
        Ok(None) => out.report(&BUCKET_LOGGING, "logging", span(resource)),
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn kms_crypto_key(resource: &Block, out: &mut Assessment) {
    let body = &resource.body;
    match attribute(body, "purpose") {
        Ok(None) => {}
        Ok(Some(attr)) => match string(&attr.value).as_deref() {
            Some("ENCRYPT_DECRYPT") => {}
            Some(
                "ASYMMETRIC_SIGN"
                | "ASYMMETRIC_DECRYPT"
                | "MAC"
                | "RAW_ENCRYPT_DECRYPT"
                | "CRYPTO_KEY_PURPOSE_UNSPECIFIED",
            ) => return,
            _ => {
                out.unchecked
                    .insert(("purpose", "expected a literal supported KMS key purpose"));
                return;
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    }

    match attribute(body, "import_only") {
        Ok(None) => {}
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(false) => {}
            Some(true) => return,
            None => {
                out.unchecked
                    .insert(("import_only", "expected a literal true or false"));
                return;
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    }

    match attribute(body, "rotation_period") {
        Ok(None) => {
            // Keys held in an external key manager rotate automatically only when Cloud KMS
            // coordinates them, which needs an EKM connection (EXTERNAL_VPC) in that mode.
            let level = single(body, "version_template").and_then(|template| match template {
                None => Ok(None),
                Some(template) => attribute(&template.body, "protection_level")
                    .map(|attr| attr.map(|attr| string(&attr.value))),
            });
            match level {
                Ok(None) => out.report(&KMS_ROTATION, "rotation_period", span(resource)),
                Ok(Some(Some(level))) if matches!(level.as_str(), "SOFTWARE" | "HSM") => {
                    out.report(&KMS_ROTATION, "rotation_period", span(resource));
                }
                Ok(Some(Some(level))) if level == "EXTERNAL" => {}
                Ok(Some(Some(level))) if level == "EXTERNAL_VPC" => {
                    out.unchecked.insert((
                        "protection_level",
                        "automatic rotation depends on how the external key is managed",
                    ));
                }
                Ok(Some(_)) => {
                    out.unchecked.insert((
                        "protection_level",
                        "expected a literal supported KMS protection_level",
                    ));
                }
                Err(reason) => {
                    out.unchecked.insert(reason);
                }
            }
        }
        Ok(Some(attr)) => match string(&attr.value).and_then(|s| parse_duration_seconds(&s)) {
            Some(seconds) if seconds > MAX_KMS_ROTATION_SECONDS => {
                out.report(&KMS_ROTATION, "rotation_period", span(attr));
            }
            Some(_) => {}
            None => {
                out.unchecked.insert((
                    "rotation_period",
                    "expected a literal duration in seconds such as 7776000s",
                ));
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn parse_duration_seconds(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    let numeric = trimmed.strip_suffix('s')?;
    let seconds: f64 = numeric.parse().ok()?;
    (seconds.is_finite() && seconds > 0.0).then_some(seconds)
}

fn is_public_principal(value: &str) -> bool {
    matches!(value.trim(), "allUsers" | "allAuthenticatedUsers")
}

fn iam_binding_or_member(body: &Body, rule: &'static Rule, out: &mut Assessment) {
    let member_attr = match attribute(body, "member") {
        Ok(attr) => attr,
        Err(reason) => {
            out.unchecked.insert(reason);
            None
        }
    };
    let members_attr = match attribute(body, "members") {
        Ok(attr) => attr,
        Err(reason) => {
            out.unchecked.insert(reason);
            None
        }
    };
    if member_attr.is_none() && members_attr.is_none() {
        out.unchecked
            .insert(("member", "expected a member or members attribute"));
        return;
    }

    if let Some(attr) = member_attr {
        match string(&attr.value) {
            Some(value) => {
                if is_public_principal(&value) {
                    out.report_grant(rule, "member", span(attr));
                }
            }
            None => {
                out.unchecked
                    .insert(("member", "expected a literal IAM member"));
            }
        }
    }

    if let Some(attr) = members_attr {
        match unparen(&attr.value) {
            Expression::Array(items) => {
                let mut found_public = false;
                let mut unreadable = false;
                for item in items.iter() {
                    match string(item) {
                        Some(value) if is_public_principal(&value) => {
                            found_public = true;
                        }
                        Some(_) => {}
                        None => {
                            unreadable = true;
                        }
                    }
                }
                if found_public {
                    out.report_grant(rule, "members", span(attr));
                }
                if unreadable {
                    out.unchecked
                        .insert(("members", "expected literal IAM member entries"));
                }
            }
            _ => {
                out.unchecked
                    .insert(("members", "expected a literal list of IAM members"));
            }
        }
    }
}

fn iam_policy(
    body: &Body,
    rule: &'static Rule,
    iam_policies: &IamPolicies<'_>,
    out: &mut Assessment,
) {
    let attr = match attribute(body, "policy_data") {
        Ok(Some(attr)) => attr,
        Ok(None) => {
            out.unchecked
                .insert(("policy_data", "expected a policy_data attribute"));
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };

    let Some(("google_iam_policy", policy_name, "policy_data")) =
        direct_data_attribute(&attr.value)
    else {
        out.unchecked.insert((
            "policy_data",
            "expected a direct data.google_iam_policy.<name>.policy_data reference",
        ));
        return;
    };

    let Some(Some(policy_block)) = iam_policies.get(policy_name) else {
        out.unchecked.insert((
            "policy_data",
            "referenced google_iam_policy data source could not be uniquely resolved",
        ));
        return;
    };

    let bindings = match blocks(&policy_block.body, "binding") {
        Ok(bindings) => bindings,
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };

    let mut found_public = false;
    let mut unreadable = false;
    for binding in bindings {
        let mut saw_any = false;
        match attribute(&binding.body, "member") {
            Ok(Some(member_attr)) => {
                saw_any = true;
                match string(&member_attr.value) {
                    Some(value) if is_public_principal(&value) => found_public = true,
                    Some(_) => {}
                    None => unreadable = true,
                }
            }
            Ok(None) => {}
            Err(_) => unreadable = true,
        }
        match attribute(&binding.body, "members") {
            Ok(Some(members_attr)) => {
                saw_any = true;
                match unparen(&members_attr.value) {
                    Expression::Array(items) => {
                        for item in items.iter() {
                            match string(item) {
                                Some(value) if is_public_principal(&value) => found_public = true,
                                Some(_) => {}
                                None => unreadable = true,
                            }
                        }
                    }
                    _ => unreadable = true,
                }
            }
            Ok(None) => {}
            Err(_) => unreadable = true,
        }
        if !saw_any {
            unreadable = true;
        }
    }

    if found_public {
        out.report_grant(rule, "policy_data", span(attr));
    }
    if unreadable {
        out.unchecked.insert((
            "policy_data",
            "google_iam_policy binding contains unreadable IAM members",
        ));
    }
}

fn bigquery_dataset(body: &Body, out: &mut Assessment) {
    let access_blocks = match blocks(body, "access") {
        Ok(access_blocks) => access_blocks,
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };

    for access in access_blocks {
        match attribute(&access.body, "special_group") {
            Ok(Some(attr)) => match string(&attr.value).as_deref() {
                Some(value) if is_public_principal(value) => {
                    out.report_grant(&BIGQUERY_PUBLIC, "access.special_group", span(attr));
                }
                Some("projectOwners" | "projectReaders" | "projectWriters") => {}
                _ => {
                    out.unchecked.insert((
                        "special_group",
                        "expected a literal supported BigQuery special_group",
                    ));
                }
            },
            Ok(None) => {}
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        }

        match attribute(&access.body, "iam_member") {
            Ok(Some(attr)) => match string(&attr.value) {
                Some(value) => {
                    if is_public_principal(&value) {
                        out.report_grant(&BIGQUERY_PUBLIC, "access.iam_member", span(attr));
                    }
                }
                None => {
                    out.unchecked
                        .insert(("iam_member", "expected a literal IAM member"));
                }
            },
            Ok(None) => {}
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        }
    }
}
