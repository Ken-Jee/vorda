//! Check the creation settings, not the live database or inherited state.
use super::{encryption::present, setting, unparen, Attribute, Body, Unchecked};

pub(super) const KEY: &str = "iam_database_authentication_enabled";
pub(super) const RULES: [(&str, &str); 2] = [
    ("tf-aws-neptune-iam-auth-disabled", "does not require signed requests to Neptune. Anyone who can reach the database could read or change the graph. Enable IAM database authentication and have clients sign their requests."),
    ("tf-aws-rds-cluster-iam-auth-disabled", "does not enable short-lived AWS sign-in tokens for database users. Stored passwords can leak. Check that your database supports IAM authentication, enable it and switch applications to temporary tokens."),
];

pub(super) struct Finding<'a> {
    pub(super) rule: (&'static str, &'static str),
    pub(super) flag: Option<&'a Attribute>,
}

pub(super) fn check<'a>(kind: &str, body: &'a Body) -> Result<Option<Finding<'a>>, Unchecked> {
    let flag = setting(body, KEY)?;
    if let Some(attr) = flag {
        match unparen(&attr.value).as_bool() {
            Some(true) => return Ok(None),
            Some(false) => {}
            None => return Err((KEY, "expected a literal database authentication switch")),
        }
    }
    for field in [
        "snapshot_identifier",
        "replication_source_identifier",
        "global_cluster_identifier",
        "restore_to_point_in_time",
        "s3_import",
    ] {
        if present(body, field)? {
            return Err((
                KEY,
                "authentication for restored or linked clusters is not checked",
            ));
        }
    }

    let engine = setting(body, "engine")?.map(|attr| unparen(&attr.value).as_str());
    let rule = match (kind, engine) {
        ("aws_neptune_cluster", None | Some(Some("neptune"))) => RULES[0],
        (
            "aws_rds_cluster",
            Some(Some("aurora-mysql" | "aurora-postgresql" | "mysql" | "postgres")),
        ) => {
            if let Some(mode) = setting(body, "engine_mode")? {
                if unparen(&mode.value).as_str() != Some("provisioned") {
                    return Err((
                        "engine_mode",
                        "only provisioned cluster authentication is checked",
                    ));
                }
            }
            RULES[1]
        }
        _ => {
            return Err((
                "engine",
                "expected a supported cluster engine for IAM authentication",
            ))
        }
    };
    Ok(Some(Finding { rule, flag }))
}
