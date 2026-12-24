//! Encryption at rest for AWS databases, caches and search domains: a resource that turns its
//! storage encryption off, or leaves it out where the service then stores data unencrypted.
//!
//! Each service is one row in `STORES`. A row names the setting that controls encryption, what
//! leaving it out means, and the settings that make the resource take its encryption from
//! somewhere else (a snapshot, a source database or a global cluster), which are unchecked.
//! Services that now encrypt every new resource whatever the setting says (Aurora since
//! February 2026, EFS since December 2026) are unchecked when they turn it off, because an older
//! resource with the same configuration is unencrypted and the files cannot say which it is.

use super::{aws_messages, label, setting, Anchor, Check, Rule, Unchecked};
use hcl_edit::{
    expr::Expression,
    structure::{Attribute, Block, Body},
};

pub(super) const fn rule(
    id: &'static str,
    message: &'static str,
    resources: &'static [&'static str],
) -> Rule {
    Rule {
        id,
        message,
        resources,
        anchor: Anchor::Attribute,
        check: Check::AtRest,
    }
}

pub(super) const RDS: Rule = rule(
    "tf-aws-rds-not-encrypted",
    "stores this database's data unencrypted, so anyone who gets a copy of its disks, backups or snapshots can read it; set storage_encrypted = true (an existing database must be copied to a new encrypted one)",
    &["aws_db_instance", "aws_rds_cluster"],
);
pub(super) const DOCDB: Rule = rule(
    "tf-aws-docdb-not-encrypted",
    "stores this DocumentDB database's data unencrypted, so anyone who gets a copy of its disks or snapshots can read it; set storage_encrypted = true (an existing cluster must be rebuilt from a backup)",
    &["aws_docdb_cluster"],
);
pub(super) const NEPTUNE: Rule = rule(
    "tf-aws-neptune-not-encrypted",
    "stores this Neptune graph database's data unencrypted, so anyone who gets a copy of its disks or snapshots can read it; set storage_encrypted = true (an existing cluster must be rebuilt from a backup)",
    &["aws_neptune_cluster"],
);
pub(super) const ELASTICACHE: Rule = rule(
    "tf-aws-elasticache-not-encrypted",
    "stores this cache's data and backups unencrypted on disk, so anyone who gets a copy can read them; set at_rest_encryption_enabled = true (this replaces the cache)",
    &["aws_elasticache_replication_group"],
);
pub(super) const DAX: Rule = rule(
    "tf-aws-dax-not-encrypted",
    "stores this DynamoDB cache's data unencrypted on disk, so anyone who gets a copy can read it; add server_side_encryption { enabled = true } (this replaces the cache)",
    &["aws_dax_cluster"],
);
pub(super) const REDSHIFT: Rule = rule(
    "tf-aws-redshift-not-encrypted",
    "turns off encryption for this data warehouse, so anyone who gets a copy of its disks or snapshots can read its data; set encrypted = true",
    &["aws_redshift_cluster"],
);
pub(super) const OPENSEARCH: Rule = rule(
    "tf-aws-opensearch-not-encrypted",
    "stores this search domain's data unencrypted on disk, so anyone who gets a copy of its disks or snapshots can read it; add encrypt_at_rest { enabled = true } (an existing domain must be rebuilt)",
    &["aws_opensearch_domain", "aws_elasticsearch_domain"],
);

pub(super) const RULES: [&Rule; 7] = [
    &RDS,
    &DOCDB,
    &NEPTUNE,
    &ELASTICACHE,
    &DAX,
    &REDSHIFT,
    &OPENSEARCH,
];

/// Where the encryption switch lives.
enum Switch {
    /// A boolean attribute on the resource.
    Flag(&'static str),
    /// `enabled` inside a nested block (`server_side_encryption`, `encrypt_at_rest`).
    Block(&'static str),
}

/// What leaving the switch out means.
#[derive(Clone, Copy)]
enum Omitted {
    /// The service stores data unencrypted: a finding.
    Unencrypted,
    /// The service encrypts by default: clean.
    Encrypted,
    /// Whether the resource is encrypted depends on what the files cannot say: unchecked.
    Unknown(&'static str),
}

struct Store {
    rtype: &'static str,
    rule: &'static Rule,
    switch: Switch,
    omitted: Omitted,
    /// Settings that make the resource take its encryption from another resource.
    inherits: &'static [(&'static str, &'static str)],
    /// Settings that must not be present beside an unset switch (a KMS key without the flag).
    key: Option<&'static str>,
}

const SNAPSHOT: (&str, &str) = (
    "snapshot_identifier",
    "a database restored from a snapshot takes the snapshot's encryption",
);
const RESTORE: (&str, &str) = (
    "restore_to_point_in_time",
    "a restored database takes its source's encryption",
);
const GLOBAL: (&str, &str) = (
    "global_cluster_identifier",
    "a member of a global cluster takes the global cluster's encryption",
);
const REPLICA: (&str, &str) = (
    "replication_source_identifier",
    "a replica takes its source's encryption",
);

const STORES: [Store; 9] = [
    Store {
        rtype: "aws_db_instance",
        rule: &RDS,
        switch: Switch::Flag("storage_encrypted"),
        omitted: Omitted::Unencrypted,
        inherits: &[
            (
                "replicate_source_db",
                "a read replica takes its source's encryption",
            ),
            (
                "replicate_source_db_cluster",
                "a read replica takes its source cluster's encryption",
            ),
            SNAPSHOT,
            RESTORE,
        ],
        key: Some("kms_key_id"),
    },
    Store {
        rtype: "aws_rds_cluster",
        rule: &RDS,
        switch: Switch::Flag("storage_encrypted"),
        omitted: Omitted::Unencrypted,
        inherits: &[SNAPSHOT, RESTORE, GLOBAL, REPLICA],
        key: Some("kms_key_id"),
    },
    Store {
        rtype: "aws_docdb_cluster",
        rule: &DOCDB,
        switch: Switch::Flag("storage_encrypted"),
        omitted: Omitted::Unencrypted,
        inherits: &[SNAPSHOT, RESTORE, GLOBAL],
        key: Some("kms_key_id"),
    },
    Store {
        rtype: "aws_neptune_cluster",
        rule: &NEPTUNE,
        switch: Switch::Flag("storage_encrypted"),
        omitted: Omitted::Unencrypted,
        inherits: &[SNAPSHOT, GLOBAL, REPLICA],
        key: Some("kms_key_arn"),
    },
    Store {
        rtype: "aws_elasticache_replication_group",
        rule: &ELASTICACHE,
        switch: Switch::Flag("at_rest_encryption_enabled"),
        omitted: Omitted::Unencrypted,
        inherits: &[(
            "global_replication_group_id",
            "a member of a global datastore takes its encryption",
        )],
        key: Some("kms_key_id"),
    },
    Store {
        rtype: "aws_dax_cluster",
        rule: &DAX,
        switch: Switch::Block("server_side_encryption"),
        omitted: Omitted::Unencrypted,
        inherits: &[],
        key: None,
    },
    Store {
        rtype: "aws_redshift_cluster",
        rule: &REDSHIFT,
        switch: Switch::Flag("encrypted"),
        omitted: Omitted::Unknown(REDSHIFT_DEFAULT),
        inherits: &[
            (
                "snapshot_identifier",
                "a cluster restored from a snapshot takes the snapshot's encryption",
            ),
            (
                "snapshot_arn",
                "a cluster restored from a snapshot takes the snapshot's encryption",
            ),
        ],
        key: None,
    },
    Store {
        rtype: "aws_opensearch_domain",
        rule: &OPENSEARCH,
        switch: Switch::Block("encrypt_at_rest"),
        omitted: Omitted::Unencrypted,
        inherits: &[],
        key: None,
    },
    Store {
        rtype: "aws_elasticsearch_domain",
        rule: &OPENSEARCH,
        switch: Switch::Block("encrypt_at_rest"),
        omitted: Omitted::Unencrypted,
        inherits: &[],
        key: None,
    },
];

/// EFS has encrypted every new file system since December 2026.
const EFS: &str = "aws_efs_file_system";
const EFS_DEFAULT: &str = "EFS encrypts file systems created from December 2026, so only an older file system with this setting is unencrypted";
/// Redshift has encrypted new clusters since January 2025, and version 6 of the Terraform AWS
/// provider defaults `encrypted` to true; older clusters and older providers leave it off.
const REDSHIFT_DEFAULT: &str = "Redshift encrypts clusters created from January 2025 (and AWS provider 6 turns encryption on), so an older cluster or provider without this setting is unencrypted";
const AURORA_DEFAULT: &str = "Aurora encrypts clusters created from 18 February 2026, so only an older cluster with this setting is unencrypted";

/// Whether this module assesses the resource type.
pub(super) fn supports(rtype: &str) -> bool {
    rtype == EFS || aws_messages::supports(rtype) || STORES.iter().any(|store| store.rtype == rtype)
}

/// Whether a block nested in the resource is the encryption block this module reads.
pub(super) fn switch_block(rtype: &str, kind: &str) -> bool {
    STORES.iter().any(|store| {
        store.rtype == rtype && matches!(store.switch, Switch::Block(name) if name == kind)
    })
}

/// Where a finding points.
pub(super) enum Spot<'a> {
    /// The setting that turns encryption off.
    Setting(&'a Attribute),
    /// The nested encryption block, which leaves `enabled` out (it defaults to false).
    Block(&'a Block),
    /// The switch is left out: the finding spans the resource.
    Missing(&'static str),
}

/// `Some((rule, spot))` when the resource stores data unencrypted, `None` when it is encrypted
/// or the service encrypts it by default, and an unchecked reason when the files cannot say.
pub(super) fn check<'a>(
    rtype: &str,
    body: &'a Body,
) -> Result<Option<(&'static Rule, Spot<'a>)>, Unchecked> {
    if aws_messages::supports(rtype) {
        return aws_messages::check(rtype, body);
    }
    if rtype == EFS {
        return efs(body);
    }
    let store = STORES
        .iter()
        .find(|store| store.rtype == rtype)
        .ok_or(("resource", "resource type is not yet checked"))?;
    for &(key, reason) in store.inherits {
        if present(body, key)? {
            return Err((key, reason));
        }
    }
    let spot = match store.switch {
        Switch::Flag(key) => flag(body, key, store.key)?,
        Switch::Block(name) => nested(body, name)?,
    };
    let spot = match spot {
        Some(Spot::Missing(key)) => match omitted(store, body)? {
            Omitted::Encrypted => return Ok(None),
            Omitted::Unknown(reason) => return Err((key, reason)),
            Omitted::Unencrypted => Spot::Missing(key),
        },
        Some(spot) => spot,
        None => return Ok(None),
    };
    aurora(rtype, body)?;
    Ok(Some((store.rule, spot)))
}

/// What leaving the switch out means for this resource, after its engine is read.
fn omitted(store: &Store, body: &Body) -> Result<Omitted, Unchecked> {
    match store.rtype {
        // A serverless (v1) Aurora cluster is always encrypted.
        "aws_rds_cluster" => match literal(body, "engine_mode")? {
            Some(Some("serverless")) => Ok(Omitted::Encrypted),
            Some(None) => Err(("engine_mode", "expected a literal engine mode")),
            _ => Ok(store.omitted),
        },
        // Valkey groups are encrypted at rest unless they say otherwise; Redis OSS groups are not.
        "aws_elasticache_replication_group" => match literal(body, "engine")? {
            None | Some(Some("redis")) => Ok(Omitted::Unencrypted),
            Some(Some("valkey")) => Ok(Omitted::Encrypted),
            _ => Err(("engine", "expected the literal engine redis or valkey")),
        },
        _ => Ok(store.omitted),
    }
}

/// Aurora clusters and instances: new ones are encrypted whatever the setting says.
fn aurora(rtype: &str, body: &Body) -> Result<(), Unchecked> {
    let engine = match literal(body, "engine")? {
        Some(Some(engine)) => engine,
        Some(None) => return Err(("engine", "expected a literal engine")),
        // A cluster without an engine is Aurora MySQL; an instance without one is invalid.
        None if rtype == "aws_rds_cluster" => "aurora",
        None => return Ok(()),
    };
    match rtype {
        // The AWS provider accepts exactly these cluster engines (aurora up to version 5).
        "aws_rds_cluster" => match engine {
            "mysql" | "postgres" => Ok(()),
            "aurora" | "aurora-mysql" | "aurora-postgresql" => {
                Err(("storage_encrypted", AURORA_DEFAULT))
            }
            _ => Err((
                "engine",
                "expected the literal engine aurora, aurora-mysql, aurora-postgresql, mysql or postgres",
            )),
        },
        // The AWS provider lower-cases an instance's engine.
        "aws_db_instance" if engine.to_ascii_lowercase().starts_with("aurora") => Err((
            "engine",
            "an Aurora instance takes its cluster's encryption",
        )),
        _ => Ok(()),
    }
}

fn efs(body: &Body) -> Result<Option<(&'static Rule, Spot<'_>)>, Unchecked> {
    match flag(body, "encrypted", Some("kms_key_id"))? {
        None => Ok(None),
        Some(_) => Err(("encrypted", EFS_DEFAULT)),
    }
}

/// A boolean flag: `Setting` for a literal false, `Missing` when left out, `None` for true.
fn flag<'a>(
    body: &'a Body,
    key: &'static str,
    kms: Option<&'static str>,
) -> Result<Option<Spot<'a>>, Unchecked> {
    match setting(body, key)? {
        Some(attr) => match attr.value.as_bool() {
            Some(true) => Ok(None),
            Some(false) => Ok(Some(Spot::Setting(attr))),
            None => Err((key, "expected a literal true or false")),
        },
        None => match kms {
            Some(kms) if present(body, kms)? => Err((
                kms,
                "expected the encryption flag to be set beside a KMS key",
            )),
            _ => Ok(Some(Spot::Missing(key))),
        },
    }
}

/// `enabled` inside one nested block, which defaults to false when left out.
fn nested<'a>(body: &'a Body, name: &'static str) -> Result<Option<Spot<'a>>, Unchecked> {
    if body.get_attribute(name).is_some() {
        return Err((name, "expected a nested block"));
    }
    if body
        .blocks()
        .any(|block| block.ident.as_str() == "dynamic" && label(block, 0) == Some(name))
    {
        return Err(("dynamic", "dynamic encryption blocks are not yet checked"));
    }
    let mut blocks = body.blocks().filter(|block| block.ident.as_str() == name);
    let Some(block) = blocks.next() else {
        return Ok(Some(Spot::Missing(name)));
    };
    if blocks.next().is_some() || !block.labels.is_empty() {
        return Err((name, "expected exactly one block"));
    }
    match setting(&block.body, "enabled")? {
        Some(attr) => match attr.value.as_bool() {
            Some(true) => Ok(None),
            Some(false) => Ok(Some(Spot::Setting(attr))),
            None => Err(("enabled", "expected a literal true or false")),
        },
        None => Ok(Some(Spot::Block(block))),
    }
}

/// Whether the setting is present and not a literal null (null means left out). A `dynamic`
/// block of that name may or may not produce the block, so it counts as present.
pub(super) fn present(body: &Body, key: &'static str) -> Result<bool, Unchecked> {
    if body.blocks().any(|block| {
        block.ident.as_str() == key
            || (block.ident.as_str() == "dynamic" && label(block, 0) == Some(key))
    }) {
        return Ok(true);
    }
    Ok(setting(body, key)?.is_some_and(|attr| !matches!(attr.value, Expression::Null(_))))
}

/// `None` when left out, `Some(None)` when not a literal string, else the string.
fn literal<'a>(body: &'a Body, key: &'static str) -> Result<Option<Option<&'a str>>, Unchecked> {
    Ok(setting(body, key)?.map(|attr| attr.value.as_str()))
}
