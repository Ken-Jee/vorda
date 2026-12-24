//! Known S3 registry module inputs. The module itself always stays unchecked.
use super::super::{deployment, unique_attributes, Block};
use super::{
    get_attr, label, public_acl, Bucket, ExternalControls, Module, Setting, Unchecked, RULES,
};
use std::collections::BTreeSet;

const SOURCE: &str = "terraform-aws-modules/s3-bucket/aws";
const MESSAGE: &str = "requests broad access to the bucket through its access list. If bucket ownership and account controls permit it, people outside your organization could read the bucket listing. Set acl to private and grant access only to trusted accounts.";

const WRITE_MESSAGE: &str = "requests broad read and write access to the bucket. If bucket ownership and account controls permit it, people outside your organization could list, write or delete objects. Set acl to private and grant access only to trusted accounts.";

// v3.9.0 switched both ACL protection defaults on. A floating constraint can
// select a release on either side of that boundary.
fn minor(version: &str) -> Option<u32> {
    let version = version.trim();
    let exact = version.strip_prefix('=').unwrap_or(version).trim();
    let (3, minor, patch) = deployment::parse_version(exact)? else {
        return None;
    };
    // Published 3.x releases in the Terraform registry. Do not infer
    // controls for an unknown patch or an abbreviated constraint.
    let last_patch = match minor {
        0 | 1 | 3 | 4 | 6 | 10 | 14 => 1,
        2 => 4,
        5 | 7 | 9 | 11..=13 => 0,
        8 | 15 => 2,
        _ => return None,
    };
    (patch <= last_patch && exact.matches('.').count() == 2).then_some(minor)
}

fn bucket_module_source(block: &Block) -> bool {
    deployment::source(block).is_some_and(|source| {
        source
            .strip_prefix("registry.terraform.io/")
            .unwrap_or(source)
            == SOURCE
    })
}

impl<'a> Module<'a> {
    pub(in super::super) fn registry_acl(
        &self,
        block: &'a Block,
        external: &ExternalControls<'_>,
    ) -> Option<(super::Match, BTreeSet<Unchecked>)> {
        if !bucket_module_source(block)
            || !self.controls_complete()
            || external.unknown
            || block.body.blocks().next().is_some()
        {
            return None;
        }
        let args = unique_attributes(&block.body)?;
        let version = minor(args.get("version")?.as_str()?)?;
        let flag = |name: &str, default| {
            args.get(name)
                .map_or(Some(default), |value| value.as_bool())
        };
        if [
            "count",
            "for_each",
            "providers",
            "grant",
            "bucket_prefix",
            "region",
            "provider",
        ]
        .iter()
        .any(|k| args.contains_key(k))
            || !flag("create_bucket", true)?
            || !flag("putin_khuylo", true)?
            || !flag("attach_public_policy", true)?
            || flag("block_public_acls", version >= 9)?
            || flag("ignore_public_acls", version >= 9)?
        {
            return None;
        }
        if flag("control_object_ownership", false)? {
            let ownership = match args.get("object_ownership") {
                Some(value) => value.as_str()?,
                None if version < 9 => "ObjectWriter",
                None => "BucketOwnerEnforced",
            };
            if !matches!(ownership, "BucketOwnerPreferred" | "ObjectWriter") {
                return None;
            }
        }
        let (attribute, span, identity) = public_acl(&block.body, false).ok()?.0?;
        let bucket = Self::bucket_name(&block.body).ok()??;
        // Another call naming the same bucket may manage its protections.
        if external.unread.iter().any(|(_, other)| {
            !std::ptr::eq(block, *other)
                && Module::bucket_name(&other.body).ok().flatten() == Some(bucket)
        }) {
            return None;
        }
        let rows = self.exposed(
            Bucket::Name(bucket),
            Some(""),
            Setting::RequestedAcl(block),
            external,
        )?;
        let message = if identity == "public-read-write" {
            WRITE_MESSAGE
        } else {
            MESSAGE
        };
        let hit = super::Match {
            rule: (RULES[0].0, message),
            attribute,
            span,
            identity: format!("{bucket}:{identity}"),
        };
        Some((hit, rows))
    }
}

// A different bucket resource or a different module's bucket output is
// indirect evidence. A reference to this call's own output is a direct guard.
impl super::Control<'_> {
    pub(super) fn other_bucket(&self, call: &Block, external: &ExternalControls<'_>) -> bool {
        match self.target {
            Some(super::Target::Bucket(Bucket::Address(..))) => true,
            None => self.bucket_module.is_some_and(|name| {
                Some(name) != label(call, 0)
                    && external.unread.iter().any(|(folder, other)| {
                        *folder == external.folder
                            && label(other, 0) == Some(name)
                            && bucket_module_source(other)
                            && matches!(Module::bucket_name(&other.body), Ok(Some(_)))
                    })
            }),
            _ => false,
        }
    }
}

pub(super) fn bucket_module(block: &Block) -> Option<&str> {
    let expr = &block.body.get_attribute("bucket")?.value;
    let path = super::unparen(expr).as_traversal()?;
    let [name, output] = path.operators.as_slice() else {
        return None;
    };
    if path.expr.as_variable()?.as_str() != "module" || get_attr(output.value())? != "s3_bucket_id"
    {
        return None;
    }
    get_attr(name.value())
}
