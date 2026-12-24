mod aws_s3_module;
mod policy;

use super::{
    label, resource, setting as meta, unparen, Attribute, Block, Body, Expression, File, Unchecked,
};
use hcl_edit::{expr::TraversalOperator as Op, Span};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    ops::Range,
};

const MAX_DECLARATIONS: usize = 256;
const MAX_INSTANCES: u64 = 32;
const MAX_CONTROL_INSTANCES: usize = 512;
const BUCKET: &str = "aws_s3_bucket";
const ACL: &str = "aws_s3_bucket_acl";
const POLICY: &str = "aws_s3_bucket_policy";
const BUCKET_BLOCK: &str = "aws_s3_bucket_public_access_block";
const ACCOUNT_BLOCK: &str = "aws_s3_account_public_access_block";
const OWNERSHIP: &str = "aws_s3_bucket_ownership_controls";

const FLAGS: [&str; 4] = [
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
];
const TARGET: Unchecked = ("bucket", "could not resolve the S3 bucket in this module");
const ACL_UNREAD: Unchecked = ("access_control_policy", "could not read every S3 ACL grant");
const PROVIDER: Unchecked = (
    "provider",
    "expected a local HashiCorp AWS provider configuration",
);
const PROVIDER_UNRESOLVED: Unchecked = (
    "provider",
    "could not resolve the selected AWS provider configuration, so controls in other configurations are not matched",
);

const UNSEEN_CONTROLS: Unchecked = (
    "bucket",
    "could not see every S3 access control in this deployment, so none counts as present",
);

/// The row for a control that may apply to a bucket but could not be proved.
fn absent(kind: &str) -> Unchecked {
    let reason = match kind {
        BUCKET_BLOCK => {
            "could not prove an S3 bucket public access block applies, so it counts as absent"
        }
        ACCOUNT_BLOCK => {
            "could not prove an S3 account public access block applies, so it counts as absent"
        }
        _ => "could not prove S3 ownership controls apply, so they count as absent",
    };
    ("bucket", reason)
}

pub(super) const RULES: [(&str, &str); 3] = [
    (
        "tf-aws-s3-public-acl",
        "configures an S3 bucket ACL that grants public access",
    ),
    (
        "tf-aws-s3-policy-public",
        "configures an S3 bucket policy that grants public access",
    ),
    (
        "tf-aws-s3-public-access-block-disabled",
        "leaves an S3 public access block setting disabled",
    ),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Instance<'a> {
    Single,
    Count(u64),
    Each(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Bucket<'a> {
    Name(&'a str),
    Address(&'a str, Instance<'a>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Target<'a> {
    Bucket(Bucket<'a>),
    Account,
}

pub(super) struct Match {
    pub(super) rule: (&'static str, &'static str),
    pub(super) attribute: &'static str,
    pub(super) span: Range<usize>,
    pub(super) identity: String,
}

#[derive(Default)]
pub(super) struct Assessment<'a> {
    pub(super) matches: Vec<Match>,
    pub(super) unchecked: BTreeSet<Unchecked>,
    pub(super) consumed: Option<&'a Block>,
}

impl Assessment<'_> {
    fn record(&mut self, outcome: Result<Option<Match>, Unchecked>) {
        match outcome {
            Ok(Some(finding)) => self.matches.push(finding),
            Ok(None) => {}
            Err(reason) => {
                self.unchecked.insert(reason);
            }
        }
    }
}

pub(super) struct PossibleControl<'a> {
    control: Control<'a>,
    accounts: Option<HashSet<&'a str>>,
}

impl PossibleControl<'_> {
    fn may_apply(&self, bucket: Bucket<'_>, owner_accounts: Option<&HashSet<&str>>) -> bool {
        match self.control.target {
            Some(Target::Account) => !owner_accounts
                .zip(self.accounts.as_ref())
                .is_some_and(|(owner, guard)| owner.is_disjoint(guard)),
            Some(Target::Bucket(Bucket::Name(name))) => {
                !matches!(bucket, Bucket::Name(other) if name != other)
            }
            _ => true,
        }
    }
}

#[derive(Default)]
pub(super) struct ExternalControls<'a> {
    pub(super) folder: usize,
    pub(super) unknown: bool,
    pub(super) controls: &'a [(usize, PossibleControl<'a>)],
    pub(super) unread: &'a [(usize, &'a Block)],
}

#[derive(Clone, Copy)]
enum Setting<'a> {
    Acl,
    // The module requests a new ACL, which BlockPublicAcls can reject even
    // though it leaves existing grants intact.
    RequestedAcl(&'a Block),
    Policy,
}

#[derive(Clone, Copy)]
struct Control<'a> {
    kind: &'a str,
    provider: Option<&'a str>,
    target: Option<Target<'a>>,
    bucket_module: Option<&'a str>,
    deployed: bool,
    acl: Option<bool>,
    block_acl: Option<bool>,
    policy: Option<bool>,
}

impl Control<'_> {
    fn value(self, setting: Setting<'_>) -> Option<bool> {
        match setting {
            Setting::Acl => self.acl,
            Setting::RequestedAcl(_) => Some(self.acl? || self.block_acl?),
            Setting::Policy => self.policy,
        }
    }
}

pub(super) struct Module<'a> {
    aws: bool,
    bounded: bool,
    providers: HashMap<&'a str, Option<&'a Block>>,
    buckets: HashMap<&'a str, &'a Block>,
    duplicates: HashSet<(&'a str, &'a str)>,
    controls: Vec<Control<'a>>,
}

pub(super) fn supported(kind: &str) -> bool {
    matches!(
        kind,
        BUCKET | ACL | POLICY | BUCKET_BLOCK | ACCOUNT_BLOCK | OWNERSHIP
    )
}

impl<'a> Module<'a> {
    pub(super) fn new(
        files: &'a [File],
        aws: bool,
        duplicates: HashSet<(&'a str, &'a str)>,
    ) -> Self {
        let blocks = || files.iter().flat_map(|file| file.body.blocks());
        let declarations: Vec<_> = blocks()
            .filter_map(|block| {
                resource(block)
                    .filter(|(kind, _)| supported(kind))
                    .map(|address| (address, block))
            })
            .take(MAX_DECLARATIONS + 1)
            .collect();
        let mut module = Self {
            aws,
            bounded: declarations.len() <= MAX_DECLARATIONS,
            providers: HashMap::new(),
            buckets: HashMap::new(),
            duplicates,
            controls: Vec::new(),
        };
        if !module.bounded || !aws || declarations.is_empty() {
            return module;
        }
        for block in blocks()
            .filter(|block| block.ident.as_str() == "provider" && label(block, 0) == Some("aws"))
        {
            let alias = match meta(&block.body, "alias") {
                Ok(None) => Some(""),
                Ok(Some(attr)) => attr.value.as_str().filter(|alias| !alias.is_empty()),
                Err(_) => None,
            };
            if let Some(alias) = alias {
                module
                    .providers
                    .entry(alias)
                    .and_modify(|block| *block = None)
                    .or_insert(Some(block));
            } else {
                module.aws = false;
                return module;
            }
        }
        for &((kind, name), block) in &declarations {
            if kind == BUCKET {
                module.buckets.insert(name, block);
            }
        }
        for (address, block) in declarations {
            if matches!(address.0, BUCKET_BLOCK | ACCOUNT_BLOCK | OWNERSHIP) {
                module.add_control(address, block);
                if module.controls.len() > MAX_CONTROL_INSTANCES {
                    module.bounded = false;
                    break;
                }
            }
        }
        module
    }

    /// The provider configuration a resource selects, by alias (`""` is the default), or
    /// `None` when the selection is not an `aws` provider reference. Every selection is
    /// assessed: the configuration only matters for matching controls across
    /// configurations, where an alias passed in by a caller or never declared here has no
    /// known account. The flag says whether the selection is such an unresolved one.
    fn provider(&self, body: &'a Body) -> Result<(Option<&'a str>, bool), Unchecked> {
        if setting(body, "region")?.is_some() {
            return Err((
                "region",
                "resource-level S3 region overrides are not checked",
            ));
        }
        if !self.aws {
            return Err(PROVIDER);
        }
        let provider = match meta(body, "provider")? {
            None => Some(""),
            Some(attr) => {
                let value = &attr.value;
                if value.as_variable().is_some_and(|id| id.as_str() == "aws") {
                    Some("")
                } else {
                    value.as_traversal().and_then(|traversal| {
                        match traversal.operators.as_slice() {
                            [alias]
                                if traversal
                                    .expr
                                    .as_variable()
                                    .is_some_and(|id| id.as_str() == "aws") =>
                            {
                                get_attr(alias.value())
                            }
                            _ => None,
                        }
                    })
                }
            }
        };
        let declared = provider.is_some_and(|provider| {
            self.providers
                .get(provider)
                .map_or(provider.is_empty(), Option::is_some)
        });
        Ok((provider, !declared))
    }

    fn bucket_name(body: &'a Body) -> Result<Option<&'a str>, Unchecked> {
        match setting(body, "bucket")?.and_then(|attr| attr.value.as_str()) {
            Some(name) if bucket_name(name) => Ok(Some(name)),
            Some(_) => Err(TARGET),
            None => Ok(None),
        }
    }

    fn bucket(&self, name: &'a str, instance: Instance<'a>) -> Result<Bucket<'a>, Unchecked> {
        let block = self.buckets.get(name).ok_or(TARGET)?;
        let instances = instances(&block.body)?;
        if self.duplicates.contains(&(BUCKET, name)) || !instances.contains(&instance) {
            return Err(TARGET);
        }
        self.provider(&block.body)?;
        match Self::bucket_name(&block.body)? {
            Some(bucket) if instances.len() == 1 => Ok(Bucket::Name(bucket)),
            Some(_) => Err(TARGET),
            None => Ok(Bucket::Address(name, instance)),
        }
    }

    fn referenced(
        &self,
        expression: &'a Expression,
        instance: Instance<'a>,
        attributes: &[&str],
    ) -> Result<Bucket<'a>, Unchecked> {
        let traversal = expression.as_traversal().ok_or(TARGET)?;
        if traversal
            .expr
            .as_variable()
            .is_none_or(|id| id.as_str() != BUCKET)
        {
            return Err(TARGET);
        }
        let (name, key, attr) = match traversal.operators.as_slice() {
            [name, attr] => (name, Instance::Single, attr),
            [name, index, attr] => {
                let key = match index.value() {
                    Op::LegacyIndex(index) => Instance::Count(*index.value()),
                    Op::Index(expression) => selector(expression, instance).ok_or(TARGET)?,
                    _ => return Err(TARGET),
                };
                (name, key, attr)
            }
            _ => return Err(TARGET),
        };
        if get_attr(attr.value()).is_none_or(|attr| !attributes.contains(&attr)) {
            return Err(TARGET);
        }
        self.bucket(get_attr(name.value()).ok_or(TARGET)?, key)
    }

    fn target(&self, body: &'a Body, instance: Instance<'a>) -> Result<Bucket<'a>, Unchecked> {
        let expression = &setting(body, "bucket")?.ok_or(TARGET)?.value;
        match expression.as_str() {
            Some(value) if bucket_name(value) => Ok(Bucket::Name(value)),
            _ => self.referenced(expression, instance, &["id", "bucket"]),
        }
    }

    fn resource_target(
        &self,
        address: (&'a str, &'a str),
        body: &'a Body,
        instance: Instance<'a>,
    ) -> Result<Target<'a>, Unchecked> {
        match address.0 {
            ACCOUNT_BLOCK if setting(body, "account_id")?.is_none() => Ok(Target::Account),
            ACCOUNT_BLOCK => Err(("account_id", "explicit S3 account targets are not checked")),
            BUCKET => self.bucket(address.1, instance).map(Target::Bucket),
            _ => self.target(body, instance).map(Target::Bucket),
        }
    }

    fn add_control(&mut self, address: (&'a str, &'a str), block: &'a Block) {
        let body = &block.body;
        let provider = self.provider(body).ok().and_then(|(provider, _)| provider);
        let ownership_control = address.0 == OWNERSHIP;
        let supported_shape = body
            .blocks()
            .all(|block| metadata(block) || (ownership_control && block.ident.as_str() == "rule"));
        let (acl, policy) = if ownership_control {
            (
                ownership(body).ok().map(|(_, enabled)| enabled),
                Some(false),
            )
        } else if supported_shape {
            (flag(body, FLAGS[1]).ok(), flag(body, FLAGS[3]).ok())
        } else {
            (None, None)
        };
        let block_acl = if ownership_control {
            Some(false)
        } else {
            flag(body, FLAGS[0]).ok()
        };
        let expansion = instances(body);
        let mut add = |instance, exists| {
            self.controls.push(Control {
                kind: address.0,
                bucket_module: aws_s3_module::bucket_module(block),
                provider,
                target: if supported_shape || address.0 == ACCOUNT_BLOCK {
                    self.resource_target(address, body, instance).ok()
                } else {
                    None
                },
                deployed: exists && supported_shape && !self.duplicates.contains(&address),
                acl,
                block_acl,
                policy,
            });
        };
        match expansion {
            Ok(instances) => instances
                .into_iter()
                .for_each(|instance| add(instance, true)),
            Err(_) => add(Instance::Single, false),
        }
    }

    fn bucket_provider(&self, bucket: Bucket<'_>) -> Option<&'a str> {
        let block = match bucket {
            Bucket::Address(name, _) => self.buckets.get(name).copied()?,
            Bucket::Name(name) => {
                let mut matches = self
                    .buckets
                    .iter()
                    .filter(|(_, block)| Self::bucket_name(&block.body) == Ok(Some(name)));
                let (address, block) = matches.next()?;
                if matches.next().is_some()
                    || self.duplicates.contains(&(BUCKET, *address))
                    || instances(&block.body).ok()?.len() != 1
                {
                    return None;
                }
                block
            }
        };
        self.provider(&block.body).ok()?.0
    }

    fn account(&self, provider: &str) -> Option<HashSet<&'a str>> {
        let body = &self.providers.get(provider)?.as_ref()?.body;
        if setting(body, "skip_requesting_account_id")
            .ok()?
            .is_some_and(|attr| attr.value.as_bool() != Some(false))
            || body.blocks().any(|block| {
                block.ident.as_str() == "endpoints"
                    || (block.ident.as_str() == "dynamic" && label(block, 0) == Some("endpoints"))
            })
        {
            return None;
        }
        let ids = setting(body, "allowed_account_ids")
            .ok()??
            .value
            .as_array()?;
        if ids.len() > MAX_INSTANCES as usize {
            return None;
        }
        let accounts: HashSet<_> = ids
            .iter()
            .map(|expr| {
                expr.as_str()
                    .filter(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_digit()))
            })
            .collect::<Option<_>>()?;
        (!accounts.is_empty()).then_some(accounts)
    }

    /// Whether two selections are the same configuration: only the same alias is. Disjoint
    /// literal accounts are provably different; anything else is unknown.
    fn same_account(&self, a: Option<&str>, b: Option<&str>) -> Option<bool> {
        let (a, b) = a.zip(b)?;
        if a == b {
            return Some(true);
        }
        let (a, b) = (self.account(a)?, self.account(b)?);
        a.is_disjoint(&b).then_some(false)
    }

    pub(super) fn controls_complete(&self) -> bool {
        self.bounded && self.aws
    }

    pub(super) fn possible_controls(
        &self,
        resolved_deployment: bool,
    ) -> impl Iterator<Item = PossibleControl<'a>> + '_ {
        self.controls.iter().map(move |&control| PossibleControl {
            control,
            accounts: (resolved_deployment && control.target == Some(Target::Account))
                .then(|| self.account(control.provider?))
                .flatten(),
        })
    }

    /// `None` when a control proves the setting blocked for the bucket, else the rows
    /// naming each control that may apply. A control counts only when it is literal,
    /// exists, and is on the same bucket through the same provider alias; otherwise it
    /// counts as absent and the finding is shown.
    fn exposed(
        &self,
        bucket: Bucket<'_>,
        provider: Option<&str>,
        setting: Setting<'_>,
        external: &ExternalControls<'_>,
    ) -> Option<BTreeSet<Unchecked>> {
        let owner = self.bucket_provider(bucket);
        // Values of the controls proven to manage the setting, by kind.
        let mut managed: HashMap<&str, Vec<Option<bool>>> = HashMap::new();
        // Kinds with an unproven control that may block, or may leave the setting open.
        let mut may_block = HashSet::new();
        let mut may_open = HashSet::new();
        for control in &self.controls {
            if matches!(setting, Setting::Policy) && control.kind == OWNERSHIP {
                continue;
            }
            let matched = match control.target {
                Some(Target::Account) => self.same_account(owner, control.provider),
                Some(Target::Bucket(other)) => match (bucket, other) {
                    (Bucket::Name(_), Bucket::Address(..))
                    | (Bucket::Address(..), Bucket::Name(_)) => None,
                    _ if bucket != other => Some(false),
                    // Distinct credentials may still manage the same bucket.
                    _ => self
                        .same_account(provider, control.provider)
                        .filter(|same| *same),
                },
                None => None,
            };
            if matched == Some(false) {
                continue;
            }
            let active = control.value(setting);
            if let Setting::RequestedAcl(call) = setting {
                if active != Some(false) && !control.other_bucket(call, external) {
                    return None;
                }
            }
            if matched == Some(true) && control.deployed {
                managed.entry(control.kind).or_default().push(active);
                continue;
            }
            if active != Some(false) {
                may_block.insert(control.kind);
            }
            if active != Some(true) {
                may_open.insert(control.kind);
            }
        }

        let accounts = owner.and_then(|owner| self.account(owner));
        for (_, candidate) in external.controls.iter().filter(|(folder, candidate)| {
            *folder != external.folder
                && !(matches!(setting, Setting::Policy) && candidate.control.kind == OWNERSHIP)
                && candidate.may_apply(bucket, accounts.as_ref())
        }) {
            let active = candidate.control.value(setting);
            // A declared bucket inside the other folder is distinct from a
            // child input, which could be this call's own bucket output.
            if matches!(setting, Setting::RequestedAcl(_))
                && active != Some(false)
                && !matches!(
                    candidate.control.target,
                    Some(Target::Bucket(Bucket::Address(..)))
                )
            {
                return None;
            }
            if active != Some(false) {
                may_block.insert(candidate.control.kind);
            }
            if active != Some(true) {
                may_open.insert(candidate.control.kind);
            }
        }

        // Controls in configurations that could not be read may override any setting. A
        // module call that was not read can only target the bucket through its arguments.
        let unknown = external.unknown
            || external
                .unread
                .iter()
                .map(|(_, module)| *module)
                .filter(|module| !matches!(setting, Setting::RequestedAcl(known) if std::ptr::eq(known, *module)))
                .any(|module| may_name(&module.body, bucket));
        if !unknown
            && managed.iter().any(|(kind, values)| {
                values.iter().all(|active| *active == Some(true)) && !may_open.contains(kind)
            })
        {
            return None;
        }
        let mut rows: BTreeSet<_> = managed
            .into_iter()
            .filter(|(_, values)| values.iter().any(|active| *active != Some(false)))
            .map(|(kind, _)| kind)
            .chain(may_block)
            .map(absent)
            .collect();
        if unknown {
            rows.insert(UNSEEN_CONTROLS);
        }
        Some(rows)
    }

    pub(super) fn check(
        &self,
        block: &'a Block,
        address: (&'a str, &'a str),
        external: &ExternalControls<'_>,
    ) -> Result<Assessment<'a>, Unchecked> {
        if !self.bounded {
            return Err(("resource", "S3 declaration limit exceeded in this module"));
        }
        if self.duplicates.contains(&address) {
            return Err(("resource", "duplicate resource address"));
        }
        let body = &block.body;
        let mut result = Assessment::default();
        let instances = instances(body)?;
        if instances.is_empty() {
            return Ok(result);
        }
        let (provider, unresolved) = self.provider(body)?;
        if unresolved {
            result.unchecked.insert(PROVIDER_UNRESOLVED);
        }
        let access_block = matches!(address.0, BUCKET_BLOCK | ACCOUNT_BLOCK);
        let supported_shape = !access_block || body.blocks().all(metadata);
        if !supported_shape {
            result
                .unchecked
                .insert(("resource", "unsupported block in an S3 public access block"));
        }
        // Omitted flags default to false in the AWS provider. They count even when the
        // bucket or account is unresolved, unless an unsupported block such as
        // ignore_changes could keep a live value or the block names no bucket at all.
        let omitted_flags_count = supported_shape
            && (address.0 == ACCOUNT_BLOCK || matches!(setting(body, "bucket"), Ok(Some(_))));
        for instance in instances {
            let target = self
                .resource_target(address, body, instance)
                .inspect_err(|reason| {
                    result.unchecked.insert(*reason);
                })
                .ok();
            let finding = |index: usize, attribute, span, evidence: &str| {
                let identity = match target {
                    Some(target) => format!("{target:?}"),
                    None => {
                        let key = if address.0 == ACCOUNT_BLOCK {
                            "account_id"
                        } else {
                            "bucket"
                        };
                        body.get_attribute(key)
                            .map_or_else(|| "unresolved".into(), |attr| attr.value.to_string())
                    }
                };
                Match {
                    rule: RULES[index],
                    attribute,
                    span,
                    identity: format!(
                        "{}:{identity}:{instance:?}:{attribute}:{evidence}",
                        provider.map_or_else(
                            || body
                                .get_attribute("provider")
                                .map_or_else(String::new, |attr| attr.value.to_string()),
                            str::to_owned,
                        )
                    ),
                }
            };
            match address.0 {
                BUCKET_BLOCK | ACCOUNT_BLOCK => {
                    for key in FLAGS {
                        // A flag set to null is omitted and takes the provider default.
                        if matches!(setting(body, key), Ok(None)) && !omitted_flags_count {
                            continue;
                        }
                        let location = body
                            .get_attribute(key)
                            .map_or(block as &dyn Span, |attr| attr as &dyn Span);
                        result.record(flag(body, key).map(|enabled| {
                            (!enabled).then(|| finding(2, key, span(location), ""))
                        }));
                    }
                }
                OWNERSHIP if target.is_some() => match ownership(body) {
                    Ok((rule, _)) => result.consumed = Some(rule),
                    Err(reason) => {
                        result.unchecked.insert(reason);
                    }
                },
                _ => {
                    let Some(Target::Bucket(bucket)) = target else {
                        continue;
                    };
                    if matches!(address.0, BUCKET | ACL) {
                        let acl = public_acl(body, address.0 == ACL);
                        if address.0 == ACL && acl.is_ok() {
                            result.consumed = body
                                .blocks()
                                .find(|child| child.ident.as_str() == "access_control_policy");
                        }
                        let outcome = acl.map(|(access, unread)| {
                            if unread {
                                result.unchecked.insert(ACL_UNREAD);
                            }
                            let (key, location, acl) = access?;
                            let rows = self.exposed(bucket, provider, Setting::Acl, external)?;
                            result.unchecked.extend(rows);
                            Some(finding(0, key, location, &acl))
                        });
                        result.record(outcome);
                    }
                    if matches!(address.0, BUCKET | POLICY) {
                        let outcome = (|| {
                            let Some(attribute) = setting(body, "policy")? else {
                                return if address.0 == POLICY {
                                    Err(("policy", "expected an S3 bucket policy"))
                                } else {
                                    Ok(None)
                                };
                            };
                            let Some((exposure, unread, deny)) =
                                policy::public(&attribute.value, bucket, |expr| {
                                    self.referenced(expr, instance, &["arn"]).ok()
                                })?
                            else {
                                return Ok(None);
                            };
                            if unread {
                                result.unchecked.insert(policy::UNREAD);
                            }
                            let Some(rows) =
                                self.exposed(bucket, provider, Setting::Policy, external)
                            else {
                                return Ok(None);
                            };
                            result.unchecked.extend(rows);
                            if deny {
                                result.unchecked.insert(policy::DENY);
                            }
                            Ok(Some(finding(1, "policy", span(attribute), &exposure)))
                        })();
                        result.record(outcome);
                    }
                }
            }
        }
        Ok(result)
    }
}

fn bucket_name(value: &str) -> bool {
    (3..=63).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
}

fn metadata(block: &Block) -> bool {
    match block.ident.as_str() {
        "timeouts" => true,
        "lifecycle" => matches!(meta(&block.body, "ignore_changes"), Ok(None)),
        _ => false,
    }
}

fn span(node: &dyn Span) -> Range<usize> {
    node.span().expect("parsed Terraform has source spans")
}

fn get_attr(operator: &Op) -> Option<&str> {
    match operator {
        Op::GetAttr(id) => Some(id.as_str()),
        _ => None,
    }
}

fn selector<'a>(expression: &'a Expression, instance: Instance<'a>) -> Option<Instance<'a>> {
    if let Some(key) = expression.as_str() {
        return Some(Instance::Each(key));
    }
    if let Some(index) = expression.as_number().and_then(|number| number.as_u64()) {
        return Some(Instance::Count(index));
    }
    let traversal = expression.as_traversal()?;
    let [field] = traversal.operators.as_slice() else {
        return None;
    };
    match (
        traversal.expr.as_variable()?.as_str(),
        get_attr(field.value())?,
        instance,
    ) {
        ("count", "index", Instance::Count(_)) | ("each", "key", Instance::Each(_)) => {
            Some(instance)
        }
        _ => None,
    }
}

pub(super) fn deployed(body: &Body) -> Option<bool> {
    instances(body).ok().map(|instances| !instances.is_empty())
}

fn instances(body: &Body) -> Result<Vec<Instance<'_>>, Unchecked> {
    match (meta(body, "count")?, meta(body, "for_each")?) {
        (None, None) => Ok(vec![Instance::Single]),
        (Some(count), None) => {
            let count = count
                .value
                .as_number()
                .and_then(|number| number.as_u64())
                .filter(|&count| count <= MAX_INSTANCES)
                .ok_or(("count", "expected a bounded literal S3 instance count"))?;
            Ok((0..count).map(Instance::Count).collect())
        }
        (None, Some(each)) => {
            let unknown = (
                "for_each",
                "expected a bounded S3 object or literal string set",
            );
            let mut keys = HashSet::new();
            if let Some(object) = each.value.as_object() {
                for (key, _) in object.iter() {
                    let key = key
                        .as_ident()
                        .map(|id| id.as_str())
                        .or_else(|| key.as_expr().and_then(Expression::as_str))
                        .ok_or(unknown)?;
                    if !keys.insert(key) {
                        return Err(unknown);
                    }
                }
            } else if let Some(items) =
                function(&each.value, "toset").and_then(Expression::as_array)
            {
                for item in items.iter() {
                    keys.insert(item.as_str().ok_or(unknown)?);
                }
            } else {
                return Err(unknown);
            }
            if keys.len() as u64 > MAX_INSTANCES {
                return Err(unknown);
            }
            let mut keys: Vec<_> = keys.into_iter().collect();
            keys.sort_unstable();
            Ok(keys.into_iter().map(Instance::Each).collect())
        }
        _ => Err(("count", "S3 count and for_each cannot both be set")),
    }
}

/// Whether the arguments of a module call could name the bucket: a reference, function
/// call or passed provider may carry any value, and a literal string may hold the name.
fn may_name(body: &Body, bucket: Bucket<'_>) -> bool {
    fn literal(expr: &Expression, bucket: Bucket<'_>) -> bool {
        let text = |value: &str| !matches!(bucket, Bucket::Name(name) if value.contains(name));
        match unparen(expr) {
            Expression::Null(_) | Expression::Bool(_) | Expression::Number(_) => true,
            Expression::String(value) => text(value),
            Expression::Array(values) => values.iter().all(|value| literal(value, bucket)),
            // An unquoted key is the same string as its quoted form.
            Expression::Object(object) => object.iter().all(|(key, value)| {
                key.as_ident().map_or_else(
                    || key.as_expr().is_none_or(|key| literal(key, bucket)),
                    |key| text(key.as_str()),
                ) && literal(value.expr(), bucket)
            }),
            _ => false,
        }
    }
    body.attributes()
        .any(|attribute| !literal(&attribute.value, bucket))
}

fn function<'a>(expr: &'a Expression, name: &str) -> Option<&'a Expression> {
    let call = expr.as_func_call()?;
    (!call.name.is_namespaced()
        && call.name.name.as_str() == name
        && call.args.len() == 1
        && !call.args.expand_final())
    .then(|| call.args.get(0))
    .flatten()
}

/// Terraform treats an optional argument set to null as omitted. Meta-arguments such as
/// `count` and `provider` use [`meta`] instead, because null is an error there.
fn setting<'a>(body: &'a Body, key: &'static str) -> Result<Option<&'a Attribute>, Unchecked> {
    Ok(meta(body, key)?.filter(|attr| !unparen(&attr.value).is_null()))
}

fn flag(body: &Body, key: &'static str) -> Result<bool, Unchecked> {
    let Some(attribute) = setting(body, key)? else {
        return Ok(false);
    };
    let value = unparen(&attribute.value);
    // Terraform converts the strings "true" and "false" to booleans.
    value
        .as_bool()
        .or_else(|| match value.as_str() {
            Some("true") => Some(true),
            Some("false") => Some(false),
            _ => None,
        })
        .ok_or((key, "expected a literal S3 access block flag"))
}

fn ownership(body: &Body) -> Result<(&Block, bool), Unchecked> {
    let unknown = ("rule", "expected a literal S3 ownership rule");
    let mut blocks = body.blocks().filter(|block| !metadata(block));
    let rule = blocks
        .next()
        .filter(|block| {
            block.ident.as_str() == "rule"
                && block.labels.is_empty()
                && block.body.blocks().next().is_none()
                && blocks.next().is_none()
        })
        .ok_or(unknown)?;
    match setting(&rule.body, "object_ownership")?.and_then(|attr| attr.value.as_str()) {
        Some("BucketOwnerEnforced") => Ok((rule, true)),
        Some("BucketOwnerPreferred" | "ObjectWriter") => Ok((rule, false)),
        _ => Err(unknown),
    }
}

type AclMatch = (&'static str, Range<usize>, String);
/// A public grant, if any, and whether other grants could not be read.
type AclOutcome = (Option<AclMatch>, bool);

fn public_acl(body: &Body, standalone: bool) -> Result<AclOutcome, Unchecked> {
    let unknown = (
        "acl",
        "expected a literal S3 canned ACL or supported grant blocks",
    );
    let mut policies = body
        .blocks()
        .filter(|block| block.ident.as_str() == "access_control_policy");
    let policy = policies.next();
    if policies.next().is_some()
        || setting(body, "access_control_policy")?.is_some()
        || body.blocks().any(|block| {
            block.ident.as_str() == "dynamic"
                && matches!(label(block, 0), Some("access_control_policy" | "grant"))
        })
        || body.blocks().any(|block| block.ident.as_str() == "grant")
    {
        return Err(unknown);
    }
    match (setting(body, "acl")?, policy) {
        (Some(acl), None) => match acl.value.as_str() {
            Some(value @ ("public-read" | "public-read-write" | "authenticated-read")) => {
                Ok((Some(("acl", span(acl), value.into())), false))
            }
            Some(
                "private"
                | "aws-exec-read"
                | "bucket-owner-read"
                | "bucket-owner-full-control"
                | "log-delivery-write",
            ) => Ok((None, false)),
            _ => Err(unknown),
        },
        (None, Some(policy)) if standalone => acl_grants(policy),
        (None, None) if !standalone => Ok((None, false)),
        _ => Err(unknown),
    }
}

/// Grants only add access, so each grant is read on its own: an unreadable grant cannot
/// withdraw a public one, and it is reported as unchecked beside any public finding.
fn acl_grants(policy: &Block) -> Result<AclOutcome, Unchecked> {
    let unknown = (
        "access_control_policy",
        "expected explicit S3 ACL grant types, permissions and group URIs",
    );
    let mut public = Vec::new();
    let mut location = None;
    let mut grants = 0;
    let mut owner = false;
    let mut unread = false;
    if !policy.labels.is_empty() || policy.body.attributes().next().is_some() {
        return Err(unknown);
    }
    for block in policy.body.blocks() {
        match (block.ident.as_str(), block.labels.is_empty()) {
            ("owner", true)
                if !owner
                    && block.body.blocks().next().is_none()
                    && setting(&block.body, "id")?.is_some() =>
            {
                owner = true;
            }
            ("grant", true) => {
                grants += 1;
                match grant(block) {
                    Some(Some(value)) => {
                        location.get_or_insert_with(|| span(block));
                        public.push(value);
                    }
                    Some(None) => {}
                    None => unread = true,
                }
            }
            ("dynamic", false) if label(block, 0) == Some("grant") => {
                grants += 1;
                unread = true;
            }
            _ => return Err(unknown),
        }
    }
    if grants == 0 || !owner || (unread && public.is_empty()) {
        return Err(unknown);
    }
    public.sort_unstable();
    public.dedup();
    Ok((
        location.map(|location| ("access_control_policy", location, public.join(";"))),
        unread,
    ))
}

fn text<'a>(body: &'a Body, key: &'static str) -> Option<Option<&'a str>> {
    setting(body, key)
        .ok()
        .map(|attr| attr.and_then(|attr| attr.value.as_str()))
}

/// The public grantee and permission of one literal grant, `Some(None)` for a grant that is
/// not public, or `None` when the grant cannot be read.
fn grant(grant: &Block) -> Option<Option<String>> {
    let mut grantees = grant.body.blocks();
    let grantee = grantees.next().filter(|b| {
        b.ident.as_str() == "grantee"
            && b.labels.is_empty()
            && b.body.blocks().next().is_none()
            && grantees.next().is_none()
    })?;
    let permission @ ("READ" | "WRITE" | "READ_ACP" | "WRITE_ACP" | "FULL_CONTROL") =
        text(&grant.body, "permission")??
    else {
        return None;
    };
    let present = |key| setting(&grantee.body, key).ok().map(|attr| attr.is_some());
    match (text(&grantee.body, "type")?, present("uri")?) {
        (Some("Group"), true) => match text(&grantee.body, "uri")?? {
            value @ ("http://acs.amazonaws.com/groups/global/AllUsers"
            | "http://acs.amazonaws.com/groups/global/AuthenticatedUsers") => {
                Some(Some(format!("{value}:{permission}")))
            }
            "http://acs.amazonaws.com/groups/s3/LogDelivery" => Some(None),
            _ => None,
        },
        (Some("CanonicalUser"), false) if present("id")? => Some(None),
        (Some("AmazonCustomerByEmail"), false) if present("email_address")? => Some(None),
        _ => None,
    }
}
