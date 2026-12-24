//! Shared reading for Google Cloud (`google_*`) resources: provider scope, single nested
//! blocks and literal settings. Each rule family lives in its own `google_*.rs` module.

use super::{label, unparen, File, Resources, Unchecked};
use hcl_edit::{
    expr::{Expression, ObjectKey, TraversalOperator},
    structure::{Attribute, Block, Body},
    Span,
};
use std::{
    collections::{BTreeSet, HashMap},
    ops::Range,
};

pub(super) type IamPolicies<'a> = HashMap<&'a str, Option<&'a Block>>;

pub(super) struct Rule {
    pub id: &'static str,
    pub message: &'static str,
    pub severity: &'static str,
}

pub(super) struct Match {
    pub rule: &'static Rule,
    /// The setting the finding is about, as a path below the resource (also its fingerprint value).
    pub setting: &'static str,
    pub span: Range<usize>,
    pub baseline_eligible: bool,
}

#[derive(Default)]
pub(super) struct Assessment {
    pub matches: Vec<Match>,
    pub unchecked: BTreeSet<Unchecked>,
}

impl Assessment {
    pub fn report(&mut self, rule: &'static Rule, setting: &'static str, at: Range<usize>) {
        self.matches.push(Match {
            rule,
            setting,
            span: at,
            baseline_eligible: true,
        });
    }

    pub fn report_grant(&mut self, rule: &'static Rule, setting: &'static str, at: Range<usize>) {
        self.matches.push(Match {
            rule,
            setting,
            span: at,
            baseline_eligible: false,
        });
    }
}

pub(super) fn span(node: &impl Span) -> Range<usize> {
    node.span().expect("parsed Terraform has source spans")
}

pub(super) fn supported(kind: &str) -> bool {
    super::google_sql::supported(kind)
        || super::google_compute::supported(kind)
        || super::google_data::supported(kind)
        || super::google_gke::supported(kind)
        || super::google_network::supported(kind)
}

pub(super) fn rule_catalogue() -> impl Iterator<Item = (&'static str, &'static str)> {
    super::google_sql::RULES
        .iter()
        .chain(super::google_compute::RULES.iter())
        .chain(super::google_data::RULES.iter())
        .chain(super::google_gke::RULES.iter())
        .chain(super::google_network::RULES.iter())
        .map(|rule| (rule.id, rule.message))
}

/// Indexes `data "google_iam_policy" "<name>"` declarations across a folder.
/// Duplicate declarations or data sources using `count`/`for_each` map to `None`.
pub(super) fn index_iam_policies(files: &[File]) -> IamPolicies<'_> {
    let mut policies: IamPolicies<'_> = HashMap::new();
    for block in files.iter().flat_map(|file| file.body.blocks()) {
        if block.ident.as_str() != "data" || block.labels.len() != 2 {
            continue;
        }
        if label(block, 0) != Some("google_iam_policy") {
            continue;
        }
        let Some(name) = label(block, 1) else {
            continue;
        };
        let valid = block.body.get_attribute("count").is_none()
            && block.body.get_attribute("for_each").is_none()
            && default_provider(&block.body);
        let value = valid.then_some(block);
        policies
            .entry(name)
            .and_modify(|existing| *existing = None)
            .or_insert(value);
    }
    policies
}

pub(super) fn direct_data_attribute(expression: &Expression) -> Option<(&str, &str, &str)> {
    let traversal = unparen(expression).as_traversal()?;
    if traversal.expr.as_variable()?.as_str() != "data" {
        return None;
    }
    let [kind, name, attribute] = traversal.operators.as_slice() else {
        return None;
    };
    let (
        TraversalOperator::GetAttr(kind),
        TraversalOperator::GetAttr(name),
        TraversalOperator::GetAttr(attribute),
    ) = (kind.value(), name.value(), attribute.value())
    else {
        return None;
    };
    Some((kind.as_str(), name.as_str(), attribute.as_str()))
}

/// Checks one top-level Google resource. `declared` is false when any file in the folder maps
/// the `google` or `google-beta` provider name to a source other than HashiCorp's.
pub(super) fn check(
    block: &Block,
    address: (&str, &str),
    declared: bool,
    resources: &Resources<'_>,
    iam_policies: &IamPolicies<'_>,
) -> Assessment {
    let mut assessment = Assessment::default();
    if let Err(reason) = super::unexpanded(block, address, resources) {
        assessment.unchecked.insert(reason);
        return assessment;
    }
    if !declared || !default_provider(&block.body) {
        assessment.unchecked.insert((
            "provider",
            "only the HashiCorp google and google-beta providers are checked",
        ));
        return assessment;
    }
    if super::google_sql::supported(address.0) {
        super::google_sql::check(block, &mut assessment);
    } else if super::google_compute::supported(address.0) {
        super::google_compute::check(block, address.0, resources, &mut assessment);
    } else if super::google_data::supported(address.0) {
        super::google_data::check(block, address.0, iam_policies, &mut assessment);
    } else if super::google_gke::supported(address.0) {
        super::google_gke::check(block, address.0, &mut assessment);
    } else if super::google_network::supported(address.0) {
        super::google_network::check(block, address.0, &mut assessment);
    }
    assessment
}

/// True unless a `required_providers` entry for `google` or `google-beta` names another source.
pub(super) fn declared(body: &Body) -> bool {
    body.blocks()
        .filter(|block| block.ident.as_str() == "terraform")
        .flat_map(|block| block.body.blocks())
        .filter(|block| block.ident.as_str() == "required_providers")
        .flat_map(|block| block.body.attributes())
        .filter(|attr| matches!(attr.key.as_str(), "google" | "google-beta"))
        .all(|attr| {
            let name = attr.key.as_str();
            match unparen(&attr.value) {
                // The legacy version-only form keeps the default HashiCorp source.
                Expression::String(_) => true,
                Expression::Object(object) => object.iter().all(|(key, value)| {
                    let key = match key {
                        ObjectKey::Ident(id) => Some(id.as_str()),
                        ObjectKey::Expression(expr) => expr.as_str(),
                    };
                    match key {
                        Some("source") => value
                            .expr()
                            .as_str()
                            .is_some_and(|source| hashicorp_source(name, source)),
                        Some(_) => true,
                        None => false,
                    }
                }),
                _ => false,
            }
        })
}

fn hashicorp_source(name: &str, source: &str) -> bool {
    let source = source.to_ascii_lowercase();
    let source = source
        .strip_prefix("registry.terraform.io/")
        .unwrap_or(&source);
    source.strip_prefix("hashicorp/") == Some(name)
}

/// No `provider` setting, or a plain reference to a `google` or `google-beta` configuration
/// (optionally with an alias). Provider configurations choose the project, region and
/// credentials, never the settings these rules read.
fn default_provider(body: &Body) -> bool {
    let Some(attr) = body.get_attribute("provider") else {
        return true;
    };
    let value = unparen(&attr.value);
    let (root, operators) = match value {
        Expression::Variable(name) => (name.as_str(), &[][..]),
        Expression::Traversal(traversal) => match traversal.expr.as_variable() {
            Some(name) => (name.as_str(), traversal.operators.as_slice()),
            None => return false,
        },
        _ => return false,
    };
    matches!(root, "google" | "google-beta")
        && match operators {
            [] => true,
            [alias] => matches!(alias.value(), TraversalOperator::GetAttr(_)),
            _ => false,
        }
}

/// The one plain nested block called `name`, if any. Dynamic blocks, repeated blocks, labelled
/// blocks and the same name written as an attribute are unchecked.
pub(super) fn single<'a>(
    body: &'a Body,
    name: &'static str,
) -> Result<Option<&'a Block>, Unchecked> {
    blocks(body, name).and_then(|found| match found.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(*one)),
        _ => Err((name, "expected at most one block")),
    })
}

/// Every plain nested block called `name`, in source order.
pub(super) fn blocks<'a>(body: &'a Body, name: &'static str) -> Result<Vec<&'a Block>, Unchecked> {
    if body.get_attribute(name).is_some() {
        return Err((name, "expected nested blocks, not an attribute"));
    }
    let mut found = Vec::new();
    for block in body.blocks() {
        if block.ident.as_str() == "dynamic" && label(block, 0) == Some(name) {
            return Err((name, "dynamic blocks are not yet checked"));
        }
        if block.ident.as_str() == name {
            if !block.labels.is_empty() {
                return Err((name, "expected an unlabelled block"));
            }
            found.push(block);
        }
    }
    Ok(found)
}

/// The one setting called `key`, treating `key = null` as omitted (as Terraform does).
pub(super) fn attribute<'a>(
    body: &'a Body,
    key: &'static str,
) -> Result<Option<&'a Attribute>, Unchecked> {
    Ok(super::setting(body, key)?.filter(|attr| !unparen(&attr.value).is_null()))
}

/// A literal string, or a number or bool written where Terraform expects a string.
pub(super) fn string(value: &Expression) -> Option<String> {
    match unparen(value) {
        Expression::String(text) => Some(text.value().clone()),
        Expression::Number(number) => Some(number.value().to_string()),
        Expression::Bool(flag) => Some(flag.value().to_string()),
        _ => None,
    }
}

/// A literal bool, or the strings `"true"` and `"false"` as Terraform converts them.
pub(super) fn boolean(value: &Expression) -> Option<bool> {
    match unparen(value) {
        Expression::Bool(flag) => Some(*flag.value()),
        Expression::String(text) => match text.value().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}
