use super::{iam_attachment::configured_value, label, setting, unparen};
use hcl_edit::{
    expr::TraversalOperator,
    structure::{Block, Body},
};
use regex::Regex;
use std::{collections::HashMap, sync::LazyLock};

/// The folder's AWS provider configurations, used to resolve resource regions.
#[derive(Default)]
pub(super) struct Providers<'a> {
    configurations: HashMap<&'a str, Option<&'a Body>>,
    unresolved_alias: bool,
}

impl<'a> Providers<'a> {
    pub fn index(&mut self, block: &'a Block) {
        if block.ident.as_str() != "provider" || label(block, 0) != Some("aws") {
            return;
        }
        let alias = configured_value(&block.body, "alias").map(|value| {
            value.map_or(Some(""), |alias| {
                alias.as_str().filter(|alias| !alias.is_empty())
            })
        });
        match alias {
            Ok(Some(alias)) => {
                self.configurations
                    .entry(alias)
                    .and_modify(|body| *body = None)
                    .or_insert(Some(&block.body));
            }
            _ => self.unresolved_alias = true,
        }
    }

    /// An omitted region can use the environment. A computed or conflicting
    /// one must not share an approval with an omitted region.
    pub fn default_region(&self, resource: &'a Body) -> Option<&'a str> {
        if self.unresolved_alias {
            return None;
        }
        let provider = match self.configurations.get("") {
            Some(body) => Some((*body)?),
            None => None,
        };
        if resource.get_attribute("region").is_none()
            && !provider.is_some_and(|body| body.get_attribute("region").is_some())
        {
            return Some("");
        }
        self.region(resource)
    }

    /// The resource's literal region, else its readable provider configuration's, `None` when
    /// neither is a valid literal.
    pub fn region(&self, resource: &'a Body) -> Option<&'a str> {
        let provider = match selection(resource).map(|alias| self.configurations.get(alias)) {
            _ if self.unresolved_alias => None,
            Some(Some(Some(body))) => Some(*body),
            _ => None,
        };
        let region = match configured_value(resource, "region") {
            Ok(None) => provider.map_or(Ok(None), |body| configured_value(body, "region")),
            other => other,
        };
        region
            .ok()
            .flatten()
            .and_then(|region| region.as_str())
            .filter(|region| valid_region(region))
    }
}

/// The provider configuration a resource selects, `""` for the default and `None` when the
/// selection cannot be read.
fn selection(resource: &Body) -> Option<&str> {
    let Some(setting) = setting(resource, "provider").ok()? else {
        return Some("");
    };
    let selection = unparen(&setting.value);
    if selection
        .as_variable()
        .is_some_and(|name| name.as_str() == "aws")
    {
        return Some("");
    }
    let traversal = selection.as_traversal()?;
    let [operator] = traversal.operators.as_slice() else {
        return None;
    };
    match operator.value() {
        TraversalOperator::GetAttr(alias)
            if traversal
                .expr
                .as_variable()
                .is_some_and(|name| name.as_str() == "aws") =>
        {
            Some(alias.as_str())
        }
        _ => None,
    }
}

pub(super) fn valid_region(region: &str) -> bool {
    static REGIONS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\A[a-z]{2,4}(?:-[a-z0-9]+)+-[0-9]+\z").unwrap());
    REGIONS.is_match(region)
}

pub(super) fn partition_for_region(region: &str) -> &'static str {
    const SPECIAL: &[(&str, &str)] = &[
        ("cn-", "aws-cn"),
        ("us-gov-", "aws-us-gov"),
        ("us-iso-", "aws-iso"),
        ("us-isob-", "aws-iso-b"),
        ("eu-isoe-", "aws-iso-e"),
        ("us-isof-", "aws-iso-f"),
        ("eusc-", "aws-eusc"),
    ];
    SPECIAL
        .iter()
        .find_map(|&(prefix, partition)| region.starts_with(prefix).then_some(partition))
        .unwrap_or("aws")
}
