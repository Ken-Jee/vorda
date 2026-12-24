//! Literal policy statements in terraform-aws-modules/sns/aws 6.x.
//! The module call remains unchecked even when a grant can be read.
use super::{
    deployment, iam_identity::matches_action, literal_fields, unique_attributes, unparen, Block,
    Expression, HashSet,
};
use hcl_edit::Span;

pub(super) const MESSAGE: &str = "lets anyone publish or subscribe to this notification topic. Strangers could send false alerts or receive private messages. Replace the wildcard with trusted accounts in the statement's principals list.";

fn wildcard(expr: &Expression) -> Option<bool> {
    let mut public = false;
    for principal in expr.as_array()?.iter() {
        let entry = literal_fields(principal)?;
        let kind = entry.get("type")?.as_str()?;
        let ids = entry.get("identifiers")?.as_array()?;
        for id in ids.iter() {
            if unparen(id).as_str()? == "*" && matches!(kind, "AWS" | "*") {
                public = true;
            }
        }
    }
    Some(public)
}

fn messaging(expr: &Expression) -> Option<bool> {
    let mut matched = false;
    for action in expr.as_array()?.iter() {
        let action = unparen(action).as_str()?;
        if action == "*" {
            matched = true;
            continue;
        }
        let (service, pattern) = action.split_once(':')?;
        matched |= service.eq_ignore_ascii_case("sns")
            && (matches_action(pattern, b"publish") || matches_action(pattern, b"subscribe"));
    }
    Some(matched)
}

pub(super) fn public_grants<'a>(block: &'a Block) -> Option<Vec<&'a Expression>> {
    let source = deployment::source(block)?;
    if source
        .strip_prefix("registry.terraform.io/")
        .unwrap_or(source)
        != "terraform-aws-modules/sns/aws"
        || block.body.blocks().next().is_some()
    {
        return None;
    }
    let args = unique_attributes(&block.body)?;
    if deployment::major_version(args.get("version")?.as_str()?)? != 6 {
        return None;
    }
    // main.tf creates the policy by default, ignoring raw topic_policy. Other
    // documents can override a Sid or introduce Deny, so do not infer access.
    if [
        "count",
        "for_each",
        "providers",
        "source_topic_policy_documents",
        "override_topic_policy_documents",
    ]
    .iter()
    .any(|key| args.contains_key(key))
        || ["create", "create_topic_policy"]
            .iter()
            .any(|key| args.get(key).is_some_and(|v| v.as_bool() != Some(true)))
    {
        return None;
    }
    let statements = args.get("topic_policy_statements")?;
    let mut seen = HashSet::new();
    seen.insert("DefaultStatementID".to_owned());
    let mut grants = Vec::new();
    let mut check = |key: String, statement: &'a Expression| {
        let values = literal_fields(statement)?;
        let sid = match values.get("sid") {
            Some(sid) => sid.as_str()?.to_owned(),
            None => key,
        };
        if !seen.insert(sid)
            || values
                .get("effect")
                .is_some_and(|v| v.as_str() != Some("Allow"))
            || values.contains_key("not_actions")
            || values.contains_key("not_principals")
            || values.contains_key("not_resources")
        {
            return None;
        }
        // Only plural "conditions" is rendered by the 6.x dynamic block.
        // With resources omitted, the module targets the created topic.
        if !values.contains_key("conditions")
            && !values.contains_key("resources")
            && messaging(values.get("actions")?)?
        {
            let principals = *values.get("principals")?;
            if wildcard(principals)? {
                grants.push(principals);
            }
        }
        Some(())
    };
    if let Some(items) = statements.as_array() {
        for (i, item) in items.iter().enumerate() {
            check(i.to_string(), item)?;
        }
    } else {
        for (key, item) in literal_fields(statements)? {
            check(key.to_owned(), item)?;
        }
    }
    grants.sort_by_key(|expr| expr.span().map(|span| span.start));
    Some(grants)
}
