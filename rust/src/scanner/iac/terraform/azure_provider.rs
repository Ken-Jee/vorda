//! Which Terraform configurations the Azure checks read: the HashiCorp `azurerm` provider,
//! default or aliased.

use super::{setting, unparen, Unchecked};
use hcl_edit::{
    expr::{Expression, ObjectKey, TraversalOperator},
    structure::Body,
};

/// True unless a `required_providers` block maps the local name `azurerm` to a provider
/// other than HashiCorp's, or does so in a way that cannot be read.
pub(super) fn declared(body: &Body) -> bool {
    body.blocks()
        .filter(|block| block.ident.as_str() == "terraform")
        .flat_map(|block| block.body.blocks())
        .filter(|block| block.ident.as_str() == "required_providers")
        .all(|block| {
            block
                .body
                .attributes()
                .filter(|attr| attr.key.as_str() == "azurerm")
                .all(|attr| {
                    attr.value.as_object().is_some_and(|object| {
                        object.iter().all(|(key, value)| match key {
                            ObjectKey::Ident(id) if id.as_str() == "source" => source(value.expr()),
                            ObjectKey::Expression(expr) => match expr.as_str() {
                                Some("source") => source(value.expr()),
                                Some(_) => true,
                                None => false,
                            },
                            ObjectKey::Ident(_) => true,
                        })
                    })
                })
        })
}

fn source(value: &Expression) -> bool {
    matches!(
        value.as_str(),
        Some("hashicorp/azurerm" | "registry.terraform.io/hashicorp/azurerm")
    )
}

/// `provider` absent, `azurerm` or `azurerm.ALIAS`: a provider configuration does not change
/// what a resource's own settings allow, so any azurerm configuration is fine.
pub(super) fn default_or_aliased(body: &Body) -> Result<bool, Unchecked> {
    let Some(attr) = setting(body, "provider")? else {
        return Ok(true);
    };
    let value = unparen(&attr.value);
    if value
        .as_variable()
        .is_some_and(|name| name.as_str() == "azurerm")
    {
        return Ok(true);
    }
    Ok(value.as_traversal().is_some_and(|traversal| {
        traversal
            .expr
            .as_variable()
            .is_some_and(|name| name.as_str() == "azurerm")
            && matches!(
                traversal.operators.as_slice(),
                [operator] if matches!(operator.value(), TraversalOperator::GetAttr(_))
            )
    }))
}
