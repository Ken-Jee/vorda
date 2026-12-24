//! A method can inherit its cache settings from the stage. Missing options do
//! not tell us whether the stage stores an encrypted response.
use super::{
    resource_context,
    s3::{Assessment, Match},
    setting, single_block, unparen, Block, Resources, Span, Unchecked,
};

pub(super) const METHOD: &str = "aws_api_gateway_method_settings";
pub(super) const CACHE: (&str, &str) = (
    "tf-aws-api-gateway-cache-not-encrypted",
    "requests caching for this API method but turns off encryption for saved responses. Anyone who obtains a copy could read private data. Turn on cache encryption in the method settings or disable caching.",
);

pub(super) fn check<'a>(
    block: &'a Block,
    address: (&str, &str),
    aws: bool,
    resources: &Resources<'_>,
) -> Result<Assessment<'a>, Unchecked> {
    resource_context(block, address, aws, resources)?;
    let settings = single_block(&block.body, "settings")?
        .filter(|block| block.body.blocks().next().is_none())
        .ok_or(("settings", "expected a literal API method settings block"))?;
    let mut result = Assessment {
        consumed: Some(settings),
        ..Default::default()
    };
    let body = &settings.body;
    const ENABLED: &str = "caching_enabled";
    const TTL: &str = "cache_ttl_in_seconds";
    const ENCRYPTED: &str = "cache_data_encrypted";
    match setting(body, ENABLED)?.and_then(|a| unparen(&a.value).as_bool()) {
        Some(false) => return Ok(result),
        Some(true) => {}
        None => return Err((ENABLED, "expected an explicit cache setting")),
    }
    if let Some(ttl) = setting(body, TTL)? {
        match unparen(&ttl.value).as_number().and_then(|n| n.as_u64()) {
            Some(0) => return Ok(result),
            Some(1..=3600) => {}
            _ => return Err((TTL, "expected a cache lifetime of 0 to 3600 seconds")),
        }
    }
    let encryption = setting(body, ENCRYPTED)?.ok_or((
        ENCRYPTED,
        "cache encryption can be inherited from the stage",
    ))?;
    match unparen(&encryption.value).as_bool() {
        Some(true) => {}
        Some(false) => result.matches.push(Match {
            rule: CACHE,
            attribute: ENCRYPTED,
            span: encryption
                .span()
                .expect("parsed attribute has a source span"),
            identity: "false".into(),
        }),
        None => return Err((ENCRYPTED, "expected an explicit cache encryption setting")),
    }
    Ok(result)
}
