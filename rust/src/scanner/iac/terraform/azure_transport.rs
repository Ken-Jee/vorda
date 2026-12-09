//! Azure transport security: App Service and Function App sites that accept plain HTTP or
//! plain FTP, services whose minimum TLS version is older than 1.2, and storage accounts,
//! Redis caches and database servers that accept unencrypted connections.
//!
//! A setting left out counts as its provider default (azurerm 3.0 and later). Only the
//! legacy site resources leave the FTP state to Azure, so that one omission is unchecked.

use super::{
    azure_provider, label,
    s3::{Assessment, Match},
    setting, unexpanded, unparen, Resources, Unchecked,
};
use hcl_edit::{
    expr::Expression,
    structure::{Attribute, Block, Body},
    Span,
};

const HTTP: (&str, &str) = (
    "tf-azure-app-http-allowed",
    "lets an App Service or Function App accept plain HTTP (https_only is false or not set)",
);
const FTP: (&str, &str) = (
    "tf-azure-app-ftp-allowed",
    "allows plain FTP to an App Service or Function App (ftps_state is AllAllowed)",
);
const TLS: (&str, &str) = (
    "tf-azure-tls-below-1-2",
    "sets the minimum TLS version of an Azure service below 1.2, or turns the minimum off",
);
const PLAIN: (&str, &str) = (
    "tf-azure-plaintext-allowed",
    "lets an Azure storage account, Redis cache or database server accept unencrypted connections",
);

pub(super) const RULES: [(&str, &str); 4] = [HTTP, FTP, TLS, PLAIN];

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// `azurerm_app_service` and `azurerm_function_app` and their slots: `site_config`
    /// settings are computed by Azure when left out.
    LegacySite,
    /// The Linux and Windows web and function apps and their slots: `site_config` is
    /// required, FTP defaults to disabled and TLS to 1.2.
    Site,
    Mssql,
    /// Single-server PostgreSQL and MySQL.
    SingleServer,
    Redis,
    Storage,
}

fn kind(resource: &str) -> Option<Kind> {
    Some(match resource {
        "azurerm_app_service"
        | "azurerm_app_service_slot"
        | "azurerm_function_app"
        | "azurerm_function_app_slot" => Kind::LegacySite,
        "azurerm_linux_web_app"
        | "azurerm_linux_web_app_slot"
        | "azurerm_windows_web_app"
        | "azurerm_windows_web_app_slot"
        | "azurerm_linux_function_app"
        | "azurerm_linux_function_app_slot"
        | "azurerm_windows_function_app"
        | "azurerm_windows_function_app_slot" => Kind::Site,
        "azurerm_mssql_server" => Kind::Mssql,
        "azurerm_postgresql_server" | "azurerm_mysql_server" => Kind::SingleServer,
        "azurerm_redis_cache" => Kind::Redis,
        "azurerm_storage_account" => Kind::Storage,
        _ => return None,
    })
}

pub(super) fn supports(resource: &str) -> bool {
    kind(resource).is_some()
}

/// A minimum TLS setting: the values that leave it below 1.2 and those that are 1.2 or
/// newer. Anything else is not a value the provider accepts, so it stays unchecked.
struct Minimum {
    key: &'static str,
    weak: &'static [&'static str],
    strong: &'static [&'static str],
}

const SITE_VERSIONS: (&[&str], &[&str]) = (&["1.0", "1.1"], &["1.2", "1.3"]);

fn minimums(kind: Kind) -> &'static [Minimum] {
    const LEGACY: &[Minimum] = &[Minimum {
        key: "min_tls_version",
        weak: SITE_VERSIONS.0,
        strong: SITE_VERSIONS.1,
    }];
    const SITE: &[Minimum] = &[
        Minimum {
            key: "minimum_tls_version",
            weak: SITE_VERSIONS.0,
            strong: SITE_VERSIONS.1,
        },
        Minimum {
            key: "scm_minimum_tls_version",
            weak: SITE_VERSIONS.0,
            strong: SITE_VERSIONS.1,
        },
    ];
    match kind {
        Kind::LegacySite => LEGACY,
        Kind::Site => SITE,
        Kind::Mssql => &[Minimum {
            key: "minimum_tls_version",
            weak: &["1.0", "1.1", "Disabled"],
            strong: &["1.2", "1.3"],
        }],
        Kind::SingleServer => &[Minimum {
            key: "ssl_minimal_tls_version_enforced",
            weak: &["TLS1_0", "TLS1_1", "TLSEnforcementDisabled"],
            strong: &["TLS1_2"],
        }],
        Kind::Redis => &[Minimum {
            key: "minimum_tls_version",
            weak: &["1.0", "1.1"],
            strong: &["1.2"],
        }],
        Kind::Storage => &[Minimum {
            key: "min_tls_version",
            weak: &["TLS1_0", "TLS1_1"],
            strong: &["TLS1_2", "TLS1_3"],
        }],
    }
}

/// Checks one supported Azure resource and every transport rule that applies to it.
pub(super) fn check<'a>(
    block: &'a Block,
    address: (&str, &str),
    azurerm: bool,
    resources: &Resources<'_>,
) -> Result<Assessment<'a>, Unchecked> {
    let kind = kind(address.0).ok_or(("resource", "resource type is not yet checked"))?;
    unexpanded(block, address, resources)?;
    if !azurerm || !azure_provider::default_or_aliased(&block.body)? {
        return Err(("provider", "only the HashiCorp azurerm provider is checked"));
    }
    let body = &block.body;
    let mut assessment = Assessment::default();
    let mut record = |outcome: Result<Option<Match>, Unchecked>| match outcome {
        Ok(Some(finding)) => assessment.matches.push(finding),
        Ok(None) => {}
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    };
    let mut consumed = None;
    match kind {
        Kind::LegacySite | Kind::Site => {
            record(https_only(block));
            match site_config(body, kind) {
                Ok(Some(config)) => {
                    consumed = Some(config);
                    for minimum in minimums(kind) {
                        record(minimum_tls(&config.body, minimum, "site_config."));
                    }
                    record(ftps(&config.body, kind));
                }
                Ok(None) => record(ftps(&Body::default(), kind)),
                Err(reason) => record(Err(reason)),
            }
        }
        Kind::Mssql | Kind::Redis | Kind::Storage | Kind::SingleServer => {
            for minimum in minimums(kind) {
                record(minimum_tls(body, minimum, ""));
            }
            match kind {
                Kind::Storage => {
                    for key in ["https_traffic_only_enabled", "enable_https_traffic_only"] {
                        record(plain(body, key, false));
                    }
                }
                Kind::Redis => {
                    for key in ["non_ssl_port_enabled", "enable_non_ssl_port"] {
                        record(plain(body, key, true));
                    }
                }
                Kind::SingleServer => record(ssl_enforcement(body)),
                _ => {}
            }
        }
    }
    assessment.consumed = consumed;
    Ok(assessment)
}

/// `https_only` defaults to false on every site resource, so leaving it out accepts HTTP. The
/// finding then names the resource block, as there is no setting to point at.
fn https_only(block: &Block) -> Result<Option<Match>, Unchecked> {
    const KEY: &str = "https_only";
    match flag(&block.body, KEY)? {
        Some((_, true)) => Ok(None),
        Some((attr, false)) => Ok(Some(found(HTTP, KEY, attr, "https_only=false"))),
        None => Ok(Some(Match {
            rule: HTTP,
            attribute: KEY,
            span: block.span().expect("parsed Terraform has source spans"),
            identity: "https_only unset".into(),
        })),
    }
}

/// The single literal `site_config` block, `None` when there is none, or the reason it cannot
/// be read.
fn site_config(body: &Body, kind: Kind) -> Result<Option<&Block>, Unchecked> {
    const KEY: &str = "site_config";
    if body.get_attribute(KEY).is_some()
        || body
            .blocks()
            .any(|block| block.ident.as_str() == "dynamic" && label(block, 0) == Some(KEY))
    {
        return Err((KEY, "expected a literal site_config block"));
    }
    let mut configs = body.blocks().filter(|block| block.ident.as_str() == KEY);
    let config = configs.next();
    if configs.next().is_some() {
        return Err((KEY, "expected exactly one site_config block"));
    }
    if config.is_none() && kind == Kind::Site {
        return Err((KEY, "expected the site_config block the resource requires"));
    }
    Ok(config)
}

fn minimum_tls(body: &Body, minimum: &Minimum, prefix: &str) -> Result<Option<Match>, Unchecked> {
    let Some(attr) = setting(body, minimum.key)? else {
        return Ok(None);
    };
    let value = text(&attr.value).ok_or((minimum.key, "expected a literal TLS version"))?;
    if minimum.strong.contains(&value.as_str()) {
        return Ok(None);
    }
    if !minimum.weak.contains(&value.as_str()) {
        return Err((minimum.key, "expected a TLS version the provider accepts"));
    }
    let identity = format!("{prefix}{}={value}", minimum.key);
    Ok(Some(found(TLS, minimum.key, attr, &identity)))
}

/// Plain FTP is allowed only by an explicit `AllAllowed`. The newer site resources default to
/// `Disabled`; the legacy ones leave the state to Azure, which this check cannot see.
fn ftps(config: &Body, kind: Kind) -> Result<Option<Match>, Unchecked> {
    const KEY: &str = "ftps_state";
    let Some(attr) = setting(config, KEY)? else {
        return match kind {
            Kind::LegacySite => Err((
                KEY,
                "the legacy site resource leaves the FTP state to Azure",
            )),
            _ => Ok(None),
        };
    };
    match unparen(&attr.value).as_str() {
        Some("AllAllowed") => Ok(Some(found(FTP, KEY, attr, "ftps_state=AllAllowed"))),
        Some("FtpsOnly" | "Disabled") => Ok(None),
        _ => Err((KEY, "expected AllAllowed, FtpsOnly or Disabled")),
    }
}

/// A boolean whose `exposed` value lets clients connect without encryption. Leaving it out
/// is the encrypted default.
fn plain(body: &Body, key: &'static str, exposed: bool) -> Result<Option<Match>, Unchecked> {
    Ok(match flag(body, key)? {
        Some((attr, value)) if value == exposed => {
            Some(found(PLAIN, key, attr, &format!("{key}={value}")))
        }
        _ => None,
    })
}

/// The provider requires `ssl_enforcement_enabled` on single servers (provider 1.x and 2.x
/// spelled it `ssl_enforcement = "Enabled"`), so a server with neither is not valid as written.
fn ssl_enforcement(body: &Body) -> Result<Option<Match>, Unchecked> {
    const KEY: &str = "ssl_enforcement_enabled";
    const LEGACY: &str = "ssl_enforcement";
    if let Some((attr, enabled)) = flag(body, KEY)? {
        return Ok((!enabled).then(|| found(PLAIN, KEY, attr, "ssl_enforcement_enabled=false")));
    }
    let Some(attr) = setting(body, LEGACY)? else {
        return Err((KEY, "expected an explicit ssl_enforcement_enabled setting"));
    };
    match unparen(&attr.value).as_str() {
        Some("Disabled") => Ok(Some(found(PLAIN, LEGACY, attr, "ssl_enforcement=Disabled"))),
        Some("Enabled") => Ok(None),
        _ => Err((LEGACY, "expected Enabled or Disabled")),
    }
}

fn found(
    rule: (&'static str, &'static str),
    key: &'static str,
    attr: &Attribute,
    identity: &str,
) -> Match {
    Match {
        rule,
        attribute: key,
        span: attr.span().expect("parsed Terraform has source spans"),
        identity: identity.into(),
    }
}

/// A literal boolean, or a literal string Terraform converts to one.
fn flag<'a>(body: &'a Body, key: &'static str) -> Result<Option<(&'a Attribute, bool)>, Unchecked> {
    let Some(attr) = setting(body, key)? else {
        return Ok(None);
    };
    let value = unparen(&attr.value);
    let value = value
        .as_bool()
        .or_else(|| match value.as_str()? {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        })
        .ok_or((key, "expected a literal boolean"))?;
    Ok(Some((attr, value)))
}

/// A literal string, or a number in the form Terraform converts it to a string: `1.1` becomes
/// "1.1", while `1.0` becomes "1", which no TLS setting accepts.
fn text(value: &Expression) -> Option<String> {
    let value = unparen(value);
    if let Some(text) = value.as_str() {
        return Some(text.to_owned());
    }
    let number = value.as_number()?.as_f64()?;
    Some(if number.fract() == 0.0 {
        format!("{number:.0}")
    } else {
        number.to_string()
    })
}
