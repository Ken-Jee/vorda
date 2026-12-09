use super::{fingerprint, Hit};
use base64::{alphabet, engine::general_purpose, Engine};
use serde::de::{self, MapAccess, Visitor};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::{collections::BTreeMap, fmt};
use url::Url;

pub(in crate::scanner::secrets) const RULE: (&str, &str) = (
    "pattern/docker-registry-credential",
    "Docker registry credential",
);
pub(super) const SECRET_TYPE: &str = "kubernetes.io/dockerconfigjson";
pub(super) const SECRET_KEY: &str = ".dockerconfigjson";
pub(super) const UNCHECKED: &str =
    "Docker registry configuration is invalid or uses unsupported values";

const CONFIG_KEYS: [&str; 3] = ["auths", "credsstore", "credhelpers"];

#[derive(Default)]
struct Fields<'a>(BTreeMap<String, Option<&'a RawValue>>);

impl<'de> Deserialize<'de> for Fields<'de> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldVisitor;
        impl<'de> Visitor<'de> for FieldVisitor {
            type Value = Fields<'de>;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut fields = Fields::default();
                while let Some((key, value)) = map.next_entry::<String, &RawValue>()? {
                    fields.insert(key, Some(value));
                }
                Ok(fields)
            }
        }
        deserializer.deserialize_map(FieldVisitor)
    }
}

impl<'a> Fields<'a> {
    fn insert(&mut self, key: String, value: Option<&'a RawValue>) {
        self.0
            .entry(key)
            .and_modify(|raw| *raw = None)
            .or_insert(value);
    }

    fn unique(text: &'a str) -> Result<Self, &'static str> {
        let fields: Self = json(text)?;
        fields.check_duplicates()?;
        Ok(fields)
    }

    fn check_duplicates(&self) -> Result<(), &'static str> {
        if self.0.values().any(Option::is_none) {
            return Err(UNCHECKED);
        }
        Ok(())
    }

    fn docker_field(&self, name: &str) -> Result<Option<&'a RawValue>, &'static str> {
        let mut matches = self.0.iter().filter(|(key, _)| same_field(key, name));
        let first = matches
            .next()
            .map(|(_, value)| value.ok_or(UNCHECKED))
            .transpose()?;
        if matches.next().is_some() {
            return Err(UNCHECKED);
        }
        Ok(first)
    }

    fn login_field(&self, name: &str) -> Result<String, &'static str> {
        self.docker_field(name)?
            .map_or(Ok(None), |raw| json(raw.get()))
            .map(Option::unwrap_or_default)
    }
}

fn same_field(key: &str, ascii_name: &str) -> bool {
    // Go's JSON struct lookup uses Unicode simple folding. These are the two
    // non-ASCII characters that fold to an ASCII letter.
    key.eq_ignore_ascii_case(ascii_name)
        || (!key.is_ascii()
            && key
                .chars()
                .map(|ch| match ch {
                    'ſ' => 's',
                    'K' => 'k',
                    _ => ch.to_ascii_lowercase(),
                })
                .eq(ascii_name.chars()))
}

fn json<'a, T: Deserialize<'a>>(text: &'a str) -> Result<T, &'static str> {
    serde_json::from_str(text).map_err(|_| UNCHECKED)
}

fn value(raw: &RawValue) -> Result<Option<String>, &'static str> {
    let value: Option<String> = json(raw.get())?;
    if value.as_deref().is_some_and(template) {
        return Err(UNCHECKED);
    }
    Ok(value)
}

fn template(text: &str) -> bool {
    let text = text.trim();
    text.contains("${")
        || text.contains("$(")
        || text.contains("{{")
        || text.starts_with(['$', '<'])
        || text.starts_with("ENC[")
        || (text.len() > 1
            && ((text.starts_with('@') && text.ends_with('@'))
                || (text.starts_with('%') && text.ends_with('%'))))
}

fn decode(encoded: &str, allow_unpadded: bool) -> Result<Vec<u8>, &'static str> {
    const ENGINE: general_purpose::GeneralPurpose = general_purpose::GeneralPurpose::new(
        &alphabet::STANDARD,
        general_purpose::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    const RAW_ENGINE: general_purpose::GeneralPurpose = general_purpose::GeneralPurpose::new(
        &alphabet::STANDARD,
        general_purpose::GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone),
    );
    if encoded.contains(['\r', '\n']) {
        return decode(&encoded.replace(['\r', '\n'], ""), allow_unpadded);
    }
    let engine = if allow_unpadded && !encoded.ends_with('=') {
        &RAW_ENGINE
    } else {
        &ENGINE
    };
    engine.decode(encoded).map_err(|_| UNCHECKED)
}

fn registry_host(registry: &str) -> Result<String, &'static str> {
    let (scheme, address) = registry.split_once("://").unwrap_or(("https", registry));
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return Err(UNCHECKED);
    }
    if address.starts_with(['/', '?', '#'])
        || template(registry)
        || registry
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || registry.contains('\\')
    {
        return Err(UNCHECKED);
    }
    let url = Url::parse(&format!("{scheme}://{address}")).map_err(|_| UNCHECKED)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UNCHECKED);
    }
    let host = url.host_str().ok_or(UNCHECKED)?;
    Ok(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

#[derive(PartialEq)]
pub(super) enum JsonKind {
    Ordinary,
    Manifest,
    ClientConfig,
}

pub(super) fn json_kind(text: &str, client_candidate: bool) -> Result<JsonKind, &'static str> {
    let raw: &RawValue = json(text)?;
    if !raw.get().starts_with('{') {
        return Ok(JsonKind::Ordinary);
    }
    let root: BTreeMap<String, &RawValue> = json(text)?;
    let string = |key| {
        root.get(key)
            .and_then(|raw| serde_json::from_str::<String>(raw.get()).ok())
    };
    if string("apiVersion").as_deref() == Some("v1")
        && (string("type").as_deref() == Some(SECRET_TYPE)
            || matches!(string("kind").as_deref(), Some("List" | "SecretList")))
    {
        return Ok(JsonKind::Manifest);
    }
    if client_candidate
        && root
            .keys()
            .any(|key| CONFIG_KEYS.iter().any(|name| same_field(key, name)))
    {
        return Ok(JsonKind::ClientConfig);
    }
    Ok(JsonKind::Ordinary)
}

fn has_password(auth: &str, kubernetes: bool) -> Result<bool, &'static str> {
    let bytes = decode(auth, kubernetes)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| UNCHECKED)?;
    let (user, password) = text.split_once(':').ok_or(UNCHECKED)?;
    let password = if kubernetes {
        password
    } else {
        password.trim_matches('\0')
    };
    if (!kubernetes && user.is_empty()) || template(user) || template(password) {
        return Err(UNCHECKED);
    }
    Ok(!password.is_empty())
}

pub(super) fn config(
    text: &str,
    mark: (u64, u64),
    source: Source,
    hits: &mut Vec<Hit>,
) -> Result<(), &'static str> {
    let root: Fields = json(text)?;
    let helpers = root.check_duplicates().and_then(|()| check_helpers(&root));
    let Some(auths) = root.docker_field("auths")? else {
        return helpers;
    };
    let Some(registries) = json::<Option<Fields>>(auths.get())? else {
        return helpers;
    };
    let auths = scan_registries(registries, mark, source, hits);
    helpers.and(auths)
}

fn check_helpers(root: &Fields) -> Result<(), &'static str> {
    if let Some(store) = root.docker_field("credsstore")? {
        value(store)?;
    }
    if let Some(helpers) = root.docker_field("credhelpers")? {
        if let Some(Fields(helpers)) = json::<Option<Fields>>(helpers.get())? {
            for helper in helpers.values() {
                value(helper.ok_or(UNCHECKED)?)?;
            }
        }
    }
    Ok(())
}

fn scan_registries(
    registries: Fields,
    mark: (u64, u64),
    source: Source,
    hits: &mut Vec<Hit>,
) -> Result<(), &'static str> {
    let mut result = Ok(());
    for (registry, entry) in registries.0 {
        let checked = entry
            .ok_or(UNCHECKED)
            .and_then(|entry| scan_registry(&registry, entry, mark, source, hits));
        result = result.and(checked);
    }
    result
}

fn scan_registry(
    registry: &str,
    raw: &RawValue,
    (line, column): (u64, u64),
    source: Source,
    hits: &mut Vec<Hit>,
) -> Result<(), &'static str> {
    if raw.get() == "null" {
        return Ok(());
    }
    let entry = Fields::unique(raw.get())?;
    let start = hits.len();
    let checked = (|| {
        let auth = entry.login_field("auth")?;
        let username = entry.login_field("username")?;
        let password = entry.login_field("password")?;
        // A populated auth field replaces the explicit username and password in both clients.
        let login = if auth.is_empty() {
            if template(&username) {
                return Err(UNCHECKED);
            }
            ("password", password)
        } else {
            ("auth", auth)
        };
        for (key, value) in [
            login,
            ("identitytoken", entry.login_field("identitytoken")?),
            ("registrytoken", entry.login_field("registrytoken")?),
        ] {
            if value.is_empty() {
                continue;
            }
            if template(&value) {
                return Err(UNCHECKED);
            }
            if key == "auth" && !has_password(&value, source != Source::Client)? {
                continue;
            }
            if matches!(key, "identitytoken" | "registrytoken")
                && value.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(UNCHECKED);
            }
            let host = registry_host(registry)?;
            let mut decoded = Vec::new();
            if source == Source::SecretData {
                decoded.push("base64");
            }
            if key == "auth" {
                decoded.push("base64");
            }
            hits.push(Hit {
                id: RULE.0,
                kind: RULE.1,
                pattern: true,
                line,
                column,
                redacted: format!("{} ({key})", super::super::redact(&host)),
                fingerprint: fingerprint(format!("docker:{registry}:{key}").as_bytes()),
                key: fingerprint(value.as_bytes()),
                suppressed: false,
                decoded,
            });
        }
        Ok(())
    })();
    if checked.is_err() {
        hits.truncate(start);
    }
    checked
}

pub(super) fn recover_client(text: &str, hits: &mut Vec<Hit>) {
    // Follow the object grammar up to the first damaged value or delimiter. Only a
    // complete entry under a top-level auths member can establish a credential.
    let mut registries = Fields::default();
    let mut auths = false;
    object_prefix(text, |key, tail| {
        if !same_field(&key, "auths") {
            take_json::<&RawValue>(tail)?;
        } else if auths {
            registries.0.clear();
            return None;
        } else {
            auths = true;
            object_prefix(tail, |registry, tail| {
                let entry = take_json::<&RawValue>(tail);
                registries.insert(registry, entry);
                entry.map(|_| ())
            });
            take_json::<&RawValue>(tail)?;
        }
        Some(())
    });
    let _ = scan_registries(registries, (1, 1), Source::Client, hits);
}

fn object_prefix<'a>(
    mut text: &'a str,
    mut member: impl FnMut(String, &mut &'a str) -> Option<()>,
) {
    let Some(body) = text.trim_start().strip_prefix('{') else {
        return;
    };
    text = body;
    while let Some(key) = take_json::<String>(&mut text) {
        let Some(value) = text.trim_start().strip_prefix(':') else {
            break;
        };
        text = value;
        if member(key, &mut text).is_none() {
            break;
        }
        let Some(next) = text.trim_start().strip_prefix(',') else {
            break;
        };
        text = next;
    }
}

fn take_json<'a, T: Deserialize<'a>>(text: &mut &'a str) -> Option<T> {
    let mut stream = serde_json::Deserializer::from_str(text).into_iter::<T>();
    let value = stream.next()?.ok()?;
    *text = &text[stream.byte_offset()..];
    Some(value)
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Source {
    Client,
    SecretData,
    SecretStringData,
}

pub(super) fn payload(
    text: &str,
    mark: (u64, u64),
    source: Source,
    hits: &mut Vec<Hit>,
) -> Result<(), &'static str> {
    if source == Source::SecretData {
        let bytes = decode(text, false)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| UNCHECKED)?;
        config(text, mark, source, hits)
    } else {
        config(text, mark, source, hits)
    }
}
