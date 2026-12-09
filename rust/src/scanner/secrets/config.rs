use super::{advance, fingerprint, number_occurrences, patterns, Hit};
use crate::scanner::{iac, yaml_tree};
use base64::{engine::general_purpose::STANDARD, Engine};
use memchr::{memchr, memrchr};
use quick_xml::{events::Event, Reader};
use regex::bytes::Regex;
use std::{
    collections::HashSet,
    io::{self, Read},
    path::Path,
    sync::LazyLock,
};

mod docker;
pub(super) use docker::RULE as DOCKER_RULE;

pub(super) const RULE: (&str, &str) = ("pattern/config-credential", "Config credential");
const MAX_CONFIG: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) enum Format {
    Properties,
    Assignment,
    Ini,
    Dockerfile,
    Yaml,
    Xml,
    DockerJson,
    DockerCandidate,
    Json,
}

pub(super) fn format(path: &Path) -> Option<Format> {
    let name = path.file_name()?.as_encoded_bytes();
    if [b".example".as_slice(), b".sample", b".template"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
    {
        return None;
    }
    let ext = path.extension().and_then(|x| x.to_str());
    if name == b".env" || name.starts_with(b".env.") || ext == Some("env") {
        Some(Format::Assignment)
    } else if name.eq_ignore_ascii_case(b"Dockerfile")
        || name.eq_ignore_ascii_case(b"Containerfile")
    {
        Some(Format::Dockerfile)
    } else if name == b".dockerconfigjson" || path.ends_with(".docker/config.json") {
        Some(Format::DockerJson)
    } else if name == b"config.json" {
        Some(Format::DockerCandidate)
    } else {
        match ext {
            Some("properties") => Some(Format::Properties),
            Some("ini") => Some(Format::Ini),
            Some("yaml" | "yml") => Some(Format::Yaml),
            Some("json") => Some(Format::Json),
            Some("xml" | "config") => Some(Format::Xml),
            _ => None,
        }
    }
}

#[derive(Default)]
pub(super) struct Capture {
    bytes: Vec<u8>,
    overflow_tail: Vec<u8>,
    overflow_credential: bool,
}

#[derive(Default)]
pub(super) struct Checked {
    pub(super) hits: Vec<Hit>,
    pub(super) incomplete: Option<&'static str>,
    pub(super) unknown: bool,
}

impl Capture {
    pub(super) fn read<'a>(&'a mut self, source: impl Read + 'a) -> impl Read + 'a {
        struct CaptureReader<'a, R>(&'a mut Capture, R);
        impl<R: Read> Read for CaptureReader<'_, R> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.1.read(buf)?;
                let capture = &mut self.0;
                if capture.bytes.len() + n > MAX_CONFIG {
                    capture.overflow_tail.extend_from_slice(&buf[..n]);
                    capture.overflow_credential |=
                        credential_line(&capture.overflow_tail, |_| true);
                    let keep = capture.overflow_tail.len().saturating_sub(1024);
                    capture.overflow_tail.drain(..keep);
                } else {
                    capture.overflow_tail.clear();
                    capture
                        .overflow_tail
                        .extend_from_slice(&buf[n.saturating_sub(1024)..n]);
                }
                capture.bytes.extend_from_slice(
                    &buf[..n.min((MAX_CONFIG + 1).saturating_sub(capture.bytes.len()))],
                );
                Ok(n)
            }
        }
        CaptureReader(self, source)
    }

    fn limited(&self) -> bool {
        self.bytes.len() > MAX_CONFIG
    }

    pub(super) fn check(&self, format: Format, tokens: &[Hit]) -> Checked {
        let mut checked = self.parse(format, tokens);
        if checked.incomplete.is_some() && !checked.unknown {
            let known: HashSet<_> = tokens
                .iter()
                .filter(|token| !token.suppressed)
                .map(|token| token.key.as_str())
                .collect();
            checked.unknown = self.overflow_credential
                || credential_line(&self.bytes, |value| {
                    known.is_empty() || !known.contains(fingerprint(value.as_bytes()).as_str())
                });
        }
        checked
    }

    fn parse(&self, format: Format, tokens: &[Hit]) -> Checked {
        let has_pull_secret = memchr::memmem::find(&self.bytes, b"dockerconfigjson").is_some();
        let json_candidate = matches!(format, Format::Json | Format::DockerCandidate);
        if format == Format::Json
            && !has_pull_secret
            && [b"\\u".as_slice(), b"\"List\"", b"\"SecretList\""]
                .iter()
                .all(|marker| memchr::memmem::find(&self.bytes, marker).is_none())
        {
            return Checked::default();
        }
        let strict = format == Format::DockerJson
            || has_pull_secret && (format == Format::Yaml || json_candidate);
        if self.limited() && json_candidate && !has_pull_secret {
            return Checked::default();
        }
        if self.limited() {
            return Checked {
                incomplete: Some("configuration exceeds the 4 MiB credential scan limit"),
                unknown: strict,
                ..Checked::default()
            };
        }
        let Ok(text) = std::str::from_utf8(&self.bytes) else {
            if json_candidate && !has_pull_secret {
                return Checked::default();
            }
            return Checked {
                incomplete: Some("configuration is not valid UTF-8"),
                unknown: strict,
                ..Checked::default()
            };
        };
        let mut hits = Vec::new();
        let mut unknown = false;
        let incomplete = match format {
            Format::Yaml => {
                let result = yaml(text, &mut hits, false);
                unknown = result
                    .as_ref()
                    .is_err_and(|reason| has_pull_secret || *reason == docker::UNCHECKED);
                result.err()
            }
            Format::Json | Format::DockerCandidate | Format::DockerJson => {
                use docker::JsonKind;
                let result = match docker::json_kind(text, format == Format::DockerCandidate) {
                    Ok(JsonKind::Manifest) => yaml(text, &mut hits, true),
                    Ok(kind) if kind == JsonKind::ClientConfig || format == Format::DockerJson => {
                        docker::config(text, (1, 1), docker::Source::Client, &mut hits)
                    }
                    Ok(_) => Ok(()),
                    Err(_) if !strict => Ok(()),
                    Err(reason) => {
                        if format == Format::DockerJson {
                            docker::recover_client(text, &mut hits);
                        }
                        Err(reason)
                    }
                };
                unknown = result.is_err();
                result.err()
            }
            Format::Xml => xml(text, &mut hits).err(),
            Format::Dockerfile => dockerfile(text, &mut hits).err(),
            Format::Properties | Format::Assignment | Format::Ini => {
                assignments(text, format, &mut hits)
            }
        };
        number_occurrences(hits.iter_mut());
        if !tokens.is_empty() {
            let strong: HashSet<_> = tokens
                .iter()
                .filter(|t| t.id != patterns::SHELL_TOKEN)
                .map(|t| (t.line, t.key.as_str()))
                .collect();
            hits.retain(|f| f.id == DOCKER_RULE.0 || !strong.contains(&(f.line, f.key.as_str())));
        }
        Checked {
            hits,
            incomplete,
            unknown,
        }
    }
}

fn name_kind(name: &str) -> bool {
    let end = name.trim_end_matches(|c: char| c.is_ascii_digit());
    let suffix = |part: &str| {
        end.as_bytes()
            .get(end.len().saturating_sub(part.len())..)
            .is_some_and(|s| s.eq_ignore_ascii_case(part.as_bytes()))
    };
    let last = end.rsplit(['.', '_', '-']).next().unwrap_or(end);
    (suffix("password")
        || suffix("passwd")
        || ["secret", "token", "apikey", "secretkey", "accesstoken"]
            .iter()
            .any(|part| last.eq_ignore_ascii_case(part))
        || ["api_key", "secret_key", "access_key", "auth_key"]
            .into_iter()
            .any(suffix))
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn literal(value: &str, format: Format) -> bool {
    let dockerfile = format == Format::Dockerfile;
    let min_length = if dockerfile { 7 } else { 8 };
    let min_entropy = if dockerfile { 2.4 } else { 2.8 };
    if !(min_length..=512).contains(&value.len()) {
        return false;
    }
    value
        .bytes()
        .all(|b| b.is_ascii_graphic() || (dockerfile && b == b' '))
        && value.bytes().any(|b| b.is_ascii_alphabetic())
        && non_placeholder(value)
        && (dockerfile || value.len() >= 16 || value.bytes().any(|b| !b.is_ascii_alphabetic()))
        && (format != Format::Yaml
            || (value.bytes().any(|b| b.is_ascii_lowercase())
                && value.bytes().any(|b| b.is_ascii_uppercase())
                && value.bytes().any(|b| b.is_ascii_digit())))
        && patterns::entropy(value.as_bytes()) >= min_entropy
}

fn push(
    findings: &mut Vec<Hit>,
    name: &str,
    value: &str,
    (line, column): (u64, u64),
    format: Format,
    encoded: bool,
) {
    if !literal(value, format) {
        return;
    }
    findings.push(Hit {
        id: RULE.0,
        kind: RULE.1,
        pattern: true,
        line,
        column,
        redacted: "…".to_string(),
        fingerprint: fingerprint(name.as_bytes()),
        key: fingerprint(value.as_bytes()),
        suppressed: false,
        decoded: if encoded { vec!["base64"] } else { Vec::new() },
    });
}

fn pair<'a>(text: &'a str, separators: &[char]) -> Option<(&'a str, &'a str)> {
    let sep = text.find(separators)?;
    let name = text[..sep].trim_end();
    if !name_kind(name) {
        return None;
    }
    let tail = text[sep + 1..].trim_start();
    let tail = if text.as_bytes()[sep].is_ascii_whitespace() {
        tail.strip_prefix(['=', ':']).unwrap_or(tail).trim_start()
    } else {
        tail
    };
    let value = if let Some(quote) = tail.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let (value, rest) = tail[1..].split_once(quote)?;
        let rest = rest.trim_start();
        if !rest.is_empty() && !rest.starts_with(['#', ';']) {
            return None;
        }
        value
    } else {
        let value = tail.split_once(" #").map_or(tail, |(value, _)| value);
        let value = value
            .split_once(" ;")
            .map_or(value, |(value, _)| value)
            .trim_end();
        if value.contains(char::is_whitespace) {
            return None;
        }
        value
    };
    Some((name, value))
}

fn assignments(text: &str, format: Format, findings: &mut Vec<Hit>) -> Option<&'static str> {
    let mut lines = text.lines().enumerate();
    while let Some((i, line)) = lines.next() {
        let trimmed = line.trim_start_matches('\u{feff}').trim_start();
        if trimmed.starts_with(['#', '!', ';']) {
            continue;
        }
        let mut joined = String::new();
        let mut raw = line;
        if format == Format::Properties && raw.ends_with('\\') {
            loop {
                let continued = raw.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1;
                joined.push_str(if continued {
                    &raw[..raw.len() - 1]
                } else {
                    raw
                });
                if !continued {
                    break;
                }
                let Some((_, next)) = lines.next() else {
                    break;
                };
                raw = next.trim_start();
            }
        }
        let logical = if joined.is_empty() { line } else { &joined };
        let assignment = logical.trim_start_matches('\u{feff}').trim_start();
        let assignment = if format == Format::Assignment {
            assignment
                .strip_prefix("export ")
                .unwrap_or(assignment)
                .trim_start()
        } else {
            assignment
        };
        let separators: &[char] = match format {
            Format::Properties => &['=', ':', ' ', '\t'],
            Format::Ini => &['=', ':'],
            _ => &['='],
        };
        if let Some((name, value)) = pair(assignment, separators) {
            let column = value.as_ptr() as usize - logical.as_ptr() as usize + 1;
            push(
                findings,
                name,
                value,
                (i as u64 + 1, column as u64),
                format,
                false,
            );
        }
    }
    None
}

fn dockerfile(text: &str, findings: &mut Vec<Hit>) -> Result<(), &'static str> {
    iac::visit_docker_defaults(text, |name, value, place| {
        if name_kind(name) {
            push(findings, name, value, place, Format::Dockerfile, false);
        }
    })
}

fn yaml(text: &str, findings: &mut Vec<Hit>, docker_only: bool) -> Result<(), &'static str> {
    let (tree, roots) = yaml_tree::parse_config(text).map_err(|_| {
        if text.contains("{{") {
            "templated YAML; check the rendered configuration"
        } else {
            "configuration YAML uses invalid or unsupported syntax"
        }
    })?;
    let lines = LazyLock::new(|| {
        text.lines()
            .map(|line| (line, line.is_ascii()))
            .collect::<Vec<_>>()
    });
    let mut offsets = Vec::new();
    let mut indexed_line = 0;
    let mut mark = |node| {
        let (line, chars) = tree.mark(node);
        let Some((raw, false)) = lines.get(line.saturating_sub(1) as usize) else {
            return (line, chars);
        };
        if indexed_line != line {
            offsets.clear();
            offsets.extend(raw.char_indices().map(|(i, _)| i as u64 + 1));
            indexed_line = line;
        }
        (
            line,
            offsets
                .get(chars.saturating_sub(1) as usize)
                .copied()
                .unwrap_or(chars),
        )
    };
    let docker_result = docker_secrets(&tree, &roots, &mut mark, findings);
    if docker_only {
        return docker_result;
    }
    let mut handled = HashSet::new();
    for root in roots {
        if tree.get(root, "kind").and_then(|i| tree.str(i)) != Some("Secret")
            || tree.get(root, "apiVersion").and_then(|i| tree.str(i)) != Some("v1")
        {
            continue;
        }
        for (map, encoded) in [("data", true), ("stringData", false)] {
            for &(k, v) in tree
                .get(root, map)
                .and_then(|i| tree.map(i))
                .unwrap_or_default()
            {
                handled.insert(v);
                if let (Some(name), Some(value)) = (tree.str(k), tree.str(v)) {
                    if encoded {
                        if value.len() <= 684 {
                            if let Ok(bytes) = STANDARD.decode(value.as_bytes()) {
                                if let Ok(value) = std::str::from_utf8(&bytes) {
                                    push(findings, name, value, mark(v), Format::Yaml, true);
                                }
                            }
                        }
                    } else {
                        push(findings, name, value, mark(v), Format::Yaml, false);
                    }
                }
            }
        }
    }
    for (node, _) in &tree.nodes {
        let yaml_tree::Node::Map(entries) = node else {
            continue;
        };
        for &(k, v) in entries {
            let Some(name) = tree.str(k) else { continue };
            if name_kind(name) && !handled.contains(&v) {
                if let Some(value) = tree.str(v) {
                    push(findings, name, value, mark(v), Format::Yaml, false);
                }
            } else if name == "environment" {
                for &item in tree.seq(v) {
                    if let Some((name, value)) = tree.str(item).and_then(|s| pair(s, &['='])) {
                        let (line, column) = mark(item);
                        let value_column = lines
                            .get(line.saturating_sub(1) as usize)
                            .and_then(|(s, _)| s.get(column.saturating_sub(1) as usize..))
                            .and_then(|s| {
                                let equals = s.find('=')? + 1;
                                s[equals..].find(value).map(|after| equals + after)
                            })
                            .map_or(column, |offset| column + offset as u64);
                        push(
                            findings,
                            name,
                            value,
                            (line, value_column),
                            Format::Yaml,
                            false,
                        );
                    }
                }
            }
        }
    }
    if tree.spent() {
        return Err("configuration YAML exceeds the credential scan work limit");
    }
    docker_result
}

fn docker_secrets(
    tree: &yaml_tree::Tree,
    roots: &[usize],
    mark: &mut impl FnMut(usize) -> (u64, u64),
    hits: &mut Vec<Hit>,
) -> Result<(), &'static str> {
    enum Context {
        Document,
        ListItem,
        SecretListItem,
    }

    let mut pending: Vec<_> = roots
        .iter()
        .rev()
        .map(|&root| (root, Context::Document))
        .collect();
    let mut outcome = Ok(());
    while let Some((root, context)) = pending.pop() {
        if tree.spent() {
            return Err(docker::UNCHECKED);
        }
        let field = |name| tree.get(root, name).and_then(|i| tree.str(i));
        let version = field("apiVersion");
        let kind = field("kind");
        let kind = match context {
            Context::SecretListItem
                if tree.map(root).is_some()
                    && (version == Some("v1") || tree.get(root, "apiVersion").is_none())
                    && (kind == Some("Secret") || tree.get(root, "kind").is_none()) =>
            {
                Some("Secret")
            }
            Context::SecretListItem => {
                outcome = Err(docker::UNCHECKED);
                continue;
            }
            Context::ListItem if version.is_none() || kind.is_none() => {
                outcome = Err(docker::UNCHECKED);
                continue;
            }
            _ if version == Some("v1") => kind,
            _ => continue,
        };
        match kind {
            Some(kind @ ("List" | "SecretList")) => {
                let Some(items) = tree.get(root, "items").filter(|&i| !tree.is_null(i)) else {
                    continue;
                };
                let Some(items) = tree.sequence(items) else {
                    outcome = Err(docker::UNCHECKED);
                    continue;
                };
                tree.spend(items.len() as u64);
                if tree.spent() {
                    return Err(docker::UNCHECKED);
                }
                pending.extend(items.iter().rev().map(|&i| {
                    let context = if kind == "SecretList" {
                        Context::SecretListItem
                    } else {
                        Context::ListItem
                    };
                    (i, context)
                }));
            }
            Some("Secret") if field("type") == Some(docker::SECRET_TYPE) => {
                outcome = outcome.and(docker_secret(tree, root, mark, hits));
            }
            _ => {}
        }
    }
    if tree.spent() {
        return Err(docker::UNCHECKED);
    }
    outcome
}

fn docker_secret(
    tree: &yaml_tree::Tree,
    root: usize,
    mark: &mut impl FnMut(usize) -> (u64, u64),
    hits: &mut Vec<Hit>,
) -> Result<(), &'static str> {
    use docker::Source;
    let key = |field| -> Result<Option<usize>, &'static str> {
        let Some(parent) = tree.get(root, field).filter(|&i| !tree.is_null(i)) else {
            return Ok(None);
        };
        tree.map(parent).ok_or(docker::UNCHECKED)?;
        Ok(tree.get(parent, docker::SECRET_KEY))
    };
    let data = key("data")?;
    let (node, source) = if let Some(node) = key("stringData")? {
        (node, Source::SecretStringData)
    } else {
        (data.ok_or(docker::UNCHECKED)?, Source::SecretData)
    };
    docker::payload(
        tree.str(node).ok_or(docker::UNCHECKED)?,
        mark(node),
        source,
        hits,
    )
}

fn xml(text: &str, findings: &mut Vec<Hit>) -> Result<(), &'static str> {
    const PARSE_ERROR: &str = "configuration XML uses invalid or unsupported syntax";
    let mut reader = Reader::from_str(text);
    let mut pending = None;
    let mut value = String::new();
    let (mut before, mut place) = (0, (1, 1));
    let mut depth: u32 = 0;
    loop {
        match reader.read_event().map_err(|_| PARSE_ERROR)? {
            Event::Start(tag) => {
                depth += 1;
                let local = tag.local_name();
                let name = local.as_ref();
                value.clear();
                pending =
                    name_kind(name).then(|| (name.to_owned(), reader.buffer_position() as usize));
            }
            Event::Text(t) if pending.is_some() => value.push_str(&t.xml10_content()),
            Event::CData(t) if pending.is_some() => value.push_str(&t.into_inner()),
            Event::GeneralRef(r) if pending.is_some() => {
                if let Some(c) = r.resolve_char_ref().map_err(|_| PARSE_ERROR)? {
                    value.push(c);
                } else if let Some(entity) =
                    quick_xml::escape::resolve_predefined_entity(r.as_ref())
                {
                    value.push_str(entity);
                } else {
                    return Err(PARSE_ERROR);
                }
            }
            Event::Empty(_) => {
                pending = None;
            }
            Event::End(_) => {
                depth = depth.checked_sub(1).ok_or(PARSE_ERROR)?;
                if let Some((name, start)) = pending.take() {
                    let rest = &text[start..];
                    let offset = start + (rest.len() - rest.trim_start().len());
                    place = advance(&text.as_bytes()[before..offset], place);
                    before = offset;
                    push(findings, &name, value.trim(), place, Format::Xml, false);
                }
            }
            Event::DocType(t) if t.as_ref().contains('[') => return Err(PARSE_ERROR),
            Event::Eof if depth != 0 => return Err(PARSE_ERROR),
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
}

// A skipped parser cannot establish a clean result when a plausible assignment remains.
// Search only lines with a possible credential name, even when a skipped file is not UTF-8.
fn credential_line(bytes: &[u8], uncovered: impl Fn(&str) -> bool) -> bool {
    static CREDENTIAL_NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new("(?i-u:password|passwd|secret|token|key)")
            .expect("valid credential name pattern")
    });

    let candidate = |name: &str, value: &str| {
        value.len() >= 7 && name_kind(name) && non_placeholder(value) && uncovered(value)
    };
    let assignment = |text: &str| {
        let Some(sep) = text.find(['=', ':']) else {
            return false;
        };
        let name = text[..sep].trim().trim_matches(['\'', '"']);
        let value = text[sep + 1..].trim_start().trim_start_matches(['\'', '"']);
        let value = value
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .trim_end_matches(['\'', '"']);
        candidate(name, value)
    };
    let mut rest = bytes;
    while let Some(hit) = CREDENTIAL_NAME.find(rest) {
        let start = memrchr(b'\n', &rest[..hit.start()]).map_or(0, |at| at + 1);
        let end = memchr(b'\n', &rest[hit.end()..]).map_or(rest.len(), |at| hit.end() + at);
        let text = String::from_utf8_lossy(&rest[start..end]);
        let line = text.trim_start_matches('\u{feff}').trim_start();
        if !line.starts_with(['#', '!', ';']) {
            let line = line.trim_start_matches("- ");
            let line = line
                .strip_prefix("export ")
                .or_else(|| line.strip_prefix("ENV "))
                .or_else(|| line.strip_prefix("ARG "))
                .unwrap_or(line);
            if assignment(line)
                || line
                    .split_whitespace()
                    .filter(|word| word.contains('='))
                    .any(&assignment)
                || line.split('<').any(|element| {
                    element.split_once('>').is_some_and(|(name, tail)| {
                        let value = tail.split('<').next().unwrap_or_default().trim();
                        candidate(name, value)
                    })
                })
            {
                return true;
            }
        }
        rest = rest.get(end + 1..).unwrap_or_default();
    }
    false
}

fn non_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    !value.starts_with(['$', '/', '.', '<', '{', '[', '*', '%', '&', '!'])
        && !value.starts_with("ENC[")
        && !value.contains(['$', '{', '}', '<', '>', '\\', '"', '\'', '(', ')'])
        && !value.contains("://")
        && !(value.starts_with('@') && value.ends_with('@'))
        && !(value.starts_with("__") && value.ends_with("__"))
        && !lower.starts_with("x-")
        && !lower.starts_with("todo")
        && !lower.contains("your_key")
        && !lower.replace(['_', '-'], "").contains("replaceme")
        && !lower.replace(['_', '-'], "").contains("changeme")
        && !lower.contains("change-me")
        && !lower.contains("changeme")
        && !lower.contains("placeholder")
        && !lower.contains("example")
        && !lower.starts_with("your_")
        && !lower.starts_with("your-")
}
