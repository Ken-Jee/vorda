//! Request input that Spring binds to the parameters of a controller method.

use tree_sitter::Node;

use super::{children, field, Analyzer, Kind, Taint};

const WEB: &str = "org.springframework.web.bind.annotation";

/// The annotations that map a request path to a controller or one of its methods.
const MAPPINGS: [&str; 6] = [
    "RequestMapping",
    "GetMapping",
    "PostMapping",
    "PutMapping",
    "DeleteMapping",
    "PatchMapping",
];

impl<'src, 'tree: 'src> Analyzer<'src, 'tree> {
    /// Request input bound to `param`, a text parameter of `method` in `class`. A value that is
    /// surely checked to be only letters, digits, `_` and `-` is not input that can do harm.
    pub(super) fn spring_input(
        &self,
        kind: Kind,
        param: Node<'_>,
        method: Node<'_>,
        class: Option<Node<'_>>,
    ) -> Taint {
        if kind != Kind::String {
            return Taint::default();
        }
        let bound = |simple: &str| self.annotation(param, WEB, simple);
        let path_variable = bound("PathVariable");
        let taint = if [
            "RequestParam",
            "RequestHeader",
            "CookieValue",
            "RequestBody",
        ]
        .into_iter()
        .any(|simple| bound(simple).is_some())
        {
            Taint::SOURCE
        } else if path_variable.is_some() {
            Taint::SEGMENT
        } else {
            return Taint::default();
        };
        let checked = class.is_some_and(|class| {
            self.validated(param, method, class)
                || path_variable
                    .is_some_and(|variable| self.path_checked(variable, param, method, class))
        });
        if checked {
            Taint::default()
        } else {
            taint
        }
    }

    /// The annotation `package.simple` on a class, method or parameter.
    fn annotation<'node>(
        &self,
        node: Node<'node>,
        package: &str,
        simple: &str,
    ) -> Option<Node<'node>> {
        annotations(node).find(|annotation| self.is(*annotation, package, simple))
    }

    fn is(&self, annotation: Node<'_>, package: &str, simple: &str) -> bool {
        field(annotation, "name")
            .is_some_and(|name| self.imports.names(self.text(name), package, simple))
    }

    /// Whether `@Pattern` holds `param` to harmless text. It runs only in a class with
    /// `@Validated`, and not on a method that Spring's proxy cannot override. Validation groups
    /// on any of the three annotations can turn it off.
    fn validated(&self, param: Node<'_>, method: Node<'_>, class: Node<'_>) -> bool {
        let package = "org.springframework.validation.annotation";
        let on_class = self
            .annotation(class, package, "Validated")
            .is_some_and(|annotation| field(annotation, "arguments").is_none());
        let proxied = children(method)
            .filter(|child| child.kind() == "modifiers")
            .all(|modifiers| {
                let mut cursor = modifiers.walk();
                let plain = modifiers
                    .children(&mut cursor)
                    .all(|word| !matches!(word.kind(), "private" | "final" | "static"));
                plain
            });
        if !on_class || !proxied || self.annotation(method, package, "Validated").is_some() {
            return false;
        }
        [
            "jakarta.validation.constraints",
            "javax.validation.constraints",
        ]
        .into_iter()
        .filter_map(|package| self.annotation(param, package, "Pattern"))
        .any(|pattern| {
            let elements = self.elements(pattern);
            elements
                .iter()
                .all(|(name, _)| matches!(*name, "regexp" | "message"))
                && elements
                    .iter()
                    .filter(|(name, _)| *name == "regexp")
                    .any(|(_, value)| self.literal(*value).is_some_and(|regex| harmless(&regex)))
        })
    }

    /// Whether the path pattern (`/users/{id:[0-9]+}`) holds the variable to harmless text on
    /// every path of the handler.
    fn path_checked(
        &self,
        variable: Node<'_>,
        param: Node<'_>,
        method: Node<'_>,
        class: Node<'_>,
    ) -> bool {
        let named = self
            .elements(variable)
            .into_iter()
            .find(|(name, _)| matches!(*name, "value" | "name"));
        let name = match named {
            Some((_, value)) => self.literal(value),
            None => field(param, "name").map(|name| self.text(name).to_string()),
        };
        let (Some(name), Some(mut paths), Some(on_class)) =
            (name, self.mapped_paths(method), self.mapped_paths(class))
        else {
            return false;
        };
        paths.extend(on_class);
        let mut found = false;
        for path in &paths {
            match variable_patterns(path, &name) {
                Some(patterns) if patterns.iter().all(|pattern| harmless(pattern)) => {
                    found |= !patterns.is_empty();
                }
                _ => return false,
            }
        }
        found
    }

    /// The request paths written on a class or method, or `None` if one is not plain text.
    fn mapped_paths(&self, node: Node<'_>) -> Option<Vec<String>> {
        let mut paths = Vec::new();
        for annotation in annotations(node) {
            if !MAPPINGS
                .iter()
                .any(|simple| self.is(annotation, WEB, simple))
            {
                continue;
            }
            for (name, value) in self.elements(annotation) {
                if !matches!(name, "value" | "path") {
                    continue;
                }
                if value.kind() == "element_value_array_initializer" {
                    for value in children(value) {
                        paths.push(self.literal(value)?);
                    }
                } else {
                    paths.push(self.literal(value)?);
                }
            }
        }
        Some(paths)
    }

    /// The names and values given to an annotation; a lone value is its `value`.
    fn elements<'node>(&self, annotation: Node<'node>) -> Vec<(&'src str, Node<'node>)> {
        field(annotation, "arguments")
            .into_iter()
            .flat_map(children)
            .filter_map(|child| {
                if child.kind() == "element_value_pair" {
                    Some((self.text(field(child, "key")?), field(child, "value")?))
                } else {
                    Some(("value", child))
                }
            })
            .collect()
    }

    /// The text of a string literal on one line whose only escape is `\\`.
    fn literal(&self, node: Node<'_>) -> Option<String> {
        if node.kind() != "string_literal" {
            return None;
        }
        let text = self.text(node).strip_prefix('"')?.strip_suffix('"')?;
        let parts: Vec<_> = text.split(r"\\").collect();
        let plain = !parts.iter().any(|part| part.contains(['\\', '"', '\n']));
        plain.then(|| parts.join(r"\"))
    }
}

fn annotations(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node)
        .filter(|child| child.kind() == "modifiers")
        .flat_map(children)
        .filter(|child| matches!(child.kind(), "annotation" | "marker_annotation"))
}

/// The pattern of each `{name}` or `{name:pattern}` in a request path, empty text for one without
/// a pattern; `None` if the path cannot be read here, as with a `${placeholder}`.
fn variable_patterns<'path>(path: &'path str, name: &str) -> Option<Vec<&'path str>> {
    if path.contains("${") {
        return None;
    }
    let mut patterns = Vec::new();
    let (mut depth, mut start) = (0usize, 0);
    for (at, byte) in path.bytes().enumerate() {
        match byte {
            b'{' => {
                if depth == 0 {
                    start = at + 1;
                }
                depth += 1;
            }
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    let variable = &path[start..at];
                    let (found, pattern) = variable.split_once(':').unwrap_or((variable, ""));
                    if found.trim_start_matches('*') == name {
                        patterns.push(pattern);
                    }
                }
            }
            _ => {}
        }
    }
    (depth == 0).then_some(patterns)
}

/// Whether text that `regex` matches as a whole can only hold letters, digits, `_` and `-`. Every
/// part that takes up a character is one of these, so how the parts are joined does not matter.
/// Syntax not listed here counts as harmful.
fn harmless(regex: &str) -> bool {
    let word = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    let mut rest = regex.as_bytes();
    if rest.is_empty() {
        return false;
    }
    while let Some((&byte, after)) = rest.split_first() {
        rest = match (byte, after) {
            (b'\\', [b'd' | b'w' | b'-', after @ ..]) => after,
            (b'(', [b'?', b':', after @ ..]) => after,
            (b'(', [b'?', ..]) => return false,
            (b'(' | b')' | b'|' | b'*' | b'+' | b'?' | b'^' | b'$', _) => after,
            (b'{', _) => match after.iter().position(|byte| *byte == b'}') {
                Some(end)
                    if after[..end]
                        .iter()
                        .all(|byte| byte.is_ascii_digit() || *byte == b',') =>
                {
                    &after[end + 1..]
                }
                _ => return false,
            },
            (b'[', _) => match harmless_class(after) {
                Some(after) => after,
                None => return false,
            },
            (byte, _) if word(byte) => after,
            _ => return false,
        };
    }
    true
}

/// What follows the character class that `rest` starts in, if the class is harmless.
fn harmless_class(mut rest: &[u8]) -> Option<&[u8]> {
    let mut empty = true;
    loop {
        rest = match rest {
            [b']', after @ ..] if !empty => return Some(after),
            // `[\--z]` is a range that starts at the escaped character.
            [b'\\', _, b'-', to, ..] if *to != b']' => return None,
            [b'\\', b'd' | b'w' | b'-', after @ ..] => after,
            [from, b'-', to, after @ ..] if *to != b']' => {
                let same = |kind: fn(&u8) -> bool| kind(from) && kind(to);
                let range = same(u8::is_ascii_digit)
                    || same(u8::is_ascii_lowercase)
                    || same(u8::is_ascii_uppercase);
                if !range {
                    return None;
                }
                after
            }
            [byte, after @ ..] if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') => {
                after
            }
            _ => return None,
        };
        empty = false;
    }
}

#[cfg(test)]
mod tests {
    use super::{harmless, variable_patterns};

    #[test]
    fn a_pattern_is_harmless_only_if_nothing_else_can_match() {
        for regex in [
            "[a-z]{1,10}",
            "[0-9]+",
            r"\d{4}-\d{2}",
            r"^[\w-]+$",
            "[A-Za-z0-9_-]*",
            "(?:asc|desc)?",
            "v[0-9]+(_[a-f0-9]+)*",
            r"[a-z\-0-9]+",
        ] {
            assert!(harmless(regex), "{regex}");
        }
        for regex in [
            "",
            ".+",
            "[^/]+",
            "[^a-z]+",
            r"[a-z\s]+",
            r"\w+\.txt",
            r"\D+",
            "[A-z]+",
            "[+-z]+",
            "[_-a]+",
            "[--z]+",
            r"[\--z]+",
            r"[a-z\--_]+",
            r"[\w-.]+",
            r"[a-\-z]+",
            "[a[^b]]+",
            "[a-[.]]+",
            "[^]]+",
            "[]/]+",
            r"[\u002e]+",
            r"\x2e+",
            r"\Q..\E",
            "[a-z']+",
            "[a-z&&[^b]]+",
            "[a-z",
            r"\p{Alnum}+",
            "(?s)[a-z]+",
            "(?=.*[0-9]).*",
            "[a-z]+|.*",
            "a{1,2",
            "é+",
        ] {
            assert!(!harmless(regex), "{regex}");
        }
    }

    #[test]
    fn a_path_variable_is_found_with_its_pattern() {
        let find = |path| variable_patterns(path, "id");
        assert_eq!(find("/a/{id:[0-9]{4}}/{x}"), Some(vec!["[0-9]{4}"]));
        assert_eq!(find("/a/{x:[0-9]+}/{id}"), Some(vec![""]));
        assert_eq!(find("/a/{*id}"), Some(vec![""]));
        assert_eq!(find("/a"), Some(vec![]));
        assert_eq!(find("${base}/{id:[0-9]+}"), None);
        assert_eq!(find("/a/{id:[0-9]+"), None);
    }
}
