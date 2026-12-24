//! Parses TypeScript and JavaScript, including valid TypeScript that the pinned grammar
//! (tree-sitter-typescript 0.23.2) rejects.
//!
//! A file that fails to parse is repaired once and parsed again. The repair overwrites type-only
//! text, or a bare `&` in JSX text, with the same number of bytes, so every line and offset stays
//! the same. It only changes a statement the grammar rejected, only what the tree reads as code
//! or JSX and not as other text, and never text with a `${`, which holds an expression. The type
//! arguments must be types on their own, since `n<{ a: f(x) }>` can also be a comparison, and the
//! new tree must have each overwritten span where its repair belongs. A file that fails this or
//! still does not parse is reported as before.

use std::{
    borrow::Cow,
    ops::Range,
    time::{Duration, Instant},
};

use tree_sitter::{Node, ParseOptions, Parser, Tree};

use crate::{Error, Result};

/// Time for all parses and the repair of one file.
const BUDGET: Duration = Duration::from_millis(500);

/// Longest type argument list that is overwritten.
const MAX_SPAN: usize = 4096;

/// Overwritten bytes, and the token they started with: `&`, `<`, `type` or `typeof`.
type Overwritten = (Range<usize>, &'static str);

/// The tree of a file that parsed, and the text it was built from. Offsets match `source`.
pub(in crate::scanner::own_code) fn parse<'src>(
    parser: &mut Parser,
    source: &'src str,
) -> Result<(Cow<'src, str>, Tree)> {
    let start = Instant::now();
    let spent = || start.elapsed() > BUDGET;
    let unfinished =
        || Error::new("TypeScript/JavaScript parsing did not finish within its budget");
    let mut read_tree = |source: &str| {
        let mut timed_out = |_: &tree_sitter::ParseState| spent();
        let mut read = |offset, _| source.as_bytes().get(offset..).unwrap_or_default();
        let options = ParseOptions::new().progress_callback(&mut timed_out);
        parser
            .parse_with_options(&mut read, None, Some(options))
            .ok_or_else(|| {
                parser.reset();
                unfinished()
            })
    };
    let mut source = Cow::Borrowed(source);
    let mut tree = read_tree(&source)?;
    if tree.root_node().has_error() {
        let (repaired, spans) = repair(&source, tree.root_node(), &spent).ok_or_else(unfinished)?;
        let types: Vec<_> = spans
            .iter()
            .filter(|(_, token)| *token == "<")
            .map(|(span, _)| &source[span.start + 1..span.end - 1])
            .collect();
        let only_types = types.is_empty()
            || holds_only_types(read_tree(&format!("type T=[{}]", types.join("\n,")))?.root_node());
        if !spans.is_empty() {
            tree = read_tree(&repaired)?;
            source = Cow::Owned(repaired);
        }
        if tree.root_node().has_error()
            || !only_types
            || !in_place(tree.root_node(), &spans, &spent).ok_or_else(unfinished)?
        {
            return Err(Error::new(
                "TypeScript/JavaScript syntax could not be parsed",
            ));
        }
    }
    Ok((source, tree))
}

/// The repaired text and what was overwritten in it, in order. `None` once `spent` says the time
/// is up.
fn repair(
    source: &str,
    root: Node<'_>,
    spent: &impl Fn() -> bool,
) -> Option<(String, Vec<Overwritten>)> {
    let mut bytes = source.as_bytes().to_vec();
    let mut overwritten = Vec::new();
    let mut ampersands = Vec::new();
    let mut rejected = Vec::new();
    let (mut jsx_checked, mut other_checked) = (0, 0);
    let mut cursor = root.walk();
    // The kind of each node above the cursor and the innermost statement around it. Asking a node
    // for its parent would search from the root each time.
    let mut above: Vec<(&str, Option<Range<usize>>)> = Vec::new();
    'walk: loop {
        if spent() {
            return None;
        }
        let node = cursor.node();
        let (parent, statement) = above.last().cloned().unwrap_or_default();
        if node.is_error() || node.is_missing() {
            let error = node.byte_range();
            if parent == "string" || parent.starts_with("jsx") {
                let at = error.start..error.start;
                jsx_ampersands(source, at, true, &mut jsx_checked, &mut ampersands);
            }
            jsx_ampersands(
                source,
                error.clone(),
                false,
                &mut other_checked,
                &mut ampersands,
            );
            rejected.push(match &statement {
                Some(all) => all.start.min(error.start)..all.end.max(error.end),
                None => error,
            });
        }
        if node.has_error() && cursor.goto_first_child() {
            let kind = node.kind();
            let whole = kind.ends_with("_statement") || kind.ends_with("_declaration");
            above.push((
                kind,
                if whole {
                    Some(node.byte_range())
                } else {
                    statement
                },
            ));
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'walk;
            }
            above.pop();
        }
    }
    let rejected = Rejected::new(rejected);
    let spans = template_type_arguments(source)
        .map(|span| (span, "<"))
        .chain(type_star_exports(source).map(|span| (span, "type")))
        .chain(import_types(source).map(|span| (span, "typeof")));
    for (span, token) in spans {
        if spent() {
            return None;
        }
        if !source[span.clone()].contains("${")
            && bytes[span.start] != b' '
            && rejected.holds(&span)
            && root
                .descendant_for_byte_range(span.start, span.start + 1)
                .is_some_and(|node| node.kind() == token)
        {
            for byte in bytes[span.clone()].iter_mut().filter(|b| **b != b'\n') {
                *byte = b' ';
            }
            overwritten.push(if token == "typeof" {
                bytes[span.start] = b'T';
                (span.start..span.start + 1, token)
            } else {
                (span, token)
            });
        }
    }
    for at in ampersands {
        if bytes[at] == b'&' {
            bytes[at] = b'_';
            overwritten.push((at..at + 1, "&"));
        }
    }
    overwritten.sort_unstable_by_key(|(span, _)| span.start);
    Some((String::from_utf8(bytes).ok()?, overwritten))
}

/// Whether the tree of `type T=[...]` is that one statement and calls nothing but `import`. The
/// grammar allows a call after `typeof` and in a computed name.
fn holds_only_types(root: Node<'_>) -> bool {
    if root.has_error() || root.named_child_count() != 1 {
        return false;
    }
    let mut cursor = root.walk();
    loop {
        let node = cursor.node();
        if node.kind() == "call_expression" && node.child(0).is_some_and(|f| f.kind() != "import") {
            return false;
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return true;
            }
        }
    }
}

/// Whether each overwritten span is where its repair belongs in the new tree: JSX text or a
/// quoted attribute for `&`, a type name for `typeof`, and for the others the empty place before
/// a tagged template or after `export`. `None` once `spent` says the time is up.
fn in_place(
    root: Node<'_>,
    overwritten: &[Overwritten],
    spent: &impl Fn() -> bool,
) -> Option<bool> {
    let mut found = 0;
    let mut cursor = root.walk();
    // The kind of each node above the cursor, and where the node before it ends.
    let mut above = Vec::new();
    let mut before = 0;
    loop {
        if spent() {
            return None;
        }
        let node = cursor.node();
        let gap = before..node.start_byte();
        let (place, wanted) = match (above.last().copied().unwrap_or_default(), node.kind()) {
            (_, "jsx_text") | ("jsx_attribute", "string") => (node.byte_range(), "&"),
            ("call_expression", "template_string") => (gap, "<"),
            ("export_statement", "*" | "namespace_export") => (gap, "type"),
            (_, "type_identifier") | ("nested_type_identifier", "identifier") => {
                (node.byte_range(), "typeof")
            }
            _ => (0..0, ""),
        };
        let first = overwritten.partition_point(|(span, _)| span.start < place.start);
        found += overwritten[first..]
            .iter()
            .take_while(|(span, _)| span.end <= place.end)
            .filter(|(_, token)| *token == wanted)
            .count();
        if cursor.goto_first_child() {
            above.push(node.kind());
            before = node.start_byte();
            continue;
        }
        loop {
            before = cursor.node().end_byte();
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Some(found == overwritten.len());
            }
            above.pop();
        }
    }
}

/// The statements the grammar rejected, by start, each with the furthest end so far.
struct Rejected(Vec<(usize, usize)>);

impl Rejected {
    fn new(mut ranges: Vec<Range<usize>>) -> Self {
        ranges.sort_unstable_by_key(|range| range.start);
        let mut furthest = 0;
        Self(
            ranges
                .into_iter()
                .map(|range| {
                    furthest = furthest.max(range.end);
                    (range.start, furthest)
                })
                .collect(),
        )
    }

    /// Whether a rejected statement overlaps `span` or ends right at it.
    fn holds(&self, span: &Range<usize>) -> bool {
        let before = self.0.partition_point(|(start, _)| *start <= span.end);
        before > 0 && self.0[before - 1].1 >= span.start
    }
}

/// ``styled.div<{ open: boolean }>`...` ``: the type arguments before a tagged template.
fn template_type_arguments(source: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let text = source.as_bytes();
    source.match_indices(">`").filter_map(|(end, _)| {
        let mut depth = 0usize;
        for at in (end.saturating_sub(MAX_SPAN)..=end).rev() {
            match text[at] {
                b'`' => return None,
                b'>' if at > 0 && text[at - 1] == b'=' => {}
                b'>' => depth += 1,
                b'<' => depth = depth.saturating_sub(1),
                _ => {}
            }
            if depth == 0 {
                let tagged = at > 0
                    && (text[at - 1].is_ascii_alphanumeric() || b"_$)]".contains(&text[at - 1]));
                return (tagged && text[at + 1] == b'{').then_some(at..end + 1);
            }
        }
        None
    })
}

/// The word `type` in `export type * from './types'`.
fn type_star_exports(source: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    source
        .match_indices("export type *")
        .map(|(at, found)| at + "export ".len()..at + found.len() - 2)
}

/// `typeof import('./module')` in a type argument, which becomes a plain type name.
fn import_types(source: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    source
        .match_indices("typeof import(")
        .filter_map(|(at, found)| {
            let argument = source[at + found.len()..].trim_start();
            let quote = argument.chars().next().filter(|c| "'\"".contains(*c))?;
            // Up to the first quote of any kind: a path put together from values has more of them.
            let path = &argument[1..];
            let length = path.find(['\'', '"', '`', '\n'])?;
            let after = path[length..].strip_prefix(quote)?.trim_start();
            Some(at..source.len() - after.strip_prefix(')')?.len())
        })
}

/// Finds each `&` that starts no character reference, as in `Terms & Privacy` or
/// `src="/embed?a=1&b=2"`, in the JSX around `error`. An `&&` is always left alone. With `text` the error is known to be in JSX
/// text or a JSX attribute. Without it, only quoted attributes count, and text after a tag that
/// ends in a closing tag or holds a character reference (` & Set<` is a type).
/// What is before `checked` was handled already.
fn jsx_ampersands(
    source: &str,
    error: Range<usize>,
    text: bool,
    checked: &mut usize,
    found: &mut Vec<usize>,
) {
    if error.start < *checked && error.end <= *checked {
        return;
    }
    let all = source.as_bytes();
    // An expression in JSX is in braces, so none is between two of these.
    let bound = |byte: &u8| b"<>{}".contains(byte);
    let from = error.start.max(*checked);
    let mut start = all[*checked..from]
        .iter()
        .rposition(bound)
        .map_or(*checked, |found| *checked + found + 1);
    loop {
        let end = all[start..]
            .iter()
            .position(bound)
            .map_or(all.len(), |found| start + found);
        let is_reference = |at: usize| all[at] == b'&' && is_character_reference(&all[at + 1..end]);
        let text = text
            || (start > 0
                && matches!(all[start - 1], b'>' | b'}')
                && (all[end..].starts_with(b"</") || (start..end).any(is_reference)));
        let mut quote = None;
        let mut quoted = Vec::new();
        for at in start..end {
            match all[at] {
                b'&' if is_reference(at)
                    || all[at + 1..].starts_with(b"&")
                    || all[..at].ends_with(b"&") => {}
                b'&' if text => found.push(at),
                b'&' if quote.is_some() => quoted.push(at),
                byte if quote == Some(byte) => {
                    quote = None;
                    found.append(&mut quoted);
                }
                byte @ (b'"' | b'\'') if quote.is_none() && at > start && all[at - 1] == b'=' => {
                    quote = Some(byte);
                }
                _ => {}
            }
        }
        *checked = end;
        if end >= error.end {
            return;
        }
        start = end + 1;
    }
}

/// Whether the grammar reads the text after a `&` as a reference such as `&amp;` or `&#39;`.
fn is_character_reference(rest: &[u8]) -> bool {
    let (rest, longest, wanted): (_, _, fn(&u8) -> bool) = match rest {
        [b'#', b'x' | b'X', rest @ ..] => (rest, 6, u8::is_ascii_hexdigit),
        [b'#', rest @ ..] => (rest, 5, u8::is_ascii_digit),
        _ => (rest, 30, u8::is_ascii_alphabetic),
    };
    let length = rest
        .iter()
        .take(longest + 1)
        .take_while(|byte| wanted(byte))
        .count();
    (1..=longest).contains(&length) && rest.get(length) == Some(&b';')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(source: &str) -> Tree {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TSX.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    #[test]
    fn repair_changes_code_but_not_text_in_the_same_statement() {
        let text =
            "g(`typeof import('x')`, `a<{ b: c }>`, 'export type * x') // typeof import('y')";
        let source = format!("f(h<typeof import('./q')>(), () => {{\n  {text}\n}})\n");
        let tree = tree(&source);
        assert!(tree.root_node().has_error());
        let (repaired, _) = repair(&source, tree.root_node(), &|| false).unwrap();
        let blanked = format!("T{}", " ".repeat("ypeof import('./q')".len()));
        assert_eq!(repaired, source.replace("typeof import('./q')", &blanked));
    }

    #[test]
    fn repair_time_grows_with_the_file_and_stops_when_spent() {
        // The parses are outside this measurement, so a slow build cannot hide a slow repair.
        for source in [
            format!("const a={}{}", "<p>&".repeat(40_000), "</p>".repeat(40_000)),
            format!("const a=<i>{}</i>", "<b>a&b</b>".repeat(100_000)),
            format!("const a=<i>{}</i>", "& ".repeat(200_000)),
            format!("const a=<i>{}</i>", "& &amp; ".repeat(100_000)),
        ] {
            let tree = tree(&source);
            assert!(tree.root_node().has_error());
            let start = Instant::now();
            let (repaired, _) = repair(&source, tree.root_node(), &|| false).unwrap();
            let took = start.elapsed();
            assert!(took < Duration::from_secs(5), "took {took:?}");
            assert_eq!(repaired, source.replace('&', "_").replace("_amp;", "&amp;"));
            assert_eq!(repair(&source, tree.root_node(), &|| true), None);
        }
    }
}
