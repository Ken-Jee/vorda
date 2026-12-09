//! A YAML file as a tree of nodes with their line and column, read with libyaml. Shared by
//! `vorda workflows` and `vorda iac`: nesting, node count and aliases are capped while parsing, and
//! each file gets one work budget that every rule spends from.

use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
};

/// Deepest nesting read; real workflows stay under 15.
pub(super) const MAX_DEPTH: usize = 64;
/// Most YAML nodes in one file; a large real workflow has a few thousand.
pub(super) const MAX_NODES: usize = 200_000;
/// Work allowed per file, shared by every rule: one unit per node visited, one per byte of a
/// value read, `triggers::LINE_WORK` per `run:` line checked and `FINDING_WORK` per finding kept. Aliases that reuse a large part many times
/// multiply the work without growing the file; past this the file is unknown, not checked.
pub(super) const MAX_WORK: u64 = 32_000_000;
/// A 1-based line and column (in characters).
pub(super) type Mark = (u64, u64);

pub(super) enum Node {
    Scalar(String),
    Seq(Vec<usize>),
    Map(Vec<(usize, usize)>),
    /// A use of an anchored node: the node it names. Its own mark is the place of the use.
    Alias(usize),
}

/// One YAML document as nodes with their marks. An alias shares its anchor's node, so a file
/// cannot grow by repeating one; nesting and node count are capped while parsing.
pub(super) struct Tree {
    pub(super) nodes: Vec<(Node, Mark)>,
    /// Literal (`|`) block scalars, whose lines are the file's lines from their mark on.
    pub(super) literal: HashSet<usize>,
    nulls: HashSet<usize>,
    /// The work left for checking this file (`MAX_WORK` at the start).
    pub(super) work: Cell<u64>,
    /// The file's text and where each line starts, for the version comment after a SHA pin.
    text: String,
    starts: Vec<usize>,
}

impl Tree {
    /// A tree built from another format's values (a Terraform Kubernetes resource), so the
    /// manifest rules can read it. It keeps no file text.
    pub(super) fn from_nodes(nodes: Vec<(Node, Mark)>, nulls: HashSet<usize>) -> Self {
        Self {
            nodes,
            literal: HashSet::new(),
            nulls,
            work: Cell::new(MAX_WORK),
            text: String::new(),
            starts: Vec::new(),
        }
    }

    pub(super) fn spend(&self, units: u64) {
        self.work.set(self.work.get().saturating_sub(units));
    }

    /// Whether the file's work budget is used up. From then on the accessors below return
    /// nothing and results are no longer kept, so every walk ends at once.
    pub(super) fn spent(&self) -> bool {
        self.work.get() == 0
    }

    /// The node itself, following an alias, and the alias's mark if there was one.
    pub(super) fn resolve(&self, i: usize) -> (usize, Option<Mark>) {
        self.spend(1);
        match self.nodes[i].0 {
            Node::Alias(target) => (target, Some(self.nodes[i].1)),
            _ => (i, None),
        }
    }

    pub(super) fn str(&self, i: usize) -> Option<&str> {
        match &self.nodes[self.resolve(i).0].0 {
            _ if self.spent() => None,
            Node::Scalar(s) => {
                self.spend(s.len() as u64);
                Some(s)
            }
            _ => None,
        }
    }

    pub(super) fn seq(&self, i: usize) -> &[usize] {
        self.sequence(i).unwrap_or_default()
    }

    pub(super) fn sequence(&self, i: usize) -> Option<&[usize]> {
        match &self.nodes[self.resolve(i).0].0 {
            Node::Seq(items) if !self.spent() => Some(items),
            _ => None,
        }
    }

    pub(super) fn is_null(&self, i: usize) -> bool {
        self.nulls.contains(&self.resolve(i).0)
    }

    pub(super) fn map(&self, i: usize) -> Option<&[(usize, usize)]> {
        match &self.nodes[self.resolve(i).0].0 {
            Node::Map(entries) if !self.spent() => Some(entries),
            _ => None,
        }
    }

    pub(super) fn get(&self, i: usize, key: &str) -> Option<usize> {
        self.map(i)?
            .iter()
            .find(|(k, _)| self.str(*k) == Some(key))
            .map(|(_, v)| *v)
    }

    pub(super) fn mark(&self, i: usize) -> Mark {
        self.nodes[i].1
    }

    /// The text of 1-based line `line` from its 1-based character `column` on (whole lines if
    /// the column is not on it).
    pub(super) fn line_from(&self, (line, column): Mark) -> &str {
        let at = |n: u64| {
            self.starts
                .get(n as usize)
                .copied()
                .unwrap_or(self.text.len())
        };
        let text = &self.text[at(line.saturating_sub(1))..at(line)];
        self.spend(text.len() as u64);
        let skip = text
            .char_indices()
            .nth(column.saturating_sub(1) as usize)
            .map_or(0, |(i, _)| i);
        &text[skip..]
    }
}

/// How many blank lines a block value starts with; its first line of text is below them.
pub(super) fn leading_blank_lines(value: &str) -> u64 {
    let lines: Vec<&str> = value.split('\n').collect();
    let blank = lines.iter().take_while(|l| l.trim().is_empty()).count();
    // A value of blank lines only starts on the line below its indicator.
    if blank == lines.len() {
        0
    } else {
        blank as u64
    }
}

/// Parses one YAML document into a `Tree` with libyaml, the parser serde_norway runs. Returns
/// `None` for an empty file; a second document is an error.
pub(super) fn parse(text: &str) -> std::result::Result<Option<(Tree, usize)>, String> {
    let (tree, roots) = parse_with(text, false, true)?;
    Ok(roots.first().copied().map(|root| (tree, root)))
}

/// Parses every YAML document in the file (`---` between them, as Kubernetes files use) into one
/// `Tree`, which shares one node cap and one work budget. Returns each document's root in order;
/// an empty file has none.
pub(super) fn parse_documents(text: &str) -> std::result::Result<(Tree, Vec<usize>), String> {
    parse_with(text, true, true)
}

// The secrets scanner supplies its own diagnostic and only uses node marks.
pub(super) fn parse_config(text: &str) -> std::result::Result<(Tree, Vec<usize>), String> {
    parse_with(text, true, false)
}

fn parse_with(
    text: &str,
    many: bool,
    diagnostics: bool,
) -> std::result::Result<(Tree, Vec<usize>), String> {
    use std::{ffi::CStr, mem::MaybeUninit};
    use unsafe_libyaml_norway as unsafe_yaml;
    struct Parser(Box<MaybeUninit<unsafe_yaml::yaml_parser_t>>);
    impl Drop for Parser {
        fn drop(&mut self) {
            // SAFETY: built only after `yaml_parser_initialize` succeeded.
            unsafe { unsafe_yaml::yaml_parser_delete(self.0.as_mut_ptr()) }
        }
    }
    enum Frame {
        Seq(usize, Option<String>, Vec<usize>),
        Map(usize, Option<String>, Vec<(usize, usize)>, Option<usize>),
    }
    let mut slot = Box::new(MaybeUninit::uninit());
    // SAFETY: the parser lives in a box, so the pointer it keeps to itself stays valid, and it
    // reads `text`, which outlives it.
    if !unsafe { unsafe_yaml::yaml_parser_initialize(slot.as_mut_ptr()) }.ok {
        return Err("the YAML parser could not start".into());
    }
    let mut parser = Parser(slot);
    let p = parser.0.as_mut_ptr();
    unsafe {
        unsafe_yaml::yaml_parser_set_encoding(p, unsafe_yaml::YAML_UTF8_ENCODING);
        unsafe_yaml::yaml_parser_set_input_string(p, text.as_ptr(), text.len() as _);
    }
    let owned = |ptr: *const u8| {
        // SAFETY: libyaml's anchors are null or NUL-terminated.
        (!ptr.is_null()).then(|| {
            unsafe { CStr::from_ptr(ptr.cast()) }
                .to_string_lossy()
                .into_owned()
        })
    };
    let starts: Vec<usize> = std::iter::once(0)
        .chain(text.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    // The first character of the block value that starts below `line`, after its `blank`
    // leading blank lines.
    let below = |line: u64, blank: u64| {
        let line = line + blank;
        let start = starts.get(line as usize).copied().unwrap_or(text.len());
        let indent = text[start..].bytes().take_while(|&b| b == b' ').count();
        (line + 1, indent as u64 + 1)
    };
    let mut nodes: Vec<(Node, Mark)> = Vec::new();
    let mut literal = HashSet::new();
    let mut nulls = HashSet::new();
    let mut anchors: HashMap<String, usize> = HashMap::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut roots = Vec::new();
    let mut documents = 0;
    loop {
        let mut event = MaybeUninit::<unsafe_yaml::yaml_event_t>::uninit();
        let e = event.as_mut_ptr();
        // A node finished by this event (with its anchor), or a collection opened.
        let mut done: Option<(usize, Option<String>)> = None;
        // SAFETY: a parsed event is read by its type's union field, then freed once.
        let end = unsafe {
            if !unsafe_yaml::yaml_parser_parse(p, e).ok {
                if !diagnostics {
                    return Err(String::new());
                }
                // libyaml keeps its message private; serde_norway reads the same events and
                // stops at the same error without building anything.
                let message = serde_norway::from_str::<serde::de::IgnoredAny>(text)
                    .err()
                    .map_or("not valid YAML".to_string(), |e| e.to_string());
                return Err(format!("invalid YAML: {message}"));
            }
            let m = (*e).start_mark;
            let mark = (m.line + 1, m.column + 1);
            let data = &(*e).data;
            let mut failure = None;
            match (*e).type_ {
                unsafe_yaml::YAML_DOCUMENT_START_EVENT => {
                    documents += 1;
                    if documents > 1 && !many {
                        failure = Some("contains more than one YAML document".to_string());
                    }
                }
                unsafe_yaml::YAML_SCALAR_EVENT => {
                    let s = data.scalar;
                    let bytes = std::slice::from_raw_parts(s.value, s.length as usize);
                    // A literal or folded block starts at its `|` or `>`; its value is below.
                    let block = matches!(
                        s.style,
                        unsafe_yaml::YAML_LITERAL_SCALAR_STYLE
                            | unsafe_yaml::YAML_FOLDED_SCALAR_STYLE
                    );
                    let value: String = String::from_utf8_lossy(bytes).into();
                    if s.style == unsafe_yaml::YAML_LITERAL_SCALAR_STYLE {
                        literal.insert(nodes.len());
                    }
                    // A YAML null (`~`, `null`, nothing, `!!null`), which GitHub Actions reads as
                    // an empty string; every parse keeps it apart from the text `"null"`.
                    let explicit_null = !s.tag.is_null()
                        && CStr::from_ptr(s.tag.cast()).to_bytes() == b"tag:yaml.org,2002:null";
                    let implicit_null = s.tag.is_null()
                        && s.style == unsafe_yaml::YAML_PLAIN_SCALAR_STYLE
                        && matches!(value.as_str(), "" | "~" | "null" | "Null" | "NULL");
                    if explicit_null || implicit_null {
                        nulls.insert(nodes.len());
                    }
                    let mark = if block {
                        below(mark.0, leading_blank_lines(&value))
                    } else {
                        mark
                    };
                    nodes.push((Node::Scalar(value), mark));
                    done = Some((nodes.len() - 1, owned(s.anchor)));
                }
                unsafe_yaml::YAML_ALIAS_EVENT => {
                    match owned(data.alias.anchor).and_then(|a| anchors.get(&a)) {
                        Some(&target) => {
                            nodes.push((Node::Alias(target), mark));
                            done = Some((nodes.len() - 1, None));
                        }
                        None => failure = Some("YAML alias has no earlier anchor".to_string()),
                    }
                }
                unsafe_yaml::YAML_SEQUENCE_START_EVENT => {
                    nodes.push((Node::Seq(Vec::new()), mark));
                    let anchor = owned(data.sequence_start.anchor);
                    stack.push(Frame::Seq(nodes.len() - 1, anchor, Vec::new()));
                }
                unsafe_yaml::YAML_MAPPING_START_EVENT => {
                    nodes.push((Node::Map(Vec::new()), mark));
                    let anchor = owned(data.mapping_start.anchor);
                    stack.push(Frame::Map(nodes.len() - 1, anchor, Vec::new(), None));
                }
                unsafe_yaml::YAML_SEQUENCE_END_EVENT | unsafe_yaml::YAML_MAPPING_END_EVENT => {
                    done = match stack.pop() {
                        Some(Frame::Seq(i, anchor, items)) => {
                            nodes[i].0 = Node::Seq(items);
                            Some((i, anchor))
                        }
                        Some(Frame::Map(i, anchor, entries, _)) => {
                            // Kubernetes tools keep the last of a repeated key while this tree
                            // reads the first, so a manifest with one cannot be checked.
                            let key = |(i, _): &(usize, usize)| {
                                // An alias key names the scalar it points at.
                                let i = match nodes[*i].0 {
                                    Node::Alias(target) => target,
                                    _ => *i,
                                };
                                match &nodes[i].0 {
                                    Node::Scalar(s) => Some(s.as_str()),
                                    _ => None,
                                }
                            };
                            let repeated = many
                                && if entries.len() <= 8 {
                                    entries.iter().enumerate().any(|(i, entry)| {
                                        key(entry).is_some_and(|k| {
                                            entries[..i]
                                                .iter()
                                                .filter_map(key)
                                                .any(|prev| prev == k)
                                        })
                                    })
                                } else {
                                    let mut keys = HashSet::with_capacity(entries.len());
                                    entries.iter().filter_map(key).any(|k| !keys.insert(k))
                                };
                            if repeated {
                                failure = Some(
                                    "repeats a key in one YAML mapping, so tools disagree on its value"
                                        .to_string(),
                                );
                            }
                            nodes[i].0 = Node::Map(entries);
                            Some((i, anchor))
                        }
                        None => None,
                    };
                }
                _ => {}
            }
            let end = (*e).type_ == unsafe_yaml::YAML_STREAM_END_EVENT;
            unsafe_yaml::yaml_event_delete(e);
            if let Some(failure) = failure {
                return Err(failure);
            }
            end
        };
        if stack.len() > MAX_DEPTH {
            return Err(format!("nested deeper than {MAX_DEPTH} levels"));
        }
        if nodes.len() > MAX_NODES {
            return Err(format!("has more than {MAX_NODES} YAML nodes"));
        }
        if let Some((i, anchor)) = done {
            // Registered once complete, so a node cannot contain an alias of itself.
            if let Some(anchor) = anchor {
                anchors.insert(anchor, i);
            }
            match stack.last_mut() {
                Some(Frame::Seq(_, _, items)) => items.push(i),
                Some(Frame::Map(_, _, entries, key)) => match key.take() {
                    Some(k) => entries.push((k, i)),
                    None => {
                        if matches!(&nodes[i].0, Node::Scalar(s) if s == "<<") {
                            return Err(if many {
                                "uses a YAML merge key (<<), which this check does not expand"
                            } else {
                                "uses a YAML merge key (<<), which GitHub Actions does not allow"
                            }
                            .into());
                        }
                        *key = Some(i);
                    }
                },
                None => roots.push(i),
            }
        }
        if end {
            let work = Cell::new(MAX_WORK);
            let tree = Tree {
                nodes,
                literal,
                nulls,
                work,
                text: if diagnostics {
                    text.to_string()
                } else {
                    String::new()
                },
                starts: if diagnostics { starts } else { Vec::new() },
            };
            return Ok((tree, roots));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn several_documents_share_one_tree_and_keep_their_lines() {
        let text = "a: 1\n---\n- b\n---\n---\nc: &x [1]\nd: *x\n";
        assert!(parse(text)
            .err()
            .unwrap()
            .contains("more than one YAML document"));
        let (tree, roots) = parse_documents(text).unwrap();
        // The empty third document is a null scalar root.
        assert_eq!(roots.len(), 4);
        assert_eq!(tree.mark(roots[1]), (3, 1));
        assert_eq!(tree.str(tree.seq(roots[1])[0]), Some("b"));
        let d = tree.get(roots[3], "d").unwrap();
        assert_eq!(tree.seq(d).len(), 1);
        assert!(parse_documents("").unwrap().1.is_empty());
        assert!(parse_documents("a: 1\n---\nb: [\n").is_err());
        assert!(parse_documents("a: &m {x: 1}\nb:\n  <<: *m\n")
            .err()
            .unwrap()
            .contains("does not expand"));
    }
}
