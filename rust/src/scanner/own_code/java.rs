use std::collections::{HashMap, HashSet};
use std::ops::{BitOr, BitOrAssign};
use std::rc::Rc;

use tree_sitter::Node;

use super::Rule;

mod api;
pub(super) mod exact;
mod spring;

#[cfg(test)]
mod budget_tests;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Kind {
    #[default]
    Unknown,
    Request,
    Response,
    Cookie,
    Cipher,
    Digest,
    WeakRandom,
    SecureRandom,
    Math,
    Number,
    DriverManager,
    JdbcTemplate,
    ServletContext,
    DirContext,
    LdapTemplate,
    XPathFactory,
    XPath,
    List,
    Map,
    Enumeration,
    Reader,
    Runtime,
    ProcessBuilder,
    Connection,
    Statement,
    PreparedStatement,
    DataSource,
    Files,
    Path,
    Paths,
    File,
    FileReader,
    FileWriter,
    FileInputStream,
    FileOutputStream,
    RandomAccessFile,
    Integer,
    Long,
    String,
    StringBuilder,
    Arrays,
    UrlDecoder,
    Base64Codec,
    Base64,
    Base64Coder,
    Esapi,
    Encoder,
    HtmlEscaper,
    Writer,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Constant<'src> {
    #[default]
    Unknown,
    Text(&'src str),
    Bool(bool),
    Int(i64),
}

/// How far a value is under the requester's control: any request input, input that can still
/// carry HTML markup (cleared by HTML escaping, which leaves it unsafe for other sinks), and
/// input that can hold a `/` (by choice, not a Spring path variable, which is normally one
/// segment of the URL).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Taint(u8);

impl Taint {
    const INPUT: u8 = 1;
    const MARKUP: u8 = 2;
    const SLASH: u8 = 4;
    const SOURCE: Self = Self(Self::INPUT | Self::MARKUP | Self::SLASH);
    const SEGMENT: Self = Self(Self::INPUT | Self::MARKUP);

    fn any(self) -> bool {
        self.0 != 0
    }

    fn markup(self) -> bool {
        self.0 & Self::MARKUP != 0
    }

    fn slash(self) -> bool {
        self.0 & Self::SLASH != 0
    }

    fn escaped(self) -> Self {
        Self(self.0 & !Self::MARKUP)
    }
}

impl BitOr for Taint {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOrAssign for Taint {
    fn bitor_assign(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// Which object made with `new X(...)` a value is. All of these compare equal, so what one file
/// reports on its own cannot depend on them.
#[derive(Clone, Copy, Debug, Default)]
struct Made(Option<usize>);

impl PartialEq for Made {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Made {}

impl std::hash::Hash for Made {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Value<'src> {
    kind: Kind,
    constant: Constant<'src>,
    taint: Taint,
    object: Option<usize>,
    predictable: bool,
    command: Option<bool>,
    static_type: bool,
    /// The class declared in this file that the value is an instance of.
    class: Option<&'src str>,
    /// For a list or array written out element by element (at most 64): which positions hold
    /// request input.
    elements: Option<u64>,
    /// The object made with `new X(...)` that a local holds, for a class of another file.
    exact: Made,
    /// An object whose class is declared in the project but out of sight here, so a declared type
    /// such as a request does not say what its methods do. Only set while calls into other files
    /// are followed.
    foreign: bool,
    /// A path without `..` segments. Only set while calls into other files are followed, so
    /// what one file reports on its own does not depend on it.
    normalized: bool,
}

impl Value<'_> {
    fn typed(kind: Kind) -> Self {
        Self {
            kind,
            ..Self::default()
        }
    }

    fn merge(self, other: Self) -> Self {
        Self {
            kind: if self.kind == other.kind {
                self.kind
            } else {
                Kind::Unknown
            },
            constant: if self.constant == other.constant {
                self.constant
            } else {
                Constant::Unknown
            },
            taint: self.taint | other.taint,
            object: self.object.filter(|id| Some(*id) == other.object),
            predictable: self.predictable || other.predictable,
            command: match (self.command, other.command) {
                (Some(left), Some(right)) => Some(left || right),
                _ => None,
            },
            static_type: self.static_type && other.static_type,
            class: self.class.filter(|class| Some(*class) == other.class),
            elements: match (self.elements, other.elements) {
                (Some(left), Some(right)) => Some(left | right),
                _ => None,
            },
            exact: Made(self.exact.0.filter(|id| Some(*id) == other.exact.0)),
            foreign: self.foreign || other.foreign,
            normalized: self.normalized && other.normalized,
        }
    }

    /// Whether the element at `index` of this list or array may hold request input: the
    /// element itself for a constant index into a written-out sequence, otherwise any element.
    /// Only an integer literal picks a position: a local's constant can be stale inside a loop,
    /// whose body is analysed once with locals at their entry values, so any other index reads
    /// every element.
    fn element_tainted(self, index: Option<Node<'_>>, value: Constant<'_>) -> Taint {
        let literal = index.is_some_and(|index| index.kind() == "decimal_integer_literal");
        match (self.elements, value) {
            _ if !literal => self.taint,
            (Some(mask), Constant::Int(at)) if (0..64).contains(&at) => {
                if mask >> at & 1 == 1 {
                    self.taint
                } else {
                    Taint::default()
                }
            }
            _ => self.taint,
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct CookieState {
    secure: Option<bool>,
    predictable: bool,
    /// The value is a constant empty string or `null`.
    empty: bool,
    /// `setMaxAge` was last called with the literal 0.
    expired: bool,
    /// A lambda, method reference or anonymous class names the cookie, so code the analysis
    /// never reads may change its value or lifetime.
    escaped: bool,
}

impl CookieState {
    /// A cookie that only tells the browser to delete it: it carries nothing and is never sent
    /// back, so the Secure flag protects nothing.
    fn deletes_itself(self) -> bool {
        !self.escaped && (self.empty || self.expired)
    }
}

/// The contents of a local list or map, element by element while every write is understood.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Collection<'src> {
    /// Each alternative the list may hold after branches (at most `LIST_VARIANTS`).
    List(Vec<Vec<Value<'src>>>),
    Map(Vec<(Constant<'src>, Value<'src>)>),
    /// Contents no longer tracked; the value merges everything that was put in.
    Mixed(Value<'src>),
}

impl<'src> Collection<'src> {
    fn values(&self) -> Vec<Value<'src>> {
        match self {
            Self::List(variants) => variants.iter().flatten().copied().collect(),
            Self::Map(entries) => entries.iter().map(|(_, value)| *value).collect(),
            Self::Mixed(value) => vec![*value],
        }
    }

    /// Everything the collection may hold, as one value.
    fn content(&self) -> Value<'src> {
        let mut content = Value::default();
        for value in self.values() {
            content.taint |= value.taint;
            content.predictable |= value.predictable;
        }
        content
    }

    fn mixed(&self, added: Value<'src>) -> Self {
        let mut content = self.content();
        content.taint |= added.taint;
        content.predictable |= added.predictable;
        Self::Mixed(content)
    }
}

#[derive(Clone, Default)]
struct State<'src> {
    scopes: Vec<HashMap<&'src str, Value<'src>>>,
    cookies: HashMap<usize, CookieState>,
    builders: HashMap<usize, Value<'src>>,
    collections: HashMap<usize, Collection<'src>>,
}

impl<'src> State<'src> {
    /// How much there is to copy and join: the locals in all scopes, the cookies and builders,
    /// and the tracked lists and maps, including empty ones, plus their elements.
    fn size(&self) -> usize {
        let locals: usize = self.scopes.iter().map(HashMap::len).sum();
        let elements: usize = self
            .collections
            .values()
            .map(|collection| match collection {
                Collection::List(variants) => variants.iter().map(Vec::len).sum(),
                Collection::Map(entries) => entries.len(),
                Collection::Mixed(_) => 1,
            })
            .sum();
        locals + self.cookies.len() + self.builders.len() + self.collections.len() + elements
    }

    fn lookup(&self, name: &str) -> Option<Value<'src>> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(name).copied())
    }

    fn declare(&mut self, name: &'src str, value: Value<'src>) {
        self.scopes
            .last_mut()
            .expect("local scope")
            .insert(name, value);
    }

    fn assign(&mut self, name: &str, mut value: Value<'src>) {
        value.exact = Made(None);
        for scope in self.scopes.iter_mut().rev() {
            if let Some(old) = scope.get_mut(name) {
                if value.kind == Kind::Unknown && old.kind != Kind::WeakRandom {
                    value.kind = old.kind;
                }
                *old = value;
                return;
            }
        }
    }

    fn forget(&mut self, value: Value<'_>) {
        if let Some(id) = value.object {
            self.cookies.remove(&id);
            self.builders.remove(&id);
            if let Some(collection) = self.collections.get_mut(&id) {
                *collection = collection.mixed(Value::default());
            }
        }
    }

    /// The value with the contents of the local builder or collection it names folded in, for
    /// passing it where that object is not tracked.
    fn content(&self, mut value: Value<'src>) -> Value<'src> {
        if let Some(id) = value.object {
            let inner = self
                .builders
                .get(&id)
                .copied()
                .or_else(|| self.collections.get(&id).map(Collection::content))
                .unwrap_or_default();
            value.taint |= inner.taint;
            value.predictable |= inner.predictable;
        }
        value
    }

    fn join(&mut self, other: &Self) {
        for (left, right) in self.scopes.iter_mut().zip(&other.scopes) {
            for (name, value) in left {
                if let Some(other) = right.get(name) {
                    *value = value.merge(*other);
                }
            }
        }
        self.builders.retain(|id, value| {
            if let Some(other) = other.builders.get(id) {
                *value = value.merge(*other);
                true
            } else {
                false
            }
        });
        self.collections.retain(|id, collection| {
            if let Some(other) = other.collections.get(id) {
                if collection != other {
                    let merged = match (&*collection, other) {
                        (Collection::List(variants), Collection::List(more)) => {
                            let mut variants = variants.clone();
                            for variant in more {
                                if !variants.contains(variant) {
                                    variants.push(variant.clone());
                                }
                            }
                            (variants.len() <= LIST_VARIANTS).then_some(Collection::List(variants))
                        }
                        _ => None,
                    };
                    *collection = merged.unwrap_or_else(|| collection.mixed(other.content()));
                }
                true
            } else {
                false
            }
        });
        self.cookies.retain(|id, cookie| {
            if let Some(other) = other.cookies.get(id) {
                if cookie.secure != other.secure {
                    cookie.secure = None;
                }
                cookie.predictable |= other.predictable;
                cookie.empty &= other.empty;
                cookie.expired &= other.expired;
                cookie.escaped |= other.escaped;
                true
            } else {
                false
            }
        });
    }
}

#[derive(Default)]
struct Imports {
    explicit: HashMap<String, Rc<str>>,
    packages: exact::Packages,
    local: HashSet<String>,
    fields: HashSet<String>,
    /// Every name the file gives a variable, parameter or field.
    variables: HashSet<String>,
    /// The last part of each static import, which may be a type.
    static_names: HashSet<String>,
    static_wildcard: bool,
}

impl Imports {
    fn kind(&self, name: &str) -> Kind {
        if name.contains('.') {
            return api::qualified_kind(name);
        }
        if self.local.contains(name) {
            return Kind::Unknown;
        }
        if let Some(full) = self.explicit.get(name) {
            return api::qualified_kind(full);
        }
        api::TYPES
            .iter()
            .find_map(|&(full, kind)| {
                let (package, simple) = full.rsplit_once('.')?;
                (simple == name
                    && (package == "java.lang" || self.packages.wildcards.contains(package)))
                .then_some(kind)
            })
            .unwrap_or_default()
    }

    /// Whether an annotation or type name, as written, means `package.simple`.
    fn names(&self, name: &str, package: &str, simple: &str) -> bool {
        match name.rsplit_once('.') {
            Some(full) => full == (package, simple),
            None if name != simple || self.local.contains(name) => false,
            None => match self.explicit.get(name) {
                Some(full) => full.rsplit_once('.') == Some((package, simple)),
                None => self.packages.wildcards.contains(package),
            },
        }
    }
}

pub(super) struct Hit {
    /// The file the hit is in: 0 is the file being checked.
    pub unit: usize,
    pub rule: Rule,
    pub line: usize,
    pub start: usize,
    pub end: usize,
}

/// A local list keeps at most this many alternative contents from different branches.
const LIST_VARIANTS: usize = 4;
/// Calls into a method of this file are followed this many levels deep.
const INLINE_DEPTH: usize = 3;
/// At most this many calls are followed while analyzing one member (a call already followed
/// with the same values is not counted again); further calls are not followed and the member is
/// reported as not fully checked.
const INLINE_BUDGET: usize = 64;
/// At most this many loop-body passes are analyzed for one member, including the methods it
/// follows; nested loops otherwise cost two passes per level.
const LOOP_BUDGET: usize = 4096;
/// At most this much work is done for a whole file: a floor plus an allowance per syntax tree
/// node. Statements, expressions and declarators each cost one unit. Copying, joining or
/// invalidating state also costs work proportional to its size.
/// Once spent, every member reached afterwards is reported as not
/// fully checked, so the time a file takes grows with its size, not with how often its methods
/// call each other.
const FILE_WORK_FLOOR: usize = 1 << 18;
const FILE_WORK_PER_NODE: usize = 8;

/// Why a member was only partly checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Partial {
    Loops,
    Calls,
    File,
}

impl Partial {
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::Loops => {
                "has too many nested loops (including in the methods it calls) to check fully"
            }
            Self::Calls => "calls too many methods of this file to follow them all",
            Self::File => "was reached after this file used up its analysis budget",
        }
    }
}

/// A followed call: the method's class, name and arity, the values passed, and the calls and
/// classes it is followed from. The same key gives the same result while no budget cuts it short.
type FollowKey<'src> = (
    &'src str,
    &'src str,
    Vec<Value<'src>>,
    Vec<usize>,
    Vec<&'src str>,
);

/// A jump leaves the inner scopes behind. Discard them on the first jump so each
/// later sibling doesn't walk the first branch's dead locals again.
struct Exit<'src> {
    is_loop: bool,
    depth: usize,
    joined: Option<State<'src>>,
}

impl<'src> Exit<'src> {
    fn new(is_loop: bool, state: &State<'src>) -> Self {
        Self {
            is_loop,
            depth: state.scopes.len(),
            joined: None,
        }
    }

    fn record(&mut self, state: &State<'src>) {
        if let Some(joined) = &mut self.joined {
            joined.join(state);
        } else {
            let mut exit = state.clone();
            exit.scopes.truncate(self.depth);
            self.joined = Some(exit);
        }
    }
}

struct Analyzer<'src, 'tree> {
    source: &'src str,
    imports: Rc<Imports>,
    hits: Vec<Hit>,
    /// Methods and constructors of this file by class, name and parameter count.
    methods: HashMap<(&'src str, &'src str, usize), Vec<Node<'tree>>>,
    /// The classes enclosing the member being analyzed, innermost last.
    classes: Vec<&'src str>,
    /// For each followed call, innermost last: the method and the merged value it returns.
    calls: Vec<(usize, Option<Value<'src>>)>,
    budget: usize,
    /// Loop-body passes left for the member being analyzed.
    work: usize,
    /// Work left for this file, shared by all members.
    steps: usize,
    /// Why the member being analyzed is only partly checked, if it is.
    exhausted: Option<Partial>,
    /// Lines of members that are reported as not fully checked, and why.
    unchecked: Vec<(usize, Partial)>,
    /// Results of followed calls, whether a budget ran out while following them, and the loop
    /// passes and calls that were left when they were computed.
    followed: HashMap<FollowKey<'src>, (Option<Value<'src>>, Option<Partial>, usize, usize)>,
    /// Enclosing loop and switch jump targets, innermost last.
    exits: Vec<Exit<'src>>,
    /// Locals assigned inside each loop node, cached so nested loops walk each syntax node once.
    loop_assigned: HashMap<usize, Vec<&'src str>>,
    /// Calls into other files.
    exact: exact::Exact<'src, 'tree>,
}

pub(super) struct Report {
    pub hits: Vec<Hit>,
    /// Lines of members too complex to check fully, with the reason.
    pub unchecked: Vec<(usize, Partial)>,
    /// Classes of other files that request input is passed to and that were not loaded.
    pub wanted: HashSet<exact::Name>,
    /// About how many bytes `wanted` takes.
    pub wanted_size: usize,
    /// The package of the file and those it imports with a wildcard.
    pub packages: exact::Packages,
    /// Names of the top-level types the file declares, without the package.
    pub types: Vec<String>,
    /// A limit kept request input from being followed into another file.
    pub limited: bool,
    /// Work done, in the units of `file_work`.
    pub work: usize,
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |index| node.named_child(index))
        .filter(|child| !child.is_extra())
}

fn carries_no_text(ty: &str) -> bool {
    matches!(
        ty.rsplit('.').next().unwrap_or_default(),
        "int"
            | "long"
            | "short"
            | "byte"
            | "float"
            | "double"
            | "boolean"
            | "Integer"
            | "Long"
            | "Short"
            | "Byte"
            | "Float"
            | "Double"
            | "Boolean"
    )
}

fn field<'tree>(node: Node<'tree>, name: &str) -> Option<Node<'tree>> {
    node.child_by_field_name(name)
}

/// Checks one file on its own.
pub(super) fn analyze(source: &str, root: Node<'_>) -> Report {
    analyze_with_budget(source, root, file_work(root.descendant_count()))
}

/// Checks the first file again with at most `work`, following calls into the others where the
/// target is certain.
pub(super) fn analyze_calls(
    project: &exact::Project,
    units: &[Rc<exact::Parsed>],
    work: usize,
) -> Report {
    let nodes = units.iter().map(|unit| unit.nodes).sum();
    run(
        &units[0].source,
        units[0].root(),
        file_work(nodes).min(work),
        exact::Exact::new(Some(project), units),
    )
}

fn file_work(nodes: usize) -> usize {
    FILE_WORK_FLOOR.saturating_add(nodes.saturating_mul(FILE_WORK_PER_NODE))
}

fn analyze_with_budget(source: &str, root: Node<'_>, steps: usize) -> Report {
    run(source, root, steps, exact::Exact::new(None, &[]))
}

fn run<'a>(source: &'a str, root: Node<'a>, steps: usize, exact: exact::Exact<'a, 'a>) -> Report {
    let mut analyzer = Analyzer::new(source, steps, exact);
    analyzer.read_names(root);
    analyzer.members(root, None);
    analyzer
        .hits
        .sort_by_key(|hit| (hit.unit, hit.start, hit.rule.cwe()));
    analyzer
        .hits
        .dedup_by_key(|hit| (hit.unit, hit.start, hit.rule.cwe()));
    Report {
        types: exact::top_level_types(source, root),
        packages: analyzer.imports.packages.clone(),
        hits: analyzer.hits,
        unchecked: analyzer.unchecked,
        wanted: analyzer.exact.wanted,
        wanted_size: analyzer.exact.wanted_size,
        limited: analyzer.exact.limited,
        work: steps - analyzer.steps,
    }
}

/// Adds a name that may already be there.
fn note(names: &mut HashSet<String>, name: &str) {
    if !names.contains(name) {
        names.insert(name.into());
    }
}

impl<'src, 'tree: 'src> Analyzer<'src, 'tree> {
    fn new(source: &'src str, steps: usize, exact: exact::Exact<'src, 'tree>) -> Self {
        Self {
            source,
            imports: Rc::default(),
            hits: Vec::new(),
            methods: HashMap::new(),
            classes: Vec::new(),
            calls: Vec::new(),
            budget: 0,
            work: 0,
            steps,
            exhausted: None,
            unchecked: Vec::new(),
            followed: HashMap::new(),
            exits: Vec::new(),
            loop_assigned: HashMap::new(),
            exact,
        }
    }

    fn text(&self, node: Node<'_>) -> &'src str {
        &self.source[node.byte_range()]
    }

    /// The type's name without type arguments, as written.
    fn type_name(&self, type_node: Node<'_>) -> &'src str {
        let text = self.text(type_node);
        text.split_once('<').map_or(text, |(name, _)| name).trim()
    }

    /// The class of this file a declared type names, if any.
    fn local_class(&self, type_node: Node<'_>) -> Option<&'src str> {
        let name = self.type_name(type_node);
        self.imports.local.contains(name).then_some(name)
    }

    /// Takes one loop-body pass from the member's budget; `false` once it is spent, so the
    /// body is skipped and the member is reported as not fully checked.
    fn spend(&mut self) -> bool {
        match self.work.checked_sub(1) {
            Some(left) => {
                self.work = left;
                true
            }
            None => {
                self.give_up(Partial::Loops);
                false
            }
        }
    }

    /// Records that the member being analyzed is only partly checked; the first reason is kept.
    fn give_up(&mut self, why: Partial) {
        self.exhausted.get_or_insert(why);
    }

    fn charge(&mut self, cost: usize) -> bool {
        if self.steps == 0 || cost > self.steps {
            self.steps = 0;
            self.give_up(Partial::File);
            return false;
        }
        self.steps -= cost;
        true
    }

    fn charge_copy(&mut self, state: &State<'src>) -> bool {
        self.charge(state.size() / 16)
    }

    fn check_work(&mut self, member: Node<'_>) {
        if let Some(why) = self.exhausted.take() {
            self.unchecked.push((member.start_position().row + 1, why));
        }
    }

    fn declared_kind(&self, type_node: Node<'_>) -> Kind {
        match self.imports.kind(self.type_name(type_node)) {
            Kind::WeakRandom => Kind::Unknown,
            kind => kind,
        }
    }

    /// Collects the methods of the file and what its names can mean.
    fn read_names(&mut self, root: Node<'tree>) {
        let mut names = Imports::default();
        self.collect_types(root, &mut names);
        let packages = &mut names.packages;
        let wildcards = packages.wildcards.iter();
        packages.length = wildcards.chain([&packages.own]).map(|p| p.len() + 1).sum();
        self.imports = Rc::new(names);
    }

    fn collect_types(&mut self, node: Node<'tree>, names: &mut Imports) {
        self.collect_variables(node, names);
        match node.kind() {
            "package_declaration" => {
                names.packages.own = children(node)
                    .find(|child| matches!(child.kind(), "scoped_identifier" | "identifier"))
                    .map_or("", |name| self.text(name))
                    .into();
            }
            "import_declaration" => {
                if self.text(node).split_whitespace().nth(1) == Some("static") {
                    names.static_wildcard |= children(node).any(|child| child.kind() == "asterisk");
                    if let Some(path) = children(node).next() {
                        let name = self.text(path).rsplit('.').next().unwrap_or_default();
                        names.static_names.insert(name.trim().into());
                    }
                    return;
                }
                if children(node).any(|child| child.kind() == "asterisk") {
                    if let Some(package) = children(node)
                        .find(|child| matches!(child.kind(), "scoped_identifier" | "identifier"))
                    {
                        names.packages.wildcards.insert(self.text(package).into());
                    }
                } else if let Some(path) =
                    children(node).find(|child| child.kind() == "scoped_identifier")
                {
                    let path = self.text(path);
                    if let Some((_, name)) = path.rsplit_once('.') {
                        names.explicit.insert(name.into(), path.into());
                    }
                }
            }
            "field_declaration" => {
                for child in children(node).filter(|child| child.kind() == "variable_declarator") {
                    if let Some(name) = field(child, "name") {
                        note(&mut names.fields, self.text(name));
                    }
                }
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => {
                if let Some(name) = field(node, "name") {
                    let name = self.text(name);
                    note(&mut names.local, name);
                    self.classes.push(name);
                    for child in children(node) {
                        self.collect_types(child, names);
                    }
                    self.classes.pop();
                    return;
                }
            }
            "method_declaration" | "constructor_declaration" => {
                if let (Some(&class), Some(name), Some(params)) = (
                    self.classes.last(),
                    field(node, "name"),
                    field(node, "parameters"),
                ) {
                    let arity = children(params).count();
                    self.methods
                        .entry((class, self.text(name), arity))
                        .or_default()
                        .push(node);
                }
            }
            _ => {}
        }
        for child in children(node) {
            self.collect_types(child, names);
        }
    }

    /// The names a node gives to variables of any sort.
    fn collect_variables(&self, node: Node<'_>, names: &mut Imports) {
        match node.kind() {
            "variable_declarator"
            | "formal_parameter"
            | "catch_formal_parameter"
            | "resource"
            | "enhanced_for_statement"
            | "instanceof_expression"
            | "enum_constant" => {
                if let Some(name) = field(node, "name") {
                    note(&mut names.variables, self.text(name));
                }
            }
            "lambda_expression" => {
                if let Some(name) = field(node, "parameters") {
                    note(&mut names.variables, self.text(name));
                }
            }
            "inferred_parameters" | "type_pattern" | "record_pattern_component" => {
                for name in children(node).filter(|child| child.kind() == "identifier") {
                    note(&mut names.variables, self.text(name));
                }
            }
            _ => {}
        }
    }

    /// Checks every method and field below `node`; `class` is the innermost class around it.
    fn members(&mut self, node: Node<'tree>, class: Option<Node<'tree>>) {
        match node.kind() {
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration" => {
                let name = field(node, "name").map_or("", |name| self.text(name));
                self.classes.push(name);
                for child in children(node) {
                    self.members(child, Some(node));
                }
                self.classes.pop();
            }
            "method_declaration" | "constructor_declaration" => {
                let outer = self.exact.enter(node);
                self.budget = INLINE_BUDGET;
                self.work = LOOP_BUDGET;
                let mut state = State {
                    scopes: vec![HashMap::new()],
                    ..State::default()
                };
                if let Some(params) = field(node, "parameters") {
                    for param in children(params) {
                        if let (Some(ty), Some(name)) = (field(param, "type"), field(param, "name"))
                        {
                            let kind = self.element_kind(ty, param);
                            let value = Value {
                                class: if field(param, "dimensions").is_some() {
                                    None
                                } else {
                                    self.local_class(ty)
                                },
                                taint: self.spring_input(kind, param, node, class),
                                ..Value::typed(kind)
                            };
                            state.declare(self.text(name), value);
                        }
                    }
                }
                if let Some(body) = field(node, "body") {
                    self.statement(body, &mut state);
                }
                self.check_work(node);
                self.exact.leave(outer);
            }
            "field_declaration" | "static_initializer" => {
                let outer = self.exact.enter(node);
                self.budget = INLINE_BUDGET;
                self.work = LOOP_BUDGET;
                let mut state = State {
                    scopes: vec![HashMap::new()],
                    ..State::default()
                };
                self.statement(node, &mut state);
                self.check_work(node);
                self.exact.leave(outer);
            }
            _ => {
                for child in children(node) {
                    self.members(child, class);
                }
            }
        }
    }

    fn hit(&mut self, rule: Rule, node: Node<'_>) {
        // A followed file gets its own check, so only what the caller's input adds counts there.
        if self.exact.unit != 0
            && matches!(
                rule,
                Rule::WeakCipher | Rule::WeakHash | Rule::WeakRandom | Rule::CookieSecure
            )
        {
            return;
        }
        self.hits.push(Hit {
            unit: self.exact.unit,
            rule,
            line: node.start_position().row + 1,
            start: node.start_byte(),
            end: node.end_byte(),
        });
    }

    // The return value says whether execution can reach the following statement.
    fn statement(&mut self, node: Node<'_>, state: &mut State<'src>) -> bool {
        if !self.charge(1) {
            return true;
        }
        // Resetting every visible local also walks the whole state.
        if matches!(
            node.kind(),
            "if_statement"
                | "try_statement"
                | "try_with_resources_statement"
                | "while_statement"
                | "for_statement"
                | "enhanced_for_statement"
                | "do_statement"
                | "switch_expression"
                | "switch_statement"
                | "break_statement"
                | "continue_statement"
                | "labeled_statement"
                | "synchronized_statement"
        ) && !self.charge_copy(state)
        {
            return true;
        }
        match node.kind() {
            "block" | "constructor_body" | "static_initializer" => {
                state.scopes.push(HashMap::new());
                let reaches_next = children(node).all(|child| self.statement(child, state));
                state.scopes.pop();
                reaches_next
            }
            "local_variable_declaration" | "field_declaration" | "resource" => {
                let ty = field(node, "type")
                    .map(|ty| self.declared_kind(ty))
                    .unwrap_or_default();
                let written = field(node, "type").map(|ty| self.type_name(ty));
                if node.kind() == "resource" {
                    self.declare(node, ty, written, state);
                } else {
                    for child in
                        children(node).filter(|child| child.kind() == "variable_declarator")
                    {
                        if !self.declare(child, ty, written, state) {
                            break;
                        }
                    }
                }
                true
            }
            "if_statement" => {
                let condition = self.value(field(node, "condition"), state).constant;
                let yes = field(node, "consequence");
                let no = field(node, "alternative");
                if let Constant::Bool(taken) = condition {
                    return self.branch(if taken { yes } else { no }, state);
                }
                let mut alternate = state.clone();
                if let Some((name, holds)) =
                    field(node, "condition").and_then(|c| self.path_guard(c, state))
                {
                    let checked = if holds { &mut *state } else { &mut alternate };
                    if let Some(mut value) = checked.lookup(name) {
                        value.taint = Taint::default();
                        checked.assign(name, value);
                    }
                }
                let reaches_yes = self.branch(yes, state);
                let reaches_no = self.branch(no, &mut alternate);
                match (reaches_yes, reaches_no) {
                    (true, true) => state.join(&alternate),
                    (false, true) => *state = alternate,
                    _ => {}
                }
                reaches_yes || reaches_no
            }
            "try_statement" | "try_with_resources_statement" => {
                let mut normal = state.clone();
                normal.scopes.push(HashMap::new());
                if let Some(resources) = field(node, "resources") {
                    for resource in children(resources) {
                        self.statement(resource, &mut normal);
                    }
                }
                let mut reaches_next = self.branch(field(node, "body"), &mut normal);
                normal.scopes.pop();
                for handler in children(node).filter(|child| child.kind() == "catch_clause") {
                    if !self.charge_copy(state) {
                        break;
                    }
                    let mut exceptional = state.clone();
                    // The throw can occur anywhere in the try body. Do not trust values changed there.
                    exceptional.join(&normal);
                    for scope in &mut exceptional.scopes {
                        for value in scope.values_mut() {
                            *value = Value::typed(value.kind);
                        }
                    }
                    exceptional.cookies.clear();
                    exceptional.builders.clear();
                    exceptional.collections.clear();
                    if self.branch(field(handler, "body"), &mut exceptional) {
                        if reaches_next {
                            normal.join(&exceptional);
                        } else {
                            normal = exceptional;
                            reaches_next = true;
                        }
                    }
                }
                *state = normal;
                let finally = children(node)
                    .find(|child| child.kind() == "finally_clause")
                    .and_then(|clause| children(clause).next());
                self.branch(finally, state) && reaches_next
            }
            "while_statement" | "for_statement" | "enhanced_for_statement" | "do_statement" => {
                // Loops can skip or repeat writes. Analyze one entry and forget changed facts at the exit.
                let mut iteration = state.clone();
                iteration.scopes.push(HashMap::new());
                if let Some(init) = field(node, "init") {
                    self.statement(init, &mut iteration);
                }
                if node.kind() == "enhanced_for_statement" {
                    let item = self.value(field(node, "value"), &mut iteration);
                    let item = iteration.content(item);
                    if let Some(name) = field(node, "name") {
                        let kind = field(node, "type")
                            .map(|ty| self.element_kind(ty, node))
                            .unwrap_or_default();
                        iteration.declare(
                            self.text(name),
                            Value {
                                taint: item.taint,
                                ..Value::typed(kind)
                            },
                        );
                    }
                }
                // The body runs again with whatever it wrote last time: forget the constants
                // of locals the loop assigns, and the facts that make a cookie quiet.
                let assigned = self.assigned(node);
                if !self.charge(assigned.len() / 16) {
                    return true;
                }
                for name in assigned {
                    if let Some(mut value) = iteration.lookup(name) {
                        value.constant = Constant::Unknown;
                        iteration.assign(name, value);
                    }
                }
                for cookie in iteration.cookies.values_mut() {
                    cookie.empty = false;
                    cookie.expired = false;
                }
                let condition = self
                    .value(field(node, "condition"), &mut iteration)
                    .constant;
                if condition != Constant::Bool(false) || node.kind() == "do_statement" {
                    // A second pass carries values written late in the body into reads before them.
                    let entry = iteration.clone();
                    self.exits.push(Exit::new(true, &iteration));
                    if self.spend() {
                        self.branch(field(node, "body"), &mut iteration);
                        self.value(field(node, "update"), &mut iteration);
                    }
                    let mut again = entry;
                    again.join(&iteration);
                    if self.spend() {
                        self.branch(field(node, "body"), &mut again);
                        self.value(field(node, "update"), &mut again);
                    }
                    iteration.join(&again);
                    if let Some(exit) = self.exits.pop().and_then(|target| target.joined) {
                        iteration.join(&exit);
                    }
                    iteration.scopes.pop();
                    // Changed values lose their constant but keep any input they may now carry.
                    for (before, after) in state.scopes.iter_mut().zip(&iteration.scopes) {
                        for (name, value) in before {
                            if let Some(after) = after.get(name).filter(|after| *after != value) {
                                *value = Value {
                                    taint: value.taint | after.taint,
                                    class: value.class.filter(|class| Some(*class) == after.class),
                                    foreign: value.foreign || after.foreign,
                                    ..Value::typed(value.kind)
                                };
                            }
                        }
                    }
                    // The loop may run zero times or many: keep a quiet fact only if it holds both
                    // before the loop and after the body.
                    state
                        .cookies
                        .retain(|id, before| match iteration.cookies.get(id) {
                            Some(after)
                                if after.secure == before.secure
                                    && after.predictable == before.predictable =>
                            {
                                before.empty &= after.empty;
                                before.expired &= after.expired;
                                before.escaped |= after.escaped;
                                true
                            }
                            _ => false,
                        });
                    state.builders.retain(|id, value| {
                        let Some(after) = iteration.builders.get(id) else {
                            return false;
                        };
                        value.taint |= after.taint;
                        value.predictable |= after.predictable;
                        true
                    });
                    state.collections.retain(|id, value| {
                        let Some(after) = iteration.collections.get(id) else {
                            return false;
                        };
                        if after != value {
                            *value = value.mixed(after.content());
                        }
                        true
                    });
                }
                true
            }
            "return_statement" => {
                let value = self.value(children(node).next(), state);
                let value = state.content(value);
                if let Some((_, returned)) = self.calls.last_mut() {
                    *returned = Some(returned.map_or(value, |old| old.merge(value)));
                }
                false
            }
            "break_statement" | "continue_statement" => {
                // Labeled jumps are not followed; their path is dropped.
                let target = if children(node).next().is_some() {
                    None
                } else if node.kind() == "break_statement" {
                    self.exits.last_mut()
                } else {
                    self.exits.iter_mut().rev().find(|target| target.is_loop)
                };
                if let Some(target) = target {
                    target.record(state);
                }
                false
            }
            "throw_statement" => {
                for child in children(node) {
                    self.expr(child, state);
                }
                false
            }
            "switch_expression" => {
                self.switch(node, state);
                true
            }
            "labeled_statement" | "synchronized_statement" => {
                // Unsupported control flow may overwrite any local visible inside it.
                for scope in &mut state.scopes {
                    for value in scope.values_mut() {
                        *value = Value::typed(value.kind);
                    }
                }
                state.cookies.clear();
                state.builders.clear();
                state.collections.clear();
                true
            }
            "expression_statement" => {
                for child in children(node) {
                    self.expr(child, state);
                }
                true
            }
            _ => {
                self.expr(node, state);
                true
            }
        }
    }

    /// A switch statement: only the matching case runs when the selector and every label are
    /// constants; otherwise each case's path (with fall-through) is joined, plus the path that
    /// matches no case when there is no default. Paths leave through `break` or the end of the
    /// last case; paths that return or throw are dropped.
    fn switch(&mut self, node: Node<'_>, state: &mut State<'src>) {
        let selector = self.value(field(node, "condition"), state).constant;
        let Some(body) = field(node, "body") else {
            return;
        };
        let groups: Vec<_> = children(body).collect();
        let mut labels = Vec::new();
        let mut known = selector != Constant::Unknown;
        let mut default = None;
        for (index, group) in groups.iter().enumerate() {
            for label in children(*group).filter(|child| child.kind() == "switch_label") {
                let mut values = children(label).peekable();
                if values.peek().is_none() {
                    default = Some(index);
                }
                for value in values {
                    let constant = self.expr(value, state).constant;
                    known &= constant != Constant::Unknown;
                    labels.push((index, constant));
                }
            }
        }
        let starts: Vec<usize> = if known {
            labels
                .iter()
                .find(|(_, constant)| *constant == selector)
                .map(|(index, _)| *index)
                .or(default)
                .into_iter()
                .collect()
        } else {
            (0..groups.len()).collect()
        };
        let mut joined: Option<State<'src>> = None;
        let add = |path: &State<'src>, joined: &mut Option<State<'src>>| match joined {
            Some(state) => state.join(path),
            None => *joined = Some(path.clone()),
        };
        if starts.is_empty() || (!known && default.is_none()) {
            add(state, &mut joined);
        }
        self.exits.push(Exit::new(false, state));
        for start in starts {
            if !self.charge_copy(state) {
                break;
            }
            let mut path = state.clone();
            path.scopes.push(HashMap::new());
            let mut falls_out = true;
            'groups: for group in &groups[start..] {
                for statement in children(*group).filter(|child| child.kind() != "switch_label") {
                    if !self.statement(statement, &mut path) {
                        falls_out = false;
                        break 'groups;
                    }
                }
                if group.kind() == "switch_rule" {
                    break;
                }
            }
            path.scopes.pop();
            if falls_out {
                add(&path, &mut joined);
            }
        }
        if let Some(exit) = self.exits.pop().and_then(|target| target.joined) {
            add(&exit, &mut joined);
        }
        if let Some(joined) = joined {
            *state = joined;
        }
    }

    /// Follows a call into a method of this file with the caller's argument values. Returns
    /// `None` when the call cannot be followed (depth, budget, recursion or varargs). A call
    /// already followed with the same values from the same place gives the remembered result.
    pub(super) fn follow(
        &mut self,
        class: &'src str,
        name: &'src str,
        arguments: &[Value<'src>],
        state: &State<'src>,
    ) -> Option<Value<'src>> {
        if self.calls.len() >= INLINE_DEPTH {
            return None;
        }
        let arguments: Vec<_> = arguments
            .iter()
            .map(|argument| Value {
                object: None,
                exact: Made(None),
                ..state.content(*argument)
            })
            .collect();
        let key = (
            class,
            name,
            arguments.clone(),
            self.calls.iter().map(|(id, _)| *id).collect(),
            self.classes.clone(),
        );
        // A result cut short by a spent budget is reused only by a member with no more of that
        // budget left; one with more analyses the call again and may get further.
        if let Some(&(result, why, _, _)) = self
            .followed
            .get(&key)
            .filter(|entry| entry.1.is_none() || (self.work <= entry.2 && self.budget <= entry.3))
        {
            if let Some(why) = why {
                self.give_up(why);
            }
            return result;
        }
        if self.budget == 0 {
            self.give_up(Partial::Calls);
            return None;
        }
        // Even a rejected call may inspect every candidate and its parameters.
        // Pay before cloning or walking the set, and only on a cache miss.
        let signature = (class, name, arguments.len());
        let candidates = self.methods.get(&signature)?.len();
        if !self.charge(candidates.saturating_mul(1 + arguments.len())) {
            return None;
        }
        let methods = self.methods[&signature].clone();
        for method in &methods {
            if self.calls.iter().any(|(id, _)| *id == method.id())
                || field(*method, "parameters")
                    .into_iter()
                    .flat_map(children)
                    .any(|param| param.kind() != "formal_parameter")
            {
                return None;
            }
        }
        let (work_at, budget_at) = (self.work, self.budget);
        let outer = self.exhausted.take();
        let mut result: Option<Value<'src>> = None;
        for method in methods {
            // One call can have several candidate bodies. Count each body we enter.
            if self.budget == 0 {
                self.give_up(Partial::Calls);
                break;
            }
            self.budget -= 1;
            let mut inner = State {
                scopes: vec![HashMap::new()],
                ..State::default()
            };
            self.bind(method, &arguments, &mut inner);
            let outer = self.exact.enter(method);
            self.calls.push((method.id(), None));
            self.classes.push(class);
            if let Some(body) = field(method, "body") {
                self.statement(body, &mut inner);
            }
            self.classes.pop();
            self.exact.leave(outer);
            let returned = self
                .calls
                .pop()
                .and_then(|(_, value)| value)
                .unwrap_or_default();
            result = Some(result.map_or(returned, |old| old.merge(returned)));
        }
        let why = self.exhausted;
        self.exhausted = outer.or(why);
        self.followed.insert(key, (result, why, work_at, budget_at));
        result
    }

    /// Declares a followed method's parameters with the caller's argument values.
    fn bind(&mut self, method: Node<'_>, arguments: &[Value<'src>], inner: &mut State<'src>) {
        let params = field(method, "parameters").into_iter().flat_map(children);
        for (param, argument) in params.zip(arguments) {
            let (Some(ty), Some(param_name)) = (field(param, "type"), field(param, "name")) else {
                continue;
            };
            // A number or boolean parameter cannot carry text, whatever overload Java picks;
            // it keeps a number or boolean constant, so a flag still picks a branch.
            let argument = if carries_no_text(self.text(ty)) {
                Value {
                    constant: match argument.constant {
                        constant @ (Constant::Bool(_) | Constant::Int(_)) => constant,
                        _ => Constant::Unknown,
                    },
                    ..Value::default()
                }
            } else {
                *argument
            };
            let declared = self.element_kind(ty, param);
            let kind = match declared {
                Kind::Unknown => argument.kind,
                kind => kind,
            };
            let value = Value {
                kind,
                class: if field(param, "dimensions").is_some() {
                    None
                } else {
                    self.local_class(ty)
                }
                .or(argument.class),
                static_type: false,
                foreign: argument.foreign
                    || (declared == Kind::Unknown
                        && self.exact.is_project_class(self.type_name(ty))),
                ..argument
            };
            inner.declare(self.text(param_name), value);
        }
    }

    /// A containment check such as `!path.normalize().startsWith(base)`: the local it checks and
    /// whether the check holds when the condition is true. Only normalized or canonical forms
    /// count, since `startsWith` on a raw path still lets `..` segments through.
    ///
    /// The base it is checked against must not hold request input and must not be derived from
    /// the checked path itself.
    fn path_guard(
        &mut self,
        condition: Node<'_>,
        state: &State<'src>,
    ) -> Option<(&'src str, bool)> {
        let mut node = condition;
        let mut holds = true;
        loop {
            match node.kind() {
                "parenthesized_expression" => node = children(node).next()?,
                "unary_expression"
                    if field(node, "operator").is_some_and(|op| self.text(op) == "!") =>
                {
                    holds = !holds;
                    node = field(node, "operand")?;
                }
                _ => break,
            }
        }
        if node.kind() != "method_invocation"
            || field(node, "name").map(|name| self.text(name)) != Some("startsWith")
        {
            return None;
        }
        let mut object = field(node, "object")?;
        let mut normalized = false;
        while object.kind() == "method_invocation" {
            let name = field(object, "name").map(|name| self.text(name))?;
            match name {
                "normalize" | "toRealPath" | "getCanonicalPath" | "getCanonicalFile" => {
                    normalized = true;
                }
                "toAbsolutePath" | "getAbsolutePath" | "getAbsoluteFile" | "toPath" | "toFile"
                | "toString" => {}
                _ => return None,
            }
            object = field(object, "object")?;
        }
        if object.kind() != "identifier" {
            return None;
        }
        let name = self.text(object);
        if !normalized && !state.lookup(name).is_some_and(|value| value.normalized) {
            return None;
        }
        let mut arguments = field(node, "arguments").into_iter().flat_map(children);
        let (Some(base), None) = (arguments.next(), arguments.next()) else {
            return None;
        };
        if self.root(base) == Some(name) {
            return None;
        }
        let mut probe = state.clone();
        if self.expr(base, &mut probe).taint.any() {
            return None;
        }
        Some((name, holds))
    }

    /// The local or field an expression such as `a.b().c` starts from.
    fn root(&self, mut node: Node<'_>) -> Option<&'src str> {
        loop {
            match node.kind() {
                "identifier" => return Some(self.text(node)),
                "parenthesized_expression" => node = children(node).next()?,
                "method_invocation" | "field_access" => node = field(node, "object")?,
                _ => return None,
            }
        }
    }

    fn branch(&mut self, node: Option<Node<'_>>, state: &mut State<'src>) -> bool {
        node.is_none_or(|node| self.statement(node, state))
    }

    /// The kind of a local declared with `ty`: none for a C-style array such as `String x[]`,
    /// whose brackets sit on the name.
    fn element_kind(&self, ty: Node<'_>, declarator: Node<'_>) -> Kind {
        if field(declarator, "dimensions").is_some() {
            Kind::Unknown
        } else {
            self.declared_kind(ty)
        }
    }

    /// Locals a loop assigns anywhere in it.
    fn assigned(&mut self, node: Node<'_>) -> Vec<&'src str> {
        if let Some(names) = self.loop_assigned.get(&node.id()) {
            return names.clone();
        }
        let mut names = Vec::new();
        self.collect_assigned(node, &mut names);
        names.sort_unstable();
        names.dedup();
        self.loop_assigned.insert(node.id(), names.clone());
        names
    }

    fn collect_assigned(&mut self, node: Node<'_>, names: &mut Vec<&'src str>) {
        let target = match node.kind() {
            "assignment_expression" => field(node, "left"),
            "update_expression" => children(node).next(),
            _ => None,
        };
        if let Some(target) = target.filter(|target| target.kind() == "identifier") {
            names.push(self.text(target));
        }
        for child in children(node) {
            if matches!(
                child.kind(),
                "while_statement" | "for_statement" | "enhanced_for_statement" | "do_statement"
            ) {
                names.extend(self.assigned(child));
            } else {
                self.collect_assigned(child, names);
            }
        }
    }

    /// Code the analysis does not read (a lambda, method reference or anonymous class body)
    /// may change any cookie it names.
    pub(super) fn escape(&mut self, node: Node<'_>, state: &mut State<'src>) {
        if state.cookies.is_empty() {
            return;
        }
        if !self.charge(1) {
            for cookie in state.cookies.values_mut() {
                cookie.escaped = true;
            }
            return;
        }
        if node.kind() == "identifier" {
            if let Some(cookie) = state
                .lookup(self.text(node))
                .and_then(|value| value.object)
                .and_then(|id| state.cookies.get_mut(&id))
            {
                cookie.escaped = true;
            }
        }
        for child in children(node) {
            self.escape(child, state);
        }
    }

    fn declare(
        &mut self,
        node: Node<'_>,
        ty: Kind,
        written: Option<&str>,
        state: &mut State<'src>,
    ) -> bool {
        // One declaration can introduce many names without any initializer expressions.
        if !self.charge(1) {
            return false;
        }
        if let Some(name) = field(node, "name") {
            let ty = if field(node, "dimensions").is_some() {
                Kind::Unknown
            } else {
                ty
            };
            let mut value = self.value(field(node, "value"), state);
            value.exact = self.made_as(node, written, value.exact);
            if value.kind == Kind::Unknown {
                value.kind = ty;
            }
            state.declare(self.text(name), value);
        }
        true
    }

    fn value(&mut self, node: Option<Node<'_>>, state: &mut State<'src>) -> Value<'src> {
        node.map(|node| self.expr(node, state)).unwrap_or_default()
    }

    fn static_type(&self, name: &str, state: &State<'src>) -> Value<'src> {
        let qualifier = name.split('.').next().unwrap_or("");
        if state.lookup(qualifier).is_some() || self.imports.fields.contains(qualifier) {
            return Value::default();
        }
        Value {
            static_type: true,
            ..Value::typed(self.imports.kind(name))
        }
    }

    fn expr(&mut self, node: Node<'_>, state: &mut State<'src>) -> Value<'src> {
        // One statement can hold any number of expressions, so each is charged to the file too.
        if !self.charge(1) {
            return Value::default();
        }
        let constant = match node.kind() {
            "string_literal" => {
                let text = self.text(node);
                if !text.contains('\\') && !text.starts_with("\"\"\"") {
                    Constant::Text(&text[1..text.len() - 1])
                } else {
                    Constant::Unknown
                }
            }
            "true" | "false" => Constant::Bool(node.kind() == "true"),
            "character_literal" => {
                let text = self.text(node);
                let mut chars = text.chars();
                match (chars.next(), chars.next(), chars.next(), chars.next()) {
                    (Some('\''), Some(c), Some('\''), None) if c != '\\' => {
                        Constant::Int(i64::from(u32::from(c)))
                    }
                    _ => Constant::Unknown,
                }
            }
            "this" => {
                return Value {
                    class: self.classes.last().copied(),
                    ..Value::default()
                };
            }
            "decimal_integer_literal" => self
                .text(node)
                .parse()
                .map_or(Constant::Unknown, Constant::Int),
            "identifier" => {
                let name = self.text(node);
                return state
                    .lookup(name)
                    .unwrap_or_else(|| self.static_type(name, state));
            }
            // Only a followed object has known fields, in its outermost scope.
            "field_access"
                if self.exact.unit != 0
                    && field(node, "object").is_some_and(|object| object.kind() == "this") =>
            {
                return field(node, "field")
                    .and_then(|name| state.scopes.first()?.get(self.text(name)).copied())
                    .unwrap_or_default();
            }
            "field_access" | "scoped_identifier" => {
                let value = self.static_type(self.text(node), state);
                if value.kind != Kind::Unknown {
                    return value;
                }
                self.value(field(node, "object"), state);
                return Value::default();
            }
            "parenthesized_expression" => return self.value(children(node).next(), state),
            "cast_expression" => {
                let mut value = self.value(field(node, "value"), state);
                let kind = field(node, "type")
                    .map(|ty| self.declared_kind(ty))
                    .unwrap_or_default();
                if kind != Kind::Unknown {
                    value.kind = kind;
                }
                return value;
            }
            "assignment_expression" => {
                let left = field(node, "left");
                let operator = field(node, "operator")
                    .map(|op| self.text(op))
                    .unwrap_or("");
                let mut value = self.value(field(node, "right"), state);
                if let Some(left) = left.filter(|left| left.kind() == "identifier") {
                    let name = self.text(left);
                    if operator == "+=" {
                        value = combine("+", state.lookup(name).unwrap_or_default(), value);
                    } else if operator != "=" {
                        value = Value::default();
                    }
                    state.assign(name, value);
                } else if let Some(left) = left.filter(|left| left.kind() == "array_access") {
                    if let Some(array) =
                        field(left, "array").filter(|array| array.kind() == "identifier")
                    {
                        // A write kills whole-array provenance until elements are tracked separately.
                        state.assign(self.text(array), Value::default());
                    }
                }
                return value;
            }
            "binary_expression" => {
                let left = self.value(field(node, "left"), state);
                let operator = field(node, "operator")
                    .map(|op| self.text(op))
                    .unwrap_or("");
                if matches!(
                    (operator, left.constant),
                    ("&&", Constant::Bool(false)) | ("||", Constant::Bool(true))
                ) {
                    return left;
                }
                if matches!(operator, "&&" | "||") && left.constant == Constant::Unknown {
                    if !self.charge_copy(state) {
                        return Value::default();
                    }
                    let mut evaluated = state.clone();
                    self.value(field(node, "right"), &mut evaluated);
                    state.join(&evaluated);
                    return Value::default();
                }
                let right = self.value(field(node, "right"), state);
                return combine(operator, left, right);
            }
            "unary_expression" => {
                let operand = self.value(field(node, "operand"), state);
                match (
                    field(node, "operator").map(|op| self.text(op)),
                    operand.constant,
                ) {
                    (Some("!"), Constant::Bool(value)) => Constant::Bool(!value),
                    (Some("-"), Constant::Int(value)) => {
                        value.checked_neg().map_or(Constant::Unknown, Constant::Int)
                    }
                    _ => Constant::Unknown,
                }
            }
            "update_expression" => {
                if let Some(name) = children(node)
                    .next()
                    .filter(|child| child.kind() == "identifier")
                {
                    state.assign(self.text(name), Value::default());
                }
                return Value::default();
            }
            "ternary_expression" => {
                let condition = self.value(field(node, "condition"), state).constant;
                let (yes, no) = (field(node, "consequence"), field(node, "alternative"));
                return match condition {
                    Constant::Bool(true) => self.value(yes, state),
                    Constant::Bool(false) => self.value(no, state),
                    _ => {
                        if !self.charge_copy(state) {
                            return Value::default();
                        }
                        let mut alternate = state.clone();
                        let left = self.value(yes, state);
                        let right = self.value(no, &mut alternate);
                        state.join(&alternate);
                        left.merge(right)
                    }
                };
            }
            "array_access" => {
                let value = self.value(field(node, "array"), state);
                let index = field(node, "index");
                let position = self.value(index, state);
                return Value {
                    taint: value.element_tainted(index, position.constant),
                    ..Value::default()
                };
            }
            "array_creation_expression" => {
                return self.value(field(node, "value"), state);
            }
            "array_initializer" => {
                let items: Vec<_> = children(node)
                    .filter(|child| !child.is_extra())
                    .map(|child| self.expr(child, state))
                    .collect();
                return api::sequence(&items);
            }
            "method_invocation" => return self.call(node, state),
            "object_creation_expression" => return self.construct(node, state),
            // Names inside a class declared in a method can mean something else there.
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration" => {
                self.exact.nested += 1;
                for child in children(node) {
                    self.expr(child, state);
                }
                self.exact.nested -= 1;
                return Value::default();
            }
            "lambda_expression" | "method_reference" | "class_body" => {
                self.escape(node, state);
                return Value::default();
            }
            _ => {
                for child in children(node) {
                    self.expr(child, state);
                }
                return Value::default();
            }
        };
        let kind = if matches!(constant, Constant::Text(_)) {
            Kind::String
        } else {
            Kind::Unknown
        };
        Value {
            kind,
            constant,
            ..Value::default()
        }
    }
}

/// The input and predictability any of the values carries.
fn fold<'src>(values: impl IntoIterator<Item = Value<'src>>) -> Value<'src> {
    values.into_iter().fold(Value::default(), |mut all, value| {
        all.taint |= value.taint;
        all.predictable |= value.predictable;
        all
    })
}

fn combine<'src>(operator: &str, left: Value<'src>, right: Value<'src>) -> Value<'src> {
    use Constant::{Bool, Int, Unknown};

    let constant = match (left.constant, right.constant, operator) {
        (Int(a), Int(b), "==") => Bool(a == b),
        (Int(a), Int(b), "!=") => Bool(a != b),
        (Int(a), Int(b), "<") => Bool(a < b),
        (Int(a), Int(b), "<=") => Bool(a <= b),
        (Int(a), Int(b), ">") => Bool(a > b),
        (Int(a), Int(b), ">=") => Bool(a >= b),
        (Int(a), Int(b), "+") => a
            .checked_add(b)
            .filter(|&i| i32::try_from(i).is_ok())
            .map_or(Unknown, Int),
        (Int(a), Int(b), "-") => a
            .checked_sub(b)
            .filter(|&i| i32::try_from(i).is_ok())
            .map_or(Unknown, Int),
        (Int(a), Int(b), "*") => a
            .checked_mul(b)
            .filter(|&i| i32::try_from(i).is_ok())
            .map_or(Unknown, Int),
        (Bool(a), Bool(b), "==") => Bool(a == b),
        (Bool(a), Bool(b), "!=") => Bool(a != b),
        (Bool(a), Bool(b), "&&") => Bool(a && b),
        (Bool(a), Bool(b), "||") => Bool(a || b),
        _ => Unknown,
    };
    Value {
        kind: if operator == "+" && (left.kind == Kind::String || right.kind == Kind::String) {
            Kind::String
        } else {
            Kind::Unknown
        },
        taint: if operator == "+" {
            left.taint | right.taint
        } else {
            Taint::default()
        },
        predictable: matches!(
            operator,
            "+" | "-" | "*" | "/" | "%" | "|" | "^" | "&" | "<<" | ">>" | ">>>"
        ) && (left.predictable || right.predictable),
        constant,
        ..Value::default()
    }
}
