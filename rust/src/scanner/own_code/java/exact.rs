//! Calls into another file of the project, followed only when the files alone prove which body
//! Java runs: a static method of a class the caller names exactly, or a method of an object the
//! caller itself made with `new X(...)`, where X declares the method and inherits nothing that
//! could compete with it. Anything else is left alone, exactly as if this module did not exist.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    rc::Rc,
};

use tree_sitter::{Node, Tree};

use super::{
    carries_no_text, children, field, Analyzer, Imports, Kind, Made, Partial, State, Taint, Value,
};

#[cfg(test)]
mod tests;

/// At most this many files are analysed together, the caller included.
pub(in crate::scanner::own_code) const MAX_UNITS: usize = 16;
/// Objects made with `new` and arguments of theirs that are remembered while one member is read.
const MAX_OBJECTS: usize = 1 << 14;
/// Names each member of a file writes to that are remembered while the file is read.
const MAX_WRITTEN: usize = 1 << 17;
/// A call is not followed when its names are longer than this together, with the packages they
/// have to be looked up in.
const MAX_NAME: usize = 1024;
/// About how many bytes of names one file may ask for.
const MAX_WANTED: usize = 1 << 20;
/// About how many bytes are kept of the types all files declare.
const MAX_TYPES: usize = 1 << 26;
/// About what an entry of a map or set takes besides its text.
const ENTRY: usize = 128;

/// Supertypes with no member types and no fields a subclass inherits, so nothing in them can
/// change what a name inside the subclass means.
const PLAIN_SUPERTYPES: &[&str] = &[
    "java.io.Serializable",
    "javax.servlet.http.HttpServlet",
    "jakarta.servlet.http.HttpServlet",
];

/// A parsed file, with what following calls into it needs, worked out once.
pub(in crate::scanner::own_code) struct Parsed {
    pub path: PathBuf,
    pub source: String,
    pub nodes: usize,
    pub methods: Rc<Methods>,
    tree: Tree,
    imports: Rc<Imports>,
    /// By class (its place in the file) and number of constructor arguments.
    stored: HashMap<(usize, usize), Stored>,
}

/// The methods of a file that have one certain body, by class and name.
pub(in crate::scanner::own_code) type Methods = HashMap<String, HashMap<String, Vec<Target>>>;

/// Where a method that can be followed is.
#[derive(Clone, Copy)]
pub(in crate::scanner::own_code) struct Target {
    arity: usize,
    is_static: bool,
    /// The class among the children of the file, and the method among those of the class body.
    class: usize,
    member: usize,
}

/// The fields that hold a constructor parameter for the object's whole life: name, kind and the
/// parameter's position.
type Stored = Vec<(String, Kind, usize)>;

impl Parsed {
    pub fn new(path: PathBuf, source: String, tree: Tree) -> Self {
        let (methods, stored, imports) = {
            let mut reader = Analyzer::new(&source, 0, Exact::new(None, &[]));
            reader.read_names(tree.root_node());
            let (methods, stored) = reader.facts(tree.root_node());
            (methods, stored, reader.imports)
        };
        Self {
            nodes: tree.root_node().descendant_count(),
            methods: Rc::new(methods),
            path,
            source,
            tree,
            imports,
            stored,
        }
    }

    pub fn root(&self) -> Node<'_> {
        self.tree.root_node()
    }

    pub fn packages(&self) -> &Packages {
        &self.imports.packages
    }
}

/// The packages a file sees without naming them. Kept once per file, however many calls it makes.
#[derive(Clone, Debug, Default)]
pub(in crate::scanner::own_code) struct Packages {
    pub own: String,
    /// Imported with a wildcard.
    pub(super) wildcards: HashSet<String>,
    /// Bytes in all of these, with one more for each.
    pub(super) length: usize,
}

impl Packages {
    /// About how many bytes this takes.
    pub fn size(&self) -> usize {
        self.length + ENTRY * self.wildcards.len()
    }
}

/// How a file names a class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Reach {
    /// By an import, which gives the full name.
    Import,
    /// Without an import, so only a file in the same folder is certain to be it.
    SamePackage,
    /// With its package. A type named like the first part of that would take over the name.
    Written,
}

/// A class as a file names it, and the method called on it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(in crate::scanner::own_code) struct Name {
    /// Without the package for `Reach::SamePackage`, else the full name.
    class: Rc<str>,
    reach: Reach,
    /// The method called on it, and with how many arguments.
    method: (Box<str>, usize),
    /// The method is called on the class itself, so it has to be static.
    on_class: bool,
    /// The file that uses the name, as an index into the files analysed together.
    pub from: usize,
}

impl Name {
    /// Whether the call can be followed into a file with these methods.
    pub fn is_among(&self, methods: &Methods) -> bool {
        target(methods, simple(&self.class), &self.method.0, self.method.1)
            .is_some_and(|target| target.is_static || !self.on_class)
    }
}

fn target(methods: &Methods, class: &str, name: &str, arity: usize) -> Option<Target> {
    let versions = methods.get(class)?.get(name)?;
    versions
        .iter()
        .find(|target| target.arity == arity)
        .copied()
}

/// Every top-level type of the scanned Java files. Names, packages and files are kept once and
/// referred to by number.
#[derive(Default)]
pub(in crate::scanner::own_code) struct Project {
    /// The file declaring each type, by package and name; `None` once two files do.
    types: HashMap<(usize, usize), Option<usize>>,
    names: HashMap<String, usize>,
    packages: HashMap<String, usize>,
    files: Vec<PathBuf>,
    /// Types that files which could not be parsed may declare.
    unread: HashSet<String>,
    /// About how many bytes all of this takes.
    size: usize,
}

/// The number of a text, which is added if it is new.
fn number(known: &mut HashMap<String, usize>, text: &str) -> usize {
    match known.get(text) {
        Some(&at) => at,
        None => {
            known.insert(text.into(), known.len());
            known.len() - 1
        }
    }
}

impl Project {
    /// Whether some types were left out, so that no class is certain any more.
    pub fn is_full(&self) -> bool {
        self.size > MAX_TYPES
    }

    /// Makes room for this many bytes.
    fn grow(&mut self, bytes: usize) -> bool {
        self.size = self.size.saturating_add(bytes);
        !self.is_full()
    }

    pub fn add(&mut self, path: &Path, package: &str, types: &[String]) {
        // A longer package cannot be looked up, see `MAX_NAME`.
        let package = if package.len() > MAX_NAME {
            None
        } else {
            Some(package)
        };
        if types.is_empty()
            || !self.grow(2 * ENTRY + path.as_os_str().len() + package.map_or(0, str::len))
        {
            return;
        }
        let file = self.files.len();
        self.files.push(path.into());
        let package = package.map(|package| number(&mut self.packages, package));
        for name in types {
            if !self.grow(ENTRY + name.len()) {
                return;
            }
            let name = number(&mut self.names, name);
            if let Some(package) = package {
                self.types
                    .entry((package, name))
                    .and_modify(|known| *known = None)
                    .or_insert(Some(file));
            }
        }
    }

    /// The file that declares a type: `None` for no file, `Some(None)` for more than one.
    fn declaring(&self, package: &str, name: &str) -> Option<Option<usize>> {
        // Most names are not of the project, so the longer text is looked up last.
        let name = *self.names.get(name)?;
        let package = *self.packages.get(package)?;
        self.types.get(&(package, name)).copied()
    }

    /// Remembers the types a file that could not be read may declare: one named like the file,
    /// and every word after a word that starts a declaration.
    pub fn add_unread(&mut self, path: &Path, source: &str) {
        if let Some(stem) = path.file_stem() {
            self.add_unread_type(&stem.to_string_lossy());
        }
        let mut words = source
            .split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '$'))
            .filter(|word| !word.is_empty());
        while let Some(word) = words.next() {
            if matches!(word, "class" | "interface" | "enum" | "record") {
                if let Some(name) = words.next() {
                    self.add_unread_type(name);
                }
            }
        }
    }

    fn add_unread_type(&mut self, name: &str) {
        if !self.unread.contains(name) && self.grow(ENTRY + name.len()) {
            self.unread.insert(name.into());
        }
    }

    /// The one file that declares the class, seen from a file in `folder` with these packages.
    pub fn locate(&self, name: &Name, packages: &Packages, folder: Option<&Path>) -> Option<&Path> {
        let (package, class) = match name.reach {
            Reach::SamePackage => (packages.own.as_str(), &*name.class),
            _ => name.class.rsplit_once('.').unwrap_or(("", &name.class)),
        };
        if self.unread.contains(class) {
            return None;
        }
        let path = &self.files[self.declaring(package, class)??];
        if name.reach == Reach::Written {
            let head = name.class.split('.').next().unwrap_or_default();
            if packages
                .wildcards
                .iter()
                .chain([&packages.own])
                .any(|package| self.declaring(package, head).is_some())
            {
                return None;
            }
        }
        (name.reach != Reach::SamePackage || path.parent() == folder).then_some(path)
    }
}

fn simple(full: &str) -> &str {
    full.rsplit('.').next().unwrap_or(full)
}

/// What the class around a call allows, worked out once per member.
#[derive(Clone)]
struct Scope<'src> {
    /// No enclosing class inherits a type or field that could take over a name.
    plain: bool,
    /// Locals and fields the member writes to.
    written: Rc<HashMap<&'src str, usize>>,
}

struct Object<'src> {
    class: &'src str,
    arguments: Vec<Value<'src>>,
}

/// A followed call: the method, the values passed, the known fields of its object and the calls
/// it is followed from.
type Key<'src> = (
    usize,
    Vec<Value<'src>>,
    Vec<(&'src str, Value<'src>)>,
    Vec<usize>,
);

pub(super) struct Exact<'src, 'tree> {
    project: Option<&'tree Project>,
    units: &'tree [Rc<Parsed>],
    /// The file whose code is being read; 0 is the file being checked.
    pub(super) unit: usize,
    /// The other files on the call path.
    active: Vec<usize>,
    /// The objects made in the members being read, and how many they are with their arguments.
    objects: Vec<Object<'src>>,
    held: usize,
    /// How many classes declared inside a method surround the code being read.
    pub(super) nested: usize,
    /// The method, constructor, field or initialiser being read.
    member: Option<Node<'tree>>,
    scope: Option<Scope<'src>>,
    /// Per class of the file being checked, `Scope::plain`.
    plain: HashMap<usize, bool>,
    written: HashMap<usize, Rc<HashMap<&'src str, usize>>>,
    /// How many names `written` holds.
    remembered: usize,
    /// As `Analyzer::followed`.
    followed: HashMap<Key<'src>, (Value<'src>, Option<Partial>, usize, usize)>,
    pub(super) wanted: HashSet<Name>,
    /// About how many bytes `wanted` takes.
    pub(super) wanted_size: usize,
    /// A limit kept request input from being followed into another file.
    pub(super) limited: bool,
}

impl<'src, 'tree> Exact<'src, 'tree> {
    pub(super) fn new(project: Option<&'tree Project>, units: &'tree [Rc<Parsed>]) -> Self {
        Self {
            project,
            units,
            unit: 0,
            active: Vec::new(),
            objects: Vec::new(),
            held: 0,
            nested: 0,
            member: None,
            scope: None,
            plain: HashMap::new(),
            written: HashMap::new(),
            remembered: 0,
            followed: HashMap::new(),
            wanted: HashSet::new(),
            wanted_size: 0,
            limited: false,
        }
    }

    /// Whether calls into other files are being followed.
    pub(super) fn following(&self) -> bool {
        self.project.is_some()
    }

    /// Whether some class of the project has this name, wherever it is.
    pub(super) fn is_project_class(&self, name: &str) -> bool {
        self.project.is_some_and(|project| {
            let name = simple(name);
            project.names.contains_key(name) || project.unread.contains(name)
        })
    }

    /// Starts reading another member; returns what to hand back to `leave`.
    pub(super) fn enter(&mut self, member: Node<'tree>) -> Outer<'src, 'tree> {
        Outer {
            member: self.member.replace(member),
            scope: self.scope.take(),
            nested: std::mem::take(&mut self.nested),
            objects: self.objects.len(),
            held: self.held,
        }
    }

    pub(super) fn leave(&mut self, outer: Outer<'src, 'tree>) {
        self.member = outer.member;
        self.scope = outer.scope;
        self.nested = outer.nested;
        self.objects.truncate(outer.objects);
        self.held = outer.held;
    }
}

pub(super) struct Outer<'src, 'tree> {
    member: Option<Node<'tree>>,
    scope: Option<Scope<'src>>,
    nested: usize,
    objects: usize,
    held: usize,
}

/// Whether the value can bring in request input.
fn relevant(value: &Value<'_>) -> bool {
    value.taint.any() || (value.kind == Kind::Request && !value.foreign)
}

fn modifier(node: Node<'_>, source: &str, word: &str) -> bool {
    children(node)
        .filter(|child| child.kind() == "modifiers")
        .any(|modifiers| {
            (0..modifiers.child_count())
                .filter_map(|index| modifiers.child(index))
                .any(|child| &source[child.byte_range()] == word)
        })
}

fn annotated(node: Node<'_>) -> bool {
    children(node)
        .filter(|child| child.kind() == "modifiers")
        .flat_map(children)
        .any(|child| child.kind().ends_with("annotation"))
}

fn parameters(member: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    field(member, "parameters").into_iter().flat_map(children)
}

/// The names of the file's top-level types, without the package.
pub(super) fn top_level_types(source: &str, root: Node<'_>) -> Vec<String> {
    children(root)
        .filter(|node| node.kind().ends_with("_declaration"))
        .filter_map(|node| field(node, "name"))
        .map(|name| source[name.byte_range()].into())
        .collect()
}

impl<'src, 'tree: 'src> Analyzer<'src, 'tree> {
    /// Remembers an object made with a plain `new X(...)` of a class this file does not declare.
    pub(super) fn made(&mut self, node: Node<'_>, arguments: Vec<Value<'src>>) -> Option<usize> {
        let ty = field(node, "type")?;
        // `outer.new X()` and `new <T>X()` have something before the type.
        if children(node).next() != Some(ty) {
            return None;
        }
        let arguments: Vec<_> = arguments.into_iter().map(portable).collect();
        let held = self.exact.held + 1 + arguments.len();
        if held > MAX_OBJECTS {
            self.exact.limited |= arguments.iter().any(relevant);
            return None;
        }
        self.exact.held = held;
        let class = self.type_name(ty);
        self.exact.objects.push(Object { class, arguments });
        Some(self.exact.objects.len() - 1)
    }

    /// The object a local holds, when it is declared as the very class it was made from.
    pub(super) fn made_as(&self, declarator: Node<'_>, ty: Option<&str>, made: Made) -> Made {
        let Some(class) = made.0.and_then(|id| self.exact.objects.get(id)) else {
            return Made(None);
        };
        let class = class.class;
        let certain = field(declarator, "value")
            .is_some_and(|value| value.kind() == "object_creation_expression")
            && field(declarator, "dimensions").is_none()
            && ty.is_some_and(|ty| ty == class || ty == "var");
        if certain {
            made
        } else {
            Made(None)
        }
    }

    /// Follows a call whose only possible body is in another file (or, once there, in the same
    /// class). `None` means the call is not certain and is treated like any unknown call.
    pub(super) fn follow_exact(
        &mut self,
        node: Node<'_>,
        name: &'src str,
        receiver: Value<'src>,
        values: &[Value<'src>],
        state: &State<'src>,
    ) -> Option<Value<'src>> {
        let object = field(node, "object");
        if self.exact.unit != 0 && object.is_none_or(|object| object.kind() == "this") {
            if self.exact.nested > 0 {
                return None;
            }
            let class = *self.classes.last()?;
            let fields = state.scopes.first().cloned().unwrap_or_default();
            let arguments = passed(values, state);
            return self.run(class, name, arguments, Receiver::Same(fields));
        }
        let object = object?;
        let text = self.text(object);
        let made = match object.kind() {
            "identifier" => match state.lookup(text) {
                Some(local) => Some(local.exact.0?),
                None => None,
            },
            "object_creation_expression" => Some(receiver.exact.0?),
            "field_access" | "scoped_identifier" => None,
            _ => return None,
        };
        let stored = match made {
            Some(id) => self.exact.objects.get(id)?.arguments.clone(),
            None => Vec::new(),
        };
        let arguments = passed(values, state);
        let relevant = arguments.iter().chain(&stored).any(relevant);
        // Without request input a call can still settle a condition, but it is not worth a file.
        if !relevant && !self.exact.following() {
            return None;
        }
        let class = match made {
            Some(id) => self.exact.objects[id].class,
            None => text,
        };
        let scope = self.scope(relevant)?;
        if object.kind() == "identifier" && made.is_some() && scope.written.contains_key(text) {
            return None;
        }
        if !scope.plain {
            return None;
        }
        let target = self.name(class, made.is_none(), (name, arguments.len()), relevant)?;
        let unit = self.unit_of(target, relevant)?;
        let receiver = if made.is_some() {
            Receiver::New(stored)
        } else {
            Receiver::Class
        };
        self.visit(unit, simple(class), name, arguments, receiver)
    }

    /// What the class around the member being read allows. `needed` as for `name`.
    fn scope(&mut self, needed: bool) -> Option<Scope<'src>> {
        if self.exact.scope.is_none() {
            let member = self.exact.member?;
            // Only classes that inherit nothing are followed in another file.
            let plain = self.exact.unit != 0 || self.plain(member);
            let written = match self.exact.written.get(&member.id()) {
                Some(known) => known.clone(),
                None => {
                    if self.exact.following() && !self.charge(member.descendant_count()) {
                        return None;
                    }
                    // Methods inside methods would have the same names counted for each of them.
                    if self.exact.remembered > MAX_WRITTEN {
                        self.exact.limited |= needed;
                        return None;
                    }
                    let written = Rc::new(writes(self.source, member));
                    self.exact.remembered += written.len();
                    self.exact.written.insert(member.id(), written.clone());
                    written
                }
            };
            self.exact.scope = Some(Scope { plain, written });
        }
        self.exact.scope.clone()
    }

    /// Whether every class around a member of the file being checked inherits nothing that could
    /// take over a name.
    fn plain(&mut self, member: Node<'_>) -> bool {
        let mut around = Vec::new();
        let mut plain = true;
        let mut at = member;
        while let Some(parent) = at.parent() {
            if let Some(&known) = self.exact.plain.get(&parent.id()) {
                plain = known;
                break;
            }
            around.push(parent);
            at = parent;
        }
        for node in around.into_iter().rev() {
            plain &= match node.kind() {
                "class_declaration" | "record_declaration" | "interface_declaration" => {
                    self.plain_supertypes(node, PLAIN_SUPERTYPES)
                }
                // `Enum` has member types, and an anonymous class inherits from its type.
                "enum_declaration" | "object_creation_expression" => false,
                _ => true,
            };
            self.exact.plain.insert(node.id(), plain);
        }
        plain
    }

    fn plain_supertypes(&self, class: Node<'_>, allowed: &[&str]) -> bool {
        children(class)
            .filter(|child| {
                matches!(
                    child.kind(),
                    "superclass" | "super_interfaces" | "extends_interfaces"
                )
            })
            .flat_map(children)
            .flat_map(|ty| {
                if ty.kind() == "type_list" {
                    children(ty).collect()
                } else {
                    vec![ty]
                }
            })
            .all(|ty| {
                let name = self.text(ty);
                let full = if name.contains('.') {
                    Some(name)
                } else if self.imports.local.contains(name) {
                    None
                } else {
                    self.imports.explicit.get(name).map(|full| &**full)
                };
                full.is_some_and(|full| allowed.contains(&full))
            })
    }

    /// The class a written name means here. `None` when a local type, a variable, a static
    /// import or a library type may be meant instead, or when the names are too long, which is a
    /// limit if the call is `needed`: if it brings in request input.
    fn name(
        &mut self,
        text: &str,
        expression: bool,
        method: (&str, usize),
        needed: bool,
    ) -> Option<Name> {
        let plain = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.');
        let head = text.split('.').next().unwrap_or(text);
        let imports = &self.imports;
        if self.exact.nested > 0
            || !text.chars().all(plain)
            || imports.kind(text) != Kind::Unknown
            || imports.local.contains(head)
            || imports.static_names.contains(head)
            // In an expression a variable of that name comes first.
            || (expression && (imports.variables.contains(head) || imports.static_wildcard))
        {
            return None;
        }
        let import = imports.explicit.get(head);
        let (reach, class, packages) = match import {
            Some(_) if text != head => return None,
            Some(full) => (Reach::Import, &**full, 0),
            None if text != head && imports.static_wildcard => return None,
            None if text != head => (Reach::Written, text, imports.packages.length),
            None => (Reach::SamePackage, text, imports.packages.own.len()),
        };
        if class.len() + method.0.len() + packages > MAX_NAME {
            self.exact.limited |= needed;
            return None;
        }
        Some(Name {
            class: import.map_or_else(|| text.into(), Rc::clone),
            reach,
            method: (method.0.into(), method.1),
            on_class: expression,
            from: self.exact.unit,
        })
    }

    /// The loaded file that declares the class. One not loaded yet is asked for if it is `needed`.
    fn unit_of(&mut self, name: Name, needed: bool) -> Option<usize> {
        let unit = self.exact.project.and_then(|project| {
            let folder = self.exact.units.get(name.from)?.path.parent();
            let path = project.locate(&name, &self.imports.packages, folder)?;
            self.exact.units.iter().position(|unit| unit.path == path)
        });
        if unit.is_none() && needed && !self.exact.wanted.contains(&name) {
            let size = self.exact.wanted_size + ENTRY + name.class.len() + name.method.0.len();
            if size > MAX_WANTED {
                self.exact.limited = true;
            } else {
                self.exact.wanted_size = size;
                self.exact.wanted.insert(name);
            }
        }
        unit
    }
}

enum Receiver<'src> {
    /// A static call on the class.
    Class,
    /// A call on an object made with these constructor arguments.
    New(Vec<Value<'src>>),
    /// A call on the object whose method is being read, with its known fields.
    Same(HashMap<&'src str, Value<'src>>),
}

/// The value without what only means something in the file and method it came from.
fn portable(value: Value<'_>) -> Value<'_> {
    Value {
        object: None,
        class: None,
        exact: Made(None),
        foreign: value.foreign || value.class.is_some(),
        ..value
    }
}

fn passed<'src>(values: &[Value<'src>], state: &State<'src>) -> Vec<Value<'src>> {
    values
        .iter()
        .map(|value| portable(state.content(*value)))
        .collect()
}

impl<'src, 'tree: 'src> Analyzer<'src, 'tree> {
    /// Reads a method of another file with that file's own imports and names in place.
    fn visit(
        &mut self,
        unit: usize,
        class: &str,
        name: &str,
        arguments: Vec<Value<'src>>,
        receiver: Receiver<'src>,
    ) -> Option<Value<'src>> {
        if unit == 0 || unit == self.exact.unit || self.exact.active.contains(&unit) {
            return None;
        }
        let file: &'tree Parsed = &self.exact.units[unit];
        let source = std::mem::replace(&mut self.source, &file.source);
        let imports = std::mem::replace(&mut self.imports, file.imports.clone());
        let outer = std::mem::replace(&mut self.exact.unit, unit);
        self.exact.active.push(unit);
        let result = self.run(class, name, arguments, receiver);
        self.exact.active.pop();
        self.exact.unit = outer;
        self.imports = imports;
        self.source = source;
        result
    }

    /// Reads the one method of `class`, a top-level class of the current file, that the call
    /// can run, and returns what a call within one file would.
    fn run(
        &mut self,
        class: &str,
        name: &str,
        arguments: Vec<Value<'src>>,
        receiver: Receiver<'src>,
    ) -> Option<Value<'src>> {
        let file: &'tree Parsed = &self.exact.units[self.exact.unit];
        let target = target(&file.methods, class, name, arguments.len())?;
        if matches!(receiver, Receiver::Class) && !target.is_static {
            return None;
        }
        let class = file.root().named_child(target.class)?;
        let method = field(class, "body")?.named_child(target.member)?;
        if self.calls.iter().any(|(id, _)| *id == method.id()) {
            return None;
        }
        let fields = match receiver {
            Receiver::Class => HashMap::new(),
            Receiver::Same(fields) => fields,
            Receiver::New(made) => file
                .stored
                .get(&(target.class, made.len()))
                .into_iter()
                .flatten()
                .map(|(name, kind, at)| {
                    let kind = *kind;
                    (name.as_str(), Value { kind, ..made[*at] })
                })
                .collect(),
        };
        let relevant = arguments.iter().chain(fields.values()).any(relevant);
        if self.calls.len() >= super::INLINE_DEPTH {
            self.exact.limited |= relevant;
            return None;
        }
        if !self.charge(1 + arguments.len() + fields.len()) {
            return None;
        }
        let mut known: Vec<_> = fields.iter().map(|(name, value)| (*name, *value)).collect();
        known.sort_unstable_by_key(|(name, _)| *name);
        let path = self.calls.iter().map(|(id, _)| *id).collect();
        let key = (method.id(), arguments, known, path);
        if let Some(&(result, why, _, _)) =
            self.exact.followed.get(&key).filter(|entry| {
                entry.1.is_none() || (self.work <= entry.2 && self.budget <= entry.3)
            })
        {
            if let Some(why) = why {
                self.give_up(why);
            }
            return Some(result);
        }
        if self.budget == 0 {
            if relevant {
                self.give_up(Partial::Calls);
            }
            return None;
        }
        let (work_at, budget_at) = (self.work, self.budget);
        let before = self.exhausted.take();
        self.budget -= 1;
        // The object's fields sit in the outermost scope, below the parameters.
        let mut inner = State {
            scopes: vec![fields, HashMap::new()],
            ..State::default()
        };
        self.bind(method, &key.1, &mut inner);
        let outer = self.exact.enter(method);
        let class = self.text(field(class, "name")?);
        let classes = std::mem::replace(&mut self.classes, vec![class]);
        self.calls.push((method.id(), None));
        if let Some(code) = field(method, "body") {
            self.statement(code, &mut inner);
        }
        let returned = self.calls.pop().and_then(|(_, value)| value);
        self.classes = classes;
        self.exact.leave(outer);
        let mut result = portable(returned.unwrap_or_default());
        if field(method, "type").is_some_and(|ty| carries_no_text(self.text(ty))) {
            result.taint = Taint::default();
        }
        let why = self.exhausted;
        self.exhausted = before.or(why);
        self.exact
            .followed
            .insert(key, (result, why, work_at, budget_at));
        Some(result)
    }

    /// The methods of the file that can be followed, and what the constructors of their classes
    /// keep. Every step is linear in the size of the file.
    fn facts(&self, root: Node<'_>) -> (Methods, HashMap<(usize, usize), Stored>) {
        let written = writes(self.source, root);
        let mut methods = Methods::new();
        let mut stored = HashMap::new();
        for (at, class) in numbered(root) {
            let (Some(name), Some(body)) = (field(class, "name"), field(class, "body")) else {
                continue;
            };
            if class.kind() != "class_declaration"
                || field(class, "type_parameters").is_some()
                || !self.plain_supertypes(class, &PLAIN_SUPERTYPES[..1])
            {
                continue;
            }
            let mut named: HashMap<&str, Vec<(usize, Node<'_>)>> = HashMap::new();
            let mut constructors = Vec::new();
            for (member, node) in numbered(body) {
                match (node.kind(), field(node, "name")) {
                    ("method_declaration", Some(name)) => {
                        named
                            .entry(self.text(name))
                            .or_default()
                            .push((member, node));
                    }
                    ("constructor_declaration", _) => constructors.push((member, node)),
                    _ => {}
                }
            }
            let certain = methods.entry(self.text(name).to_string()).or_default();
            for (name, versions) in named {
                // `Object` has these too, with other parameter types.
                if matches!(name, "equals" | "wait") {
                    continue;
                }
                let targets: Vec<_> = single(versions)
                    .into_iter()
                    .filter(|(_, _, method)| {
                        field(*method, "type_parameters").is_none()
                            && field(*method, "body")
                                .is_some_and(|code| !checks_text(self.source, code))
                    })
                    .map(|(arity, member, method)| Target {
                        arity,
                        is_static: modifier(method, self.source, "static"),
                        class: at,
                        member,
                    })
                    .collect();
                if !targets.is_empty() {
                    certain.insert(name.into(), targets);
                }
            }
            let kept = self.kept_fields(class, body);
            for (arity, _, constructor) in single(constructors) {
                if let Some(fields) = self.stored(constructor, &kept, &written) {
                    stored.insert((at, arity), fields);
                }
            }
        }
        (methods, stored)
    }

    /// The fields that hold a parameter of this constructor for the object's whole life: private
    /// or final, and written once in the file, by a plain statement here. Only text and the
    /// request count, since other objects can change later.
    fn stored(
        &self,
        constructor: Node<'_>,
        kept: &HashMap<&str, Kind>,
        written: &HashMap<&str, usize>,
    ) -> Option<Stored> {
        let code = field(constructor, "body")?;
        let params: HashMap<&str, usize> = parameters(constructor)
            .enumerate()
            .filter_map(|(at, param)| Some((self.text(field(param, "name")?), at)))
            .collect();
        let changed = writes(self.source, code);
        let mut declared = HashSet::new();
        declares(self.source, code, &mut declared);
        let mut stored = Vec::new();
        for statement in children(code) {
            if statement.kind() == "explicit_constructor_invocation"
                && field(statement, "constructor").is_some_and(|which| which.kind() == "super")
            {
                continue;
            }
            // Any other statement could check the argument and refuse it.
            let assignment = children(statement).next().filter(|node| {
                statement.kind() == "expression_statement"
                    && node.kind() == "assignment_expression"
                    && field(*node, "operator").is_some_and(|op| self.text(op) == "=")
            })?;
            let (Some(left), Some(right)) = (field(assignment, "left"), field(assignment, "right"))
            else {
                continue;
            };
            let own = left.kind() == "field_access"
                && field(left, "object").is_some_and(|object| object.kind() == "this");
            let name = match (own, left.kind()) {
                (true, _) => self.text(field(left, "field")?),
                // Without `this.` a parameter or local of the same name would be written.
                (_, "identifier")
                    if !params.contains_key(self.text(left))
                        && !declared.contains(self.text(left)) =>
                {
                    self.text(left)
                }
                _ => continue,
            };
            let from = self.text(right);
            let (Some(&at), Some(1), Some(&kind)) =
                (params.get(from), written.get(name), kept.get(name))
            else {
                continue;
            };
            // `this.x = x` counts as a write of `x`; any further write is to the parameter.
            if right.kind() == "identifier"
                && changed.get(from).copied().unwrap_or_default() <= usize::from(from == name)
            {
                stored.push((name.into(), kind, at));
            }
        }
        Some(stored)
    }

    /// The private or final text and request fields the class declares. A private one under an
    /// annotation may get a generated setter (Lombok), so it does not count.
    fn kept_fields(&self, class: Node<'_>, body: Node<'_>) -> HashMap<&'src str, Kind> {
        let mut kept = HashMap::new();
        for node in children(body).filter(|node| node.kind() == "field_declaration") {
            let Some(ty) = field(node, "type") else {
                continue;
            };
            if modifier(node, self.source, "static")
                || !(modifier(node, self.source, "final")
                    || (modifier(node, self.source, "private")
                        && !annotated(node)
                        && !annotated(class)))
            {
                continue;
            }
            for declarator in children(node).filter(|child| child.kind() == "variable_declarator") {
                let kind = self.element_kind(ty, declarator);
                if matches!(kind, Kind::String | Kind::Request) {
                    kept.extend(field(declarator, "name").map(|name| (self.text(name), kind)));
                }
            }
        }
        kept
    }
}

/// The named children, each with its index.
fn numbered(node: Node<'_>) -> impl Iterator<Item = (usize, Node<'_>)> {
    (0..node.named_child_count()).filter_map(move |at| Some((at, node.named_child(at)?)))
}

/// Of these methods or constructors, the ones that only their number of arguments can call, with
/// that number: none when any of them takes a variable number.
fn single(members: Vec<(usize, Node<'_>)>) -> Vec<(usize, usize, Node<'_>)> {
    let mut by_arity: HashMap<usize, Vec<(usize, Node<'_>)>> = HashMap::new();
    for (at, member) in members {
        if parameters(member).any(|param| param.kind() != "formal_parameter") {
            return Vec::new();
        }
        let arity = parameters(member).count();
        by_arity.entry(arity).or_default().push((at, member));
    }
    by_arity
        .into_iter()
        .filter_map(|(arity, versions)| match versions[..] {
            [(at, member)] => Some((arity, at, member)),
            _ => None,
        })
        .collect()
}

/// How often each name is written anywhere below `node`, as a local or as a field.
fn writes<'src>(source: &'src str, node: Node<'_>) -> HashMap<&'src str, usize> {
    fn count<'src>(source: &'src str, node: Node<'_>, names: &mut HashMap<&'src str, usize>) {
        let target = match node.kind() {
            "assignment_expression" => field(node, "left"),
            "update_expression" => children(node).next(),
            _ => None,
        };
        let written = target.and_then(|target| match target.kind() {
            "identifier" => Some(target),
            "field_access" => field(target, "field"),
            _ => None,
        });
        if let Some(written) = written {
            *names.entry(&source[written.byte_range()]).or_default() += 1;
        }
        for child in children(node) {
            count(source, child, names);
        }
    }
    let mut names = HashMap::new();
    count(source, node, &mut names);
    names
}

/// Whether the code may check or clean text: it throws outside a `catch`, or calls something that
/// looks into or rewrites a string. Whether what comes out is still dangerous is then not certain.
fn checks_text(source: &str, node: Node<'_>) -> bool {
    match node.kind() {
        "throw_statement" => return true,
        "catch_clause" => return false,
        "method_invocation"
            if field(node, "name").is_some_and(|name| {
                matches!(
                    &source[name.byte_range()],
                    "replace"
                        | "replaceAll"
                        | "replaceFirst"
                        | "matches"
                        | "matcher"
                        | "contains"
                        | "containsKey"
                        | "indexOf"
                        | "charAt"
                        | "codePointAt"
                        | "chars"
                        | "toCharArray"
                )
            }) =>
        {
            return true;
        }
        _ => {}
    }
    children(node).any(|child| checks_text(source, child))
}

/// The locals declared anywhere below `node`.
fn declares<'src>(source: &'src str, node: Node<'_>, names: &mut HashSet<&'src str>) {
    if node.kind() == "variable_declarator" {
        names.extend(field(node, "name").map(|name| &source[name.byte_range()]));
    }
    for child in children(node) {
        declares(source, child, names);
    }
}
