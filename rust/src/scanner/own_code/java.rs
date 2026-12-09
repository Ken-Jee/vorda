use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use super::Rule;

mod api;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Constant<'src> {
    #[default]
    Unknown,
    Text(&'src str),
    Bool(bool),
    Int(i64),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Value<'src> {
    kind: Kind,
    constant: Constant<'src>,
    tainted: bool,
    object: Option<usize>,
    predictable: bool,
    command: Option<bool>,
    static_type: bool,
    /// For a list or array written out element by element (at most 64): which positions hold
    /// request input.
    elements: Option<u64>,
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
            tainted: self.tainted || other.tainted,
            object: self.object.filter(|id| Some(*id) == other.object),
            predictable: self.predictable || other.predictable,
            command: match (self.command, other.command) {
                (Some(left), Some(right)) => Some(left || right),
                _ => None,
            },
            static_type: self.static_type && other.static_type,
            elements: match (self.elements, other.elements) {
                (Some(left), Some(right)) => Some(left | right),
                _ => None,
            },
        }
    }

    /// Whether the element at `index` of this list or array may hold request input: the
    /// element itself for a constant index into a written-out sequence, otherwise any element.
    /// Only an integer literal picks a position: a local's constant can be stale inside a loop,
    /// whose body is analysed once with locals at their entry values, so any other index reads
    /// every element.
    fn element_tainted(self, index: Option<Node<'_>>, value: Constant<'_>) -> bool {
        let literal = index.is_some_and(|index| index.kind() == "decimal_integer_literal");
        match (self.elements, value) {
            _ if !literal => self.tainted,
            (Some(mask), Constant::Int(at)) if (0..64).contains(&at) => mask >> at & 1 == 1,
            _ => self.tainted,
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

#[derive(Clone, Default)]
struct State<'src> {
    scopes: Vec<HashMap<&'src str, Value<'src>>>,
    cookies: HashMap<usize, CookieState>,
    builders: HashMap<usize, Value<'src>>,
}

impl<'src> State<'src> {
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
        }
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
struct Imports<'src> {
    explicit: HashMap<&'src str, &'src str>,
    wildcards: HashSet<&'src str>,
    local: HashSet<&'src str>,
    fields: HashSet<&'src str>,
}

impl Imports<'_> {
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
                (simple == name && (package == "java.lang" || self.wildcards.contains(package)))
                    .then_some(kind)
            })
            .unwrap_or_default()
    }
}

pub(super) struct Hit {
    pub rule: Rule,
    pub line: usize,
    pub start: usize,
    pub end: usize,
}

struct Analyzer<'src> {
    source: &'src str,
    imports: Imports<'src>,
    hits: Vec<Hit>,
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |index| node.named_child(index))
        .filter(|child| !child.is_extra())
}

fn field<'tree>(node: Node<'tree>, name: &str) -> Option<Node<'tree>> {
    node.child_by_field_name(name)
}

pub(super) fn analyze(source: &str, root: Node<'_>) -> Vec<Hit> {
    let mut analyzer = Analyzer {
        source,
        imports: Imports::default(),
        hits: Vec::new(),
    };
    analyzer.collect_types(root);
    analyzer.members(root);
    analyzer.hits.sort_by_key(|hit| (hit.start, hit.rule.cwe()));
    analyzer
        .hits
        .dedup_by_key(|hit| (hit.start, hit.rule.cwe()));
    analyzer.hits
}

impl<'src> Analyzer<'src> {
    fn text(&self, node: Node<'_>) -> &'src str {
        &self.source[node.byte_range()]
    }

    fn declared_kind(&self, type_node: Node<'_>) -> Kind {
        match self.imports.kind(self.text(type_node)) {
            Kind::WeakRandom => Kind::Unknown,
            kind => kind,
        }
    }

    fn collect_types(&mut self, node: Node<'_>) {
        match node.kind() {
            "import_declaration" => {
                if self.text(node).split_whitespace().nth(1) == Some("static") {
                    return;
                }
                if children(node).any(|child| child.kind() == "asterisk") {
                    if let Some(package) =
                        children(node).find(|child| child.kind() == "scoped_identifier")
                    {
                        self.imports.wildcards.insert(self.text(package));
                    }
                } else if let Some(path) =
                    children(node).find(|child| child.kind() == "scoped_identifier")
                {
                    let path = self.text(path);
                    if let Some((_, name)) = path.rsplit_once('.') {
                        self.imports.explicit.insert(name, path);
                    }
                }
            }
            "field_declaration" => {
                for child in children(node).filter(|child| child.kind() == "variable_declarator") {
                    if let Some(name) = field(child, "name") {
                        self.imports.fields.insert(self.text(name));
                    }
                }
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => {
                if let Some(name) = field(node, "name") {
                    self.imports.local.insert(self.text(name));
                }
            }
            _ => {}
        }
        for child in children(node) {
            self.collect_types(child);
        }
    }

    fn members(&mut self, node: Node<'_>) {
        match node.kind() {
            "method_declaration" | "constructor_declaration" => {
                let mut state = State {
                    scopes: vec![HashMap::new()],
                    ..State::default()
                };
                if let Some(params) = field(node, "parameters") {
                    for param in children(params) {
                        if let (Some(ty), Some(name)) = (field(param, "type"), field(param, "name"))
                        {
                            let kind = self.element_kind(ty, param);
                            state.declare(self.text(name), Value::typed(kind));
                        }
                    }
                }
                if let Some(body) = field(node, "body") {
                    self.statement(body, &mut state);
                }
            }
            "field_declaration" | "static_initializer" => {
                let mut state = State {
                    scopes: vec![HashMap::new()],
                    ..State::default()
                };
                self.statement(node, &mut state);
            }
            _ => {
                for child in children(node) {
                    self.members(child);
                }
            }
        }
    }

    fn hit(&mut self, rule: Rule, node: Node<'_>) {
        self.hits.push(Hit {
            rule,
            line: node.start_position().row + 1,
            start: node.start_byte(),
            end: node.end_byte(),
        });
    }

    // The return value says whether execution can reach the following statement.
    fn statement(&mut self, node: Node<'_>, state: &mut State<'src>) -> bool {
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
                if node.kind() == "resource" {
                    self.declare(node, ty, state);
                } else {
                    for child in
                        children(node).filter(|child| child.kind() == "variable_declarator")
                    {
                        self.declare(child, ty, state);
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
                        value.tainted = false;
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
                    if let Some(name) = field(node, "name") {
                        let kind = field(node, "type")
                            .map(|ty| self.element_kind(ty, node))
                            .unwrap_or_default();
                        iteration.declare(
                            self.text(name),
                            Value {
                                tainted: item.tainted,
                                ..Value::typed(kind)
                            },
                        );
                    }
                }
                // The body runs again with whatever it wrote last time: forget the constants
                // of locals the loop assigns, and the facts that make a cookie quiet.
                let mut assigned = Vec::new();
                self.assigned(node, &mut assigned);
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
                    self.branch(field(node, "body"), &mut iteration);
                    self.value(field(node, "update"), &mut iteration);
                    iteration.scopes.pop();
                    for (before, after) in state.scopes.iter_mut().zip(&iteration.scopes) {
                        for (name, value) in before {
                            if after.get(name) != Some(value) {
                                *value = Value::typed(value.kind);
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
                    state
                        .builders
                        .retain(|id, value| iteration.builders.get(id) == Some(value));
                }
                true
            }
            "return_statement" | "throw_statement" | "break_statement" | "continue_statement" => {
                for child in children(node) {
                    self.expr(child, state);
                }
                false
            }
            "switch_expression" | "labeled_statement" | "synchronized_statement" => {
                // Unsupported control flow may overwrite any local visible inside it.
                for scope in &mut state.scopes {
                    for value in scope.values_mut() {
                        *value = Value::typed(value.kind);
                    }
                }
                state.cookies.clear();
                state.builders.clear();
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
        if !normalized || object.kind() != "identifier" {
            return None;
        }
        let name = self.text(object);
        let mut arguments = field(node, "arguments").into_iter().flat_map(children);
        let (Some(base), None) = (arguments.next(), arguments.next()) else {
            return None;
        };
        if self.root(base) == Some(name) {
            return None;
        }
        let mut probe = state.clone();
        if self.expr(base, &mut probe).tainted {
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
    fn assigned(&self, node: Node<'_>, names: &mut Vec<&'src str>) {
        let target = match node.kind() {
            "assignment_expression" => field(node, "left"),
            "update_expression" => children(node).next(),
            _ => None,
        };
        if let Some(target) = target.filter(|target| target.kind() == "identifier") {
            names.push(self.text(target));
        }
        for child in children(node) {
            self.assigned(child, names);
        }
    }

    /// Code the analysis does not read (a lambda, method reference or anonymous class body)
    /// may change any cookie it names.
    fn escape(&self, node: Node<'_>, state: &mut State<'src>) {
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

    fn declare(&mut self, node: Node<'_>, ty: Kind, state: &mut State<'src>) {
        if let Some(name) = field(node, "name") {
            let ty = if field(node, "dimensions").is_some() {
                Kind::Unknown
            } else {
                ty
            };
            let mut value = self.value(field(node, "value"), state);
            if value.kind == Kind::Unknown {
                value.kind = ty;
            }
            state.declare(self.text(name), value);
        }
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
                    tainted: value.element_tainted(index, position.constant),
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
        tainted: operator == "+" && (left.tainted || right.tainted),
        predictable: matches!(
            operator,
            "+" | "-" | "*" | "/" | "%" | "|" | "^" | "&" | "<<" | ">>" | ">>>"
        ) && (left.predictable || right.predictable),
        constant,
        ..Value::default()
    }
}
