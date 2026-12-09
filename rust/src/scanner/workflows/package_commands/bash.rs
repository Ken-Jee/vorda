use super::{
    assignment, emit, mentions_tracked, opaque_candidate, Environment, Mark, Tree, LINE_WORK,
};
use std::collections::HashMap;
use std::sync::Arc;
use tree_sitter::{Node, ParseOptions, Parser};

const OPAQUE: &str = "Bash can change package settings outside literal assignments";
const UNPARSED: &str = "Bash syntax could not be parsed for package checks";
const TRAP_COMMAND: &str = "Bash trap handler can run a deferred package command";
const RECURSIVE_COMMAND: &str = "recursive Bash function can change package arguments or settings";
const AMBIGUOUS_FUNCTION: &str = "Bash can select different function definitions";
const ARRAY_COMMAND: &str = "Bash array expansion can change the executable or its arguments";

#[derive(Clone)]
struct State<'tree> {
    env: Environment,
    local: HashMap<String, String>,
    auto_export: Option<bool>,
    arrays: HashMap<String, Vec<Arc<[String]>>>,
    functions: HashMap<String, Vec<Node<'tree>>>,
    exit_traps: Vec<ExitTrap>,
    exited: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct ExitTrap {
    handler: Arc<str>,
    mark: Mark,
    dynamic: bool,
}

impl State<'_> {
    fn fork(&self, work: &Tree) -> Option<Self> {
        work.spend(
            (self.local.len() + self.arrays.len() + self.functions.len() + self.exit_traps.len())
                as u64
                * LINE_WORK,
        );
        (!work.spent()).then(|| self.clone())
    }
}

pub(super) fn visit(
    work: &Tree,
    text: &str,
    env: Environment,
    mark: impl Fn(usize) -> Mark,
    mut found: impl FnMut(Mark, &str, &[&str], &Environment),
) {
    scan(
        work,
        text,
        env,
        &mark,
        &mut |mark, name, args, env, _| found(mark, name, args, env),
        0,
    );
}

fn scan(
    work: &Tree,
    text: &str,
    env: Environment,
    mark: &dyn Fn(usize) -> Mark,
    found: &mut Found<'_>,
    depth: usize,
) -> bool {
    if depth > 128 {
        return false;
    }
    for line in text.lines() {
        work.spend(LINE_WORK + line.len() as u64);
        if work.spent() {
            return false;
        }
    }
    // GitHub substitutes these expressions before running Bash. Mask their
    // syntax for the parser, and keep the original bytes for argument analysis.
    let mut masked = text.as_bytes().to_vec();
    for (start, expr) in super::super::expr::fences(text) {
        for byte in &mut masked[start..start + expr.len() + 5] {
            if *byte != b'\n' {
                *byte = b'x';
            }
        }
    }
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .expect("Bash grammar is compatible with the Tree-sitter runtime");
    let mut progress = |_: &tree_sitter::ParseState| {
        work.spend(LINE_WORK);
        work.spent()
    };
    let Some(parsed) = parser.parse_with_options(
        &mut |offset, _| masked.get(offset..).unwrap_or_default(),
        None,
        Some(ParseOptions::new().progress_callback(&mut progress)),
    ) else {
        return false;
    };
    let root = parsed.root_node();
    let initial_reason = env.shell_reason;
    let mut state = State {
        env,
        local: HashMap::new(),
        auto_export: Some(false),
        arrays: HashMap::new(),
        functions: HashMap::new(),
        exit_traps: Vec::new(),
        exited: false,
    };
    if root.has_error() {
        state.env.shell_reason = Some(UNPARSED);
    }
    let mut bash = Bash {
        text,
        work,
        mark,
        found,
        calls: Vec::new(),
        pending: Vec::new(),
    };
    bash.walk(root, &mut state, false, true, depth);
    bash.finish(&state, true, depth);
    !root.has_error() && state.env.shell_reason == initial_reason
}

type Found<'a> = dyn FnMut(Mark, &str, &[&str], &Environment, bool) + 'a;

struct Call {
    body: usize,
    start: usize,
    reason: Option<&'static str>,
}

struct Candidate {
    mark: Mark,
    name: String,
    lookup_function: bool,
    args: Vec<String>,
    env: Environment,
}

struct Bash<'a> {
    text: &'a str,
    work: &'a Tree,
    mark: &'a dyn Fn(usize) -> Mark,
    found: &'a mut Found<'a>,
    calls: Vec<Call>,
    pending: Vec<Candidate>,
}

impl Bash<'_> {
    fn text(&self, node: Node<'_>) -> &str {
        &self.text[node.byte_range()]
    }

    fn word(&self, node: Node<'_>) -> String {
        let raw = self.text(node);
        if raw.contains("\x24{{") {
            return raw.trim_matches(['\'', '"']).to_owned();
        }
        if matches!(
            node.kind(),
            "command_substitution" | "process_substitution" | "ansi_c_string" | "translated_string"
        ) {
            return "$".to_owned();
        }
        match shell_words::split(raw) {
            Ok(mut words) if words.len() == 1 => {
                let word = words.remove(0);
                if raw.starts_with(['\\', '\'']) && array_reference(&word).is_some() {
                    return "$".to_owned();
                }
                word
            }
            _ => "$".to_owned(),
        }
    }

    fn walk<'tree>(
        &mut self,
        node: Node<'tree>,
        state: &mut State<'tree>,
        uncertain: bool,
        report: bool,
        depth: usize,
    ) {
        self.work.spend(1);
        if depth > 128 {
            state.env.shell_reason = Some(UNPARSED);
            if report {
                self.opaque(node, &state.env);
            }
            return;
        }
        if self.work.spent() {
            return;
        }
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor);
        let next = depth + 1;
        match node.kind() {
            "subshell" | "command_substitution" | "process_substitution" => {
                if let Some(mut child) = state.fork(self.work) {
                    child.exit_traps.clear();
                    self.sequence(node, &mut child, uncertain, report, next);
                    self.finish(&child, report, next);
                }
            }
            "pipeline" => {
                for child in children {
                    if let Some(mut pipeline) = state.fork(self.work) {
                        pipeline.exit_traps.clear();
                        self.walk(child, &mut pipeline, uncertain, report, next);
                        self.finish(&pipeline, report, next);
                    }
                }
            }
            "function_definition" => {
                if let (Some(name), Some(body)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("body"),
                ) {
                    let bodies = state
                        .functions
                        .entry(self.text(name).to_owned())
                        .or_default();
                    if !uncertain {
                        bodies.clear();
                    }
                    if !bodies.contains(&body) {
                        bodies.push(body);
                    }
                }
            }
            "for_statement" | "c_style_for_statement" | "while_statement" => {
                if let Some(target) = node.child_by_field_name("variable") {
                    state.env.invalidate(self.text(target));
                }
                if node.kind() == "c_style_for_statement" {
                    for field in ["condition", "initializer", "update"] {
                        let mut fields = node.walk();
                        for part in node.children_by_field_name(field, &mut fields) {
                            for name in mentions_tracked(self.text(part), false) {
                                state.env.invalidate(&name);
                            }
                        }
                    }
                }
                // A command at the start of the body can also run on a later iteration.
                if report {
                    if let Some(mut effects) = state.fork(self.work) {
                        self.sequence(node, &mut effects, true, false, next);
                        state.env = effects.env;
                    }
                }
                self.sequence(node, state, true, report, next);
            }
            "if_statement" | "case_statement" | "list" => {
                self.sequence(node, state, true, report, next);
            }
            "variable_assignment" => {
                for child in children {
                    self.walk(child, state, uncertain, report, next);
                }
                self.assign(node, state, uncertain, false);
            }
            "command" | "declaration_command" | "unset_command" => {
                self.command(node, state, uncertain, report, next);
            }
            "expansion" => {
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| matches!(op.kind(), "=" | ":="))
                {
                    if let Some(name) = children
                        .into_iter()
                        .find(|child| child.kind() == "variable_name")
                    {
                        state.env.invalidate(self.text(name));
                    }
                }
                self.sequence(node, state, uncertain, report, next);
            }
            "ERROR" => {
                if report {
                    self.opaque(node, &state.env);
                }
            }
            _ => self.sequence(node, state, uncertain, report, next),
        }
    }

    fn sequence<'tree>(
        &mut self,
        node: Node<'tree>,
        state: &mut State<'tree>,
        uncertain: bool,
        report: bool,
        depth: usize,
    ) {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if state.exited {
                break;
            }
            if child.next_sibling().is_some_and(|next| next.kind() == "&") {
                if let Some(mut background) = state.fork(self.work) {
                    background.exit_traps.clear();
                    self.walk(child, &mut background, uncertain, report, depth);
                    self.finish(&background, report, depth);
                }
            } else {
                self.walk(child, state, uncertain, report, depth);
            }
        }
    }

    fn opaque(&mut self, node: Node<'_>, env: &Environment) {
        if let Some((name, args)) = opaque_candidate(self.text(node)) {
            let mut env = env.clone();
            env.shell_reason.get_or_insert(UNPARSED);
            self.record(
                (self.mark)(node.start_position().row),
                name,
                args,
                &env,
                false,
            );
        }
    }

    fn assign<'tree>(
        &self,
        node: Node<'tree>,
        state: &mut State<'tree>,
        uncertain: bool,
        export: bool,
    ) {
        let Some(target) = node.child_by_field_name("name") else {
            return;
        };
        let name = target.child_by_field_name("name").unwrap_or(target);
        let name = self.text(name);
        let value = node.child_by_field_name("value");
        let append = self.text(node).starts_with(&format!("{name}+="));
        if let Some(array) = value.filter(|val| val.kind() == "array") {
            let mut cursor = array.walk();
            let words = array
                .named_children(&mut cursor)
                .map(|item| self.word(item))
                .collect::<Vec<_>>();
            let candidates = if words.iter().any(|word| array_reference(word).is_some()) {
                self.expand_arrays(&words, state)
            } else {
                vec![words]
            };
            let known = state.arrays.entry(name.to_owned()).or_default();
            let mut next = Vec::new();
            if append && !known.is_empty() {
                for candidate in candidates {
                    for old in known.iter() {
                        if !self.charge_words(old.iter().chain(&candidate)) {
                            return;
                        }
                        next.push(old.iter().chain(&candidate).cloned().collect());
                    }
                }
            } else {
                next = candidates;
            }
            if !uncertain {
                known.clear();
            }
            for candidate in next {
                self.work
                    .spend((known.len() as u64 + 1) * (candidate.len() as u64 + LINE_WORK));
                if self.work.spent() {
                    return;
                }
                if !known.iter().any(|old| old.as_ref() == candidate) {
                    known.push(Arc::from(candidate));
                }
            }
            state.env.invalidate(name);
            return;
        }
        if !Environment::tracks(name) {
            if !uncertain && !append && target.kind() != "subscript" {
                state.arrays.remove(name);
            }
            return;
        }
        let value = value.map_or_else(String::new, |node| self.word(node));
        if uncertain || append || target.kind() == "subscript" || array_reference(&value).is_some()
        {
            state.env.invalidate(name);
        } else {
            state.local.insert(name.to_owned(), value.clone());
            if export || state.env.get(name).is_some() || state.auto_export == Some(true) {
                state.env.set(name, &value);
            } else if state.auto_export.is_none() {
                state.env.invalidate(name);
            }
        }
    }

    fn command<'tree>(
        &mut self,
        node: Node<'tree>,
        state: &mut State<'tree>,
        uncertain: bool,
        report: bool,
        depth: usize,
    ) {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() == "variable_assignment" {
                self.sequence(child, state, uncertain, report, depth);
                if node.kind() == "declaration_command"
                    && child
                        .child_by_field_name("value")
                        .is_some_and(|value| value.kind() == "array")
                {
                    self.assign(child, state, uncertain, false);
                }
            } else {
                self.walk(child, state, uncertain, report, depth);
            }
        }
        let mut cursor = node.walk();
        let (effect, words) = if let Some(name) = node.child_by_field_name("name") {
            let mut words = Vec::new();
            for child in node
                .named_children(&mut cursor)
                .take_while(|child| *child != name)
            {
                if child.kind() == "variable_assignment" {
                    let value = child.child_by_field_name("value");
                    let Some(variable) = child.child_by_field_name("name") else {
                        continue;
                    };
                    let variable = self.text(variable);
                    let value = value.map_or_else(String::new, |value| self.word(value));
                    words.push(format!("{variable}={value}"));
                }
            }
            let name = self.word(name);
            words.push(name);
            let mut args = node.walk();
            words.extend(
                node.children_by_field_name("argument", &mut args)
                    .map(|arg| self.word(arg)),
            );
            let effect = words.iter().position(|word| {
                assignment(word).is_none()
                    && !matches!(word.as_str(), "builtin" | "command" | "exec")
            });
            (effect.unwrap_or(words.len()), words)
        } else {
            let verb = node.child(0).map_or("", |verb| self.text(verb));
            let mut words = vec![verb.to_owned()];
            words.extend(node.named_children(&mut cursor).map(|word| self.word(word)));
            (0, words)
        };
        let Some(verb) = words.get(effect).map(String::as_str) else {
            return;
        };
        let args = &words[effect + 1..];
        let lookup_function = words[..effect]
            .iter()
            .all(|word| assignment(word).is_some());
        match verb {
            "trap" => self.trap(args, node, state, uncertain, report, depth),
            "exit" => {
                if uncertain {
                    self.finish(state, report, depth);
                } else {
                    state.exited = true;
                }
            }
            "." | "source" | "eval" => {
                state.env.shell_reason = Some(OPAQUE);
            }
            "shopt" if args.iter().any(|arg| arg == "lastpipe") => {
                state.env.shell_reason = Some(OPAQUE);
            }
            "set" => {
                let mut options = args.iter().map(String::as_str);
                while let Some(option) = options.next() {
                    if option.len() < 2
                        || matches!(option, "--" | "++")
                        || !option.starts_with(['-', '+'])
                    {
                        break;
                    }
                    let flags = &option[1..];
                    if flags.contains('a')
                        || flags.ends_with('o') && options.next() == Some("allexport")
                    {
                        state.auto_export = (!uncertain).then(|| option.starts_with('-'));
                    }
                }
            }
            "export"
                if node.kind() == "declaration_command"
                    && !args.iter().any(|arg| arg.starts_with('-')) =>
            {
                let mut cursor = node.walk();
                for arg in node.named_children(&mut cursor) {
                    if arg.kind() == "variable_assignment" {
                        if !arg
                            .child_by_field_name("value")
                            .is_some_and(|value| value.kind() == "array")
                        {
                            self.assign(arg, state, uncertain, true);
                        }
                    } else {
                        let name = self.word(arg);
                        if name.contains(['$', '\x60']) {
                            state.env.shell_reason = Some(OPAQUE);
                        } else if uncertain {
                            state.env.invalidate(&name);
                        } else if !state.env.unknown.contains(&name) && Environment::tracks(&name) {
                            let value = state
                                .local
                                .get(&name)
                                .map(String::as_str)
                                .or_else(|| state.env.get(&name))
                                .unwrap_or("")
                                .to_owned();
                            state.env.set(&name, &value);
                        }
                    }
                }
            }
            "unset" if args.first().is_some_and(|arg| arg == "-f") && !uncertain => {
                for name in &args[1..] {
                    state.functions.remove(name);
                }
            }
            "unset" if !args.iter().any(|arg| arg.starts_with('-')) => {
                for name in args {
                    if name.contains(['$', '\x60']) {
                        state.env.shell_reason = Some(OPAQUE);
                    } else if uncertain {
                        state.env.invalidate(name);
                    } else {
                        state.local.remove(name);
                        state.arrays.remove(name);
                        state.env.unset_arg(name);
                    }
                }
            }
            "export" | "unset" | "declare" | "typeset" | "readonly" | "local" | "read"
            | "readarray" | "mapfile" | "let" => {
                for arg in args {
                    for name in mentions_tracked(arg, false) {
                        state.env.invalidate(&name);
                    }
                }
            }
            "printf" if args.iter().any(|arg| arg.starts_with("-v")) => {
                for arg in args {
                    for name in mentions_tracked(arg, false) {
                        state.env.invalidate(&name);
                    }
                }
            }
            _ if lookup_function && state.functions.contains_key(verb) => {
                let bodies = state.functions[verb].clone();
                for &body in &bodies {
                    self.call(
                        body,
                        &words[..effect],
                        state,
                        report,
                        depth,
                        bodies.len() > 1,
                    );
                }
                return;
            }
            _ => {}
        }

        if !report || node.kind() != "command" {
            return;
        }
        let mark = (self.mark)(node.start_position().row);
        if !words.iter().any(|word| {
            array_reference(word).is_some()
                || assignment(word).is_some_and(|(name, val)| {
                    Environment::tracks(name) && array_reference(val).is_some()
                })
        }) {
            self.emit(mark, &words, &state.env, lookup_function.then_some(verb));
            return;
        }
        let mut env = state.env.clone();
        env.shell_reason = Some(ARRAY_COMMAND);
        env.opaque_args = Some(ARRAY_COMMAND);
        for candidate in self.expand_arrays(&words, state) {
            self.emit(mark, &candidate, &env, None);
        }
    }

    fn emit(&mut self, mark: Mark, words: &[String], env: &Environment, verb: Option<&str>) {
        emit(mark, words, env, false, &mut |mark, name, args, env| {
            self.record(mark, name, args, env, verb == Some(name));
        });
    }

    fn record(
        &mut self,
        mark: Mark,
        name: &str,
        args: &[&str],
        env: &Environment,
        lookup_function: bool,
    ) {
        if self.calls.is_empty() {
            (self.found)(mark, name, args, env, lookup_function);
        } else {
            self.work.spend(
                LINE_WORK
                    + name.len() as u64
                    + args.iter().map(|arg| arg.len() as u64).sum::<u64>(),
            );
            if self.work.spent() {
                return;
            }
            self.pending.push(Candidate {
                mark,
                name: name.to_owned(),
                lookup_function,
                args: args.iter().map(|arg| (*arg).to_owned()).collect(),
                env: env.clone(),
            });
        }
    }

    fn call<'tree>(
        &mut self,
        body: Node<'tree>,
        prefix: &[String],
        state: &mut State<'tree>,
        report: bool,
        depth: usize,
        ambiguous: bool,
    ) {
        if let Some(active) = self
            .calls
            .iter_mut()
            .find(|active| active.body == body.id())
        {
            active.reason = Some(RECURSIVE_COMMAND);
            return;
        }
        self.calls.push(Call {
            body: body.id(),
            start: self.pending.len(),
            reason: ambiguous.then_some(AMBIGUOUS_FUNCTION),
        });
        let mut previous = HashMap::new();
        for (name, value) in prefix.iter().filter_map(|word| assignment(word)) {
            if !Environment::tracks(name) {
                continue;
            }
            previous.entry(name).or_insert_with(|| {
                (
                    state.env.entries.remove(name),
                    state.env.unknown.remove(name),
                    state.local.remove(name),
                )
            });
            state.env.set(name, value);
            state.local.insert(name.to_owned(), value.to_owned());
        }
        self.walk(body, state, true, report, depth);
        for (name, (exported, unknown, local)) in previous {
            state.env.unset_arg(name);
            if let Some(value) = exported {
                state.env.set(name, &value);
            }
            if unknown {
                state.env.invalidate(name);
            }
            state.local.remove(name);
            if let Some(value) = local {
                state.local.insert(name.to_owned(), value);
            }
        }
        let active = self.calls.pop().expect("function call frame");
        if let Some(reason) = active.reason {
            for candidate in &mut self.pending[active.start..] {
                candidate.env.shell_reason = Some(reason);
                candidate.env.opaque_args = Some(reason);
                if candidate.name.starts_with(['$', '`']) {
                    candidate.name.clear();
                }
            }
        }
        if self.calls.is_empty() {
            for Candidate {
                mark,
                name,
                lookup_function,
                args,
                env,
            } in self.pending.drain(..)
            {
                let args: Vec<_> = args.iter().map(String::as_str).collect();
                (self.found)(mark, &name, &args, &env, lookup_function);
            }
        }
    }

    fn trap(
        &mut self,
        args: &[String],
        node: Node<'_>,
        state: &mut State<'_>,
        uncertain: bool,
        report: bool,
        depth: usize,
    ) {
        let args = match args {
            [option, rest @ ..] if option == "--" => rest,
            _ => args,
        };
        let Some((handler, signals)) = args.split_first() else {
            return;
        };
        if matches!(handler.as_str(), "-p" | "-l") {
            return;
        }
        if signals.is_empty() {
            if !uncertain && exit_signal(handler) {
                state.exit_traps.clear();
            }
            return;
        }
        let reset = matches!(handler.as_str(), "" | "-");
        let mut cursor = node.walk();
        let dynamic = node
            .children_by_field_name("argument", &mut cursor)
            .find(|arg| self.word(*arg) != "--")
            .is_some_and(expands_at_registration)
            || handler == "$";
        let trap = ExitTrap {
            handler: Arc::from(handler.as_str()),
            mark: (self.mark)(node.start_position().row),
            dynamic,
        };
        let dynamic_signal = signals.iter().any(|signal| signal.contains(['$', '`']));
        if signals.iter().any(|signal| exit_signal(signal)) || dynamic_signal {
            if !uncertain && !dynamic_signal {
                state.exit_traps.clear();
            }
            if !reset && !state.exit_traps.contains(&trap) {
                state.exit_traps.push(trap.clone());
            }
        }
        if !reset
            && signals.iter().any(|signal| !exit_signal(signal))
            && self.check_trap(&trap, state, report, depth)
        {
            state.env.shell_reason = Some(OPAQUE);
        }
    }

    fn finish(&mut self, state: &State<'_>, report: bool, depth: usize) {
        if report {
            for trap in &state.exit_traps {
                self.check_trap(trap, state, true, depth);
            }
        }
    }

    fn check_trap(
        &mut self,
        trap: &ExitTrap,
        state: &State<'_>,
        report: bool,
        depth: usize,
    ) -> bool {
        let env = Environment {
            shell_reason: Some(TRAP_COMMAND),
            opaque_args: Some(TRAP_COMMAND),
            ..Environment::default()
        };
        let handler_mark = |_| trap.mark;
        let work = self.work;
        let text = self.text;
        let mut opaque = trap.dynamic;
        let mut helper_changes_settings = false;
        let mut helper_opaque = false;
        let mut found = |mark, name: &str, args: &[&str], _: &Environment, _| {
            opaque |= name.contains(['$', '`']);
            if report {
                self.record(mark, name, args, &env, false);
            }
        };
        let parsed = trap.dynamic
            || scan(
                work,
                &trap.handler,
                Environment::default(),
                &handler_mark,
                &mut |mark, name, args, env, lookup_function| {
                    let Some(bodies) = state.functions.get(name).filter(|_| lookup_function) else {
                        found(mark, name, args, env, false);
                        return;
                    };
                    for (body, mut helper) in bodies
                        .iter()
                        .filter_map(|&body| state.fork(work).map(|helper| (body, helper)))
                    {
                        helper.env = Environment::default();
                        helper.exit_traps.clear();
                        helper.exited = false;
                        Bash {
                            text,
                            work,
                            mark: &handler_mark,
                            found: &mut found,
                            calls: Vec::new(),
                            pending: Vec::new(),
                        }
                        .call(
                            body,
                            &[],
                            &mut helper,
                            true,
                            depth + 1,
                            false,
                        );
                        helper_opaque |= helper.env.shell_reason.is_some();
                        helper_changes_settings |= !helper.env.unknown.is_empty();
                    }
                },
                depth,
            );
        if report && (!parsed || opaque || helper_opaque) {
            self.record(trap.mark, "", &[], &env, false);
        }
        !parsed
            || opaque
            || helper_opaque
            || helper_changes_settings
            || mentions_tracked(&trap.handler, false).next().is_some()
    }

    fn charge_words<'word>(&self, words: impl Iterator<Item = &'word String>) -> bool {
        self.work
            .spend(LINE_WORK + words.map(|word| LINE_WORK + word.len() as u64).sum::<u64>());
        !self.work.spent()
    }

    fn expand_arrays(&self, words: &[String], state: &State<'_>) -> Vec<Vec<String>> {
        let mut expansions = vec![Vec::new()];
        for word in words {
            let Some((name, index)) = array_reference(word) else {
                for prefix in &mut expansions {
                    if !self.charge_words(std::iter::once(word)) {
                        return Vec::new();
                    }
                    prefix.push(word.clone());
                }
                continue;
            };
            let fallback = [Arc::<[String]>::from([word.clone()])];
            let candidates = state
                .arrays
                .get(name)
                .map(Vec::as_slice)
                .unwrap_or(&fallback);
            let mut next = Vec::new();
            for candidate in candidates {
                let args = index.parse::<usize>().map_or(candidate.as_ref(), |i| {
                    candidate.get(i..=i).unwrap_or_default()
                });
                for prefix in &expansions {
                    if !self.charge_words(prefix.iter().chain(args)) {
                        return Vec::new();
                    }
                    next.push(prefix.iter().chain(args).cloned().collect());
                }
            }
            expansions = next;
        }
        expansions
    }
}

fn expands_at_registration(node: Node<'_>) -> bool {
    match node.kind() {
        "simple_expansion"
        | "expansion"
        | "arithmetic_expansion"
        | "command_substitution"
        | "process_substitution" => true,
        "string" | "concatenation" => {
            let mut cursor = node.walk();
            let expands = node
                .named_children(&mut cursor)
                .any(expands_at_registration);
            expands
        }
        _ => false,
    }
}

fn exit_signal(signal: &str) -> bool {
    signal.eq_ignore_ascii_case("EXIT") || (!signal.is_empty() && signal.bytes().all(|b| b == b'0'))
}

fn array_reference(word: &str) -> Option<(&str, &str)> {
    let (name, index) = word
        .strip_prefix("${")?
        .strip_suffix('}')?
        .split_once('[')?;
    let index = index.strip_suffix(']')?;
    (!name.is_empty() && !index.is_empty()).then_some((name, index))
}
