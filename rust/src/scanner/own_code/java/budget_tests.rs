use super::{analyze_with_budget, Collection, Exit, Partial, State, Value, INLINE_BUDGET};
use tree_sitter::Parser;

// Use a small allowance so the tests can exercise both sides of the limit without
// depending on machine speed or constructing enormous files.
fn unchecked(body: &str, helpers: &str, steps: usize) -> Vec<(usize, Partial)> {
    let source =
        format!("class Example {{\nvoid run(boolean b, String lock) {{ {body} }}\n{helpers}\n}}");
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(&source, None).unwrap();
    assert!(!tree.root_node().has_error(), "{source}");
    analyze_with_budget(&source, tree.root_node(), steps).unchecked
}

fn names() -> String {
    (0..96)
        .map(|i| format!("v{i}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[test]
fn repeated_declarations_cost_one_step_per_name_even_without_initializers() {
    for ty in [
        "String",
        "int",
        "boolean",
        "final long",
        "double",
        "Object",
        "String[]",
        "java.util.List<String>",
        "char",
        "byte[]",
    ] {
        let body = format!("while (b) {{ {ty} {}; }}", names());
        assert_eq!(unchecked(&body, "", 150), [(2, Partial::File)], "{ty}");
        assert!(unchecked(&body, "", 250).is_empty(), "{ty}");
    }
}

fn check_resets(reset: &str) {
    let body = format!("String {}; {}", names(), reset.repeat(12));
    assert_eq!(unchecked(&body, "", 150), [(2, Partial::File)], "{reset}");
    assert!(unchecked(&body, "", 200).is_empty(), "{reset}");
}

#[test]
fn labels_pay_for_invalidating_visible_locals() {
    for statement in [
        ";",
        "{}",
        "if (b) {}",
        "while (b) {}",
        "do {} while (b);",
        "for (; b;) {}",
        "switch (1) {}",
        "{ break here; }",
        "synchronized (this) {}",
        "{ int x; }",
    ] {
        check_resets(&format!("here: {statement}"));
    }
}

#[test]
fn synchronized_blocks_pay_for_invalidating_visible_locals() {
    for lock in [
        "this",
        "(this)",
        "Example.class",
        "new Object()",
        "getClass()",
        "lock",
        "(Object) lock",
        "lock.intern()",
        "b ? lock : this",
        "java.lang.String.class",
    ] {
        check_resets(&format!("synchronized ({lock}) {{}}"));
    }
}

#[test]
fn a_failed_reset_on_the_last_statement_reports_the_member() {
    // Enough for all 96 names and the label, but too little to clear the locals.
    let body = format!("String {}; last: ;", names());
    assert_eq!(unchecked(&body, "", 102), [(2, Partial::File)]);
}

#[test]
fn copying_empty_collections_still_costs_work() {
    let mut state = State::default();
    for i in 0..32 {
        state.collections.insert(i, Collection::List(vec![vec![]]));
        state.collections.insert(i + 32, Collection::Map(vec![]));
    }
    assert!(state.size() >= 64);
}

#[test]
fn each_overload_body_uses_a_call_slot() {
    let helpers = "void id(String s) {} void id(Object o) {} void one(String s) {}";
    let calls: String = (0..INLINE_BUDGET - 2)
        .map(|i| format!("one(\"{i}\");"))
        .collect();
    let fits = format!("{calls}id(\"x\");");
    assert!(unchecked(&fits, helpers, 2000).is_empty());
    let over = format!("{calls}one(\"more\");id(\"x\");");
    assert_eq!(unchecked(&over, helpers, 2000), [(2, Partial::Calls)]);
}

#[test]
fn jump_targets_keep_only_the_scopes_visible_at_the_exit() {
    for is_loop in [true, false] {
        let mut state = State::default();
        state.scopes.push(Default::default());
        state.declare("outer", Value::default());
        let mut target = Exit::new(is_loop, &state);
        state.scopes.push(Default::default());
        state.declare("local", Value::default());
        target.record(&state);
        let saved = target.joined.unwrap();
        assert!(saved.lookup("outer").is_some());
        assert!(saved.lookup("local").is_none());
    }
}

#[test]
fn overload_lookup_charges_for_parameters_only_on_cache_misses() {
    let helpers: String = [
        "int", "long", "double", "float", "Integer", "Number", "Object", "String", "Byte", "Long",
    ]
    .iter()
    .map(|ty| format!("void pick(String key, {ty} n) {{}}"))
    .collect();
    let repeated = "pick(\"same\", 1);".repeat(6);
    assert!(unchecked(&repeated, &helpers, 150).is_empty());

    let distinct: String = (0..6).map(|i| format!("pick(\"{i}\", 1);")).collect();
    assert_eq!(
        unchecked(&distinct, &helpers, 150).first(),
        Some(&(2, Partial::File))
    );
}
