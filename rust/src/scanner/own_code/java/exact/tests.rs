//! What is kept of a file until all files have been read, for sources that repeat long names.

use super::{Name, Packages, Project, Reach, MAX_TYPES, MAX_WANTED};
use crate::scanner::own_code::java::{analyze, Report};
use std::{collections::HashSet, path::Path};
use tree_sitter::Parser;

fn report(source: &str) -> Report {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(!tree.root_node().has_error());
    analyze(source, tree.root_node())
}

/// `count` calls, 60 to a method, that each pass request input.
fn calls(count: usize, call: impl Fn(usize) -> String) -> String {
    let methods: String = (0..count.div_ceil(60))
        .map(|method| {
            let calls: String = (method * 60..count.min((method + 1) * 60))
                .map(&call)
                .collect();
            format!("void m{method}(HttpServletRequest r) {{ String p = r.getParameter(\"p\"); {calls} }}\n")
        })
        .collect();
    format!("class A {{\n{methods}}}\n")
}

fn wildcards(count: usize, length: usize) -> String {
    let long = "x".repeat(length);
    let imports: String = (0..count)
        .map(|at| format!("import {long}.a{at}.*;\n"))
        .collect();
    format!("package a;\nimport javax.servlet.http.*;\n{imports}")
}

/// The bytes kept until the second pass, counting a shared text once.
fn kept(report: &Report) -> usize {
    let Packages { own, wildcards, .. } = &report.packages;
    let packages = own.len() + wildcards.iter().map(String::len).sum::<usize>();
    let mut shared = HashSet::new();
    let wanted: usize = report
        .wanted
        .iter()
        .map(|name| {
            let class = shared.insert(name.class.as_ptr()) || name.reach != Reach::Import;
            size_of::<Name>() + name.method.0.len() + usize::from(class) * name.class.len()
        })
        .sum();
    let mut project = Project::default();
    project.add(Path::new("A.java"), own, &report.types);
    let texts = [&project.names, &project.packages];
    let texts: usize = texts
        .into_iter()
        .flatten()
        .map(|(text, _)| size_of::<(String, usize)>() + text.len())
        .sum();
    let types = project.types.len() * size_of::<((usize, usize), Option<usize>)>();
    packages + wanted + texts + types
}

#[test]
fn long_names_are_neither_copied_for_every_call_nor_followed() {
    let long = "y".repeat(200_000);
    let same = format!("package {long};\nimport javax.servlet.http.*;\n");
    let import = format!("package a;\nimport javax.servlet.http.*;\nimport {long}.D;\n");
    let qualified = |at| format!("b.C{at}.m(p);");
    for (case, source) in [
        (
            "wildcard imports",
            wildcards(63, 4_000) + &calls(2_400, qualified),
        ),
        ("package", same + &calls(3_600, |at| format!("C{at}.m(p);"))),
        (
            "import",
            import + &calls(3_600, |at| format!("D.m{at}(p);")),
        ),
        (
            "one call",
            wildcards(1, 10) + &calls(1, |_| format!("{long}.C.m(p);")),
        ),
    ] {
        let report = report(&source);
        assert!(report.limited, "{case}");
        assert!(report.wanted.is_empty(), "{case}");
        assert!(kept(&report) <= source.len(), "{case}: {}", kept(&report));
    }
    // A call without request input is not worth a note.
    let source = same_package_call(&long);
    assert!(!report(&source).limited);
}

fn same_package_call(package: &str) -> String {
    format!("package {package};\nclass A {{ void m(String p) {{ C.m(p); }} }}\n")
}

#[test]
fn a_package_is_kept_once_for_all_classes_and_calls_of_a_file() {
    let classes: String = (0..8_000).map(|at| format!("class E{at} {{}}")).collect();
    let package = "y".repeat(200_000);
    let source = format!("package {package};\n{classes}");
    let report_of_classes = report(&source);
    assert_eq!(report_of_classes.types.len(), 8_000);
    let bytes = kept(&report_of_classes);
    assert!(bytes <= 4 * source.len(), "{bytes}");

    // 30 packages that are short enough together to look each call up in.
    let source = wildcards(30, 25) + &calls(2_400, |at| format!("b.C{at}.m(p);"));
    let report = report(&source);
    assert!(!report.limited);
    assert_eq!(report.wanted.len(), 2_400);
    let bytes = kept(&report);
    assert!(bytes <= 8 * source.len(), "{bytes}");
}

#[test]
fn one_file_asks_for_a_limited_number_of_classes() {
    let source = wildcards(0, 0) + &calls(9_000, |at| format!("C{at}.m(p);"));
    let report = report(&source);
    assert!(report.limited);
    assert!(report.wanted.len() > 4_000);
    assert!(kept(&report) < MAX_WANTED);
}

#[test]
fn objects_and_nested_methods_are_remembered_up_to_a_limit() {
    let objects = |count: usize| {
        let object = format!("new H({}).m();", vec!["p"; 250].join(","));
        let source = format!(
            "import javax.servlet.http.*;\nclass A {{ void m(HttpServletRequest r) {{ String p = r.getParameter(\"p\"); {} }} }}",
            object.repeat(count)
        );
        report(&source).limited
    };
    assert!(!objects(60));
    assert!(objects(70));

    // Every one of these methods writes to all names written in the ones inside it, in code that
    // is never reached and so costs no work.
    let nested = |names: usize| {
        let writes: String = (0..names).map(|at| format!("v{at}=1;")).collect();
        let inner = (0..14).fold(writes, |inner, at| {
            format!("class C{at} {{ void c(HttpServletRequest r) {{ T.m(r); if (true) {{ return; }} {inner} }} }}")
        });
        let calls: String = (0..14).map(|at| format!("new C{at}().c(r);")).collect();
        let source = format!(
            "import javax.servlet.http.*;\nclass A {{ void m(HttpServletRequest r) {{ {calls} }} {inner} }}"
        );
        report(&source).limited
    };
    assert!(!nested(100));
    assert!(nested(11_000));
}

#[test]
fn no_class_is_certain_once_types_were_left_out() {
    let mut project = Project::default();
    let long = "x".repeat(1 << 20);
    for at in 0..MAX_TYPES >> 20 {
        assert!(!project.is_full(), "{at}");
        project.add(Path::new("A.java"), "a", &[format!("{long}{at}")]);
    }
    assert!(project.is_full());
    let names = project.names.len();
    project.add(Path::new("B.java"), "a", &["B".into()]);
    project.add_unread(Path::new("C.java"), "class D {");
    assert_eq!((project.names.len(), project.unread.len()), (names, 0));
}
