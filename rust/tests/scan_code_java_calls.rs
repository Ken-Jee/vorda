//! Java request input passed to a class in another file: followed only when exactly one method
//! can run, and left alone otherwise.

use serde_json::Value;
use std::{collections::BTreeSet, fs, path::Path, process::Command};

fn scan(dir: &Path) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir)
        .args(["scan-code", "--json"])
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stderr)))
}

/// Scans the files and expects a finding at every line with a `CWE-` word, and nothing else.
fn check(case: &str, files: &[(&str, &str)]) -> Value {
    let temp = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (path, source) in files {
        let file = temp.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, source).unwrap();
        for (index, line) in source.lines().enumerate() {
            for cwe in line
                .split_whitespace()
                .filter(|word| word.starts_with("CWE-"))
            {
                expected.insert((path.to_string(), index as u64 + 1, cwe.to_string()));
            }
        }
    }
    let result = scan(temp.path());
    let findings = result["findings"].as_array().unwrap();
    let actual: BTreeSet<_> = findings
        .iter()
        .map(|finding| {
            (
                finding["path"].as_str().unwrap().to_string(),
                finding["line"].as_u64().unwrap(),
                finding["cwe"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(actual, expected, "{case}: {result}");
    assert_eq!(actual.len(), findings.len(), "{case}: {result}");
    assert_eq!(
        result["errors"].as_array().unwrap().len(),
        0,
        "{case}: {result}"
    );
    result
}

/// A caller in package `app` whose method body is `body`.
fn caller(imports: &str, body: &str) -> String {
    format!(
        "package app;\n{imports}\nimport javax.servlet.http.HttpServletRequest;\nimport java.sql.Statement;\npublic class App {{\n    void run(HttpServletRequest req, Statement st) throws Exception {{\n        String p = req.getParameter(\"p\");\n        {body}\n    }}\n}}\n"
    )
}

const WRAP: &str = "package lib;\nimport javax.servlet.http.*;\npublic class Wrap {\n    private HttpServletRequest request;\n    public Wrap(HttpServletRequest request) { this.request = request; }\n    public String get(String name) { return request.getParameter(name); }\n    public String cookie(String name) {\n        String value = \"\";\n        for (Cookie cookie : request.getCookies()) {\n            if (cookie.getName().equals(name)) { value = cookie.getValue(); break; }\n        }\n        return value;\n    }\n    public String fixed(String name) { return \"bar\"; }\n}\n";
const TOOL: &str = "package lib;\npublic class Tool {\n    public static String same(String v) { return clean(v); }\n    private static String clean(String v) { return v.trim(); }\n    public static String fixed(String v) { return \"bar\"; }\n    public static int number(String v) { return Integer.parseInt(v); }\n    public String own(String v) { return this.kept(v); }\n    private String kept(String v) { return v; }\n}\n";

#[test]
fn a_request_kept_by_an_object_of_another_file_is_followed() {
    for (imports, body) in [
        (
            "import lib.Wrap;",
            "Wrap w = new Wrap(req); st.execute(w.get(\"a\")); // CWE-89",
        ),
        (
            "import lib.Wrap;",
            "Wrap w = new Wrap(req); String c = w.cookie(\"a\"); st.execute(c); // CWE-89",
        ),
        (
            "import lib.Wrap;",
            "var w = new Wrap(req); st.execute(w.get(\"a\")); // CWE-89",
        ),
        (
            "import lib.Wrap;",
            "st.execute(new Wrap(req).get(\"a\")); // CWE-89",
        ),
        (
            "",
            "lib.Wrap w = new lib.Wrap(req); st.execute(w.get(\"a\")); // CWE-89",
        ),
        (
            "import lib.Wrap;",
            "Wrap w = new Wrap(req); st.execute(w.fixed(\"a\"));",
        ),
        (
            "import lib.Wrap;",
            "Wrap w = new Wrap(req); st.setMaxRows(Integer.parseInt(w.get(\"a\")));",
        ),
    ] {
        check(
            body,
            &[
                ("app/App.java", &caller(imports, body)),
                ("lib/Wrap.java", WRAP),
            ],
        );
    }
}

#[test]
fn a_static_or_instance_method_of_another_file_is_followed() {
    for (imports, body) in [
        ("import lib.Tool;", "st.execute(Tool.same(p)); // CWE-89"),
        ("", "st.execute(lib.Tool.same(p)); // CWE-89"),
        (
            "import lib.Tool;",
            "st.execute(new Tool().own(p)); // CWE-89",
        ),
        (
            "import lib.Tool;",
            "Tool tool = new Tool(); st.execute(tool.own(p)); // CWE-89",
        ),
        ("import lib.Tool;", "st.execute(Tool.fixed(p));"),
        ("import lib.Tool;", "st.execute(\"x\" + Tool.number(p));"),
        ("import lib.Tool;", "st.execute(Tool.same(\"constant\"));"),
    ] {
        check(
            body,
            &[
                ("app/App.java", &caller(imports, body)),
                ("lib/Tool.java", TOOL),
            ],
        );
    }
    let near = TOOL.replace("package lib", "package app");
    let body = "st.execute(Tool.same(p)); // CWE-89";
    check(
        "same package",
        &[
            ("app/App.java", &caller("", body)),
            ("app/Tool.java", &near),
        ],
    );
}

/// The sink can be in the other file, and the calls can go through a third one.
#[test]
fn a_sink_in_another_file_is_reported_there_once() {
    let store = "package lib;\nimport java.sql.*;\npublic class Store {\n    public static void find(Statement st, String v) throws SQLException {\n        st.execute(\"select \" + v); // CWE-89\n    }\n    public static void pass(Statement st, String v) throws SQLException { deep.Next.on(st, v); }\n}\n";
    let next = "package deep;\nimport java.sql.*;\npublic class Next {\n    public static void on(Statement st, String v) throws SQLException {\n        st.execute(v); // CWE-89\n        lib.Store.pass(st, v);\n    }\n}\n";
    let body = "Store.find(st, p); Store.find(st, p + 1); Store.pass(st, p);";
    check(
        "sinks",
        &[
            ("app/App.java", &caller("import lib.Store;", body)),
            (
                "app/Two.java",
                &caller("import lib.Store;", body).replace("class App", "class Two"),
            ),
            ("lib/Store.java", store),
            ("deep/Next.java", next),
        ],
    );
}

/// What a file reports on its own keeps its fingerprint when a caller adds a finding above it.
#[test]
fn spring_input_keeps_its_rules_in_another_file() {
    let app = r#"package app;
import java.sql.Statement;
import lib.Store;
import org.springframework.web.bind.annotation.*;
public class App {
    @GetMapping("/a/{id}/{number:[0-9]+}")
    void run(@RequestParam String text, @PathVariable String id, @PathVariable String number, Statement st) throws Exception {
        Store.byText(st, text);
        Store.byId(st, id);
        Store.byNumber(st, number);
        Store.openText(text);
        Store.openId(id);
    }
}
"#;
    // A path variable counts for SQL but not for file paths, and a checked one for neither.
    let store = r#"package lib;
import java.io.FileInputStream;
import java.sql.Statement;
public class Store {
    public static void byText(Statement st, String v) throws Exception { st.execute(v); } // CWE-89
    public static void byId(Statement st, String v) throws Exception { st.execute(v); } // CWE-89
    public static void byNumber(Statement st, String v) throws Exception { st.execute(v); }
    public static void openText(String v) throws Exception { new FileInputStream(v).close(); } // CWE-22
    public static void openId(String v) throws Exception { new FileInputStream(v).close(); }
}
"#;
    check(
        "spring",
        &[("app/App.java", app), ("lib/Store.java", store)],
    );
}

#[test]
fn a_finding_added_by_a_caller_leaves_the_others_as_they_were() {
    let store = "package lib;\nimport java.sql.*;\nimport javax.servlet.http.*;\npublic class Store {\n    public static void find(Statement st, String v) throws SQLException {\n        st.execute(v); // CWE-89\n    }\n    void own(Statement st, HttpServletRequest r) throws SQLException {\n        String v = r.getParameter(\"v\");\n        st.execute(v); // CWE-89\n    }\n}\n";
    let alone = check(
        "alone",
        &[("lib/Store.java", &store.replacen(" // CWE-89", "", 1))],
    );
    let both = check(
        "both",
        &[
            (
                "app/App.java",
                &caller("import lib.Store;", "Store.find(st, p);"),
            ),
            ("lib/Store.java", store),
        ],
    );
    let own = &alone["findings"][0];
    let findings = both["findings"].as_array().unwrap();
    assert_eq!(findings[1], *own);
    assert_ne!(findings[0]["fingerprint"], own["fingerprint"]);
}

/// Each change to the helper leaves more than one body Java could run, or a value that may no
/// longer be the one passed in.
#[test]
fn a_helper_that_leaves_doubt_is_not_followed() {
    let call = "Tool t = new Tool(p); st.execute(t.get(\"a\"));";
    let tool = |head: &str, body: &str| {
        format!("package lib;\nimport javax.servlet.http.*;\n{head} {{\n{body}\n}}\n")
    };
    let get = "public String get(String a) { return v; }";
    let kept = "private String v; public Tool(String v) { this.v = v; }";
    let good = tool("public class Tool", &format!("{kept} {get}"));
    let marked = format!("{call} // CWE-89");
    check(
        "control",
        &[
            ("app/App.java", &caller("import lib.Tool;", &marked)),
            ("lib/Tool.java", &good),
        ],
    );
    for (case, helper) in [
        ("superclass", tool("public class Tool extends Base", &format!("{kept} {get}"))),
        ("interface", tool("public class Tool implements Base", &format!("{kept} {get}"))),
        ("generic class", tool("public class Tool<T>", &format!("{kept} {get}"))),
        ("same arity overload", tool("public class Tool", &format!("{kept} {get} public String get(Object a) {{ return v; }}"))),
        ("varargs overload", tool("public class Tool", &format!("{kept} {get} public String get(String... a) {{ return v; }}"))),
        ("inherited method", tool("public class Tool extends Base", kept)),
        ("two constructors", tool("public class Tool", &format!("{kept} public Tool(Integer v) {{ }} {get}"))),
        ("this(...)", tool("public class Tool", &format!("private String v; public Tool(String v) {{ this(v, 1); }} Tool(String v, int i) {{ this.v = \"x\"; }} {get}"))),
        ("setter", tool("public class Tool", &format!("{kept} void set() {{ v = \"x\"; }} {get}"))),
        ("setter from inside", tool("public class Tool", &format!("{kept} class In {{ void set(Tool t) {{ t.v = \"x\"; }} }} {get}"))),
        ("open field", tool("public class Tool", &format!("public String v; public Tool(String v) {{ this.v = v; }} {get}"))),
        ("static field", tool("public class Tool", &format!("private static String v; public Tool(String v) {{ this.v = v; }} {get}"))),
        ("generated setter", tool("@lombok.Setter public class Tool", &format!("{kept} {get}"))),
        ("changed parameter", tool("public class Tool", &format!("private String v; public Tool(String a) {{ a = \"x\"; this.v = a; }} {get}"))),
        ("checked parameter", tool("public class Tool", &format!("private String v; public Tool(String a) {{ if (!a.matches(\"x\")) throw new RuntimeException(); this.v = a; }} {get}"))),
        ("initialiser", tool("public class Tool", &format!("private String v; {{ v = \"x\"; }} public Tool(String a) {{ v = a; }} {get}"))),
        ("shadowed field", tool("public class Tool", &format!("private String v; public Tool(String a) {{ String v; v = a; }} {get}"))),
    ] {
        check(
            case,
            &[("app/App.java", &caller("import lib.Tool;", call)), ("lib/Tool.java", &helper)],
        );
    }
}

/// The name in the caller may mean something other than the class in the other file.
#[test]
fn a_name_that_may_mean_something_else_is_not_followed() {
    let call = "st.execute(Tool.same(p));";
    let near = TOOL.replace("package lib", "package app");
    let app = |imports: &str, body: &str| caller(imports, body);
    let within = |class: &str| app("import lib.Tool;", call).replace("public class App", class);
    for (case, files) in [
        ("wildcard", vec![("app/App.java", app("import lib.*;", call)), ("lib/Tool.java", TOOL.into())]),
        ("not imported", vec![("app/App.java", app("", call)), ("lib/Tool.java", TOOL.into())]),
        ("library import", vec![("app/App.java", app("import vendor.Tool;", call)), ("lib/Tool.java", TOOL.into()), ("app/Tool.java", near.clone())]),
        ("two files", vec![("a/app/App.java", app("import lib.Tool;", call)), ("a/lib/Tool.java", TOOL.into()), ("b/lib/Tool.java", TOOL.into())]),
        ("same package elsewhere", vec![("a/app/App.java", app("", call)), ("b/app/Tool.java", near.clone())]),
        ("static import", vec![("app/App.java", app("import static vendor.Outer.Tool;", call)), ("app/Tool.java", near)]),
        ("static wildcard", vec![("app/App.java", app("import lib.Tool;\nimport static vendor.Outer.*;", call)), ("lib/Tool.java", TOOL.into())]),
        ("unknown superclass", vec![("app/App.java", within("public class App extends Base")), ("lib/Tool.java", TOOL.into())]),
        ("unknown interface", vec![("app/App.java", within("public class App implements java.util.Map")), ("lib/Tool.java", TOOL.into())]),
        ("nested class", vec![("app/App.java", app("", &format!("{call} }} static class Tool {{ static String same(String v) {{ return \"x\"; }}"))), ("app/Tool.java", TOOL.replace("package lib", "package app"))]),
        ("local class", vec![("app/App.java", app("", "class Tool { String own(String v) { return \"x\"; } } st.execute(new Tool().own(p));")), ("app/Tool.java", TOOL.replace("package lib", "package app"))]),
        ("variable", vec![("app/App.java", app("import lib.Tool;", "vendor.Other Tool = null; st.execute(Tool.same(p));")), ("lib/Tool.java", TOOL.into())]),
        ("pattern variable", vec![("app/App.java", app("import lib.Tool;", "Object o = req; if (o instanceof vendor.Other Tool) st.execute(Tool.same(p));")), ("lib/Tool.java", TOOL.into())]),
        ("variable named like a package", vec![("app/App.java", app("", "vendor.Other lib = null; st.execute(lib.Tool.same(p));")), ("lib/Tool.java", TOOL.into())]),
        ("type named like a package", vec![("app/App.java", app("", "st.execute(lib.Tool.same(p));")), ("app/lib.java", "package app;\nclass lib { }\n".into()), ("lib/Tool.java", TOOL.into())]),
        ("imported type named like a package", vec![("app/App.java", app("import other.*;", "st.execute(lib.Tool.same(p));")), ("other/lib.java", "package other;\npublic class lib { }\n".into()), ("lib/Tool.java", TOOL.into())]),
        ("static import of a method", vec![("app/App.java", app("import static lib.Tool.same;", "st.execute(same(p));")), ("lib/Tool.java", TOOL.into())]),
    ] {
        let files: Vec<_> = files.iter().map(|(path, source)| (*path, source.as_str())).collect();
        check(case, &files);
    }
}

/// The local may hold another object, or be declared as another type.
#[test]
fn an_object_that_may_be_another_one_is_not_followed() {
    for body in [
        "Wrap w = new Wrap(req); w = other(); st.execute(w.get(\"a\"));",
        "Wrap w = null; w = new Wrap(req); st.execute(w.get(\"a\"));",
        "Base w = new Wrap(req); st.execute(w.get(\"a\"));",
        "Base w = (Base) new Wrap(req); st.execute(w.get(\"a\"));",
        "Wrap w = new Wrap(req) { public String get(String a) { return \"x\"; } }; st.execute(w.get(\"a\"));",
        "Wrap w = make(req); st.execute(w.get(\"a\"));",
        "Wrap[] w = { new Wrap(req) }; st.execute(w[0].get(\"a\"));",
        "Wrap w = new Wrap(req); class In { void go(Wrap w) throws Exception { st.execute(w.get(\"a\")); } }",
        "Wrap w = new Wrap(req); Runnable r = () -> { try { st.execute(w.get(\"a\")); } catch (Exception e) { } };",
    ] {
        check(
            body,
            &[("app/App.java", &caller("import lib.Wrap;", body)), ("lib/Wrap.java", WRAP)],
        );
    }
}

/// Files that could not be read may declare the same class; calls that go in circles end.
#[test]
fn unread_files_and_circles_are_safe() {
    let temp = tempfile::tempdir().unwrap();
    let write = |path: &str, source: &str| {
        let file = temp.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, source).unwrap();
    };
    let circle = |class: &str, other: &str| {
        format!("package lib;\npublic class {class} {{ public static String go(String v) {{ return {other}.go(v) + {other}.go(v + 1); }} }}\n")
    };
    write(
        "app/App.java",
        &caller(
            "import lib.One;\nimport lib.Tool;",
            "st.execute(One.go(p)); st.execute(Tool.same(p));",
        ),
    );
    write("lib/One.java", &circle("One", "Two"));
    write("lib/Two.java", &circle("Two", "One"));
    write("lib/Tool.java", TOOL);
    write("old/Tool.java", "package lib; class Tool { not java");
    let result = scan(temp.path());
    assert_eq!(result["findings"].as_array().unwrap().len(), 0, "{result}");
    assert_eq!(result["errors"].as_array().unwrap().len(), 1, "{result}");
}

/// Helpers often exist to check or clean a value; what they return is then not certain to be
/// dangerous.
#[test]
fn a_helper_that_checks_or_cleans_is_not_followed() {
    for body in [
        "if (!v.matches(\"[a-z]+\")) throw new IllegalArgumentException(); return v;",
        "if (!v.matches(\"[a-z]+\")) return null; return v;",
        "return v.replace(\"'\", \"''\");",
        "if (java.util.List.of(\"a\", \"b\").contains(v)) return v; return \"a\";",
        "if (v.length() > 3) throw new IllegalArgumentException(); return v;",
        "for (int i = 0; i < v.length(); i++) if (!Character.isLetter(v.charAt(i))) return \"\"; return v;",
    ] {
        let helper = format!("package lib;\npublic class Safe {{ public static String of(String v) {{ {body} }} }}\n");
        check(
            body,
            &[
                ("app/App.java", &caller("import lib.Safe;", "st.execute(Safe.of(p));")),
                ("lib/Safe.java", &helper),
            ],
        );
    }
    let wraps = "package lib;\nimport java.sql.*;\npublic class Dao { public static void run(Statement st, String v) {\n try { st.execute(v); // CWE-89\n } catch (SQLException e) { throw new RuntimeException(e); } } }\n";
    check(
        "throws only when the sink fails",
        &[
            (
                "app/App.java",
                &caller("import lib.Dao;", "Dao.run(st, p);"),
            ),
            ("lib/Dao.java", wraps),
        ],
    );
}

/// A path from another file is contained by a check on the normalized path kept in a local.
#[test]
fn a_followed_path_checked_through_a_local_is_contained() {
    let helper = "package lib;\npublic class Rel { public static String of(String v) { return v.substring(1); } }\n";
    let body = |check: &str, marker: &str| {
        format!("java.nio.file.Path base = java.nio.file.Path.of(\"/srv\").normalize(); java.nio.file.Path file = java.nio.file.Path.of(\"/srv\" + Rel.of(p)){check}; if (!file.startsWith(base)) return;\n        file.toFile().delete();{marker}")
    };
    for (path, marker) in [(".normalize()", ""), (".toAbsolutePath()", " // CWE-22")] {
        check(
            path,
            &[
                (
                    "app/App.java",
                    &caller("import lib.Rel;", &body(path, marker)),
                ),
                ("lib/Rel.java", helper),
            ],
        );
    }
}

/// Objects a method makes of classes the scanner does not know leave what one file reports alone,
/// however they are stored.
#[test]
fn unknown_objects_in_a_collection_change_nothing_in_one_file() {
    for body in [
        "Map<String, Object> m = new HashMap<>(); if (p == null) m.put(\"when\", new Date()); else m.put(\"when\", new Date(0)); m.put(\"name\", p); st.execute(\"q\" + m.get(\"when\"));",
        "Map<String, Object> m = new HashMap<>(); if (p == null) m.put(\"when\", new Date()); else m.put(\"when\", new Date(0)); m.put(\"name\", p); st.execute(\"q\" + m.get(\"name\")); // CWE-89",
        "List c = new ArrayList(); c.add(\"sh\"); c.add(\"-c\"); c.add(p); switch (p.length()) { case 1: c.add(new Date(1)); break; case 2: c.add(new Date(2)); break; case 3: c.add(new Date(3)); break; case 4: c.add(new Date(4)); break; default: c.add(new Date(5)); } c.remove(3); new ProcessBuilder(c).start(); // CWE-78",
        "List c = new ArrayList(); c.add(p); while (p != null) { c.set(0, new Date()); p = null; } st.execute(\"q\" + c.get(0)); // CWE-89",
    ] {
        check(body, &[("app/App.java", &caller("import java.util.*;", body))]);
    }
}

/// Static members of another file, and the same members in the caller's own class: following these
/// calls into the other file must not report more than one file does.
#[test]
fn a_followed_call_reports_no_more_than_the_same_code_in_one_file() {
    const MEMBERS: &str = "
    static String same(String v) { return v; }
    static String[] parts(String s) { return new String[] { \"safe\", s }; }
    static String[] args(String s) { return new String[] { \"sh\", \"-c\", s }; }
    static List<String> list(String s) { return List.of(\"safe\", s); }
    static List<String> shell(String s) { return List.of(\"sh\", \"-c\", s); }
    static Map<String, String> map(String s) { Map<String, String> m = new HashMap<>(); m.put(\"a\", s); return m; }
    static StringBuilder built(String s) { return new StringBuilder(s); }
    static int number(String s) { return Integer.parseInt(s); }
    static boolean off() { return false; }
    static boolean never(String s) { return false; }
    static String html(String s) { return org.springframework.web.util.HtmlUtils.htmlEscape(s); }
    static HttpServletRequest itself(HttpServletRequest r) { return r; }
    static HttpServletRequest safe(HttpServletRequest r) { return new Safe(r); }
    static String read(HttpServletRequest r) { return r.getParameter(\"p\"); }
    static String both(HttpServletRequest r, String s) { return r.getParameter(s); }
    static String cast(Object o) { return ((HttpServletRequest) o).getParameter(\"p\"); }
    static String typed(Safe r) { return r.getParameter(\"p\"); }
    static class Safe extends HttpServletRequestWrapper {
        Safe(HttpServletRequest r) { super(r); }
        public String getParameter(String n) { return \"safe\"; }
    }
";
    const OWN: &str = "
    static class Own extends HttpServletRequestWrapper {
        Own(HttpServletRequest r) { super(r); }
        public String getParameter(String n) { return \"safe\"; }
    }
";
    let imports = "import java.util.*;\nimport javax.servlet.http.*;";
    let helper = format!("package lib;\n{imports}\npublic class H {{\n{MEMBERS}\n}}\n");
    let elsewhere = "package lib;\nimport javax.servlet.http.*;\npublic class Far extends HttpServletRequestWrapper {\n    public Far(HttpServletRequest r) { super(r); }\n    public String getParameter(String n) { return \"safe\"; }\n}\n";
    for body in [
        "st.execute(H.same(p)); // CWE-89",
        "st.execute(H.parts(p)[0]);",
        "st.execute(H.parts(p)[1]); // CWE-89",
        "String[] a = H.parts(p); st.execute(a[0]);",
        "Runtime.getRuntime().exec(H.args(p)); // CWE-78",
        "Runtime.getRuntime().exec(H.parts(p));",
        "st.execute(H.list(p).get(0));",
        "st.execute(H.list(p).get(1)); // CWE-89",
        "List<String> l = H.list(p); st.execute(l.get(0));",
        "new ProcessBuilder(H.shell(p)).start(); // CWE-78",
        "new ProcessBuilder(H.list(p)).start();",
        "st.execute(H.map(p).get(\"a\")); // CWE-89",
        "st.execute(H.built(p).toString());",
        "st.execute(\"q\" + H.number(p));",
        "if (H.off()) st.execute(H.same(p));",
        "if (H.never(p)) st.execute(H.same(p));",
        "HttpServletResponse out = null; out.getWriter().print(H.html(p));",
        "HttpServletResponse out = null; out.getWriter().print(H.same(p)); // CWE-79",
        "st.execute(H.html(p)); // CWE-89",
        "st.execute(H.itself(req).getParameter(\"p\")); // CWE-89",
        "st.execute(H.safe(req).getParameter(\"p\"));",
        "st.execute(H.read(req)); // CWE-89",
        "st.execute(H.read(H.itself(req))); // CWE-89",
        "st.execute(H.read(H.safe(req)));",
        "st.execute(H.both(H.safe(req), p));",
        "st.execute(H.read(new Own(req)));",
        "st.execute(H.both(new Own(req), p));",
        "HttpServletRequest own = new Own(req); st.execute(H.read(own));",
        "st.execute(H.cast(req)); // CWE-89",
        "st.execute(H.cast(new Own(req)));",
        "HttpServletRequest own = new Own(req); st.execute(H.cast(own));",
        "st.execute(H.typed((H.Safe) req));",
    ] {
        let app = |body: &str, members: &str| {
            caller(&format!("{imports}\nimport lib.H;"), body).replacen(
                "public class App {",
                &format!("public class App {{\n{OWN}{members}"),
                1,
            )
        };
        check(
            body,
            &[("app/App.java", &app(body, "")), ("lib/H.java", &helper)],
        );
        let twin = app(&body.replace("H.", ""), MEMBERS);
        check(&format!("one file: {body}"), &[("app/App.java", &twin)]);
    }
    // A class of a third file hides its own methods behind the request type just the same.
    for body in [
        "HttpServletRequest far = new lib.Far(req); st.execute(H.read(far));",
        "st.execute(H.both(new lib.Far(req), p));",
        "st.execute(new lib.Keep(new lib.Far(req)).get(p));",
        "st.execute(new lib.Keep(req).get(p)); // CWE-89",
    ] {
        let keep = "package lib;\nimport javax.servlet.http.*;\npublic class Keep {\n    private final HttpServletRequest r;\n    public Keep(HttpServletRequest r) { this.r = r; }\n    public String get(String n) { return r.getParameter(n); }\n}\n";
        check(
            body,
            &[
                ("app/App.java", &caller("import lib.H;", body)),
                ("lib/H.java", &helper),
                ("lib/Far.java", elsewhere),
                ("lib/Keep.java", keep),
            ],
        );
    }
}

fn write_all(files: &[(String, String)]) -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    for (path, source) in files {
        let file = temp.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, source).unwrap();
    }
    temp
}

/// The files with a note that following their calls reached a limit; no other note is allowed.
fn limited(result: &Value) -> Vec<String> {
    result["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| {
            let text = error["error"].as_str().unwrap();
            assert!(text.contains("into other files reached a limit"), "{text}");
            error["path"].as_str().unwrap().to_string()
        })
        .collect()
}

/// A repeated call is free, as it is within one file; past a limit the caller gets one note.
#[test]
fn a_limit_that_stops_the_following_is_reported_once_per_caller() {
    let same = "st.execute(Tool.same(p)); // CWE-89\n".repeat(80);
    check(
        "80 times the same call",
        &[
            ("app/App.java", &caller("import lib.Tool;", &same)),
            ("lib/Tool.java", TOOL),
        ],
    );

    let sink = |package: &str, class: &str, call: &str| {
        format!("package {package};\nimport java.sql.*;\npublic class {class} {{ public static void run(Statement st, String v) throws SQLException {{ {call} }} }}\n")
    };
    let app = |body: &str| ("app/App.java".to_string(), caller("", body));
    let calls = |count: usize| -> String {
        (0..count)
            .map(|i| format!("lib.H{i}.run(st, p);"))
            .collect()
    };
    let many = |count: usize| {
        let mut files = vec![app(&calls(count))];
        files.extend((0..20).map(|i| {
            let class = format!("H{i}");
            (
                format!("lib/{class}.java"),
                sink("lib", &class, "st.execute(v);"),
            )
        }));
        files
    };
    let chain = |length: usize| {
        let mut files = vec![app("lib.C0.run(st, p);")];
        files.extend((0..length).map(|i| {
            let class = format!("C{i}");
            let call = if i + 1 == length {
                "st.execute(v);".to_string()
            } else {
                format!("lib.C{}.run(st, v);", i + 1)
            };
            (format!("lib/{class}.java"), sink("lib", &class, &call))
        }));
        files
    };
    let varied = |count: usize| {
        let body: String = (0..count)
            .map(|i| format!("lib.H0.run(st, p + new String(\"{i}\").trim() + {i});"))
            .collect();
        let shapes: String = (0..count)
            .map(|i| format!("lib.H0.run(st, new String[] {{ p, \"{i}\" }}[0] + \"{i}\");"))
            .collect();
        vec![app(&format!("{body}{shapes}")), {
            ("lib/H0.java".into(), sink("lib", "H0", "st.execute(v);"))
        }]
    };
    for (case, files, findings, notes) in [
        ("15 helpers", many(15), 15, 0),
        ("20 helpers", many(20), 15, 1),
        ("3 deep", chain(3), 1, 0),
        ("4 deep", chain(4), 0, 1),
        ("calls that only differ in text", varied(80), 1, 0),
    ] {
        let result = scan(write_all(&files).path());
        assert_eq!(
            result["findings"].as_array().unwrap().len(),
            findings,
            "{case}: {result}"
        );
        assert_eq!(limited(&result), vec!["app/App.java"; notes], "{case}");
    }
}

/// `count` methods that each take a request and make `each` calls, given the call's number.
fn callers(
    name: &str,
    count: usize,
    each: usize,
    call: &dyn Fn(usize) -> String,
) -> (String, String) {
    let methods: String = (0..count)
        .map(|method| {
            let calls: String = (0..each).map(|at| call(method * each + at)).collect();
            format!("static void m{method}(HttpServletRequest r) {{ String p = r.getParameter(\"p\"); {calls} }}\n")
        })
        .collect();
    let source =
        format!("package lib;\nimport javax.servlet.http.*;\nclass {name} {{\n{methods}}}\n");
    (format!("lib/{name}.java"), source)
}

/// Long code behind an early return.
fn dead(name: &str, length: usize) -> (String, String) {
    let code = "x=x+1;".repeat(length);
    (
        format!("lib/{name}.java"),
        format!("package lib;\nclass {name} {{ static void a(String p) {{ int x = 0; if (true) {{ return; }} {code} }} }}\n"),
    )
}

/// Scans small files that make every followed call as costly as they can, and returns the number
/// of notes. The time allowed is far more than a debug build needs.
fn hostile(files: &[(String, String)]) -> usize {
    let dir = write_all(files);
    let start = std::time::Instant::now();
    let notes = limited(&scan(dir.path())).len();
    let took = start.elapsed();
    assert!(took.as_secs() < 30, "took {took:?}");
    notes
}

#[test]
fn a_long_helper_is_not_read_again_for_every_call() {
    let call = |_| "H.a(p);".to_string();
    let files = [
        dead("H", 10_000),
        callers("One", 94, 64, &call),
        callers("Two", 94, 64, &call),
    ];
    assert_eq!(hostile(&files), 0);
}

#[test]
fn a_helper_behind_thousands_of_classes_is_found_once() {
    let others: String = (0..14_000).map(|i| format!("class E{i} {{}}")).collect();
    let helper = format!("package lib;\n{others}\nclass H {{ static void a(String p) {{}} }}\n");
    let files = [
        ("lib/H.java".into(), helper),
        callers("One", 32, 64, &|at| format!("H.a(p + {at});")),
    ];
    assert_eq!(hostile(&files), 0);
}

#[test]
fn many_callers_of_many_large_helpers_stay_within_the_limit() {
    let each: String = (0..15).map(|i| format!("H{i}.a(p);")).collect();
    let mut files: Vec<_> = (0..20)
        .map(|i| callers(&format!("App{i}"), 1, 1, &|_| each.clone()))
        .collect();
    files.extend((0..15).map(|i| dead(&format!("H{i}"), 4_000)));
    assert_eq!(hostile(&files), 20);
}

#[test]
fn loops_entered_with_ever_new_values_stay_within_the_limit() {
    let nest = format!(
        "static void a(String p, int n) {{ {} n = n + 1; p = p + n; {} }}",
        "while (n > 0) {".repeat(6),
        "}".repeat(6)
    );
    let mut files: Vec<_> = (0..6)
        .map(|i| callers(&format!("App{i}"), 60, 30, &|at| format!("H.a(p, {at});")))
        .collect();
    files.push((
        "lib/H.java".into(),
        format!("package lib;\nclass H {{ {nest} }}\n"),
    ));
    assert_eq!(hostile(&files), 6);
}

/// A file that cannot be parsed still names the classes it declares.
#[test]
fn an_unparsed_file_blocks_every_class_it_declares() {
    let dao =
        "package lib;\npublic class Dao { public static String same(String v) { return v; } }\n";
    let app = caller("import lib.Dao;", "st.execute(Dao.same(p));");
    for (broken, findings) in [
        ("package lib; class Zed {} final class Dao { not java", 0),
        ("package lib; class Zed { not java", 1),
    ] {
        let files = [
            ("app/App.java".to_string(), app.clone()),
            ("lib/Dao.java".to_string(), dao.to_string()),
            ("old/Zed.java".to_string(), broken.to_string()),
        ];
        let result = scan(write_all(&files).path());
        assert_eq!(
            result["findings"].as_array().unwrap().len(),
            findings,
            "{result}"
        );
        assert_eq!(result["errors"].as_array().unwrap().len(), 1, "{result}");
    }
}
