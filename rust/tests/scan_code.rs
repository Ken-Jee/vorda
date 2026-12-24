use serde_json::{json, Value};
use std::{
    fs,
    io::Read,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Generous hang guard for budget tests: far above unoptimized debug runs on slow CI hosts,
/// while still failing promptly if the per-file analysis budget is removed.
const BUDGET_HANG_GUARD: Duration = Duration::from_secs(120);

fn scan(dir: &Path, args: &[&str]) -> (i32, Value) {
    let state = dir.join("state-must-stay-absent");
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir)
        .arg("--state")
        .arg(&state)
        .arg("scan-code")
        .args(args)
        .output()
        .unwrap();
    assert!(!state.exists());
    let value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stderr)));
    (output.status.code().unwrap(), value)
}

fn scan_bounded(dir: &Path, args: &[&str], limit: Duration) -> (i32, Value) {
    let state = dir.join("state-must-stay-absent");
    let mut child = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir)
        .arg("--state")
        .arg(&state)
        .arg("scan-code")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout_pipe = child.stdout.take().unwrap();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let out_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        stdout_pipe.read_to_end(&mut buf).unwrap();
        buf
    });
    let err_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        stderr_pipe.read_to_end(&mut buf).unwrap();
        buf
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_reader.join();
            let _ = err_reader.join();
            panic!(
                "vorda scan-code exceeded hang guard ({limit:?}; elapsed {:?})",
                started.elapsed()
            );
        }
        thread::sleep(Duration::from_millis(25));
    };
    let stdout = out_reader.join().unwrap();
    let stderr = err_reader.join().unwrap();
    assert!(!state.exists());
    let value = serde_json::from_slice(&stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&stderr)));
    (status.code().unwrap(), value)
}

#[test]
fn reports_java_api_and_local_flow_at_the_sink() {
    let temp = tempfile::tempdir().unwrap();
    let src = r#"import javax.crypto.Cipher;
import java.security.MessageDigest;
import java.util.Random;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.sql.Connection;
import java.nio.file.Files;
import java.nio.file.Path;
class App {
    void run(HttpServletRequest req, HttpServletResponse res, Connection db) throws Exception {
        String data = req.getParameter("input");
        String algorithm = "DES/CBC/PKCS5Padding";
        Cipher.getInstance(algorithm); // CWE-327
        MessageDigest.getInstance("MD5"); // CWE-328
        Cookie cookie = new Cookie("remember", Integer.toString(new Random().nextInt()));
        res.addCookie(cookie); // CWE-614 CWE-330
        db.prepareStatement("select name from products where name = '" + data + "'"); // CWE-89
        Files.readString(Path.of("/data").resolve(data).normalize()); // CWE-22
        new ProcessBuilder(data).start(); // CWE-78
    }
}
"#;
    fs::write(temp.path().join("App.java"), src).unwrap();
    let (code, result) = scan(temp.path(), &[".", "App.java", "--json"]);
    assert_eq!(code, 3);
    assert_eq!(result["coverage"], "partial");
    assert_eq!(result["files_scanned"], 1);
    let findings = result["findings"].as_array().unwrap();
    let mut actual: Vec<_> = findings
        .iter()
        .map(|finding| {
            assert_eq!(finding["path"], "App.java");
            (
                finding["line"].as_u64().unwrap(),
                finding["cwe"].as_str().unwrap(),
            )
        })
        .collect();
    actual.sort_unstable();
    let mut expected: Vec<_> = src
        .lines()
        .enumerate()
        .flat_map(|(index, line)| {
            line.split_whitespace()
                .filter(|word| word.starts_with("CWE-"))
                .map(move |word| (index as u64 + 1, word))
        })
        .collect();
    expected.sort_unstable();
    assert_eq!(actual, expected, "{result}");
}

#[test]
fn safe_forms_unresolved_flow_and_parse_errors_remain_partial() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(
        temp.path().join("App.java"),
        r#"
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Random;
import java.sql.Connection;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
class App {
    static class Cipher { static void getInstance(String s) {} }
    void run(HttpServletRequest req, HttpServletResponse res, Connection db) throws Exception {
        String data = req.getParameter("input");
        int id = Integer.parseInt(data);
        var query = db.prepareStatement("select name from products where name = ?");
        query.setString(1, data);
        query.executeQuery();
        Files.readString(Path.of("/data", Integer.toString(id)));
        new ProcessBuilder("printf", data).start();
        var builder = new ProcessBuilder(data);
        var aliasBuilder = builder;
        aliasBuilder.command("printf");
        builder.start();
        new ProcessBuilder("echo " + Integer.toString(id)).start();
        String value = Integer.toString(new SecureRandom().nextInt());
        var cookie = new Cookie("remember", value);
        var alias = cookie;
        alias.setSecure(true);
        res.addCookie(cookie);
        new Random().nextInt();
        Cipher.getInstance("DES");
        javax.crypto.Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        db.createStatement().executeQuery(Other.helper(data));
        String chosen = data;
        if (3 * 4 > 5) { chosen = "local"; }
        db.createStatement().executeQuery(chosen);
    }
}
"#,
    )
    .unwrap();
    fs::write(temp.path().join("Broken.java"), "class Broken { void ( ").unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 2);
    assert_eq!(result["status"], "unknown");
    assert_eq!(result["coverage"], "partial");
    assert_eq!(result["files_scanned"], 1);
    assert_eq!(result["findings"], json!([]), "{result}");
    assert_eq!(result["errors"][0]["path"], "Broken.java");
}

#[test]
fn spring_handler_parameters_are_request_input() {
    let temp = tempfile::tempdir().unwrap();
    let handler = r#"class App {
    @GetMapping("/a/{id}")
    String a(@RequestParam(value = "q", required = false) String q, @RequestHeader("X-Tag") String tag,
             @CookieValue String theme, @RequestBody String body, @PathVariable final String id,
             @RequestParam int page, @RequestParam Integer size, String plain, @Named String other,
             Statement st) throws Exception {
        st.executeQuery("select 1 where a = '" + q + "'"); // CWE-89
        st.executeQuery("select 1 where a = '" + tag + "'"); // CWE-89
        st.executeQuery("select 1 where a = '" + theme + "'"); // CWE-89
        st.executeQuery("select 1 where a = '" + id + "'"); // CWE-89
        st.executeUpdate(body); // CWE-89
        st.executeQuery("select 1 limit " + page + " offset " + size);
        st.executeQuery("select 1 where a = '" + plain + other + "'");
        new FileInputStream("/data/" + q); // CWE-22
        // By choice: a path variable is normally one URL segment, without a slash.
        new FileInputStream("/data/" + id);
        new FileInputStream("/data/" + id + q); // CWE-22
        return ping(q);
    }
    private String ping(String host) throws Exception {
        Runtime.getRuntime().exec(new String[] { "bash", "-c", "ping -c1 " + host }); // CWE-78
        return "";
    }
}
"#;
    let imports = "import java.io.FileInputStream;\nimport java.sql.Statement;\n";
    let spring = format!("{imports}import org.springframework.web.bind.annotation.*;\n{handler}");
    fs::write(temp.path().join("App.java"), &spring).unwrap();
    let (code, result) = scan(temp.path(), &["App.java", "--json"]);
    assert_eq!(code, 3);
    assert_marked(&spring, &result);

    let named = spring.replace(
        "annotation.*;",
        "annotation.RequestParam;\nimport other.PathVariable;",
    );
    fs::write(temp.path().join("App.java"), &named).unwrap();
    let (_, result) = scan(temp.path(), &["App.java", "--json"]);
    let lines: Vec<_> = result["findings"].as_array().unwrap().iter().collect();
    assert_eq!(lines.len(), 4, "only RequestParam is Spring's: {result}");

    // The same names from another package, or with no import, mean nothing.
    fs::write(temp.path().join("App.java"), format!("{imports}{handler}")).unwrap();
    let (code, result) = scan(temp.path(), &["App.java", "--json"]);
    assert_eq!((code, result["findings"].as_array().unwrap().len()), (2, 0));
}

#[test]
fn spring_input_checked_to_be_harmless_is_not_reported() {
    let temp = tempfile::tempdir().unwrap();
    let app = r#"import jakarta.validation.constraints.*;
import java.sql.Statement;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;
@Validated
@RequestMapping(path = "/v1", produces = MediaType.TEXT_PLAIN_VALUE)
class App {
    @GetMapping("/a")
    void a(Statement st, @RequestParam @Pattern(regexp = "[a-z]{1,10}", message = "bad") String id) throws Exception {
        st.executeQuery("select 1 where a = '" + id + "'");
    }
    @GetMapping("/b")
    void b(Statement st, @RequestParam @Pattern(regexp = "[a-z']{1,10}") String id) throws Exception {
        st.executeQuery("select 1 where a = '" + id + "'"); // CWE-89
    }
    @GetMapping("/c")
    void c(Statement st, @RequestParam @Pattern(regexp = ID) String id) throws Exception {
        st.executeQuery("select 1 where a = '" + id + "'"); // CWE-89
    }
    @GetMapping("/d")
    void d(Statement st, @RequestParam @Pattern(regexp = "[a-z]+", groups = Strict.class) String id) throws Exception {
        st.executeQuery("select 1 where a = '" + id + "'"); // CWE-89
    }
    @GetMapping("/e")
    private void e(Statement st, @RequestParam @Pattern(regexp = "[a-z]+") String id) throws Exception {
        st.executeQuery("select 1 where a = '" + id + "'"); // CWE-89
    }
    @Validated(Strict.class)
    @GetMapping("/f")
    void f(Statement st, @RequestParam @Pattern(regexp = "[a-z]+") String id) throws Exception {
        st.executeQuery("select 1 where a = '" + id + "'"); // CWE-89
    }
    @GetMapping("/g")
    void g(Statement st, @RequestParam @Pattern(regexp = "[a-z]+") String id, @RequestParam String other) throws Exception {
        st.executeQuery("select 1 where a = '" + id + other + "'"); // CWE-89
    }
}
"#;
    let check = |src: &str| {
        fs::write(temp.path().join("App.java"), src).unwrap();
        let (_, result) = scan(temp.path(), &["App.java", "--json"]);
        assert_eq!(result["errors"], json!([]), "{result}");
        assert_marked(src, &result);
    };
    check(app);
    check(&app.replace("jakarta.", "javax."));

    // Without a plain `@Validated` from Spring on the class, no `@Pattern` runs.
    let all_reported = app.replace("id + \"'\");\n", "id + \"'\"); // CWE-89\n");
    assert_ne!(all_reported, app);
    check(&all_reported.replace("@Validated\n@RequestMapping", "@RequestMapping"));
    check(&all_reported.replace("@Validated\n@Req", "@Validated(Strict.class)\n@Req"));
    check(&all_reported.replace("import org.springframework.validation", "import other"));
    check(&all_reported.replace("jakarta.validation", "other"));

    // The path pattern always runs, with or without `@Validated`.
    let paths = r#"import java.sql.Statement;
import org.springframework.web.bind.annotation.*;
@RequestMapping("/v1/{tenant:[a-z]+}")
class App {
    @GetMapping("/a/{id:[0-9]+}")
    void a(Statement st, @PathVariable String id, @PathVariable String tenant) throws Exception {
        st.executeQuery("select 1 where a = '" + id + tenant + "'");
    }
    @RequestMapping(value = {"/b/{user-id:\\d{1,9}}", "/b2/{user-id:[\\w-]+}/x"}, method = RequestMethod.GET)
    void b(Statement st, @PathVariable("user-id") String id) throws Exception {
        st.executeQuery("select 1 where a = '" + id + "'");
    }
    @GetMapping({"/c/{id:[0-9]+}", "/c2/{id}"})
    void c(Statement st, @PathVariable String id) throws Exception {
        st.executeQuery("select 1 where a = '" + id + "'"); // CWE-89
    }
    @GetMapping("/d/{id:.+}")
    void d(Statement st, @PathVariable String id) throws Exception {
        st.executeQuery("select 1 where a = '" + id + "'"); // CWE-89
    }
    @GetMapping("/e/{id:[0-9]+}/{name}")
    void e(Statement st, @PathVariable String name) throws Exception {
        st.executeQuery("select 1 where a = '" + name + "'"); // CWE-89
    }
    @GetMapping(BASE + "/f/{id:[0-9]+}")
    void f(Statement st, @PathVariable String id) throws Exception {
        st.executeQuery("select 1 where a = '" + id + "'"); // CWE-89
    }
    @GetMapping("/g/{id:[0-9]+}")
    void g(Statement st, @RequestParam String id) throws Exception {
        st.executeQuery("select 1 where a = '" + id + "'"); // CWE-89
    }
}
"#;
    check(paths);
}

#[test]
fn baseline_survives_line_moves_and_sarif_preserves_exact_cwe() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("My File.java");
    let src = r#"class Sample { void run() throws Exception {
    java.security.MessageDigest.getInstance("MD5");
} }"#;
    fs::write(&source, src).unwrap();
    let (code, first) = scan(temp.path(), &["--write-baseline", "base.json", "--json"]);
    assert_eq!(code, 3);
    let baseline_path = temp.path().join("base.json");
    let mut baseline: Value = serde_json::from_slice(&fs::read(&baseline_path).unwrap()).unwrap();
    baseline["accepted"][0]["reason"] = json!("Required for a legacy format");
    fs::write(&baseline_path, baseline.to_string()).unwrap();
    fs::write(&source, format!("\n\n{src}")).unwrap();
    let (code, log) = scan(temp.path(), &["--baseline", "base.json", "--sarif"]);
    assert_eq!(code, 2);
    let run = &log["runs"][0];
    assert_eq!(run["properties"]["coverage"], "partial");
    let finding = &run["results"][0];
    let rule = &run["tool"]["driver"]["rules"][finding["ruleIndex"].as_u64().unwrap() as usize];
    assert_eq!(rule["properties"]["cwe"], "CWE-328");
    assert_eq!(finding["properties"]["cwe"], "CWE-328");
    assert_eq!(finding["suppressions"][0]["status"], "accepted");
    assert_eq!(
        finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "My%20File.java"
    );
    assert_eq!(
        finding["locations"][0]["physicalLocation"]["region"]["startLine"],
        4
    );
    assert!(finding["partialFingerprints"]["vorda/v1"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    let (_, after) = scan(temp.path(), &["--json"]);
    assert_eq!(
        first["findings"][0]["fingerprint"],
        after["findings"][0]["fingerprint"]
    );
}

/// The (line, CWE) pairs marked in `src` with `CWE-n` comments must be exactly the findings.
fn assert_marked(src: &str, result: &Value) {
    let mut actual: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            (
                finding["line"].as_u64().unwrap(),
                finding["cwe"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    actual.sort_unstable();
    let mut expected: Vec<_> = src
        .lines()
        .enumerate()
        .flat_map(|(index, line)| {
            line.split_whitespace()
                .filter(|word| word.starts_with("CWE-"))
                .map(move |word| (index as u64 + 1, word.to_string()))
        })
        .collect();
    expected.sort_unstable();
    assert_eq!(actual, expected, "{result}");
}

#[test]
fn follows_loops_switches_collections_codecs_and_methods_of_the_same_file() {
    let temp = tempfile::tempdir().unwrap();
    let src = r#"import javax.servlet.http.*;
import java.sql.Statement;
import java.util.*;
class Flows {
    String same(String s) { return s; }
    String constant(String s) { return "fixed"; }
    String pick(String s) { int n = 86; if ((7 * 42) - n > 200) return "fixed"; return s; }
    class Inner { String pass(String s) { return new StringBuilder(s).reverse().toString(); } }
    void run(HttpServletRequest req, HttpServletResponse res, Statement st) throws Exception {
        String p = req.getParameter("p");
        st.execute(same(p)); // CWE-89
        st.execute(constant(p));
        st.execute(pick(p));
        st.execute(new Inner().pass(p)); // CWE-89
        st.execute(this.same(p)); // CWE-89
        String found = "none";
        for (Cookie c : req.getCookies()) {
            if (c.getName().equals("id")) { found = java.net.URLDecoder.decode(c.getValue(), "UTF-8"); break; }
        }
        st.execute(found); // CWE-89
        String looped = "x";
        Enumeration<String> names = req.getParameterNames();
        while (names.hasMoreElements()) { looped = names.nextElement(); }
        st.execute(looped); // CWE-89
        char target = "ABC".charAt(1);
        String s1 = p;
        switch (target) { case 'A': s1 = p; break; case 'B': s1 = "safe"; break; default: s1 = p; }
        st.execute(s1);
        String s2 = "safe";
        switch (target) { case 'B': s2 = p; break; default: s2 = "safe"; }
        st.execute(s2); // CWE-89
        String s3 = "safe";
        switch (p.length()) { case 1: s3 = p; break; default: break; }
        st.execute(s3); // CWE-89
        List<String> list = new ArrayList<String>();
        list.add("safe"); list.add(p); list.add("more");
        list.remove(0);
        st.execute(list.get(1));
        st.execute(list.get(0)); // CWE-89
        Map<String, Object> map = new HashMap<String, Object>();
        map.put("a", "safe"); map.put("b", p);
        st.execute((String) map.get("a"));
        st.execute((String) map.get("b")); // CWE-89
        String decoded = new String(org.apache.commons.codec.binary.Base64.decodeBase64(org.apache.commons.codec.binary.Base64.encodeBase64(p.getBytes())));
        st.execute(decoded); // CWE-89
        String escaped = org.springframework.web.util.HtmlUtils.htmlEscape(p);
        res.getWriter().println(escaped);
        st.execute(escaped); // CWE-89
        res.getWriter().printf("%s", p); // CWE-79
        res.getWriter().write("<p>" + p.replace("a", "b") + "</p>"); // CWE-79
        res.getWriter().println(org.owasp.esapi.ESAPI.encoder().encodeForHTML(p));
        List<String> args = new ArrayList<String>();
        if (System.getProperty("os.name").startsWith("Windows")) { args.add("cmd.exe"); args.add("/c"); } else { args.add("sh"); args.add("-c"); }
        args.add("echo " + p);
        new ProcessBuilder(args).start(); // CWE-78
        List<String> plain = new ArrayList<String>();
        plain.add("echo"); plain.add(p);
        new ProcessBuilder(plain).start();
        Runtime.getRuntime().exec(new String[] {"ls"}, new String[] {"X=" + p}); // CWE-78
        java.nio.file.Path base = java.nio.file.Paths.get("/srv");
        java.nio.file.Files.readString(base.resolve(p)); // CWE-22
        java.nio.file.Path wanted = base.resolve(p);
        if (!wanted.normalize().startsWith(base)) { return; }
        java.nio.file.Files.readString(wanted.normalize());
    }
}
"#;
    fs::write(temp.path().join("Flows.java"), src).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 3);
    assert_marked(src, &result);
    let xss = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|hit| hit["rule"] == "java-xss")
        .unwrap();
    assert!(xss["message"]
        .as_str()
        .unwrap()
        .contains("Escape the text for HTML"));
}

#[test]
fn contained_paths_and_constant_list_elements_do_not_fire() {
    let temp = tempfile::tempdir().unwrap();
    let src = r#"import javax.servlet.http.*;
import java.io.File;
import java.io.FileInputStream;
import java.nio.file.*;
import java.sql.Connection;
import java.sql.Statement;
import java.util.*;
class Guards {
    void paths(HttpServletRequest req, Path filePath, File dir) throws Exception {
        Path full = filePath;
        full = full.resolve(req.getPathInfo());
        if (!(full.normalize().startsWith(filePath))) { return; }
        new FileInputStream(full.normalize().toFile());
        Path a = filePath.resolve(req.getParameter("a"));
        if (!a.toAbsolutePath().normalize().startsWith(filePath)) throw new SecurityException("outside");
        Files.readString(a);
        Path b = filePath.resolve(req.getParameter("b"));
        if (b.toRealPath().startsWith(filePath)) { Files.readString(b); }
        Files.readString(b); // CWE-22
        File f = new File(dir, req.getParameter("f"));
        if (!f.getCanonicalPath().startsWith(dir.getCanonicalPath())) { return; }
        new FileInputStream(f);
        File g = new File(dir, req.getParameter("g"));
        if (g.getCanonicalFile().toPath().startsWith(dir.toPath())) { new FileInputStream(g); }
        else { new FileInputStream(g); // CWE-22
        }
        Path raw = filePath.resolve(req.getParameter("raw"));
        if (!raw.startsWith(filePath)) { return; }
        Files.readString(raw); // CWE-22
        Path logged = filePath.resolve(req.getParameter("logged"));
        if (!logged.normalize().startsWith(filePath)) { System.out.println("outside"); }
        Files.readString(logged.normalize()); // CWE-22
        Path other = filePath.resolve(req.getParameter("other"));
        Path checked = filePath.resolve("fixed");
        if (!checked.normalize().startsWith(filePath)) { return; }
        Files.readString(other); // CWE-22
        Path called = filePath.resolve(req.getParameter("called"));
        if (!called.normalize().endsWith(filePath)) { return; }
        Files.readString(called); // CWE-22
        Path t1 = filePath.resolve(req.getParameter("t1"));
        if (!t1.normalize().startsWith(req.getParameter("base"))) { return; }
        Files.readString(t1); // CWE-22
        Path t2 = filePath.resolve(req.getParameter("t2"));
        if (!t2.normalize().startsWith(t2)) { return; }
        Files.readString(t2); // CWE-22
        Path t3 = filePath.resolve(req.getParameter("t3"));
        if (!t3.normalize().startsWith(t3.getParent())) { return; }
        Files.readString(t3); // CWE-22
        Path userBase = Paths.get(req.getParameter("ub"));
        Path t4 = filePath.resolve(req.getParameter("t4"));
        if (!t4.normalize().startsWith(userBase)) { return; }
        Files.readString(t4); // CWE-22
        Path t5 = filePath.resolve(req.getParameter("t5"));
        if (!t5.normalize().startsWith(filePath.resolve("static"))) { return; }
        Files.readString(t5);
    }
    void lists(HttpServletRequest req, Connection c, Statement st, int n) throws Exception {
        String p = req.getParameter("p");
        List<String> l = Arrays.asList("safe", p);
        String bar = l.get(0);
        c.createStatement().execute("select * from t where n = '" + bar + "'");
        List<String> m = List.of("safe", p);
        st.executeQuery("select * from t where n = '" + m.get(0) + "'");
        st.executeQuery("select * from t where n = '" + Arrays.asList("safe", p).get(0) + "'");
        java.util.List<String> q = java.util.Arrays.asList("safe", "other", p);
        st.execute(q.get(1));
        for (String item : Arrays.asList("safe", p)) { st.execute(item); // CWE-89
        }
        Map<String, String[]> params = req.getParameterMap();
        st.execute(params.get("x")[0]); // CWE-89
        st.execute("select '" + p + "'"); // CWE-89
        st.execute(List.of(p).get(0)); // CWE-89
        st.execute(Arrays.asList("safe", p).get(1)); // CWE-89
        for (int i = 0; i < l.size(); i++) { st.execute(l.get(i)); } // CWE-89
        int w = 0;
        while (w < l.size()) { st.execute(l.get(w)); w++; } // CWE-89
        String[] arr = {"safe", p};
        for (int i = 0; i < arr.length; i++) { st.execute(arr[i]); } // CWE-89
        List<String> fixed = List.of("a", "b");
        for (int i = 0; i < fixed.size(); i++) { st.execute(fixed.get(i)); }
        String[] constants = {"a", "b"};
        for (int i = 0; i < constants.length; i++) { st.execute(constants[i]); }
        List<String> both = Arrays.asList(p, p);
        st.execute(both.get(0)); // CWE-89
        st.execute(l.get(n)); // CWE-89
        st.execute(List.of("a", "b").get(n));
        String[] arr = {"safe", p};
        st.execute(arr[0]);
        st.execute(arr[1]); // CWE-89
        st.execute(arr[n]); // CWE-89
        String[] fixed = {"a", "b"};
        st.execute(fixed[n]);
        List<String> ids = Arrays.asList(req.getParameterValues("id"));
        st.execute("select * from t where id = '" + ids.get(1) + "'"); // CWE-89
        st.execute(ids.get(0)); // CWE-89
        List<String> csv = List.of(req.getParameter("csv").split(","));
        st.execute("select * from t where id = '" + csv.get(2) + "'"); // CWE-89
        String[] parts = {"safe", p};
        List<String> pl = Arrays.asList(parts);
        st.execute(pl.get(1)); // CWE-89
        st.execute(pl.get(0));
    }
    void cookies(HttpServletResponse res, String token, boolean ok) {
        Cookie gone = new Cookie("sid", "");
        gone.setMaxAge(0);
        res.addCookie(gone);
        Cookie nulled = new Cookie("sid", null);
        res.addCookie(nulled);
        Cookie expired = new Cookie("sid", token);
        expired.setMaxAge(0);
        res.addCookie(expired);
        Cookie emptied = new Cookie("sid", token);
        emptied.setValue("");
        res.addCookie(emptied);
        Cookie live = new Cookie("sid", token);
        res.addCookie(live); // CWE-614
        Cookie revived = new Cookie("sid", "");
        revived.setValue(token);
        res.addCookie(revived); // CWE-614
        Cookie kept = new Cookie("sid", token);
        kept.setMaxAge(0);
        kept.setMaxAge(3600);
        res.addCookie(kept); // CWE-614
        Cookie maybe = new Cookie("sid", token);
        if (ok) { maybe.setMaxAge(0); }
        res.addCookie(maybe); // CWE-614
    }
}
"#;
    fs::write(temp.path().join("Guards.java"), src).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 3);
    assert_marked(src, &result);
}

#[test]
fn cookie_facts_go_stale_in_loops_and_lambdas_and_c_style_arrays_keep_positions() {
    let temp = tempfile::tempdir().unwrap();
    let src = r#"import javax.servlet.http.*;
import java.sql.Statement;
import java.util.*;
class Stale {
    void loops(HttpServletResponse res, String token, List<String> tokens, Iterator<String> it) {
        String prev = "";
        for (String t : tokens) {
            res.addCookie(new Cookie("last", prev)); // CWE-614
            prev = t;
        }
        int age = 0;
        for (String t : tokens) {
            Cookie c = new Cookie("s", t);
            c.setMaxAge(age);
            res.addCookie(c); // CWE-614
            age = 3600;
        }
        boolean first = true;
        for (String t : tokens) {
            Cookie c = new Cookie("s", t);
            if (first) { c.setMaxAge(0); }
            res.addCookie(c); // CWE-614
            first = false;
        }
        Cookie inLoop = new Cookie("sid", "");
        for (String t : tokens) { inLoop.setValue(t); }
        res.addCookie(inLoop); // CWE-614
        Cookie cw = new Cookie("sid", "");
        while (it.hasNext()) {
            res.addCookie(cw); // CWE-614
            cw.setValue(token);
        }
        Cookie d = new Cookie("sid", "x");
        d.setMaxAge(0);
        while (it.hasNext()) {
            res.addCookie(d); // CWE-614
            d.setMaxAge(3600);
        }
        for (String name : tokens) {
            Cookie gone = new Cookie(name, "");
            gone.setMaxAge(0);
            res.addCookie(gone);
        }
        Cookie before = new Cookie("sid", null);
        for (String t : tokens) { before.setValue(null); }
        res.addCookie(before);
    }
    void lambdas(HttpServletResponse res, String token, Optional<String> opt) {
        Cookie lam = new Cookie("sid", "");
        opt.ifPresent(v -> lam.setValue(v));
        res.addCookie(lam); // CWE-614
        Cookie mref = new Cookie("sid", "");
        opt.ifPresent(mref::setValue);
        res.addCookie(mref); // CWE-614
        Cookie anon = new Cookie("sid", "");
        Runnable r = new Runnable() { public void run() { anon.setValue(token); } };
        r.run();
        res.addCookie(anon); // CWE-614
        Cookie age = new Cookie("sid", token);
        age.setMaxAge(0);
        Runnable later = () -> age.setMaxAge(3600);
        later.run();
        res.addCookie(age); // CWE-614
    }
    void values(HttpServletResponse res, String token, boolean ok) {
        Cookie fixed = new Cookie("sid", "abc");
        res.addCookie(fixed); // CWE-614
        Cookie maybe = new Cookie("sid", token);
        if (ok) { maybe.setValue(""); }
        res.addCookie(maybe); // CWE-614
    }
    void arrays(HttpServletRequest req, Statement st) throws Exception {
        String p = req.getParameter("p");
        String cs[] = {"safe", p};
        List<String> l = Arrays.asList(cs);
        st.execute(l.get(1)); // CWE-89
        st.execute(l.get(0));
        String ids[] = req.getParameterValues("id");
        st.execute(Arrays.asList(ids).get(1)); // CWE-89
        List<String> inner = Arrays.asList("safe", p);
        List<List<String>> outer = List.of(inner);
        st.execute(outer.get(0).toString()); // CWE-89
    }
}
"#;
    fs::write(temp.path().join("Stale.java"), src).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 3);
    assert_marked(src, &result);
}

#[test]
fn shells_file_checks_and_array_elements_are_told_apart() {
    let temp = tempfile::tempdir().unwrap();
    let src = r#"import javax.servlet.http.*;
import java.io.File;
import java.sql.Statement;
class Shells {
    void run(HttpServletRequest req, File dir, Statement st, int n) throws Exception {
        String p = req.getParameter("p");
        new ProcessBuilder("sh", "-c", "echo " + p).start(); // CWE-78
        new ProcessBuilder("bash", "-c", p).start(); // CWE-78
        new ProcessBuilder("/bin/zsh", "-c", p).start(); // CWE-78
        new ProcessBuilder("cmd.exe", "/c", "dir " + p).start(); // CWE-78
        new ProcessBuilder("CMD", "/C", p).start(); // CWE-78
        new ProcessBuilder("powershell", "-Command", p).start(); // CWE-78
        new ProcessBuilder("echo", p).start();
        new ProcessBuilder("sh", "-x", p).start();
        new ProcessBuilder("sh", "-c", "ls").start();
        new ProcessBuilder("ssh", "-c", p).start();
        Runtime.getRuntime().exec(new String[] {"sh", "-c", p}); // CWE-78
        Runtime.getRuntime().exec(new String[] {"ls", p});
        new File(dir, p).exists(); // CWE-22
        new File(dir, p).delete(); // CWE-22
        new File(dir, p).isFile(); // CWE-22
        new File(dir, p).mkdirs(); // CWE-22
        new File(dir, "fixed").exists();
        new File(dir, p).getName();
        String[] values = {p, "safe"};
        st.execute(values[1]);
        st.execute(values[0]); // CWE-89
        String[] copy = values;
        st.execute(copy[1]);
    }
}
"#;
    fs::write(temp.path().join("Shells.java"), src).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 3);
    let mut actual: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            (
                finding["line"].as_u64().unwrap(),
                finding["cwe"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    actual.sort_unstable();
    let mut expected: Vec<_> = src
        .lines()
        .enumerate()
        .flat_map(|(index, line)| {
            line.split_whitespace()
                .filter(|word| word.starts_with("CWE-"))
                .map(move |word| (index as u64 + 1, word.to_string()))
        })
        .collect();
    expected.sort_unstable();
    assert_eq!(actual, expected, "{result}");
}

#[test]
fn ldap_filters_and_xpath_queries_built_from_request_data() {
    let temp = tempfile::tempdir().unwrap();
    let src = r#"import javax.servlet.http.*;
import javax.naming.directory.*;
import javax.xml.xpath.*;
import javax.naming.ldap.*;
import org.owasp.esapi.ESAPI;
import org.springframework.ldap.core.LdapOperations;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.ldap.support.LdapEncoder;
import org.springframework.web.util.HtmlUtils;
class Lookup {
    void directory(HttpServletRequest req, SearchControls sc, Attributes attrs, DirContext ctx, LdapContext lc) throws Exception {
        String p = req.getParameter("p");
        InitialDirContext idc = (InitialDirContext) ctx;
        String filter = "(&(objectclass=person)(uid=" + p + "))";
        idc.search("ou=users", filter, sc); // CWE-90
        idc.search("ou=users", filter, new Object[] {"x"}, sc); // CWE-90
        ctx.search("ou=users", "(uid=" + p + ")", sc); // CWE-90
        lc.search("ou=users", filter, sc); // CWE-90
        new InitialDirContext().search("ou=users", filter, sc); // CWE-90
        new javax.naming.ldap.InitialLdapContext().search("ou=users", filter, sc); // CWE-90
        ctx.search("ou=users", byName(p), sc); // CWE-90
        ctx.search("ou=users", "(uid=" + HtmlUtils.htmlEscape(p) + ")", sc); // CWE-90
        ctx.search("ou=users", byName("admin"), sc);
        ctx.search("ou=users", "(uid=" + ESAPI.encoder().encodeForLDAP(p) + ")", sc);
        ctx.search("ou=users", "(uid=" + LdapEncoder.filterEncode(p) + ")", sc);
        ctx.search("ou=users", "(id=" + Integer.parseInt(p) + ")", sc);
        idc.search("ou=users", "(uid={0})", new Object[] {p}, sc);
        idc.search("ou=users", "(uid=fixed)", sc);
        idc.search("ou=users", "(uid=fixed)", new SearchControls(2, 0, 0, new String[] {p}, false, false));
        idc.search(p, attrs);
        Object raw = p;
        idc.search("ou=users", (Attributes) raw);
        idc.search("ou=users", attrs, new String[] {p});
    }
    String byName(String name) { return "(cn=" + name + ")"; }
    void spring(HttpServletRequest req, LdapTemplate ldap, LdapOperations ops) {
        String p = req.getParameter("p");
        ldap.search("ou=users", "(cn=" + p + ")", (Object) null); // CWE-90
        ldap.searchForObject("ou=users", "(cn=" + p + ")", (Object) null); // CWE-90
        ops.search("ou=users", "(cn=" + p + ")", (Object) null); // CWE-90
        ldap.search("ou=users", "(cn=admin)", (Object) null);
    }
    void xml(HttpServletRequest req, org.w3c.dom.Document doc) throws Exception {
        String p = req.getParameter("p");
        XPath xp = XPathFactory.newInstance().newXPath();
        String expression = "/Employees/Employee[@emplid='" + p + "']";
        xp.evaluate(expression, doc); // CWE-643
        xp.compile(expression).evaluate(doc); // CWE-643
        XPathFactory.newInstance().newXPath().evaluate(expression, doc); // CWE-643
        xp.evaluateExpression(expression, doc); // CWE-643
        xp.evaluate("/E", new org.xml.sax.InputSource(new java.io.StringReader(p)));
        Object raw = p;
        xp.evaluate("/E", raw);
        xp.evaluate("/E[@id='" + ESAPI.encoder().encodeForXPath(p) + "']", doc);
        xp.setXPathVariableResolver(name -> p);
        xp.compile("/Employees/Employee[@emplid=$id]").evaluate(doc);
        String safe = "fixed";
        xp.evaluate("/E[@id='" + safe + "']", doc);
    }
}
"#;
    fs::write(temp.path().join("Lookup.java"), src).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 3);
    assert_marked(src, &result);
    for (rule, text) in [
        ("java-ldap-injection", "directory (LDAP) search filter"),
        ("java-xpath-injection", "XPath query"),
    ] {
        let hit = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|hit| hit["rule"] == rule)
            .unwrap();
        assert!(hit["message"].as_str().unwrap().contains(text), "{result}");
    }
}

#[test]
fn file_writers_numeric_overloads_and_loop_indexes_do_not_fire() {
    let temp = tempfile::tempdir().unwrap();
    let src = r#"import javax.servlet.http.*;
import java.io.*;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.*;
import org.owasp.esapi.ESAPI;
import org.springframework.web.util.HtmlUtils;
class Mixed {
    void run(HttpServletRequest req, HttpServletResponse resp, Statement st) throws Exception {
        String p = req.getParameter("p");
        PrintWriter file = new PrintWriter(new FileWriter("audit.log"));
        file.println(p);
        StringWriter sw = new StringWriter();
        PrintWriter buf = new PrintWriter(sw);
        buf.print(p);
        PrintWriter out = resp.getWriter();
        out.println(p); // CWE-79
        render(resp.getWriter(), p);
        query(st, p);
        List<String> l = new ArrayList<>();
        l.add("safe");
        l.add(p);
        for (int i = 0; i < 2; i++) { st.execute(l.get(i)); } // CWE-89
        int w = 0;
        while (w < 2) { st.execute(l.get(w)); w++; } // CWE-89
        st.execute(l.get(0));
        // A number or boolean constant still picks the branch in the method it is passed to.
        out.print(clean(p, true));
        out.print(clean(p, false)); // CWE-79
        out.print(mode(p, 0));
        out.print(mode(p, 1)); // CWE-79
        st.execute(pick(p, 1));
        st.execute(pick(p, 2)); // CWE-89
        out.print(viaFlag(p, false));
        out.print(viaFlag(p, true)); // CWE-79
    }
    // Reading a map or list with request input only picks among what it holds.
    void lookups(HttpServletRequest req, HttpServletResponse resp, Statement st, Connection conn, String which) throws Exception {
        PrintWriter out = resp.getWriter();
        Map<String, String> columns = new HashMap<>();
        columns.put("name", "u.name");
        columns.put("date", "u.created");
        String column = columns.get(req.getParameter("sort"));
        String second = columns.get(req.getParameter("then"));
        st.executeQuery("select * from users u order by " + column + ", " + second);
        String third = columns.getOrDefault(req.getParameter("last"), "u.id");
        st.executeQuery("select * from users u order by " + third);
        out.print("<p>sorted by " + columns.get("name") + "</p>");
        st.executeQuery("select * from users u order by " + columns.getOrDefault(req.getParameter("last"), req.getParameter("d"))); // CWE-89
        Map<String, String> tables = new HashMap<>();
        tables.put("u", "users");
        for (String key : req.getParameterValues("t")) {
            String table = tables.get(key);
            if (table != null) { st.executeQuery("select count(*) from " + table); }
        }
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("name", req.getParameter("name"));
        fields.put("email", req.getParameter("email"));
        StringBuilder sql = new StringBuilder("update users set ");
        for (String name : fields.keySet()) { sql.append(name).append(" = ?, "); }
        PreparedStatement ps = conn.prepareStatement(sql.toString());
        for (String heading : fields.keySet()) { out.print("<th>" + heading + "</th>"); }
        for (String cell : fields.values()) { out.print("<td>" + cell + "</td>"); } // CWE-79
        Map<String, String> m = new HashMap<>();
        m.put("table", "users");
        m.put("filter", req.getParameter("filter"));
        String seen = m.get(which);
        st.execute("select * from " + m.get("table"));
        st.execute("select * from users where " + m.get("filter")); // CWE-89
        List<String> allowed = new ArrayList<>();
        allowed.add("users");
        allowed.remove(req.getParameter("w"));
        st.executeQuery("select count(*) from " + allowed.get(0));
        Map<String, String> echo = new HashMap<>();
        String wanted = req.getParameter("w");
        echo.put(wanted, wanted);
        st.execute(echo.get("x")); // CWE-89
    }
    private String clean(String s, boolean html) { if (html) { return ESAPI.encoder().encodeForHTML(s); } return s; }
    private String mode(String s, int m) { switch (m) { case 0: return HtmlUtils.htmlEscape(s); default: return s; } }
    private String pick(String s, int which) { if (which == 1) { return "constant"; } return s; }
    private String viaFlag(String s, boolean raw) { return raw ? s : ESAPI.encoder().encodeForHTML(s); }
    private void render(PrintWriter w, String s) { w.print(org.owasp.esapi.ESAPI.encoder().encodeForHTML(s)); }
    private void render(PrintWriter w, int n) { w.print(n); }
    private void query(Statement st, String s) throws Exception { st.execute(s); } // CWE-89
    private void query(Statement st, long n) throws Exception { st.execute("select " + n); }
}
"#;
    fs::write(temp.path().join("Mixed.java"), src).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 3);
    assert_marked(src, &result);
}

#[test]
fn deeply_nested_loops_end_quickly_as_partly_checked() {
    let temp = tempfile::tempdir().unwrap();
    let loops: String = (0..40)
        .map(|i| format!("        for (int i{i} = 0; i{i} < n; i{i}++)\n"))
        .collect();
    let src = format!(
        "import javax.servlet.http.*;\nimport java.sql.Statement;\nclass Deep {{\n    void run(HttpServletRequest req, Statement st, int n) throws Exception {{\n        String p = req.getParameter(\"p\");\n        st.execute(p);\n        String x = \"\";\n{loops}        {{ st.execute(x); x = x + p; }}\n    }}\n}}\n"
    );
    fs::write(temp.path().join("Deep.java"), &src).unwrap();
    let (code, result) = scan_bounded(temp.path(), &["--json"], BUDGET_HANG_GUARD);
    assert_eq!(code, 3);
    assert!(result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["line"] == 6));
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{result}");
    assert_eq!(errors[0]["path"], "Deep.java");
    assert!(errors[0]["error"]
        .as_str()
        .unwrap()
        .contains("line 4 has too many nested loops"));
}

/// The 12 nested loops of `heavy` use up a member's loop budget; callers that would analyse it
/// again with new values must not multiply the time.
fn many_callers(class: &str, callers: usize, same_values: bool) -> String {
    let loops: String = (0..12)
        .map(|i| format!("        for (int i{i} = 0; i{i} < n; i{i}++)\n"))
        .collect();
    let body: String = (0..40)
        .map(|i| format!("            x = x + p + \"{i}\";\n"))
        .collect();
    let calls: String = (0..callers)
        .map(|i| {
            let tag = if same_values { "t".to_string() } else { format!("t{i}") };
            format!("    void c{i}(HttpServletRequest req, Statement st, int n) throws Exception {{ heavy(req, st, n, \"{tag}\"); }}\n")
        })
        .collect();
    format!(
        "import javax.servlet.http.*;\nimport java.sql.Statement;\nclass {class} {{\n    void heavy(HttpServletRequest req, Statement st, int n, String tag) throws Exception {{\n        String p = req.getParameter(tag);\n        String x = \"\";\n{loops}        {{\n{body}            st.execute(x);\n        }}\n    }}\n{calls}}}\n"
    )
}

/// `heavy` runs one call with `width` arguments inside 12 nested loops: one statement whose
/// evaluation alone costs as much as a small file.
fn wide_statement(class: &str, width: usize, callers: usize) -> String {
    let loops: String = (0..12)
        .map(|i| format!("        for (int i{i} = 0; i{i} < n; i{i}++)\n"))
        .collect();
    let arguments = vec!["p"; width].join(", ");
    let calls: String = (0..callers)
        .map(|i| format!("    void c{i}(HttpServletRequest req, Statement st, int n) throws Exception {{ heavy(req, st, n, \"t{i}\"); }}\n"))
        .collect();
    format!(
        "import javax.servlet.http.*;\nimport java.sql.Statement;\nclass {class} {{\n    void heavy(HttpServletRequest req, Statement st, int n, String tag) throws Exception {{\n        String p = req.getParameter(tag);\n{loops}        st.execute(String.join(\",\", {arguments}));\n    }}\n{calls}}}\n"
    )
}

/// `heavy` declares `count` locals before 12 nested loops around an `if`, so every pass copies
/// and joins a large state.
fn many_locals(class: &str, count: usize, callers: usize) -> String {
    let locals: String = (0..count)
        .map(|i| format!("        String v{i} = p;\n"))
        .collect();
    let loops: String = (0..12)
        .map(|i| format!("        for (int i{i} = 0; i{i} < n; i{i}++)\n"))
        .collect();
    let calls: String = (0..callers)
        .map(|i| format!("    void c{i}(HttpServletRequest req, Statement st, int n) throws Exception {{ heavy(req, st, n, \"t{i}\"); }}\n"))
        .collect();
    format!(
        "import javax.servlet.http.*;\nimport java.sql.Statement;\nclass {class} {{\n    void heavy(HttpServletRequest req, Statement st, int n, String tag) throws Exception {{\n        String p = req.getParameter(tag);\n        String x = \"\";\n{locals}{loops}        if (n > i0) {{ x = x + p; }}\n        st.execute(x);\n    }}\n{calls}}}\n"
    )
}

#[test]
fn work_is_bounded_per_file_and_spent_members_are_listed() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(
        temp.path().join("Same.java"),
        many_callers("Same", 200, true),
    )
    .unwrap();
    fs::write(
        temp.path().join("Varied.java"),
        many_callers("Varied", 200, false),
    )
    .unwrap();
    // One statement or one state can be wide enough to cost as much as a file on every pass.
    fs::write(
        temp.path().join("Wide.java"),
        wide_statement("Wide", 3000, 60),
    )
    .unwrap();
    fs::write(
        temp.path().join("Locals.java"),
        many_locals("Locals", 8000, 100),
    )
    .unwrap();
    let (code, result) = scan_bounded(temp.path(), &["--json"], BUDGET_HANG_GUARD);
    assert_eq!(code, 3, "{result}");
    let errors = result["errors"].as_array().unwrap();
    for (path, callers) in [
        ("Same.java", 200),
        ("Varied.java", 200),
        ("Wide.java", 60),
        ("Locals.java", 100),
    ] {
        let listed: Vec<&str> = errors
            .iter()
            .filter(|error| error["path"] == path)
            .map(|error| error["error"].as_str().unwrap())
            .collect();
        // `heavy` and each of its callers.
        assert_eq!(listed.len(), callers + 1, "{path}: {listed:?}");
        assert!(listed
            .iter()
            .all(|error| error.ends_with("it was only partly checked")));
        assert!(
            listed
                .iter()
                .any(|error| error.contains("after this file used up its analysis budget")),
            "{path}: {listed:?}"
        );
    }
    let and_dir = tempfile::tempdir().unwrap();
    let decls: String = (0..8000)
        .map(|i| format!("v{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let loops6: String = (0..6)
        .map(|i| format!("        for (int i{i} = 0; i{i} < n; i{i}++)\n"))
        .collect();
    let ands = "        b = c && d;\n".repeat(2000);
    fs::write(
        and_dir.path().join("And.java"),
        format!(
            "class And {{\n    void heavy(int n, boolean c, boolean d) {{\n        String {decls};\n        boolean b = false;\n{loops6}        {{\n{ands}        }}\n    }}\n}}\n"
        ),
    )
    .unwrap();
    let (code, result) = scan_bounded(and_dir.path(), &["--json"], BUDGET_HANG_GUARD);
    assert_eq!(code, 2, "{result}");
    let listed = result["errors"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "{result}");
    assert!(
        listed[0]["error"]
            .as_str()
            .unwrap()
            .contains("after this file used up its analysis budget"),
        "{result}"
    );
}

/// Every expression or control-flow form that copies and joins the whole state (`&&`/`||`, `?:`,
/// each `switch` case, each `catch` clause, `break` and `continue`) charges the file budget by
/// the state's size, so a wide state stops promptly as partly checked.
#[test]
fn expression_and_handler_state_copies_charge_the_file_budget() {
    let decls: String = (0..4000)
        .map(|i| format!("v{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let loops5: String = (0..5)
        .map(|i| format!("        for (int i{i} = 0; i{i} < n; i{i}++)\n"))
        .collect();
    let loops8: String = (0..8)
        .map(|i| format!("        for (int i{i} = 0; i{i} < n; i{i}++)\n"))
        .collect();
    let and_body = "        b = c && d;\n".repeat(60);
    let tern_body = "        x = c ? x : \"a\";\n".repeat(60);
    let switch_cases: String = (0..60).map(|i| format!("case {i}: return;")).collect();
    let catch_clauses: String = (0..60).map(|i| format!("catch (E{i} e) {{}}")).collect();
    let cases = [
        (
            "And.java",
            format!(
                "class And {{\n    void run(int n, boolean c, boolean d) {{\n        String {decls};\n        boolean b = false;\n{loops5}        {{\n{and_body}        }}\n    }}\n}}\n"
            ),
        ),
        (
            "Ternary.java",
            format!(
                "class Ternary {{\n    void run(int n, boolean c) {{\n        String {decls};\n        String x = \"\";\n{loops5}        {{\n{tern_body}        }}\n    }}\n}}\n"
            ),
        ),
        (
            "Switch.java",
            format!(
                "class Switch {{\n    void run(int n, int k) {{\n        String {decls};\n{loops5}        switch (k) {{{switch_cases}}}\n    }}\n}}\n"
            ),
        ),
        (
            "Catch.java",
            format!(
                "class Catch {{\n    void run(int n) {{\n        String {decls};\n{loops5}        try {{}} {catch_clauses}\n    }}\n}}\n"
            ),
        ),
        (
            "Break.java",
            format!(
                "class Break {{\n    void run(int n, boolean c) {{\n        String {decls};\n{loops8}        for (int j = 0; j < n; j++) {{ if (c) break; }}\n    }}\n}}\n"
            ),
        ),
        (
            "Continue.java",
            format!(
                "class Continue {{\n    void run(int n, boolean c) {{\n        String {decls};\n{loops8}        for (int j = 0; j < n; j++) {{ if (c) continue; }}\n    }}\n}}\n"
            ),
        ),
    ];
    let temp = tempfile::tempdir().unwrap();
    for (name, src) in cases {
        let dir = temp.path().join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(name), src).unwrap();
        let (code, result) = scan_bounded(&dir, &["--json"], BUDGET_HANG_GUARD);
        assert_eq!(code, 2, "{name}: {result}");
        let errors = result["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1, "{name}: {result}");
        assert!(
            errors[0]["error"]
                .as_str()
                .unwrap()
                .contains("after this file used up its analysis budget"),
            "{name}: {result}"
        );
    }
}

/// A result cut short because one member had spent its budget must not be handed to a later
/// member that still has budget to analyse the call in full.
#[test]
fn a_result_cut_short_by_one_members_budget_is_not_reused_by_another() {
    let temp = tempfile::tempdir().unwrap();
    let calls: String = (0..63)
        .map(|i| format!("        s += id(\"{i:02}\");\n"))
        .collect();
    let calls_src = format!(
        "import javax.servlet.http.*;\nimport java.sql.Statement;\nclass Calls {{\n    void a(HttpServletRequest req, Statement st) throws Exception {{\n        String s = \"\";\n{calls}        st.execute(wrap(req.getParameter(\"p\")));\n    }}\n    void b(HttpServletRequest req, Statement st) throws Exception {{\n        st.execute(wrap(req.getParameter(\"p\"))); // CWE-89\n    }}\n    String id(String s) {{ return s; }}\n    String wrap(String s) {{ return id(s); }}\n}}\n"
    );
    let loops: String = (0..13)
        .map(|i| format!("        for (int i{i} = 0; i{i} < n; i{i}++)\n"))
        .collect();
    let loops_src = format!(
        "import javax.servlet.http.*;\nimport java.sql.Statement;\nclass Order {{\n    void a(HttpServletRequest req, Statement st, int n) throws Exception {{\n        String x = \"\";\n{loops}        {{ x = x + n; }}\n        h(st, req.getParameter(\"p\"));\n    }}\n    void b(HttpServletRequest req, Statement st) throws Exception {{\n        h(st, req.getParameter(\"p\"));\n    }}\n    void h(Statement st, String v) throws Exception {{\n        for (int i = 0; i < 3; i++)\n            st.execute(v); // CWE-89\n    }}\n}}\n"
    );
    for (name, src, reason) in [
        ("Calls.java", &calls_src, "calls too many methods"),
        ("Order.java", &loops_src, "too many nested loops"),
    ] {
        let dir = temp.path().join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(name), src).unwrap();
        let (code, result) = scan(&dir, &["--json"]);
        assert_eq!(code, 3, "{result}");
        assert_marked(src, &result);
        // Only `a`, which spent its own budget, is listed.
        let errors = result["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1, "{result}");
        let error = errors[0]["error"].as_str().unwrap();
        assert!(
            error.starts_with("Code starting at line 4 ") && error.contains(reason),
            "{error}"
        );
    }
}

/// A call answered below a recursive caller, where the recursion was refused, is analysed again
/// below another caller with the same values, where it can be followed.
#[test]
fn a_call_refused_as_recursion_in_one_place_is_followed_in_another() {
    let temp = tempfile::tempdir().unwrap();
    let src = "import javax.servlet.http.*;\nimport java.sql.Statement;\nclass Rec {\n    void a(HttpServletRequest req, Statement st) throws Exception {\n        r(st, req.getParameter(\"p\"), false);\n        g(st, req.getParameter(\"p\"));\n    }\n    void r(Statement st, String s, boolean run) throws Exception {\n        if (run) st.execute(s); // CWE-89\n        h(st, s);\n    }\n    void g(Statement st, String s) throws Exception { h(st, s); }\n    void h(Statement st, String s) throws Exception { r(st, s, true); }\n}\n";
    fs::write(temp.path().join("Rec.java"), src).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 3, "{result}");
    assert_marked(src, &result);
}

/// A call already followed with the same values counts once against the 64, so a later new
/// call is still followed, and a remembered call is still answered after the limit is reached.
#[test]
fn a_repeated_call_counts_once_and_is_answered_after_the_limit() {
    let temp = tempfile::tempdir().unwrap();
    let calls: String = (0..62)
        .map(|i| format!("        s += id(\"{i:02}\");\n"))
        .collect();
    let repeats = "        s += id(\"00\");\n".repeat(100);
    let src = format!(
        "import javax.servlet.http.*;\nimport java.sql.Statement;\nclass Once {{\n    void run(HttpServletRequest req, Statement st) throws Exception {{\n        String p = req.getParameter(\"p\");\n        String s = id(p);\n{calls}{repeats}        sink(st, p);\n        st.execute(id(p)); // CWE-89\n    }}\n    private String id(String s) {{ return s; }}\n    private void sink(Statement st, String s) throws Exception {{\n        st.execute(s); // CWE-89\n    }}\n}}\n"
    );
    fs::write(temp.path().join("Once.java"), &src).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 3, "{result}");
    assert_marked(&src, &result);
    assert_eq!(result["errors"].as_array().unwrap().len(), 0, "{result}");
}

#[test]
fn a_member_that_calls_too_many_methods_is_listed_as_partly_checked() {
    let temp = tempfile::tempdir().unwrap();
    let calls: String = (0..64)
        .map(|i| format!("        s += id(\"{i:02}\");\n"))
        .collect();
    let src = format!(
        "import javax.servlet.http.*;\nimport java.sql.Statement;\nclass Many {{\n    void run(HttpServletRequest req, Statement st) throws Exception {{\n        String p = req.getParameter(\"p\");\n        st.execute(id(p)); // CWE-89\n        String s = \"\";\n{calls}        st.execute(s);\n        sink(st, p);\n    }}\n    private String id(String s) {{ return s; }}\n    private void sink(Statement st, String s) throws Exception {{ st.execute(s); }}\n}}\n"
    );
    fs::write(temp.path().join("Many.java"), &src).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 3);
    assert_marked(&src, &result);
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{result}");
    assert_eq!(
        errors[0]["error"],
        "Code starting at line 4 calls too many methods of this file to follow them all; it was only partly checked"
    );
}
