use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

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
    String helper(String s) { return s; }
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
        db.createStatement().executeQuery(helper(data));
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

#[test]
fn contained_paths_and_constant_list_elements_do_not_fire() {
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
    assert_findings_match_markers("Guards.java", src);
}

/// Scans `src` alone and checks that it reports exactly the CWEs written in its comments, on
/// those lines.
fn assert_findings_match_markers(name: &str, src: &str) {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join(name), src).unwrap();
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
fn cookie_facts_go_stale_in_loops_and_lambdas_and_c_style_arrays_keep_positions() {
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
    assert_findings_match_markers("Stale.java", src);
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
