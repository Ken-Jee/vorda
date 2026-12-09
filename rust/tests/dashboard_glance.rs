// The dashboard at a glance: the headline's urgency split, the
// riskiest fix first, project rows that name packages, one line per advisory with aliases
// folded, a layout that keeps every tab and title readable at phone width, and the start line.
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Command, Stdio},
};
use vorda::{
    store::Store,
    surfaces::dashboard::{data, start_line, views},
};

fn host() -> String {
    vorda::store::hostname().unwrap()
}

/// A walked scan of `roots`, so the dashboard knows each project root; findings are added after.
fn scan(state: &Path, roots: &[&Path]) -> Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command
        .arg("--state")
        .arg(state)
        .args(["scan", "--offline", "--json"]);
    for root in roots {
        fs::create_dir_all(root).unwrap();
        command.arg("--root").arg(root);
    }
    let output = command.output().unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn finding(
    lockfile: &Path,
    scope: &Value,
    name: &str,
    version: &str,
    advisory: &str,
    aliases: &[&str],
    level: &str,
    kev: bool,
    fixed: &str,
    epss: f64,
) -> serde_json::Map<String, Value> {
    json!({
        "key":format!("{advisory}:{name}@{version}:{}", lockfile.display()),"host":host(),
        "scan_scope":scope,"advisory":advisory,"aliases":aliases,"kev":kev,"epss":epss,
        "fixed":[fixed],"title":format!("{advisory} in {name}"),
        "package":{"name":name,"version":version,"ecosystem":"npm","path":lockfile,"scope":"reachable-unknown"},
        "priority":{"level":level}
    })
    .as_object()
    .unwrap()
    .clone()
}

/// nodejs-goof in miniature: an alphabetically first low-risk plugin, a known exploited jquery,
/// one advisory on two loader-utils versions, and a lodash flaw saved under both its GHSA and
/// its CVE number.
fn goof(state: &Path, root: &Path) {
    let scope = scan(state, &[root])["scan_scope"].clone();
    let lock = root.join("package-lock.json");
    let rows = vec![
        finding(
            &lock,
            &scope,
            "@snyk/cocoapods",
            "1.0.0",
            "GHSA-aaaa-bbbb-cccc",
            &[],
            "low",
            false,
            "1.0.1",
            0.0,
        ),
        finding(
            &lock,
            &scope,
            "jquery",
            "2.2.4",
            "CVE-2020-11023",
            &["GHSA-jpcq-cgw6-v4j6"],
            "critical",
            true,
            "3.5.0",
            0.3,
        ),
        finding(
            &lock,
            &scope,
            "jquery",
            "2.2.4",
            "GHSA-6c3j-c64m-qhgq",
            &["CVE-2019-11358"],
            "high",
            false,
            "3.4.0",
            0.2,
        ),
        finding(
            &lock,
            &scope,
            "loader-utils",
            "1.2.3",
            "CVE-2022-37601",
            &["GHSA-76p3-8jx3-jpfq"],
            "critical",
            false,
            "1.4.1",
            0.01,
        ),
        finding(
            &lock,
            &scope,
            "loader-utils",
            "2.0.0",
            "CVE-2022-37601",
            &["GHSA-76p3-8jx3-jpfq"],
            "critical",
            false,
            "2.0.3",
            0.01,
        ),
        finding(
            &lock,
            &scope,
            "lodash",
            "4.17.4",
            "GHSA-jf85-cpcp-j695",
            &["CVE-2019-10744"],
            "critical",
            false,
            "4.17.12",
            0.5,
        ),
        finding(
            &lock,
            &scope,
            "lodash",
            "4.17.4",
            "CVE-2019-10744",
            &["GHSA-jf85-cpcp-j695", "SNYK-JS-LODASH-450202"],
            "critical",
            false,
            "4.17.12",
            0.5,
        ),
    ];
    Store::open(state)
        .unwrap()
        .reconcile(&rows, &Default::default(), &[])
        .unwrap();
}

/// The text a person reads in `html`: tags dropped, whitespace folded, the host and folder
/// written as HOST and ROOT so the snapshot holds on any machine.
fn text(html: &str, root: &Path) -> String {
    let html = regex::Regex::new(r"(?s)<style.*?</style>|<script.*?</script>|<svg.*?</svg>")
        .unwrap()
        .replace_all(html, "");
    let html = regex::Regex::new(r"<(div|a|h1|h2|p|dt|dd|br|summary|section)[ >/]")
        .unwrap()
        .replace_all(&html, "\n$0");
    let plain = regex::Regex::new(r"<[^>]+>")
        .unwrap()
        .replace_all(&html, " ");
    let plain = plain
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace(&root.display().to_string(), "ROOT")
        .replace(&host(), "HOST");
    let space = regex::Regex::new(r"[ \t]+").unwrap();
    plain
        .lines()
        .map(|l| space.replace_all(l.trim(), " ").into_owned())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

/// Compares with tests/snapshots/dashboard/NAME.txt; VORDA_UPDATE_SNAPSHOTS=1 rewrites it.
fn compare(name: &str, text: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots/dashboard")
        .join(format!("{name}.txt"));
    if std::env::var_os("VORDA_UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        return;
    }
    let expected = fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(expected, text, "{name} differs from its snapshot");
}

/// The part of `html` from the first `start` up to the next `end`.
fn between<'a>(html: &'a str, start: &str, end: &str) -> &'a str {
    let from = html
        .find(start)
        .unwrap_or_else(|| panic!("{start} in {html}"));
    let rest = &html[from..];
    &rest[..rest.find(end).unwrap_or(rest.len())]
}

#[test]
fn overview_headline_splits_by_urgency_and_leads_with_the_riskiest_fix() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("nodejs-goof");
    goof(&t.path().join("state"), &root);
    let s = data::snapshot(&t.path().join("state"), vorda::store::now(), None).unwrap();
    let home = views::overview_screen(&s);
    let head = between(&home, "<h1>", "</p>");
    assert!(head.contains("7 findings need attention"), "{head}");
    // Known exploited first, then the scan summary's severity words in order; no zero counts.
    assert!(
        head.contains("1 known exploited, 5 critical, 1 high, 1 low."),
        "{head}"
    );
    assert!(
        !head.contains("medium") && !head.contains("unrated"),
        "{head}"
    );
    // jquery is known exploited: its fix leads, never the alphabetically first plugin.
    let action = between(&home, "class=\"action-row\"", "</a>");
    assert!(
        action.contains("Update jquery to 3.5.0 in package-lock.json, and 3 more"),
        "{action}"
    );
    assert!(!action.contains("@snyk/cocoapods"), "{action}");
    let overview = between(&home, "<div class=\"header-row\">", "Scan coverage");
    compare("overview", &text(overview, &root));
}

#[test]
fn findings_rows_name_packages_and_fixes_and_the_detail_shows_each_advisory_once() {
    let t = tempfile::tempdir().unwrap();
    let (state, root) = (t.path().join("state"), t.path().join("nodejs-goof"));
    goof(&state, &root);
    let s = data::snapshot(&state, vorda::store::now(), None).unwrap();
    let issue = &s["issues"][0];
    let page = views::render(
        &s,
        "findings",
        issue["id"].as_str().unwrap(),
        "all",
        "",
        "",
        false,
    )
    .unwrap();
    // The tab counts known exploited findings as the headline does, not the group's 7.
    assert!(
        page.contains("Known exploited<span class=\"n\">1</span>"),
        "{page}"
    );
    let row = between(&page, "<a class=\"listrow", "</a>");
    assert!(
        row.contains(&format!(
            "jquery 2.2.4 → 3.5.0, 1 known exploited; lodash 4.17.4 → 4.17.12; and 2 more packages · {}",
            host()
        )),
        "{row}"
    );
    assert!(!row.contains("CVE-") && !row.contains("GHSA-"), "{row}");
    let detail = between(&page, "<section class=\"panel sidecard\">", "</section>");
    let lines = between(detail, "<dt>Advisory</dt>", "</dd>");
    // One advisory on two versions, and one flaw under two names, each read once.
    for id in [
        "CVE-2022-37601",
        "CVE-2019-10744",
        "CVE-2020-11023",
        "CVE-2019-11358",
    ] {
        assert_eq!(lines.matches(id).count(), 1, "{id} in {lines}");
    }
    assert_eq!(lines.matches("<br>").count(), 4, "five advisories: {lines}");
    assert!(
        lines.contains("loader-utils 1.2.3, loader-utils 2.0.0"),
        "{lines}"
    );
    assert!(
        lines.contains(
            "CVE-2020-11023</span> · <span class=\"crit\">Known exploited</span> · Critical"
        ),
        "{lines}"
    );
    // Other databases' names sit folded, never in the advisory lines.
    let aliases = between(detail, "<details class=\"aliases\">", "</details>");
    assert!(
        aliases.contains("<summary>Show 5 aliases</summary>"),
        "{aliases}"
    );
    for id in [
        "GHSA-jf85-cpcp-j695",
        "SNYK-JS-LODASH-450202",
        "GHSA-76p3-8jx3-jpfq",
    ] {
        assert!(
            aliases.contains(id) && !lines.contains(id),
            "{id}: {detail}"
        );
    }
    let mut both = text(
        between(&page, "<nav class=\"subnav\">", "</section>"),
        &root,
    );
    both.push_str("---\n");
    both.push_str(&text(detail, &root));
    compare("findings", &both);
}

#[test]
fn a_lockfile_below_its_scan_root_is_named_from_the_root() {
    let t = tempfile::tempdir().unwrap();
    let (state, root) = (t.path().join("state"), t.path().join("terragoat"));
    let scope = scan(&state, &[&root])["scan_scope"].clone();
    let deep = root.join("a/b/c/sub/package-lock.json");
    let rows = vec![
        finding(
            &root.join("package-lock.json"),
            &scope,
            "top",
            "1.0.0",
            "CVE-2000-0001",
            &[],
            "high",
            false,
            "1.0.1",
            0.0,
        ),
        finding(
            &root.join("packages/sub/package-lock.json"),
            &scope,
            "mid",
            "1.0.0",
            "CVE-2000-0002",
            &[],
            "high",
            false,
            "1.0.1",
            0.0,
        ),
        finding(
            &deep,
            &scope,
            "deep",
            "1.0.0",
            "CVE-2000-0003",
            &[],
            "high",
            false,
            "1.0.1",
            0.0,
        ),
    ];
    Store::open(&state)
        .unwrap()
        .reconcile(&rows, &Default::default(), &[])
        .unwrap();
    let s = data::snapshot(&state, vorda::store::now(), None).unwrap();
    let titles: Vec<&str> = s["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["title"].as_str())
        .collect();
    for want in [
        "terragoat uses 1 library with known flaws",
        "terragoat/packages/sub uses 1 library with known flaws",
        "terragoat/…/c/sub uses 1 library with known flaws",
    ] {
        assert!(titles.contains(&want), "{want}: {titles:?}");
    }
}

#[test]
fn at_phone_width_every_tab_stays_visible_and_rows_stack() {
    let page = views::page("findings", "Findings", "", "n", "");
    let phone = between(&page, "@media (max-width:599px){.subnav", "</style>");
    // The tab bar wraps instead of scrolling its last tabs out of sight.
    assert!(phone.contains(".subnav{flex-wrap:wrap"), "{phone}");
    assert!(phone.contains("overflow-x:visible"), "{phone}");
    // A row puts its signal under the title, so the title gets the full width.
    assert!(
        phone.contains(".listrow{display:grid;grid-template-columns:33px minmax(0,1fr) 16px"),
        "{phone}"
    );
    assert!(
        phone.contains(".listrow .side{grid-column:2;grid-row:2;max-width:none"),
        "{phone}"
    );
}

#[test]
fn start_line_reads_as_a_sentence_at_a_terminal_and_a_bare_url_otherwise() {
    assert_eq!(
        start_line("127.0.0.1", 7780, "", true),
        "Vorda dashboard: http://127.0.0.1:7780/ (Ctrl+C to stop)"
    );
    assert_eq!(
        start_line("[::1]", 7780, "t0k", true),
        "Vorda dashboard: http://[::1]:7780/?token=t0k (Ctrl+C to stop)"
    );
    // Scripts read the URL; the token never goes to a log.
    assert_eq!(
        start_line("127.0.0.1", 7780, "", false),
        "http://127.0.0.1:7780/"
    );
    assert_eq!(
        start_line("127.0.0.1", 7780, "t0k", false),
        "http://127.0.0.1:7780/"
    );
}

/// The real binary, piped: the first line is the bare URL, and that URL serves the dashboard.
/// HOME is the scan root, so a project in it is named without the home folder's own name.
#[test]
fn piped_dashboard_prints_the_bare_url_that_serves_the_page() {
    let t = tempfile::tempdir().unwrap();
    let (state, home) = (t.path().join("state"), t.path().join("home"));
    let scope = scan(&state, &[&home])["scan_scope"].clone();
    let lock = home.join("repos/app/package-lock.json");
    Store::open(&state)
        .unwrap()
        .reconcile(
            &[finding(
                &lock,
                &scope,
                "jquery",
                "2.2.4",
                "CVE-2020-11023",
                &[],
                "critical",
                true,
                "3.5.0",
                0.0,
            )],
            &Default::default(),
            &[],
        )
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(&state)
        .args(["dashboard", "--port", "0"])
        .env("HOME", &home)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut first = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut first)
        .unwrap();
    let url = first.trim_end().to_string();
    let port = url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.strip_suffix('/'))
        .unwrap_or_else(|| panic!("bare URL, got {first:?}"));
    let mut socket =
        std::net::TcpStream::connect(("127.0.0.1", port.parse::<u16>().unwrap())).unwrap();
    write!(
        socket,
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut body = String::new();
    socket.read_to_string(&mut body).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    assert!(body.starts_with("HTTP/1.1 200"), "{body}");
    assert!(
        body.contains("repos/app uses 1 library with known flaws"),
        "{body}"
    );
    assert!(!body.contains("home/repos/app"), "{body}");
}

/// The real binary on a pseudo-terminal (util-linux `script`): one sentence with the URL and
/// how to stop it.
#[test]
fn dashboard_at_a_terminal_says_what_it_is_and_how_to_stop_it() {
    let t = tempfile::tempdir().unwrap();
    let line = shell_words::join([
        "timeout",
        "3",
        env!("CARGO_BIN_EXE_vorda"),
        "--state",
        t.path().to_str().unwrap(),
        "dashboard",
        "--port",
        "0",
    ]);
    let output = Command::new("script")
        .args(["-qefc", &line, "/dev/null"])
        .stdin(Stdio::null())
        .output()
        .expect("util-linux script runs the command on a pseudo-terminal");
    let shown = String::from_utf8_lossy(&output.stdout).replace('\r', "");
    let first = shown.lines().next().unwrap_or_default();
    let rest = first
        .strip_prefix("Vorda dashboard: http://127.0.0.1:")
        .unwrap_or_else(|| panic!("{shown:?}"));
    assert!(rest.ends_with("/ (Ctrl+C to stop)"), "{shown:?}");
}
