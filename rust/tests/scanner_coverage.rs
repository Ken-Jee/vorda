// What the scanner reads from each lockfile, and how it scores what it finds.
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};
use vorda::{
    scanner::feeds::{KEV, OSV},
    store::{identity, now},
};

const DEAD: &str = "http://127.0.0.1:9";

fn inventory(files: &[(&str, &str)]) -> (i32, Value) {
    inventory_at(files, ".")
}

/// Inventory of one path inside the project (`.` for the whole folder).
fn inventory_at(files: &[(&str, &str)], target: &str) -> (i32, Value) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    fs::create_dir(&root).unwrap();
    for (name, text) in files {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(temp.path().join("state"))
        .args(["inventory", "--root"])
        .arg(if target == "." {
            root
        } else {
            root.join(target)
        })
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

fn packages(data: &Value) -> Vec<String> {
    let mut list: Vec<String> = data["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| format!("{}:{}@{}", p["ecosystem"], p["name"], p["version"]).replace('"', ""))
        .collect();
    list.sort();
    list
}

fn complete(files: &[(&str, &str)], expected: &[&str]) {
    let (code, data) = inventory(files);
    assert_eq!(code, 0, "{data}");
    assert_eq!(data["status"], "complete", "{data}");
    assert_eq!(packages(&data), expected, "{data}");
}

fn write_cache(state: &Path, key: Value, url: &str, data: Value) {
    let cache = state.join("cache");
    fs::create_dir_all(&cache).unwrap();
    fs::write(
        cache.join(format!("{}.json", identity(&key).unwrap())),
        json!({"source_url":url,"checked":now(),"fetched_at":"fixture","data":data}).to_string(),
    )
    .unwrap();
}

/// Scan one lockfile with every feed answer served from a synthetic cache behind a dead
/// proxy: `package` is the query OSV receives, `selected` the detail filter, `records` the
/// advisories returned for it.
fn scan(
    lock: (&str, &str),
    package: (&str, &str, &str),
    selected: (&str, &str),
    records: &[Value],
) -> (i32, Value) {
    let temp = tempfile::tempdir().unwrap();
    let (root, state) = (temp.path().join("project"), temp.path().join("state"));
    fs::create_dir(&root).unwrap();
    fs::write(root.join(lock.0), lock.1).unwrap();
    let (ecosystem, name, version) = package;
    write_cache(
        &state,
        json!([KEV, null]),
        KEV,
        json!({"vulnerabilities":[]}),
    );
    let batch = format!("{OSV}/querybatch");
    write_cache(
        &state,
        json!([batch, {"queries":[{"package":{"name":name,"ecosystem":ecosystem},"version":version}]}]),
        &batch,
        json!({"results":[{"vulns":records.iter().map(|r| json!({"id":r["id"]})).collect::<Vec<_>>()}]}),
    );
    for record in records {
        let url = format!("{OSV}/vulns/{}", record["id"].as_str().unwrap());
        write_cache(
            &state,
            json!([url, null, [[selected.0, selected.1]]]),
            &url,
            record.clone(),
        );
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command.env("VORDA_ADVISORIES", "online");
    command
        .arg("--state")
        .arg(&state)
        .args(["scan", "--json", "--root"])
        .arg(&root);
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env(var, DEAD);
    }
    let output = command
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

fn finding<'a>(data: &'a Value, advisory: &str) -> &'a Value {
    data["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["advisory"] == advisory)
        .unwrap_or_else(|| panic!("no {advisory}: {data}"))
}

#[test]
fn a_yarn_alias_is_checked_as_the_package_it_installs() {
    let v1 = "# yarn lockfile v1\n\n\"lodash-old@npm:lodash@4.17.20\":\n  version \"4.17.20\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz\"\n\nscoped-alias@npm:@scope/real@1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/@scope/real/-/real-1.0.0.tgz\"\n\nminimist@^1.2.8:\n  version \"1.2.8\"\n  resolved \"https://registry.yarnpkg.com/minimist/-/minimist-1.2.8.tgz\"\n";
    let berry = "__metadata:\n  version: 8\n\n\"lodash-old@npm:lodash@4.17.20\":\n  version: 4.17.20\n  resolution: \"lodash@npm:4.17.20\"\n\n\"minimist@npm:^1.2.8\":\n  version: 1.2.8\n  resolution: \"minimist@npm:1.2.8\"\n";
    complete(
        &[("yarn.lock", v1)],
        &[
            "npm:@scope/real@1.0.0",
            "npm:lodash@4.17.20",
            "npm:minimist@1.2.8",
        ],
    );
    complete(
        &[("yarn.lock", berry)],
        &["npm:lodash@4.17.20", "npm:minimist@1.2.8"],
    );
}

#[test]
fn a_triple_equals_python_pin_is_an_exact_version() {
    complete(
        &[("requirements.txt", "django===2.2\nsix==1.16.0\n")],
        &["PyPI:django@2.2", "PyPI:six@1.16.0"],
    );
    complete(
        &[(
            "Pipfile.lock",
            &json!({"_meta":{"pipfile-spec":6},"default":{"django":{"version":"===2.2"}}})
                .to_string(),
        )],
        &["PyPI:django@2.2"],
    );
}

#[test]
fn requirements_without_one_exact_version_name_each_unchecked_package() {
    let (code, data) = inventory(&[(
        "requirements.txt",
        "django >= 4.2\nrequests\nurllib3==1.26.*\ncertifi==2022.12.7\n",
    )]);
    assert_eq!(code, 2, "{data}");
    assert_eq!(packages(&data), ["PyPI:certifi@2022.12.7"], "{data}");
    let errors = data["errors"].to_string();
    for (line, name) in [(1, "django"), (2, "requests"), (3, "urllib3")] {
        assert!(
            errors.contains(&format!(
                "line {line}: {name} was not checked because it is not pinned"
            )),
            "{data}"
        );
    }
}

#[test]
fn an_offline_exact_pin_without_compile_evidence_leaves_transitive_coverage_unknown() {
    let temp = tempfile::tempdir().unwrap();
    let manifest = temp.path().join("requirements.txt");
    fs::write(&manifest, "httpx==0.27.2\n").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(temp.path().join("state"))
        .args(["scan", "--json", "--offline", "--root"])
        .arg(manifest)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let data: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(
        data["errors"].to_string().contains("transitive Python"),
        "{data}"
    );
}

#[test]
fn a_saved_compiled_requirements_inventory_keeps_complete_inventory_coverage() {
    let (code, declared) = inventory(&[(
        "requirements.txt",
        "httpx==0.27.2\n    # via -r requirements.in\n",
    )]);
    assert_eq!(code, 0, "{declared}");
    let temp = tempfile::tempdir().unwrap();
    let saved = temp.path().join("inventory.json");
    fs::write(&saved, declared.to_string()).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(temp.path().join("state"))
        .args(["scan", "--json", "--offline", "--inventory-file"])
        .arg(saved)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let data: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(
        !data["errors"].to_string().contains("transitive Python"),
        "{data}"
    );
}

#[test]
fn pdm_locks_list_pins_and_flag_packages_with_direct_sources() {
    let lock = r#"
[metadata]
lock_version = "4.5.1"
groups = ["default"]
[[package]]
name = "httpx"
version = "0.27.2"
dependencies = ["httpcore==1.*"]
[[package]]
name = "httpcore"
version = "1.0.9"
[[package]]
name = "local-copy"
version = "3.0"
path = "./local-copy"
"#;
    let (code, data) = inventory(&[("pdm.lock", lock)]);
    assert_eq!(code, 2, "{data}");
    assert_eq!(
        packages(&data),
        ["PyPI:httpcore@1.0.9", "PyPI:httpx@0.27.2"]
    );
    assert!(data["errors"].to_string().contains("local-copy"), "{data}");

    let unknown_version = lock.replace("4.5.1", "5.0.0");
    let (code, data) = inventory(&[("pdm.lock", &unknown_version)]);
    assert_eq!(code, 2, "{data}");
    assert!(packages(&data).is_empty(), "{data}");
    assert!(
        data["errors"].to_string().contains("metadata.lock_version"),
        "{data}"
    );
}

#[test]
fn a_pypi_name_matches_its_advisory_under_any_spelling() {
    // pip freeze writes `Django`; OSV records it as `django`.
    let record = json!({"id":"GHSA-fixture-pypi-name","summary":"Synthetic finding","affected":[{"package":{"name":"django","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.2.1"}]}]}]});
    let (code, data) = scan(
        ("requirements.txt", "Django==2.2\n"),
        ("PyPI", "Django", "2.2"),
        ("PyPI", "django"),
        &[record],
    );
    assert_eq!(code, 3, "{data}");
    assert!(
        data["errors"]
            .to_string()
            .contains("the PyPI request failed"),
        "{data}"
    );
    let f = finding(&data, "GHSA-fixture-pypi-name");
    assert_eq!(f["fixed"], json!(["2.2.1"]), "{f}");
    assert_eq!(f["package"]["name"], "Django", "{f}");
}

#[test]
fn cvss4_vectors_and_advisory_labels_set_the_priority() {
    let v4 = json!({"id":"GHSA-fixture-cvss4","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],"affected":[{"package":{"name":"lodash","ecosystem":"npm"}}]});
    let label = json!({"id":"GHSA-fixture-label","database_specific":{"severity":"MODERATE"},"affected":[{"package":{"name":"lodash","ecosystem":"npm"}}]});
    let lock =
        json!({"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}})
            .to_string();
    let (code, data) = scan(
        ("package-lock.json", &lock),
        ("npm", "lodash", "4.17.20"),
        ("npm", "lodash"),
        &[v4, label],
    );
    assert_eq!(code, 3, "{data}");
    let p = &finding(&data, "GHSA-fixture-cvss4")["priority"];
    assert_eq!(p["level"], "critical", "{p}");
    assert_eq!(p["cvss"], json!(9.3), "{p}");
    assert_eq!(p["scoring_reason"], "supported-cvss4", "{p}");
    let p = &finding(&data, "GHSA-fixture-label")["priority"];
    assert_eq!(p["level"], "medium", "{p}");
    assert_eq!(p["scoring_reason"], "advisory-severity-label", "{p}");
}

const GO_SUM: &str = "golang.org/x/crypto v0.0.0-20190308221718-c2843e01d9a2 h1:fixture=\ngolang.org/x/crypto v0.0.0-20190308221718-c2843e01d9a2/go.mod h1:fixture=\ngolang.org/x/crypto v0.17.0 h1:fixture=\ngolang.org/x/text v0.3.8 h1:fixture=\ngithub.com/new/name v1.2.0 h1:fixture=\n";

#[test]
fn go_mod_selects_module_versions_and_no_standard_library() {
    let module = "module example.com/demo\n\ngo 1.21\n\ntoolchain go1.21.5\n\nrequire (\n\tgolang.org/x/crypto v0.17.0\n\tgithub.com/old/name v1.0.0 // indirect\n)\n\nrequire golang.org/x/text v0.3.8\n\nreplace github.com/old/name => github.com/new/name v1.2.0\n";
    let expected = [
        "Go:github.com/new/name@v1.2.0",
        "Go:golang.org/x/crypto@v0.17.0",
        "Go:golang.org/x/text@v0.3.8",
    ];
    // go.sum also holds the crypto version go.mod no longer selects.
    complete(&[("go.mod", module), ("go.sum", GO_SUM)], &expected);
    // A module without go.sum is read from go.mod. Neither `go` nor `toolchain` names the Go
    // that builds it, so no `stdlib` package is listed (osv-scanner lists none either).
    complete(
        &[(
            "go.mod",
            "module m\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.8\n",
        )],
        &["Go:golang.org/x/text@v0.3.8"],
    );
}

#[test]
fn go_mod_that_cannot_list_the_whole_build_is_unknown() {
    let (code, data) = inventory(&[(
        "go.mod",
        "module m\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.8\n\nreplace golang.org/x/text => ../text\n",
    )]);
    assert_eq!(code, 2, "{data}");
    assert!(packages(&data).is_empty(), "{data}");
    assert!(
        data["errors"].to_string().contains("replace => ../text"),
        "{data}"
    );
    // Before Go 1.17 go.mod may omit indirect modules.
    let old = "module m\n\ngo 1.16\n\nrequire golang.org/x/text v0.3.8\n";
    let (code, data) = inventory(&[("go.mod", old)]);
    assert_eq!(code, 2, "{data}");
    assert!(data["errors"].to_string().contains("before 1.17"), "{data}");
    // With go.sum beside it, go.sum lists the build.
    let (code, data) = inventory(&[("go.mod", old), ("go.sum", GO_SUM)]);
    assert_eq!(code, 0, "{data}");
    assert_eq!(packages(&data).len(), 4, "{data}");
}

#[test]
fn toml_and_yaml_lockfiles_are_read_by_their_grammar_not_their_layout() {
    complete(
        &[(
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = 'good'\nversion = '1.2.3'\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        )],
        &["crates.io:good@1.2.3"],
    );
    complete(
        &[(
            "poetry.lock",
            "package = [{ name = \"demo\", version = \"1.2.3\" }]\n\n[metadata]\nlock-version = \"2.1\"\n",
        )],
        &["PyPI:demo@1.2.3"],
    );
    complete(
        &[(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\npackages: {good@1.0.0: {resolution: {integrity: x}}}\n",
        )],
        &["npm:good@1.0.0"],
    );
    complete(
        &[(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\npackages:\n    good@1.0.0:\n        resolution: {integrity: x}\n    other@2.0.0:\n        resolution: {integrity: y}\n",
        )],
        &["npm:good@1.0.0", "npm:other@2.0.0"],
    );
}

fn unknown(files: &[(&str, &str)], detail: &str) -> Value {
    let (code, data) = inventory(files);
    assert_eq!(code, 2, "{data}");
    assert_eq!(data["status"], "unknown", "{data}");
    assert!(
        data["errors"].to_string().contains(detail),
        "{detail}: {data}"
    );
    data
}

#[test]
fn a_yarn_alias_without_a_version_is_checked_as_the_real_package() {
    // package.json `"lodash-old": "npm:lodash"`: yarn v1 writes no version in the header.
    complete(
        &[(
            "yarn.lock",
            "\"lodash-old@npm:lodash\":\n  version \"4.17.20\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz\"\n",
        )],
        &["npm:lodash@4.17.20"],
    );
    complete(
        // Through a registry proxy whose URL path has a prefix.
        &[("yarn.lock", "\"trav@npm:@babel/traverse\":\n  version \"7.23.0\"\n  resolved \"https://host/artifactory/api/npm/npm-remote/@babel/traverse/-/traverse-7.23.0.tgz#x\"\n")],
        &["npm:@babel/traverse@7.23.0"],
    );
}

const GO_HEAD: &str = "module m\n\ngo 1.21\n\ntoolchain go1.21.5\n\n";

#[test]
fn go_mod_blocks_and_lines_are_read_or_refused_never_dropped() {
    let module = format!("{GO_HEAD}require(\n\tgolang.org/x/crypto v0.17.0\n)\n");
    complete(&[("go.mod", &module)], &["Go:golang.org/x/crypto@v0.17.0"]);
    for body in [
        "require golang.org/x/crypto\n",
        "require golang.org/x/crypto v0.17.0 extra\n",
        "frobnicate golang.org/x/crypto v0.17.0\n",
        "replace golang.org/x/crypto =>\n",
        "require (\n\tgolang.org/x/crypto v0.17.0\n",
    ] {
        unknown(&[("go.mod", &format!("{GO_HEAD}{body}"))], "go.mod");
    }
}

#[test]
fn a_version_specific_go_replace_wins_over_a_path_only_one() {
    let module = format!("{GO_HEAD}require golang.org/x/net v0.10.0\n\nreplace golang.org/x/net => golang.org/x/net v0.17.0\nreplace golang.org/x/net v0.10.0 => golang.org/x/net v0.1.0\n");
    complete(&[("go.mod", &module)], &["Go:golang.org/x/net@v0.1.0"]);
}

/// Inventory with the scan root set to `root`; state under `temp`.
fn scan_at(temp: &Path, root: &Path) -> (Option<i32>, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(temp.join("state"))
        .args(["inventory", "--root"])
        .arg(root)
        .output()
        .unwrap();
    let data: Value = serde_json::from_slice(&output.stdout).unwrap();
    (output.status.code(), data)
}

const IN_WORKSPACE: &str = "inside a Go workspace";

/// A go.mod at `dir` that requires x/net.
fn go_module(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("go.mod"),
        format!("{GO_HEAD}require golang.org/x/net v0.17.0\n"),
    )
    .unwrap();
}

/// The scan's errors that name `module`'s go.mod.
fn module_errors(data: &Value, module: &Path) -> Vec<String> {
    let module = module.join("go.mod").display().to_string();
    serde_json::from_value::<Vec<String>>(data["errors"].clone())
        .unwrap()
        .into_iter()
        .filter(|e| e.contains(&module))
        .collect()
}

#[test]
fn a_go_module_inside_a_go_workspace_is_unknown() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    // go.work in the module's own folder, its parent, and its grandparent. Its text does not
    // matter: one that lists no module at all still makes the module unknown.
    let (same, parent, grand) = (root.join("same"), root.join("p/a"), root.join("g/a/b"));
    for module in [&same, &parent, &grand] {
        go_module(module);
    }
    fs::write(same.join("go.work"), "go 1.21\n\nuse ./other\n").unwrap();
    fs::write(root.join("p/go.work"), "go 1.21\n").unwrap();
    fs::write(root.join("g/go.work"), "").unwrap();
    let free = root.join("free");
    go_module(&free);
    let (code, data) = scan_at(temp.path(), &root);
    assert_eq!(code, Some(2), "{data}");
    for module in [&same, &parent, &grand] {
        let errors = module_errors(&data, module);
        assert!(
            errors.iter().any(|e| e.contains(IN_WORKSPACE)),
            "{}: {errors:?}",
            module.display()
        );
    }
    assert_eq!(module_errors(&data, &free), Vec::<String>::new());
    // A module with no go.work above it is still complete on its own.
    let (code, data) = scan_at(temp.path(), &free);
    assert_eq!(code, Some(0), "{data}");
    assert!(data["packages"].to_string().contains("v0.17.0"), "{data}");
    // A go.work above the scan root counts too, as cmd/go looks upward.
    let (code, data) = scan_at(temp.path(), &parent);
    assert_eq!(code, Some(2), "{data}");
    assert!(data["errors"].to_string().contains(IN_WORKSPACE), "{data}");
}

#[cfg(unix)]
#[test]
fn a_go_work_is_never_opened_so_any_entry_by_that_name_is_unknown() {
    let temp = tempfile::tempdir().unwrap();
    // A folder, a link to nowhere, and a link to itself: none can be read, all count.
    let folder = temp.path().join("folder");
    go_module(&folder.join("app"));
    fs::create_dir_all(folder.join("go.work")).unwrap();
    let dangling = temp.path().join("dangling");
    go_module(&dangling.join("app"));
    std::os::unix::fs::symlink(dangling.join("missing"), dangling.join("go.work")).unwrap();
    let looped = temp.path().join("looped");
    go_module(&looped.join("app"));
    std::os::unix::fs::symlink(looped.join("go.work"), looped.join("go.work")).unwrap();
    for dir in [folder, dangling, looped] {
        let start = std::time::Instant::now();
        let (code, data) = scan_at(temp.path(), &dir);
        assert!(start.elapsed().as_secs() < 10);
        assert_eq!(code, Some(2), "{data}");
        let errors = module_errors(&data, &dir.join("app"));
        assert!(
            errors.iter().any(|e| e.contains(IN_WORKSPACE)),
            "{}: {errors:?}",
            dir.display()
        );
    }
}

#[test]
fn replace_lines_do_not_count_as_go_mod_entries() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("app");
    fs::create_dir_all(&root).unwrap();
    let mut module = format!("{GO_HEAD}require (\n");
    for i in 0..15_000 {
        module.push_str(&format!("\texample.com/m{i} v1.0.0\n"));
    }
    module.push_str(")\n");
    for i in 0..5_002 {
        module.push_str(&format!(
            "replace example.com/r{i} => example.com/s{i} v1.0.0\n"
        ));
    }
    fs::write(root.join("go.mod"), module).unwrap();
    let (code, data) = scan_at(temp.path(), &root);
    assert_eq!(code, Some(0), "{}", data["errors"]);
    assert_eq!(data["packages"].as_array().unwrap().len(), 15_000);
}

#[test]
fn a_pre_117_module_read_through_go_sum_keeps_its_go_mod_problems() {
    unknown(
        &[
            ("go.mod", "module m\n\ngo 1.16\n\nrequire golang.org/x/text v0.3.8\n\nreplace example.com/lib => ../lib\nrequire example.com/lib v1.0.0\n"),
            ("go.sum", GO_SUM),
        ],
        "replace => ../lib",
    );
}

#[test]
fn oversized_or_deeply_nested_toml_and_yaml_are_unknown_before_parsing() {
    // A flat list of tiny values costs the parsers ~200 bytes each; refuse before parsing.
    let list = format!("[{}1]", "1,".repeat(3_100_000));
    let started = std::time::Instant::now();
    unknown(
        &[(
            "Cargo.lock",
            &format!(
                "version = 4\nx = {list}\n\n[[package]]\nname = \"good\"\nversion = \"1.2.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
            ),
        )],
        "too large",
    );
    let list = format!("[{}1]", "1,".repeat(5_000_000));
    unknown(
        &[(
            "pnpm-lock.yaml",
            &format!("lockfileVersion: '9.0'\nx: {list}\npackages:\n  good@1.0.0: {{}}\n"),
        )],
        "too large",
    );
    // pyproject.toml is weighed like a TOML lockfile.
    unknown(
        &[(
            "pyproject.toml",
            &format!("[tool.x]\ny = [{}{{}}]\n", "{},".repeat(500_000)),
        )],
        "pyproject.toml dependencies: too large",
    );
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
    unknown(
        &[(
            "pnpm-lock.yaml",
            &format!("lockfileVersion: '9.0'\npackages:\n  good@1.0.0:\n    resolution: {deep}\n"),
        )],
        "nested",
    );
}

const PNPM: &str = "lockfileVersion: '9.0'\npackages:\n  good@1.0.0: {}\n";

#[test]
fn a_small_yaml_alias_is_read_and_quoted_stars_are_scalars() {
    complete(
        &[(
            "pnpm-lock.yaml",
            &format!("{PNPM}  other@2.0.0:\n    peerDependencies:\n      good: '*'\n      peer: workspace:*\na: &a [1]\nb: [*a, {{\"k\":*a}}]\n"),
        )],
        &["npm:good@1.0.0", "npm:other@2.0.0"],
    );
}

#[test]
fn a_yaml_alias_bomb_is_unknown_wherever_the_alias_sits() {
    // A 40 KB file whose aliases replay a 2,000-item list into gigabytes.
    let anchor = format!("a: &a [{}1]\n", "1,".repeat(1999));
    for alias in ["{\"k\":*a}", "*a"] {
        let replays = vec![alias; 4000].join(", ");
        let started = std::time::Instant::now();
        unknown(
            &[("pnpm-lock.yaml", &format!("{PNPM}{anchor}x: [{replays}]\n"))],
            "too large",
        );
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    }
}

#[test]
fn yaml_flow_pairs_and_tags_are_charged_as_they_are_built() {
    // Implicit flow pairs (`[a: , …]`) and tags make nodes from a few bytes each.
    for unit in ["a: , ", "!t a: !t , "] {
        let x = unit.repeat(700_000);
        unknown(
            &[("pnpm-lock.yaml", &format!("{PNPM}x: [{x}]\n"))],
            "parsing would hold over 768000000 bytes",
        );
    }
}

#[test]
fn yaml_directives_are_unknown_before_parsing() {
    // pnpm never writes directives, and the YAML parser checks each `%TAG` against all others.
    let tags: String = (0..20_000)
        .map(|i| format!("%TAG !h{i}! tag:x{i}.example,2000:\n"))
        .collect();
    let started = std::time::Instant::now();
    unknown(
        &[("pnpm-lock.yaml", &format!("{tags}---\n{PNPM}"))],
        "20000 directive lines",
    );
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    complete(
        &[(
            "pnpm-lock.yaml",
            &format!("%YAML 1.1\n%TAG !e! tag:e.example,2000:\n---\n{PNPM}"),
        )],
        &["npm:good@1.0.0"],
    );
}

#[test]
fn one_huge_toml_array_or_inline_table_is_unknown_before_parsing() {
    let lock = |x: &str| {
        format!("version = 4\nx = {x}\n\n[[package]]\nname = \"good\"\nversion = \"1.2.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n")
    };
    let keys = (0..20_000)
        .map(|i| format!("k{i} = 1"))
        .collect::<Vec<_>>()
        .join(", ");
    for x in [
        format!("{{{keys}}}"),
        format!("{{a = {{b = {{{keys}}}}}}}"),
        format!("[{}1]", "1, ".repeat(20_000)),
    ] {
        unknown(&[("Cargo.lock", &lock(&x))], "holds over 10000 items");
    }
    // Commas inside a string are not items.
    complete(
        &[(
            "Cargo.lock",
            &lock(&format!("[\"{}\", 'a,b']", ",".repeat(20_000))),
        )],
        &["crates.io:good@1.2.3"],
    );
}

#[test]
fn toml_dotted_keys_are_weighed_before_parsing() {
    let dotted: String = (0..13_000)
        .map(|i| format!("x{i}{} = 1\n", ".a".repeat(40)))
        .collect();
    unknown(
        &[(
            "Cargo.lock",
            &format!("version = 4\n{dotted}\n[[package]]\nname = \"good\"\nversion = \"1.2.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"),
        )],
        "too large",
    );
}

#[test]
fn a_toml_or_yaml_lockfile_over_the_byte_limit_is_unknown() {
    const LIMIT: usize = 48_000_000;
    let lock = |len: usize| {
        let head = "lockfileVersion: '9.0'\npackages:\n  good@1.0.0: {}\n# ";
        format!("{head}{}\n", "x".repeat(len - head.len() - 1))
    };
    complete(&[("pnpm-lock.yaml", &lock(LIMIT))], &["npm:good@1.0.0"]);
    unknown(&[("pnpm-lock.yaml", &lock(LIMIT + 1))], "too large");
}

#[test]
fn cvss4_scores_use_base_metrics_only() {
    let base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    let p = vorda::scanner::priority::priority(
        &json!({"severity":[{"type":"CVSS_V4","score":format!("{base}/E:U")}]}),
    );
    assert_eq!(p["cvss"], json!(9.3), "{p}");
    assert_eq!(p["level"], "critical", "{p}");
    let junk = vorda::scanner::priority::priority(
        &json!({"severity":[{"type":"CVSS_V4","score":format!("{base}/XX:Y")}]}),
    );
    assert_ne!(junk["cvss"], json!(9.3), "{junk}");
}

#[test]
fn a_go_mod_may_start_with_a_byte_order_mark() {
    complete(
        &[(
            "go.mod",
            "\u{feff}module example.com/app\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.0\n",
        )],
        &["Go:golang.org/x/text@v0.3.0"],
    );
}

#[test]
fn brackets_inside_toml_strings_are_not_nesting() {
    let text = format!(
        "version = 4\n\n[[package]]\nname = \"good\"\nversion = \"1.2.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\" # {}\n",
        "[".repeat(70),
        "{".repeat(70)
    );
    complete(&[("Cargo.lock", &text)], &["crates.io:good@1.2.3"]);
}

fn npm_workspaces(globs: &[String], members: &[String]) -> String {
    let mut packages = serde_json::Map::new();
    packages.insert("".into(), json!({ "workspaces": globs }));
    for member in members {
        packages.insert(member.clone(), json!({ "name": member.replace('/', "-") }));
    }
    packages.insert("node_modules/good".into(), json!({ "version": "1.2.3" }));
    json!({ "lockfileVersion": 3, "packages": packages }).to_string()
}

#[test]
fn npm_workspace_patterns_past_the_bound_are_unknown_not_matched_key_by_key() {
    let wild = |n: usize| (0..n).map(|i| format!("g{i}/*")).collect::<Vec<_>>();
    let members = ["w/a".to_string()];
    let mut ok = wild(127);
    ok.push("w/*".into());
    // Repeats and exact folder names are not wildcard patterns to compare against.
    ok.extend(std::iter::repeat_n("w/*".to_string(), 5_000));
    ok.extend((0..5_000).map(|i| format!("lib/p{i}")));
    complete(
        &[("package-lock.json", &npm_workspaces(&ok, &members))],
        &["npm:good@1.2.3"],
    );
    let mut over = wild(128);
    over.push("w/*".into());
    unknown(
        &[("package-lock.json", &npm_workspaces(&over, &members))],
        "more than 128 wildcard patterns",
    );
    let deep = [format!("{}*", "a/".repeat(16)), "w/*".into()];
    unknown(
        &[("package-lock.json", &npm_workspaces(&deep, &members))],
        "longer than 16 folders",
    );
}

#[test]
fn npm_workspace_members_count_toward_the_per_input_cap() {
    let globs = ["w/*".to_string()];
    let members = |n: usize| (0..n).map(|i| format!("w/m{i}")).collect::<Vec<_>>();
    complete(
        &[(
            "package-lock.json",
            &npm_workspaces(&globs, &members(19_998)),
        )],
        &["npm:good@1.2.3"],
    );
    unknown(
        &[(
            "package-lock.json",
            &npm_workspaces(&globs, &members(20_000)),
        )],
        "per-input cap",
    );
}

#[test]
fn npm_workspace_folder_names_count_toward_the_per_input_cap() {
    let names = |n: usize| (0..n).map(|i| format!("p{i}")).collect::<Vec<_>>();
    let mut excludes = names(10_000);
    excludes.extend((0..10_001).map(|i| format!("!x{i}")));
    complete(
        &[("package-lock.json", &npm_workspaces(&names(20_000), &[]))],
        &["npm:good@1.2.3"],
    );
    for globs in [names(20_001), excludes] {
        unknown(
            &[("package-lock.json", &npm_workspaces(&globs, &[]))],
            "folder names than the per-input cap",
        );
    }
}

const CLEAN_LOCK: &str =
    r#"{"lockfileVersion":3,"packages":{"node_modules/good":{"version":"1.2.3"}}}"#;

#[test]
fn other_dependency_files_are_named_in_any_letter_case() {
    for name in [
        "Pom.xml",
        "Gopkg.lock",
        "paket.lock",
        "Package.swift",
        "conan.lock",
        "vcpkg.json",
        "ivy.xml",
        "Chart.lock",
        "tool.gemspec",
    ] {
        unknown(&[("package-lock.json", CLEAN_LOCK), (name, "x")], name);
    }
    // A gem's spec is read through the Gemfile.lock bundler writes for it.
    complete(
        &[
            ("package-lock.json", CLEAN_LOCK),
            ("tool.gemspec", "x"),
            ("Gemfile", "source 'https://rubygems.org'\ngemspec\n"),
            (
                "Gemfile.lock",
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.6)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rake\n",
            ),
        ],
        &["RubyGems:rake@13.0.6", "npm:good@1.2.3"],
    );
}

#[test]
fn each_gem_version_is_listed_once_whatever_its_platform_builds() {
    complete(
        &[(
            "Gemfile.lock",
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.13.10-arm64-darwin)\n      racc (~> 1.4)\n    nokogiri (1.13.10-x86_64-linux-musl)\n      racc (~> 1.4)\n    nokogiri (1.13.10)\n      racc (~> 1.4)\n    racc (1.6.2-java)\n\nPLATFORMS\n  arm64-darwin\n  java\n  ruby\n  x86_64-linux-musl\n\nDEPENDENCIES\n  nokogiri\n",
        )],
        &["RubyGems:nokogiri@1.13.10", "RubyGems:racc@1.6.2"],
    );
}

#[test]
fn a_lockfile_that_declares_no_dependencies_is_a_complete_scan() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{"name":"empty","version":"1.0.0"}}}"#,
    )
    .unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"empty","version":"1.0.0","scripts":{"test":"true"}}"#,
    )
    .unwrap();
    let state = temp.path().join("state");
    write_cache(
        &state,
        json!([KEV, null]),
        KEV,
        json!({"vulnerabilities":[]}),
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command.env("VORDA_ADVISORIES", "online");
    command
        .arg("--state")
        .arg(&state)
        .args(["scan", "--root"])
        .arg(&root);
    for var in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        command.env(var, DEAD);
    }
    let output = command
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .output()
        .unwrap();
    let (stdout, stderr) = (
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stderr.contains("declare no dependencies"), "{stderr}");
    // An empty folder has nothing to read: no packages, no errors, and no completed lockfile.
    let (code, data) = inventory(&[] as &[(&str, &str)]);
    assert_eq!(code, 0, "{data}");
    assert_eq!(data["errors"], json!([]), "{data}");
    assert_eq!(data["completed_paths"], json!([]), "{data}");
}

#[test]
fn an_empty_lockfile_is_complete_only_beside_a_manifest_that_declares_nothing() {
    let crate_only = "[package]\nname = \"x\"\nversion = \"0.1.0\"\n";
    let bare_npm = r#"{"name":"x","version":"1.0.0"}"#;
    let root_only = r#"{"lockfileVersion":3,"packages":{"":{"name":"x"}}}"#;
    let yarn1 = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n";
    let pnpm = "lockfileVersion: '9.0'\nimporters:\n  .: {}\n";
    for files in [
        vec![("Cargo.toml", crate_only), ("Cargo.lock", "version = 4\n")],
        vec![("package.json", bare_npm), ("package-lock.json", root_only)],
        vec![("package.json", bare_npm), ("yarn.lock", yarn1)],
        vec![("package.json", bare_npm), ("pnpm-lock.yaml", pnpm)],
        vec![("requirements.txt", "# nothing yet\n\n")],
    ] {
        let (code, data) = inventory(&files);
        assert_eq!(code, 0, "{data}");
        assert_eq!(data["status"], "complete", "{data}");
        assert_eq!(data["packages"], json!([]), "{data}");
    }
    let cargo = format!("{crate_only}[dependencies]\nserde = \"1\"\n");
    let npm = r#"{"name":"x","dependencies":{"lodash":"^4.17.0"}}"#;
    let berry = "__metadata:\n  version: 8\n  cacheKey: 10\n";
    for (files, detail) in [
        (
            vec![("Cargo.toml", cargo.as_str()), ("Cargo.lock", "")],
            "Cargo.lock is empty",
        ),
        (
            vec![
                ("Cargo.toml", cargo.as_str()),
                ("Cargo.lock", "version = 4\n"),
            ],
            "Cargo.toml declares dependencies but Cargo.lock lists none",
        ),
        (
            vec![
                (
                    "Cargo.toml",
                    "[package]\nname = \"x\"\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
                ),
                ("Cargo.lock", "version = 4\n"),
            ],
            "Cargo.toml declares dependencies but Cargo.lock lists none",
        ),
        (
            vec![("package.json", npm), ("yarn.lock", "")],
            "yarn.lock is empty",
        ),
        (
            vec![("package.json", npm), ("yarn.lock", yarn1)],
            "package.json declares dependencies but yarn.lock lists none",
        ),
        (
            vec![("package.json", npm), ("yarn.lock", berry)],
            "package.json declares dependencies but yarn.lock lists none",
        ),
        (
            vec![("package.json", npm), ("package-lock.json", root_only)],
            "package.json declares dependencies but package-lock.json lists none",
        ),
        // A workspace member on disk that the lock does not list (a pattern that matches no
        // folder names no member, so that lock is complete).
        (
            vec![
                (
                    "package.json",
                    r#"{"name":"x","workspaces":["packages/*"]}"#,
                ),
                ("packages/a/package.json", r#"{"name":"a"}"#),
                ("package-lock.json", root_only),
            ],
            "package.json names workspace member packages/a but package-lock.json does not list it",
        ),
        (
            vec![("package.json", npm), ("pnpm-lock.yaml", pnpm)],
            "package.json declares dependencies but pnpm-lock.yaml lists none",
        ),
        (
            vec![("package-lock.json", root_only)],
            "package-lock.json lists no packages and there is no readable package.json beside it",
        ),
        (
            vec![
                ("package.json", "{not json"),
                ("package-lock.json", root_only),
            ],
            "package-lock.json lists no packages and there is no readable package.json beside it",
        ),
        (
            vec![("main.go", "package main\n"), ("go.sum", "")],
            "go.sum is empty",
        ),
        (vec![("requirements.txt", "")], "requirements.txt is empty"),
    ] {
        unknown(&files, detail);
    }
}

#[test]
fn each_manifest_kind_decides_whether_an_empty_lockfile_beside_it_is_complete() {
    let pep621 = "[project]\nname = \"x\"\nversion = \"0.1.0\"\n";
    let poetry = "[tool.poetry]\nname = \"x\"\nversion = \"0.1.0\"\n[tool.poetry.dependencies]\npython = \"^3.9\"\n";
    let pipfile = "[[source]]\nurl = \"https://pypi.org/simple\"\nname = \"pypi\"\n\n[requires]\npython_version = \"3.12\"\n\n[packages]\n\n[dev-packages]\n";
    let composer = r#"{"name":"x/y","require":{"php":">=8.1","ext-json":"*"}}"#;
    let gemfile = "source \"https://rubygems.org\"\nruby \"3.3.0\"\n";
    let uv_lock = "version = 1\npackage = []\n";
    let poetry_lock = "package = []\n[metadata]\nlock-version = \"2.1\"\n";
    let pipfile_lock = r#"{"_meta":{"hash":{"sha256":"x"},"pipfile-spec":6,"requires":{},"sources":[]},"default":{},"develop":{}}"#;
    let composer_lock = r#"{"packages":[],"packages-dev":[]}"#;
    let gemfile_lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n\nBUNDLED WITH\n   2.4.10\n";
    let go116 = "module x\n\ngo 1.16\n";
    for files in [
        vec![("pyproject.toml", pep621), ("uv.lock", uv_lock)],
        vec![("pyproject.toml", poetry), ("poetry.lock", poetry_lock)],
        vec![("Pipfile", pipfile), ("Pipfile.lock", pipfile_lock)],
        vec![
            ("composer.json", composer),
            ("composer.lock", composer_lock),
        ],
        vec![("Gemfile", gemfile), ("Gemfile.lock", gemfile_lock)],
        vec![("go.mod", "module x\n"), ("go.sum", "")],
    ] {
        complete(&files, &[]);
    }
    complete(&[("go.mod", go116), ("go.sum", "")], &[]);
    let go116_req = format!("{go116}\nrequire example.com/a v1.0.0\n");
    complete(
        &[
            ("go.mod", go116_req.as_str()),
            (
                "go.sum",
                "example.com/a v1.0.0 h1:AAAA=\nexample.com/a v1.0.0/go.mod h1:BBBB=\n",
            ),
        ],
        &["Go:example.com/a@v1.0.0"],
    );
    let pep621_deps = format!("{pep621}dependencies = [\"requests\"]\n");
    let poetry_deps = format!("{poetry}requests = \"*\"\n");
    let declares = |manifest: &str, lock: &str| {
        format!("{manifest} declares dependencies but {lock} lists none")
    };
    let go_none = "go.mod requires modules but go.sum lists none";
    for (files, detail) in [
        (
            vec![
                ("pyproject.toml", pep621_deps.as_str()),
                ("uv.lock", uv_lock),
            ],
            declares("pyproject.toml", "uv.lock"),
        ),
        (
            vec![
                ("pyproject.toml", poetry_deps.as_str()),
                ("poetry.lock", poetry_lock),
            ],
            declares("pyproject.toml", "poetry.lock"),
        ),
        (
            vec![
                ("Pipfile", "[packages]\nrequests = \"*\"\n"),
                ("Pipfile.lock", pipfile_lock),
            ],
            declares("Pipfile", "Pipfile.lock"),
        ),
        (
            vec![
                ("composer.json", r#"{"require":{"monolog/monolog":"^3"}}"#),
                ("composer.lock", composer_lock),
            ],
            declares("composer.json", "composer.lock"),
        ),
        (
            vec![
                (
                    "Gemfile",
                    "source \"https://rubygems.org\"\ngem \"rails\"\n",
                ),
                ("Gemfile.lock", gemfile_lock),
            ],
            declares("Gemfile", "Gemfile.lock"),
        ),
        (
            vec![
                ("go.mod", "module x\n\nrequire example.com/a v1.0.0\n"),
                ("go.sum", ""),
            ],
            go_none.into(),
        ),
        (
            vec![("go.mod", go116_req.as_str()), ("go.sum", "")],
            go_none.into(),
        ),
        (
            vec![("go.mod", go116_req.as_str()), ("go.sum", "\n\n")],
            go_none.into(),
        ),
    ] {
        unknown(&files, &detail);
    }
}

const PEP621: &str = "[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = []\n";
const ROOT_PYLOCK: &str = "lock-version = \"1.0\"\ncreated-by = \"pip\"\n\n[[packages]]\nname = \"demo\"\ndirectory = { path = \".\", editable = true }\n";
const UV_ROOT: &str = "version = 1\nrevision = 3\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n";

/// A uv lock listing the root and these member folders (named after their last part).
fn uv_lock_with(members: &[&str]) -> String {
    let name = |m: &str| m.rsplit('/').next().unwrap().to_string();
    let mut names = vec!["\"demo\"".to_string()];
    names.extend(members.iter().map(|m| format!("\"{}\"", name(m))));
    let mut lock = format!(
        "version = 1\nrevision = 3\n\n[manifest]\nmembers = [{}]\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\n",
        names.join(", ")
    );
    for m in members {
        lock.push_str(&format!(
            "\n[[package]]\nname = \"{}\"\nversion = \"0.1.0\"\nsource = {{ editable = \"{m}\" }}\n",
            name(m)
        ));
    }
    lock
}

fn pyproject(name: &str, deps: &str) -> String {
    format!("[project]\nname = \"{name}\"\nversion = \"0.1.0\"\ndependencies = [{deps}]\n")
}

/// An npm v3 lock listing the root and these member folders, each linked from node_modules.
fn npm_lock_with(workspaces: &str, members: &[&str]) -> String {
    let mut packages = vec![format!(r#""":{{"name":"demo","workspaces":{workspaces}}}"#)];
    for m in members {
        let name = m.rsplit('/').next().unwrap();
        packages.push(format!(
            r#""node_modules/{name}":{{"resolved":"{m}","link":true}},"{m}":{{"name":"{name}","version":"1.0.0"}}"#
        ));
    }
    format!(
        r#"{{"lockfileVersion":3,"packages":{{{}}}}}"#,
        packages.join(",")
    )
}

#[test]
fn a_lockfile_listing_only_first_party_code_is_a_complete_empty_one() {
    let uv_ws = format!("{PEP621}\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\n");
    let lib_a = pyproject("lib-a", "");
    let uv_editable = UV_ROOT.replace("virtual", "editable");
    let uv_members = uv_lock_with(&["packages/lib-a"]);
    let pdm = "[metadata]\ngroups = [\"default\"]\nlock_version = \"4.5.0\"\ncontent_hash = \"sha256:0\"\n";
    let pkg = r#"{"name":"demo","version":"1.0.0"}"#;
    let ws = r#"{"name":"demo","workspaces":["packages/*"]}"#;
    let member = r#"{"name":"a","version":"1.0.0"}"#;
    let npm_ws = npm_lock_with(r#"["packages/*"]"#, &["packages/a"]);
    let bun_ws = "{\"lockfileVersion\":1,\"workspaces\":{\"\":{\"name\":\"demo\"},\"packages/a\":{\"name\":\"a\"}},\"packages\":{\"a\":[\"a@workspace:packages/a\"]}}";
    let bun = "{\"lockfileVersion\":1,\"workspaces\":{\"\":{\"name\":\"demo\"}},\"packages\":{}}";
    // bun names a member in `workspaces` without a package entry for it.
    let bun_ws_only = "{\"lockfileVersion\":1,\"workspaces\":{\"\":{\"name\":\"demo\"},\"packages/a\":{\"name\":\"a\"}},\"packages\":{}}";
    // A member the root depends on resolves inside the project (npm and uv write these).
    let npm_root_dep =
        r#"{"name":"demo","workspaces":["packages/*"],"dependencies":{"member":"1.0.0"}}"#;
    let npm_member = r#"{"name":"member","version":"1.0.0"}"#;
    let npm_root_dep_lock = r#"{"lockfileVersion":3,"packages":{"":{"name":"demo","workspaces":["packages/*"],"dependencies":{"member":"1.0.0"}},"node_modules/member":{"resolved":"packages/member","link":true},"packages/member":{"name":"member","version":"1.0.0"}}}"#;
    let npm_file_dep = r#"{"name":"demo","workspaces":["packages/member"],"dependencies":{"member":"file:packages/member"}}"#;
    let uv_root_dep = "[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"member\"]\n\n[tool.uv.sources]\nmember = { workspace = true }\n\n[tool.uv.workspace]\nmembers = [\"packages/member\"]\n";
    let uv_member = pyproject("member", "");
    let uv_root_dep_lock = uv_lock_with(&["packages/member"]);
    for files in [
        vec![
            ("pyproject.toml", PEP621),
            ("uv.lock", uv_editable.as_str()),
        ],
        vec![("pyproject.toml", PEP621), ("uv.lock", UV_ROOT)],
        // A workspace pattern that matches no folder names no member.
        vec![("pyproject.toml", uv_ws.as_str()), ("uv.lock", UV_ROOT)],
        vec![
            ("pyproject.toml", uv_ws.as_str()),
            ("packages/lib-a/pyproject.toml", lib_a.as_str()),
            ("uv.lock", uv_members.as_str()),
        ],
        vec![
            ("pyproject.toml", uv_root_dep),
            ("packages/member/pyproject.toml", uv_member.as_str()),
            ("uv.lock", uv_root_dep_lock.as_str()),
        ],
        vec![("pyproject.toml", PEP621), ("pylock.toml", ROOT_PYLOCK)],
        vec![("pyproject.toml", PEP621), ("pylock.dev.toml", ROOT_PYLOCK)],
        vec![("pyproject.toml", PEP621), ("pdm.lock", pdm)],
        vec![
            ("package.json", ws),
            ("packages/a/package.json", member),
            ("package-lock.json", npm_ws.as_str()),
        ],
        vec![
            ("package.json", npm_root_dep),
            ("packages/member/package.json", npm_member),
            ("package-lock.json", npm_root_dep_lock),
        ],
        vec![
            ("package.json", npm_file_dep),
            ("packages/member/package.json", npm_member),
            ("package-lock.json", npm_root_dep_lock),
        ],
        vec![
            ("package.json", ws),
            ("packages/a/package.json", member),
            ("bun.lock", bun_ws),
        ],
        vec![
            ("package.json", ws),
            ("packages/a/package.json", member),
            ("bun.lock", bun_ws_only),
        ],
        vec![("package.json", pkg), ("bun.lock", bun)],
        vec![("package.json", ws), ("bun.lock", bun)],
    ] {
        complete(&files, &[]);
    }
    // Scanning the lock itself reaches the same answer.
    let (code, data) = inventory_at(
        &[
            ("pyproject.toml", uv_root_dep),
            ("packages/member/pyproject.toml", uv_member.as_str()),
            ("uv.lock", uv_root_dep_lock.as_str()),
        ],
        "uv.lock",
    );
    assert_eq!(
        (code, data["status"].as_str()),
        (0, Some("complete")),
        "{data}"
    );
}

/// Each case once as a folder scan and once as a scan of the lock alone.
fn unknown_both_ways(files: &[(&str, &str)], lock: &str, detail: &str) {
    unknown(files, detail);
    let (code, data) = inventory_at(files, lock);
    assert_eq!(code, 2, "{lock}: {data}");
    assert_eq!(data["status"], "unknown", "{lock}: {data}");
    assert!(
        data["errors"].to_string().contains(detail),
        "{lock}: {detail}: {data}"
    );
}

#[test]
fn a_first_party_only_lockfile_with_any_doubt_is_unknown() {
    let uv_ws = format!("{PEP621}\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\n");
    let lib_a_deps = pyproject("lib-a", "\"requests\"");
    let uv_members = uv_lock_with(&["packages/lib-a"]);
    let pep621_deps = pyproject("demo", "\"requests\"");
    let pdm = "[metadata]\ngroups = [\"default\"]\nlock_version = \"4.5.0\"\ncontent_hash = \"sha256:0\"\n";
    let ws = r#"{"name":"demo","workspaces":["packages/*"]}"#;
    let npm_ws = npm_lock_with(r#"["packages/*"]"#, &["packages/a"]);
    let bun_ws = "{\"lockfileVersion\":1,\"workspaces\":{\"\":{\"name\":\"demo\"},\"packages/a\":{\"name\":\"a\"}},\"packages\":{\"a\":[\"a@workspace:packages/a\"]}}";
    let unreadable_member = "is not readable to show it declares none";
    for (files, lock, detail) in [
        // A member on disk that the lock does not list: the lock is out of date.
        (
            vec![
                ("pyproject.toml", uv_ws.as_str()),
                ("packages/lib-a/pyproject.toml", "[project]\nname = \"lib-a\"\n"),
                ("uv.lock", UV_ROOT),
            ],
            "uv.lock",
            "pyproject.toml names workspace member packages/lib-a but uv.lock does not list it",
        ),
        // Members listed: their own manifests must declare nothing and be readable.
        (
            vec![
                ("pyproject.toml", uv_ws.as_str()),
                ("packages/lib-a/pyproject.toml", lib_a_deps.as_str()),
                ("uv.lock", uv_members.as_str()),
            ],
            "uv.lock",
            "workspace member packages/lib-a's pyproject.toml declares dependencies but uv.lock lists none (requests)",
        ),
        (
            vec![("pyproject.toml", uv_ws.as_str()), ("uv.lock", uv_members.as_str())],
            "uv.lock",
            "uv.lock lists workspace member packages/lib-a but pyproject.toml does not name it",
        ),
        (
            vec![
                ("package.json", ws),
                ("packages/a/package.json", r#"{"name":"a","dependencies":{"lodash":"^4"}}"#),
                ("package-lock.json", npm_ws.as_str()),
            ],
            "package-lock.json",
            "workspace member packages/a's package.json declares dependencies but package-lock.json lists none (lodash in dependencies)",
        ),
        (
            vec![
                ("package.json", ws),
                ("packages/a/package.json", "not json"),
                ("bun.lock", bun_ws),
            ],
            "bun.lock",
            unreadable_member,
        ),
        (
            vec![("pyproject.toml", pep621_deps.as_str()), ("pylock.toml", ROOT_PYLOCK)],
            "pylock.toml",
            "pyproject.toml declares dependencies but pylock.toml lists none (requests)",
        ),
        (
            vec![("pylock.toml", ROOT_PYLOCK)],
            "pylock.toml",
            "pylock.toml lists no packages and there is no readable pyproject.toml beside it",
        ),
        (
            vec![("pyproject.toml", pep621_deps.as_str()), ("pdm.lock", pdm)],
            "pdm.lock",
            "pyproject.toml declares dependencies but pdm.lock lists none (requests)",
        ),
        // A PDM lock with a table besides `metadata` is not an empty one.
        (
            vec![
                ("pyproject.toml", PEP621),
                ("pdm.lock", &format!("{pdm}\n[[packages]]\nname = 3\n")),
            ],
            "pdm.lock",
            "pdm.lock",
        ),
        // A `file:` path to somewhere other than the member is not that member.
        (
            vec![
                ("package.json", r#"{"name":"demo","workspaces":["packages/*"],"dependencies":{"a":"file:../a"}}"#),
                ("packages/a/package.json", r#"{"name":"a"}"#),
                ("package-lock.json", npm_ws.as_str()),
            ],
            "package-lock.json",
            "package.json declares dependencies but package-lock.json lists none (a in dependencies)",
        ),
        // A member depending on its own name is not resolved inside the project.
        (
            vec![
                ("package.json", ws),
                ("packages/a/package.json", r#"{"name":"a","dependencies":{"a":"1.0.0"}}"#),
                ("package-lock.json", npm_ws.as_str()),
            ],
            "package-lock.json",
            "(a in dependencies)",
        ),
        (
            vec![
                ("package.json", ws),
                ("packages/a/package.json", r#"{"name":"a","workspaces":["x/*"]}"#),
                ("package-lock.json", npm_ws.as_str()),
            ],
            "package-lock.json",
            "workspace member packages/a's package.json names workspaces of its own",
        ),
        (
            vec![
                ("package.json", r#"{"name":"demo","workspaces":"packages/*"}"#),
                ("package-lock.json", r#"{"lockfileVersion":3,"packages":{"":{"name":"demo"}}}"#),
            ],
            "package-lock.json",
            "package.json has a `workspaces` value Vorda cannot read",
        ),
        // bun's own copy of a member's dependencies must agree with the member.
        (
            vec![
                ("package.json", ws),
                ("packages/a/package.json", r#"{"name":"a"}"#),
                ("bun.lock", r#"{"lockfileVersion":1,"workspaces":{"":{"name":"demo"},"packages/a":{"name":"a","dependencies":{"lodash":"4.17.20"}}},"packages":{"a":["a@workspace:packages/a"]}}"#),
            ],
            "bun.lock",
            "bun.lock's entry for packages/a declares lodash in dependencies",
        ),
        (
            vec![
                ("pyproject.toml", "[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndynamic = [\"dependencies\"]\n"),
                ("uv.lock", UV_ROOT),
            ],
            "uv.lock",
            "pyproject.toml leaves its dependencies to the build backend",
        ),
        (
            vec![
                ("pyproject.toml", "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n[tool.uv.workspace]\nmembers = \"packages/*\"\n"),
                ("uv.lock", UV_ROOT),
            ],
            "uv.lock",
            "pyproject.toml has a [tool.uv.workspace] table Vorda cannot read",
        ),
        (
            vec![
                ("pyproject.toml", uv_ws.as_str()),
                ("packages/lib-a/pyproject.toml", "not toml ["),
                ("uv.lock", uv_members.as_str()),
            ],
            "uv.lock",
            unreadable_member,
        ),
        (
            vec![
                ("pyproject.toml", uv_ws.as_str()),
                ("packages/lib-a/pyproject.toml", "[project]\nname = \"lib-a\"\n[tool.uv.workspace]\nmembers = []\n"),
                ("uv.lock", uv_members.as_str()),
            ],
            "uv.lock",
            "workspace member packages/lib-a's pyproject.toml names a workspace of its own",
        ),
        // Unreadable stays an error.
        (
            vec![("pyproject.toml", PEP621), ("uv.lock", "package = [ oops")],
            "uv.lock",
            "invalid TOML",
        ),
        (
            vec![
                ("package.json", r#"{"name":"demo"}"#),
                ("package-lock.json", r#"{"lockfileVersion":3,"packages":"nope"}"#),
            ],
            "package-lock.json",
            "package-lock.json",
        ),
    ] {
        unknown_both_ways(&files, lock, detail);
    }
}

/// Regression cases: a lock that lists only first-party code next to
/// something that can still pull in a package stays unknown, never clean.
#[test]
fn review_repros_of_first_party_only_locks_stay_unknown() {
    let csproj = |tfm: &str| {
        format!("<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>{tfm}</TargetFramework></PropertyGroup></Project>")
    };
    let nuget = |tfm: &str| format!("{{\"version\":1,\"dependencies\":{{\"{tfm}\":{{}}}}}}");
    let nuget_none = "packages.lock.json lists no packages";
    let packaging = "[project]\nname = \"packaging\"\nversion = \"23.2\"\n";
    let vendored = "lock-version = \"1.0\"\ncreated-by = \"uv\"\n\n[[packages]]\nname = \"packaging\"\ndirectory = { path = \"vendor/packaging\" }\n";
    let backend =
        "[build-system]\nrequires = [\"setuptools\"]\nbuild-backend = \"setuptools.build_meta\"\n";
    let setup_cfg =
        "[metadata]\nname = demo\nversion = 0.1\n\n[options]\ninstall_requires = requests\n";
    let empty_pylock = "lock-version = \"1.0\"\ncreated-by = \"pip\"\npackages = []\n";
    let uv_two = format!(
        "{PEP621}\n[tool.uv.workspace]\nmembers = [\"packages/member\", \"packages/unlisted\"]\n"
    );
    let npm_two = r#"{"name":"demo","workspaces":["packages/a","packages/b"]}"#;
    let npm_member = r#"{"name":"a","version":"1.0.0"}"#;
    let npm_lodash = r#"{"name":"b","version":"1.0.0","dependencies":{"lodash":"4.17.20"}}"#;
    let npm_partial = npm_lock_with(r#"["packages/a"]"#, &["packages/a"]);
    let bun_partial = r#"{"lockfileVersion":1,"workspaces":{"":{"name":"demo"},"packages/a":{"name":"a"},"packages/b":{"name":"b","dependencies":{"lodash":"4.17.20"}}},"packages":{"a":["a@workspace:packages/a"]}}"#;
    let uv_a_b =
        format!("{PEP621}\n[tool.uv.workspace]\nmembers = [\"packages/a\", \"packages/b\"]\n");
    let pdm_dev = format!("{PEP621}\n[tool.pdm.dev-dependencies]\ntest = [\"requests\"]\n");
    let hatch_env = format!("{PEP621}\n[tool.hatch.envs.default]\ndependencies = [\"requests\"]\n");
    let pdm_pylock = ROOT_PYLOCK.replace("pip", "pdm");
    let setup_py =
        "from setuptools import setup\nsetup(name=\"demo\", install_requires=[\"requests\"])\n";
    let uv_editable = UV_ROOT.replace("virtual", "editable");
    let member = pyproject("member", "");
    let unlisted = pyproject("unlisted", "\"requests\"");
    let uv_member = uv_lock_with(&["packages/member"]);
    let uv_a = uv_lock_with(&["packages/a"]);
    let alias =
        r#"{"name":"demo","workspaces":["packages/*"],"dependencies":{"a":"npm:lodash@4.17.20"}}"#;
    let npm_ws = npm_lock_with(r#"["packages/*"]"#, &["packages/a"]);
    for (files, lock, detail) in [
        // A vendored folder in a pylock is not known to be first-party.
        (
            vec![
                ("pyproject.toml", PEP621),
                ("vendor/packaging/pyproject.toml", packaging),
                ("pylock.toml", vendored),
            ],
            "pylock.toml",
            "lists only the local folder vendor/packaging",
        ),
        // Setuptools reads setup.cfg; a backend-only pyproject names nothing.
        (
            vec![
                ("pyproject.toml", backend),
                ("setup.cfg", setup_cfg),
                ("pylock.toml", empty_pylock),
            ],
            "pylock.toml",
            "setup.cfg can declare dependencies",
        ),
        (
            vec![("pyproject.toml", backend), ("pylock.toml", empty_pylock)],
            "pylock.toml",
            "has a build backend but no [project] table",
        ),
        // NuGet projects can add references Vorda cannot see, so an empty
        // packages.lock.json stays unknown.
        (
            vec![
                ("Demo.fsproj", csproj("net8.0").as_str()),
                ("packages.lock.json", nuget("net8.0").as_str()),
            ],
            "packages.lock.json",
            nuget_none,
        ),
        (
            vec![
                ("Demo.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup>"),
                ("packages.lock.json", nuget("net8.0").as_str()),
            ],
            "packages.lock.json",
            nuget_none,
        ),
        (
            vec![
                ("Demo.csproj", "not xml at all {{{"),
                ("packages.lock.json", nuget("net8.0").as_str()),
            ],
            "packages.lock.json",
            nuget_none,
        ),
        (
            vec![
                ("Demo.csproj", csproj("netstandard2.0").as_str()),
                ("packages.lock.json", nuget("netstandard2.0").as_str()),
            ],
            "packages.lock.json",
            nuget_none,
        ),
        (
            vec![
                ("Demo.csproj", csproj("net48").as_str()),
                ("packages.config", "<?xml version=\"1.0\"?><packages><package id=\"Newtonsoft.Json\" version=\"12.0.1\" targetFramework=\"net48\" /></packages>"),
                ("packages.lock.json", nuget(".NETFramework,Version=v4.8").as_str()),
            ],
            "packages.lock.json",
            nuget_none,
        ),
        (
            vec![
                ("Demo.csproj", "<Project Sdk=\"MSTest.Sdk/3.6.0\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>"),
                ("packages.lock.json", nuget("net8.0").as_str()),
            ],
            "packages.lock.json",
            nuget_none,
        ),
        // A literal member the lock does not list.
        (
            vec![
                ("pyproject.toml", uv_two.as_str()),
                ("packages/member/pyproject.toml", member.as_str()),
                ("packages/unlisted/pyproject.toml", unlisted.as_str()),
                ("uv.lock", uv_member.as_str()),
            ],
            "uv.lock",
            "names workspace member packages/unlisted but uv.lock does not list it",
        ),
        (
            vec![
                ("package.json", npm_two),
                ("packages/a/package.json", npm_member),
                ("packages/b/package.json", npm_lodash),
                ("package-lock.json", npm_partial.as_str()),
            ],
            "package-lock.json",
            "names workspace member packages/b but package-lock.json does not list it",
        ),
        (
            vec![
                ("package.json", r#"{"name":"demo","workspaces":["packages/*"]}"#),
                ("packages/a/package.json", npm_member),
                ("packages/b/package.json", npm_lodash),
                ("bun.lock", bun_partial),
            ],
            "bun.lock",
            "workspace member packages/b's package.json declares dependencies but bun.lock lists none (lodash in dependencies)",
        ),
        (
            vec![
                ("pyproject.toml", uv_a_b.as_str()),
                ("packages/a/pyproject.toml", pyproject("a", "").as_str()),
                ("packages/b/pyproject.toml", pyproject("b", "\"requests\"").as_str()),
                ("uv.lock", uv_a.as_str()),
            ],
            "uv.lock",
            "names workspace member packages/b but uv.lock does not list it",
        ),
        // Tool dependency tables and setup.py beside an empty Python lock.
        (
            vec![("pyproject.toml", pdm_dev.as_str()), ("pylock.toml", pdm_pylock.as_str())],
            "pylock.toml",
            "declares dependencies in a tool table Vorda does not read",
        ),
        (
            vec![("pyproject.toml", hatch_env.as_str()), ("pylock.toml", ROOT_PYLOCK)],
            "pylock.toml",
            "declares dependencies in a tool table Vorda does not read",
        ),
        (
            vec![
                ("pyproject.toml", backend),
                ("setup.py", setup_py),
                ("uv.lock", uv_editable.as_str()),
            ],
            "uv.lock",
            "setup.py can declare dependencies",
        ),
        // A name that matches a member but aliases a registry package is not local.
        (
            vec![
                ("package.json", alias),
                ("packages/a/package.json", npm_member),
                ("package-lock.json", npm_ws.as_str()),
            ],
            "package-lock.json",
            "package.json declares dependencies but package-lock.json lists none (a in dependencies)",
        ),
    ] {
        unknown_both_ways(&files, lock, detail);
    }
}

/// Anything Vorda cannot prove is unknown, never clean: a stale root-only lock beside
/// a workspace whose patterns Vorda does not match, a dependency that would come from the
/// registry although a local package shares its name, or a Python dependency uv would not
/// take from the workspace.
#[test]
fn a_first_party_only_lock_is_unknown_unless_each_piece_is_proven() {
    let lodash = |name: &str| {
        format!(r#"{{"name":"{name}","version":"1.0.0","dependencies":{{"lodash":"4.17.20"}}}}"#)
    };
    let npm_root_only = |ws: &str| npm_lock_with(ws, &[]);
    let pattern = "has a workspace pattern Vorda does not match against disk";
    // (files, lock scanned alone, error detail)
    type Case = (Vec<(String, String)>, &'static str, String);
    let mut cases: Vec<Case> = Vec::new();
    let own = |files: &[(&str, &str)]| -> Vec<(String, String)> {
        files
            .iter()
            .map(|(p, t)| (p.to_string(), t.to_string()))
            .collect()
    };
    // Workspace patterns beyond a folder path with an optional trailing `*` or `**`.
    for (ws, member) in [
        (r#"["packages/{web,api}"]"#, "packages/web"),
        (r#"["{packages,apps}/*"]"#, "packages/web"),
        (r#"["packages/**/*"]"#, "packages/a/b"),
        (r#"["packages/**/pkg"]"#, "packages/a/pkg"),
        (r#"["packages/*-svc-*"]"#, "packages/a-svc-b"),
        (r#"["packages/pkg-?"]"#, "packages/pkg-1"),
        (r#"["packages/[ab]"]"#, "packages/a"),
        (r#"["*a*"]"#, "packages"),
        (r#"["packages/a*"]"#, "packages/api"),
        (r#"["packages/*","!packages/b"]"#, "packages/b"),
        (r#"["!packages/b","packages/*"]"#, "packages/b"),
        (r#"["packages/+(a|b)"]"#, "packages/a"),
        (r#"["**"]"#, "packages/a"),
        (r#"["../packages/*"]"#, "packages/a"),
        (r#"["packages/*/"]"#, "packages/a"),
    ] {
        let root = format!(r#"{{"name":"demo","version":"1.0.0","workspaces":{ws}}}"#);
        let lock = npm_root_only(ws);
        let manifest = format!("{member}/package.json");
        if ws == r#"["packages/*/"]"# {
            // A trailing slash is the plain pattern: the stale lock is caught on disk.
            cases.push((
                own(&[
                    ("package.json", &root),
                    (&manifest, &lodash("a")),
                    ("package-lock.json", &lock),
                ]),
                "package-lock.json",
                "package.json names workspace member packages/a but package-lock.json does not list it".into(),
            ));
            continue;
        }
        cases.push((
            own(&[
                ("package.json", &root),
                (&manifest, &lodash("a")),
                ("package-lock.json", &lock),
            ]),
            "package-lock.json",
            format!("package.json {pattern}"),
        ));
    }
    // `workspaces` shapes other than a list of strings or `{ "packages": [...] }`.
    for ws in [
        "[123]",
        r#"["packages/*", 1]"#,
        r#"{"members":["packages/*"]}"#,
        r#"{"packages":"packages/*"}"#,
        r#"{"packages":["packages/*"],"extra":true}"#,
        r#"{"packages":[null]}"#,
        r#""packages/*""#,
        "true",
        "{}",
        "[[\"packages/*\"]]",
    ] {
        let root = format!(r#"{{"name":"demo","version":"1.0.0","workspaces":{ws}}}"#);
        cases.push((
            own(&[
                ("package.json", &root),
                ("packages/a/package.json", &lodash("a")),
                ("package-lock.json", &npm_root_only("[]")),
            ]),
            "package-lock.json",
            "package.json has a `workspaces` value Vorda cannot read".into(),
        ));
    }
    // uv members and excludes beyond the same plain forms.
    let uv_dep = pyproject("lib-a", "\"requests\"");
    for (members, member) in [
        (r#"members = ["libs/lib-?"]"#, "libs/lib-a"),
        (r#"members = ["libs/[ab]"]"#, "libs/a"),
        (r#"members = ["libs/**/py"]"#, "libs/x/py"),
        (r#"members = ["libs/**/*"]"#, "libs/x/y"),
        (r#"members = ["{libs,apps}/*"]"#, "libs/lib-a"),
        (r#"members = ["libs/lib*"]"#, "libs/lib-a"),
        (r#"members = ["*a*"]"#, "libs"),
        (r#"members = ["**"]"#, "libs/lib-a"),
        (r#"members = ["../libs/*"]"#, "libs/lib-a"),
        (r#"members = ["!libs/x", "libs/*"]"#, "libs/lib-a"),
        (
            "members = [\"libs/*\"]\nexclude = [\"libs/b?\"]",
            "libs/lib-a",
        ),
        (
            "members = [\"libs/*\"]\nexclude = [\"libs/{b,c}\"]",
            "libs/lib-a",
        ),
    ] {
        let root = format!("{PEP621}\n[tool.uv.workspace]\n{members}\n");
        cases.push((
            own(&[
                ("pyproject.toml", &root),
                (&format!("{member}/pyproject.toml"), &uv_dep),
                ("uv.lock", UV_ROOT),
            ]),
            "uv.lock",
            format!("pyproject.toml {pattern}"),
        ));
    }
    // JavaScript: the root is not a member, and a version range must be one Vorda evaluates
    // that the member's own version satisfies.
    let ws = r#"["packages/*"]"#;
    let two = npm_lock_with(ws, &["packages/member", "packages/b"]);
    for (root_name, member_version, spec) in [
        ("demo", Some("1.0.0"), "^2.0.0"),
        ("demo", Some("1.0.0"), "latest"),
        ("demo", None, "^1.0.0"),
        ("demo", Some("1.0.0"), ">=1.0.0"),
        ("demo", Some("1.0.0"), "1.x"),
        ("demo", Some("1.0.0"), "~1.1.0"),
        ("demo", Some("1.0.0-beta.1"), "^1.0.0-beta.0"),
        ("demo", Some("1.0.0"), "1.0.0 || 2.0.0"),
        ("demo", Some("1.0.0"), ""),
        ("demo", Some("1.0.0"), "workspace:^2.0.0"),
        ("demo", Some("1.0.0"), "workspace:latest"),
        ("demo", Some("1.0.0"), "github:org/member"),
        ("demo", Some("v1.0.0"), "^1.0.0"),
    ] {
        let root = format!(r#"{{"name":"{root_name}","version":"1.0.0","workspaces":{ws}}}"#);
        let version = member_version.map_or(String::new(), |v| format!(r#","version":"{v}""#));
        let member = format!(r#"{{"name":"member"{version}}}"#);
        let b = format!(r#"{{"name":"b","version":"1.0.0","dependencies":{{"member":"{spec}"}}}}"#);
        cases.push((
            own(&[
                ("package.json", &root),
                ("packages/member/package.json", &member),
                ("packages/b/package.json", &b),
                ("package-lock.json", &two),
            ]),
            "package-lock.json",
            "workspace member packages/b's package.json declares dependencies but package-lock.json lists none (member in dependencies)".into(),
        ));
    }
    // A member depending on the root's name gets it from the registry (npm and bun).
    let lodash_root = r#"{"name":"lodash","version":"1.0.0","workspaces":["packages/*"]}"#;
    let a_lodash = r#"{"name":"a","version":"1.0.0","dependencies":{"lodash":"^1.0.0"}}"#;
    let bun_a = r#"{"lockfileVersion":1,"workspaces":{"":{"name":"lodash"},"packages/a":{"name":"a","dependencies":{"lodash":"^1.0.0"}}},"packages":{"a":["a@workspace:packages/a"]}}"#;
    let npm_a = npm_lock_with(ws, &["packages/a"]);
    for lock in ["package-lock.json", "bun.lock"] {
        let text = if lock == "bun.lock" {
            bun_a
        } else {
            npm_a.as_str()
        };
        cases.push((
            own(&[
                ("package.json", lodash_root),
                ("packages/a/package.json", a_lodash),
                (lock, text),
            ]),
            lock,
            "lodash in dependencies".into(),
        ));
    }
    // Two members with one name: which one a dependency means is not known.
    let twins = npm_lock_with(ws, &["packages/a", "packages/b"]);
    cases.push((
        own(&[
            (
                "package.json",
                r#"{"name":"demo","workspaces":["packages/*"]}"#,
            ),
            (
                "packages/a/package.json",
                r#"{"name":"same","version":"1.0.0"}"#,
            ),
            (
                "packages/b/package.json",
                r#"{"name":"same","version":"2.0.0"}"#,
            ),
            ("package-lock.json", &twins),
        ]),
        "package-lock.json",
        "two workspace members are named same".into(),
    ));
    // Python: a project never provides its own name, and a direct reference is not local.
    let self_dep = "[project]\nname = \"requests\"\nversion = \"0.1.0\"\ndependencies = [\"requests==2.25.0\"]\n";
    let uv_self = UV_ROOT.replace("demo", "requests");
    let pylock_self = ROOT_PYLOCK.replace("demo", "requests");
    let poetry_self = "[tool.poetry]\nname = \"requests\"\nversion = \"0.1.0\"\n\n[tool.poetry.dependencies]\npython = \"^3.10\"\nrequests = \"^2.25\"\n";
    let poetry_lock = "package = []\n[metadata]\nlock-version = \"2.1\"\n";
    for (manifest, lock, text, detail) in [
        (
            self_dep,
            "uv.lock",
            uv_self.as_str(),
            "lists none (requests)",
        ),
        (
            self_dep,
            "pylock.toml",
            pylock_self.as_str(),
            "lists none (requests)",
        ),
        (
            poetry_self,
            "poetry.lock",
            poetry_lock,
            "lists none (requests)",
        ),
    ] {
        cases.push((
            own(&[("pyproject.toml", manifest), (lock, text)]),
            lock,
            detail.into(),
        ));
    }
    let by_url = "names a dependency by URL or path";
    for deps in [
        "dependencies = [\"demo @ https://example.com/evil-1.0-py3-none-any.whl\"]",
        "dependencies = [\"demo@https://example.com/evil.whl\"]",
        "dependencies = [\"demo [x] @ git+https://github.com/org/demo.git\"]",
        "dependencies = []\n\n[project.optional-dependencies]\ndev = [\"demo @ https://example.com/pkg.whl\"]",
        "dependencies = []\n\n[dependency-groups]\ndev = [\"demo @ file:///tmp/demo\"]",
        "dependencies = []\n\n[tool.uv]\ndev-dependencies = [\"demo @ ./vendor/demo\"]",
    ] {
        let manifest = format!("[project]\nname = \"demo\"\nversion = \"0.1.0\"\n{deps}\n");
        cases.push((
            own(&[("pyproject.toml", &manifest), ("uv.lock", UV_ROOT)]),
            "uv.lock",
            by_url.into(),
        ));
    }
    // uv takes a member from the workspace only through `{ workspace = true }`.
    let member = pyproject("member", "");
    let uv_member = uv_lock_with(&["packages/member"]);
    let ws_root = |deps: &str, sources: &str| {
        format!("[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [{deps}]\n{sources}\n[tool.uv.workspace]\nmembers = [\"packages/member\"]\n")
    };
    for (root, member_text, detail) in [
        (ws_root("\"member\"", ""), member.clone(), "lists none (member)"),
        (ws_root("\"member>=0.1\"", ""), member.clone(), "lists none (member)"),
        (
            ws_root("\"member\"", "\n[tool.uv.sources]\nmember = { git = \"https://github.com/org/member.git\" }\n"),
            member.clone(),
            "lists none (member)",
        ),
        (
            ws_root("\"member\"", "\n[tool.uv.sources]\nmember = { workspace = false }\n"),
            member.clone(),
            "lists none (member)",
        ),
        (
            ws_root("\"member\"", "\n[tool.uv.sources]\nmember = { path = \"packages/member\" }\n"),
            member.clone(),
            "lists none (member)",
        ),
        (
            ws_root("\"member\"", "\n[tool.uv.sources]\nmember = [{ workspace = true, marker = \"sys_platform == 'linux'\" }]\n"),
            member.clone(),
            "lists none (member)",
        ),
        (
            ws_root("\"member\"", "\n[tool.uv.sources]\nother = { workspace = true }\n"),
            member.clone(),
            "lists none (member)",
        ),
        (
            ws_root("\"member @ git+https://github.com/org/member.git\"", "\n[tool.uv.sources]\nmember = { workspace = true }\n"),
            member.clone(),
            by_url,
        ),
        // The member's own source for a name replaces the root's.
        (
            ws_root("", "\n[tool.uv.sources]\ndemo = { workspace = true }\n"),
            "[project]\nname = \"member\"\nversion = \"0.1.0\"\ndependencies = [\"demo\"]\n\n[tool.uv.sources]\ndemo = { index = \"internal\" }\n".to_string(),
            "lists none (demo)",
        ),
        // A member never provides its own name, even through a workspace source.
        (
            ws_root("", "\n[tool.uv.sources]\nmember = { workspace = true }\n"),
            pyproject("member", "\"member\""),
            "lists none (member)",
        ),
    ] {
        cases.push((
            own(&[
                ("pyproject.toml", &root),
                ("packages/member/pyproject.toml", &member_text),
                ("uv.lock", &uv_member),
            ]),
            "uv.lock",
            detail.into(),
        ));
    }
    // Poetry has no workspace members: a path dependency is outside the lock.
    let poetry_path = "[tool.poetry]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[tool.poetry.dependencies]\npython = \"^3.10\"\nmember = { path = \"packages/member\" }\n";
    cases.push((
        own(&[
            ("pyproject.toml", poetry_path),
            ("packages/member/pyproject.toml", &member),
            ("poetry.lock", poetry_lock),
        ]),
        "poetry.lock",
        "lists none (member)".into(),
    ));
    // Two uv members with one name, and a member folder named node_modules (uv reads it).
    let same_root = "[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"same\"]\n\n[tool.uv.sources]\nsame = { workspace = true }\n\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\n";
    let same = pyproject("same", "");
    let uv_two = uv_lock_with(&["packages/a", "packages/b"]);
    cases.push((
        own(&[
            ("pyproject.toml", same_root),
            ("packages/a/pyproject.toml", &same),
            ("packages/b/pyproject.toml", &same),
            ("uv.lock", &uv_two),
        ]),
        "uv.lock",
        "two workspace members are named same".into(),
    ));
    let uv_star = format!("{PEP621}\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\n");
    cases.push((
        own(&[
            ("pyproject.toml", &uv_star),
            ("packages/node_modules/pyproject.toml", &uv_dep),
            ("uv.lock", UV_ROOT),
        ]),
        "uv.lock",
        "names workspace member packages/node_modules but uv.lock does not list it".into(),
    ));
    for (files, lock, detail) in cases {
        let files: Vec<(&str, &str)> = files
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        unknown_both_ways(&files, lock, &detail);
    }
}

/// A uv `exclude` glob is not read the way uv reads it (`dir/**` keeps `dir`), and bun
/// fetches `*` from the registry for a prerelease member. Both are unknown, never clean.
#[test]
fn a_wildcard_uv_exclude_or_a_prerelease_member_leaves_a_first_party_only_lock_unknown() {
    let exclude = "has a workspace exclude pattern Vorda does not match against disk";
    let requests = pyproject("legacy", "\"requests==2.25.0\"");
    type Case = (Vec<(String, String)>, &'static str, String);
    let mut cases: Vec<Case> = Vec::new();
    let own = |files: &[(&str, &str)]| -> Vec<(String, String)> {
        files
            .iter()
            .map(|(p, t)| (p.to_string(), t.to_string()))
            .collect()
    };
    // (members, exclude, member the lock lists, member uv keeps that the lock lacks)
    for (members, glob, listed, kept) in [
        // The lock predates packages/legacy.
        (
            "packages/*",
            "packages/legacy/**",
            "packages/a",
            "packages/legacy",
        ),
        ("libs/**", "libs/old/**", "libs/a", "libs/old"),
        // The lock predates packages/a.
        ("packages/*", "packages/a/**", "packages/b", "packages/a"),
        ("packages/*", "./packages/a/**/", "packages/b", "packages/a"),
        // Other wildcards in exclude.
        (
            "packages/*",
            "packages/legacy/*",
            "packages/a",
            "packages/legacy",
        ),
        ("packages/**", "packages/*", "packages/a", "packages/legacy"),
        ("packages/*", "*", "packages/a", "packages/legacy"),
    ] {
        let root = format!(
            "{PEP621}\n[tool.uv.workspace]\nmembers = [\"{members}\"]\nexclude = [\"{glob}\"]\n"
        );
        let name = listed.rsplit('/').next().unwrap();
        cases.push((
            own(&[
                ("pyproject.toml", &root),
                (&format!("{listed}/pyproject.toml"), &pyproject(name, "")),
                (&format!("{kept}/pyproject.toml"), &requests),
                ("uv.lock", &uv_lock_with(&[listed])),
            ]),
            "uv.lock",
            format!("pyproject.toml {exclude} ({glob})"),
        ));
    }
    // A valid lock uv wrote with `dir/**` excluded lists `dir`: unknown, not a stale-lock claim.
    let neon_valid = format!(
        "{PEP621}\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\nexclude = [\"packages/a/**\"]\n"
    );
    cases.push((
        own(&[
            ("pyproject.toml", &neon_valid),
            ("packages/a/pyproject.toml", &pyproject("a", "")),
            ("packages/b/pyproject.toml", &pyproject("b", "")),
            ("uv.lock", &uv_lock_with(&["packages/a", "packages/b"])),
        ]),
        "uv.lock",
        format!("pyproject.toml {exclude} (packages/a/**)"),
    ));
    // A member whose version is not a plain `X.Y.Z` is never local, whatever the spec (bun
    // fetches `*` for a prerelease from the registry). npm and bun locks alike.
    let npm_lock = npm_lock_with(r#"["packages/*"]"#, &["packages/member"]);
    for (version, spec) in [
        // Bun and `*` on a prerelease.
        (r#""2.0.0-alpha.1""#, "*"),
        (r#""1.0.0-alpha.1""#, "*"),
        (r#""1.0.0-alpha.1""#, "x"),
        (r#""1.0.0-alpha.1""#, ""),
        (r#""1.0.0-alpha.1""#, "workspace:*"),
        (r#""1.0.0-alpha.1""#, "workspace:^"),
        (r#""1.0.0-alpha.1""#, "^1.0.0-alpha.0"),
        (r#""1.0.0-alpha.1""#, "file:packages/member"),
        (r#""1.0.0+build.5""#, "*"),
        (r#""1.0.0""#, "x"),
        (r#""1.0.0""#, ""),
        ("1", "*"),
        ("null", "*"),
    ] {
        let root = format!(
            r#"{{"name":"demo","workspaces":["packages/*"],"dependencies":{{"member":"{spec}"}}}}"#
        );
        let member = format!(r#"{{"name":"member","version":{version}}}"#);
        let bun = format!(
            r#"{{"lockfileVersion":1,"workspaces":{{"":{{"name":"demo","dependencies":{{"member":"{spec}"}}}},"packages/member":{{"name":"member","version":{version}}}}},"packages":{{"member":["member@workspace:packages/member"]}}}}"#
        );
        for (lock, text) in [
            ("bun.lock", bun.as_str()),
            ("package-lock.json", npm_lock.as_str()),
        ] {
            cases.push((
                own(&[
                    ("package.json", &root),
                    ("packages/member/package.json", &member),
                    (lock, text),
                ]),
                lock,
                format!("package.json declares dependencies but {lock} lists none (member in dependencies)"),
            ));
        }
    }
    for (files, lock, detail) in cases {
        let files: Vec<(&str, &str)> = files
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        unknown_both_ways(&files, lock, &detail);
    }
}

/// The plain forms Vorda proves stay complete: trailing `*` or `**`, literal folders, ranges
/// the member's version satisfies, `workspace:` links and uv workspace sources.
#[test]
fn a_first_party_only_lock_in_the_plain_forms_is_complete() {
    let ws_lock = |ws: &str, members: &[&str]| npm_lock_with(ws, members);
    let member = r#"{"name":"member","version":"1.2.3"}"#;
    let mut cases: Vec<Vec<(String, String)>> = Vec::new();
    for (ws, folder) in [
        (r#"["packages/**"]"#, "packages/x/member"),
        (r#"["packages/*"]"#, "packages/member"),
        (r#"["./packages/*/"]"#, "packages/member"),
        (r#"["packages/member"]"#, "packages/member"),
        (r#"["*"]"#, "member"),
        (
            r#"{"packages":["packages/*"],"nohoist":["**/x"]}"#,
            "packages/member",
        ),
    ] {
        for spec in [
            "^1.0.0",
            "~1.2.0",
            "1.2.3",
            "*",
            "workspace:*",
            "workspace:^1.2.0",
            "file:",
        ] {
            let spec = if spec == "file:" {
                format!("file:{folder}")
            } else {
                spec.to_string()
            };
            let root = format!(
                r#"{{"name":"demo","workspaces":{ws},"dependencies":{{"member":"{spec}"}}}}"#
            );
            let lock_ws = if ws.starts_with('{') {
                r#"["packages/*"]"#
            } else {
                ws
            };
            cases.push(vec![
                ("package.json".into(), root),
                (format!("{folder}/package.json"), member.into()),
                ("package-lock.json".into(), ws_lock(lock_ws, &[folder])),
            ]);
        }
    }
    // npm and bun link `*` to a member with no version (turborepo's fixtures do this).
    for spec in ["*", "workspace:*"] {
        let root = format!(
            r#"{{"name":"demo","workspaces":["packages/*"],"dependencies":{{"member":"{spec}"}}}}"#
        );
        cases.push(vec![
            ("package.json".into(), root),
            (
                "packages/member/package.json".into(),
                r#"{"name":"member"}"#.into(),
            ),
            (
                "package-lock.json".into(),
                ws_lock(r#"["packages/*"]"#, &["packages/member"]),
            ),
        ]);
    }
    let uv_root = |sources: &str, members: &str| {
        format!("[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"member>=0.1 ; python_version >= '3.8'\"]\n\n[tool.uv.sources]\n{sources}\n\n[tool.uv.workspace]\nmembers = [{members}]\n")
    };
    for (sources, members, folder) in [
        (
            "member = { workspace = true }",
            "\"packages/**\"",
            "packages/x/member",
        ),
        (
            "Member = { workspace = true }",
            "\"packages/*\"",
            "packages/member",
        ),
        (
            "member = { workspace = true }",
            "\"packages/member\"",
            "packages/member",
        ),
    ] {
        cases.push(vec![
            ("pyproject.toml".into(), uv_root(sources, members)),
            (format!("{folder}/pyproject.toml"), pyproject("member", "")),
            ("uv.lock".into(), uv_lock_with(&[folder])),
        ]);
    }
    for files in cases {
        let files: Vec<(&str, &str)> = files
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        complete(&files, &[]);
        let lock = files.last().unwrap().0;
        let (code, data) = inventory_at(&files, lock);
        assert_eq!(
            (code, data["status"].as_str()),
            (0, Some("complete")),
            "{lock}: {data}"
        );
    }
    // A literal exclude (bare, trailing `/` or leading `./`) drops the folder in uv too, so a
    // lock written without it is complete. (A folder scan still flags the excluded folder.)
    for glob in ["packages/legacy", "packages/legacy/", "./packages/legacy"] {
        let root = format!(
            "{PEP621}\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\nexclude = [\"{glob}\"]\n"
        );
        let a = pyproject("a", "");
        let legacy = pyproject("legacy", "\"requests==2.25.0\"");
        let lock = uv_lock_with(&["packages/a"]);
        let files = [
            ("pyproject.toml", root.as_str()),
            ("packages/a/pyproject.toml", a.as_str()),
            ("packages/legacy/pyproject.toml", legacy.as_str()),
            ("uv.lock", lock.as_str()),
        ];
        let (code, data) = inventory_at(&files, "uv.lock");
        assert_eq!(
            (code, data["status"].as_str()),
            (0, Some("complete")),
            "{glob}: {data}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_symlinked_workspace_folder_keeps_a_first_party_only_lock_unknown() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    let elsewhere = temp.path().join("elsewhere/b");
    fs::create_dir_all(root.join("packages/a")).unwrap();
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"demo","workspaces":["packages/*"]}"#,
    )
    .unwrap();
    fs::write(root.join("packages/a/package.json"), r#"{"name":"a"}"#).unwrap();
    fs::write(
        elsewhere.join("package.json"),
        r#"{"name":"b","dependencies":{"lodash":"4.17.20"}}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.join("packages/b")).unwrap();
    fs::write(
        root.join("package-lock.json"),
        npm_lock_with(r#"["packages/*"]"#, &["packages/a"]),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(temp.path().join("state"))
        .args(["inventory", "--root"])
        .arg(root.join("package-lock.json"))
        .output()
        .unwrap();
    let data: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(2), "{data}");
    assert!(
        data["errors"]
            .to_string()
            .contains("packages/b is a symlink the workspace patterns in package.json reach"),
        "{data}"
    );
}

#[test]
fn a_requirements_file_with_only_options_is_unknown() {
    for text in [
        "-c constraints.txt\n",
        "--index-url https://example.invalid/simple\n",
        "--find-links ./wheels\n",
        "--hash=sha256:0000000000000000000000000000000000000000000000000000000000000000\n",
    ] {
        unknown(&[("requirements.txt", text)], "no readable package entries");
    }
}

#[test]
fn a_requirements_file_may_start_with_a_byte_order_mark() {
    complete(
        &[("requirements.txt", "\u{feff}django==2.2.0\n")],
        &["PyPI:django@2.2.0"],
    );
}

#[cfg(unix)]
#[test]
fn a_linked_folder_is_unknown_unless_its_target_is_read_inside_the_root() {
    let temp = tempfile::tempdir().unwrap();
    let (root, outside) = (temp.path().join("project"), temp.path().join("outside"));
    for dir in [
        root.join("real"),
        root.join("node_modules/pkg"),
        outside.clone(),
    ] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::write(root.join("package-lock.json"), CLEAN_LOCK).unwrap();
    let run = || {
        let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
            .arg("--state")
            .arg(temp.path().join("state"))
            .args(["inventory", "--root"])
            .arg(&root)
            .output()
            .unwrap();
        let data: Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code().unwrap(), data)
    };
    std::os::unix::fs::symlink(root.join("real"), root.join("docs")).unwrap();
    let (code, data) = run();
    assert_eq!((code, &data["status"]), (0, &json!("complete")), "{data}");
    assert!(
        data["warnings"].to_string().contains("is read there"),
        "{data}"
    );
    let stderr = || {
        let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
            .arg("--state")
            .arg(temp.path().join("state"))
            .args(["inventory", "--root"])
            .arg(&root)
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    // Several harmless skips are one terminal line; --json still lists each.
    std::os::unix::fs::symlink(root.join("real"), root.join("more")).unwrap();
    let text = stderr();
    assert_eq!(text.matches("Warning:").count(), 1, "{text}");
    assert!(
        !text.contains("docs") && text.contains("Skipped 2 symlinked folders"),
        "{text}"
    );
    fs::remove_file(root.join("more")).unwrap();
    fs::remove_file(root.join("docs")).unwrap();
    // Warnings printed to the terminal show invisible characters as `?`.
    let hidden = root.join("l\u{202E}k");
    std::os::unix::fs::symlink(root.join("real"), &hidden).unwrap();
    let stderr = stderr();
    assert!(
        stderr.contains("Warning: ") && stderr.contains("l?k"),
        "{stderr}"
    );
    assert!(!stderr.contains('\u{202E}'), "{stderr}");
    fs::remove_file(hidden).unwrap();
    for (link, target) in [
        ("ext", outside.clone()),
        ("dep", root.join("node_modules/pkg")),
    ] {
        std::os::unix::fs::symlink(target, root.join(link)).unwrap();
        let (code, data) = run();
        assert_eq!(code, 2, "{data}");
        assert!(
            data["errors"]
                .to_string()
                .contains(&format!("{link}: skipped symlink directory")),
            "{data}"
        );
        fs::remove_file(root.join(link)).unwrap();
    }
}

#[test]
fn a_go_standard_library_fix_moves_the_toolchain() {
    let temp = tempfile::tempdir().unwrap();
    let store = vorda::store::Store::open(temp.path()).unwrap();
    let finding = |name: &str, version: &str, fixed: &str| {
        json!({"asset":name,"package":{"ecosystem":"Go","name":name,"version":version,"path":"/p/go.mod"},
            "fixed":[fixed],"affected_ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":fixed}]}]})
    };
    for f in [
        finding("stdlib", "1.21.0", "1.21.6"),
        finding("golang.org/x/text", "v0.3.0", "0.3.8"),
    ] {
        store
            .db
            .execute(
                "INSERT INTO findings VALUES(?1,?2,1)",
                (f["asset"].as_str().unwrap(), f.to_string()),
            )
            .unwrap();
    }
    let commands = vorda::surfaces::advice::fix_commands(&store)
        .unwrap()
        .to_string();
    assert!(commands.contains("go get toolchain@go1.21.6"), "{commands}");
    assert!(!commands.contains("stdlib@"), "{commands}");
    assert!(
        commands.contains("go get golang.org/x/text@v0.3.8"),
        "{commands}"
    );
}

const PYLOCK: &str = "lock-version = \"1.0\"\ncreated-by = \"uv\"\n\n[[packages]]\nname = \"django\"\nversion = \"2.2.0\"\nmarker = \"python_version >= '3.8'\"\nsdist = { url = \"https://files.pythonhosted.org/django-2.2.0.tar.gz\", hashes = { sha256 = \"00\" } }\n\n[[packages]]\nname = \"app\"\ndirectory = { path = \".\", editable = true }\n";

#[test]
fn a_pylock_lists_its_registry_packages_and_skips_the_project_folder() {
    complete(&[("pylock.toml", PYLOCK)], &["PyPI:django@2.2.0"]);
    complete(&[("pylock.dev.toml", PYLOCK)], &["PyPI:django@2.2.0"]);
    // An empty pylock has no manifest beside it to show the project declares nothing.
    unknown(
        &[("pylock.toml", "lock-version = \"1.0\"\npackages = []\n")],
        "lists no packages",
    );
}

#[test]
fn a_pylock_entry_from_vcs_an_archive_or_outside_the_project_is_not_checked() {
    for (source, shown) in [
        ("vcs = { type = \"git\", url = \"https://example.invalid/x.git\", commit-id = \"ab\" }", "vcs"),
        ("archive = { url = \"https://example.invalid/x.tar.gz\", hashes = { sha256 = \"00\" } }", "archive"),
        ("directory = { path = \"../x\" }", "file:../x"),
    ] {
        let text = format!("{PYLOCK}\n[[packages]]\nname = \"x\"\nversion = \"1.0\"\n{source}\n");
        let data = unknown(&[("pylock.toml", &text)], "Uncheckable package entry");
        assert_eq!(packages(&data), ["PyPI:django@2.2.0"], "{data}");
        assert!(data["errors"].to_string().contains(shown), "{data}");
    }
}

#[test]
fn a_pylock_with_an_unknown_lock_version_is_not_read() {
    unknown(
        &[("pylock.toml", "lock-version = \"2.0\"\npackages = []\n")],
        "unsupported lock-version",
    );
    unknown(
        &[("pylock.toml", "packages = []\n")],
        "missing lock-version",
    );
    // Another letter case is named as unread, not silently ignored.
    unknown(&[("Pylock.toml", PYLOCK)], "Pylock.toml");
}

#[test]
fn files_in_a_requirements_folder_are_read_like_requirements_txt() {
    complete(
        &[
            ("requirements/base.txt", "django==2.2.0\n"),
            (
                "requirements/dev/test.txt",
                "--index-url https://example.invalid/simple\npytest==7.0.0  # tests\n",
            ),
            ("requirements/README.txt", "Pinned files live here.\n"),
        ],
        &["PyPI:django@2.2.0", "PyPI:pytest@7.0.0"],
    );
    unknown(
        &[("requirements/base.txt", "django==2.2.0\nhttpx>=0.27\n")],
        "uv pip compile base.txt",
    );
}

#[test]
fn a_requirements_in_without_a_compiled_file_is_read_for_its_pins() {
    complete(
        &[("requirements.in", "django==2.2.0\n")],
        &["PyPI:django@2.2.0"],
    );
    let data = unknown(
        &[("requirements.in", "django==2.2.0\nhttpx\n")],
        "uv pip compile requirements.in",
    );
    assert_eq!(packages(&data), ["PyPI:django@2.2.0"], "{data}");
    // A compiled file beside the input is read instead: its .txt, or a pylock that lists
    // every package the input names.
    complete(
        &[
            ("requirements.in", "Django>=2.2  # web\n"),
            ("pylock.toml", PYLOCK),
        ],
        &["PyPI:django@2.2.0"],
    );
    for input in ["httpx\n", "django\nhttpx\n", "-r base.in\ndjango\n"] {
        unknown(
            &[("requirements.in", input), ("pylock.toml", PYLOCK)],
            "requirements.in",
        );
    }
    complete(
        &[
            ("requirements/base.in", "httpx\n"),
            ("requirements/base.txt", "httpx==0.27.0\n"),
        ],
        &["PyPI:httpx@0.27.0"],
    );
}

#[cfg(unix)]
#[test]
fn an_unlistable_workspace_folder_keeps_a_first_party_only_lock_unknown() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    fs::create_dir_all(root.join("packages/a")).unwrap();
    fs::create_dir_all(root.join("packages/b")).unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"demo","workspaces":["packages/**"]}"#,
    )
    .unwrap();
    fs::write(
        root.join("package-lock.json"),
        npm_lock_with(r#"["packages/**"]"#, &[]),
    )
    .unwrap();
    let locked = root.join("packages/b");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    // Running as root reads the folder anyway; nothing to show then.
    let readable = fs::read_dir(&locked).is_ok();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(temp.path().join("state"))
        .args(["inventory", "--root"])
        .arg(root.join("package-lock.json"))
        .output()
        .unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    if readable {
        return;
    }
    let data: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(2), "{data}");
    assert!(
        data["errors"]
            .to_string()
            .contains("the folder packages/b cannot be listed to find workspace members"),
        "{data}"
    );
}
