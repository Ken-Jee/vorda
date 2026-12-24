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

fn assert_markers(name: &str, src: &str) {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join(name), src).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(result["errors"], json!([]), "{result}");
    let mut actual: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            let msg = finding["message"].as_str().unwrap();
            assert!(
                !msg.contains("CWE-"),
                "plain-English message must not embed CWE id: {msg}"
            );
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
    let want_code = if expected.is_empty() { 2 } else { 3 };
    assert_eq!(code, want_code, "{result}");
    assert_eq!(actual, expected, "{result}");
}

#[test]
fn py_sql_injection_variants() {
    let src = r#"from flask import Flask, request
import sqlite3

app = Flask(__name__)
ALLOWED_TABLES = ("users", "items")

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    conn = sqlite3.connect("app.db")
    c = conn.cursor()
    # 1. f-string SQL query
    q1 = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    c.execute(q1)  # CWE-89
    # 2. % formatting
    c.execute("SELECT * FROM users WHERE username = '%s'" % username)  # CWE-89
    # 3. .format()
    c.execute("DELETE FROM sessions WHERE user = '{}'".format(username))  # CWE-89
    # 4. String concatenation and +=
    q4 = "SELECT id FROM users WHERE name = '" + username + "'"
    c.execute(q4)  # CWE-89
    q5 = "UPDATE users SET active = 1 WHERE name = '"
    q5 += username + "'"
    c.execute(q5)  # CWE-89
    # 5. Safe parameterized queries
    c.execute("SELECT * FROM users WHERE username = ? AND password = ?", (username, password))
    c.execute("SELECT * FROM users WHERE username = %s", (username,))
    # 6. Safe integer coercion and allowlist check
    uid = int(request.args.get("id", "0"))
    c.execute(f"SELECT * FROM users WHERE id = {uid}")
    tbl = request.args.get("table", "users")
    if tbl in ALLOWED_TABLES:
        c.execute(f"SELECT * FROM {tbl}")
    # 7. Safe static SQL
    c.execute("SELECT count(*) FROM users")

class BlogView:
    def get(self, request, slug):
        term = request.GET["q"]
        q = f"SELECT * FROM blog_post WHERE title = '{term}'"
        User.objects.raw(q)  # CWE-89
        User.objects.raw("SELECT * FROM blog_post WHERE title = %s", [term])
        User.objects.raw(f"SELECT * FROM blog_post WHERE slug = '{slug}'")

def django_get_view(request):
    User.objects.extra(where=[f"name = '{request.GET['name']}'"])  # CWE-89

@app.get("/items/{item_id}")
def fastapi_item(item_id: int, search: str):
    cursor.execute(f"SELECT * FROM items WHERE id = {item_id}")
    cursor.execute(f"SELECT * FROM items WHERE name = '{search}'")  # CWE-89
"#;
    assert_markers("sql_lab.py", src);
}

#[test]
fn py_command_and_code_injection_variants() {
    let src = r#"from flask import Flask, request
import os
import subprocess
import shlex
import ast

app = Flask(__name__)

@app.route("/cmd", methods=["POST"])
def run_cmd():
    domain = request.form.get("domain", "")
    tool = request.form.get("tool", "")
    # 1. subprocess with shell=True
    cmd = f"dig {domain}"
    subprocess.Popen(cmd, shell=True)  # CWE-78
    subprocess.run("nslookup " + domain, shell=True)  # CWE-78
    # 2. os.system / os.popen
    os.system(f"ping -c 1 {domain}")  # CWE-78
    os.popen("whois " + domain)  # CWE-78
    # 3. Shell wrapper list and tainted binary
    subprocess.run(["sh", "-c", domain])  # CWE-78
    subprocess.check_output(["/bin/bash", "-c", f"echo {domain}"])  # CWE-78
    subprocess.run([tool, "--version"])  # CWE-78
    # 4. Safe subprocess with list args and shell=False
    subprocess.run(["dig", domain], shell=False)
    subprocess.Popen(["nslookup", domain])
    subprocess.run(["bash", "./report.sh", domain])
    safe_domain = shlex.quote(domain)
    os.system(f"dig {safe_domain}")
    os.system("uname -a")

@app.route("/eval", methods=["POST"])
def run_eval():
    expr = request.form.get("val", "")
    eval(expr)  # CWE-94
    exec(f"x = {expr}")  # CWE-94
    compile(expr, "<user>", "eval")  # CWE-94
    # Safe: ast.literal_eval, static eval, int() coercion
    ast.literal_eval(expr)
    eval("1 + 2")
    n = int(expr)
    eval(f"1 + {n}")
"#;
    assert_markers("cmd_eval.py", src);
}

#[test]
fn py_yaml_pickle_ssti_xxe_variants() {
    let src = r#"from flask import Flask, request, render_template, render_template_string
import base64
import pickle
import yaml
from yaml import load as yload, SafeLoader, FullLoader
import jinja2
import lxml.etree as ET
import xml.sax
from xml.sax.handler import feature_external_ges

app = Flask(__name__)

@app.route("/yaml", methods=["POST"])
def parse_yaml():
    stream = request.files["file"].stream
    yaml.load(stream, Loader=yaml.Loader)  # CWE-502
    yaml.load(stream, Loader=yaml.UnsafeLoader)  # CWE-502
    yaml.load(stream)  # CWE-502
    yaml.load(stream, yaml.Loader)  # CWE-502
    yaml.unsafe_load(stream)  # CWE-502
    yload(stream, Loader=FullLoader)  # CWE-502
    # Safe loaders (keyword, positional, subclass, splat)
    yaml.safe_load(stream)
    yaml.load(stream, Loader=yaml.SafeLoader)
    yaml.load(stream, Loader=yaml.CSafeLoader)
    yaml.load(stream, yaml.SafeLoader)
    yaml.load(stream, SafeLoader)
    yaml.load(stream, Loader=CustomSafeLoader)
    yaml.load(stream, Loader=custom_yaml.Loader)
    opts = {"Loader": yaml.SafeLoader}
    yaml.load(stream, **opts)
    yload(stream, Loader=SafeLoader)

class Loader(yaml.SafeLoader):
    pass

def parse_with_local_safe_loader(stream):
    yaml.load(stream, Loader)
    yaml.load(stream, Loader=Loader)

@app.route("/deser", methods=["POST"])
def deser():
    raw = request.form.get("data", "")
    decoded = base64.b64decode(raw)
    pickle.loads(decoded)  # CWE-502
    cookie = request.cookies.get("session")
    pickle.loads(base64.b64decode(cookie))  # CWE-502
    # Safe: unpickling non-HTTP local bytes
    local_bytes = b"\x80\x04N."
    pickle.loads(local_bytes)

@app.route("/ssti", methods=["POST"])
def ssti():
    name = request.form.get("name", "")
    render_template_string(f"<h1>Hello {name}</h1>")  # CWE-1336
    jinja2.Template("Hello " + name).render()  # CWE-1336
    env = jinja2.Environment()
    env.from_string(name).render()  # CWE-1336
    app.jinja_env.from_string(name).render()  # CWE-1336
    # Safe: fixed template string, render_template, or non-Jinja from_string
    render_template_string("<h1>Hello {{ name }}</h1>", name=name)
    render_template("hello.html", name=name)
    UUID.from_string(name)
    Version.from_string(name)

@app.route("/xxe", methods=["POST"])
def xxe():
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, True)  # CWE-611
    ET.XMLParser(resolve_entities=True)  # CWE-611
    # Safe: external entities disabled
    parser.setFeature(feature_external_ges, False)
    ET.XMLParser(resolve_entities=False)
"#;
    assert_markers("deser_ssti_xxe.py", src);
}

#[test]
fn py_ssrf_weak_hash_and_path_traversal_variants() {
    let src = r#"from flask import Flask, request, send_file
import hashlib
import os
from pathlib import Path
import requests
import urllib.request
from werkzeug.utils import secure_filename

app = Flask(__name__)
BASE_DIR = "/srv/blogs"

@app.route("/fetch", methods=["POST"])
def fetch():
    url = request.form.get("url", "")
    requests.get(url)  # CWE-918
    requests.request("POST", url)  # CWE-918
    urllib.request.urlopen(url)  # CWE-918
    # Safe: fixed trusted host prefix (only path interpolated) or static URL
    user = request.form.get("user", "")
    requests.get(f"https://api.example.com/users/{user}")
    requests.get("https://api.example.com/health")

def store_md5_password(user, password):
    user.password = hashlib.md5(password.encode()).hexdigest()  # CWE-916

def verify_sha1_password(user_password, stored_hash):
    sha1 = hashlib.sha1(user_password.encode("utf-8")).hexdigest()  # CWE-916
    return sha1 == stored_hash

def hash_via_new(password):
    return hashlib.new("md5", password.encode()).hexdigest()  # CWE-916

def hash_via_update(password):
    h = hashlib.sha1()
    h.update(password.encode())  # CWE-916
    return h.hexdigest()

def safe_hash_cases(password, encrypted_password, api_token, password_hash, flag_value, salt, username):
    # Safe: slow KDF, non-password values, usedforsecurity=False
    hashlib.scrypt(password.encode(), salt=b"1234", n=16384, r=8, p=1)
    hashlib.sha256(api_token.encode()).hexdigest()
    hashlib.md5(flag_value.encode()).hexdigest()
    hashlib.md5(password_hash.encode()).hexdigest()
    hashlib.md5(encrypted_password.encode()).hexdigest()
    cache_id = hashlib.md5(password.encode(), usedforsecurity=False).hexdigest()
    # Safe: HIBP k-anonymity SHA-1 breach-list lookup
    sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hex[:5], sha1_hex[5:]
    if suffix == "DEADBEEF":
        pass
    # Safe: pre-hashing before bcrypt
    pre = hashlib.sha1(password.encode()).digest()
    bcrypt.hashpw(pre, salt)
    # Safe: AES key derivation
    aes_key = hashlib.md5(password.encode()).digest()
    AES.new(aes_key, AES.MODE_CBC)
    # Safe: HTTP Digest Auth multi-input update
    h = hashlib.md5()
    h.update(username.encode())
    h.update(b":realm:")
    h.update(password.encode())
    ha1 = h.hexdigest()
    return cache_id, prefix, suffix, ha1

def lookup_range_prefix(password, expected):
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix = sha1[:5]
    if sha1 == expected:
        return prefix
    return None

def hibp_inline_slice(password):
    return hashlib.sha1(password.encode("utf-8")).hexdigest()[:5]

@app.route("/read", methods=["POST"])
def read_blog():
    blog = request.form.get("blog", "")
    file_path = os.path.join(os.path.dirname(__file__), blog)
    with open(file_path, "r") as f:  # CWE-22
        data = f.read()
    send_file(file_path)  # CWE-22
    (Path(BASE_DIR) / blog).read_text()  # CWE-22
    # Safe: basename, secure_filename, Path.name, or startswith/is_relative_to containment
    safe_name = os.path.basename(blog)
    with open(os.path.join(BASE_DIR, safe_name), "r") as f:
        _ = f.read()
    clean = secure_filename(blog)
    open(os.path.join(BASE_DIR, clean), "r")
    (Path(BASE_DIR) / Path(blog).name).read_text()
    resolved = os.path.realpath(file_path)
    if not resolved.startswith(BASE_DIR):
        return "denied", 403
    with open(resolved, "r") as f:
        return f.read()
"#;
    assert_markers("ssrf_hash_path.py", src);
}

#[test]
fn py_skips_venv_fails_closed_on_syntax_error_and_baselines() {
    let temp = tempfile::tempdir().unwrap();
    // Real virtual environments carry `pyvenv.cfg` and are skipped.
    fs::create_dir_all(temp.path().join(".venv/lib")).unwrap();
    fs::write(temp.path().join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    fs::write(
        temp.path().join(".venv/lib/ignored.py"),
        "import yaml\nyaml.load('x')\n",
    )
    .unwrap();
    fs::create_dir_all(temp.path().join("venv/lib")).unwrap();
    fs::write(temp.path().join("venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    fs::write(
        temp.path().join("venv/lib/ignored_venv.py"),
        "import yaml\nyaml.load('x')\n",
    )
    .unwrap();
    fs::create_dir_all(temp.path().join("site-packages/pkg")).unwrap();
    fs::write(
        temp.path().join("site-packages/pkg/ignored_site.py"),
        "import yaml\nyaml.load('x')\n",
    )
    .unwrap();
    // First-party `venv` source folders (no `pyvenv.cfg`) MUST be scanned across languages.
    fs::create_dir_all(temp.path().join("pkg/venv")).unwrap();
    fs::write(
        temp.path().join("pkg/venv/first_party.py"),
        "import yaml\ndef load_cfg(s):\n    return yaml.load(s, Loader=yaml.Loader)\n",
    )
    .unwrap();
    fs::create_dir_all(temp.path().join("src/myapp/venv")).unwrap();
    fs::write(
        temp.path().join("src/myapp/venv/app.js"),
        "const express = require('express');\nconst app = express();\napp.get('/eval', (req, res) => { eval(req.query.code); });\n",
    )
    .unwrap();

    fs::write(temp.path().join("broken.py"), "def broken(:\n    pass\n").unwrap();
    fs::write(
        temp.path().join("app.py"),
        "import yaml\ndef parse(s):\n    return yaml.load(s, Loader=yaml.Loader)\n",
    )
    .unwrap();

    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["files_scanned"], json!(3), "{result}");
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 3, "{result}");
    let mut paths: Vec<&str> = findings
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        vec!["app.py", "pkg/venv/first_party.py", "src/myapp/venv/app.js"],
        "{result}"
    );
    assert!(
        findings.iter().any(|f| f["path"] == "app.py"
            && f["rule"] == "py-unsafe-yaml-load"
            && f["cwe"] == "CWE-502"),
        "{result}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["path"] == "src/myapp/venv/app.js" && f["cwe"] == "CWE-94"),
        "{result}"
    );
    assert_eq!(result["errors"].as_array().unwrap().len(), 1, "{result}");
    assert_eq!(result["errors"][0]["path"], json!("broken.py"));

    // Verify SARIF includes Python rule metadata and exact CWE.
    let (sarif_code, sarif) = scan(temp.path(), &["--sarif"]);
    assert_eq!(sarif_code, 3, "{sarif}");
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert!(
        rules
            .iter()
            .any(|r| r["id"] == "py-unsafe-yaml-load" && r["properties"]["cwe"] == "CWE-502"),
        "{sarif}"
    );

    // Verify baseline survives line shift.
    fs::remove_file(temp.path().join("broken.py")).unwrap();
    fs::remove_file(temp.path().join("pkg/venv/first_party.py")).unwrap();
    fs::remove_file(temp.path().join("src/myapp/venv/app.js")).unwrap();
    let baseline = temp.path().join("baseline.json");
    let (wcode, _) = scan(
        temp.path(),
        &["--write-baseline", baseline.to_str().unwrap(), "--json"],
    );
    assert_eq!(wcode, 3);
    let mut bl: Value = serde_json::from_str(&fs::read_to_string(&baseline).unwrap()).unwrap();
    bl["accepted"][0]["reason"] = json!("reviewed in test");
    fs::write(&baseline, serde_json::to_string_pretty(&bl).unwrap()).unwrap();

    fs::write(
        temp.path().join("app.py"),
        "\n\n# shifted down\nimport yaml\ndef parse(s):\n    return yaml.load(s, Loader=yaml.Loader)\n",
    )
    .unwrap();
    let (bcode, bres) = scan(
        temp.path(),
        &["--baseline", baseline.to_str().unwrap(), "--json"],
    );
    assert_eq!(bcode, 2, "{bres}");
    assert_eq!(bres["findings"][0]["accepted"], json!(true), "{bres}");
}

#[test]
fn py_compound_guards_safe_join_and_non_web_scoping() {
    let web_src = r#"from flask import Flask, request
import os
import re
from werkzeug.security import safe_join

app = Flask(__name__)
BASE_DIR = "/srv/data"

@app.route("/guarded")
def guarded():
    raw_id = request.args.get("id", "")
    slug = request.args.get("slug", "")
    rel = request.args.get("file", "")
    resolved = os.path.realpath(os.path.join(BASE_DIR, rel))

    if isinstance(raw_id, (int, float)) and resolved.startswith(BASE_DIR):
        cursor.execute(f"SELECT * FROM items WHERE id = {raw_id}")
        open(resolved, "r")

    if os.path.commonpath([BASE_DIR, resolved]) == BASE_DIR:
        open(resolved, "r")

    if re.fullmatch(r"[a-zA-Z0-9_-]+", slug):
        cursor.execute(f"SELECT * FROM posts WHERE slug = '{slug}'")

    joined = safe_join(BASE_DIR, rel)
    open(joined, "r")

    other = os.path.realpath(os.path.join(BASE_DIR, rel))
    if not raw_id.isdigit() or not other.startswith(BASE_DIR):
        return "bad", 400
    cursor.execute(f"SELECT * FROM items WHERE id = {raw_id}")
    open(other, "r")

    checked = os.path.realpath(os.path.join(BASE_DIR, rel))
    assert checked.startswith(BASE_DIR)
    open(checked, "r")

def _internal_helper(request, path):
    return open(path, "r").read()

def sendfile(request, filename, **kwargs):
    return open(filename, "rb")

@mock.patch("pkg.tasks.release_lock")
def test_with_mock_patch(mock_release, tmp_path):
    return open(os.path.join(tmp_path, "marker"), "r").read()

@mock.route("/not-a-web-route")
def mock_route_helper(path):
    return open(path, "r").read()
"#;
    assert_markers("guarded_web.py", web_src);

    let non_web_src = r#"import pytest

def test_reader(request, tmp_path):
    return open(tmp_path, "r").read()

class HttpAdapter:
    def send(self, request, cert):
        return open(cert, "r").read()
"#;
    assert_markers("test_non_web.py", non_web_src);
}

#[test]
fn py_fails_closed_when_syntax_tree_or_analysis_budget_exceeded() {
    // 1. Exceeds syntax-tree node budget (>100,000 nodes) while staying under 1 MiB.
    let temp = tempfile::tempdir().unwrap();
    let mut wide = String::with_capacity(160_000);
    wide.push_str("a = 1\nb = 2\n");
    for _ in 0..14_000 {
        wide.push_str("x = a + b\n");
    }
    fs::write(temp.path().join("wide.py"), &wide).unwrap();
    let (code, result) = scan(temp.path(), &["--json"]);
    assert_eq!(code, 2, "{result}");
    assert_eq!(result["files_scanned"], json!(0), "{result}");
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{result}");
    assert_eq!(errors[0]["path"], json!("wide.py"));
    assert!(
        errors[0]["error"]
            .as_str()
            .unwrap()
            .contains("node or depth limit"),
        "{result}"
    );

    // 2. Stays well under 100,000 AST nodes, but exceeds the Python analysis step budget.
    let temp2 = tempfile::tempdir().unwrap();
    let mut heavy = String::from("import hashlib\ndef check(password):\n");
    for i in 0..700 {
        heavy.push_str(&format!(
            "    h{i} = hashlib.md5(password.encode()).hexdigest()\n"
        ));
    }
    fs::write(temp2.path().join("heavy.py"), &heavy).unwrap();
    let (code2, result2) = scan(temp2.path(), &["--json"]);
    assert_eq!(code2, 2, "{result2}");
    assert_eq!(result2["files_scanned"], json!(0), "{result2}");
    let errors2 = result2["errors"].as_array().unwrap();
    assert_eq!(errors2.len(), 1, "{result2}");
    assert_eq!(errors2[0]["path"], json!("heavy.py"));
    assert!(
        errors2[0]["error"]
            .as_str()
            .unwrap()
            .contains("step or depth limit"),
        "{result2}"
    );
}

#[test]
fn py_real_app_fp_shapes_and_probes_stay_clean() {
    let src = r#"from flask import Flask, request, abort
import os
import sys
from pathlib import Path
from re import compile
import pytest
import requests

app = Flask(__name__)
BASE_DIR = "/srv/docs"
BASE = "https://api.example.com/"
API = os.environ.get("API_URL")

# 1. Undecorated helper functions taking `request` must not taint secondary params
#    (Label Studio build_localfile_response, Open WebUI search_external/yandex, Django helper).
def build_localfile_response(request, full_path, download=False):
    return open(full_path, "rb")

def search_external(request, external_url, query):
    return requests.post(external_url, json={"q": query})

def search_yandex(request, yandex_search_url, query):
    return requests.get(yandex_search_url, params={"q": query})

def render_report(request, template_path, context):
    return open(template_path, "r").read()

# 2. Pytest fixture in a file that imports Flask must not treat `request` as HTTP input.
@pytest.fixture
def datafile(request, tmp_path):
    return open(request.param, "r").read()

# 3. `from re import compile` shadows builtin `compile`.
@app.route("/regex")
def regex_compile():
    pat = request.args["p"]
    return compile(pat)

# 4. Guard on `.resolve().is_relative_to(...)` (Nautobot shape).
@app.route("/docs/<path:rel>")
def serve_doc(rel):
    docs_dir = Path(BASE_DIR)
    file_path = docs_dir / rel
    if not file_path.resolve().is_relative_to(docs_dir.resolve()):
        return "forbidden", 403
    with open(file_path, "rb") as f:
        return f.read()

# 5. Guard on `.upper() == 'TXT'` (calibre-web shape).
@app.route("/book")
def get_book():
    book_format = request.args.get("format", "")
    if book_format.upper() == "TXT":
        with open(os.path.join(BASE_DIR, book_format), "r") as f:
            return f.read()
    return "unsupported", 400

# 6. Dynamic untainted allowlist from `os.listdir(...)` (CTFd shape).
@app.route("/plugin")
def load_plugin():
    plugin = request.args.get("plugin", "")
    config_html_plugins = [name for name in os.listdir(BASE_DIR)]
    if plugin in config_html_plugins:
        return open(os.path.join(BASE_DIR, plugin), "r").read()
    return "missing", 404

# 7. Guards exiting via `abort(...)` and `sys.exit(...)`.
@app.route("/abort-guards")
def abort_guards():
    raw_id = request.args.get("id", "")
    if not raw_id.isdigit():
        abort(400)
    cursor.execute(f"SELECT * FROM items WHERE id = {raw_id}")

    rel = request.args.get("file", "")
    resolved = os.path.realpath(os.path.join(BASE_DIR, rel))
    if not resolved.startswith(BASE_DIR):
        abort(403)
    open(resolved, "r")

    other = request.args.get("other", "")
    if not other.isdigit():
        sys.exit(1)
    cursor.execute(f"SELECT * FROM items WHERE id = {other}")

# 8. Flask typed route converters and `request.args.get(..., type=int)`.
@app.route("/u/<int:user_id>/<uuid:item_id>")
def typed_route(user_id, item_id):
    page = request.args.get("page", 1, type=int)
    cursor.execute(f"SELECT * FROM items WHERE user_id = {user_id} AND id = '{item_id}' LIMIT {page}")

# 9. Fixed-origin URLs starting with untainted configured base + path.
@app.route("/proxy")
def proxy_api():
    uid = request.args.get("uid", "")
    requests.get(f"{settings.API_URL}/users/{uid}")
    requests.get(API + "/users/" + uid)
    requests.get("{}/users/{}".format(API, uid))
    requests.get("%s/users/%s" % (API, uid))
    requests.get(f"{BASE}users/{uid}")
    # Genuine SSRF must still be reported!
    host = request.args.get("host", "")
    requests.get(f"https://{host}/api")  # CWE-918
    target = request.args.get("target", "")
    requests.get(target + "/subview/")  # CWE-918
"#;
    assert_markers("real_app_fp_shapes.py", src);
}

#[test]
fn py_weak_guards_do_not_hide_real_findings() {
    let src = r#"from flask import Flask, request
import os
import re
import shlex

app = Flask(__name__)
BASE_DIR = "/srv/reports"

@app.route("/weak-guards")
def weak_guards():
    name = request.args.get("name", "")
    # 1. `startswith("report_")` without path normalization / separator cannot prevent `../`.
    if name.startswith("report_"):
        open(os.path.join(BASE_DIR, name), "r")  # CWE-22

    # 2. Weak regexes (alternation, broad printable ASCII hex range, `[A-z]` spanning punctuation).
    s1 = request.args.get("s1", "")
    if re.match(r"^[a-z]+|x$", s1):
        cursor.execute(f"SELECT * FROM t WHERE a = '{s1}'")  # CWE-89
    s2 = request.args.get("s2", "")
    if re.fullmatch(r"[\x20-\x7e]+", s2):
        cursor.execute(f"SELECT * FROM t WHERE a = '{s2}'")  # CWE-89
    s3 = request.args.get("s3", "")
    if re.fullmatch(r"^[A-z0-9]+$", s3):
        cursor.execute(f"SELECT * FROM t WHERE a = '{s3}'")  # CWE-89

    # 3. `if op != "==":` must NOT be misread as an equality guard!
    op = request.args.get("op", "")
    if op != "==":
        cursor.execute(f"SELECT * FROM t WHERE op = '{op}'")  # CWE-89

    # 4. `a in [b]` where `b` is request input is NOT an allowlist!
    a = request.args.get("a", "")
    b = request.args.get("b", "")
    if a in [b]:
        cursor.execute(f"SELECT * FROM t WHERE a = '{a}'")  # CWE-89

    # 5. `shlex.quote(x)` clears shell taint ONLY, never SQL taint!
    q = shlex.quote(request.args.get("q", ""))
    cursor.execute(f"SELECT * FROM t WHERE q = '{q}'")  # CWE-89

    # 6. Arbitrary `check_path_*` / `assert_is_*_path` calls must NOT clear path taint!
    p = os.path.join(BASE_DIR, request.args.get("p", ""))
    check_path_safe(p)
    open(p, "r")  # CWE-22
"#;
    assert_markers("weak_guards.py", src);
}

#[test]
fn py_rejects_python2_syntax_and_walks_unhandled_statements() {
    let py2_samples = [
        ("py2_print.py", "print 'hello'\n"),
        ("py2_chevron.py", "import sys\nprint >>sys.stderr, 'err'\n"),
        (
            "py2_print_cmd.py",
            r#"from flask import Flask, request
import os
app = Flask(__name__)

@app.route('/p')
def f():
    print os.popen('ping ' + request.args['h']).read()
"#,
        ),
        (
            "py2_except.py",
            "try:\n    pass\nexcept ValueError, e:\n    pass\n",
        ),
        ("py2_ne.py", "x = 1 <> 2\n"),
        ("py2_octal.py", "mode = 0777\n"),
        ("py2_long.py", "n = 10L\n"),
        ("py2_raise.py", "raise ValueError, 'bad'\n"),
        ("py2_ur.py", "s = ur'hello'\n"),
        ("py2_backtick.py", "s = `1`\n"),
    ];
    for (name, src) in py2_samples {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join(name), src).unwrap();
        let (code, result) = scan(temp.path(), &["--json"]);
        assert_eq!(code, 2, "{name}: {result}");
        assert_eq!(result["files_scanned"], json!(0), "{name}: {result}");
        let errors = result["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1, "{name}: {result}");
        assert_eq!(errors[0]["path"], json!(name), "{name}: {result}");
    }

    // Python 3 statements not explicitly matched by `walk_stmt` (such as `del x[...]`)
    // must still evaluate their child expressions, and Python 3.14 PEP 758
    // `except TypeError, ValueError:` must NOT be mistaken for Python 2.
    let del_src = r#"from flask import Flask, request
app = Flask(__name__)
cache = {}

@app.route("/del")
def remove():
    expr = request.args.get("expr", "")
    try:
        del cache[eval(expr)]  # CWE-94
    except TypeError, ValueError:
        pass
"#;
    assert_markers("del_stmt.py", del_src);
}

#[test]
fn py_branch_state_copies_exceed_step_budget_quickly() {
    // Shape 1: 8,000 assignments followed by 8,000 `if` statements (~230 KB).
    let mut shape1 = String::with_capacity(240_000);
    for i in 0..8_000 {
        shape1.push_str(&format!("v{i} = {i}\n"));
    }
    for i in 0..8_000 {
        shape1.push_str(&format!("if v{i}:\n    pass\n"));
    }

    // Shape 2: 20,000 unpacked names in one statement + 5,000 `if` statements (~250 KB).
    let mut shape2 = String::with_capacity(260_000);
    for i in 0..20_000 {
        if i > 0 {
            shape2.push(',');
        }
        shape2.push_str(&format!("a{i}"));
    }
    shape2.push_str(" = x\n");
    for i in 0..5_000 {
        shape2.push_str(&format!("if a{i}:\n    pass\n"));
    }

    for (name, src) in [("many_assign_if.py", shape1), ("many_unpack_if.py", shape2)] {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join(name), &src).unwrap();
        let started = std::time::Instant::now();
        let (code, result) = scan(temp.path(), &["--json"]);
        let elapsed = started.elapsed();
        assert!(
            elapsed.as_secs() < 5,
            "{name} took {elapsed:?}, expected fast budget abort: {result}"
        );
        assert_eq!(code, 2, "{name}: {result}");
        assert_eq!(result["files_scanned"], json!(0), "{name}: {result}");
        let errors = result["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1, "{name}: {result}");
        assert!(
            errors[0]["error"]
                .as_str()
                .unwrap()
                .contains("step or depth limit"),
            "{name}: {result}"
        );
    }
}

#[test]
fn py_generalized_safe_shapes_and_nearby_vulnerable_shapes() {
    let src = r#"from flask import Flask, request, abort, send_file
import os
import subprocess
import uuid
from pathlib import Path
import requests

app = Flask(__name__)
BASE_DIR = "/srv/data"

# 1. Leaving `except` blocks must not merge stale taint; non-leaving `except` MUST merge taint.
@app.route("/try-guard")
def try_guard():
    n = request.args.get("n", "")
    try:
        n = int(n)
    except ValueError:
        return "bad", 400
    cursor.execute(f"SELECT * FROM items WHERE id = {n}")
    open(os.path.join(BASE_DIR, str(n)), "r")

    n2 = request.args.get("n2", "")
    try:
        n2 = int(n2)
    except ValueError:
        abort(400)
    cursor.execute(f"SELECT * FROM items WHERE id = {n2}")

    u = request.args.get("u", "")
    try:
        u = uuid.UUID(u)
    except ValueError:
        raise ValueError("bad uuid")
    cursor.execute(f"SELECT * FROM items WHERE uid = '{u}'")

    # Nearby vulnerable: `except` does NOT leave -> `bad` stays tainted!
    bad = request.args.get("bad", "")
    try:
        bad = int(bad)
    except ValueError:
        log("not an int")
    cursor.execute(f"SELECT * FROM items WHERE id = {bad}")  # CWE-89

# 2. `subprocess` with `list + list` or `args + cmd_args`: check only the program / shell wrapper.
@app.route("/subproc")
def subproc_concat():
    arg = request.args.get("c", "")
    tool = request.args.get("tool", "")
    subprocess.run(["git", "log"] + [arg])
    args = [get_adb(), "-s", arg]
    subprocess.Popen(args + [arg])
    subprocess.run([cfg["BIN"], "--version"])

    # Nearby vulnerable shapes MUST still be reported:
    subprocess.run(["sh", "-c"] + [arg])  # CWE-78
    subprocess.run(["sh"] + ["-c", arg])  # CWE-78
    subprocess.run([tool] + ["--version"])  # CWE-78
    subprocess.run(["git", "log"] + [arg], shell=True)  # CWE-78
    subprocess.run("git log " + arg)  # CWE-78

# 3. Plain route segments (`<name>`, `<string:name>`, `{name}`): drop path taint only, keep SQL/shell.
@app.route("/shots/<int:task_id>/<screenshot>")
def get_shot(task_id, screenshot):
    open(os.path.join(BASE_DIR, "%s.jpg" % screenshot), "rb")
    # Nearby vulnerable: SQL & shell taint stay intact on plain route segments!
    cursor.execute(f"SELECT * FROM shots WHERE name = '{screenshot}'")  # CWE-89
    os.system(f"convert {screenshot}")  # CWE-78

@app.route("/report/<string:fmt>")
def get_report(fmt):
    send_file(os.path.join(BASE_DIR, f"report.{fmt}"))

@app.route("/files/<path:rel>")
def get_nested(rel):
    # `<path:...>` stays path-tainted!
    open(os.path.join(BASE_DIR, rel), "rb")  # CWE-22

@app.get("/api/{item}")
def fastapi_segment(item: str, extra: str):
    open(os.path.join(BASE_DIR, item), "r")
    cursor.execute(f"SELECT * FROM items WHERE k = '{item}'")  # CWE-89
    # Query parameter `extra` is NOT a route segment -> stays path-tainted!
    open(os.path.join(BASE_DIR, extra), "r")  # CWE-22

@app.get("/raw/{rel:path}")
def fastapi_path_segment(rel: str):
    open(os.path.join(BASE_DIR, rel), "r")  # CWE-22

# 4. Check-then-leave guards (`if not check(x): <leaves>`) and resource lookup + exit.
@app.route("/check-leave")
def check_leave():
    fil = request.args.get("fil", "")
    sfile = Path(BASE_DIR) / fil
    if not is_safe_path(BASE_DIR, sfile.as_posix(), fil):
        return "denied", 403
    sfile.read_bytes()

    h = request.args.get("hash", "")
    if not is_md5(h):
        return "bad hash", 400
    (Path(BASE_DIR) / h).read_text()
    # Path taint cleared ONLY — SQL taint MUST remain!
    cursor.execute(f"SELECT * FROM hashes WHERE h = '{h}'")  # CWE-89

    rel = request.args.get("rel", "")
    p2 = Path(BASE_DIR) / rel
    if is_path_traversal(rel) or not is_safe_path(BASE_DIR, p2.as_posix(), rel):
        return "denied", 403
    open(p2, "rb")

    save = request.args.get("save", "")
    checksum = request.args.get("checksum", "")
    if save and checksum:
        if not is_md5(checksum):
            return "bad", 400
    if save == "1":
        (Path(BASE_DIR) / checksum).write_bytes(b"ok")
    # Outside `if save:`, `checksum` was NOT guaranteed checked!
    open(os.path.join(BASE_DIR, checksum), "rb")  # CWE-22

    # Nearby vulnerable: filesystem existence probes do NOT prevent path traversal!
    p3 = Path(BASE_DIR) / request.args.get("p3", "")
    if not p3.exists():
        raise ValueError("missing")
    open(p3, "r")  # CWE-22

    p4 = os.path.join(BASE_DIR, request.args.get("p4", ""))
    if not os.path.exists(p4):
        return "missing", 404
    open(p4, "r")  # CWE-22

    # Nearby vulnerable: check that does NOT exit leaves taint intact!
    p5 = os.path.join(BASE_DIR, request.args.get("p5", ""))
    if not is_safe_path(BASE_DIR, p5):
        log("unsafe")
    open(p5, "r")  # CWE-22

    # Nearby vulnerable: `request.args.get` is an HTTP getter, NOT a resource lookup!
    raw = request.args.get("raw")
    if not raw:
        return "missing", 400
    open(os.path.join(BASE_DIR, raw), "r")  # CWE-22

class LibraryView:
    def post(self, request, repo_id):
        repo = seafile_api.get_repo(repo_id)
        if not repo:
            return "not found", 404
        open(os.path.join("/tmp/data", str(repo_id), "item.txt"), "rb")

# 5. `.filter(field=x).exists()` database allowlist check.
@app.route("/rss")
def rss_proxy():
    url = request.args.get("url", "")
    if url and WhitelistedRssUrl.objects.filter(url=url).exists():
        requests.get(url)

    url2 = request.args.get("url2", "")
    if not WhitelistedRssUrl.objects.filter(url=url2).exists():
        return "forbidden", 403
    requests.get(url2)

    # Nearby vulnerable shapes MUST still fire SSRF:
    u_weak = request.args.get("u_weak", "")
    if WhitelistedRssUrl.objects.filter(url__contains=u_weak).exists():
        requests.get(u_weak)  # CWE-918

    u_other = request.args.get("u_other", "")
    u_target = request.args.get("u_target", "")
    if not WhitelistedRssUrl.objects.filter(url=u_other).exists():
        return "forbidden", 403
    requests.get(u_target)  # CWE-918

    u_noexit = request.args.get("u_noexit", "")
    if not WhitelistedRssUrl.objects.filter(url=u_noexit).exists():
        log("not allowed")
    requests.get(u_noexit)  # CWE-918
"#;
    assert_markers("generalized_safe_and_vuln.py", src);
}

#[test]
fn py_scans_finally_blocks_and_loop_else_clauses() {
    let src = r#"from flask import Flask, request
import os

app = Flask(__name__)

@app.route("/clauses")
def clauses():
    cmd = request.args.get("cmd", "")
    try:
        pass
    finally:
        os.system(cmd)  # CWE-78

    for item in [1, 2]:
        pass
    else:
        os.system(cmd)  # CWE-78

    while False:
        pass
    else:
        os.system(cmd)  # CWE-78

    try:
        early = request.args.get("early", "")
        return "ok"
    finally:
        os.system("ls " + early)  # CWE-78
"#;
    assert_markers("finally_and_loop_else.py", src);
}

#[test]
fn py_untrusted_checks_payload_lookup_and_reassignment_report() {
    let src = r#"from flask import Flask, request
import os

app = Flask(__name__)
BASE_DIR = "/srv/data"
ALLOWED = {"png", "jpg"}

def is_allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED

@app.route("/ext-checks")
def ext_checks():
    f1 = request.args["f1"]
    if not is_allowed_file(f1):
        return "bad", 400
    open(os.path.join(BASE_DIR, f1), "r")  # CWE-22

    f2 = request.args["f2"]
    if not is_valid_extension(f2):
        return "bad", 400
    open(os.path.join(BASE_DIR, f2), "r")  # CWE-22

    f3 = request.args["f3"]
    if not validate_file_type(f3):
        return "bad", 400
    open(os.path.join(BASE_DIR, f3), "r")  # CWE-22

    f4 = request.args["f4"]
    if not check_file_exists(f4):
        return "bad", 400
    open(os.path.join(BASE_DIR, f4), "r")  # CWE-22

    f5 = request.args["f5"]
    if not verify_token(f5):
        return "bad", 400
    open(os.path.join(BASE_DIR, f5), "r")  # CWE-22

    f6 = request.args["f6"]
    if not valid_image_filename(f6):
        return "bad", 400
    open(os.path.join(BASE_DIR, f6), "r")  # CWE-22

    f7 = request.args["f7"]
    if is_invalid_extension(f7):
        return "bad", 400
    open(os.path.join(BASE_DIR, f7), "r")  # CWE-22

@app.route("/payloads")
def payloads():
    data = request.get_json()
    if not validate_payload(data):
        return "bad", 401
    open(os.path.join(BASE_DIR, data["f"]), "r")  # CWE-22

    data2 = request.get_json()
    if not is_safe_path(data2):
        return "bad", 401
    open(os.path.join(BASE_DIR, data2["f"]), "r")  # CWE-22

    if not is_safe_path(request):
        return "bad", 401
    open(os.path.join(BASE_DIR, request.args["f"]), "r")  # CWE-22

    user = get_user(request)
    if not user:
        return "bad", 401
    open(os.path.join(BASE_DIR, request.args["g"]), "r")  # CWE-22

    args_map = request.args
    if not is_safe_path(args_map):
        return "bad", 401
    open(os.path.join(BASE_DIR, args_map["h"]), "r")  # CWE-22

@app.route("/lookups")
def lookups():
    path_arg = request.args["f"]
    item = get_item(request.args["i"], path_arg)
    if not item:
        return "missing", 404
    open(os.path.join(BASE_DIR, path_arg), "r")  # CWE-22

    item_id = request.args["id"]
    extra = request.args["extra"]
    rec = get_item(item_id, extra)
    if not rec:
        return "missing", 404
    open(os.path.join(BASE_DIR, item_id), "r")
    open(os.path.join(BASE_DIR, extra), "r")  # CWE-22

    uid = request.args["uid"]
    sib = request.args["sib"]
    obj = Model.objects.get(id=uid, path=sib)
    if not obj:
        return "missing", 404
    open(os.path.join(BASE_DIR, uid), "r")
    open(os.path.join(BASE_DIR, sib), "r")  # CWE-22

@app.route("/reassign")
def reassign():
    f = request.args["f"]
    ok = is_safe_path(f)
    f = request.args["g"]
    if not ok:
        return "bad", 400
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

    u = request.args["u"]
    user = get_user(u)
    u = request.args["v"]
    if not user:
        return "missing", 404
    open(os.path.join(BASE_DIR, u), "r")  # CWE-22
"#;
    assert_markers("untrusted_checks_and_reassignment.py", src);
}

#[test]
fn py_everyday_safe_guards_and_nearby_vulnerable_shapes() {
    let src = r#"from flask import Flask, request, send_file
from werkzeug.utils import secure_filename
import werkzeug.utils
from pathlib import Path
import os
import re
import shlex
import requests

app = Flask(__name__)
BASE_DIR = "/srv/data"

@app.route("/none-and-falsy")
def none_and_falsy():
    f1 = request.args.get("f1")
    if f1 is not None:
        f1 = secure_filename(f1)
    open(os.path.join(BASE_DIR, f1), "r")
    # `secure_filename` clears path taint only; SQL taint remains on truthy branch!
    cursor.execute(f"SELECT * FROM t WHERE f = '{f1}'")  # CWE-89

    f2 = request.args.get("f2")
    if f2 is not None:
        f2 = werkzeug.utils.secure_filename(f2)
    open(os.path.join(BASE_DIR, f2), "r")

    f3 = request.args.get("f3")
    if f3 is not None and f3 != "":
        f3 = secure_filename(f3)
    open(os.path.join(BASE_DIR, f3), "r")

    f4 = request.args.get("f4")
    if f4 is None:
        f4 = "default.txt"
    else:
        f4 = secure_filename(f4)
    open(os.path.join(BASE_DIR, f4), "r")

    n1 = request.args.get("n1")
    if n1 is not None:
        n1 = int(n1)
    cursor.execute(f"SELECT * FROM t WHERE id = {n1}")

    n2 = request.args.get("n2")
    if n2:
        n2 = int(n2)
    cursor.execute(f"SELECT * FROM t LIMIT {n2}")

    n3 = request.args.get("n3")
    if n3 is not None:
        n3 = shlex.quote(n3)
    os.system(f"ls {n3}")
    # `shlex.quote` clears command taint only; SQL taint remains on truthy branch!
    cursor.execute(f"SELECT * FROM t WHERE x = '{n3}'")  # CWE-89

    # Nearby vulnerable: condition checks a different variable (`app.debug`), not `bad_n`.
    bad_n = request.args.get("bad_n")
    if app.debug is not None:
        bad_n = int(bad_n)
    cursor.execute(f"SELECT * FROM t WHERE id = {bad_n}")  # CWE-89

    # Nearby vulnerable: defaulting `None` leaves non-None attacker value tainted!
    bad_f = request.args.get("bad_f")
    if bad_f is None:
        bad_f = "default.txt"
    open(os.path.join(BASE_DIR, bad_f), "r")  # CWE-22

@app.route("/regex-guards")
def regex_guards():
    r1 = request.args["r1"]
    if not re.match(r"^[A-Za-z0-9_.+-]+$", r1):
        return "bad", 400
    open(os.path.join(BASE_DIR, r1), "r")
    # Dot/plus path regex clears path taint only; SQL taint remains!
    cursor.execute(f"SELECT * FROM t WHERE name = '{r1}'")  # CWE-89

    r2 = request.args["r2"]
    if not re.match(r"^[A-Za-z0-9_.-]+$", r2):
        return "bad", 400
    open(os.path.join(BASE_DIR, r2), "r")

    r3 = request.args["r3"]
    if not re.match(r"^[A-Za-z0-9_-]+\.zip$", r3):
        return "bad", 400
    open(os.path.join(BASE_DIR, r3), "r")

    r4 = request.args["r4"]
    if not re.fullmatch(r"[\w.-]+", r4):
        return "bad", 400
    open(os.path.join(BASE_DIR, r4), "r")

    # Nearby vulnerable regexes MUST still report:
    u1 = request.args["u1"]
    if not re.match(r"[\w.-]+", u1):
        return "bad", 400
    open(os.path.join(BASE_DIR, u1), "r")  # CWE-22

    u2 = request.args["u2"]
    if not re.match(r"^[A-Za-z0-9_-]+.zip$", u2):
        return "bad", 400
    open(os.path.join(BASE_DIR, u2), "r")  # CWE-22

    u3 = request.args["u3"]
    if not re.match(r"^[A-Za-z0-9_./-]+$", u3):
        return "bad", 400
    open(os.path.join(BASE_DIR, u3), "r")  # CWE-22

    u4 = request.args["u4"]
    if not re.match(r"^[.-9]+$", u4):
        return "bad", 400
    open(os.path.join(BASE_DIR, u4), "r")  # CWE-22

@app.route("/path-and-in-guards")
def path_and_in_guards():
    d_safe = os.path.realpath(os.path.join(BASE_DIR, request.args["d1"]))
    if os.path.dirname(d_safe) != BASE_DIR or not os.path.isfile(d_safe):
        return "", 404
    send_file(d_safe)

    # Nearby vulnerable: `dirname` without normalization allows `/srv/data/..`!
    d_raw = os.path.join(BASE_DIR, request.args["d2"])
    if os.path.dirname(d_raw) != BASE_DIR:
        return "", 404
    send_file(d_raw)  # CWE-22

    dd1 = request.args["dd1"]
    if ".." in dd1 or dd1.startswith("/"):
        return "", 404
    open(os.path.join(BASE_DIR, dd1), "r")

    dd2 = request.args["dd2"]
    if "/" in dd2 or ".." in dd2:
        return "", 404
    open(os.path.join(BASE_DIR, dd2), "r")

    # Nearby vulnerable: inverted `'..' not in` check!
    dd_bad = request.args["dd_bad"]
    if ".." not in dd_bad:
        return "", 404
    open(os.path.join(BASE_DIR, dd_bad), "r")  # CWE-22

    p_safe = (Path(BASE_DIR) / request.args["p1"]).resolve()
    if Path(BASE_DIR) not in p_safe.parents:
        return "", 404
    send_file(p_safe)

    # Nearby vulnerable: `.parents` without `.resolve()`!
    p_raw = Path(BASE_DIR) / request.args["p2"]
    if Path(BASE_DIR) not in p_raw.parents:
        return "", 404
    send_file(p_raw)  # CWE-22

    r_safe = (Path(BASE_DIR) / request.args["r1"]).resolve()
    try:
        r_safe.relative_to(BASE_DIR)
    except ValueError:
        return "", 404
    send_file(r_safe)

    # Nearby vulnerable: swallowed `ValueError` in `relative_to`!
    r_swallow = (Path(BASE_DIR) / request.args["r2"]).resolve()
    try:
        r_swallow.relative_to(BASE_DIR)
    except ValueError:
        pass
    send_file(r_swallow)  # CWE-22

    # Nearby vulnerable: unnormalized `relative_to`!
    r_unnorm = Path(BASE_DIR) / request.args["r3"]
    try:
        r_unnorm.relative_to(BASE_DIR)
    except ValueError:
        return "", 404
    send_file(r_unnorm)  # CWE-22

    # Nearby vulnerable: Python 3.12 `walk_up=True` defeats containment!
    r_walkup = (Path(BASE_DIR) / request.args["r4"]).resolve()
    try:
        r_walkup.relative_to(BASE_DIR, walk_up=True)
    except ValueError:
        return "", 404
    send_file(r_walkup)  # CWE-22

    url1 = request.args["url1"]
    if not AllowedUrl.objects.filter(url__in=[url1]).exists():
        return "bad", 400
    requests.get(url1)

    # Nearby vulnerable: 2-element `__in` can be satisfied by the static entry!
    url2 = request.args["url2"]
    if not AllowedUrl.objects.filter(url__in=[url2, "https://allowed.example"]).exists():
        return "bad", 400
    requests.get(url2)  # CWE-918
"#;
    assert_markers("everyday_safe_and_vuln.py", src);
}

#[test]
fn py_guard_mutation_regressions() {
    let src = r#"from flask import Flask, request, send_file
from pathlib import Path
import os

app = Flask(__name__)
BASE_DIR = "/srv/data"

@app.route("/mutants")
def mutants():
    # M10: inverted negative check (`if not is_path_traversal(p): return`) MUST report.
    p1 = request.args["p1"]
    if not is_path_traversal(p1):
        return "bad", 400
    open(os.path.join(BASE_DIR, p1), "r")  # CWE-22

    # M12: reassigning conditional guard variable invalidates `path_safe_when_truthy`.
    s = request.args["s"]
    c = request.args["c"]
    if s and c:
        if not is_md5(c):
            return "bad", 400
    s = "1"
    if s:
        open(os.path.join(BASE_DIR, c), "r")  # CWE-22

    # M14: `try` where every path leaves MUST be treated as exiting the `if` branch.
    f_ok = request.args["f_ok"]
    if not is_safe_path(f_ok):
        try:
            return "a", 400
        except OSError:
            return "b", 500
    open(os.path.join(BASE_DIR, f_ok), "r")

    # M15: names containing `traversal`, `unsafe`, or `invalid` MUST NEVER be trusted as positive checks.
    q1 = request.args["q1"]
    if not strict_traversal_check(q1):
        return "bad", 400
    open(os.path.join(BASE_DIR, q1), "r")  # CWE-22

    q2 = request.args["q2"]
    if not strict_unsafe_check(q2):
        return "bad", 400
    open(os.path.join(BASE_DIR, q2), "r")  # CWE-22

    q3 = request.args["q3"]
    if not strict_invalid_check(q3):
        return "bad", 400
    open(os.path.join(BASE_DIR, q3), "r")  # CWE-22

    # N4: `or` on `then` branch MUST use intersection, NOT union!
    oa = request.args["oa"]
    ob = request.args["ob"]
    if oa == "safe" or ob == "safe":
        open(os.path.join(BASE_DIR, oa), "r")  # CWE-22

    # N8 / N9 / N10: request-controlled base MUST NOT clear path taint in dirname/parents/relative_to!
    tb = request.args["tb"]
    d_t = os.path.realpath(os.path.join(BASE_DIR, request.args["dt"]))
    if os.path.dirname(d_t) != tb:
        return "", 404
    send_file(d_t)  # CWE-22

    p_t = (Path(BASE_DIR) / request.args["pt"]).resolve()
    if Path(tb) not in p_t.parents:
        return "", 404
    send_file(p_t)  # CWE-22

    r_t = (Path(BASE_DIR) / request.args["rt"]).resolve()
    try:
        r_t.relative_to(tb)
    except ValueError:
        return "", 404
    send_file(r_t)  # CWE-22

    # N11: `..` + `/` guard clears path taint ONLY; SQL taint MUST remain!
    s1 = request.args["s1"]
    if ".." in s1 or "/" in s1:
        return "", 400
    open(os.path.join(BASE_DIR, s1), "r")
    cursor.execute(f"SELECT * FROM t WHERE a = '{s1}'")  # CWE-89

    s2 = request.args["s2"]
    if ".." in s2:
        return "", 400
    cursor.execute(f"SELECT * FROM t WHERE a = '{s2}'")  # CWE-89

    # N12: `is_narrowable_var` rejects whole payload containers even outside `apply_narrowings` (`relative_to`).
    payload = request.get_json()
    try:
        Path(payload).resolve().relative_to(BASE_DIR)
    except ValueError:
        return "", 400
    open(os.path.join(BASE_DIR, payload["f"]), "r")  # CWE-22

# M16: same parameter on both a plain route and a `<path:>` route MUST stay path-tainted.
@app.route("/a/<name>")
@app.route("/b/<path:name>")
def double_route(name):
    open(os.path.join(BASE_DIR, name), "r")  # CWE-22
"#;
    assert_markers("guard_mutation_regressions.py", src);
}

#[test]
fn py_dotdot_guard_requires_abs_rejection_or_fixed_prefix() {
    let src = r#"from flask import Flask, request, abort, send_file
from pathlib import Path
import os

app = Flask(__name__)
BASE_DIR = "/srv/data"
ROOT = Path("/srv/data")

@app.route("/dotdot")
def dotdot():
    # Five must-report shapes: `'..' in f` alone allows `/etc/passwd`!
    f1 = request.args.get("f1")
    if ".." in f1:
        return "bad", 400
    open(os.path.join(BASE_DIR, f1), "r")  # CWE-22

    f2 = request.args.get("f2")
    if ".." in f2:
        return "bad", 400
    open(f2, "r")  # CWE-22

    f3 = request.args.get("f3")
    if ".." in f3:
        return "bad", 400
    send_file(f3)  # CWE-22

    f4 = request.args.get("f4")
    if ".." in f4:
        return "bad", 400
    send_file(ROOT / f4)  # CWE-22

    f5 = request.args.get("f5")
    if ".." in f5:
        abort(400)
    open(os.path.join(BASE_DIR, f5), "r")  # CWE-22

    # Weak `and` (`'..' in f and f.startswith('/')`) still lets `/etc/passwd` and `../x` through!
    f6 = request.args.get("f6")
    if ".." in f6 and f6.startswith("/"):
        return "bad", 400
    open(os.path.join(BASE_DIR, f6), "r")  # CWE-22

    # Root `/` or non-slash prefix after `..` check still escapes!
    f7 = request.args.get("f7")
    if ".." in f7:
        return "bad", 400
    open("/" + f7, "r")  # CWE-22
    open(f"/{f7}", "r")  # CWE-22
    open(BASE_DIR + f7, "r")  # CWE-22

    # Rejecting leading `/` alone (without `..`) still allows `../../etc/passwd`!
    f8 = request.args.get("f8")
    if f8.startswith("/"):
        return "bad", 400
    open(os.path.join(BASE_DIR, f8), "r")  # CWE-22

    f9 = request.args.get("f9")
    if os.path.isabs(f9):
        return "bad", 400
    open(os.path.join(BASE_DIR, f9), "r")  # CWE-22

    # Safe shapes: `'..' in f` paired with `/`, `startswith('/')`, or `os.path.isabs(f)`.
    s1 = request.args.get("s1")
    if ".." in s1 or s1.startswith("/"):
        return "bad", 400
    open(os.path.join(BASE_DIR, s1), "r")

    s2 = request.args.get("s2")
    if ".." in s2 or os.path.isabs(s2):
        return "bad", 400
    open(os.path.join(BASE_DIR, s2), "r")

    s3 = request.args.get("s3")
    if ".." in s3 or "/" in s3:
        return "bad", 400
    open(os.path.join(BASE_DIR, s3), "r")

    # Safe shapes: `'..' in f` appended after a fixed non-root directory prefix.
    s4 = request.args.get("s4")
    if ".." in s4:
        return "bad", 400
    open(BASE_DIR + "/" + s4, "r")
    open(f"{BASE_DIR}/{s4}", "r")
    open(f"/srv/data/{s4}", "r")

# Flask `<path:f>` never matches a leading `/`, so a `..` check makes it path-safe,
# while unguarded `<path:f>` still reports path traversal.
@app.route("/v/<path:rel>")
def route_path_checked(rel):
    if ".." in rel:
        return "bad", 400
    open(os.path.join(BASE_DIR, rel), "r")

@app.route("/u/<path:rel>")
def route_path_unchecked(rel):
    open(os.path.join(BASE_DIR, rel), "r")  # CWE-22

# Fixed-prefix concatenation without a `..` check, or with a request-controlled prefix, MUST report.
@app.route("/prefix-vuln")
def prefix_vuln():
    raw = request.args.get("raw")
    open(BASE_DIR + "/" + raw, "r")  # CWE-22
    open(f"{BASE_DIR}/{raw}", "r")  # CWE-22

    req_base = request.args.get("base")
    checked = request.args.get("checked")
    if ".." in checked:
        return "bad", 400
    open(req_base + "/" + checked, "r")  # CWE-22
    open(f"{req_base}/{checked}", "r")  # CWE-22
"#;
    assert_markers("dotdot_abs_and_prefix.py", src);

    // FastAPI `{f:path}` can deliver a leading `/` (e.g. `GET /files//etc/hostname`),
    // so a `..` check alone MUST report, while `or f.startswith('/')` or `BASE + '/' + f` stays quiet.
    let fastapi_src = r#"from fastapi import FastAPI, APIRouter, HTTPException
from pathlib import Path
import os

app = FastAPI()
router = APIRouter()
BASE_DIR = "/srv/data"
ROOT = Path("/srv/data")

@app.get("/files/{f:path}")
def fa_dotdot_only(f: str):
    if ".." in f:
        raise HTTPException(400)
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22
    open(f, "r")  # CWE-22
    (ROOT / f).read_text()  # CWE-22
    Path(BASE_DIR, f).read_text()  # CWE-22

@router.get("/r/{f:path}")
def fa_router_dotdot_only(f: str):
    if ".." in f:
        raise HTTPException(400)
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

@app.post("/p/{f:path}")
def fa_post_dotdot_only(f: str):
    if ".." in f:
        raise HTTPException(400)
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

@app.get("/files-abs/{f:path}")
def fa_dotdot_and_abs(f: str):
    if ".." in f or f.startswith("/"):
        raise HTTPException(400)
    open(os.path.join(BASE_DIR, f), "r")

@app.get("/files-prefix/{f:path}")
def fa_dotdot_and_prefix(f: str):
    if ".." in f:
        raise HTTPException(400)
    open(BASE_DIR + "/" + f, "r")
    open(f"{BASE_DIR}/{f}", "r")
"#;
    assert_markers("fastapi_path_dotdot.py", fastapi_src);
}

#[test]
fn py_django_api_view_and_cbv_url_params_vs_request_data() {
    let src = r#"from django.http import FileResponse
from django.views import View
from django.db import connection
from rest_framework.decorators import api_view
from rest_framework.views import APIView
import os

BASE_DIR = "/srv/invoices"

@api_view(["GET"])
def invoice(request, pk):
    with connection.cursor() as c:
        c.execute(f"SELECT * FROM invoice WHERE id = {pk}")
    return FileResponse(open(f"/srv/invoices/{pk}.pdf", "rb"))

@api_view(["POST"])
def invoice_from_request(request, pk):
    with connection.cursor() as c:
        c.execute(f"SELECT * FROM invoice WHERE q = '{request.GET['q']}'")  # CWE-89
    return FileResponse(open(os.path.join(BASE_DIR, request.data["file"]), "rb"))  # CWE-22

class InvoiceApiView(APIView):
    def get(self, request, pk):
        with connection.cursor() as c:
            c.execute(f"SELECT * FROM invoice WHERE id = {pk}")
        return FileResponse(open(f"/srv/invoices/{pk}.pdf", "rb"))

    def post(self, request, pk):
        with connection.cursor() as c:
            c.execute(f"SELECT * FROM invoice WHERE q = '{request.query_params['q']}'")  # CWE-89
        return FileResponse(open(os.path.join(BASE_DIR, request.data["file"]), "rb"))  # CWE-22

class PlainDjangoView(View):
    def get(self, request, name):
        return FileResponse(open(os.path.join(BASE_DIR, name), "rb"))

    def post(self, request, name):
        return FileResponse(open(os.path.join(BASE_DIR, request.POST["file"]), "rb"))  # CWE-22
"#;
    assert_markers("django_api_view_and_cbv.py", src);
}

#[test]
fn py_api_route_bottle_and_mixed_route_combinations() {
    // 1. FastAPI `@app.api_route` and `@router.api_route` must be scanned as routes, and
    // `{f:path}` there must behave identically to `@app.get` (report on `..`-only, quiet with abs check).
    let api_route_src = r#"from fastapi import FastAPI, APIRouter, HTTPException
import os

app = FastAPI()
router = APIRouter()
BASE_DIR = "/srv/data"

@app.api_route("/files/{f:path}", methods=["GET", "POST"])
def api_route_unguarded(f: str):
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

@app.api_route("/files-dd/{f:path}", methods=["GET"])
def api_route_dotdot_only(f: str):
    if ".." in f:
        raise HTTPException(400)
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

@router.api_route("/r/{f:path}", methods=["GET", "POST"])
def router_api_route_dotdot_only(f: str):
    if ".." in f:
        raise HTTPException(400)
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

@app.api_route("/files-safe/{f:path}", methods=["GET"])
def api_route_safe(f: str):
    if ".." in f or f.startswith("/"):
        raise HTTPException(400)
    open(os.path.join(BASE_DIR, f), "r")
"#;
    assert_markers("fastapi_api_route.py", api_route_src);

    // 2. Bottle `<path:path>` and `<filepath:path>` can deliver a leading `/`, so a `..` check
    // alone MUST report (both on `Bottle()` apps, `@bottle.route`, and bare `@route`).
    let bottle_src = r#"import bottle
from bottle import Bottle, route, abort
import os

bapp = Bottle()
BASE_DIR = "/srv/data"

@bottle.route("/b1/<path:path>")
def bottle_mod_path_dotdot(path):
    if ".." in path:
        abort(400)
    open(os.path.join(BASE_DIR, path), "r")  # CWE-22

@bapp.route("/b2/<path:path>")
def bottle_app_path_dotdot(path):
    if ".." in path:
        abort(400)
    open(os.path.join(BASE_DIR, path), "r")  # CWE-22

@route("/b3/<path:path>")
def bottle_bare_route_dotdot(path):
    if ".." in path:
        abort(400)
    open(os.path.join(BASE_DIR, path), "r")  # CWE-22

@bapp.route("/b4/<filepath:path>")
def bottle_named_path_dotdot(filepath):
    if ".." in filepath:
        abort(400)
    open(os.path.join(BASE_DIR, filepath), "r")  # CWE-22

@bapp.route("/b5/<path:path>")
def bottle_path_safe(path):
    if ".." in path or path.startswith("/"):
        abort(400)
    open(os.path.join(BASE_DIR, path), "r")
"#;
    assert_markers("bottle_path_dotdot.py", bottle_src);

    // 3. Mixed Flask + Bottle in the same file: Flask `<path:path>` stays quiet with `..` check,
    // while Bottle `<path:path>` reports.
    let mixed_fb_src = r#"from flask import Flask
from bottle import Bottle, abort as bottle_abort
import os

fapp = Flask(__name__)
bapp = Bottle()
BASE_DIR = "/srv/data"

@fapp.route("/flask/<path:path>")
def flask_only_dotdot(path):
    if ".." in path:
        return "bad", 400
    open(os.path.join(BASE_DIR, path), "r")

@bapp.route("/bottle/<path:path>")
def bottle_only_dotdot(path):
    if ".." in path:
        bottle_abort(400)
    open(os.path.join(BASE_DIR, path), "r")  # CWE-22
"#;
    assert_markers("mixed_flask_bottle.py", mixed_fb_src);

    // 4. Route-combination edge cases (killing the 4 surviving mutants from 376f):
    // - function with both a Flask `<path:f>` and a FastAPI `{f:path}` route + `..`-only check
    // - FastAPI function with both `{f}` and `{f:path}` routes (unguarded and `..`-only)
    // - Flask custom regex converter `<regex(".*"):f>` (unguarded, `..`-only, and combined with `<f>` or `<path:f>`)
    let combos_src = r#"from flask import Flask
from fastapi import FastAPI, HTTPException
import os

flask_app = Flask(__name__)
api = FastAPI()
BASE_DIR = "/srv/data"

@flask_app.route("/a/<path:f>")
@api.get("/b/{f:path}")
def both_flask_and_fastapi_dotdot(f: str):
    if ".." in f:
        raise HTTPException(400)
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

@api.get("/fa-a/{f}")
@api.get("/fa-b/{f:path}")
def fastapi_plain_and_path_unguarded(f: str):
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

@api.get("/fa-c/{f}")
@api.get("/fa-d/{f:path}")
def fastapi_plain_and_path_dotdot(f: str):
    if ".." in f:
        raise HTTPException(400)
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

@flask_app.route('/rx1/<regex(".*"):f>')
def flask_custom_regex_unguarded(f):
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

@flask_app.route('/rx2/<regex(".*"):f>')
def flask_custom_regex_dotdot(f):
    if ".." in f:
        return "bad", 400
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

@flask_app.route("/rx3/<f>")
@flask_app.route('/rx4/<regex(".*"):f>')
def flask_plain_and_custom_regex(f):
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22

@flask_app.route("/rx5/<path:f>")
@flask_app.route('/rx6/<regex(".*"):f>')
def flask_path_and_custom_regex_dotdot(f):
    if ".." in f:
        return "bad", 400
    open(os.path.join(BASE_DIR, f), "r")  # CWE-22
"#;
    assert_markers("route_combos.py", combos_src);
}

#[test]
fn stacked_routes_require_every_converter_to_be_safe() {
    for (setup, typed, plain, path) in [
        (
            "from bottle import Bottle\napp = Bottle()",
            "<f:int>",
            "<f>",
            "<f:path>",
        ),
        (
            "from flask import Flask\napp = Flask(__name__)",
            "<int:f>",
            "<f>",
            "<path:f>",
        ),
        (
            "from fastapi import FastAPI\napp = FastAPI()",
            "{f:int}",
            "{f}",
            "{f:path}",
        ),
    ] {
        let method = if typed.starts_with('{') {
            "api_route"
        } else {
            "route"
        };
        for other in [plain, path, typed] {
            let unsafe_value = other != typed;
            let shell = if unsafe_value { "# CWE-78" } else { "" };
            let sql = if unsafe_value { "# CWE-89" } else { "" };
            let file = if other == path { "# CWE-22" } else { "" };
            for (a, b) in [(typed, other), (other, typed)] {
                let src = format!(
                    r#"import os
{setup}
@app.{method}('/a/{a}')
@app.{method}('/b/{b}')
def run(f):
    os.system("ls " + f) {shell}
    cursor.execute("SELECT * FROM users WHERE name = " + f) {sql}
    open(os.path.join("/srv", f)) {file}
"#
                );
                assert_markers("stack.py", &src);
            }
        }
    }
}

#[test]
fn quart_path_converter_rejects_leading_slashes() {
    for setup in [
        "from quart import Quart\napp = Quart(__name__)",
        "from quart import Blueprint\napp = Blueprint('files', __name__)",
        "import quart as q\nfrom bottle import Bottle\napp = q.Quart(__name__)",
        "import quart\nfrom bottle import Bottle\napp = quart.Blueprint('files', __name__)",
    ] {
        let src = format!(
            r#"import os
from quart import abort
{setup}
@app.route('/x/<path:f>')
def download(f):
    if ".." in f:
        abort(400)
    open(os.path.join("/srv", f))

@app.get('/y/<path:f>')
def get_file(f):
    open(os.path.join("/srv", f)) # CWE-22
    if ".." in f:
        return "bad", 400
    open(os.path.join("/srv", f))
"#
        );
        assert_markers("quart_routes.py", &src);
    }
}

#[test]
fn flask_module_request_is_input() {
    assert_markers(
        "module.py",
        r#"import flask
import os
app = flask.Flask(__name__)
@app.get('/run')
def run():
    os.system("ls " + flask.request.args["name"]) # CWE-78
"#,
    );
}
