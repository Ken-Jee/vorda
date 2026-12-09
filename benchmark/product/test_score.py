"""python3 -m unittest discover benchmark/product"""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parent)]
import score  # noqa: E402
import truth  # noqa: E402
from label_deps import ver  # noqa: E402


def log(results, base=None, rules=()):
    run = {"tool": {"driver": {"rules": list(rules)}}, "results": results}
    if base:
        run["originalUriBaseIds"] = {"ROOTPATH": {"uri": base}}
    return {"runs": [run]}


def result(uri, start, end=None, rule="r", base_id=None):
    art = {"uri": uri} | ({"uriBaseId": base_id} if base_id else {})
    region = {"startLine": start} | ({"endLine": end} if end else {})
    return {"ruleId": rule, "locations": [{"physicalLocation": {"artifactLocation": art, "region": region}}]}


class SarifPaths(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name) / "cases" / "iac"
        (self.root / "k8s" / "0001").mkdir(parents=True)
        (self.root / "k8s" / "0001" / "manifest.yaml").write_text("kind: Pod\n")

    def tearDown(self):
        self.tmp.cleanup()

    def read(self, doc):
        p = pathlib.Path(self.tmp.name) / "log.sarif"
        p.write_text(json.dumps(doc))
        return score.sarif(p, self.root)

    def test_each_tool_uri_style_maps_to_the_same_case_path(self):
        want = "k8s/0001/manifest.yaml"
        absolute = str(self.root / want)
        styles = {
            "vorda file uri": result("file://" + absolute, 3),
            "checkov drops the leading slash": result(absolute.lstrip("/"), 3),
            "gitleaks absolute path": result(absolute, 3),
            "trivy relative to a temp batch base": result(want, 3, base_id="ROOTPATH"),
        }
        for name, res in styles.items():
            with self.subTest(name):
                found = self.read(log([res], base="file:///elsewhere/batch-0/"))
                self.assertEqual(found[0][0], want)

    def test_rule_prefix_and_cwe_tags_are_read(self):
        doc = log([result("a.java", 5, rule="pattern/private-key")])
        self.assertEqual(self.read(doc)[0][3], "private-key")
        doc = log([result("a.java", 5, rule="java.sqli")],
                  rules=[{"id": "java.sqli", "properties": {"tags": ["CWE-89: SQL Injection"]}}])
        self.assertEqual(self.read(doc)[0][4], {89})

    def test_dot_folders_survive_relative_uris(self):
        self.assertEqual(score.relpath("./.devcontainer/devcontainer.json", self.root), ".devcontainer/devcontainer.json")
        self.assertEqual(score.relpath(".ssh/key", self.root), ".ssh/key")

    def test_unreadable_log_is_none_not_empty(self):
        self.assertIsNone(score.sarif(pathlib.Path(self.tmp.name) / "missing.sarif", self.root))


class Matching(unittest.TestCase):
    def test_span_covers_and_one_line_start_window(self):
        block = ("f", 10, 30, "r", set())
        single = ("f", 11, 11, "r", set())
        self.assertTrue(score.covers(block, 20))
        self.assertFalse(score.near(block, 20))
        self.assertTrue(score.near(single, 10))
        self.assertFalse(score.covers(single, 13))

    def test_pypi_release_padding_is_one_version(self):
        self.assertEqual(ver("4.2.0", "PyPI"), ver("4.2", "PyPI"))
        self.assertNotEqual(ver("4.2.0", "npm"), ver("4.2", "npm"))
        self.assertEqual(ver("10.0", "PyPI"), "10")


class ZizmorKey(unittest.TestCase):
    def test_default_persona_snapshot_findings_only(self):
        rs = '''
#[test]
fn test_regular() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin().input(input_under_test("x.yml")).run()?,
        @"
    warning[artipacked]: credential persistence
      --> @@INPUT@@:22:9
    "
    );
}

#[test]
fn test_pedantic() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin().input(input_under_test("x.yml")).args(["--persona=pedantic"]).run()?,
        @"
    warning[pedantic-only]: something
      --> @@INPUT@@:5:1
    "
    );
}
'''
        with tempfile.TemporaryDirectory() as d:
            base = pathlib.Path(d) / "zizmor" / "crates" / "zizmor" / "tests" / "integration"
            (base / "audit").mkdir(parents=True)
            (base / "test-data").mkdir()
            (base / "test-data" / "x.yml").write_text("on: push\n")
            (base / "audit" / "artipacked.rs").write_text(rs)
            rows = truth.zizmor(pathlib.Path(d))
        self.assertEqual([(r["audit"], r["line"]) for r in rows], [("artipacked", 22)])

    def test_raw_string_snapshots_are_read(self):
        rs = '''
#[test]
fn test_raw() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin().input(input_under_test("y.yml")).run()?,
        @r#"
    error[template-injection]: code injection via template expansion
      --> @@INPUT@@:9:7
    "#
    );
}
'''
        with tempfile.TemporaryDirectory() as d:
            base = pathlib.Path(d) / "zizmor" / "crates" / "zizmor" / "tests" / "integration"
            (base / "audit").mkdir(parents=True)
            (base / "test-data").mkdir()
            (base / "test-data" / "y.yml").write_text("on: push\n")
            (base / "audit" / "t.rs").write_text(rs)
            rows = truth.zizmor(pathlib.Path(d))
        self.assertEqual([(r["audit"], r["line"]) for r in rows], [("template-injection", 9)])


class KicsKey(unittest.TestCase):
    def test_unnamed_file_resolves_only_when_there_is_one_positive(self):
        with tempfile.TemporaryDirectory() as d:
            q = pathlib.Path(d) / "kics" / "assets" / "queries" / "k8s"
            for name, positives in (("single", ["positive.yaml"]), ("several", ["positive1.yaml", "positive2.yaml"])):
                test = q / name / "test"
                test.mkdir(parents=True)
                (q / name / "metadata.json").write_text(json.dumps({"id": name, "queryName": name}))
                for p in positives:
                    (test / p).write_text("kind: Pod\n")
                (test / "positive_expected_result.json").write_text(json.dumps([{"severity": "HIGH", "line": 3}]))
            rows, skipped = truth.kics(pathlib.Path(d))
        self.assertEqual([(r["query"], r["case"].rsplit("/", 1)[1]) for r in rows], [("k8s/single", "positive.yaml")])
        self.assertEqual(skipped, ["k8s/several"])


class Scoring(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, doc):
        (self.out / name).write_text(json.dumps(doc))

    def test_weak_cipher_cwe_326_counts_for_benchmark_327(self):
        src = self.out / "src"
        cwe = [{"id": "weak-cipher", "properties": {"tags": ["CWE-326: Inadequate Encryption Strength"]}}]
        self.write("own-benchmark-java-semgrep.sarif",
                   log([result(str(src / "benchmark-java" / "A.java"), 4, rule="weak-cipher")], rules=cwe))
        cases = [{"file": "A.java", "cwe": 327, "real": True, "category": "crypto"},
                 {"file": "B.java", "cwe": 327, "real": False, "category": "crypto"}]
        res = score.own_code(self.out, {"benchmark_java": cases, "juice_shop": []}, src)
        self.assertEqual(res["benchmark_java"]["semgrep"]["categories"]["crypto"]["score"], 100.0)
        self.assertEqual(res["benchmark_java"]["semgrep_exact"]["categories"]["crypto"]["score"], 0.0)
        self.assertFalse(res["benchmark_java"]["vorda"]["offered"])

    def test_extras_leave_out_lines_with_a_zizmor_ignore(self):
        cases = self.out / "cases"
        (cases / "workflows" / "z").mkdir(parents=True)
        self.write("cases/map.json", {"workflows/z/a.yml": "zizmor/crates/zizmor/t/a.yml"})
        uri = str(cases / "workflows" / "z" / "a.yml")
        self.write("wf-vorda.sarif", log([result(uri, 3, rule="unpinned-uses"), result(uri, 5, rule="unpinned-uses"),
                                          result(uri, 9, rule="unpinned-uses")]))
        f = "crates/zizmor/t/a.yml"
        key = {"zizmor": [{"file": f, "audit": "unpinned-uses", "line": 3, "online": False}],
               "zizmor_ignored": [{"file": f, "line": 5, "audits": ["unpinned-uses"]}], "kics": []}
        res = score.workflows(self.out, key, cases)
        self.assertEqual((res["vorda"]["found_all"], res["vorda"]["extras_vs_zizmor_tests"]), (1, 1))

    def test_kics_injection_matches_the_marked_block(self):
        cases = self.out / "cases"
        uri = cases / "workflows/kics/0001/.github/workflows/ci.yml"
        uri.parent.mkdir(parents=True)
        uri.write_text("""steps:
  - uses: actions/github-script@v8
    with:
      script: |
        // Print the value
        console.log("${{ github.event.issue.title }}")
  - run: >-
      echo "Fixed text"
  - run: echo "${{ github.event.issue.title }}"
""")
        source = "assets/queries/cicd/github/example/test/positive.yaml"
        self.write("cases/map.json", {f"workflows/{uri.relative_to(cases / 'workflows')}": f"kics/{source}"})
        self.write("wf-vorda.sarif", log([
            result(str(uri), 6, rule="template-injection"),
            result(str(uri), 7, rule="unpinned-uses"),
            result(str(uri), 9, rule="template-injection"),
        ]))
        for kind, line, expected in (("script", 4, 1), ("run", 7, 0), ("run", 9, 1)):
            with self.subTest(line=line):
                key = {"zizmor": [], "zizmor_ignored": [], "kics": [
                    {"platform": "cicd", "case": source,
                     "query": f"cicd/github/{kind}_block_injection", "line": line}
                ]}
                res = score.workflows(self.out, key, cases)
                self.assertEqual(res["vorda"]["kics_found"], expected)


if __name__ == "__main__":
    unittest.main()
