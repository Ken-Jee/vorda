"""python3 -m unittest discover benchmark/product"""
import json
import os
import pathlib
import shutil
import subprocess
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
    return {"version": "2.1.0", "runs": [run]}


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
            "checkov relative to the folder it ran in": result("/".join(absolute.split("/")[-5:]), 3),
            "checkov relative with parent steps": result("../../" + "/".join(absolute.split("/")[-5:]), 3),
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

    def test_runner_records_each_exit_and_never_counts_a_crash_as_an_empty_log(self):
        # Run the real script with local stand-ins, including colliding flattened names.
        here = pathlib.Path(__file__).resolve().parent
        product = self.out / "product"
        tools = self.out / "tools"
        product.mkdir()
        tools.mkdir()
        shutil.copy(here / "run.sh", product)
        shutil.copy(here.parent / "env.sh", self.out)
        (product / "truth.py").touch()
        (product / "label_deps.py").touch()
        (product / "materialize.py").write_text("""
from pathlib import Path
import sys
root = Path(sys.argv[3])
for path in ("workflows/a/b.yml", "workflows/a__b.yml", "iac/k8s/0000/manifest.yaml"):
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).touch()
""")
        for tool in ("vorda", "zizmor", "gitleaks", "trivy", "osv-scanner", "checkov", "semgrep"):
            script = tools / tool
            script.write_text(f"""#!/bin/bash
echo '{json.dumps(log([]))}'
if [[ $0 == */zizmor && ${{!#}} == */a/b.yml ]]; then exit 17; fi
if [[ $1 == config && ${{!#}} == */batch-0 ]]; then exit 9; fi
if [[ $1 == db && $2 == update ]]; then exit 2; fi
""")
            script.chmod(0o755)
        out = self.out / "output"
        env = dict(os.environ, BENCH_HOME=str(self.out), OUT=str(out), VORDA_BIN=str(tools / "vorda"),
                   CHECKOV_BIN=str(tools / "checkov"), SEMGREP_BIN=str(tools / "semgrep"))
        subprocess.run(["bash", product / "run.sh"], env=env, capture_output=True, check=True)
        meta = score.dep_runs(out)
        self.assertEqual(meta["wf-zizmor/a/b.yml.sarif"]["exit"], 17)
        self.assertEqual(meta["wf-zizmor/a__b.yml.sarif"]["exit"], 0)
        self.assertEqual(meta["iac-trivy/batch-0.sarif"]["exit"], 9)
        self.assertEqual(meta["iac-trivy/k8s__0000.sarif"]["exit"], 0)
        self.assertEqual(meta["vorda-db.log"]["exit"], 2)
        self.assertIn("dep-juice-shop-vorda-online.json", meta)
        for tool in ("vorda", "vorda-online"):
            self.write(f"output/dep-juice-shop-{tool}.json",
                       {"status": "no-known-findings", "packages": [], "findings": []})
            self.assertEqual(score.dep_load(out, meta, "juice-shop", tool)["ok"], tool == "vorda-online")
        self.write("output/cases/map.json", {"workflows/a/b.yml": "zizmor/a/b.yml",
                                             "workflows/a__b.yml": "zizmor/a__b.yml",
                                             "iac/k8s/0000/manifest.yaml": "kics/a.yaml"})
        key = {"zizmor": [], "zizmor_ignored": [],
               "kics": [{"platform": "k8s", "case": "a.yaml", "severity": "HIGH", "query": "q", "line": 1}]}
        self.assertTrue(score.workflows(out, key, out / "cases")["zizmor"]["error"])
        self.assertEqual(score.iac(out, key, out / "cases")["trivy"]["k8s"]["found"], 0)
        (out / "iac-trivy/k8s__0000.sarif").unlink()
        self.assertTrue(score.iac(out, key, out / "cases")["trivy"]["k8s"]["error"])
        self.assertNotEqual(subprocess.run(["bash", product / "run.sh"], env=env, capture_output=True).returncode, 0)

    def test_failed_retry_only_invalidates_its_platform(self):
        mapping = {}
        rows = ["trivy\tiac-trivy/batch-0.sarif\t9\t1\n"]
        truth = {"kics": []}
        (self.out / "iac-trivy").mkdir()
        for i, platform in enumerate(("dockerfile", "k8s", "terraform")):
            path = f"iac/{platform}/{i:04d}/case"
            mapping[path] = "kics/" + platform
            (self.out / "cases" / path).parent.mkdir(parents=True)
            (self.out / "cases" / path).touch()
            truth["kics"].append(dict(platform=platform, case=platform, severity="HIGH", query="q", line=1))
            report = f"iac-trivy/{platform}__{i:04d}.sarif"
            rows.append(f"trivy\t{report}\t{9 if platform == 'terraform' else 0}\t1\n")
            self.write(report, log([]))
        self.write("cases/map.json", mapping)
        (self.out / "runs.tsv").write_text("".join(rows))
        scores = score.iac(self.out, truth, self.out / "cases")["trivy"]
        self.assertEqual(scores["terraform"], {"error": True, "why": "exit 9"})
        for platform in ("dockerfile", "k8s"):
            self.assertEqual(scores[platform]["found"], 0)

    def one_log(self, *extra, notes=(), ok=False, invocation=None):
        """Vorda's one log for a Dockerfile case and two Kubernetes cases, with a hit on each."""
        mapping, key, hits = {}, {"kics": []}, []
        for case in ("dockerfile/0000/Dockerfile", "k8s/0001/manifest.yaml", "k8s/0002/manifest.yaml"):
            mapping["iac/" + case] = "kics/" + case
            key["kics"].append({"platform": case.split("/")[0], "case": case, "severity": "HIGH", "query": "q", "line": 1})
            path = self.out / "cases/iac" / case
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            hits.append(result(case, 1))
        self.write("cases/map.json", mapping)
        doc = log(hits + list(extra))
        doc["runs"][0]["invocations"] = [invocation or {"executionSuccessful": ok or not notes, "toolExecutionNotifications": [
            {"level": "error", "message": {"text": n}} for n in notes]}]
        self.write("iac-vorda.sarif", doc)
        (self.out / "runs.tsv").write_text("vorda\tiac-vorda.sarif\t3\t1\n")
        return score.iac(self.out, key, self.out / "cases")["vorda"]

    def test_a_file_the_tool_failed_on_counts_as_missed_and_marks_only_its_platform(self):
        got = self.one_log(notes=[f"{self.out}/cases/iac/k8s/0002/manifest.yaml: invalid YAML"])
        self.assertEqual([got["k8s"][k] for k in ("total", "found", "found_strict", "unread", "unread_expected")], [2, 1, 1, 1, 1])
        self.assertEqual([got["dockerfile"][k] for k in ("total", "found", "unread", "unread_expected")], [1, 1, 0, 0])
        got = self.one_log(notes=[f"{self.out}/cases/iac/k8s/{i}/manifest.yaml: invalid YAML" for i in ("0001", "0002")])
        self.assertEqual((got["k8s"]["error"], got["dockerfile"]["found"]), (True, 1))

    def test_a_failure_that_names_no_file_leaves_the_tool_unavailable(self):
        for notes in (["out of memory"], [f"{self.out}/cases/iac/k8s/0002/manifest.yaml: invalid YAML", "out of memory"]):
            self.assertEqual(self.one_log(notes=notes), dict.fromkeys(("dockerfile", "k8s"), {"error": True, "why": "report not usable"}))

    def test_a_malformed_failure_notice_leaves_the_tool_unavailable(self):
        note = {"level": "error", "message": {"text": f"{self.out}/cases/iac/k8s/0002/manifest.yaml: invalid YAML"}}
        for inv in ({"toolExecutionNotifications": [note]},
                    *({"executionSuccessful": False, "toolExecutionNotifications": n} for n in (
                        [{"message": None}], ["text"], [None], [{}], [{"message": {"text": None}}], {"a": 1}, []))):
            with self.subTest(inv):
                self.assertTrue(self.one_log(invocation=inv)["k8s"]["error"])
        self.assertEqual(self.one_log(invocation={"executionSuccessful": False, "toolExecutionNotifications": [note]})["k8s"]["unread"], 1)

    def test_an_unavailable_row_says_why(self):
        meta = {"a": {"tool": "zizmor", "exit": 0}, "b": {"tool": "zizmor", "exit": 1}}
        for names, why in ((["b"], "exit 1"), (["a", "b"], "exit 1 on 1 of 2 runs"), (["c"], "no run recorded"), (["a"], "report not usable")):
            self.assertEqual(score.unavailable(meta, "zizmor", names, score.exits("zizmor")), {"error": True, "why": why})

    def test_a_note_in_a_successful_run_costs_nothing(self):
        got = self.one_log(notes=["module not loaded"], ok=True)
        self.assertEqual([got["k8s"][k] for k in ("found", "unread")], [2, 0])

    def test_a_failed_trivy_retry_costs_only_its_own_file(self):
        rows = ["trivy\tiac-trivy/batch-0.sarif\t9\t1\n"]
        mapping, key = {}, {"kics": []}
        (self.out / "iac-trivy").mkdir()
        for i, code in (("0000", 0), ("0001", 2)):
            case = f"terraform/{i}/main.tf"
            mapping["iac/" + case] = "kics/" + case
            key["kics"].append({"platform": "terraform", "case": case, "severity": "HIGH", "query": "q", "line": 1})
            (self.out / "cases/iac" / case).parent.mkdir(parents=True)
            (self.out / "cases/iac" / case).touch()
            self.write(f"iac-trivy/terraform__{i}.sarif", log([result(case, 1)]))
            rows.append(f"trivy\tiac-trivy/terraform__{i}.sarif\t{code}\t1\n")
        self.write("cases/map.json", mapping)
        (self.out / "runs.tsv").write_text("".join(rows))
        got = score.iac(self.out, key, self.out / "cases")["trivy"]["terraform"]
        self.assertEqual([got[k] for k in ("total", "found", "unread")], [2, 1, 1])

    def test_a_trivy_log_marks_only_its_own_platform(self):
        mapping, key, rows = {}, {"kics": []}, ["trivy\tiac-trivy/batch-0.sarif\t9\t1\n"]
        (self.out / "iac-trivy").mkdir()
        for platform, extra in (("dockerfile", []), ("terraform", [result("", 1, rule="AZU-0068")])):
            case = f"{platform}/0000/case"
            mapping["iac/" + case] = "kics/" + case
            key["kics"].append({"platform": platform, "case": case, "severity": "HIGH", "query": "q", "line": 1})
            (self.out / "cases/iac" / case).parent.mkdir(parents=True)
            (self.out / "cases/iac" / case).touch()
            self.write(f"iac-trivy/{platform}__0000.sarif", log([result(case, 1)] + extra))
            rows.append(f"trivy\tiac-trivy/{platform}__0000.sarif\t0\t1\n")
        self.write("cases/map.json", mapping)
        (self.out / "runs.tsv").write_text("".join(rows))
        got = score.iac(self.out, key, self.out / "cases")["trivy"]
        self.assertEqual([got[p]["unplaced"] for p in ("dockerfile", "terraform")], [{}, {"AZU-0068": 1}])

    def test_a_result_that_names_no_file_costs_only_itself_and_is_counted(self):
        got = self.one_log(result("", 1, rule="AZU-0068"))
        self.assertEqual([got["k8s"][k] for k in ("found", "unread", "unplaced")], [2, 0, {"AZU-0068": 1}])
        self.assertIsNone(score.sarif(self.out / "iac-vorda.sarif", self.out / "cases/iac"))  # other areas stay strict

    def test_a_result_in_a_file_that_is_no_test_file_is_counted_in_the_row(self):
        got = self.one_log(result("terraform-aws-modules/alb/main.tf", 1, rule="AWS-0047"), result("main.tf", 4, rule="AWS-0047"))
        self.assertEqual([got["k8s"][k] for k in ("found", "unread", "unplaced")], [2, 0, {"AWS-0047": 2}])

    def test_secrets_are_also_counted_strictly(self):
        self.write("sec-vorda.sarif", log([result("a", 1, 9), result("b", 4)]))
        (self.out / "runs.tsv").write_text("vorda\tsec-vorda.sarif\t3\t1\n")
        key = {"wrongsecrets": [{"file": f, "line": 5, "tier": "plain", "challenge": i} for i, f in enumerate("abc")]}
        got = score.secrets(self.out, key, self.out / "cases")["vorda"]
        # a covers the line only, b starts one line above it.
        self.assertEqual((got["found"], got["found_strict"], got["found_lenient"]), ({"plain": 1}, 1, 2))

    def test_unavailable_results_render_without_numeric_scores(self):
        cases = self.out / "cases"
        cases.mkdir()
        self.write("cases/map.json", {})
        self.write("deps-labels.json", {"targets": {}, "fetched_at": "today"})
        self.write("dep-juice-shop-vorda.json", {"status": "no-known-findings", "packages": [], "findings": []})
        (self.out / "runs.tsv").write_text("vorda\tdep-juice-shop-vorda.json\t2\t1\n")
        key = dict.fromkeys(["benchmark_java", "juice_shop", "wrongsecrets", "zizmor", "zizmor_ignored", "kics"], [])
        data = {k: getattr(score, k)(self.out, key, cases) for k in ("own_code", "secrets", "workflows", "iac")}
        data.update(versions=[], deps=score.deps(self.out), kics_skipped=[])
        data["gaps"] = score.gaps(data)
        self.assertNotIn("found", data["deps"]["juice-shop"]["vorda"])
        self.assertNotIn("score", data["own_code"]["benchmark_java"]["vorda"])
        rendered = score.tables(data)
        for tool in ("zizmor", "vorda", "checkov", "trivy", "gitleaks", "juice-shop | 0"):
            self.assertIn(f"| {tool} | unavailable |", rendered)
        data["iac"]["vorda"] = self.one_log(result("", 1), notes=[f"{self.out}/cases/iac/k8s/0002/manifest.yaml: invalid YAML"])
        self.assertIn("| k8s | vorda (incomplete, files not read: 1; results that match no test file: 1) | 1/2 (50.0%) | 1 (50.0%) |",
                      score.tables(data))

    def test_workflow_comparisons_require_complete_successful_runs(self):
        cases = self.out / "cases"
        root = cases / "workflows"
        root.mkdir(parents=True)
        (self.out / "wf-zizmor").mkdir()
        paths = ["a.yml", "b.yaml"]
        for name in paths:
            (root / name).write_text("jobs: {}")
        self.write("cases/map.json", {"workflows/" + f: "zizmor/" + f for f in paths})
        key = {"zizmor": [{"file": "a.yml", "audit": "unpinned-uses", "line": 1, "online": False}],
               "zizmor_ignored": [], "kics": []}
        reports = {"wf-vorda.sarif": "vorda", "wf-checkov.sarif": "checkov",
                   "wf-zizmor/a.yml.sarif": "zizmor", "wf-zizmor/b.yaml.sarif": "zizmor"}
        for target, tool in reports.items():
            for defect in ("ok", "missing", "malformed", "no run", "no results", "invalid result",
                           "invalid location", "bad exit", "missing exit", "wrong tool", "duplicate",
                           "bad line", "crashed", "findings"):
                with self.subTest(target=target, defect=defect):
                    rows = []
                    for name, owner in reports.items():
                        broken = target == name
                        self.write(name, log([]))
                        if broken and defect == "missing exit":
                            continue
                        code = 0
                        if broken and defect == "bad exit":
                            code = 2
                        if broken and defect == "wrong tool":
                            owner = "other"
                        if broken and defect == "findings":
                            code = {"vorda": 3, "checkov": 1, "zizmor": 0}[owner]
                        rows.append(f"{owner}\t{name}\t{code}\t0.1\n")
                        if broken and defect == "duplicate":
                            rows.append(rows[-1])
                    (self.out / "runs.tsv").write_text("".join(rows))
                    path = self.out / target
                    if defect == "missing":
                        path.unlink()
                    if defect == "malformed":
                        path.write_text("{")
                    if defect == "no run":
                        self.write(target, {"runs": []})
                    if defect == "no results":
                        self.write(target, {"version": "2.1.0", "runs": [{}]})
                    if defect == "invalid result":
                        self.write(target, log([{}]))
                    if defect == "invalid location":
                        self.write(target, log([result("", 1)]))
                    if defect == "bad line":
                        self.write(target, log([result("a.yml", "one")]))
                    if defect == "crashed":
                        doc = log([])
                        doc["runs"][0]["invocations"] = [{"executionSuccessful": False}]
                        self.write(target, doc)
                    if defect == "findings":
                        self.write(target, log([result("a.yml", 1, rule="unpinned-uses")]))
                    row = score.workflows(self.out, key, cases)[tool]
                    if defect in ("ok", "findings"):
                        self.assertEqual(row["found_all"], int(defect == "findings"))
                    else:
                        self.assertTrue(row.get("error"), row)
                        self.assertNotIn("found_all", row)

    def test_weak_cipher_cwe_326_counts_for_benchmark_327(self):
        src = self.out / "src"
        (self.out / "runs.tsv").write_text("semgrep\town-benchmark-java-semgrep.sarif\t0\t1\n")
        cwe = [{"id": "weak-cipher", "properties": {"tags": ["CWE-326: Inadequate Encryption Strength"]}}]
        self.write("own-benchmark-java-semgrep.sarif",
                   log([result(str(src / "benchmark-java" / "A.java"), 4, rule="weak-cipher")], rules=cwe))
        cases = [{"file": "A.java", "cwe": 327, "real": True, "category": "crypto"},
                 {"file": "B.java", "cwe": 327, "real": False, "category": "crypto"}]
        res = score.own_code(self.out, {"benchmark_java": cases, "juice_shop": []}, src)
        self.assertEqual(res["benchmark_java"]["semgrep"]["categories"]["crypto"]["score"], 100.0)
        self.assertEqual(res["benchmark_java"]["semgrep_exact"]["categories"]["crypto"]["score"], 0.0)
        self.assertFalse(res["benchmark_java"]["vorda"]["offered"])
        name = "own-benchmark-java-vorda.sarif"
        (self.out / "runs.tsv").write_text(f"vorda\t{name}\t2\t1\n")
        for count in [0, 1, 2]:
            doc = log([])
            doc["runs"][0]["properties"] = {"filesScanned": count}
            self.write(name, doc)
            res = score.own_code(self.out, {"benchmark_java": cases, "juice_shop": []}, src)
            self.assertEqual(res["benchmark_java"]["vorda"]["offered"], count == 2)

    def test_juice_shop_scores_vorda_strict_and_lenient(self):
        src = self.out / "src"
        name = "own-juice-shop-vorda.sarif"
        (self.out / "runs.tsv").write_text(f"vorda\t{name}\t3\t0.5\n")
        doc = log([
            result(str(src / "juice-shop" / "server.ts"), 306, rule="ts-express-directory-listing"),
            result(str(src / "juice-shop" / "routes" / "login.ts"), 34, rule="ts-sql-injection"),
        ])
        doc["runs"][0]["properties"] = {"filesScanned": 2}
        self.write(name, doc)
        js_cases = [
            {"file": "server.ts", "line": 306, "challenges": ["accessLogDisclosureChallenge"]},
            {"file": "server.ts", "line": 308, "challenges": ["accessLogDisclosureChallenge"]},
            {"file": "routes/login.ts", "line": 34, "challenges": ["loginAdminChallenge"]},
        ]
        res = score.own_code(self.out, {"benchmark_java": [], "juice_shop": js_cases}, src)
        self.assertTrue(res["juice_shop"]["vorda"]["offered"])
        self.assertEqual(res["juice_shop"]["vorda"]["found"], 3)
        self.assertEqual(res["juice_shop"]["vorda"]["found_strict"], 2)
        self.assertEqual(
            res["juice_shop"]["vorda"]["found_challenges"],
            ["accessLogDisclosureChallenge", "loginAdminChallenge"],
        )
        # Per-file parse notifications keep valid partial Juice Shop runs scoreable,
        # while a crash (executionSuccessful=False with no notifications) stays unavailable.
        doc["runs"][0]["invocations"] = [{"executionSuccessful": False, "toolExecutionNotifications": [{"level": "error"}]}]
        self.write(name, doc)
        res = score.own_code(self.out, {"benchmark_java": [], "juice_shop": js_cases}, src)
        self.assertTrue(res["juice_shop"]["vorda"]["offered"])
        doc["runs"][0]["invocations"] = [{"executionSuccessful": False, "toolExecutionNotifications": []}]
        self.write(name, doc)
        res = score.own_code(self.out, {"benchmark_java": [], "juice_shop": js_cases}, src)
        self.assertFalse(res["juice_shop"]["vorda"]["offered"])

    def test_extras_leave_out_lines_with_a_zizmor_ignore(self):
        cases = self.out / "cases"
        (cases / "workflows" / "z").mkdir(parents=True)
        self.write("cases/map.json", {"workflows/z/a.yml": "zizmor/crates/zizmor/t/a.yml"})
        uri = str(cases / "workflows" / "z" / "a.yml")
        pathlib.Path(uri).touch()
        (self.out / "runs.tsv").write_text("vorda\twf-vorda.sarif\t3\t1\n")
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
        (self.out / "runs.tsv").write_text("vorda\twf-vorda.sarif\t3\t1\n")
        self.write("cases/map.json", {f"workflows/{uri.relative_to(cases / 'workflows')}": f"kics/{source}"})
        self.write("wf-vorda.sarif", log([
            result(str(uri), 6, rule="template-injection"),
            result(str(uri), 7, rule="unpinned-uses"),
            result(str(uri), 9, rule="template-injection"),
        ]))
        for kind, line, expected, strict in (("script", 4, 1, 0), ("run", 7, 0, 0), ("run", 9, 1, 1)):
            with self.subTest(line=line):
                key = {"zizmor": [], "zizmor_ignored": [], "kics": [
                    {"platform": "cicd", "case": source,
                     "query": f"cicd/github/{kind}_block_injection", "line": line}
                ]}
                res = score.workflows(self.out, key, cases)
                self.assertEqual((res["vorda"]["kics_found"], res["vorda"]["kics_found_strict"]), (expected, strict))
        # Any other query: a finding that covers the line counts, but not strictly.
        self.write("wf-vorda.sarif", log([result(str(uri), 1, 9)]))
        key["kics"][0].update(query="cicd/github/other", line=7)
        got = score.workflows(self.out, key, cases)["vorda"]
        self.assertEqual((got["kics_found"], got["kics_found_strict"]), (1, 0))

    def test_the_script_writes_the_gap_list_to_both_files(self):
        self.one_log()
        (self.out / "iac-checkov.sarif").write_text(json.dumps(log([result("dockerfile/0000/Dockerfile", 1)])))
        with (self.out / "runs.tsv").open("a") as f:
            f.write("checkov\tiac-checkov.sarif\t1\t1\n")
        key = dict.fromkeys(["benchmark_java", "juice_shop", "wrongsecrets", "zizmor", "zizmor_ignored", "kics_skipped"], [])
        key["kics"] = [{"platform": p, "case": c, "severity": "HIGH", "query": "q", "line": 1} for p, c in (
            ("dockerfile", "dockerfile/0000/Dockerfile"), ("k8s", "k8s/0001/manifest.yaml"), ("k8s", "k8s/0002/manifest.yaml"))]
        self.write("truth.json", key)
        self.write("src.json", {"src": str(self.out)})
        self.write("deps-labels.json", {"targets": {}, "fetched_at": "today"})
        (self.out / "versions.txt").write_text("vorda 0\n")
        subprocess.run([sys.executable, "-I", score.__file__, self.out, self.out / "r.json", self.out / "r.md"],
                       check=True, stdout=subprocess.DEVNULL)
        ranked = json.loads((self.out / "r.json").read_text())["gaps"]["ranked"]
        self.assertEqual([(g["area"], g["vorda"]["missed"], g["other"]["missed"]) for g in ranked], [("Dockerfile", 0, 0), ("Kubernetes", 0, 2)])
        self.assertIn("| 2 | Kubernetes | start line | not known (not known) | 0 (0) | Checkov (Trivy unavailable: no run recorded) | 2 (2) | Checkov |",
                      (self.out / "r.md").read_text())

    def test_json_test_files_keep_a_json_name(self):
        src = self.out / "src"
        (src / "wrongsecrets").mkdir(parents=True)
        (src / "kics").mkdir()
        rows = []
        for name, text in (("a.tf", ""), ("b.json", '{"resource": {}}'), ("c.json", '{"planned_values": {}}')):
            (src / "kics" / name).write_text(text)
            rows.append({"platform": "terraform", "case": name})
        self.write("truth.json", {"kics": rows, "zizmor": []})
        subprocess.run([sys.executable, "-I", pathlib.Path(score.__file__).with_name("materialize.py"),
                        self.out / "truth.json", src, self.out / "cases"], check=True, stdout=subprocess.DEVNULL)
        self.assertEqual([p.name for p in sorted((self.out / "cases/iac/terraform").glob("*/*"))],
                         ["main.tf", "main.tf.json", "plan.json"])


class GapRanking(unittest.TestCase):
    def results(self):
        def row(total, found, strict):
            return {"total": total, "found": found, "found_strict": strict, "unread": 0, "unplaced": {}}
        none = {"error": True}
        iac = {"vorda": {"terraform": row(100, 30, 30), "k8s": row(100, 60, 50), "dockerfile": row(10, 9, 9)},
               "trivy": {"terraform": row(100, 35, 35), "k8s": row(100, 60, 60), "dockerfile": row(10, 8, 8)},
               "checkov": {"terraform": row(100, 90, 20), "k8s": row(100, 65, 0), "dockerfile": row(10, 7, 7)}}
        return {"own_code": {"benchmark_java": {"vorda": none, "semgrep": none},
                             "juice_shop": {"total": 1, "vorda": none, "semgrep": none}},
                "secrets": {"total": {}, "vorda": none, "gitleaks": none, "trivy": none},
                "workflows": {"zizmor_expectations": 0, "vorda": none, "zizmor": none, "checkov": none},
                "iac": iac, "deps": {t: {"labelled": 0} for t in score.DEP_TARGETS}}

    def test_strict_misses_rank_and_lenient_does_not(self):
        got = score.gaps(self.results())["ranked"]
        # Lenient puts Terraform 60 behind Checkov; strictly it is 5 behind Trivy, and Kubernetes 10.
        self.assertEqual([(g["area"], g["behind"], g["best_other"], g["lenient_behind"], g["lenient_best_other"]) for g in got],
                         [("Kubernetes", 10, "Trivy", 5, "Checkov"), ("Terraform", 5, "Trivy", 60, "Checkov"),
                          ("Dockerfile", -1, "Trivy", -1, "Trivy")])

    def test_an_area_without_vorda_or_without_a_rival_is_listed_as_not_ranked(self):
        r = self.results()
        r["iac"]["vorda"]["terraform"] = {"error": True}
        r["iac"]["trivy"]["dockerfile"] = r["iac"]["checkov"]["dockerfile"] = {"error": True}
        got = score.gaps(r)
        self.assertEqual([g["area"] for g in got["ranked"]], ["Kubernetes"])
        self.assertLessEqual({"Terraform", "Dockerfile"}, {x["area"] for x in got["unscored"]})

    def test_an_incomplete_row_ranks_and_is_marked(self):
        for field, value in (("unread", 2), ("unplaced", {"AZU-0068": 1})):
            r = self.results()
            r["iac"]["vorda"]["terraform"][field] = value
            got = {g["area"]: g for g in score.gaps(r)["ranked"]}
            self.assertEqual([(bool(got[a]["vorda"]["incomplete"]), bool(got[a]["other"]["incomplete"])) for a in ("Terraform", "Kubernetes")],
                             [(True, False), (False, False)])
            self.assertIn("| Terraform | start line | 5 (60) | 70* (70) | Trivy | 65 (65) | Checkov |", self.rendered(r))

    def rendered(self, r):
        return "\n".join(score.gap_table(score.gaps(r)))

    def test_a_missing_rival_is_named_and_hides_the_lead_but_not_a_gap(self):
        r = self.results()
        for platform in ("dockerfile", "terraform"):
            r["iac"]["checkov"][platform] = {"error": True, "why": "exit 9"}
        got = {g["area"]: g for g in score.gaps(r)["ranked"]}
        self.assertEqual([(got[a]["behind"], got[a]["lenient_behind"], got[a]["missing"]) for a in ("Dockerfile", "Terraform", "Kubernetes")],
                         [(None, None, {"Checkov": "exit 9"}), (5, 5, {"Checkov": "exit 9"}), (10, 5, {})])
        self.assertEqual([g["area"] for g in score.gaps(r)["ranked"]], ["Kubernetes", "Terraform", "Dockerfile"])
        text = self.rendered(r)
        self.assertIn("| Dockerfile | start line | not known (not known) | 1 (1) | Trivy (Checkov unavailable: exit 9) | 2 (2) | Trivy |", text)
        self.assertIn("| Terraform | start line | at least 5 (at least 5) | 70 (70) | Trivy (Checkov unavailable: exit 9) |", text)
        # An unknown lead ranks below a known one.
        r["iac"]["checkov"]["dockerfile"], r["iac"]["vorda"]["terraform"] = r["iac"]["trivy"]["dockerfile"], r["iac"]["trivy"]["terraform"]
        self.assertEqual([(g["area"], g["behind"]) for g in score.gaps(r)["ranked"]], [("Kubernetes", 10), ("Dockerfile", -1), ("Terraform", None)])
        r["iac"]["checkov"]["dockerfile"] = {"error": True}
        # A tie is no lead to report either: the missing tool may have done better.
        r["iac"]["vorda"]["dockerfile"] = r["iac"]["trivy"]["dockerfile"]
        self.assertIsNone({g["area"]: g for g in score.gaps(r)["ranked"]}["Dockerfile"]["behind"])

    def test_an_incomplete_rival_is_named_and_hides_a_lead_it_could_overtake(self):
        def behind(vorda, trivy, checkov, expected):
            """(strict, lenient) for Dockerfile, of 100, as (found strict, found) with Trivy's unread files holding `expected`."""
            r = self.results()
            r["iac"] = {t: {"dockerfile": {"total": 100, "found_strict": s, "found": f, "unread": 0, "unread_expected": 0, "unplaced": {}}}
                        for t, (s, f) in (("vorda", vorda), ("trivy", trivy), ("checkov", checkov))}
            r["iac"]["trivy"]["dockerfile"].update(unread=20, unread_expected=expected)
            row = score.gaps(r)["ranked"][0]
            return (row["behind"], row["lenient_behind"]), self.rendered(r)
        # Trivy has 30 and could reach 30 + expected; Checkov, the best other, has 50.
        self.assertEqual(behind((90, 90), (30, 30), (50, 50), 20)[0], (-40, -40))
        got, text = behind((90, 90), (30, 30), (50, 50), 21)
        self.assertEqual(got, (None, None))
        self.assertIn("| not known (not known) | 10 (10) | Checkov (Trivy incomplete, files not read: 20) | 50 (50) | Checkov |", text)
        # Strict and lenient are judged apart.
        self.assertEqual(behind((90, 90), (30, 30), (50, 60), 25)[0], (None, -30))
        self.assertEqual(behind((90, 90), (30, 40), (60, 60), 25)[0], (-30, None))
        # A gap stays a gap, and the best other tool cannot overtake itself.
        got, text = behind((40, 40), (30, 30), (50, 50), 60)
        self.assertEqual(got, (10, 10))
        self.assertIn("| 10 (10) | 60 (60) | Checkov (Trivy incomplete, files not read: 20) |", text)
        got, text = behind((90, 90), (60, 60), (50, 50), 5)
        self.assertEqual(got, (-30, -30))
        self.assertIn("| Trivy (Trivy incomplete, files not read: 20) | 40* (40) | Trivy |", text)

    def test_equal_gaps_rank_by_what_vorda_misses(self):
        r = self.results()
        r["iac"]["vorda"]["terraform"].update(found=25, found_strict=25)  # 10 behind, as Kubernetes is, but 75 missed against 50
        self.assertEqual([(g["area"], g["behind"]) for g in score.gaps(r)["ranked"]][:2], [("Terraform", 10), ("Kubernetes", 10)])

    def test_every_area_counts_by_its_own_measure(self):
        r = self.results()
        java = lambda tp, fn: {"categories": {"a": {"tp": tp, "fn": fn}, "b": {"fn": 1}}}  # noqa: E731
        r["own_code"] = {"benchmark_java": {"vorda": java(2, 8), "semgrep": java(9, 1), "semgrep_exact": java(6, 4)},
                         "juice_shop": {"total": 40, "vorda": {"found": 9, "found_strict": 4},
                                        "semgrep": {"found": 12, "found_strict": 6}}}
        secret = lambda strict, lenient: {"found": {"plain": 1}, "found_strict": strict, "found_lenient": lenient}  # noqa: E731
        r["secrets"] = {"total": {"plain": 10, "encoded": 14}, "vorda": secret(3, 5), "gitleaks": secret(7, 8), "trivy": secret(4, 11)}
        flow = lambda zizmor, strict, lenient: {"found_all": zizmor, "kics_found_strict": strict, "kics_found": lenient, "kics_total": 29}  # noqa: E731
        r["workflows"] = {"zizmor_expectations": 212, "vorda": flow(100, 5, 20), "zizmor": flow(150, 9, 21), "checkov": flow(1, 8, 25)}
        r["deps"]["pygoat"] = {"labelled": 50, "vorda": {"found": 10}, "vorda-online": {"found": 30},
                               "osv-scanner": {"found": 45}, "trivy": {"found": 35}}
        text = self.rendered(r)
        for row in ("Java code (OWASP Benchmark) | exact CWE in the file | 4 | 9 | Semgrep CE | 5 | -",
                    "TypeScript code (Juice Shop) | start line | 2 (3) | 36 (31) | Semgrep CE | 34 (28) | Semgrep CE",
                    "Secrets (WrongSecrets) | start line | 4 (6) | 21 (19) | Gitleaks | 17 (16) | Trivy",
                    "CI workflows (zizmor tests) | same audit covers the line; Checkov has other audit names and is not compared | 50 | 112 | zizmor | 62 | -",
                    "CI workflows (KICS) | start line | 4 (5) | 24 (9) | zizmor | 20 (8) | Checkov",
                    "Dependencies (pygoat, offline) | advisory id on the package version | 35 | 40 | osv-scanner | 5 | -",
                    "Dependencies (pygoat, online) | advisory id on the package version | 15 | 20 | osv-scanner | 5 | -"):
            self.assertIn(f"| {row} |", text)
        self.assertNotIn("Not ranked", text)
        self.assertNotIn("nodegoat", text)  # nothing labelled there

    def test_areas_that_are_not_ranked_are_listed_with_the_reason(self):
        r = self.results()
        r["workflows"]["zizmor"] = {"error": True, "why": "exit 1 on 1 of 48 runs"}
        r["workflows"]["vorda"] = {"found_all": 1, "kics_found": 1, "kics_total": 2}
        r["iac"]["vorda"]["k8s"] = {"error": True}
        text = self.rendered(r)
        self.assertIn("Kubernetes (Vorda unavailable: no usable report)", text)
        self.assertIn("Not ranked, because Vorda or every other tool was unavailable: Java code", text)
        self.assertIn("CI workflows (zizmor tests) (zizmor unavailable: exit 1 on 1 of 48 runs)", text)
        self.assertIn("CI workflows (KICS) (Vorda unavailable: no strict count; zizmor", text)  # an older result file


if __name__ == "__main__":
    unittest.main()
