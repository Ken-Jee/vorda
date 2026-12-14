"""Exercise the workflow's real path selection and final required-job checks offline."""
import os
import pathlib
import subprocess
import tempfile
import textwrap
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/rust-ci.yml").read_text()


def step(job):
    lines = WORKFLOW.split(f"\n  {job}:\n", 1)[1].split("        run: |\n", 1)[1].splitlines()
    end = next((i for i, line in enumerate(lines) if line and not line.startswith("          ")), len(lines))
    return textwrap.dedent("\n".join(lines[:end]))


class Routes(unittest.TestCase):
    def test_dispatch_and_unavailable_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = pathlib.Path(tmp, "result")
            for event, requested, windows in [("workflow_dispatch", "false", "false"),
                                               ("workflow_dispatch", "true", "true"),
                                               ("push", "false", "true")]:
                output.write_text("")
                env = dict(os.environ, EVENT=event, BEFORE="0" * 40, AFTER="HEAD",
                           GITHUB_OUTPUT=str(output), WINDOWS=requested)
                subprocess.run(["bash", "-euc", step("changes")], env=env, cwd=tmp,
                               capture_output=True, check=True)
                self.assertEqual(dict(line.split("=") for line in output.read_text().splitlines()),
                                 {"rust": "true", "windows": windows})

    def test_required_jobs(self):
        for path, linux, windows in [
            ("install.sh", True, False), ("install.ps1", True, True),
            ("README.md", True, False), ("docs/reference.md", True, False),
            ("SECURITY.md", True, False), ("docs/π.md", True, False),
            ("docs/sub folder/links.md", True, False), ("docs/site.js", True, False),
            ("action.yml", True, False), ("rust/tests/windows_install.rs", True, True),
            ("rust/src/update.rs", True, True), ("site-data/refresh_snapshot.py", True, False),
            ("rust/src/lib.rs", True, True), ("rust/src/update/pair.rs", True, True),
            ("rust/release/vorda-release.pub", True, True), ("rust/Cargo.lock", True, True),
            ("fixtures/advisory-ranges.json", True, True), ("plugin/skills/vorda/SKILL.md", True, True),
            ("benchmark/product/run.sh", True, False), ("other.txt", True, False),
            ("CHANGELOG.md", True, False), (".release-exclude", True, False), ("AGENTS.md", True, False),
            (".pre-commit-hooks.yaml", True, False), (".claude-plugin/marketplace.json", True, False),
            ("bench/new/input.txt", True, False), ("new\nfolder/new input.md", True, False),
        ]:
            with self.subTest(path=path), tempfile.TemporaryDirectory() as tmp:
                def git(*args):
                    return subprocess.check_output(["git", *args], cwd=tmp, text=True).strip()

                git("init", "-q")
                git("config", "user.email", "local@example.invalid")
                git("config", "user.name", "Fixture")
                git("commit", "--allow-empty", "-qm", "empty")
                empty = git("rev-parse", "HEAD")
                f = pathlib.Path(tmp, path)
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text("contents")
                git("add", ".")
                git("commit", "-qm", "add")
                added = git("rev-parse", "HEAD")
                git("mv", path, "moved")
                git("commit", "-qm", "rename")
                moved = git("rev-parse", "HEAD")
                pathlib.Path(tmp, "moved").rename(f)
                git("add", "-A")
                git("commit", "-qm", "rename back")
                returned = git("rev-parse", "HEAD")
                f.unlink()
                git("commit", "-qam", "remove")
                deleted = git("rev-parse", "HEAD")
                for base, head in [(empty, added), (added, moved), (moved, returned), (returned, deleted)]:
                    for event in ["push", "pull_request"]:
                        output = pathlib.Path(tmp, "result")
                        output.write_text("")
                        env = dict(os.environ, EVENT=event, BASE=base, HEAD=head,
                                   BEFORE=base, AFTER=head, GITHUB_OUTPUT=str(output), WINDOWS="false")
                        subprocess.run(["bash", "-euc", step("changes")], env=env, cwd=tmp, check=True)
                        values = dict(line.split("=") for line in output.read_text().splitlines())
                        self.assertEqual(values["rust"], str(linux).lower())
                        self.assertEqual(values.get("windows", "false"), str(windows).lower())
        self.assertIn("cargo test --locked --test windows_install", WORKFLOW)
        self.assertIn("cargo test --locked --lib update::pair::tests", WORKFLOW)

    def test_every_export_input_requires_linux(self):
        # release_exclude::public_export_passes_on_repository_tree copies every tracked file.
        # Feed one path per diff so another matching path can't hide a gap.
        tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
        self.assertTrue(tracked)
        script = """
        git() { printf '%s\\0' "$input"; }
        while IFS= read -r -d '' input; do
            output=$(
        """ + step("changes") + """
            )
            if [[ $'\\n'$output$'\\n' != *$'\\nrust=true\\n'* ]]; then
                printf '%s\\0' "$input"
            fi
        done
        """
        env = dict(os.environ, EVENT="pull_request", BASE="base", HEAD="head",
                   GITHUB_OUTPUT="/dev/stdout", WINDOWS="false")
        missing = subprocess.check_output(["bash", "-euc", script], input=tracked, env=env)
        self.assertEqual(missing.split(b"\0")[:-1], [])
        self.assertIn("REQUIRED: ${{ needs.changes.outputs.rust }}", WORKFLOW)

    def test_skips_fail_only_for_required_jobs(self):
        for linux in ("false", "true"):
            for windows in ("false", "true"):
                for a, b in [("success", "success"), ("skipped", "success"), ("success", "skipped"),
                             ("cancelled", "failure")]:
                    env = dict(os.environ, CHANGES="success", REQUIRED=linux, WINDOWS_REQUIRED=windows,
                               LINUX=a, WINDOWS=b)
                    rc = subprocess.run(["bash", "-euc", step("result")], env=env).returncode
                    self.assertEqual(rc == 0, (linux == "false" or a == "success") and
                                     (windows == "false" or b == "success"))
        self.assertIn("WINDOWS_REQUIRED: ${{ needs.changes.outputs.windows }}", WORKFLOW)


class CompileOnly(unittest.TestCase):
    def test_log_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = pathlib.Path(tmp, "controller")
            controller.write_text("""#!/bin/bash
if [[ "$2" == --compile-only ]]; then
    printf '{"log":"%s/seed.log","status":"compiled","tests_executed":false}' "$CARGO_TARGET_DIR" > "$4"
    [[ $MARKERS == missing ]] || printf '%s\\n' "$MARKERS" > "$CARGO_TARGET_DIR/seed.log"
else
    printf '{"log":"%s/normal.log","status":"passed","test_results_reused":false}' "$CARGO_TARGET_DIR" > "$3"
    printf 'mode=build\\nsmoke-ok\\n' > "$CARGO_TARGET_DIR/normal.log"
fi
exit 0
""")
            controller.chmod(0o755)
            for markers in ["mode=test", "missing", "", "mode=build", "mode=test\nmode=build",
                            "mode=build\nmode=test", "mode=test mode=build", "mode=test\n" + "x" * 65536 + "mode=build",
                            "mode=test\nmode=test", "other\nmode=test"]:
                with self.subTest(markers=markers[:40]):
                    check = subprocess.run(["bash", ROOT / "rust/ci/controller/tests/log-preservation.sh", controller],
                                           env=dict(os.environ, MARKERS=markers), capture_output=True)
                    self.assertEqual(check.returncode == 0, "mode=test" in markers and "mode=build" not in markers,
                                     check.stderr)


if __name__ == "__main__":
    unittest.main()
