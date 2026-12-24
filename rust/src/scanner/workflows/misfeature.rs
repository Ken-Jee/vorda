//! `misfeature` for `vorda workflows`: GitHub Actions features that behave unpredictably or
//! block safe script analysis, specifically `actions/setup-python`'s `pip-install` input and
//! `run:` steps that use Windows `cmd` (`cmd` or `cmd.exe`) as their shell.

use super::triggers::{line_mark, LINE_WORK};
use super::{cut, Mark, Place, Report, Tree};
use serde_json::json;

const RULE: &str = "misfeature";

const PIP_INSTALL_MESSAGE: &str = "actions/setup-python's pip-install input installs packages into the runner's global Python environment, which behaves inconsistently across runners and Python versions; create a virtual environment and run pip install inside it instead";

const CMD_SHELL_MESSAGE: &str = "this run: step uses the Windows cmd shell, whose quoting and line-continuation rules make scripts brittle and hard to check safely; use shell: pwsh or shell: bash instead";

/// Returns the base executable name of the first command token in `shell`, splitting on both
/// `/` and `\`.
fn shell_executable(shell: &str) -> &str {
    let token = shell.split_whitespace().next().unwrap_or("");
    token.rsplit(['/', '\\']).next().unwrap_or(token)
}

/// Whether `shell` selects Windows `cmd` (`cmd` or `cmd.exe`, any case, with or without a path
/// or extra arguments).
fn is_cmd_shell(shell: &str) -> bool {
    let exe = shell_executable(shell);
    exe.eq_ignore_ascii_case("cmd") || exe.eq_ignore_ascii_case("cmd.exe")
}

/// Reads `defaults.run.shell` from a workflow root or job mapping, returning the `shell` value
/// node and the first alias traversed to reach it (if any).
fn default_shell(tree: &Tree, owner: usize) -> Option<(usize, Option<Mark>)> {
    let defaults = tree.get(owner, "defaults")?;
    let (defaults, defaults_alias) = tree.resolve(defaults);
    let run = tree.get(defaults, "run")?;
    let (run, run_alias) = tree.resolve(run);
    let shell = tree.get(run, "shell")?;
    Some((shell, defaults_alias.or(run_alias)))
}

impl Report {
    /// Checks a workflow (`action == false`) or composite action (`action == true`) for
    /// `misfeature` findings.
    pub(super) fn misfeatures(&mut self, tree: &Tree, path: &str, root: usize, action: bool) {
        let top = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias: None,
        };
        if action {
            if let Some(steps) = tree.get(root, "runs").and_then(|r| tree.get(r, "steps")) {
                let mut unused = false;
                self.misfeature_steps(tree, top, steps, None, None, &mut unused);
            }
            return;
        }
        let wf_default = default_shell(tree, root);
        let mut reported_wf_default = false;
        let jobs = tree.get(root, "jobs").and_then(|j| tree.map(j));
        for &(id, job) in jobs.unwrap_or_default() {
            if tree.spent() {
                return;
            }
            let (job, job_alias) = tree.resolve(job);
            let Some(name) = tree.str(id) else {
                continue;
            };
            let Some(steps) = tree.get(job, "steps") else {
                continue;
            };
            let job_place = Place {
                job: Some(name),
                alias: job_alias,
                ..top
            };
            let job_default = default_shell(tree, job);
            self.misfeature_steps(
                tree,
                job_place,
                steps,
                job_default,
                wf_default,
                &mut reported_wf_default,
            );
        }
    }

    fn misfeature_steps(
        &mut self,
        tree: &Tree,
        job_place: Place,
        steps: usize,
        job_default: Option<(usize, Option<Mark>)>,
        wf_default: Option<(usize, Option<Mark>)>,
        reported_wf_default: &mut bool,
    ) {
        let (steps, steps_alias) = tree.resolve(steps);
        let steps_place = job_place.through(steps_alias);
        let mut reported_job_default = false;
        for (i, &step) in tree.seq(steps).iter().enumerate() {
            if tree.spent() {
                return;
            }
            tree.spend(LINE_WORK);
            let (step, step_alias) = tree.resolve(step);
            let step_place = Place {
                step: Some(i + 1),
                step_id: tree.get(step, "id").and_then(|id| tree.str(id)),
                ..steps_place.through(step_alias)
            };
            self.check_setup_python(tree, step_place, step);
            if tree.get(step, "run").is_none() {
                continue;
            }
            if let Some(shell_node) = tree.get(step, "shell") {
                if let Some(shell) = tree.str(shell_node).filter(|s| is_cmd_shell(s)) {
                    self.cmd_shell_finding(&step_place, line_mark(tree, shell_node), shell);
                }
            } else if let Some((shell_node, def_alias)) = job_default {
                if !reported_job_default {
                    if let Some(shell) = tree.str(shell_node).filter(|s| is_cmd_shell(s)) {
                        reported_job_default = true;
                        let place = job_place.through(def_alias);
                        self.cmd_shell_finding(&place, line_mark(tree, shell_node), shell);
                    }
                }
            } else if let Some((shell_node, def_alias)) = wf_default {
                if !*reported_wf_default {
                    if let Some(shell) = tree.str(shell_node).filter(|s| is_cmd_shell(s)) {
                        *reported_wf_default = true;
                        let wf_place = Place {
                            path: job_place.path,
                            tree,
                            job: None,
                            step: None,
                            step_id: None,
                            alias: def_alias,
                        };
                        self.cmd_shell_finding(&wf_place, line_mark(tree, shell_node), shell);
                    }
                }
            }
        }
    }

    fn cmd_shell_finding(&mut self, place: &Place, mark: Mark, shell: &str) {
        self.finding(
            place,
            mark,
            json!({
                "rule": RULE,
                "severity": "low",
                "shell": cut(shell.trim()),
                "message": CMD_SHELL_MESSAGE,
            }),
        );
    }

    fn check_setup_python(&mut self, tree: &Tree, place: Place, step: usize) {
        let Some(uses_node) = tree.get(step, "uses") else {
            return;
        };
        let Some(uses) = tree.str(uses_node).map(str::trim) else {
            return;
        };
        let target = uses.split_once('@').map_or(uses, |(t, _)| t);
        if !target.eq_ignore_ascii_case("actions/setup-python") {
            return;
        }
        let Some(with) = tree.get(step, "with") else {
            return;
        };
        let (with, with_alias) = tree.resolve(with);
        let place = place.through(with_alias);
        let Some(entries) = tree.map(with) else {
            return;
        };
        for &(key, val) in entries {
            if !tree
                .str(key)
                .is_some_and(|name| name.eq_ignore_ascii_case("pip-install"))
            {
                continue;
            }
            let empty =
                tree.is_null(val) || tree.str(val).is_some_and(|value| value.trim().is_empty());
            if empty {
                continue;
            }
            self.finding(
                &place,
                tree.mark(key),
                json!({
                    "rule": RULE,
                    "severity": "low",
                    "uses": cut(uses),
                    "input": "pip-install",
                    "message": PIP_INSTALL_MESSAGE,
                }),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_shell_normalization_matches_cmd_variants_only() {
        for cmd in [
            "cmd",
            "CMD",
            "cmd.exe",
            "CMD.EXE",
            "  cmd /D /E:ON /V:OFF /S /C \"CALL {0}\"  ",
            r"C:\Windows\System32\cmd.exe /c {0}",
            "/mnt/c/Windows/System32/cmd.exe {0}",
        ] {
            assert!(is_cmd_shell(cmd), "expected cmd match: {cmd}");
        }
        for other in [
            "bash",
            "sh",
            "pwsh",
            "powershell",
            "python",
            "tcc -run {0}",
            "cmdlet {0}",
            "mycmd",
            "bash -c cmd",
            "",
            "   ",
        ] {
            assert!(!is_cmd_shell(other), "unexpected cmd match: {other}");
        }
    }
}
