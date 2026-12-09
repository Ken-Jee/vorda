//! `exec-form-invalid`: a `CMD` or `ENTRYPOINT` written as a bracketed list that is not a JSON
//! array of strings (`CMD [python, app.py]`, single quotes, a trailing comma). BuildKit then
//! falls back to shell form, so the container runs `/bin/sh -c '[python, app.py]'`, which fails
//! at start, or runs under a shell that does not pass signals on. A valid JSON array with an
//! element that is not a string (`CMD ["sleep", 10]`) is not run as shell form: BuildKit stops
//! the build with an error, so that case gets its own message. Only the `CMD` and `ENTRYPOINT`
//! a build can end with are checked: the last of each in a stage nothing else is built on, or
//! in the stages it is built on. A stage that sets `ENTRYPOINT` but no `CMD` clears the `CMD`
//! it inherits, so the search for `CMD` stops there.

use super::{leaves, messages, At, Results};
use crate::scanner::iac::dockerfile::{Base, Budget, File, Instruction};
use std::collections::BTreeSet;

/// The rule id and SARIF description this module reports.
pub(in crate::scanner::iac) const RULES: [(&str, &str); 1] = [(
    "exec-form-invalid",
    "CMD or ENTRYPOINT bracket list is not a valid JSON array of strings",
)];

/// The program an `ENTRYPOINT` list names (its first item without quotes), for display. Nothing
/// else of the arguments is ever shown, since they can hold passwords or URL credentials; a
/// first item that is not a plain name or path (`https://u:p@x`, `--password=...`) shows
/// nothing. Never used for `CMD`: under an `ENTRYPOINT` (possibly the base image's) its first
/// item is an argument, which can itself be a password.
fn program(args: &str) -> &str {
    let inside = args.trim().trim_start_matches('[').trim_start();
    let end = inside
        .find(|c: char| c == ',' || c == ']' || c.is_whitespace())
        .unwrap_or(inside.len());
    let first = inside[..end].trim_matches(['"', '\'']);
    let plain = first
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '+'))
        && !first.starts_with('-')
        && !first.contains("//");
    if plain {
        first
    } else {
        ""
    }
}

/// The words of `text` split on unquoted whitespace (quotes kept), and whether it has a comma
/// outside quotes.
fn words(text: &str) -> (Vec<String>, bool) {
    let (mut out, mut word, mut quote, mut comma) = (Vec::new(), String::new(), None, false);
    for c in text.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
                continue;
            }
            None => comma |= c == ',',
        }
        word.push(c);
    }
    if !word.is_empty() {
        out.push(word);
    }
    (out, comma)
}

/// Whether the arguments read as an attempt at exec form: a bracketed list with a comma inside
/// (outside quotes), or whose contents start and end with a quote (`['python']`,
/// `["a" "b"]`). A shell test is not: with no item ending in a comma, a test or list operator
/// (`=`, `!=`, `]`, `&&`, ...; `[[ ... ]]` has `[` and `]`) or a test flag (`-f`, `-eq`, `-a`)
/// as a word marks one.
fn meant_as_exec(ins: &Instruction) -> bool {
    let Some(inside) = ins
        .args
        .trim()
        .strip_prefix('[')
        .and_then(|a| a.strip_suffix(']'))
    else {
        return false;
    };
    let inside = inside.trim();
    if ins.exec.is_some() {
        return false;
    }
    let (words, comma) = words(inside);
    let operator = |w: &str| {
        matches!(
            w,
            "]" | "[" | "&&" | "||" | ";" | "=" | "==" | "!=" | "=~" | "!" | "<" | ">" | "|"
        )
    };
    // A test flag is `-` and one or two letters: unary (`-f`, `-n`), binary (`-eq`, `-ne`,
    // `-gt`, `-lt`, `-ge`, `-le`, `-nt`, `-ot`, `-ef`) or connective (`-a`, `-o`).
    let test_flag = |w: &str| {
        w.len() <= 3
            && w.strip_prefix('-')
                .is_some_and(|f| !f.is_empty() && f.chars().all(|c| c.is_ascii_alphabetic()))
    };
    // Items ending in a comma (`[app, -v]`, `['sh', '-c', 'a && b']`) mark a list, whatever
    // words follow; without them, an operator or a test flag as a word marks a shell test.
    let list = words.iter().any(|w| w.ends_with(','));
    if !list && words.iter().any(|w| operator(w) || test_flag(w)) {
        return false;
    }
    let quoted = |c: Option<char>| matches!(c, Some('"' | '\''));
    comma || (inside.len() > 1 && quoted(inside.chars().next()) && quoted(inside.chars().last()))
}

/// Whether the arguments are a JSON array with an element that is not a string. BuildKit's
/// parser (`parseMaybeJSON`) rejects such a line instead of falling back to shell form. The
/// parse is charged to the budget.
fn non_string_array(ins: &Instruction, budget: &Budget) -> bool {
    let args = ins.args.trim();
    if ins.exec.is_some() || !args.starts_with('[') {
        return false;
    }
    budget.spend(args.len() as u64);
    serde_json::from_str::<Vec<serde_json::Value>>(args)
        .is_ok_and(|items| items.iter().any(|v| !v.is_string()))
}

/// The last instruction with `keyword` in a stage's body.
fn last_in(file: &File, stage: usize, keyword: &str) -> Option<usize> {
    file.stages[stage]
        .body
        .clone()
        .rev()
        .find(|&i| file.instructions[i].keyword == keyword)
}

pub(super) fn check(file: &File, budget: &Budget, out: &mut Results) {
    // Each instruction is judged once, however many leaves inherit it.
    let mut judged = BTreeSet::new();
    for leaf in leaves(file) {
        let mut chain = vec![leaf];
        let mut seen = BTreeSet::from([leaf]);
        while let Base::Stage(p) = file.stages[chain[chain.len() - 1]].parent {
            // Charge each step so many leaves on a long chain cannot stall the scan.
            budget.spend(1);
            if budget.spent() || !seen.insert(p) {
                break;
            }
            chain.push(p);
        }
        if budget.spent() {
            return;
        }
        for keyword in ["CMD", "ENTRYPOINT"] {
            // The last one in the leaf, else in its nearest parent that has one. For CMD, a stage
            // that sets ENTRYPOINT without its own CMD resets the inherited CMD, so stop there.
            let mut last = None;
            for &s in &chain {
                budget.spend(file.stages[s].body.len() as u64);
                if let Some(i) = last_in(file, s, keyword) {
                    last = Some((i, s));
                    break;
                }
                if keyword == "CMD" && last_in(file, s, "ENTRYPOINT").is_some() {
                    break;
                }
            }
            let Some((at, stage)) = last else {
                continue;
            };
            if !judged.insert(at) {
                continue;
            }
            let ins = &file.instructions[at];
            budget.spend(ins.args.len() as u64);
            let message = if non_string_array(ins, budget) {
                messages::EXEC_FORM_NOT_STRINGS
            } else if meant_as_exec(ins) {
                messages::EXEC_FORM
            } else {
                continue;
            };
            out.add(
                At { at, stage, budget },
                "exec-form-invalid",
                "medium",
                (
                    "program",
                    if keyword == "ENTRYPOINT" {
                        program(&ins.args)
                    } else {
                        ""
                    },
                ),
                message,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::scanner::iac::docker_rules::check;
    use crate::scanner::iac::dockerfile::{parse, Budget};

    /// (line, shown command) of every `exec-form-invalid` finding.
    fn found(text: &str) -> Vec<(u64, String)> {
        let budget = Budget::new(1 << 24);
        let file = parse(text, &budget).unwrap();
        check(&file, &budget)
            .found
            .into_iter()
            .filter(|f| f.rule == "exec-form-invalid")
            .map(|f| (file.instructions[f.at].line, f.value))
            .collect()
    }

    const FROM: &str = "FROM alpine:3.20\nUSER app\n";

    #[test]
    fn bracket_lists_that_are_not_json_are_reported() {
        // (line, shown program or None when not reported). A CMD never shows a value.
        for (line, shown) in [
            ("CMD [python, /usr/src/app/app.py] ", Some("")),
            ("ENTRYPOINT [top, -b]", Some("top")),
            ("cmd ['python', 'app.py']", Some("")),
            ("ENTRYPOINT ['python', 'app.py']", Some("python")),
            ("CMD ['python']", Some("")),
            ("CMD [\"python\" \"app.py\"]", Some("")),
            ("CMD [\"python\", \"app.py\",]", Some("")),
            ("CMD [ \"a\",\n", None),
            ("Entrypoint [\"/bin/app\", '--flag']", Some("/bin/app")),
            ("CMD [\"app\", \\\n  --x]", Some("")),
        ] {
            let text = format!("{FROM}{line}\n");
            let want: Vec<(u64, String)> = shown.map(|s| (3, s.to_string())).into_iter().collect();
            assert_eq!(found(&text), want, "{line}");
        }
    }

    #[test]
    fn json_exec_form_and_shell_form_are_clean() {
        for line in [
            "CMD [\"python\", \"/usr/src/app/app.py\"]",
            "CMD [ \"python\" , \"app.py\" ]",
            "ENTRYPOINT [\"top\", \"-b\"]",
            "CMD []",
            "CMD python app.py",
            "CMD [ -f /etc/app.conf ] && exec app",
            "CMD [ -f /etc/app.conf ]",
            "CMD [ \"$MODE\" = prod ]",
            "ENTRYPOINT exec /bin/app --flag",
        ] {
            assert!(found(&format!("{FROM}{line}\n")).is_empty(), "{line}");
        }
    }

    #[test]
    fn only_the_command_a_build_ends_with_is_checked() {
        // A later valid CMD replaces the broken one.
        assert!(found(&format!(
            "{FROM}CMD [python, a.py]\nCMD [\"python\", \"a.py\"]\n"
        ))
        .is_empty());
        // The KICS negative: the broken CMD is in a build stage the final image copies from.
        let text = "FROM alpine:3.20 AS build\nCMD [python, a.py]\nFROM alpine:3.20\nCOPY --from=build /app /app\nCMD [\"./app\"]\n";
        assert!(found(text).is_empty());
        // Inherited by a child stage that sets none: reported once, where it is written.
        let text = "FROM alpine:3.20 AS base\nENTRYPOINT [top, -b]\nFROM base AS a\nUSER app\nFROM base AS b\nUSER app\n";
        assert_eq!(found(text), [(2, "top".to_string())]);
        // A stage nothing builds on is a --target build, so its own CMD counts.
        let text =
            "FROM alpine:3.20 AS debug\nCMD [sh, -c, x]\nFROM alpine:3.20\nCMD [\"./app\"]\n";
        assert_eq!(found(text), [(2, String::new())]);
        // ONBUILD CMD is not the image's command.
        assert!(found(&format!("{FROM}ONBUILD CMD [a, b]\n")).is_empty());
    }

    /// Messages of every `exec-form-invalid` finding.
    fn messages(text: &str) -> Vec<&'static str> {
        let budget = Budget::new(1 << 24);
        let file = parse(text, &budget).unwrap();
        check(&file, &budget)
            .found
            .into_iter()
            .filter(|f| f.rule == "exec-form-invalid")
            .map(|f| f.message)
            .collect()
    }

    #[test]
    fn arrays_with_items_that_are_not_strings_get_the_build_error_message() {
        use crate::scanner::iac::docker_rules::messages::{EXEC_FORM, EXEC_FORM_NOT_STRINGS};
        for line in [
            "CMD [\"sleep\", 10]",
            "CMD [10]",
            "ENTRYPOINT [\"app\", true]",
            "CMD [\"a\", null]",
            "CMD [[\"a\"]]",
            "CMD [ \"sleep\" , 1.5 ]",
            "CMD [\"a\", {\"b\": 1}]",
        ] {
            let text = format!("{FROM}{line}\n");
            assert_eq!(found(&text).len(), 1, "{line}");
            assert_eq!(messages(&text), [EXEC_FORM_NOT_STRINGS], "{line}");
        }
        // Malformed JSON keeps the shell-fallback message.
        for line in ["CMD [python, app.py]", "CMD ['a']", "CMD [\"a\", 1,]"] {
            assert_eq!(messages(&format!("{FROM}{line}\n")), [EXEC_FORM], "{line}");
        }
    }

    #[test]
    fn entrypoint_in_a_child_clears_the_inherited_cmd() {
        // The child sets ENTRYPOINT only: Docker resets CMD, so the base CMD is not run.
        let text = "FROM alpine AS base\nCMD [python, app.py]\nFROM base\nENTRYPOINT [\"true\"]\n";
        assert!(found(text).is_empty());
        // Through a middle stage too.
        let text = "FROM alpine AS base\nCMD [python, app.py]\nFROM base AS mid\nENTRYPOINT [\"true\"]\nFROM mid\nUSER app\n";
        assert!(found(text).is_empty());
        // A CMD the child sets itself stays, before or after its ENTRYPOINT.
        for child in [
            "CMD [a, b]\nENTRYPOINT [\"true\"]",
            "ENTRYPOINT [\"true\"]\nCMD [a, b]",
        ] {
            let text = format!("FROM alpine AS base\nCMD [\"ok\"]\nFROM base\n{child}\n");
            assert_eq!(found(&text).len(), 1, "{child}");
        }
        // A broken inherited ENTRYPOINT is still reported; an inherited CMD with no reset too.
        let text = "FROM alpine AS base\nENTRYPOINT [top, -b]\nCMD [x, y]\nFROM base\nUSER app\n";
        assert_eq!(found(text).len(), 2);
    }

    #[test]
    fn a_long_stage_chain_spends_the_budget() {
        // 3,000 leaves on the end of a 3,000-stage chain: walking it costs about 9 million steps,
        // more than the budget, so many leaves on a long chain cannot stall the scan.
        // The one CMD is judged once, so the cost is all in the walk.
        let mut text = String::from("FROM alpine AS s0\nCMD [a, b]\n");
        for i in 1..3000 {
            text.push_str(&format!("FROM s{} AS s{i}\n", i - 1));
        }
        for i in 0..3000 {
            text.push_str(&format!("FROM s2999 AS l{i}\n"));
        }
        let file = parse(&text, &Budget::new(1 << 26)).unwrap();
        let budget = Budget::new(1 << 22);
        super::check(&file, &budget, &mut Default::default());
        assert!(budget.spent());
    }

    #[test]
    fn one_long_stage_chain_is_walked_in_linear_time() {
        // A single chain of 9,000 stages costs about 9,000 steps, well inside the budget.
        let mut text = String::from("FROM alpine AS s0\nCMD [a, b]\n");
        for i in 1..9000 {
            text.push_str(&format!("FROM s{} AS s{i}\n", i - 1));
        }
        let file = parse(&text, &Budget::new(1 << 26)).unwrap();
        let budget = Budget::new(1 << 20);
        let mut out = Default::default();
        super::check(&file, &budget, &mut out);
        assert!(!budget.spent());
        assert_eq!(out.found.len(), 1);
    }

    #[test]
    fn posix_shell_tests_are_not_exec_form() {
        for line in [
            "CMD [ \"$MODE\" = \"prod\" ]",
            "CMD [ \"$A\" != \"$B\" ]",
            "CMD [ \"$MODE\" = 'prod' ]",
            "CMD [ -f /etc/a,b ]",
            "CMD [ \"$TAGS\" = a,b ]",
            "CMD [ \"$A\" = 1 ] && [ \"$B\" = \"2\" ]",
            "CMD [ -f /x ] && echo \"a, b\" && [ -f /y ]",
            "CMD [[ \"$A\" =~ ^[0-9]{1,3}$ ]]",
            "CMD [ ! -d \"/a,b\" ]",
            "ENTRYPOINT [ \"$X\" -eq \"1\" ] || [ \"$Y\" == 'z' ]",
            "CMD [ -n \"$A,$B\" ]",
        ] {
            assert!(found(&format!("{FROM}{line}\n")).is_empty(), "{line}");
        }
        // Exec-form attempts that carry flags or commas inside quotes are still reported.
        for line in [
            "CMD [app, -v]",
            "CMD [python, -m, http.server]",
            "CMD ['sh', '-c', 'a && b']",
            "CMD [\"echo\" \"a = b\"]",
            "CMD [python,app.py]",
        ] {
            assert_eq!(found(&format!("{FROM}{line}\n")).len(), 1, "{line}");
        }
    }

    #[test]
    fn an_inherited_command_is_parsed_once_and_charged() {
        // A large valid CMD inherited by many leaves: judged once, its size charged.
        let items = vec!["\"a\""; 20_000].join(",");
        let mut text = format!("FROM alpine AS base\nCMD [{items}]\n");
        for i in 0..2000 {
            text.push_str(&format!("FROM base AS l{i}\nUSER app\n"));
        }
        let file = parse(&text, &Budget::new(1 << 26)).unwrap();
        let budget = Budget::new(1 << 26);
        let _ = check(&file, &budget);
        // Judged per leaf, it would cost about 2,000 times the CMD's size and run this out.
        assert!(!budget.spent());
        // This rule alone, with a budget below the CMD's size: judging it runs the budget out.
        let budget = Budget::new(50_000);
        super::check(&file, &budget, &mut Default::default());
        assert!(budget.spent());
    }

    /// Every `exec-form-invalid` finding, checked to carry none of `secrets` in what it shows,
    /// its fingerprint or its message.
    fn found_without(text: &str, secrets: &[&str]) -> Vec<(u64, String)> {
        let budget = Budget::new(1 << 24);
        let file = parse(text, &budget).unwrap();
        let found: Vec<_> = check(&file, &budget)
            .found
            .into_iter()
            .filter(|f| f.rule == "exec-form-invalid")
            .collect();
        for f in &found {
            for secret in secrets {
                assert!(!f.value.contains(secret), "{text}");
                assert!(!f.id.contains(secret), "{text}");
                assert!(!f.message.contains(secret), "{text}");
            }
        }
        found
            .into_iter()
            .map(|f| (file.instructions[f.at].line, f.value))
            .collect()
    }

    #[test]
    fn arguments_are_never_shown() {
        // Only an ENTRYPOINT's program name is shown; credentials in the arguments never reach a
        // finding, and a CMD shows nothing at all.
        let secrets = ["hunter2pass", "Sup3rS3cr3t", "abc123", "bob:", "pSecret"];
        for (list, shown) in [
            (
                "[curl, https://bob:hunter2pass@example.com/x?key=abc123]",
                "curl",
            ),
            ("[app, --password=Sup3rS3cr3tPassw0rd!]", "app"),
            ("['app', 'token=ghp_abc123']", "app"),
            ("[\"app\", 10, \"--password=hunter2pass\"]", "app"),
            ("[https://bob:hunter2pass@x/run, a]", ""),
            ("[--password=hunter2pass, a]", ""),
            ("[-pSecret, mysql]", ""),
            ("[\"PASSWORD=hunter2pass\" \"app\"]", ""),
        ] {
            for (keyword, shown) in [("ENTRYPOINT", shown), ("CMD", "")] {
                let text = format!("{FROM}{keyword} {list}\n");
                assert_eq!(
                    found_without(&text, &secrets),
                    [(3, shown.to_string())],
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn a_cmd_item_passed_to_an_entrypoint_is_never_shown() {
        // Under an ENTRYPOINT the first CMD item is an argument, here a password or a key.
        let secrets = ["Sup3rS3cr3tPassw0rd", "9f8e7d6c5b4a39281706f5e4d3c2b1a0"];
        for text in [
            "FROM redis:7\nUSER redis\nENTRYPOINT [\"redis-server\", \"--requirepass\"]\nCMD ['Sup3rS3cr3tPassw0rd']\n",
            "FROM redis:7\nUSER redis\nENTRYPOINT [\"redis-server\", \"--requirepass\"]\nCMD [Sup3rS3cr3tPassw0rd, --port, 6380]\n",
            "FROM redis:7\nUSER redis\nENTRYPOINT [\"redis-server\", \"--requirepass\"]\nCMD [Sup3rS3cr3tPassw0rd, 1]\n",
            "FROM alpine AS base\nENTRYPOINT [\"/app/agent\", \"--api-key\"]\nFROM base\nUSER app\nCMD [\"9f8e7d6c5b4a39281706f5e4d3c2b1a0\", \"--verbose\",]\n",
        ] {
            let found = found_without(text, &secrets);
            assert_eq!(found.len(), 1, "{text}");
            assert_eq!(found[0].1, "", "{text}");
        }
        // A normal pair: a broken ENTRYPOINT shows its program, the broken CMD after it nothing
        // (CMD is checked first).
        let text = format!("{FROM}ENTRYPOINT [python, -u]\nCMD [worker.js, --port, 80]\n");
        assert_eq!(
            found_without(&text, &["worker.js"]),
            [(4, String::new()), (3, "python".to_string())]
        );
    }

    #[test]
    fn every_test_operator_class_marks_a_shell_test() {
        for op in [
            "-eq", "-ne", "-gt", "-lt", "-ge", "-le", // integer
            "-nt", "-ot", "-ef", // file comparison
            "-a", "-o", // connectives
        ] {
            for line in [
                format!("CMD [ \"$X\" {op} \"1\" ]"),
                format!("CMD [ \"$X\" {op} 5,6 ]"),
                format!("ENTRYPOINT [ '$A' {op} '$B' ]"),
            ] {
                assert!(found(&format!("{FROM}{line}\n")).is_empty(), "{line}");
            }
        }
        // Unary flags after a quoted operand or `!`.
        for line in ["CMD [ ! -z \"$A\" ]", "CMD [ \"$A\" ] && [ -s \"/a,b\" ]"] {
            assert!(found(&format!("{FROM}{line}\n")).is_empty(), "{line}");
        }
        // Lists with comma-ended items stay exec attempts, operators and flags inside or not.
        for line in [
            "CMD [sh, -c, a && b]",
            "CMD [sh, -c, a | b]",
            "CMD [sh, -c, test x = y]",
            "CMD [test, -eq, 1]",
        ] {
            assert_eq!(found(&format!("{FROM}{line}\n")).len(), 1, "{line}");
        }
    }
}
