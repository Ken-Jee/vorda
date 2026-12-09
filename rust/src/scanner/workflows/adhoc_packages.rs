use super::package_commands::subcommand;

pub(super) const RULE: &str = "adhoc-packages";

pub(super) fn packages<'a>(name: &str, words: &[&'a str]) -> Vec<&'a str> {
    if words
        .iter()
        .any(|w| matches!(*w, "-h" | "--help" | "--dry-run") || w.contains("${{"))
    {
        return Vec::new();
    }
    let mut args = words.iter().copied();
    let first = subcommand(name, &mut args);
    let install = match (name, first) {
        ("gem", Some("install" | "i")) | ("bundle", Some("add")) => true,
        ("yarn" | "pnpm", Some("add")) => true,
        ("yarn", Some("workspace")) => {
            args.next().is_some() && subcommand(name, &mut args) == Some("add")
        }
        ("yarn", Some("global")) | ("pnpm", Some("recursive" | "multi" | "m")) => {
            subcommand(name, &mut args) == Some("add")
        }
        _ => false,
    };
    if !install {
        return Vec::new();
    }
    std::iter::from_fn(|| subcommand(name, &mut args))
        .filter(|package| {
            package.starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '/'))
                && !package.starts_with("@$")
                && !package.contains(['`', '%'])
        })
        .collect()
}
