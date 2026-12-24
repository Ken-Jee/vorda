use super::{boolean, path, Out};
use crate::scanner::yaml_tree::{Mark, Node};
use std::collections::HashMap;

type Flags<'a> = HashMap<&'a str, (&'a str, Mark)>;

const BOOLEAN_FLAGS: &[&str] = &[
    "auto-tls",
    "peer-auto-tls",
    "client-cert-auth",
    "peer-client-cert-auth",
    "anonymous-auth",
    "protect-kernel-defaults",
];

pub(super) fn command(out: &mut Out, container: usize) {
    let tree = out.tree;
    let command = tree.get(container, "command").and_then(|node| {
        let (&executable, tail) = tree.seq(node).split_first()?;
        let executable = tree
            .str(executable)
            .filter(|word| !word.contains("$(") && !word.contains("{{"))?;
        let component = executable.rsplit('/').next()?;
        (!matches!(
            component,
            "" | "ash"
                | "bash"
                | "dash"
                | "ksh"
                | "sh"
                | "zsh"
                | "env"
                | "tini"
                | "dumb-init"
                | "busybox"
        ))
        .then_some((node, component, tail))
    });
    let Some((command, component, tail)) = command else {
        if let Some(image) = tree.get(container, "image") {
            let basename = tree
                .str(image)
                .and_then(|s| s.rsplit('/').next())
                .and_then(|s| s.split([':', '@']).next());
            if matches!(
                basename,
                Some("etcd" | "kube-apiserver" | "kube-apiserver-amd64" | "kubelet")
            ) {
                out.unchecked(
                    tree.mark(image),
                    "The direct control-plane command could not be determined from the manifest.",
                );
            }
        }
        return;
    };
    if !matches!(component, "kube-apiserver" | "kubelet" | "etcd") {
        return;
    }
    let mark = tree.mark(command);
    let args = tree.get(container, "args");
    if args.is_some_and(|a| !matches!(tree.nodes[tree.resolve(a).0].0, Node::Seq(_))) {
        out.unchecked(mark, "Control-plane arguments are not a YAML list.");
        return;
    }
    let mut argv = Vec::new();
    for &node in tail
        .iter()
        .chain(args.into_iter().flat_map(|a| tree.seq(a)))
    {
        let Some(word) = tree.str(node).filter(|w| {
            !tree.is_null(node) && !w.contains("$(") && !w.contains("{{") && !w.contains("${")
        }) else {
            out.unchecked(
                mark,
                "The command arguments are not all literal strings. Check the rendered manifest.",
            );
            return;
        };
        argv.push((word, tree.mark(node)));
    }
    let mut flags = Flags::new();
    let mut argv = argv.into_iter().peekable();
    while let Some((word, at)) = argv.next() {
        // kube-apiserver's Cobra Args validator rejects only nonempty positionals.
        // Handle them here, after consuming any value belonging to the previous flag.
        if component == "kube-apiserver" && word.is_empty() {
            continue;
        }
        if matches!(word, "--help" | "-h" | "--version") {
            return;
        }
        if word == "--" && argv.all(|(s, _)| component == "kube-apiserver" && s.is_empty()) {
            break;
        }
        let Some(flag) = word.strip_prefix("--").filter(|f| !f.is_empty()) else {
            out.unchecked(at, "Control-plane arguments include a positional argument or an unsupported flag form.");
            return;
        };
        let (flag, value) = match flag.split_once('=') {
            Some(pair) => pair,
            None if BOOLEAN_FLAGS.contains(&flag) => (flag, "true"),
            None if argv.peek().is_some_and(|(s, _)| !s.starts_with("--")) => {
                (flag, argv.next().map_or("", |(s, _)| s))
            }
            None => (flag, ""),
        };
        flags.insert(flag, (value, at));
    }

    match component {
        "kube-apiserver" => audit(out, &flags, mark),
        "etcd" => {
            let external_env = tree
                .get(container, "envFrom")
                .is_some_and(|n| !tree.seq(n).is_empty())
                || tree.get(container, "env").is_some_and(|n| {
                    tree.seq(n).iter().any(|&e| {
                        tree.get(e, "name")
                            .and_then(|n| tree.str(n))
                            .is_some_and(|name| name.starts_with("ETCD_"))
                    })
                });
            if flags.contains_key("config-file") || external_env {
                out.unchecked(
                    mark,
                    "etcd TLS settings may come from a config file or environment variables.",
                );
                return;
            }
            etcd_tls(out, &flags, mark, false);
            etcd_tls(out, &flags, mark, true);
        }
        _ => {
            if flags.contains_key("config") || flags.contains_key("config-dir") {
                out.unchecked(
                    mark,
                    "Kubelet settings may come from a config file or directory.",
                );
                return;
            }
            kubelet_kernel_defaults(
                out,
                flag_bool(&flags, "protect-kernel-defaults", false),
                flag_mark(&flags, "protect-kernel-defaults", mark),
                "--protect-kernel-defaults",
            );
            kubelet_anonymous(
                out,
                flag_bool(&flags, "anonymous-auth", true),
                flag_mark(&flags, "anonymous-auth", mark),
                "--anonymous-auth",
            );
        }
    }
}

fn set(flags: &Flags<'_>, flag: &str) -> bool {
    flags.get(flag).is_some_and(|(s, _)| !s.trim().is_empty())
}

fn flag_mark(flags: &Flags<'_>, flag: &str, fallback: Mark) -> Mark {
    flags.get(flag).map_or(fallback, |&(_, mark)| mark)
}

fn flag_bool(flags: &Flags<'_>, flag: &str, default: bool) -> Option<bool> {
    match flags.get(flag).map(|&(value, _)| value) {
        None => Some(default),
        Some("1" | "t" | "T" | "true" | "TRUE" | "True") => Some(true),
        Some("0" | "f" | "F" | "false" | "FALSE" | "False") => Some(false),
        Some(_) => None,
    }
}

fn audit(out: &mut Out, flags: &Flags<'_>, mark: Mark) {
    let (flag, message) = if !set(flags, "audit-policy-file") {
        ("audit-policy-file", "The API server has no audit policy, so you may have no record of who changed the cluster. Set --audit-policy-file to a file that lists which requests to record.")
    } else if !set(flags, "audit-log-path") && !set(flags, "audit-webhook-config-file") {
        ("audit-log-path", "The API server has a recording policy but nowhere to send the records. You could lose the history of cluster changes. Set --audit-log-path to a writable log file or configure --audit-webhook-config-file.")
    } else {
        return;
    };
    out.add(
        flag_mark(flags, flag, mark),
        None,
        "apiserver-audit",
        "medium",
        ("setting", flag),
        message,
    );
}

fn etcd_tls(out: &mut Out, flags: &Flags<'_>, mark: Mark, peer: bool) {
    let (rule, cert, key, auth, ca, auto) = if peer {
        (
            "etcd-peer-tls",
            "peer-cert-file",
            "peer-key-file",
            "peer-client-cert-auth",
            "peer-trusted-ca-file",
            "peer-auto-tls",
        )
    } else {
        (
            "etcd-client-tls",
            "cert-file",
            "key-file",
            "client-cert-auth",
            "trusted-ca-file",
            "auto-tls",
        )
    };
    let report = |out: &mut Out, flag, message| {
        out.add(
            flag_mark(flags, flag, mark),
            None,
            rule,
            "medium",
            ("setting", flag),
            message,
        );
    };
    let listeners: &[(&str, bool)] = if peer {
        &[("listen-peer-urls", true)]
    } else {
        &[
            ("listen-client-urls", true),
            ("listen-client-http-urls", false),
        ]
    };
    for &(flag, default_http) in listeners {
        let plaintext = flags.get(flag).map_or(default_http, |&(urls, _)| {
            urls.split(',').any(|url| {
                url.trim()
                    .split_once("://")
                    .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("http"))
            })
        });
        if plaintext {
            report(
                out,
                flag,
                "An etcd listener uses plaintext HTTP. Configure HTTPS listener URLs.",
            );
        }
    }
    let auto_tls = flag_bool(flags, auto, false);
    let cert_auth = flag_bool(flags, auth, false);
    if auto_tls.is_none() || cert_auth.is_none() {
        out.unchecked(
            mark,
            "An etcd TLS flag does not have a valid boolean value.",
        );
        return;
    }
    if auto_tls == Some(true) && !(set(flags, cert) && set(flags, key)) {
        report(out, auto, "etcd is configured to generate TLS certificates. Configure a certificate and key issued by a trusted CA.");
        return;
    }
    if !set(flags, cert) || !set(flags, key) {
        report(
            out,
            if set(flags, cert) { key } else { cert },
            "etcd is missing a TLS certificate or key. Configure both files.",
        );
    }
    // etcd's TLS server configuration requires certificates when a trusted CA is set.
    if cert_auth == Some(false) && !set(flags, ca) {
        report(out, auth, "etcd does not require client certificates for this listener. Enable certificate authentication.");
    }
}

pub(super) fn kubelet_config(out: &mut Out, root: usize) {
    let tree = out.tree;
    let kernel = tree.get(root, "protectKernelDefaults");
    let anonymous = path(tree, root, &["authentication", "anonymous", "enabled"]);
    let mark =
        |node: Option<usize>| tree.mark(node.or_else(|| tree.get(root, "kind")).unwrap_or(root));
    kubelet_kernel_defaults(
        out,
        boolean(tree, kernel).or_else(|| kernel.is_none().then_some(false)),
        mark(kernel),
        "protectKernelDefaults",
    );
    kubelet_anonymous(
        out,
        boolean(tree, anonymous).or_else(|| anonymous.is_none().then_some(false)),
        mark(anonymous),
        "authentication.anonymous.enabled",
    );
}

fn kubelet_kernel_defaults(out: &mut Out, value: Option<bool>, mark: Mark, setting: &'static str) {
    match value {
        Some(false) => out.add(mark, None, "kubelet-kernel-defaults", "low", ("setting", setting), "The kubelet does not verify kernel defaults. Enable protectKernelDefaults to make it reject mismatched kernel settings."),
        None => out.unchecked(mark, "The kubelet kernel defaults setting is not a valid boolean."),
        Some(true) => {}
    }
}

fn kubelet_anonymous(out: &mut Out, value: Option<bool>, mark: Mark, setting: &'static str) {
    match value {
        Some(true) => out.add(
            mark,
            None,
            "kubelet-anonymous-auth",
            "medium",
            ("setting", setting),
            "The kubelet accepts anonymous requests. Disable anonymous authentication.",
        ),
        None => out.unchecked(
            mark,
            "The kubelet anonymous authentication setting is not a valid boolean.",
        ),
        Some(false) => {}
    }
}
