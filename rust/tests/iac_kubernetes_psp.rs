//! `vorda iac` on PodSecurityPolicy objects: each permissive setting is reported on the policy at
//! the line that sets it (or at `spec:` when a risky default is left in place), spellings the API
//! server accepts are matched, and values that are not plain booleans or lists stay unchecked.

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

fn json(cwd: &Path, args: &[&str]) -> (i32, Value) {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(cwd)
        .arg("--state")
        .arg(state.path().join("never-created"))
        .arg("iac")
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}")),
    )
}

/// (rule, severity, line, shown value) for every `psp-*` finding, sorted.
fn found(result: &Value) -> Vec<(String, String, u64, String)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"].as_str().unwrap().starts_with("psp-"))
        .map(|f| {
            let shown = ["setting", "capability", "host_path", "sysctl"]
                .iter()
                .find_map(|k| f[*k].as_str())
                .unwrap_or("-");
            (
                f["rule"].as_str().unwrap().to_string(),
                f["severity"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                shown.to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn row(rule: &str, severity: &str, line: u64, shown: &str) -> (String, String, u64, String) {
    (rule.into(), severity.into(), line, shown.into())
}

/// A policy that sets every checked setting safely, with `extra` spliced into its spec
/// (indented two spaces). The spec starts on line 5.
fn psp(extra: &str) -> String {
    format!(
        "apiVersion: policy/v1beta1\nkind: PodSecurityPolicy\nmetadata:\n  name: p\nspec:\n{extra}  runAsUser:\n    rule: MustRunAsNonRoot\n"
    )
}

const SAFE: &str = "  privileged: false\n  allowPrivilegeEscalation: false\n  requiredDropCapabilities: [ALL]\n  hostNetwork: false\n  hostPID: false\n  hostIPC: false\n  volumes: [configMap, secret, emptyDir]\n";

fn scan(contents: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "psp.yaml", contents);
    let (code, result) = json(dir.path(), &["psp.yaml"]);
    (code, result)
}

#[test]
fn a_hardened_policy_is_clean_and_checked() {
    let (code, result) = scan(&psp(SAFE));
    assert_eq!(code, 0, "{result}");
    assert!(found(&result).is_empty());
    assert!(result["unchecked"].as_array().unwrap().is_empty());
}

#[test]
fn the_privileged_policy_reports_each_setting_on_its_line() {
    // The KICS privileged-policy shape: everything allowed.
    let text = "apiVersion: policy/v1beta1\nkind: PodSecurityPolicy\nmetadata:\n  name: privileged\nspec:\n  privileged: true\n  allowPrivilegeEscalation: true\n  allowedCapabilities:\n  - '*'\n  volumes:\n  - '*'\n  hostNetwork: true\n  hostPorts:\n  - min: 0\n    max: 65535\n  hostIPC: true\n  hostPID: true\n  runAsUser:\n    rule: 'RunAsAny'\n";
    let (_, result) = scan(text);
    assert_eq!(
        found(&result),
        [
            row("psp-capabilities", "high", 9, "*"),
            row("psp-host-namespaces", "high", 12, "hostNetwork"),
            row("psp-host-namespaces", "high", 16, "hostIPC"),
            row("psp-host-namespaces", "high", 17, "hostPID"),
            row("psp-host-path", "high", 5, "allowedHostPaths"),
            row("psp-net-raw", "medium", 5, "requiredDropCapabilities"),
            row(
                "psp-privilege-escalation",
                "high",
                7,
                "allowPrivilegeEscalation"
            ),
            row("psp-privileged", "high", 6, "privileged"),
            row("psp-root", "medium", 18, "runAsUser"),
        ]
    );
}

#[test]
fn yaml_booleans_are_read_as_kubernetes_reads_them() {
    for word in ["true", "True", "TRUE", "yes", "on", "Y"] {
        let (_, result) = scan(&psp(&format!(
            "  privileged: {word}\n  allowPrivilegeEscalation: false\n  requiredDropCapabilities: [ALL]\n"
        )));
        assert_eq!(
            found(&result),
            [row("psp-privileged", "high", 6, "privileged")],
            "{word}"
        );
    }
    for word in ["false", "False", "no", "off", "N", "~", "null"] {
        let (_, result) = scan(&psp(&format!("{SAFE}  privileged: {word}\n").replacen(
            "  privileged: false\n",
            "",
            1,
        )));
        assert!(found(&result).is_empty(), "{word}: {result}");
    }
}

#[test]
fn missing_escalation_setting_defaults_to_allowed() {
    let safe = SAFE.replace("  allowPrivilegeEscalation: false\n", "");
    let (_, result) = scan(&psp(&safe));
    assert_eq!(
        found(&result),
        [row(
            "psp-privilege-escalation",
            "high",
            5,
            "allowPrivilegeEscalation"
        )]
    );
    // The second KICS document: a later policy in the same file reports at its own spec line.
    let two = format!("{}---\n{}", psp(SAFE), psp(&safe));
    let (_, result) = scan(&two);
    assert_eq!(
        found(&result),
        [row(
            "psp-privilege-escalation",
            "high",
            20,
            "allowPrivilegeEscalation"
        )]
    );
}

#[test]
fn capabilities_outside_the_baseline_are_reported_once_per_list() {
    let cases = [
        ("[SYS_ADMIN]", Some("SYS_ADMIN")),
        ("[cap_sys_admin]", Some("cap_sys_admin")),
        ("[CAP_NET_ADMIN, CHOWN]", Some("CAP_NET_ADMIN")),
        ("[CHOWN, NET_RAW]", Some("NET_RAW")),
        ("[all]", Some("all")),
        ("['*']", Some("*")),
        ("[CHOWN, NET_BIND_SERVICE, cap_setuid]", None),
        ("[]", None),
        ("null", None),
    ];
    for (list, want) in cases {
        for key in ["allowedCapabilities", "defaultAddCapabilities"] {
            let (_, result) = scan(&psp(&format!("{SAFE}  {key}: {list}\n")));
            let want: Vec<_> = want
                .iter()
                .map(|c| row("psp-capabilities", "high", 13, c))
                .collect();
            assert_eq!(found(&result), want, "{key}: {list}");
        }
    }
}

#[test]
fn net_raw_must_be_dropped_by_all_or_name() {
    let base = SAFE.replace("  requiredDropCapabilities: [ALL]\n", "");
    for (list, reported) in [
        ("[ALL]", false),
        ("[all]", false),
        ("[NET_RAW]", false),
        ("[CAP_NET_RAW, KILL]", false),
        ("[net_raw]", false),
        ("[KILL]", true),
        ("[SYS_TIME, SYS_ADMIN, KILL]", true),
        ("[]", true),
    ] {
        let (_, result) = scan(&psp(&format!("{base}  requiredDropCapabilities: {list}\n")));
        let want: Vec<_> = reported
            .then(|| row("psp-net-raw", "medium", 12, "requiredDropCapabilities"))
            .into_iter()
            .collect();
        assert_eq!(found(&result), want, "{list}");
    }
    let (_, result) = scan(&psp(&base));
    assert_eq!(
        found(&result),
        [row("psp-net-raw", "medium", 5, "requiredDropCapabilities")]
    );
}

#[test]
fn host_paths_must_be_read_only() {
    let block = |entry: &str| format!("{SAFE}  allowedHostPaths:\n{entry}");
    let (_, result) = scan(&psp(&block("  - pathPrefix: /dev\n")));
    assert_eq!(found(&result), [row("psp-host-path", "high", 14, "/dev")]);
    let (_, result) = scan(&psp(&block("  - pathPrefix: /dev\n    readOnly: false\n")));
    assert_eq!(found(&result), [row("psp-host-path", "high", 15, "/dev")]);
    let (_, result) = scan(&psp(&block("  - readOnly: no\n    pathPrefix: /var/log\n")));
    assert_eq!(
        found(&result),
        [row("psp-host-path", "high", 14, "/var/log")]
    );
    for ok in [
        "  - pathPrefix: /dev\n    readOnly: true\n",
        "  - {pathPrefix: /var/log, readOnly: yes}\n",
        "  []\n",
    ] {
        let (_, result) = scan(&psp(&block(ok).replace(":\n  []", ": []")));
        assert!(found(&result).is_empty(), "{ok}: {result}");
    }
}

#[test]
fn unrestricted_host_paths_need_hostpath_volumes_allowed() {
    let base = SAFE.replace("  volumes: [configMap, secret, emptyDir]\n", "");
    for (volumes, reported) in [
        ("['*']", true),
        ("[configMap, hostPath]", true),
        ("[configMap, secret]", false),
        ("[]", false),
    ] {
        let (_, result) = scan(&psp(&format!("{base}  volumes: {volumes}\n")));
        let want: Vec<_> = reported
            .then(|| row("psp-host-path", "high", 5, "allowedHostPaths"))
            .into_iter()
            .collect();
        assert_eq!(found(&result), want, "{volumes}");
    }
    // No volumes field allows no volumes, so the KICS "missing allowedHostPaths" case is clean.
    let (_, result) = scan(&psp(&base));
    assert!(found(&result).is_empty(), "{result}");
}

#[test]
fn template_values_are_unchecked_not_clean() {
    for extra in [
        "  hostNetwork: \"{{ .Values.hostNetwork }}\"\n",
        "  allowedCapabilities: \"{{ .Values.caps }}\"\n",
        "  allowedHostPaths: \"{{ .Values.paths }}\"\n",
        "  allowedHostPaths:\n  - pathPrefix: /dev\n    readOnly: \"{{ .Values.ro }}\"\n",
    ] {
        let text = psp(&format!("{SAFE}{extra}").replacen("  hostNetwork: false\n", "", 1));
        let (code, result) = scan(&text);
        assert_eq!(code, 2, "{extra}: {result}");
        assert!(found(&result).is_empty(), "{extra}: {result}");
        assert_eq!(result["unchecked"].as_array().unwrap().len(), 1, "{extra}");
    }
    let (code, result) = scan(
        "apiVersion: policy/v1beta1\nkind: PodSecurityPolicy\nmetadata:\n  name: p\nspec: \"{{ .Values.spec }}\"\n",
    );
    assert_eq!(code, 2, "{result}");
    assert!(found(&result).is_empty());
}

#[test]
fn policies_inside_a_list_and_older_api_groups_are_checked() {
    let item = "- apiVersion: extensions/v1beta1\n  kind: PodSecurityPolicy\n  metadata:\n    name: old\n  spec:\n    privileged: true\n    allowPrivilegeEscalation: false\n    requiredDropCapabilities: [ALL]\n";
    let (_, result) = scan(&format!("apiVersion: v1\nkind: List\nitems:\n{item}"));
    assert_eq!(
        found(&result),
        [row("psp-privileged", "high", 9, "privileged")]
    );
}

/// The policy's `runAsUser` block replaced by `ids` (spec lines from 13 on).
fn with_ids(ids: &str) -> String {
    format!("apiVersion: policy/v1beta1\nkind: PodSecurityPolicy\nmetadata:\n  name: p\nspec:\n{SAFE}{ids}")
}

#[test]
fn root_user_and_group_ids_are_reported_at_their_strategy() {
    let cases = [
        ("  runAsUser:\n    rule: RunAsAny\n", Some(("medium", "runAsUser"))),
        ("  runAsUser:\n    rule: MustRunAs\n    ranges:\n    - {min: 0, max: 65535}\n", Some(("medium", "runAsUser"))),
        ("  runAsUser:\n    rule: MustRunAs\n    ranges:\n    - min: 1000\n      max: 2000\n    - min: 0\n      max: 10\n", Some(("medium", "runAsUser"))),
        ("  supplementalGroups:\n    rule: RunAsAny\n", Some(("low", "supplementalGroups"))),
        ("  fsGroup:\n    rule: 'MustRunAs'\n    ranges:\n      - min: 0\n        max: 65535\n", Some(("low", "fsGroup"))),
        ("  fsGroup:\n    rule: MayRunAs\n    ranges:\n    - {min: \"0\", max: 9}\n", Some(("low", "fsGroup"))),
        ("  runAsUser:\n    rule: MustRunAsNonRoot\n", None),
        ("  runAsUser:\n    rule: MustRunAs\n    ranges:\n    - {min: 1, max: 65535}\n", None),
        ("  fsGroup:\n    rule: MustRunAs\n    ranges:\n    - {min: 1000, max: 1000}\n", None),
    ];
    for (ids, want) in cases {
        let (_, result) = scan(&with_ids(ids));
        let want: Vec<_> = want
            .iter()
            .map(|&(severity, key)| row("psp-root", severity, 13, key))
            .collect();
        assert_eq!(found(&result), want, "{ids}");
        assert!(result["unchecked"].as_array().unwrap().is_empty(), "{ids}");
    }
    for ids in [
        "  runAsUser:\n    rule: \"{{ .Values.rule }}\"\n",
        "  runAsUser:\n    rule: MustRunAs\n",
        "  runAsUser:\n    ranges: [{min: 1, max: 2}]\n",
        "  fsGroup:\n    rule: MustRunAs\n    ranges:\n    - {min: \"{{ .Values.min }}\", max: 9}\n",
    ] {
        let (code, result) = scan(&with_ids(ids));
        assert_eq!(code, 2, "{ids}: {result}");
        assert!(found(&result).is_empty(), "{ids}");
    }
}

#[test]
fn unsafe_sysctls_are_reported_once_at_the_key() {
    for (list, want) in [
        ("[kernel.msg*]", Some("kernel.msg*")),
        ("['*']", Some("*")),
        (
            "[net.ipv4.tcp_syncookies, net.core.somaxconn]",
            Some("net.core.somaxconn"),
        ),
        ("[net.ipv4.tcp_syncookies, kernel.shm_rmid_forced]", None),
        ("[net/ipv4/tcp_syncookies]", None),
        (
            "[net/ipv4/tcp_syncookies, net/core/somaxconn]",
            Some("net/core/somaxconn"),
        ),
        ("[]", None),
        ("null", None),
    ] {
        let (_, result) = scan(&psp(&format!("{SAFE}  allowedUnsafeSysctls: {list}\n")));
        let want: Vec<_> = want
            .iter()
            .map(|s| row("psp-unsafe-sysctls", "high", 13, s))
            .collect();
        assert_eq!(found(&result), want, "{list}");
    }
    let (code, result) = scan(&psp(&format!(
        "{SAFE}  allowedUnsafeSysctls: \"{{{{ .Values.s }}}}\"\n"
    )));
    assert_eq!(code, 2, "{result}");
}

#[test]
fn review_cases_null_escalation_empty_host_paths_and_templates_in_lists() {
    // A null allowPrivilegeEscalation takes the default, true.
    for null in ["null", "~", ""] {
        let safe = SAFE.replace(
            "  allowPrivilegeEscalation: false\n",
            &format!("  allowPrivilegeEscalation: {null}\n"),
        );
        let (_, result) = scan(&psp(&safe));
        assert_eq!(
            found(&result),
            [row(
                "psp-privilege-escalation",
                "high",
                5,
                "allowPrivilegeEscalation"
            )],
            "{null:?}"
        );
    }
    // An empty allowedHostPaths allows every host path, when hostPath volumes are allowed.
    let base = SAFE.replace("  volumes: [configMap, secret, emptyDir]\n", "");
    for paths in ["[]", "null", "~"] {
        let (_, result) = scan(&psp(&format!(
            "{base}  volumes: [hostPath]\n  allowedHostPaths: {paths}\n"
        )));
        assert_eq!(
            found(&result),
            [row("psp-host-path", "high", 5, "allowedHostPaths")],
            "{paths}"
        );
        let (_, result) = scan(&psp(&format!(
            "{base}  volumes: [secret]\n  allowedHostPaths: {paths}\n"
        )));
        assert!(found(&result).is_empty(), "{paths}: {result}");
    }
    // A template entry in any list leaves that setting unchecked, never clean.
    for (old, new) in [
        ("  volumes: [configMap, secret, emptyDir]\n", "  volumes: [configMap, \"{{ .Values.volumeType }}\"]\n"),
        ("  volumes: [configMap, secret, emptyDir]\n", "  volumes: [\"${VOLUME}\"]\n"),
        ("  requiredDropCapabilities: [ALL]\n", "  requiredDropCapabilities: [\"{{ .Values.drop }}\"]\n"),
        ("  requiredDropCapabilities: [ALL]\n", "  requiredDropCapabilities: [ALL]\n  allowedCapabilities: [CHOWN, \"{{ .Values.cap }}\"]\n"),
        ("  requiredDropCapabilities: [ALL]\n", "  requiredDropCapabilities: [ALL]\n  allowedUnsafeSysctls: [\"{{ .Values.sysctl }}\"]\n"),
    ] {
        let safe = SAFE.replace(old, new);
        assert_ne!(safe, SAFE);
        let (code, result) = scan(&psp(&safe));
        assert_eq!(code, 2, "{new}: {result}");
        assert!(found(&result).is_empty(), "{new}: {result}");
        assert_eq!(result["unchecked"].as_array().unwrap().len(), 1, "{new}");
    }
}

#[test]
fn a_namespace_on_the_cluster_scoped_policy_is_not_reported() {
    // PodSecurityPolicy is cluster-scoped: Kubernetes ignores metadata.namespace on it, so
    // `namespace: default` gets no default-namespace finding.
    let text = psp(SAFE).replace("  name: p\n", "  name: p\n  namespace: default\n");
    let (code, result) = scan(&text);
    assert_eq!(code, 0, "{result}");
    assert!(
        result["findings"].as_array().unwrap().is_empty(),
        "{result}"
    );
}

#[test]
fn a_policy_can_allow_unmasked_proc_even_without_a_pod() {
    for (value, line) in [
        ("[Unmasked]", 6),
        ("[Default, Unmasked, Unmasked]", 6),
        ("\n    - Default\n    - Unmasked", 8),
        ("\n    - 'Unmasked'\n    - Default", 7),
        ("\n    - Unmasked\n    - Unmasked", 7),
    ] {
        let (code, result) = scan(&psp(&format!("  allowedProcMountTypes: {value}\n{SAFE}")));
        assert_eq!(code, 3, "{result}");
        assert_eq!(
            found(&result),
            [row("psp-proc-mount", "high", line, "allowedProcMountTypes")]
        );
        assert_eq!(result["unchecked"].as_array().unwrap().len(), 0);
        assert!(result["findings"][0]["message"]
            .as_str()
            .unwrap()
            .contains("/proc"));
    }
}

#[test]
fn default_or_empty_proc_mount_allowlists_keep_the_mask() {
    for value in ["null", "~", "[]", "[Default]", "['Default', Default]"] {
        let (code, result) = scan(&psp(&format!("  allowedProcMountTypes: {value}\n{SAFE}")));
        assert_eq!(code, 0, "{result}");
        assert!(found(&result).is_empty());
        assert!(result["unchecked"].as_array().unwrap().is_empty());
    }
    for api in ["custom.example/v1", "policy/v1", "extensions/v1"] {
        let custom = psp(&format!("  allowedProcMountTypes: [Unmasked]\n{SAFE}"))
            .replace("policy/v1beta1", api);
        let (_, result) = scan(&custom);
        assert!(found(&result).is_empty(), "{api}: {result}");
    }
}

#[test]
fn unknown_proc_mount_types_invalidate_the_whole_list() {
    for value in [
        "Unmasked",
        "{}",
        "[unmasked]",
        "['*']",
        "[null]",
        "[{}]",
        "[[Unmasked]]",
        "['{{ mode }}']",
        "['${MODE}']",
        "[Unmasked, unknown]",
        "[0, Unmasked]",
        "[' Unmasked']",
        "['Unmasked ']",
        "['$(MODE)']",
    ] {
        let (code, result) = scan(&psp(&format!("  allowedProcMountTypes: {value}\n{SAFE}")));
        assert_eq!(code, 2, "{value}: {result}");
        assert!(found(&result).is_empty());
        assert_eq!(result["unchecked"].as_array().unwrap().len(), 1);
        assert_eq!(result["unchecked"][0]["line"], 6);
    }
}

#[test]
fn older_policies_check_proc_mounts_at_the_setting() {
    let manifest = psp(&format!("{SAFE}  allowedProcMountTypes: [Unmasked]\n"))
        .replace("policy/v1beta1", "extensions/v1beta1");
    let (code, result) = scan(&manifest);
    assert_eq!(code, 3, "{result}");
    assert_eq!(
        found(&result),
        [row("psp-proc-mount", "high", 13, "allowedProcMountTypes")]
    );
    let (code, result) = scan(&manifest.replace("Unmasked", "'${MODE}'"));
    assert_eq!(code, 2, "{result}");
    assert!(found(&result).is_empty());
    assert_eq!(result["unchecked"][0]["line"], 13);
}
