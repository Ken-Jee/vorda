//! `vorda iac` on Kubernetes manifests: found by content, templates skipped with a reason, pod
//! and container settings read with their overrides, no secret value in any output, and hostile
//! YAML ending as a result inside a time limit.

mod secrets_support;
use secrets_support::{assert_no_leak, write, Rng};
use serde_json::Value;
use std::{path::Path, process::Command, time::Instant};

const DIGEST: &str = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn iac(cwd: &Path, args: &[&str]) -> (i32, String) {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(cwd)
        .arg("--state")
        .arg(state.path().join("never-created"))
        .arg("iac")
        .args(args)
        .output()
        .unwrap();
    assert!(!state.path().join("never-created").exists());
    let stdout = String::from_utf8(output.stdout).unwrap();
    // Notes on stderr are checked for leaks with the rest; JSON and SARIF are on stdout alone.
    let stderr = String::from_utf8(output.stderr).unwrap();
    (output.status.code().unwrap(), format!("{stdout}\0{stderr}"))
}

fn json(cwd: &Path, args: &[&str]) -> (i32, Value) {
    let mut args = args.to_vec();
    args.push("--json");
    let (code, out) = iac(cwd, &args);
    let stdout = out.split('\0').next().unwrap();
    (
        code,
        serde_json::from_str(stdout).unwrap_or_else(|e| panic!("{e}: {out}")),
    )
}

fn list(result: &Value, key: &str) -> Vec<String> {
    result[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect()
}

/// (rule, severity, container or "-") for every finding, sorted.
fn found(result: &Value) -> Vec<(String, String, String)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap().to_string(),
                f["severity"].as_str().unwrap().to_string(),
                f["container"].as_str().unwrap_or("-").to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn row(rule: &str, severity: &str, container: &str) -> (String, String, String) {
    (rule.into(), severity.into(), container.into())
}

/// Every container setting the rules want, so a test adds back only what it checks.
fn hardened(name: &str) -> String {
    format!(
        "    - name: {name}\n      image: app:1{DIGEST}\n      resources:\n        limits: {{cpu: 100m, memory: 64Mi}}\n      securityContext:\n        allowPrivilegeEscalation: false\n        readOnlyRootFilesystem: true\n        capabilities: {{drop: [ALL]}}\n"
    )
}

const POD: &str = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  automountServiceAccountToken: false\n  securityContext:\n    runAsNonRoot: true\n    seccompProfile: {type: RuntimeDefault}\n  containers:\n";

#[test]
fn explicit_low_uid_and_writable_system_mounts_use_container_overrides() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let pod = POD.replace("  containers:", "    runAsUser: 9999\n  volumes:\n    - {name: data, emptyDir: {}}\n    - {name: config, configMap: {name: cfg}}\n  containers:");
    write(
        root,
        "pod.yaml",
        format!(
            r#"{pod}{}      volumeMounts:
        - {{name: data, mountPath: /usr/bin}}
        - {{name: data, mountPath: /etc, readOnly: true}}
        - {{name: data, mountPath: /etcdata}}
        - {{name: config, mountPath: /etc}}
{}        runAsUser: 10000
{}        runAsUser: 0
"#,
            hardened("inherit"),
            hardened("override"),
            hardened("root")
        ),
    );
    let (code, result) = json(root, &["pod.yaml"]);
    assert_eq!(code, 3);
    assert_eq!(
        found(&result),
        [
            row("low-container-uid", "low", "inherit"),
            row("root-container", "high", "root"),
            row("writable-system-mount", "medium", "inherit"),
        ]
    );
}

#[test]
fn statefulset_claim_mounts_override_same_name_template_volumes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let container = hardened("app");
    let container = container
        .lines()
        .map(|line| format!("    {line}\n"))
        .collect::<String>();
    write(
        root,
        "statefulset.yaml",
        format!(
            r#"apiVersion: apps/v1
kind: StatefulSet
metadata: {{name: app}}
spec:
  serviceName: app
  selector: {{matchLabels: {{app: app}}}}
  volumeClaimTemplates:
  - metadata: {{name: data}}
    spec: {{accessModes: [ReadWriteOnce], resources: {{requests: {{storage: 1Gi}}}}}}
  template:
    metadata: {{labels: {{app: app}}}}
    spec:
      automountServiceAccountToken: false
      securityContext: {{runAsNonRoot: true, seccompProfile: {{type: RuntimeDefault}}}}
      volumes:
      - {{name: data, configMap: {{name: cfg}}}}
      containers:
{container}          volumeMounts:
          - {{name: data, mountPath: /etc}}
          - {{name: data, mountPath: /usr/bin, readOnly: true}}
"#
        ),
    );
    let (code, result) = json(root, &["statefulset.yaml"]);
    assert_eq!(code, 3);
    assert_eq!(
        found(&result),
        [row("writable-system-mount", "medium", "app")]
    );
}

fn scan_kubelet(settings: &str) -> (i32, Value) {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        "kubelet.yaml",
        format!("apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nprotectKernelDefaults: true\n{settings}\n"),
    );
    json(temp.path(), &["kubelet.yaml"])
}

#[test]
fn client_ca_advice_is_about_the_file_even_when_webhook_authentication_is_enabled() {
    for (config, line) in [
        ("", 2),
        ("authentication: {}", 2),
        ("enableServer: true", 2),
        (
            "authentication: {webhook: {enabled: true}, anonymous: {enabled: false}}",
            2,
        ),
        ("authentication: {x509: {}}", 2),
        ("authentication:\n  x509:\n    clientCAFile: ''", 6),
    ] {
        let (code, result) = scan_kubelet(config);
        assert_eq!(code, 3, "{result}");
        assert_eq!(found(&result), [row("kubelet-client-ca", "low", "-")]);
        let finding = &result["findings"][0];
        assert_eq!(finding["line"], line);
        assert_eq!(finding["setting"], "authentication.x509.clientCAFile");
        assert!(finding["message"]
            .as_str()
            .unwrap()
            .contains("--client-ca-file"));
        assert_eq!(result["unchecked"].as_array().unwrap().len(), 0);
    }
}

#[test]
fn a_ca_bundle_needs_no_particular_suffix_and_a_disabled_server_needs_no_client_ca() {
    for config in [
        "enableServer: false",
        "enableServer: false\nauthentication: {x509: {clientCAFile: ''}}",
        "authentication: {x509: {clientCAFile: /etc/cluster-ca}}",
        "authentication: {x509: {clientCAFile: /var/lib/ca.txt}}",
        "enableServer: true\nauthentication: {x509: {clientCAFile: ./ca.crt}}",
        "tlsCertFile: &bundle /certs/ca.pem\nauthentication: {x509: {clientCAFile: *bundle}}",
    ] {
        let (code, result) = scan_kubelet(config);
        assert_eq!(code, 0, "{result}");
        assert!(found(&result).is_empty());
        assert_eq!(result["unchecked"].as_array().unwrap().len(), 0);
    }
}

#[test]
fn ambiguous_client_ca_settings_are_unchecked() {
    for config in [
        "enableServer: maybe",
        "enableServer: {}",
        "authentication: null",
        "authentication: ['x509']",
        "authentication: {x509: true}",
        "authentication: {x509: {clientCAFile: {}}}",
        "authentication: {x509: {clientCAFile: null}}",
        "authentication: {x509: {clientCAFile: ['bundle']}}",
        "authentication: {x509: {clientCAFile: '{{ ca }}'}}",
        "authentication: {x509: {clientCAFile: '${CA_FILE}'}}",
        "authentication: {x509: {clientCAFile: '$(CA_FILE)'}}",
        "authentication: {'{{ method }}': {clientCAFile: /etc/ca}}",
    ] {
        let (code, result) = scan_kubelet(config);
        assert_eq!(code, 2, "{config}: {result}");
        assert!(found(&result).is_empty());
        assert_eq!(result["unchecked"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn control_plane_checks_use_the_effective_literal_settings() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        "plane.yaml",
        format!(
            r#"{POD}{}      command: ["/usr/bin/kube-apiserver", "--audit-log-path=-"]
      args: ["--audit-log-path-extra=/tmp/ignored"]
{}      command: ["kube-apiserver", "--audit-policy-file", "/etc/audit-policy"]
      args: ["--audit-webhook-config-file=/etc/audit-webhook"]
{}      command: ["etcd", "--client-cert-auth=true"]
      args: ["--client-cert-auth=false", "--cert-file=a", "--peer-auto-tls=true", "--listen-client-urls=https://client:2379", "--listen-peer-urls=https://peer:2380"]
{}      command: ["etcd", "--config-file=/etc/etcd.yaml"]
{}      command: ["etcd"]
      envFrom: [{{configMapRef: {{name: etcd-env}}}}]
{}      command: ["/bin/sh", "-c", "echo etcd"]
---
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
protectKernelDefaults: false
authentication:
  anonymous:
    enabled: true
"#,
            hardened("api"),
            hardened("webhook"),
            hardened("etcd"),
            hardened("file"),
            hardened("env"),
            hardened("shell")
        ),
    );

    let (code, result) = json(root, &["plane.yaml"]);
    assert_eq!(code, 3);
    assert_eq!(
        found(&result),
        [
            row("apiserver-audit", "medium", "api"),
            row("etcd-client-tls", "medium", "etcd"),
            row("etcd-client-tls", "medium", "etcd"),
            row("etcd-peer-tls", "medium", "etcd"),
            row("kubelet-anonymous-auth", "medium", "-"),
            row("kubelet-client-ca", "low", "-"),
            row("kubelet-kernel-defaults", "low", "-"),
        ]
    );
    assert_eq!(result["unchecked"].as_array().unwrap().len(), 2);

    write(
        root,
        "external.yaml",
        format!(
            "{POD}{}      command: [etcd, --config-file=/etc/etcd.yaml]\n",
            hardened("external")
        ),
    );
    let (code, result) = json(root, &["external.yaml"]);
    assert_eq!(code, 2);
    assert!(found(&result).is_empty());
    assert_eq!(result["unchecked"][0]["container"], "external");
    let (code, text) = iac(root, &["external.yaml"]);
    assert_eq!(code, 2);
    assert!(text.starts_with("Scan incomplete (exit 2)"));
    assert!(text.contains("1 setting could not be checked"));

    write(
        root,
        "entrypoint.yaml",
        format!(
            "{POD}{}      args: [--peer-auto-tls=true]\n",
            hardened("entrypoint").replace("app:1", "registry.k8s.io/etcd:3.6.0")
        ),
    );
    for command in [
        "/bin/sh, -c, exec etcd",
        "/usr/bin/env, etcd",
        "/sbin/tini, --, etcd",
        "/usr/bin/dumb-init, --, etcd",
        "busybox, sh, -c, exec etcd",
    ] {
        write(
            root,
            "wrapped.yaml",
            format!(
                "{POD}{}      command: [{command}]\n",
                hardened("wrapped").replace("app:1", "registry.k8s.io/etcd:3.6.0")
            ),
        );
        let (code, result) = json(root, &["wrapped.yaml"]);
        assert_eq!(code, 2, "{command}: {result}");
        assert!(found(&result).is_empty());
        assert_eq!(list(&result, "unchecked"), ["wrapped.yaml"]);
    }
    write(
        root,
        "positionals.yaml",
        format!(
            "{POD}{}      command: [etcd, unexpected, --peer-auto-tls=true]\n",
            hardened("positionals")
        ),
    );
    let (code, result) = json(
        root,
        &["entrypoint.yaml", "positionals.yaml", "wrapped.yaml"],
    );
    assert_eq!(code, 2);
    assert!(found(&result).is_empty());
    assert_eq!(
        list(&result, "unchecked"),
        ["entrypoint.yaml", "positionals.yaml", "wrapped.yaml"]
    );
}

#[test]
fn etcd_backup_cronjob_is_checked_without_control_plane_flags() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        "backup.yaml",
        format!(
            r#"apiVersion: batch/v1
kind: CronJob
metadata:
  name: etcd-backup
spec:
  schedule: "0 0 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          automountServiceAccountToken: false
          securityContext:
            runAsNonRoot: true
            seccompProfile: {{type: RuntimeDefault}}
          containers:
          - name: backup
            image: registry.k8s.io/etcd{DIGEST}
            command: [etcdctl, snapshot, save, /backup/db]
            resources:
              limits: {{cpu: 100m, memory: 64Mi}}
            securityContext:
              allowPrivilegeEscalation: false
              readOnlyRootFilesystem: true
              capabilities: {{drop: [ALL]}}
"#
        ),
    );
    let (code, result) = json(root, &["backup.yaml"]);
    assert_eq!(code, 0, "{result}");
    assert_eq!(result["files_scanned"], 1);
    assert!(found(&result).is_empty());
    assert!(list(&result, "unchecked").is_empty());
}

#[test]
fn etcd_tls_checks_the_listener_schemes_as_well_as_certificate_settings() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let etcd = |name| {
        format!(
            "{}      command: [etcd, --cert-file=client.crt, --key-file=client.key, --client-cert-auth, --peer-cert-file=peer.crt, --peer-key-file=peer.key, --peer-client-cert-auth]\n",
            hardened(name)
        )
    };
    write(
        root,
        "etcd.yaml",
        format!(
            r#"{POD}{}      args: ["--listen-client-urls=https://one:2379,http://two:2379", "--listen-peer-urls=http://peer:2380"]
{}{}      args: ["--listen-client-urls=https://client:2379", "--listen-peer-urls=https://peer:2380", "--listen-client-http-urls=http://client:2381"]
{}      args: ["--listen-client-urls=https://client:2379", "--listen-peer-urls=https://peer:2380"]
"#,
            etcd("mixed"),
            etcd("defaults"),
            etcd("separate-http"),
            etcd("https").replace(
                "--peer-client-cert-auth",
                "--peer-trusted-ca-file=/etc/peer-ca"
            )
        ),
    );
    let (code, result) = json(root, &["etcd.yaml"]);
    assert_eq!(code, 3);
    assert_eq!(
        found(&result),
        [
            row("etcd-client-tls", "medium", "defaults"),
            row("etcd-client-tls", "medium", "mixed"),
            row("etcd-client-tls", "medium", "separate-http"),
            row("etcd-peer-tls", "medium", "defaults"),
            row("etcd-peer-tls", "medium", "mixed"),
        ]
    );
}

#[test]
fn manifests_are_found_by_content_and_templates_are_skipped_with_a_reason() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        "k8s/pod.yaml",
        format!("# leading comment\n---\n{POD}{}", hardened("app")),
    );
    write(root, "k8s/pod.json", format!("{{\"apiVersion\": \"v1\", \"kind\": \"Pod\", \"metadata\": {{\"name\": \"j\"}}, \"spec\": {{\"automountServiceAccountToken\": false, \"securityContext\": {{\"runAsNonRoot\": true, \"seccompProfile\": {{\"type\": \"RuntimeDefault\"}}}}, \"containers\": [{{\"name\": \"a\", \"image\": \"app:1{DIGEST}\", \"resources\": {{\"limits\": {{\"cpu\": 1, \"memory\": 1}}}}, \"securityContext\": {{\"allowPrivilegeEscalation\": false, \"readOnlyRootFilesystem\": true, \"capabilities\": {{\"drop\": [\"ALL\"]}}}}}}]}}}}"));
    write(
        root,
        "config.yaml",
        "server:\n  port: 8080\nkind: of-a-setting\n",
    );
    write(root, "package.json", "{\"name\": \"x\", \"kind\": 1}");
    write(root, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [k8s/pod.yaml]\n");
    write(
        root,
        "chart/Chart.yaml",
        "apiVersion: v2\nname: c\nversion: 1.0.0\n",
    );
    write(root, "chart/templates/pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  containers:\n  - name: a\n    image: x\n");
    write(
        root,
        "loose/tpl.yaml",
        "{{- if .Values.on }}\napiVersion: v1\nkind: Pod\n{{- end }}\n",
    );
    write(root, "broken.yaml", "apiVersion: v1\nkind: Pod\nspec: [\n");
    write(
        root,
        "vendor/pod.yaml",
        format!("{POD}  - name: a\n    image: x\n"),
    );
    let (code, result) = json(root, &[]);
    assert_eq!(result["files_scanned"], 2, "{result:#}");
    assert!(
        result["findings"].as_array().unwrap().is_empty(),
        "{result:#}"
    );
    assert_eq!(list(&result, "errors"), ["./broken.yaml"]);
    assert_eq!(code, 2, "an unreadable manifest is never clean");
    let skipped = list(&result, "skipped");
    for path in ["./chart/templates/pod.yaml", "./loose/tpl.yaml", "./vendor"] {
        assert!(skipped.contains(&path.to_string()), "{path}: {skipped:?}");
    }
    assert!(!skipped
        .iter()
        .any(|p| p.contains("config") || p.contains("kustomization")));

    // A named file that is no manifest is an error, a named Kustomize file is skipped.
    let (code, result) = json(root, &["config.yaml", "kustomization.yaml"]);
    assert_eq!(
        (code, list(&result, "errors")),
        (2, vec!["config.yaml".to_string()])
    );
    assert_eq!(list(&result, "skipped"), ["kustomization.yaml"]);
    let (code, _) = json(root, &["k8s/pod.yaml"]);
    assert_eq!(code, 0);
}

/// Settings that Kubernetes tools read differently from a plain reading of the file: a repeated
/// key (they keep the last value), YAML 1.1 `y`/`n` booleans and a linked manifest.
#[test]
fn repeated_keys_short_booleans_and_linked_manifests_are_never_clean() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let app = hardened("app");
    write(
        root,
        "repeated.yaml",
        format!("{POD}{app}        privileged: false\n        privileged: true\n"),
    );
    write(
        root,
        "aliased.yaml",
        format!("{POD}{app}        &k privileged: false\n        *k : true\n"),
    );
    let (code, result) = json(root, &["repeated.yaml", "aliased.yaml"]);
    assert_eq!(
        (code, list(&result, "errors")),
        (
            2,
            vec!["repeated.yaml".to_string(), "aliased.yaml".to_string()]
        )
    );

    let escalation = app.replace(
        "allowPrivilegeEscalation: false",
        "allowPrivilegeEscalation: n",
    );
    write(
        root,
        "short.yaml",
        format!("{POD}{escalation}        privileged: y\n"),
    );
    let (code, result) = json(root, &["short.yaml"]);
    assert_eq!(code, 3);
    assert_eq!(found(&result), [row("privileged", "high", "app")]);

    // Paths are resolved as the node does, a folder above a listed one is high, uids are read in
    // YAML 1.1 forms, and a workload after a non-object first document is still checked.
    let volumes = POD.replace(
        "  containers:\n",
        "  volumes:\n  - {name: a, hostPath: {path: /var/log/../../etc}}\n  - {name: b, hostPath: {path: //var}}\n  - {name: c, hostPath: {path: /var/log}}\n  containers:\n",
    );
    let root_uid = app.replace(
        "allowPrivilegeEscalation: false",
        "allowPrivilegeEscalation: false\n        runAsUser: 0x0",
    );
    write(
        root,
        "later.yaml",
        format!("just a note\n---\n{volumes}{root_uid}"),
    );
    let (code, result) = json(root, &["later.yaml"]);
    assert_eq!(code, 3);
    assert_eq!(
        found(&result),
        [
            row("host-path", "high", "-"),
            row("host-path", "high", "-"),
            row("host-path", "medium", "-"),
            row("root-container", "high", "app"),
        ]
    );
    write(
        root,
        "chart/Chart.yaml",
        "apiVersion: v2\nname: c\nversion: 1.0.0\n",
    );
    write(
        root,
        "chart/templates/sub/pod.yaml",
        format!("{POD}    - name: a\n      image: \"{{{{ .Values.image }}}}\"\n"),
    );
    let (_, result) = json(&root.join("chart"), &[]);
    assert_eq!(list(&result, "skipped"), ["./templates/sub/pod.yaml"]);

    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "priv.yaml", format!("{POD}{app}"));
        write(outside.path(), "settings.yaml", "port: 8080\n");
        let walk = root.join("walk");
        write(&walk, "real/pod.yaml", format!("{POD}{app}"));
        let link = |target: &Path, name: &str| {
            std::os::unix::fs::symlink(target, walk.join(name)).unwrap()
        };
        link(&walk.join("real/pod.yaml"), "inside.yaml");
        link(&outside.path().join("settings.yaml"), "settings.yaml");
        let (code, result) = json(&walk, &[]);
        assert_eq!((code, list(&result, "errors").len()), (0, 0), "{result:#}");
        assert!(list(&result, "skipped").contains(&"./inside.yaml".to_string()));
        link(&outside.path().join("priv.yaml"), "outside.yaml");
        let (code, result) = json(&walk, &[]);
        assert_eq!(
            (code, list(&result, "errors")),
            (2, vec!["./outside.yaml".to_string()])
        );
        // A link to a FIFO is never opened in a way that blocks the walk.
        let fifo = outside.path().join("pipe.yaml");
        assert!(Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        link(&fifo, "pipe.yaml");
        let started = Instant::now();
        let (code, result) = json(&walk, &[]);
        assert!(started.elapsed().as_secs() < 30);
        assert_eq!(code, 2);
        assert!(list(&result, "errors").contains(&"./pipe.yaml".to_string()));
    }
}

#[test]
fn pod_and_container_settings_follow_their_overrides() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    // The pod's runAsNonRoot and seccomp apply to `app`; `init` overrides both; `debug` is an
    // ephemeral container, which takes no resources.
    write(
        root,
        "deploy.yaml",
        format!(
            "apiVersion: v1\nkind: Service\nmetadata: {{name: s}}\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      hostPID: false\n      securityContext:\n        runAsNonRoot: true\n        seccompProfile: {{type: RuntimeDefault}}\n      volumes:\n      - name: d\n        hostPath: {{path: /var/run/docker.sock}}\n      - name: l\n        hostPath: {{path: /var/log/}}\n      containers:\n{app}      initContainers:\n      - name: init\n        image: busybox\n        securityContext:\n          privileged: true\n          runAsUser: 0\n          seccompProfile: {{type: Unconfined}}\n          capabilities:\n            add: [cap_sys_admin, NET_BIND_SERVICE, SYSLOG]\n            drop: [NET_RAW]\n      ephemeralContainers:\n      - name: debug\n        image: registry:5000/tools\n        ports: [{{containerPort: 80, hostPort: 0}}, {{containerPort: 81, hostPort: 8081}}]\n        securityContext: {{allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsUser: 1000, capabilities: {{drop: [all]}}}}\n",
            app = hardened("app").lines().map(|l| format!("  {l}\n")).collect::<String>(),
        ),
    );
    write(
        root,
        "cron.yaml",
        "apiVersion: v1\nkind: List\nitems:\n- apiVersion: batch/v1\n  kind: CronJob\n  metadata: {name: c}\n  spec:\n    jobTemplate:\n      spec:\n        template:\n          metadata:\n            annotations: {seccomp.security.alpha.kubernetes.io/pod: runtime/default}\n          spec:\n            automountServiceAccountToken: false\n            containers:\n            - {name: job, image: 'job:2', securityContext: {runAsNonRoot: false}}\n",
    );
    let (code, result) = json(root, &["deploy.yaml"]);
    assert_eq!(code, 3);
    assert_eq!(
        found(&result),
        [
            row("capabilities-not-dropped", "low", "init"),
            row("dangerous-capabilities", "high", "init"),
            row("dangerous-capabilities", "medium", "init"),
            row("host-namespaces", "high", "-"),
            row("host-path", "high", "-"),
            row("host-path", "medium", "-"),
            row("host-port", "low", "debug"),
            row("low-container-uid", "low", "debug"),
            row("privilege-escalation", "medium", "init"),
            row("privileged", "high", "init"),
            row("resource-limits", "low", "init"),
            row("resource-limits", "medium", "init"),
            row("root-container", "high", "init"),
            row("seccomp", "high", "init"),
            row("service-account-token", "low", "-"),
            row("unpinned-image", "medium", "debug"),
            row("unpinned-image", "medium", "init"),
            row("writable-root-fs", "low", "init"),
        ],
        "{result:#}"
    );
    let first = &result["findings"][0];
    assert_eq!(first["object"], "Deployment/web");
    assert_eq!(first["format"], "kubernetes");
    let (_, result) = json(root, &["cron.yaml"]);
    let job = |rule: &str| {
        row(
            rule,
            if rule == "root-container" {
                "medium"
            } else {
                "low"
            },
            "job",
        )
    };
    assert_eq!(
        found(&result),
        [
            job("capabilities-not-dropped"),
            row("privilege-escalation", "medium", "job"),
            row("resource-limits", "low", "job"),
            row("resource-limits", "medium", "job"),
            job("root-container"),
            row("unpinned-image", "low", "job"),
            job("writable-root-fs"),
        ],
        "{result:#}"
    );
    let (_, text) = iac(root, &["cron.yaml"]);
    assert!(
        text.contains("cron.yaml:16:") && text.contains(": root-container: "),
        "{text}"
    );
    assert!(text.contains("(CronJob/c, container job)"), "{text}");
}

#[test]
fn secret_values_never_reach_any_output_and_moving_lines_keeps_fingerprints() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let token = Rng(0x1AC0_0002).token("ghp_");
    let manifest = |pad: &str| {
        format!(
            "{pad}apiVersion: v1\nkind: ConfigMap\nmetadata: {{name: cfg}}\ndata:\n  API_KEY: hunter2key\n  settings.ini: |\n    [git]\n    token = {token}\n  DB_PASSWORD: ''\n---\n{POD}{}      env:\n      - {{name: GH, value: {token}}}\n      - {{name: DB_PASSWORD, value: hunter2pw}}\n      - name: DB_PASSWORD2\n        valueFrom: {{secretKeyRef: {{name: s, key: k}}}}\n",
            hardened("app")
        )
    };
    write(root, "m.yaml", manifest(""));
    let baseline = root.join("baseline.json");
    let (code, written) = iac(root, &["--write-baseline", baseline.to_str().unwrap()]);
    assert_eq!(code, 3, "{written}");
    let (_, text) = iac(root, &[]);
    let (_, sarif) = iac(root, &["--sarif"]);
    let (_, result) = json(root, &[]);
    for output in [
        &written,
        &text,
        &sarif,
        &result.to_string(),
        &std::fs::read_to_string(&baseline).unwrap(),
    ] {
        assert_no_leak(output.as_bytes(), std::slice::from_ref(&token));
        assert!(!output.contains("hunter2"), "{output}");
    }
    assert_eq!(
        found(&result),
        [
            row("hardcoded-secret", "high", "-"),
            row("hardcoded-secret", "high", "app"),
            row("hardcoded-secret", "medium", "-"),
            row("hardcoded-secret", "medium", "app"),
        ]
    );
    let prints = |result: &Value| -> Vec<String> {
        let mut all: Vec<String> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["fingerprint"].as_str().unwrap().to_string())
            .collect();
        all.sort();
        all
    };
    write(root, "m.yaml", manifest("# moved\n\n"));
    let (_, moved) = json(root, &[]);
    assert_eq!(prints(&result), prints(&moved));
    let (code, _) = iac(root, &["--baseline", baseline.to_str().unwrap()]);
    assert_eq!(code, 3, "entries with no reason still count");
}

#[test]
fn hostile_yaml_ends_as_a_result_inside_a_time_limit() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    // Each level repeats the one before nine times: a billion containers by alias.
    let mut bomb = String::from("apiVersion: v1\nkind: List\nl0: &a0 {name: c, image: x}\n");
    for i in 1..10 {
        let prev = format!("*a{}", i - 1);
        bomb.push_str(&format!("l{i}: &a{i} [{}]\n", vec![prev; 9].join(", ")));
    }
    bomb.push_str("items:\n- apiVersion: v1\n  kind: Pod\n  metadata: {name: p}\n  spec:\n    containers: *a9\n");
    write(root, "bomb.yaml", bomb);
    write(
        root,
        "deep.yaml",
        format!(
            "apiVersion: v1\nkind: Pod\nspec: {}{}\n",
            "[".repeat(100),
            "]".repeat(100)
        ),
    );
    let start = Instant::now();
    let (code, result) = json(root, &[]);
    assert!(start.elapsed().as_secs() < 30, "took {:?}", start.elapsed());
    assert_eq!(code, 2);
    assert!(
        result["findings"].as_array().unwrap().is_empty(),
        "partial results dropped"
    );
    assert_eq!(list(&result, "errors"), ["./bomb.yaml", "./deep.yaml"]);
}

#[test]
fn kubeadm_companions_suppress_client_ca_advice_in_either_document_order() {
    for (version, kind) in [
        ("v1beta1", "InitConfiguration"),
        ("v1beta2", "ClusterConfiguration"),
        ("v1beta4", "InitConfiguration"),
        ("v1beta4", "ClusterConfiguration"),
        ("v1beta4", "JoinConfiguration"),
    ] {
        let companion = format!("apiVersion: kubeadm.k8s.io/{version}\nkind: {kind}");
        for path in ["", "authentication: {x509: {clientCAFile: ''}}"] {
            let kubelet = format!("apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nprotectKernelDefaults: true\n{path}");
            for yaml in [
                format!("{companion}\n---\n{kubelet}\n"),
                format!("{kubelet}\n---\n{companion}\n"),
            ] {
                let temp = tempfile::tempdir().unwrap();
                write(temp.path(), "cluster.yaml", yaml);
                let (code, doc) = json(temp.path(), &["cluster.yaml"]);
                assert_eq!(code, 0, "{kind}: {doc}");
                assert_eq!(doc["files_scanned"], 1);
                assert!(found(&doc).is_empty());
                assert!(doc["unchecked"].as_array().unwrap().is_empty());
            }
        }
    }
    let (code, doc) = scan_kubelet("authentication: {x509: {clientCAFile: {}}}\n---\napiVersion: kubeadm.k8s.io/v1beta3\nkind: ClusterConfiguration");
    assert_eq!(code, 2, "{doc}");
    assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
}

#[test]
fn unrelated_documents_and_objects_do_not_suppress_client_ca_advice() {
    for (api, kind) in [
        ("example.io/v1", "InitConfiguration"),
        ("kubeadm.k8s.io/v1beta4", "Other"),
        ("kubelet.config.k8s.io/v1", "KubeletConfiguration"),
    ] {
        let (code, doc) = scan_kubelet(&format!("---\napiVersion: {api}\nkind: {kind}"));
        assert_eq!(code, 3, "{doc}");
        assert_eq!(found(&doc), [row("kubelet-client-ca", "low", "-")]);
    }
}

#[test]
fn unreadable_client_ca_fields_report_their_location_without_echoing_values() {
    for (config, line) in [
        ("enableServer: ${ENABLED}", 4),
        ("authentication:\n  x509:\n    clientCAFile: $CA_FILE", 6),
        ("authentication:\n  x509:\n    clientCaFile: /cert.pem", 6),
        (
            "authentication:\n  x509:\n    clientCAFile: ''\n    '${KEY}': DO_NOT_PRINT",
            7,
        ),
        (
            "authentication:\n  x509:\n    clientCAFile: [DO_NOT_PRINT]",
            6,
        ),
    ] {
        let (code, doc) = scan_kubelet(config);
        assert_eq!(code, 2, "{doc}");
        assert!(found(&doc).is_empty());
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
        assert_eq!(doc["unchecked"][0]["line"], line);
        assert!(!doc.to_string().contains("DO_NOT_PRINT"));
    }
}

#[test]
fn kubeadm_does_not_supply_a_client_ca_to_a_list_item() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        "cluster.yaml",
        "apiVersion: kubeadm.k8s.io/v1beta4
kind: InitConfiguration
---
apiVersion: v1
kind: List
items:
- apiVersion: kubelet.config.k8s.io/v1beta1
  kind: KubeletConfiguration
  protectKernelDefaults: true
",
    );
    let (code, doc) = json(temp.path(), &["cluster.yaml"]);
    assert_eq!(code, 3, "{doc}");
    assert_eq!(found(&doc), [row("kubelet-client-ca", "low", "-")]);
    assert_eq!(doc["findings"][0]["line"], 8);
}
