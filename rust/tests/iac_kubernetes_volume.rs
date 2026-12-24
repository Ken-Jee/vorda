//! A PersistentVolume declares a host path even when no pod or claim is in the scan.
use serde_json::{json, Value};
use std::process::Command;

fn scan(manifest: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("volume.yaml"), manifest).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir.path())
        .args(["--state", "state", "iac", "volume.yaml", "--json"])
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

const PV: &str =
    "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: disk, namespace: default}\n";

#[test]
fn declared_paths_use_the_host_path_severity_and_location() {
    for (dir, severity) in [
        ("/", "high"),
        ("/boot", "high"),
        ("/dev/tty1", "high"),
        ("//var//lib/./kubelet/", "high"),
        ("/var", "high"),
        ("/tmp/engine.sock", "high"),
        ("/boot-data", "medium"),
        ("/var/log", "medium"),
        ("/data/cache", "medium"),
    ] {
        let (code, doc) = scan(&format!(
            "{PV}spec:\n  hostPath:\n    path: '{dir}'\n    type: ''\n"
        ));
        assert_eq!(code, 3, "{doc}");
        let row = &doc["findings"][0];
        assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
        assert_eq!(row["rule"], "host-path");
        assert_eq!(row["object"], "PersistentVolume/disk");
        assert_eq!(row["host_path"], dir);
        assert_eq!(row["line"], 6);
        assert_eq!(row["severity"], severity);
        assert!(row["message"].as_str().unwrap().contains("pod that uses"));
        assert_eq!(doc["unchecked"], json!([]));
    }
}

#[test]
fn lists_skip_claims_other_apis_and_unrelated_volume_sources() {
    let mut items = Vec::new();
    for (api, kind, spec) in [
        (
            "v1",
            "PersistentVolume",
            json!({"nfs":{"path":"/","server":"storage"}}),
        ),
        ("v1", "PersistentVolume", json!({"local":{"path":"/boot"}})),
        (
            "v1",
            "PersistentVolumeClaim",
            json!({"hostPath":{"path":"/"}}),
        ),
        (
            "custom.example/v1",
            "PersistentVolume",
            json!({"hostPath":{"path":"/"}}),
        ),
        (
            "v1",
            "PersistentVolume",
            json!({"hostPath":{"path":"/srv/app"}}),
        ),
    ] {
        items.push(json!({"apiVersion":api,"kind":kind,"metadata":{"name":"disk"},"spec":spec}));
    }
    let (code, doc) = scan(&json!({"apiVersion":"v1","kind":"List","items":items}).to_string());
    assert_eq!(code, 3);
    assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
    assert_eq!(doc["findings"][0]["host_path"], "/srv/app");
    assert_eq!(doc["unchecked"], json!([]));
}

#[test]
fn unresolved_or_missing_paths_are_unchecked() {
    for spec in [
        "null",
        "{}",
        "'{{ spec }}'",
        "{{ toYaml .Values.spec | nindent 2 }}",
        "{{ toYaml .Values.spec }}",
        "{{ .Values.volume }}",
        "{{.Values.spec}}",
        "{{ .Values.storage.spec | toYaml }}",
        "{{ toYaml .Values.data | indent 4 }}",
        "{{ .Values.spec | default .Values.fallback }}",
        "{{ .Values.disk | toYaml | nindent 2 }}",
        "{{ toYaml .Values.persistence }} # rendered later",
        "{{ .Values.storage }}\n",
        "\n  {{ .Values.sourceType }}:\n    path: /etc",
        "\n  {{.Values.sourceType}}: {path: /}",
        "\n  '{{ .Values.sourceType }}': {path: /etc}",
        "\n  host{{ .Values.kind }}: {path: /srv}",
        "\n  capacity: {storage: 1Gi}\n  {{ .Values.source }}: {}",
        "\n  {{ .Values.backend }}: {}\n  accessModes: [ReadWriteOnce]",
        "{'{{ .Values.driver }}': {path: /}}",
        "{'{{ .Values.source | quote }}': {path: /etc}}",
        "{hostPath: {path: /}, '{{ .Values.extra }}': {}}",
        "{'disk-{{ .Values.kind }}': {}}",
        "\n  ${SOURCE}:\n    path: /etc",
        "\n  $(SOURCE): {path: /}",
        "\n  '${SOURCE}': {path: /etc}",
        "\n  host${TYPE}: {path: /srv}",
        "\n  capacity: {storage: 1Gi}\n  ${BACKEND}: {}",
        "\n  $(KIND): {}\n  accessModes: [ReadWriteOnce]",
        "{'${DRIVER}': {path: /}}",
        "{'$(DRIVER)': {path: /etc}}",
        "{hostPath: {path: /}, '${EXTRA}': {}}",
        "{'disk-$(TYPE)': {}}",
        "{[storage]: {path: /}}",
        "{null: {path: /}}",
        "{hostPath: null}",
        "{hostPath: []}",
        "{hostPath: {}}",
        "{hostPath: {path: null}}",
        "{hostPath: {path: []}}",
        "{hostPath: {path: ''}}",
        "{hostPath: {path: relative}}",
        "{hostPath: {path: '/data/{{ dir }}'}}",
        "{hostPath: {path: '/data/${path}'}}",
        "{hostPath: {path: '/$(NAME)'}}",
    ] {
        let (code, doc) = scan(&format!("{PV}spec: {spec}\n"));
        assert_eq!(code, 2, "{spec}: {doc}");
        assert_eq!(doc["status"], "unknown");
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
        assert_eq!(doc["findings"], json!([]));
        assert_eq!(doc["unchecked"][0]["object"], "PersistentVolume/disk");
    }
}

#[test]
fn unreadable_types_and_parent_steps_are_not_host_path_findings() {
    for host in [
        "{path: '/var/../etc'}",
        "{path: '/..'}",
        "{path: '/tmp/../'}",
        "{path: '/srv', type: unrecognized}",
        "{path: '/srv', type: directory}",
        "{path: '/srv', type: []}",
        "{path: '/srv', type: '{{ kind }}'}",
        "{path: '/srv', type: '${TYPE}'}",
        "{path: '/srv', type: {}}",
        "{path: '/srv', type: false}",
    ] {
        let (code, doc) = scan(&format!("{PV}spec:\n  hostPath: {host}\n"));
        assert_eq!(code, 2, "{host}: {doc}");
        assert_eq!(doc["findings"], json!([]));
        assert_eq!(doc["unchecked"][0]["object"], "PersistentVolume/disk");
    }
}

#[test]
fn supported_host_path_types_and_dotted_names_keep_the_finding() {
    for kind in [
        "null",
        "''",
        "DirectoryOrCreate",
        "Directory",
        "FileOrCreate",
        "File",
        "Socket",
        "CharDevice",
        "BlockDevice",
    ] {
        let (code, doc) = scan(&format!(
            "{PV}spec:\n  hostPath: {{path: '/srv/a..b', type: {kind}}}\n"
        ));
        assert_eq!(code, 3, "{kind}: {doc}");
        assert_eq!(doc["findings"][0]["rule"], "host-path");
        assert_eq!(doc["unchecked"], json!([]));
    }
}
