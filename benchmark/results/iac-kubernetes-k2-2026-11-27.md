# Kubernetes RBAC, Service and network policy checks benchmark, 2026-11-27

This benchmark compares Vorda with Trivy 0.76.2 and Checkov 3.4.11 on Kubernetes manifests after adding 14 new risk families for RBAC, bindings, Services, network policies, pod security, Ingress snippets, and explicit default namespaces. It extends the earlier K1 run in [iac-kubernetes-2026-11-27.md](iac-kubernetes-2026-11-27.md) from 63 to 123 labelled case files (23 groups, 30 families, 1,350 labels) and re-runs the 307 unlabelled real manifests from 15 pinned repositories offline under `unshare -rn` on a Linux workstation on 2026-11-27. Dockerfile tables in the same run are unchanged (31 of 31 must-report).

## Summary

- Across all labelled Kubernetes families, Vorda hit 71 of 71 must-report labels, 246 of 326 debatable labels, and 239 of 239 hygiene labels, with 1 false alarm and 0 unlabelled findings.
- Trivy 0.76.2 (embedded checks, `--skip-check-update`) hit 47 (`trivy-config`) or 49 (`trivy-fs`) of 71 must-report labels with 64 or 65 false alarms. Checkov 3.4.11 hit 34 of 71 must-report labels with 71 false alarms.
- Vorda reported all 5 of 5 must-report `network-policy-missing` cases (workloads not selected in a namespace that has policies). Neither Trivy nor Checkov found any of them.
- Vorda printed planted credential values 0 times, compared with 88 times for Trivy and 68 times for Checkov.
- On the 307 unlabelled real manifests, Vorda ran with 0 errors, 11 skipped files (10 Helm chart templates and 1 invalid YAML with `{{ }}`), and 0 unchecked values. Every real file that Trivy or Checkov flagged and Vorda did not now holds only checks Vorda leaves out on purpose.

## Labelled cases (K2 families and all-family totals)

### rbac-wildcard (object; 4 to report, 22 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 4 | 0 | 0 | 0 |
| trivy-config | 3 | 1 | 0 | 0 |
| trivy-fs | 3 | 1 | 0 | 0 |
| checkov | 3 | 1 | 1 | 0 |

### rbac-secrets-read (object; 8 to report, 18 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 5 | 3 | 0 | 0 |
| trivy-config | 5 | 3 | 1 | 0 |
| trivy-fs | 5 | 3 | 1 | 0 |
| checkov | 0 | 8 | 0 | 0 |

### rbac-escalation (object; 6 to report, 20 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 5 | 1 | 0 | 0 |
| trivy-config | 1 | 5 | 0 | 0 |
| trivy-fs | 1 | 5 | 0 | 0 |
| checkov | 4 | 2 | 0 | 0 |

### rbac-pod-exec (object; 6 to report, 20 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 4 | 2 | 0 | 0 |
| trivy-config | 4 | 2 | 0 | 0 |
| trivy-fs | 4 | 2 | 0 | 0 |
| checkov | 0 | 6 | 0 | 0 |

### rbac-workload-create (object; 4 to report, 22 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 3 | 1 | 0 | 0 |
| trivy-config | 3 | 1 | 0 | 0 |
| trivy-fs | 3 | 1 | 0 | 0 |
| checkov | 0 | 4 | 0 | 0 |

### privileged-binding (object; 5 to report, 7 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 5 | 0 | 0 | 0 |
| trivy-config | 1 | 4 | 2 | 0 |
| trivy-fs | 1 | 4 | 2 | 0 |
| checkov | 0 | 5 | 0 | 0 |

### service-external-ip (object; 2 to report, 14 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 2 | 0 | 0 | 0 |
| trivy-config | 2 | 0 | 1 | 0 |
| trivy-fs | 2 | 0 | 1 | 0 |
| checkov | 0 | 2 | 0 | 0 |

### service-node-port (object; 2 to report, 14 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 2 | 0 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 0 | 2 | 0 | 0 |

### default-namespace (object; 7 to report, 132 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 7 | 0 | 0 | 0 |
| trivy-config | 2 | 5 | 52 | 0 |
| trivy-fs | 2 | 5 | 52 | 0 |
| checkov | 7 | 0 | 63 | 0 |

### network-policy-missing (object; 78 to report, 5 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 5 | 73 | 0 | 0 |
| trivy-config | 0 | 78 | 0 | 0 |
| trivy-fs | 0 | 78 | 0 | 0 |
| checkov | 0 | 78 | 0 | 0 |

### unsafe-sysctl (object; 2 to report, 6 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 2 | 0 | 0 | 0 |
| trivy-config | 2 | 0 | 0 | 0 |
| trivy-fs | 2 | 0 | 0 | 0 |
| checkov | 0 | 2 | 0 | 0 |

### proc-mount (object; 2 to report, 6 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 2 | 0 | 0 | 0 |
| trivy-config | 2 | 0 | 1 | 0 |
| trivy-fs | 2 | 0 | 1 | 0 |
| checkov | 0 | 2 | 0 | 0 |

### apparmor-unconfined (object; 3 to report, 5 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 3 | 0 | 0 | 0 |
| trivy-config | 1 | 2 | 0 | 0 |
| trivy-fs | 1 | 2 | 0 | 0 |
| checkov | 0 | 3 | 0 | 0 |

### ingress-snippet (object; 3 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 3 | 0 | 0 | 0 |
| trivy-config | 0 | 3 | 0 | 0 |
| trivy-fs | 0 | 3 | 0 | 0 |
| checkov | 3 | 0 | 0 | 0 |

### By strength tier (all scored families)

| Tool | must-report hits | debatable hits | hygiene hits | False alarms on labels | Unlabelled findings |
|---|---|---|---|---|---|
| vorda | 71 of 71 | 246 of 326 | 239 of 239 | 1 | 0 |
| trivy-config | 47 of 71 | 187 of 326 | 152 of 239 | 64 | 0 |
| trivy-fs | 49 of 71 | 188 of 326 | 152 of 239 | 65 | 0 |
| checkov | 34 of 71 | 238 of 326 | 237 of 239 | 71 | 0 |

### Rules with no taxonomy family (not scored)

- vorda: none
- trivy-config: KSV-0015 78, KSV-0016 78, KSV-0020 79, KSV-0021 95, KSV-0037 2, KSV-0117 3, KSV-0118 104, KSV-0125 87
- trivy-fs: KSV-0015 78, KSV-0016 78, KSV-0020 79, KSV-0021 95, KSV-0037 2, KSV-0117 3, KSV-0118 104, KSV-0125 87
- checkov: CKV_K8S_10 18, CKV_K8S_12 18, CKV_K8S_15 64, CKV_K8S_29 56, CKV_K8S_30 46, CKV_K8S_40 66, CKV_K8S_8 75, CKV_K8S_9 74

## Real manifests (unlabelled)

Files with any finding: vorda 92, trivy-config 99, trivy-fs 99, checkov 102

| Family | vorda | trivy-config | trivy-fs | checkov |
|---|---|---|---|---|
| (no family) | 0 | 826 | 826 | 655 |
| capabilities-not-dropped | 91 | 273 | 273 | 146 |
| dangerous-capabilities | 9 | 21 | 21 | 18 |
| default-namespace | 10 | 74 | 74 | 163 |
| host-namespaces | 9 | 9 | 9 | 9 |
| host-path-volume | 12 | 5 | 5 | 0 |
| host-port | 6 | 5 | 5 | 4 |
| image-not-pinned | 93 | 23 | 23 | 107 |
| network-policy-missing | 11 | 0 | 0 | 0 |
| no-resource-limits | 258 | 258 | 258 | 220 |
| privilege-escalation | 91 | 91 | 91 | 73 |
| privileged-binding | 3 | 3 | 3 | 0 |
| privileged-container | 9 | 9 | 9 | 9 |
| rbac-escalation | 17 | 13 | 13 | 19 |
| rbac-secrets-read | 39 | 41 | 41 | 11 |
| rbac-wildcard | 36 | 18 | 18 | 9 |
| rbac-workload-create | 8 | 13 | 13 | 0 |
| runs-as-root | 91 | 95 | 95 | 73 |
| seccomp | 109 | 218 | 218 | 92 |
| secret-in-manifest | 0 | 5 | 5 | 7 |
| service-account-token | 129 | 0 | 0 | 127 |
| service-node-port | 7 | 0 | 0 | 0 |
| writable-root-filesystem | 106 | 106 | 106 | 88 |

Places found by one tool and by neither other tool's rules of that family (a place is a file and
line for `line` families, a file for `stage` and `file` families):

- only vorda: image-not-pinned 1, network-policy-missing 7, service-account-token 1, service-node-port 7
- only trivy-fs: rbac-workload-create 2, secret-in-manifest 5
- only checkov: default-namespace 19, image-not-pinned 2, seccomp 1, secret-in-manifest 7

## What the misses and false alarms are

- Vorda had 1 false alarm: the same `DB_PASSWORD: changeme` case as in K1, kept intentionally.
- Vorda had 80 debatable misses. 73 are `network-policy-missing` labels on workloads whose namespace has no NetworkPolicy anywhere in the scan; Vorda leaves those out by design because policies may be managed outside the files, as the taxonomy notes. 6 are RBAC grants that come only through `*` resources (for example `resources: ["*"]` with `get`, which also covers secrets and `pods/exec`); Vorda reports such a rule once as `rbac-wildcard` and not again under each family. 1 is a secrets `get` limited by `resourceNames` to one named secret, which Vorda does not report.
- Trivy had 64 (`trivy-config`) or 65 (`trivy-fs`) false alarms. 52 are `default-namespace`, because `KSV-0110` treats a missing namespace as default. Others are `KSV-0111` flagging bindings to `admin` and `edit` (2), `KSV-0041` counting secrets `create` as reading (1), `KSV-0108` flagging any `externalName` Service (1), and `KSV-0027` flagging any `procMount` key even when set to `Default` (1).
- Trivy's escalation checks list `roles` and `rolebindings` but not `clusterroles`, and need a literal `*` `apiGroup` for group impersonation. Its binding checks for anonymous and masters groups only match `RoleBinding` because its helper spells the kind `ClusterRolebinding`. It has no network policy gap, NodePort, or ingress snippet rule, and checks AppArmor only through the old annotation.
- Checkov had 71 false alarms, 63 of them `default-namespace` because `CKV_K8S_21` fails every object with no namespace.
- Checkov's `CKV_K8S_49` reads only the first rule of a role and counts `*` in `apiGroups`. Its graph checks `CKV2_K8S_1` to 5 only fire for a binding to a `ServiceAccount` or `Node`, so most RBAC cases are missed. `CKV2_K8S_6` looks only at bare Pods for network policies. Its default set has no `sysctl`, `procMount`, AppArmor, external IP, or NodePort rules. It did find all 3 ingress snippets.

## Real manifests: hand-read disagreements

- Across the 307 real manifests from 15 pinned repositories, Vorda ran with 0 errors, 11 skipped files (10 Helm chart templates and 1 invalid YAML with `{{ }}`), and 0 unchecked values. 163 files hold a kind Vorda checks and count in `files_scanned`; the rest hold only other kinds (custom resource definitions, PodDisruptionBudgets, and so on) and are no longer counted.
- The K1 gap is closed. Every real file that Trivy or Checkov flagged and Vorda did not now holds only checks Vorda leaves out on purpose: `CKV_K8S_21` on objects with no namespace (19 places), `KSV-0056` networking-object writes, `KSV-0048` update or patch on workloads (2 places; Vorda reports create only), `KSV-0037` `kube-system` placement, `KSV-01010` ConfigMap keys such as `key` or `max-size` (known false alarms), and Checkov's `PodSecurityPolicy` checks (that API was removed in Kubernetes 1.25).
- The 2 real places that only Vorda found in K1 (`image-not-pinned` and `service-account-token` in `kubernetes/cluster/addons/metadata-agent/stackdriver/metadata-agent.yaml`) are explained. Checkov does not load that file because its `{{ metadata_agent_cpu_request }}` values parse as YAML mapping keys, which Checkov's loader rejects. Trivy has no service account token rule and flags only `:latest` images, and the image there has a version tag with no digest.
- Other real places found only by Vorda are `network-policy-missing` in 7 places (longhorn installs and two others with policies in the same namespace) and `service-node-port` in 7 places (neither Trivy nor Checkov has a NodePort rule).

## Rules judged and not taken

- Probes (`CKV_K8S_8/9`) and resource requests (`KSV-0015/0016`, `CKV_K8S_10/12`): reliability settings, not security checks.
- Default namespace when no namespace is set (`KSV-0110`, `CKV_K8S_21`): the namespace is chosen at apply time and is not in the file. That is where both tools' `default-namespace` false alarms come from.
- `kube-system` placement (`KSV-0037`), ConfigMap and pod-log permissions (`KSV-0042, 0049, 0055`), `aws-auth` ConfigMap edits (`KSV-0115`), networking-object writes (`KSV-0056`), and `services/status` writes (`CKV2_K8S_4`): low value or common in controllers, so left out.
- Tiller, dashboard, and `git-sync` checks (`CKV_K8S_33/34/44/45/159`, `KSV-0102`): obsolete or tool-specific.
- NetworkPolicy selector shape (`KSV-0038`): left out.
- `PodSecurityPolicy`: removed API (removed in Kubernetes 1.25).
- Control-plane flags (`KCV`, `CKV_K8S_68` onward): need a cluster, not files.

## Limits of this benchmark

- Only one independent labeller ran each pass (one in K1, and a second independent labeller in K2), with no second reviewer per label.
- The case writer is from the same team, although the writer never saw Vorda's code and the taxonomy was frozen before labelling.
- The 307 real manifests from 15 pinned repositories are unlabelled, so disagreements on real files rely on hand reads rather than ground-truth labels.
- Trivy 0.76.2 ran offline with its embedded checks (`--skip-check-update`) under `unshare -rn`, so checks fetched from the network were not tested.
- The `network-policy-missing` scope is a design choice: Vorda flags uncovered workloads only in namespaces that have a NetworkPolicy in the scan, leaving 73 debatable labels in namespaces with no policy unflagged.

## Re-run after the follow-up fixes (2026-11-27)

- Re-ran the benchmark offline with a release build of this code and the same pinned tools (Trivy 0.76.2 and Checkov 3.4.11). Every scored table is identical to the K2 run.
- Labelled Kubernetes set: 118 files counted, 0 errors, 1 skipped, and 665 findings, with the same finding fingerprints as before. Vorda still hits 71 of 71 must-report, 246 of 326 debatable, and 239 of 239 hygiene labels, with 1 false alarm.
- Real manifests (307 files, 15 pinned repositories): 163 files counted, 0 errors, 11 skipped, and 1,144 findings, with the same finding fingerprints.
- No labelled case or real manifest uses a `pods/*` grant, a `nodes/proxy` rule with only non-kubelet verbs, a non-string `externalIPs` entry, or mixes a missing namespace with `namespace: default` next to a NetworkPolicy. The follow-up fixes are covered by the integration tests rather than by changed benchmark numbers.
