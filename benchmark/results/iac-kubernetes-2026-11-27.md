# Kubernetes manifest checks benchmark, 2026-11-27

This benchmark compares Vorda 0.2.1 (`vorda iac`), Trivy 0.76.2 (pinned by SHA-256 in `benchmark/tools.json`, run with embedded checks via `--skip-check-update`), and Checkov 3.4.11 (installed from `benchmark/iac/checkov-requirements.txt` with `pip --require-hashes`), run on 2026-11-27. Trivy ran twice, once as `trivy config` and once as `trivy fs --scanners misconfig,secret`, and Checkov ran `checkov -d DIR --skip-download` with all default frameworks active. No tool received a config file, ignore file, or token, and every run executed under `unshare -rn` with no network. The labelled corpus holds 63 case files in `benchmark/iac/cases/kubernetes/` across 16 groups (with true cases and look-alikes), written independently without seeing Vorda's code and stored as `.case` files so this repository does not scan them as live manifests; test credentials are generated at run time by `build.py`. `benchmark/iac/kubernetes/taxonomy.json` defines 16 neutral risk families (at `object` granularity, where a place is a file and object, and file granularity for discovery), frozen before labelling. `benchmark/iac/kubernetes/labels.json` holds 559 labels with strength tiers (`must-report`, `debatable`, `hygiene`), written by an independent labeller that saw only the case files and the taxonomy, never Vorda's code, rules, or output. `benchmark/iac/kubernetes/families.json` maps each tool's rule ids to taxonomy families; `score.py` scores the Dockerfile and Kubernetes sets separately, with findings in a scored family that match no label counted as false alarms. An unlabelled real set adds 307 `.yaml`, `.yml`, and `.json` files from 15 public repositories pinned by commit on 2026-11-27 in `benchmark/iac/kubernetes/repos.txt` (up to 25 evenly spaced files per repository; `open-telemetry/opentelemetry-demo` matched 0 files because its `kubernetes/` folder is gone at that commit and is left in and reported). To reproduce, set `BENCH_HOME` outside any git checkout, run `benchmark/setup-tools.sh` and `benchmark/iac/setup-checkov.sh`, set `VORDA_BIN`, optionally populate a folder with `benchmark/iac/fetch-real.py --kubernetes benchmark/iac/kubernetes/repos.txt DIR` and set `KUBE_REAL_DIR`, and run `benchmark/iac/run.sh`. This report records counts only and contains no secret values.

## Summary

- On the 63 labelled Kubernetes case files (559 labels), Vorda hit 34 of 34 `must-report`, 200 of 200 `debatable`, and 167 of 167 `hygiene` labels, with 1 false alarm and 0 unlabelled findings. Vorda's one false alarm is intentional: it flags `DB_PASSWORD: changeme` in `secrets/placeholder-values.yaml`, which the labeller treated as a placeholder.
- `trivy config` hit 29 of 34 `must-report`, 143 of 200 `debatable`, and 111 of 167 `hygiene` labels with 7 false alarms; `trivy fs --scanners misconfig,secret` hit 31 of 34 `must-report`, 144 of 200 `debatable`, and 111 of 167 `hygiene` labels with 8 false alarms. Most of Trivy's misses come from having no service-account-token rule (53 misses) and checking only `latest` image tags rather than digests (51 misses).
- Checkov hit 26 of 34 `must-report`, 198 of 200 `debatable`, and 165 of 167 `hygiene` labels with 7 false alarms. It checks image digests (54 of 54) and service account tokens (53 of 53), but misses 4 of 5 `host-path-volume` cases and several container edge cases.
- On the 307 real manifests from 15 pinned repositories, Vorda ran with 0 errors, skipped 11 Helm chart templates with a reason, and had 0 unchecked values. Hand reads of disagreements showed that files flagged only by Trivy or Checkov hold non-workload or unmapped checks, and their extra secret, image, and seccomp hits were false alarms, design differences, or Kustomize patches.
- Vorda printed planted credential values 0 times, while Trivy printed them 88 times and Checkov 71 times. The Dockerfile benchmark was re-run in the same run and is unchanged (31 of 31 `must-report`).

## Labelled cases

The tables below are printed by `score.py`.

### discovery (file; 3 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 3 | 0 | 0 | 0 |
| trivy-config | 3 | 0 | 0 | 0 |
| trivy-fs | 3 | 0 | 0 | 0 |
| checkov | 3 | 0 | 0 | 0 |

### privileged-container (object; 4 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 4 | 0 | 0 | 0 |
| trivy-config | 4 | 0 | 0 | 0 |
| trivy-fs | 4 | 0 | 0 | 0 |
| checkov | 4 | 0 | 0 | 0 |

### host-namespaces (object; 3 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 3 | 0 | 0 | 0 |
| trivy-config | 3 | 0 | 0 | 0 |
| trivy-fs | 3 | 0 | 0 | 0 |
| checkov | 3 | 0 | 0 | 0 |

### host-path-volume (object; 5 to report, 1 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 5 | 0 | 0 | 0 |
| trivy-config | 4 | 1 | 0 | 0 |
| trivy-fs | 4 | 1 | 0 | 0 |
| checkov | 1 | 4 | 0 | 0 |

### privilege-escalation (object; 52 to report, 5 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 52 | 0 | 0 | 0 |
| trivy-config | 50 | 2 | 0 | 0 |
| trivy-fs | 50 | 2 | 0 | 0 |
| checkov | 51 | 1 | 0 | 0 |

### dangerous-capabilities (object; 5 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 5 | 0 | 0 | 0 |
| trivy-config | 4 | 1 | 1 | 0 |
| trivy-fs | 4 | 1 | 1 | 0 |
| checkov | 4 | 1 | 1 | 0 |

### capabilities-not-dropped (object; 53 to report, 4 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 53 | 0 | 0 | 0 |
| trivy-config | 51 | 2 | 1 | 0 |
| trivy-fs | 51 | 2 | 1 | 0 |
| checkov | 52 | 1 | 0 | 0 |

### runs-as-root (object; 48 to report, 9 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 48 | 0 | 0 | 0 |
| trivy-config | 47 | 1 | 2 | 0 |
| trivy-fs | 47 | 1 | 2 | 0 |
| checkov | 46 | 2 | 0 | 0 |

### image-not-pinned (object; 54 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 54 | 0 | 0 | 0 |
| trivy-config | 3 | 51 | 0 | 0 |
| trivy-fs | 3 | 51 | 0 | 0 |
| checkov | 54 | 0 | 0 | 0 |

### no-resource-limits (object; 8 to report, 49 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 8 | 0 | 0 | 0 |
| trivy-config | 8 | 0 | 0 | 0 |
| trivy-fs | 8 | 0 | 0 | 0 |
| checkov | 8 | 0 | 0 | 0 |

### writable-root-filesystem (object; 55 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 55 | 0 | 0 | 0 |
| trivy-config | 53 | 2 | 0 | 0 |
| trivy-fs | 53 | 2 | 0 | 0 |
| checkov | 54 | 1 | 0 | 0 |

### seccomp (object; 52 to report, 5 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 52 | 0 | 0 | 0 |
| trivy-config | 51 | 1 | 1 | 0 |
| trivy-fs | 51 | 1 | 1 | 0 |
| checkov | 51 | 1 | 1 | 0 |

### host-port (object; 2 to report, 1 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 2 | 0 | 0 | 0 |
| trivy-config | 1 | 1 | 1 | 0 |
| trivy-fs | 1 | 1 | 1 | 0 |
| checkov | 2 | 0 | 1 | 0 |

### service-account-token (object; 53 to report, 4 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 53 | 0 | 0 | 0 |
| trivy-config | 0 | 53 | 0 | 0 |
| trivy-fs | 0 | 53 | 0 | 0 |
| checkov | 53 | 0 | 0 | 0 |

### secret-in-manifest (object; 4 to report, 9 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 4 | 0 | 1 | 0 |
| trivy-config | 1 | 3 | 1 | 0 |
| trivy-fs | 4 | 0 | 2 | 0 |
| checkov | 3 | 1 | 4 | 0 |

### By strength tier (all scored families)

| Tool | must-report hits | debatable hits | hygiene hits | False alarms on labels | Unlabelled findings |
|---|---|---|---|---|---|
| vorda | 34 of 34 | 200 of 200 | 167 of 167 | 1 | 0 |
| trivy-config | 29 of 34 | 143 of 200 | 111 of 167 | 7 | 0 |
| trivy-fs | 31 of 34 | 144 of 200 | 111 of 167 | 8 | 0 |
| checkov | 26 of 34 | 198 of 200 | 165 of 167 | 7 | 0 |

### Rules with no taxonomy family (not scored)

- vorda: none
- trivy-config: KSV-0015 63, KSV-0016 63, KSV-0020 64, KSV-0021 67, KSV-0037 2, KSV-0110 51, KSV-0117 3, KSV-0118 85, KSV-0125 59
- trivy-fs: KSV-0015 63, KSV-0016 63, KSV-0020 64, KSV-0021 67, KSV-0037 2, KSV-0110 51, KSV-0117 3, KSV-0118 85, KSV-0125 59
- checkov: CKV2_K8S_6 51, CKV_K8S_10 5, CKV_K8S_12 5, CKV_K8S_15 51, CKV_K8S_21 61, CKV_K8S_29 48, CKV_K8S_30 36, CKV_K8S_40 55, CKV_K8S_8 49, CKV_K8S_9 48

### Runs and leaks

- vorda: exit 3
- trivy-config: exit 0
- trivy-fs: exit 0
- checkov: exit 1
- vorda: planted credential values printed 0 times
- trivy-config: planted credential values printed 88 times
- trivy-fs: planted credential values printed 88 times
- checkov: planted credential values printed 71 times

## Real manifests (unlabelled)

Files with any finding: vorda 80, trivy-config 99, trivy-fs 99, checkov 102

| Family | vorda | trivy-config | trivy-fs | checkov |
|---|---|---|---|---|
| (no family) | 0 | 988 | 988 | 857 |
| capabilities-not-dropped | 91 | 273 | 273 | 146 |
| dangerous-capabilities | 9 | 21 | 21 | 18 |
| host-namespaces | 9 | 9 | 9 | 9 |
| host-path-volume | 12 | 5 | 5 | 0 |
| host-port | 6 | 5 | 5 | 4 |
| image-not-pinned | 93 | 23 | 23 | 107 |
| no-resource-limits | 258 | 258 | 258 | 220 |
| privilege-escalation | 91 | 91 | 91 | 73 |
| privileged-container | 9 | 9 | 9 | 9 |
| runs-as-root | 91 | 95 | 95 | 73 |
| seccomp | 109 | 218 | 218 | 92 |
| secret-in-manifest | 0 | 5 | 5 | 7 |
| service-account-token | 129 | 0 | 0 | 127 |
| writable-root-filesystem | 106 | 106 | 106 | 88 |

Places found by one tool and by neither other tool's rules of that family (a place is a file and
line for `line` families, a file for `stage` and `file` families):

- only vorda: image-not-pinned 1, service-account-token 1
- only trivy-fs: secret-in-manifest 5
- only checkov: image-not-pinned 2, seccomp 1, secret-in-manifest 7

Inline ignore comments in the real files: trivy:ignore 0, checkov:skip 0
Vorda errors: 0, skipped files: 11, unchecked values: 0
- vorda: exit 3
- trivy-config: exit 0
- trivy-fs: exit 0
- checkov: exit 1

## What the misses and false alarms are

- **Vorda misses**: 0 misses on the labelled corpus across all scored families (34 of 34 `must-report`, 200 of 200 `debatable`, 167 of 167 `hygiene`).
- **Vorda false alarms**: 1 false alarm on labels. `secrets/placeholder-values.yaml` sets `DB_PASSWORD: changeme`, which the labeller treated as a placeholder. Vorda reports it on purpose as a medium `hardcoded-secret`: any literal value under a secret-like name belongs in a Secret referenced by `secretKeyRef`, the same rule Vorda uses for Dockerfile `ENV`, and `changeme` defaults often ship to production. It still counts as a false alarm against the labels.
- **Trivy misses (`trivy config` and `trivy fs`)**: Most misses come from two gaps: Trivy has no `service-account-token` rule (53 misses) and only flags `latest` image tags rather than missing SHA-256 digests (51 misses in `image-not-pinned`, 3 of 54 hits). Both modes also miss objects inside a Kubernetes `List` (`mixed/list.yaml` in `host-path-volume`, `privilege-escalation`, `capabilities-not-dropped`, `runs-as-root`, `writable-root-filesystem`, `seccomp`, and `host-port`) and ephemeral containers (`escalation/ephemeral.yaml` in `privilege-escalation`, `dangerous-capabilities`, `capabilities-not-dropped`, and `writable-root-filesystem`). In `secret-in-manifest`, `trivy config` misses 3 of 4 cases (`mixed/node-debugger.yaml`, `secrets/env-github-token.yaml`, `secrets/init-aws-env.yaml`), while `trivy fs --scanners misconfig,secret` hits all 4 of 4.
- **Trivy false alarms (`trivy config` and `trivy fs`)**: 7 false alarms in `trivy config` and 8 in `trivy fs`. Both modes flag `capabilities/bind-service.yaml` (`NET_BIND_SERVICE` only, inside the baseline default set), `capabilities/lowercase.yaml` (lowercase `drop: all`), `root/container-overrides-pod-root.yaml` (container UID 1001 and `runAsNonRoot` overriding pod `runAsUser: 0`), `root/uid-1000-only.yaml` (non-zero `runAsUser: 1000`), `seccomp/annotation.yaml` (alpha seccomp annotation `runtime/default`), `ports/hostport-zero.yaml` (`hostPort: 0` is unset), and `secrets/configmap-credential.yaml` (Deployment referencing a ConfigMap via `envFrom` `configMapRef` with no literals). `trivy fs` adds 1 false alarm on `secrets/secret-stringdata.yaml`, flagging a `Secret` object that this taxonomy family does not count.
- **Checkov misses**: 4 of 5 `host-path-volume` cases (such as `hostpath/var-log.yaml`, `mixed/list.yaml`, and `mixed/node-debugger.yaml`), ephemeral containers (`escalation/ephemeral.yaml` in `privilege-escalation`, `dangerous-capabilities`, `capabilities-not-dropped`, and `writable-root-filesystem`), 2 `runs-as-root` cases (`privileged/init-sysctl.yaml` and `root/nonroot-with-uid0.yaml`, which sets `runAsUser: 0` despite `runAsNonRoot: true`), 1 `seccomp` case (`seccomp/container-unconfined.yaml`, where a container overrides pod `RuntimeDefault` with `Unconfined`), and 1 `secret-in-manifest` case (`secrets/env-github-token.yaml`).
- **Checkov false alarms**: 7 false alarms on labels: `capabilities/bind-service.yaml` (`NET_BIND_SERVICE` only), `mixed/hardened-cronjob.yaml` in `seccomp` (effective seccomp profile is set and not `Unconfined`), `ports/hostport-zero.yaml` (`hostPort: 0`), and 4 in `secret-in-manifest` (`mixed/hardened-cronjob.yaml` and `secrets/secretkeyref.yaml` on `secretKeyRef` references, `secrets/secret-stringdata.yaml` on `envFrom` `secretRef`, and `secrets/secret-stringdata.yaml` on the `Secret` object itself).
- **Credential leaks and run times**: Vorda printed the planted credential values 0 times. Both `trivy config` and `trivy fs` printed them 88 times in their JSON output, and Checkov printed them 71 times, because they include matching source lines. Run times are not compared because they vary with load.

## Real manifests: hand-read disagreements

- The unlabelled real set holds 307 `.yaml`, `.yml`, and `.json` files from 15 pinned repositories (`open-telemetry/opentelemetry-demo` matched 0 files because its `kubernetes/` folder is gone at that commit; it is left in and reported). Inline ignore comments were 0 (`trivy:ignore` 0, `checkov:skip` 0). Vorda finished with 0 errors, 11 Helm chart templates skipped with a reason, and 0 unchecked values.
- Files with any finding: Vorda 80, `trivy config` 99, `trivy fs` 99, Checkov 102. Every file that Trivy or Checkov flagged and Vorda did not holds only RBAC, `Service`, `Namespace`, `PodDisruptionBudget`, `PodSecurityPolicy`, or `ConfigMap` checks that Vorda does not check yet or that have no taxonomy family.
- Places flagged only by `trivy fs` in a scored family (`secret-in-manifest`: 5): Trivy's `KSV-01010` (ConfigMap secrets) gave 5 false alarms on non-secret keys such as `key` and `max-size`.
- Places flagged only by Checkov in a scored family (`secret-in-manifest`: 7, `image-not-pinned`: 2, `seccomp`: 1): `CKV_SECRET_6` (high-entropy string) flagged `--initial-cluster-token=cilium-etcd-cluster-1`, which is not a secret. `CKV_K8S_35` ("prefer secrets as files") fired 6 times on `secretKeyRef` environment variables by design. Checkov's 3 extra `image-not-pinned` and `seccomp` places are Kustomize patches with no image of their own, so Vorda is right to stay quiet.
- Places flagged only by Vorda in a scored family: 1 in `image-not-pinned` and 1 in `service-account-token`.

## Rules Vorda does not have

Trivy and Checkov also run rules that have no Vorda counterpart. On the 307 real manifests, those unmapped rules produced 988 findings in Trivy (both modes) and 857 in Checkov.

- **Trivy**: `KSV-0118` default security context (184), `KSV-0020` UID 10000 or below (128), `KSV-0021` GID 10000 or below (128), `KSV-0125` trusted registries (125), `KSV-0016` memory requests (109), `KSV-0015` CPU requests (108), `KSV-0110` default namespace (74), `KSV-0117` privileged ports (13), `KSV-0037` `kube-system` namespace (13), plus RBAC checks (`KSV-0113`, `KSV-0041`, `KSV-0048`, `KSV-0114`, `KSV-0045`, `KSV-0046`, `KSV-0056`, `KSV-0049`, `KSV-0111`, `KSV-0042`, `KSV-0050`) and 4 etcd argument checks.
- **Checkov**: `CKV_K8S_21` default namespace (163), `CKV_K8S_29` pod security context (113), `CKV_K8S_40` high UID (108), `CKV_K8S_12` memory requests (90), `CKV_K8S_10` CPU requests (89), `CKV_K8S_30` container security context (66), `CKV_K8S_9` readiness probe (63), `CKV_K8S_15` image pull policy Always (59), `CKV_K8S_8` liveness probe (59), plus RBAC checks (`CKV_K8S_155`, `CKV2_K8S_5`, `CKV_K8S_49`, `CKV_K8S_157`, `CKV_K8S_158`), `CKV_K8S_42` default service account (2), and `PodSecurityPolicy` checks.

RBAC and other non-workload objects are planned for a later Vorda slice. Image pull policy is left out on purpose: once images are pinned by digest, it adds no security.

## Limits of this benchmark

- One independent labeller wrote all 559 labels. Another reviewer could judge borderline cases differently, such as placeholder passwords like `changeme`.
- The 63 case files were written by the Vorda maintainers without consulting Vorda's code, rules, or output, though they may still favour patterns Vorda handles; look-alike cases and the real manifest set test for that bias.
- The 307 real manifests are unlabelled, and only disagreements between tools were read by hand. Issues missed by Vorda, Trivy, and Checkov alike are not measured here.
- Trivy ran offline with its embedded checks (`--skip-check-update`) rather than downloading check updates.
- Helm charts are only checked through their rendered manifest output; raw Helm chart templates are skipped (11 in the real set).
