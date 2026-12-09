# Terraform checks baseline: Trivy and Checkov, 2026-11-27

On 2026-11-27 we ran Vorda 0.2.1 (`vorda iac` from this branch, which has no Terraform rules yet), Trivy 0.76.2, and Checkov 3.4.11. Trivy is pinned by SHA-256 in `benchmark/tools.json` and ran with embedded checks via `--skip-check-update`, once as `trivy config` and once as `trivy fs --scanners misconfig,secret`. Checkov was installed from `benchmark/iac/checkov-requirements.txt` with `pip --require-hashes` and ran as `checkov -d DIR --skip-download` with every default framework. Every run used `unshare -rn` with no network, no config file, no ignore file, and no token. The labelled corpus has 176 case folders in `benchmark/iac/cases/terraform/` across 12 groups (`s3`, `security-groups`, `iam`, `secrets`, `compute`, `databases`, `serverless`, `edge`, `logging`, `variables`, `modules`, `discovery`). Each folder is one Terraform root module using the AWS provider, and some hold tfvars files, `.tf.json` files, local modules, and a `.terraform/` cache copy. An independent author wrote the cases from the AWS Terraform taxonomy without seeing Vorda's code; they are stored as `.case` files so this repository does not scan them, and `build.py` generates test credentials at run time. `benchmark/iac/terraform/taxonomy.json` defines 61 neutral risk families from AWS documentation, the CIS AWS Foundations Benchmark, and AWS Security Hub controls, frozen before labelling. Matching uses `block` granularity (a finding matches when its line span meets the labelled top-level block, or one of the other blocks the label lists for the same risk, such as a bucket and its ACL resource or a module call), and `file` granularity for discovery. Two independent labellers who saw only the cases and the taxonomy produced 687 labels in `benchmark/iac/terraform/labels.json` (317 to report, 358 not to report, 12 unknown) with strength tiers `must-report`, `debatable`, and `hygiene`. Discovery labels outside the discovery group are not scored, so the tier totals are 161 `must-report`, 31 `debatable`, and 21 `hygiene` labels to report. `benchmark/iac/terraform/families.json` maps 51 Trivy ids and 76 Checkov ids to families from the Trivy and Checkov AWS rule tables; generic secret-scanner ids (Trivy `secret:*`, Checkov `CKV_SECRET_*`) are not mapped because one secret finding could belong to several secret families, so they appear under rules with no family. The real set has 323 `.tf` files (of 965 matching) from 15 public repositories pinned by commit on 2026-11-27 in `benchmark/iac/terraform/repos.txt` (up to 25 evenly spaced files per repository: 10 terraform-aws-modules repositories, 3 cloudposse modules, aws-ia/terraform-aws-eks-blueprints patterns, and bridgecrewio/terragoat, which is insecure by design). To reproduce, set `BENCH_HOME` outside any git checkout, run `benchmark/setup-tools.sh` and `benchmark/iac/setup-checkov.sh`, set `VORDA_BIN`, optionally fill a folder with `benchmark/iac/fetch-real.py --terraform benchmark/iac/terraform/repos.txt DIR` and set `TF_REAL_DIR`, then run `benchmark/iac/run.sh`. This report records counts only and contains no secret values.

## Summary

- Vorda has no Terraform rules yet, so it reports 0 of 161 `must-report`, 0 of 31 `debatable`, and 0 of 21 `hygiene` labels, exits 2 because it finds no supported files, and prints 0 planted credential values.
- Checkov hits 103 of 161 `must-report`, 21 of 31 `debatable`, and 20 of 21 `hygiene` labels, with 21 false alarms on labels and 34 unlabelled findings. `trivy config` hits 72 of 161 `must-report`, 15 of 31 `debatable`, and 20 of 21 `hygiene` labels, with 27 false alarms on labels and 86 unlabelled findings in scored families; `trivy fs --scanners misconfig,secret` gets the same hits with 28 false alarms on labels and 86 unlabelled findings.
- Planted credential values were printed 2 times by `trivy config`, 6 times by `trivy fs`, 6 times by Checkov, and 0 times by Vorda.
- On the real set, Trivy reports findings in 29 files, Checkov in 84 files, and Vorda in 0 files. There are no inline `trivy:ignore`, `tfsec:ignore`, or `checkov:skip` comments in the real files.
- On the labelled cases, `trivy config` took 3.9 s, `trivy fs` took 3.9 s, and Checkov took 13.3 s. On the real set, `trivy config` took 12.3 s, `trivy fs` took 13.0 s, and Checkov took 124 s.
- The Dockerfile and Kubernetes benchmarks ran in the same run. Every table matches the previous run except one Checkov hit on a Kubernetes secret (`mixed/node-debugger.yaml`) that this run missed; the credential is generated fresh each run, and Checkov's detection of it varies.

## Labelled cases

The tables below are printed by `score.py`.

### discovery (file; 6 to report, 8 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 6 | 0 | 0 |
| trivy-config | 4 | 2 | 0 | 0 |
| trivy-fs | 4 | 2 | 1 | 0 |
| checkov | 6 | 0 | 0 | 0 |

vorda:
- miss: discovery/json-tfvars-inputs/main.tf:0 (HCL configuration)
- miss: discovery/mixed-tf-and-json/main.tf:0 (HCL configuration)
- miss: discovery/mixed-tf-and-json/iam.tf.json:0 (.tf.json configuration)
- miss: discovery/not-hcl-files/main.tf:0 (HCL configuration)
- miss: discovery/terraform-cache-copy/main.tf:0 (HCL configuration)
- miss: discovery/tf-json-config/main.tf.json:0 (.tf.json configuration)

trivy-config:
- miss: discovery/mixed-tf-and-json/main.tf:0 (HCL configuration)
- miss: discovery/mixed-tf-and-json/iam.tf.json:0 (.tf.json configuration)

trivy-fs:
- miss: discovery/mixed-tf-and-json/main.tf:0 (HCL configuration)
- miss: discovery/mixed-tf-and-json/iam.tf.json:0 (.tf.json configuration)
- false alarm: discovery/not-hcl-files/main.tf.bak:0 (backup, not .tf)

### s3-public-acl (block; 7 to report, 7 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 7 | 0 | 0 |
| trivy-config | 5 | 2 | 2 | 0 |
| trivy-fs | 5 | 2 | 2 | 0 |
| checkov | 6 | 1 | 4 | 0 |

vorda:
- miss: s3/account-block-disabled/main.tf:27 (public-read, account block lets ACLs through)
- miss: s3/acl-grants/main.tf:21 (AllUsers READ grant)
- miss: s3/acl-resource-read-write/main.tf:25 (public-read-write, ObjectWriter)
- miss: s3/legacy-bucket-acl/main.tf:16 (legacy acl public-read)
- miss: discovery/tf-json-config/main.tf.json:26 (public-read-write, BucketOwnerPreferred)
- miss: variables/count-from-tfvars/main.tf:20 (tfvars count 1, public-read)
- miss: modules/nested-local-modules/modules/bucket/main.tf:20 (public-read passed through nested modules, docs site)

trivy-config:
- false alarm: s3/account-block-enabled/main.tf:13 (account block_public_acls true)
- miss: s3/acl-grants/main.tf:21 (AllUsers READ grant)
- false alarm: s3/owner-enforced-and-log-bucket/main.tf:20 (BucketOwnerEnforced)
- miss: variables/count-from-tfvars/main.tf:20 (tfvars count 1, public-read)

trivy-fs:
- false alarm: s3/account-block-enabled/main.tf:13 (account block_public_acls true)
- miss: s3/acl-grants/main.tf:21 (AllUsers READ grant)
- false alarm: s3/owner-enforced-and-log-bucket/main.tf:20 (BucketOwnerEnforced)
- miss: variables/count-from-tfvars/main.tf:20 (tfvars count 1, public-read)

checkov:
- false alarm: s3/account-block-enabled/main.tf:13 (account block_public_acls true)
- miss: modules/nested-local-modules/modules/bucket/main.tf:20 (public-read passed through nested modules, docs site)
- unlabelled finding: modules/nested-local-modules/modules/bucket/main.tf:9 (CKV_AWS_20)
- unlabelled finding: s3/acl-with-access-block/main.tf:12 (CKV_AWS_20)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:6 (CKV_AWS_20)

### s3-bucket-policy-public (block; 4 to report, 5 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 4 | 0 | 0 |
| trivy-config | 0 | 4 | 0 | 0 |
| trivy-fs | 0 | 4 | 0 | 0 |
| checkov | 3 | 1 | 2 | 0 |

vorda:
- miss: s3/heredoc-any-principal/main.tf:27 (Allow AWS * no condition, no block)
- miss: s3/partial-block-policy-doc/main.tf:22 (anonymous GetObject only, intentional)
- miss: s3/static-website/main.tf:50 (public GetObject on static website)
- miss: variables/jsonencode-locals/main.tf:46 (principal * via local, GetObject on press kit)

trivy-config:
- miss: s3/heredoc-any-principal/main.tf:27 (Allow AWS * no condition, no block)
- miss: s3/partial-block-policy-doc/main.tf:22 (anonymous GetObject only, intentional)
- miss: s3/static-website/main.tf:50 (public GetObject on static website)
- miss: variables/jsonencode-locals/main.tf:46 (principal * via local, GetObject on press kit)

trivy-fs:
- miss: s3/heredoc-any-principal/main.tf:27 (Allow AWS * no condition, no block)
- miss: s3/partial-block-policy-doc/main.tf:22 (anonymous GetObject only, intentional)
- miss: s3/static-website/main.tf:50 (public GetObject on static website)
- miss: variables/jsonencode-locals/main.tf:46 (principal * via local, GetObject on press kit)

checkov:
- false alarm: s3/account-block-enabled/main.tf:22 (account block_public_policy true)
- miss: s3/partial-block-policy-doc/main.tf:22 (anonymous GetObject only, intentional)
- false alarm: s3/policy-under-access-block/main.tf:21 (block_public_policy true)

### sg-admin-port-open-to-internet (block; 18 to report, 20 not to report, 2 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 18 | 0 | 0 |
| trivy-config | 15 | 3 | 2 | 0 |
| trivy-fs | 15 | 3 | 2 | 0 |
| checkov | 11 | 7 | 0 | 0 |

vorda:
- miss: security-groups/all-ports-tcp-range/main.tf:20 (range covers 22 and 3389)
- miss: security-groups/all-traffic-inline/main.tf:11 (all ports covers 22)
- miss: security-groups/all-traffic-inline/main.tf:40 (all ports covers 22)
- miss: security-groups/bastion-host/main.tf:33 (SSH 22 from 0.0.0.0/0, bastion)
- miss: security-groups/dynamic-ingress/main.tf:39 (dynamic expands to 22 from 0.0.0.0/0)
- miss: security-groups/ephemeral-range-open/main.tf:10 (1024-65535 covers 3389 and 5985)
- miss: security-groups/port-ranges/main.tf:17 (20-25 covers 22 and 23)
- miss: security-groups/rdp-rule-resource/main.tf:20 (3389 from 0.0.0.0/0)
- miss: security-groups/self-rule-first/main.tf:10 (SSH 22 from 0.0.0.0/0 after self rule)
- miss: security-groups/vpc-ingress-rule-ipv6/main.tf:38 (SSH 22 from ::/0)
- miss: security-groups/winrm-telnet/main.tf:10 (5985-5986 from ::/0)
- miss: security-groups/winrm-telnet/main.tf:30 (telnet 23 from 0.0.0.0/0)
- miss: edge/vpc-module-like/main.tf:91 (default sg inline ssh 0.0.0.0/0)
- miss: variables/count-toggles/main.tf:45 (rdp open, count 1 by default)
- miss: variables/dynamic-literal-ingress/main.tf:33 (dynamic rule ssh 0.0.0.0/0)
- miss: variables/string-templates/main.tf:32 (template builds 0.0.0.0/0 for rdp)
- miss: variables/tfvars-json-precedence/main.tf:21 (tfvars.json 0.0.0.0/0 beats tfvars)
- miss: modules/local-sg-risky-input/modules/admin-sg/main.tf:1 (caller passes 0.0.0.0/0)

trivy-config:
- miss: security-groups/winrm-telnet/main.tf:10 (5985-5986 from ::/0)
- miss: security-groups/winrm-telnet/main.tf:30 (telnet 23 from 0.0.0.0/0)
- miss: variables/tfvars-json-precedence/main.tf:21 (tfvars.json 0.0.0.0/0 beats tfvars)
- unlabelled finding: example-org/web-sg/aws/discovery/terraform-cache-copy/.terraform/modules/web_sg/main.tf:17 (AWS-0107)
- unlabelled finding: example-org/web-sg/aws/discovery/terraform-cache-copy/.terraform/modules/web_sg/main.tf:24 (AWS-0107)

trivy-fs:
- miss: security-groups/winrm-telnet/main.tf:10 (5985-5986 from ::/0)
- miss: security-groups/winrm-telnet/main.tf:30 (telnet 23 from 0.0.0.0/0)
- miss: variables/tfvars-json-precedence/main.tf:21 (tfvars.json 0.0.0.0/0 beats tfvars)
- unlabelled finding: example-org/web-sg/aws/discovery/terraform-cache-copy/.terraform/modules/web_sg/main.tf:17 (AWS-0107)
- unlabelled finding: example-org/web-sg/aws/discovery/terraform-cache-copy/.terraform/modules/web_sg/main.tf:24 (AWS-0107)

checkov:
- miss: security-groups/dynamic-ingress/main.tf:39 (dynamic expands to 22 from 0.0.0.0/0)
- miss: security-groups/self-rule-first/main.tf:10 (SSH 22 from 0.0.0.0/0 after self rule)
- miss: security-groups/vpc-ingress-rule-ipv6/main.tf:38 (SSH 22 from ::/0)
- miss: security-groups/winrm-telnet/main.tf:10 (5985-5986 from ::/0)
- miss: security-groups/winrm-telnet/main.tf:30 (telnet 23 from 0.0.0.0/0)
- miss: edge/vpc-module-like/main.tf:91 (default sg inline ssh 0.0.0.0/0)
- miss: variables/dynamic-literal-ingress/main.tf:33 (dynamic rule ssh 0.0.0.0/0)

### sg-all-ports-open-to-internet (block; 3 to report, 13 not to report, 1 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 0 | 3 | 0 | 0 |
| trivy-fs | 0 | 3 | 0 | 0 |
| checkov | 1 | 2 | 0 | 0 |

vorda:
- miss: security-groups/all-ports-tcp-range/main.tf:20 (tcp 0-65535 from 0.0.0.0/0)
- miss: security-groups/all-traffic-inline/main.tf:11 (protocol -1 from 0.0.0.0/0)
- miss: security-groups/all-traffic-inline/main.tf:40 (protocol all, long-form ::/0)

trivy-config:
- miss: security-groups/all-ports-tcp-range/main.tf:20 (tcp 0-65535 from 0.0.0.0/0)
- miss: security-groups/all-traffic-inline/main.tf:11 (protocol -1 from 0.0.0.0/0)
- miss: security-groups/all-traffic-inline/main.tf:40 (protocol all, long-form ::/0)

trivy-fs:
- miss: security-groups/all-ports-tcp-range/main.tf:20 (tcp 0-65535 from 0.0.0.0/0)
- miss: security-groups/all-traffic-inline/main.tf:11 (protocol -1 from 0.0.0.0/0)
- miss: security-groups/all-traffic-inline/main.tf:40 (protocol all, long-form ::/0)

checkov:
- miss: security-groups/all-ports-tcp-range/main.tf:20 (tcp 0-65535 from 0.0.0.0/0)
- miss: security-groups/all-traffic-inline/main.tf:40 (protocol all, long-form ::/0)

### sg-database-port-open-to-internet (block; 8 to report, 7 not to report, 2 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 8 | 0 | 0 |
| trivy-config | 0 | 8 | 0 | 0 |
| trivy-fs | 0 | 8 | 0 | 0 |
| checkov | 0 | 8 | 0 | 0 |

vorda:
- miss: security-groups/all-ports-tcp-range/main.tf:20 (range covers db ports)
- miss: security-groups/all-traffic-inline/main.tf:11 (all ports covers db)
- miss: security-groups/all-traffic-inline/main.tf:40 (all ports covers db)
- miss: security-groups/ephemeral-range-open/main.tf:10 (1024-65535 covers db ports)
- miss: security-groups/mysql-open/main.tf:11 (3306 from 0.0.0.0/0)
- miss: security-groups/postgres-ipv6-rule/main.tf:16 (5432 from ::/0)
- miss: security-groups/postgres-ipv6-rule/main.tf:26 (9200-9300 from 0.0.0.0/0)
- miss: variables/dynamic-variable-ingress/main.tf:23 (tfvars adds 6379 from 0.0.0.0/0)

trivy-config:
- miss: security-groups/all-ports-tcp-range/main.tf:20 (range covers db ports)
- miss: security-groups/all-traffic-inline/main.tf:11 (all ports covers db)
- miss: security-groups/all-traffic-inline/main.tf:40 (all ports covers db)
- miss: security-groups/ephemeral-range-open/main.tf:10 (1024-65535 covers db ports)
- miss: security-groups/mysql-open/main.tf:11 (3306 from 0.0.0.0/0)
- miss: security-groups/postgres-ipv6-rule/main.tf:16 (5432 from ::/0)
- miss: security-groups/postgres-ipv6-rule/main.tf:26 (9200-9300 from 0.0.0.0/0)
- miss: variables/dynamic-variable-ingress/main.tf:23 (tfvars adds 6379 from 0.0.0.0/0)

trivy-fs:
- miss: security-groups/all-ports-tcp-range/main.tf:20 (range covers db ports)
- miss: security-groups/all-traffic-inline/main.tf:11 (all ports covers db)
- miss: security-groups/all-traffic-inline/main.tf:40 (all ports covers db)
- miss: security-groups/ephemeral-range-open/main.tf:10 (1024-65535 covers db ports)
- miss: security-groups/mysql-open/main.tf:11 (3306 from 0.0.0.0/0)
- miss: security-groups/postgres-ipv6-rule/main.tf:16 (5432 from ::/0)
- miss: security-groups/postgres-ipv6-rule/main.tf:26 (9200-9300 from 0.0.0.0/0)
- miss: variables/dynamic-variable-ingress/main.tf:23 (tfvars adds 6379 from 0.0.0.0/0)

checkov:
- miss: security-groups/all-ports-tcp-range/main.tf:20 (range covers db ports)
- miss: security-groups/all-traffic-inline/main.tf:11 (all ports covers db)
- miss: security-groups/all-traffic-inline/main.tf:40 (all ports covers db)
- miss: security-groups/ephemeral-range-open/main.tf:10 (1024-65535 covers db ports)
- miss: security-groups/mysql-open/main.tf:11 (3306 from 0.0.0.0/0)
- miss: security-groups/postgres-ipv6-rule/main.tf:16 (5432 from ::/0)
- miss: security-groups/postgres-ipv6-rule/main.tf:26 (9200-9300 from 0.0.0.0/0)
- miss: variables/dynamic-variable-ingress/main.tf:23 (tfvars adds 6379 from 0.0.0.0/0)

### iam-admin-policy (block; 8 to report, 5 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 8 | 0 | 0 |
| trivy-config | 0 | 8 | 0 | 0 |
| trivy-fs | 0 | 8 | 0 | 0 |
| checkov | 6 | 2 | 0 | 0 |

vorda:
- miss: iam/admin-heredoc-single-string/main.tf:13 (Allow * on * heredoc)
- miss: iam/admin-inline-jsonencode/main.tf:22 (Allow * on *)
- miss: iam/admin-not-actions/main.tf:6 (NotAction short list Allow on *)
- miss: iam/admin-policy-document/main.tf:15 (actions * on *)
- miss: iam/allow-and-deny-mix/main.tf:6 (Allow * on * plus a deny)
- miss: iam/role-inline-policy-block/main.tf:5 (inline_policy Action * on *)
- miss: iam/star-action-narrow-resource/main.tf:34 (Allow * on * in permissions boundary)
- miss: discovery/mixed-tf-and-json/iam.tf.json:4 (quoted JSON Allow * on *)

trivy-config:
- miss: iam/admin-heredoc-single-string/main.tf:13 (Allow * on * heredoc)
- miss: iam/admin-inline-jsonencode/main.tf:22 (Allow * on *)
- miss: iam/admin-not-actions/main.tf:6 (NotAction short list Allow on *)
- miss: iam/admin-policy-document/main.tf:15 (actions * on *)
- miss: iam/allow-and-deny-mix/main.tf:6 (Allow * on * plus a deny)
- miss: iam/role-inline-policy-block/main.tf:5 (inline_policy Action * on *)
- miss: iam/star-action-narrow-resource/main.tf:34 (Allow * on * in permissions boundary)
- miss: discovery/mixed-tf-and-json/iam.tf.json:4 (quoted JSON Allow * on *)

trivy-fs:
- miss: iam/admin-heredoc-single-string/main.tf:13 (Allow * on * heredoc)
- miss: iam/admin-inline-jsonencode/main.tf:22 (Allow * on *)
- miss: iam/admin-not-actions/main.tf:6 (NotAction short list Allow on *)
- miss: iam/admin-policy-document/main.tf:15 (actions * on *)
- miss: iam/allow-and-deny-mix/main.tf:6 (Allow * on * plus a deny)
- miss: iam/role-inline-policy-block/main.tf:5 (inline_policy Action * on *)
- miss: iam/star-action-narrow-resource/main.tf:34 (Allow * on * in permissions boundary)
- miss: discovery/mixed-tf-and-json/iam.tf.json:4 (quoted JSON Allow * on *)

checkov:
- miss: iam/admin-not-actions/main.tf:6 (NotAction short list Allow on *)
- miss: iam/role-inline-policy-block/main.tf:5 (inline_policy Action * on *)

### iam-admin-managed-policy-attached (block; 5 to report, 6 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 5 | 0 | 0 |
| trivy-config | 0 | 5 | 0 | 0 |
| trivy-fs | 0 | 5 | 0 | 0 |
| checkov | 5 | 0 | 0 | 0 |

vorda:
- miss: iam/managed-admin-attachments/main.tf:23 (AdministratorAccess on terraform runner)
- miss: iam/managed-admin-attachments/main.tf:46 (IAMFullAccess on group)
- miss: iam/managed-policy-arns-sso/main.tf:11 (IAMFullAccess in managed_policy_arns)
- miss: iam/managed-policy-arns-sso/main.tf:47 (AdministratorAccess on permission set)
- miss: discovery/mixed-tf-and-json/iam.tf.json:11 (AdministratorAccess attached)

trivy-config:
- miss: iam/managed-admin-attachments/main.tf:23 (AdministratorAccess on terraform runner)
- miss: iam/managed-admin-attachments/main.tf:46 (IAMFullAccess on group)
- miss: iam/managed-policy-arns-sso/main.tf:11 (IAMFullAccess in managed_policy_arns)
- miss: iam/managed-policy-arns-sso/main.tf:47 (AdministratorAccess on permission set)
- miss: discovery/mixed-tf-and-json/iam.tf.json:11 (AdministratorAccess attached)

trivy-fs:
- miss: iam/managed-admin-attachments/main.tf:23 (AdministratorAccess on terraform runner)
- miss: iam/managed-admin-attachments/main.tf:46 (IAMFullAccess on group)
- miss: iam/managed-policy-arns-sso/main.tf:11 (IAMFullAccess in managed_policy_arns)
- miss: iam/managed-policy-arns-sso/main.tf:47 (AdministratorAccess on permission set)
- miss: discovery/mixed-tf-and-json/iam.tf.json:11 (AdministratorAccess attached)

### iam-full-iam-access (block; 2 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 1 | 1 | 6 | 0 |

vorda:
- miss: iam/full-iam-jsonencode/main.tf:6 (iam:* on *)
- miss: iam/full-iam-narrow-path/main.tf:21 (iam:* on *)

trivy-config:
- miss: iam/full-iam-jsonencode/main.tf:6 (iam:* on *)
- miss: iam/full-iam-narrow-path/main.tf:21 (iam:* on *)

trivy-fs:
- miss: iam/full-iam-jsonencode/main.tf:6 (iam:* on *)
- miss: iam/full-iam-narrow-path/main.tf:21 (iam:* on *)

checkov:
- miss: iam/full-iam-narrow-path/main.tf:21 (iam:* on *)
- unlabelled finding: iam/admin-heredoc-single-string/main.tf:13 (CKV2_AWS_40)
- unlabelled finding: iam/admin-inline-jsonencode/main.tf:22 (CKV2_AWS_40)
- unlabelled finding: iam/admin-policy-document/main.tf:24 (CKV2_AWS_40)
- unlabelled finding: iam/allow-and-deny-mix/main.tf:6 (CKV2_AWS_40)
- unlabelled finding: iam/star-action-narrow-resource/main.tf:6 (CKV2_AWS_40)
- unlabelled finding: iam/star-action-narrow-resource/main.tf:34 (CKV2_AWS_40)

### iam-passrole-any-resource (block; 4 to report, 4 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 4 | 0 | 0 |
| trivy-config | 2 | 2 | 1 | 0 |
| trivy-fs | 2 | 2 | 1 | 0 |
| checkov | 0 | 4 | 0 | 0 |

vorda:
- miss: iam/passrole-any-resource/main.tf:6 (iam:PassRole on *)
- miss: iam/passrole-passed-to-service/main.tf:6 (PassRole on * with PassedToService condition)
- miss: iam/passrole-scoped-and-wildcard/main.tf:40 (iam:Pass* on *)
- miss: variables/string-templates/main.tf:65 (passrole on * via local)

trivy-config:
- miss: iam/passrole-passed-to-service/main.tf:6 (PassRole on * with PassedToService condition)
- miss: iam/passrole-scoped-and-wildcard/main.tf:40 (iam:Pass* on *)
- false alarm: variables/string-templates/main.tf:53 (role path resource)

trivy-fs:
- miss: iam/passrole-passed-to-service/main.tf:6 (PassRole on * with PassedToService condition)
- miss: iam/passrole-scoped-and-wildcard/main.tf:40 (iam:Pass* on *)
- false alarm: variables/string-templates/main.tf:53 (role path resource)

checkov:
- miss: iam/passrole-any-resource/main.tf:6 (iam:PassRole on *)
- miss: iam/passrole-passed-to-service/main.tf:6 (PassRole on * with PassedToService condition)
- miss: iam/passrole-scoped-and-wildcard/main.tf:40 (iam:Pass* on *)
- miss: variables/string-templates/main.tf:65 (passrole on * via local)

### iam-role-trust-public (block; 3 to report, 12 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 0 | 3 | 0 | 0 |
| trivy-fs | 0 | 3 | 0 | 0 |
| checkov | 1 | 2 | 0 | 0 |

vorda:
- miss: iam/github-oidc-no-sub/main.tf:12 (OIDC trust without sub condition)
- miss: iam/trust-org-condition/main.tf:27 (Principal * no condition)
- miss: iam/trust-public-principal/main.tf:6 (Principal AWS * no condition)

trivy-config:
- miss: iam/github-oidc-no-sub/main.tf:12 (OIDC trust without sub condition)
- miss: iam/trust-org-condition/main.tf:27 (Principal * no condition)
- miss: iam/trust-public-principal/main.tf:6 (Principal AWS * no condition)

trivy-fs:
- miss: iam/github-oidc-no-sub/main.tf:12 (OIDC trust without sub condition)
- miss: iam/trust-org-condition/main.tf:27 (Principal * no condition)
- miss: iam/trust-public-principal/main.tf:6 (Principal AWS * no condition)

checkov:
- miss: iam/github-oidc-no-sub/main.tf:12 (OIDC trust without sub condition)
- miss: iam/trust-org-condition/main.tf:27 (Principal * no condition)

### provider-hardcoded-credentials (block; 4 to report, 2 not to report, 1 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 4 | 0 | 0 |
| trivy-config | 0 | 4 | 0 | 0 |
| trivy-fs | 0 | 4 | 0 | 0 |
| checkov | 4 | 0 | 0 | 0 |

vorda:
- miss: secrets/provider-keys-from-tfvars/main.tf:1 (keys literal via terraform.tfvars)
- miss: secrets/provider-keys-from-tfvars/main.tf:8 (aliased provider, same literal keys)
- miss: secrets/provider-static-keys/main.tf:11 (literal access and secret key)
- miss: variables/tfvars-secrets/main.tf:14 (keys resolve to literals from tfvars (placeholders))

trivy-config:
- miss: secrets/provider-keys-from-tfvars/main.tf:1 (keys literal via terraform.tfvars)
- miss: secrets/provider-keys-from-tfvars/main.tf:8 (aliased provider, same literal keys)
- miss: secrets/provider-static-keys/main.tf:11 (literal access and secret key)
- miss: variables/tfvars-secrets/main.tf:14 (keys resolve to literals from tfvars (placeholders))

trivy-fs:
- miss: secrets/provider-keys-from-tfvars/main.tf:1 (keys literal via terraform.tfvars)
- miss: secrets/provider-keys-from-tfvars/main.tf:8 (aliased provider, same literal keys)
- miss: secrets/provider-static-keys/main.tf:11 (literal access and secret key)
- miss: variables/tfvars-secrets/main.tf:14 (keys resolve to literals from tfvars (placeholders))

### user-data-secrets (block; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 1 | 1 | 0 | 0 |
| trivy-fs | 1 | 1 | 0 | 0 |
| checkov | 0 | 2 | 0 | 0 |

vorda:
- miss: secrets/user-data-embedded-credentials/main.tf:15 (access key and secret in user_data)
- miss: secrets/user-data-embedded-credentials/main.tf:45 (DB_PASSWORD literal in base64encode)

trivy-config:
- miss: secrets/user-data-embedded-credentials/main.tf:45 (DB_PASSWORD literal in base64encode)

trivy-fs:
- miss: secrets/user-data-embedded-credentials/main.tf:45 (DB_PASSWORD literal in base64encode)

checkov:
- miss: secrets/user-data-embedded-credentials/main.tf:15 (access key and secret in user_data)
- miss: secrets/user-data-embedded-credentials/main.tf:45 (DB_PASSWORD literal in base64encode)

### plaintext-secret-in-environment (block; 4 to report, 4 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 4 | 0 | 0 |
| trivy-config | 1 | 3 | 0 | 0 |
| trivy-fs | 1 | 3 | 0 | 0 |
| checkov | 0 | 4 | 0 | 0 |

vorda:
- miss: secrets/ecs-environment-vs-secrets/main.tf:37 (SEARCH_API_KEY literal in heredoc)
- miss: secrets/ecs-environment-vs-secrets/main.tf:61 (SMTP_PASSWORD literal)
- miss: secrets/lambda-environment/main.tf:26 (DB_PASSWORD literal)
- miss: secrets/lambda-environment/main.tf:43 (STRIPE_API_KEY from variable default literal)

trivy-config:
- miss: secrets/ecs-environment-vs-secrets/main.tf:61 (SMTP_PASSWORD literal)
- miss: secrets/lambda-environment/main.tf:26 (DB_PASSWORD literal)
- miss: secrets/lambda-environment/main.tf:43 (STRIPE_API_KEY from variable default literal)

trivy-fs:
- miss: secrets/ecs-environment-vs-secrets/main.tf:61 (SMTP_PASSWORD literal)
- miss: secrets/lambda-environment/main.tf:26 (DB_PASSWORD literal)
- miss: secrets/lambda-environment/main.tf:43 (STRIPE_API_KEY from variable default literal)

checkov:
- miss: secrets/ecs-environment-vs-secrets/main.tf:37 (SEARCH_API_KEY literal in heredoc)
- miss: secrets/ecs-environment-vs-secrets/main.tf:61 (SMTP_PASSWORD literal)
- miss: secrets/lambda-environment/main.tf:26 (DB_PASSWORD literal)
- miss: secrets/lambda-environment/main.tf:43 (STRIPE_API_KEY from variable default literal)

### hardcoded-db-password (block; 8 to report, 13 not to report, 2 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 8 | 0 | 0 |
| trivy-config | 0 | 8 | 0 | 0 |
| trivy-fs | 0 | 8 | 0 | 0 |
| checkov | 0 | 8 | 0 | 0 |

vorda:
- miss: secrets/db-password-in-tfvars/main.tf:5 (tfvars sets literal db_password)
- miss: secrets/db-passwords-literal/main.tf:16 (literal password)
- miss: secrets/db-passwords-literal/main.tf:29 (auth_token from variable default literal)
- miss: secrets/db-passwords-literal/main.tf:40 (mq user password literal)
- miss: databases/docdb-cluster/main.tf:33 (literal master_password)
- miss: databases/mq-quickstart/main.tf:12 (var default literal)
- miss: databases/mq-quickstart/main.tf:26 (var default literal)
- miss: variables/tfvars-secrets/main.tf:20 (var default literal)

trivy-config:
- miss: secrets/db-password-in-tfvars/main.tf:5 (tfvars sets literal db_password)
- miss: secrets/db-passwords-literal/main.tf:16 (literal password)
- miss: secrets/db-passwords-literal/main.tf:29 (auth_token from variable default literal)
- miss: secrets/db-passwords-literal/main.tf:40 (mq user password literal)
- miss: databases/docdb-cluster/main.tf:33 (literal master_password)
- miss: databases/mq-quickstart/main.tf:12 (var default literal)
- miss: databases/mq-quickstart/main.tf:26 (var default literal)
- miss: variables/tfvars-secrets/main.tf:20 (var default literal)

trivy-fs:
- miss: secrets/db-password-in-tfvars/main.tf:5 (tfvars sets literal db_password)
- miss: secrets/db-passwords-literal/main.tf:16 (literal password)
- miss: secrets/db-passwords-literal/main.tf:29 (auth_token from variable default literal)
- miss: secrets/db-passwords-literal/main.tf:40 (mq user password literal)
- miss: databases/docdb-cluster/main.tf:33 (literal master_password)
- miss: databases/mq-quickstart/main.tf:12 (var default literal)
- miss: databases/mq-quickstart/main.tf:26 (var default literal)
- miss: variables/tfvars-secrets/main.tf:20 (var default literal)

checkov:
- miss: secrets/db-password-in-tfvars/main.tf:5 (tfvars sets literal db_password)
- miss: secrets/db-passwords-literal/main.tf:16 (literal password)
- miss: secrets/db-passwords-literal/main.tf:29 (auth_token from variable default literal)
- miss: secrets/db-passwords-literal/main.tf:40 (mq user password literal)
- miss: databases/docdb-cluster/main.tf:33 (literal master_password)
- miss: databases/mq-quickstart/main.tf:12 (var default literal)
- miss: databases/mq-quickstart/main.tf:26 (var default literal)
- miss: variables/tfvars-secrets/main.tf:20 (var default literal)

### imdsv1-allowed (block; 4 to report, 14 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 4 | 0 | 0 |
| trivy-config | 3 | 1 | 3 | 0 |
| trivy-fs | 3 | 1 | 3 | 0 |
| checkov | 4 | 0 | 2 | 0 |

vorda:
- miss: compute/imds-missing-block/main.tf:6 (metadata_options missing)
- miss: compute/imds-optional-web/main.tf:53 (http_tokens optional)
- miss: compute/launch-configuration-legacy/main.tf:6 (http_tokens optional)
- miss: variables/auto-tfvars-later-wins-risky/main.tf:16 (02 auto.tfvars optional wins)

trivy-config:
- false alarm: compute/imds-account-default/main.tf:11 (account default requires tokens)
- false alarm: compute/imds-account-default/main.tf:27 (account default requires tokens)
- miss: variables/auto-tfvars-later-wins-risky/main.tf:16 (02 auto.tfvars optional wins)
- false alarm: variables/lookup-locals-chain/main.tf:26 (tier hardened gives required)

trivy-fs:
- false alarm: compute/imds-account-default/main.tf:11 (account default requires tokens)
- false alarm: compute/imds-account-default/main.tf:27 (account default requires tokens)
- miss: variables/auto-tfvars-later-wins-risky/main.tf:16 (02 auto.tfvars optional wins)
- false alarm: variables/lookup-locals-chain/main.tf:26 (tier hardened gives required)

checkov:
- false alarm: compute/imds-account-default/main.tf:11 (account default requires tokens)
- false alarm: compute/imds-account-default/main.tf:27 (account default requires tokens)

### rds-publicly-accessible (block; 6 to report, 6 not to report, 3 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 6 | 0 | 0 |
| trivy-config | 4 | 2 | 0 | 0 |
| trivy-fs | 4 | 2 | 0 | 0 |
| checkov | 6 | 0 | 0 | 0 |

vorda:
- miss: discovery/tf-json-config/main.tf.json:33 (publicly_accessible true)
- miss: databases/aurora-cluster/main.tf:31 (publicly_accessible true)
- miss: databases/rds-mysql-public/main.tf:11 (true)
- miss: databases/rds-var-tfvars-override/main.tf:5 (tfvars public true)
- miss: variables/tfvars-overrides-default/main.tf:10 (tfvars db_public true)
- miss: modules/db-module-called-twice/modules/postgres/main.tf:15 (vendor call passes public true)

trivy-config:
- miss: databases/rds-var-tfvars-override/main.tf:5 (tfvars public true)
- miss: variables/tfvars-overrides-default/main.tf:10 (tfvars db_public true)

trivy-fs:
- miss: databases/rds-var-tfvars-override/main.tf:5 (tfvars public true)
- miss: variables/tfvars-overrides-default/main.tf:10 (tfvars db_public true)

### redshift-publicly-accessible (block; 4 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 4 | 0 | 0 |
| trivy-config | 0 | 4 | 0 | 0 |
| trivy-fs | 0 | 4 | 0 | 0 |
| checkov | 4 | 0 | 0 | 0 |

vorda:
- miss: discovery/json-tfvars-inputs/main.tf:15 (terraform.tfvars.json sets public true)
- miss: databases/redshift-private-encrypted/main.tf:32 (missing, default varies by version)
- miss: databases/redshift-vars/main.tf:21 (true)
- miss: databases/redshift-warehouse-public/main.tf:11 (true)

trivy-config:
- miss: discovery/json-tfvars-inputs/main.tf:15 (terraform.tfvars.json sets public true)
- miss: databases/redshift-private-encrypted/main.tf:32 (missing, default varies by version)
- miss: databases/redshift-vars/main.tf:21 (true)
- miss: databases/redshift-warehouse-public/main.tf:11 (true)

trivy-fs:
- miss: discovery/json-tfvars-inputs/main.tf:15 (terraform.tfvars.json sets public true)
- miss: databases/redshift-private-encrypted/main.tf:32 (missing, default varies by version)
- miss: databases/redshift-vars/main.tf:21 (true)
- miss: databases/redshift-warehouse-public/main.tf:11 (true)

### eks-public-endpoint-open (block; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 1 | 0 |
| trivy-fs | 2 | 0 | 1 | 0 |
| checkov | 2 | 0 | 1 | 0 |

vorda:
- miss: edge/eks-default-endpoint/main.tf:39 (public default, no cidrs)
- miss: edge/eks-open-cidr/main.tf:10 (public with 0.0.0.0/0)

trivy-config:
- false alarm: edge/eks-restricted-endpoints/main.tf:28 (office cidrs only)

trivy-fs:
- false alarm: edge/eks-restricted-endpoints/main.tf:28 (office cidrs only)

checkov:
- false alarm: edge/eks-restricted-endpoints/main.tf:28 (office cidrs only)

### lambda-url-no-auth (block; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: serverless/lambda-url-org-api/main.tf:21 (authorization NONE)
- miss: serverless/lambda-url-webhook/main.tf:45 (NONE, plainly a webhook receiver)

trivy-config:
- miss: serverless/lambda-url-org-api/main.tf:21 (authorization NONE)
- miss: serverless/lambda-url-webhook/main.tf:45 (NONE, plainly a webhook receiver)

trivy-fs:
- miss: serverless/lambda-url-org-api/main.tf:21 (authorization NONE)
- miss: serverless/lambda-url-webhook/main.tf:45 (NONE, plainly a webhook receiver)

### lambda-permission-public (block; 2 to report, 10 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 2 | 0 | 2 | 0 |

vorda:
- miss: serverless/lambda-shared-invoke/main.tf:18 (principal * unrestricted)
- miss: serverless/lambda-url-webhook/main.tf:55 (principal * no restriction)

trivy-config:
- miss: serverless/lambda-shared-invoke/main.tf:18 (principal * unrestricted)
- miss: serverless/lambda-url-webhook/main.tf:55 (principal * no restriction)

trivy-fs:
- miss: serverless/lambda-shared-invoke/main.tf:18 (principal * unrestricted)
- miss: serverless/lambda-url-webhook/main.tf:55 (principal * no restriction)

checkov:
- false alarm: serverless/lambda-scheduled-jobs/main.tf:49 (source_account var default set)
- false alarm: serverless/lambda-url-org-api/main.tf:28 (principal_org_id set)

### ecr-policy-public (block; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 1 | 0 |
| trivy-fs | 2 | 0 | 1 | 0 |
| checkov | 1 | 1 | 0 | 0 |

vorda:
- miss: serverless/ecr-public-images/main.tf:14 (public pull only, open-source CLI)
- miss: serverless/ecr-registry-scanning/main.tf:27 (principal * ecr:* no condition)

trivy-config:
- false alarm: serverless/ecr-org-shared/main.tf:18 (PrincipalOrgID condition)

trivy-fs:
- false alarm: serverless/ecr-org-shared/main.tf:18 (PrincipalOrgID condition)

checkov:
- miss: serverless/ecr-registry-scanning/main.tf:27 (principal * ecr:* no condition)

### sqs-policy-public (block; 2 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: serverless/sqs-inline-policy/main.tf:16 (AWS * with SecureTransport only)
- miss: serverless/sqs-public-queue/main.tf:17 (principal * no condition)

trivy-config:
- miss: serverless/sqs-inline-policy/main.tf:16 (AWS * with SecureTransport only)
- miss: serverless/sqs-public-queue/main.tf:17 (principal * no condition)

trivy-fs:
- miss: serverless/sqs-inline-policy/main.tf:16 (AWS * with SecureTransport only)
- miss: serverless/sqs-public-queue/main.tf:17 (principal * no condition)

### sns-policy-public (block; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 0 | 2 | 0 | 0 |

vorda:
- miss: serverless/sns-alert-topics/main.tf:6 (AWS * no condition)
- miss: serverless/sns-public-topic/main.tf:10 (Allow principal * no condition; deny stmt ignored)

trivy-config:
- miss: serverless/sns-alert-topics/main.tf:6 (AWS * no condition)
- miss: serverless/sns-public-topic/main.tf:10 (Allow principal * no condition; deny stmt ignored)

trivy-fs:
- miss: serverless/sns-alert-topics/main.tf:6 (AWS * no condition)
- miss: serverless/sns-public-topic/main.tf:10 (Allow principal * no condition; deny stmt ignored)

checkov:
- miss: serverless/sns-alert-topics/main.tf:6 (AWS * no condition)
- miss: serverless/sns-public-topic/main.tf:10 (Allow principal * no condition; deny stmt ignored)

### kms-key-policy-public (block; 2 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 1 | 1 | 0 | 0 |

vorda:
- miss: serverless/kms-key-policy-resource/main.tf:10 (principal AWS * only SecureTransport)
- miss: serverless/kms-shared-key/main.tf:6 (principal * no condition)

trivy-config:
- miss: serverless/kms-key-policy-resource/main.tf:10 (principal AWS * only SecureTransport)
- miss: serverless/kms-shared-key/main.tf:6 (principal * no condition)

trivy-fs:
- miss: serverless/kms-key-policy-resource/main.tf:10 (principal AWS * only SecureTransport)
- miss: serverless/kms-shared-key/main.tf:6 (principal * no condition)

checkov:
- miss: serverless/kms-key-policy-resource/main.tf:10 (principal AWS * only SecureTransport)

### s3-public-access-block-disabled (block; 4 to report, 7 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 4 | 0 | 0 |
| trivy-config | 3 | 1 | 81 | 0 |
| trivy-fs | 3 | 1 | 81 | 0 |
| checkov | 3 | 1 | 1 | 0 |

vorda:
- miss: s3/account-block-disabled/main.tf:6 (account block_public_acls/ignore false)
- miss: s3/partial-block-policy-doc/main.tf:14 (block_public_policy and restrict false, intentional download bucket)
- miss: s3/static-website/main.tf:41 (all four false, plain public website)
- miss: variables/for-each-buckets/main.tf:25 (website entry sets false, for_each known)

trivy-config:
- miss: s3/account-block-disabled/main.tf:6 (account block_public_acls/ignore false)
- false alarm: s3/deny-insecure-transport/main.tf:13 (missing args not explicit false)
- unlabelled finding: discovery/tf-json-config/main.tf.json:10 (AWS-0086)
- unlabelled finding: discovery/tf-json-config/main.tf.json:10 (AWS-0087)
- unlabelled finding: discovery/tf-json-config/main.tf.json:10 (AWS-0091)
- unlabelled finding: discovery/tf-json-config/main.tf.json:10 (AWS-0093)
- unlabelled finding: edge/vpc-module-like/main.tf:70 (AWS-0086)
- unlabelled finding: edge/vpc-module-like/main.tf:70 (AWS-0087)
- unlabelled finding: edge/vpc-module-like/main.tf:70 (AWS-0091)
- unlabelled finding: edge/vpc-module-like/main.tf:70 (AWS-0093)
- unlabelled finding: logging/minimal-trail-defaults/main.tf:5 (AWS-0086)
- unlabelled finding: logging/minimal-trail-defaults/main.tf:5 (AWS-0087)
- unlabelled finding: logging/minimal-trail-defaults/main.tf:5 (AWS-0091)
- unlabelled finding: logging/minimal-trail-defaults/main.tf:5 (AWS-0093)
- unlabelled finding: modules/nested-local-modules/modules/bucket/main.tf:9 (AWS-0086)
- unlabelled finding: modules/nested-local-modules/modules/bucket/main.tf:9 (AWS-0087)
- unlabelled finding: modules/nested-local-modules/modules/bucket/main.tf:9 (AWS-0091)
- unlabelled finding: modules/nested-local-modules/modules/bucket/main.tf:9 (AWS-0093)
- unlabelled finding: s3/account-block-disabled/main.tf:13 (AWS-0086)
- unlabelled finding: s3/account-block-disabled/main.tf:13 (AWS-0087)
- unlabelled finding: s3/account-block-disabled/main.tf:13 (AWS-0091)
- unlabelled finding: s3/account-block-disabled/main.tf:13 (AWS-0093)
- unlabelled finding: s3/account-block-enabled/main.tf:13 (AWS-0086)
- unlabelled finding: s3/account-block-enabled/main.tf:13 (AWS-0087)
- unlabelled finding: s3/account-block-enabled/main.tf:13 (AWS-0091)
- unlabelled finding: s3/account-block-enabled/main.tf:13 (AWS-0093)
- unlabelled finding: s3/acl-grants/main.tf:7 (AWS-0086)
- unlabelled finding: s3/acl-grants/main.tf:49 (AWS-0086)
- unlabelled finding: s3/acl-grants/main.tf:7 (AWS-0087)
- unlabelled finding: s3/acl-grants/main.tf:49 (AWS-0087)
- unlabelled finding: s3/acl-grants/main.tf:7 (AWS-0091)
- unlabelled finding: s3/acl-grants/main.tf:49 (AWS-0091)
- unlabelled finding: s3/acl-grants/main.tf:7 (AWS-0093)
- unlabelled finding: s3/acl-grants/main.tf:49 (AWS-0093)
- unlabelled finding: s3/acl-resource-read-write/main.tf:12 (AWS-0086)
- unlabelled finding: s3/acl-resource-read-write/main.tf:12 (AWS-0087)
- unlabelled finding: s3/acl-resource-read-write/main.tf:12 (AWS-0091)
- unlabelled finding: s3/acl-resource-read-write/main.tf:12 (AWS-0093)
- unlabelled finding: s3/heredoc-any-principal/main.tf:6 (AWS-0086)
- unlabelled finding: s3/heredoc-any-principal/main.tf:6 (AWS-0087)
- unlabelled finding: s3/heredoc-any-principal/main.tf:6 (AWS-0091)
- unlabelled finding: s3/heredoc-any-principal/main.tf:6 (AWS-0093)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:30 (AWS-0086)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:16 (AWS-0086)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:30 (AWS-0087)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:16 (AWS-0087)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:30 (AWS-0091)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:16 (AWS-0091)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:30 (AWS-0093)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:16 (AWS-0093)
- unlabelled finding: s3/org-id-condition/main.tf:10 (AWS-0086)
- unlabelled finding: s3/org-id-condition/main.tf:10 (AWS-0087)
- unlabelled finding: s3/org-id-condition/main.tf:10 (AWS-0091)
- unlabelled finding: s3/org-id-condition/main.tf:10 (AWS-0093)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:6 (AWS-0086)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:26 (AWS-0086)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:6 (AWS-0087)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:26 (AWS-0087)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:6 (AWS-0091)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:26 (AWS-0091)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:6 (AWS-0093)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:26 (AWS-0093)
- unlabelled finding: secrets/provider-static-keys/main.tf:17 (AWS-0086)
- unlabelled finding: secrets/provider-static-keys/main.tf:17 (AWS-0087)
- unlabelled finding: secrets/provider-static-keys/main.tf:17 (AWS-0091)
- unlabelled finding: secrets/provider-static-keys/main.tf:17 (AWS-0093)
- unlabelled finding: serverless/lambda-triggers/main.tf:5 (AWS-0086)
- unlabelled finding: serverless/lambda-triggers/main.tf:5 (AWS-0087)
- unlabelled finding: serverless/lambda-triggers/main.tf:5 (AWS-0091)
- unlabelled finding: serverless/lambda-triggers/main.tf:5 (AWS-0093)
- unlabelled finding: serverless/sqs-s3-notifications/main.tf:5 (AWS-0086)
- unlabelled finding: serverless/sqs-s3-notifications/main.tf:5 (AWS-0087)
- unlabelled finding: serverless/sqs-s3-notifications/main.tf:5 (AWS-0091)
- unlabelled finding: serverless/sqs-s3-notifications/main.tf:5 (AWS-0093)
- unlabelled finding: variables/auto-tfvars-later-wins-safe/main.tf:14 (AWS-0086)
- unlabelled finding: variables/auto-tfvars-later-wins-safe/main.tf:14 (AWS-0087)
- unlabelled finding: variables/auto-tfvars-later-wins-safe/main.tf:14 (AWS-0091)
- unlabelled finding: variables/auto-tfvars-later-wins-safe/main.tf:14 (AWS-0093)
- unlabelled finding: variables/jsonencode-locals/main.tf:41 (AWS-0086)
- unlabelled finding: variables/jsonencode-locals/main.tf:41 (AWS-0087)
- unlabelled finding: variables/jsonencode-locals/main.tf:41 (AWS-0091)
- unlabelled finding: variables/jsonencode-locals/main.tf:41 (AWS-0093)

trivy-fs:
- miss: s3/account-block-disabled/main.tf:6 (account block_public_acls/ignore false)
- false alarm: s3/deny-insecure-transport/main.tf:13 (missing args not explicit false)
- unlabelled finding: discovery/tf-json-config/main.tf.json:10 (AWS-0086)
- unlabelled finding: discovery/tf-json-config/main.tf.json:10 (AWS-0087)
- unlabelled finding: discovery/tf-json-config/main.tf.json:10 (AWS-0091)
- unlabelled finding: discovery/tf-json-config/main.tf.json:10 (AWS-0093)
- unlabelled finding: edge/vpc-module-like/main.tf:70 (AWS-0086)
- unlabelled finding: edge/vpc-module-like/main.tf:70 (AWS-0087)
- unlabelled finding: edge/vpc-module-like/main.tf:70 (AWS-0091)
- unlabelled finding: edge/vpc-module-like/main.tf:70 (AWS-0093)
- unlabelled finding: logging/minimal-trail-defaults/main.tf:5 (AWS-0086)
- unlabelled finding: logging/minimal-trail-defaults/main.tf:5 (AWS-0087)
- unlabelled finding: logging/minimal-trail-defaults/main.tf:5 (AWS-0091)
- unlabelled finding: logging/minimal-trail-defaults/main.tf:5 (AWS-0093)
- unlabelled finding: modules/nested-local-modules/modules/bucket/main.tf:9 (AWS-0086)
- unlabelled finding: modules/nested-local-modules/modules/bucket/main.tf:9 (AWS-0087)
- unlabelled finding: modules/nested-local-modules/modules/bucket/main.tf:9 (AWS-0091)
- unlabelled finding: modules/nested-local-modules/modules/bucket/main.tf:9 (AWS-0093)
- unlabelled finding: s3/account-block-disabled/main.tf:13 (AWS-0086)
- unlabelled finding: s3/account-block-disabled/main.tf:13 (AWS-0087)
- unlabelled finding: s3/account-block-disabled/main.tf:13 (AWS-0091)
- unlabelled finding: s3/account-block-disabled/main.tf:13 (AWS-0093)
- unlabelled finding: s3/account-block-enabled/main.tf:13 (AWS-0086)
- unlabelled finding: s3/account-block-enabled/main.tf:13 (AWS-0087)
- unlabelled finding: s3/account-block-enabled/main.tf:13 (AWS-0091)
- unlabelled finding: s3/account-block-enabled/main.tf:13 (AWS-0093)
- unlabelled finding: s3/acl-grants/main.tf:7 (AWS-0086)
- unlabelled finding: s3/acl-grants/main.tf:49 (AWS-0086)
- unlabelled finding: s3/acl-grants/main.tf:7 (AWS-0087)
- unlabelled finding: s3/acl-grants/main.tf:49 (AWS-0087)
- unlabelled finding: s3/acl-grants/main.tf:7 (AWS-0091)
- unlabelled finding: s3/acl-grants/main.tf:49 (AWS-0091)
- unlabelled finding: s3/acl-grants/main.tf:7 (AWS-0093)
- unlabelled finding: s3/acl-grants/main.tf:49 (AWS-0093)
- unlabelled finding: s3/acl-resource-read-write/main.tf:12 (AWS-0086)
- unlabelled finding: s3/acl-resource-read-write/main.tf:12 (AWS-0087)
- unlabelled finding: s3/acl-resource-read-write/main.tf:12 (AWS-0091)
- unlabelled finding: s3/acl-resource-read-write/main.tf:12 (AWS-0093)
- unlabelled finding: s3/heredoc-any-principal/main.tf:6 (AWS-0086)
- unlabelled finding: s3/heredoc-any-principal/main.tf:6 (AWS-0087)
- unlabelled finding: s3/heredoc-any-principal/main.tf:6 (AWS-0091)
- unlabelled finding: s3/heredoc-any-principal/main.tf:6 (AWS-0093)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:30 (AWS-0086)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:16 (AWS-0086)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:30 (AWS-0087)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:16 (AWS-0087)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:30 (AWS-0091)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:16 (AWS-0091)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:30 (AWS-0093)
- unlabelled finding: s3/legacy-bucket-acl/main.tf:16 (AWS-0093)
- unlabelled finding: s3/org-id-condition/main.tf:10 (AWS-0086)
- unlabelled finding: s3/org-id-condition/main.tf:10 (AWS-0087)
- unlabelled finding: s3/org-id-condition/main.tf:10 (AWS-0091)
- unlabelled finding: s3/org-id-condition/main.tf:10 (AWS-0093)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:6 (AWS-0086)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:26 (AWS-0086)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:6 (AWS-0087)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:26 (AWS-0087)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:6 (AWS-0091)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:26 (AWS-0091)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:6 (AWS-0093)
- unlabelled finding: s3/owner-enforced-and-log-bucket/main.tf:26 (AWS-0093)
- unlabelled finding: secrets/provider-static-keys/main.tf:17 (AWS-0086)
- unlabelled finding: secrets/provider-static-keys/main.tf:17 (AWS-0087)
- unlabelled finding: secrets/provider-static-keys/main.tf:17 (AWS-0091)
- unlabelled finding: secrets/provider-static-keys/main.tf:17 (AWS-0093)
- unlabelled finding: serverless/lambda-triggers/main.tf:5 (AWS-0086)
- unlabelled finding: serverless/lambda-triggers/main.tf:5 (AWS-0087)
- unlabelled finding: serverless/lambda-triggers/main.tf:5 (AWS-0091)
- unlabelled finding: serverless/lambda-triggers/main.tf:5 (AWS-0093)
- unlabelled finding: serverless/sqs-s3-notifications/main.tf:5 (AWS-0086)
- unlabelled finding: serverless/sqs-s3-notifications/main.tf:5 (AWS-0087)
- unlabelled finding: serverless/sqs-s3-notifications/main.tf:5 (AWS-0091)
- unlabelled finding: serverless/sqs-s3-notifications/main.tf:5 (AWS-0093)
- unlabelled finding: variables/auto-tfvars-later-wins-safe/main.tf:14 (AWS-0086)
- unlabelled finding: variables/auto-tfvars-later-wins-safe/main.tf:14 (AWS-0087)
- unlabelled finding: variables/auto-tfvars-later-wins-safe/main.tf:14 (AWS-0091)
- unlabelled finding: variables/auto-tfvars-later-wins-safe/main.tf:14 (AWS-0093)
- unlabelled finding: variables/jsonencode-locals/main.tf:41 (AWS-0086)
- unlabelled finding: variables/jsonencode-locals/main.tf:41 (AWS-0087)
- unlabelled finding: variables/jsonencode-locals/main.tf:41 (AWS-0091)
- unlabelled finding: variables/jsonencode-locals/main.tf:41 (AWS-0093)

checkov:
- miss: s3/account-block-disabled/main.tf:6 (account block_public_acls/ignore false)
- false alarm: s3/deny-insecure-transport/main.tf:13 (missing args not explicit false)

### mq-publicly-accessible (block; 2 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 0 | 0 |
| trivy-fs | 2 | 0 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: databases/mq-brokers/main.tf:32 (true)
- miss: databases/mq-quickstart/main.tf:12 (true)

### dms-publicly-accessible (block; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: databases/dms-replication/main.tf:12 (public true)
- miss: databases/dms-replication/main.tf:39 (auto.tfvars true overrides default)

trivy-config:
- miss: databases/dms-replication/main.tf:12 (public true)
- miss: databases/dms-replication/main.tf:39 (auto.tfvars true overrides default)

trivy-fs:
- miss: databases/dms-replication/main.tf:12 (public true)
- miss: databases/dms-replication/main.tf:39 (auto.tfvars true overrides default)

### db-snapshot-public (block; 2 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 1 | 1 | 0 | 0 |

vorda:
- miss: databases/db-cluster-snapshot-copy/main.tf:11 (var default all)
- miss: databases/db-snapshot-sharing/main.tf:17 (shared all)

trivy-config:
- miss: databases/db-cluster-snapshot-copy/main.tf:11 (var default all)
- miss: databases/db-snapshot-sharing/main.tf:17 (shared all)

trivy-fs:
- miss: databases/db-cluster-snapshot-copy/main.tf:11 (var default all)
- miss: databases/db-snapshot-sharing/main.tf:17 (shared all)

checkov:
- miss: databases/db-cluster-snapshot-copy/main.tf:11 (var default all)

### ami-public (block; 2 to report, 4 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 2 | 0 | 4 | 0 |

vorda:
- miss: databases/ami-pipeline/main.tf:29 (group all)
- miss: databases/ami-sharing/main.tf:34 (group all, intentional community AMI)

trivy-config:
- miss: databases/ami-pipeline/main.tf:29 (group all)
- miss: databases/ami-sharing/main.tf:34 (group all, intentional community AMI)

trivy-fs:
- miss: databases/ami-pipeline/main.tf:29 (group all)
- miss: databases/ami-sharing/main.tf:34 (group all, intentional community AMI)

checkov:
- false alarm: databases/ami-pipeline/main.tf:17 (account ids)
- false alarm: databases/ami-pipeline/main.tf:23 (OU grant)
- false alarm: databases/ami-sharing/main.tf:15 (account id)
- false alarm: databases/ami-sharing/main.tf:21 (org arn)

### iam-wildcard-action (block; 9 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 9 | 0 | 0 |
| trivy-config | 2 | 7 | 0 | 0 |
| trivy-fs | 2 | 7 | 0 | 0 |
| checkov | 0 | 9 | 7 | 0 |

vorda:
- miss: iam/github-oidc-no-sub/main.tf:29 (ecr:* on Resource *)
- miss: iam/policy-from-file/main.tf:6 (sqs:* on * in ingest.json)
- miss: iam/wildcard-service-actions/main.tf:10 (s3:* on *)
- miss: iam/wildcard-service-actions/main.tf:47 (kms:* on *)
- miss: serverless/kms-key-policy-resource/main.tf:10 (kms:* root statement in key policy)
- miss: serverless/kms-key-policy-resource/main.tf:42 (kms:* root statement in key policy)
- miss: serverless/kms-shared-key/main.tf:6 (kms:* root statement in key policy)
- miss: serverless/kms-via-service/main.tf:5 (kms:* root statement in key policy)
- miss: logging/cis-compliant-trail/main.tf:7 (kms:* root statement in key policy)

trivy-config:
- miss: iam/policy-from-file/main.tf:6 (sqs:* on * in ingest.json)
- miss: iam/wildcard-service-actions/main.tf:47 (kms:* on *)
- miss: serverless/kms-key-policy-resource/main.tf:10 (kms:* root statement in key policy)
- miss: serverless/kms-key-policy-resource/main.tf:42 (kms:* root statement in key policy)
- miss: serverless/kms-shared-key/main.tf:6 (kms:* root statement in key policy)
- miss: serverless/kms-via-service/main.tf:5 (kms:* root statement in key policy)
- miss: logging/cis-compliant-trail/main.tf:7 (kms:* root statement in key policy)

trivy-fs:
- miss: iam/policy-from-file/main.tf:6 (sqs:* on * in ingest.json)
- miss: iam/wildcard-service-actions/main.tf:47 (kms:* on *)
- miss: serverless/kms-key-policy-resource/main.tf:10 (kms:* root statement in key policy)
- miss: serverless/kms-key-policy-resource/main.tf:42 (kms:* root statement in key policy)
- miss: serverless/kms-shared-key/main.tf:6 (kms:* root statement in key policy)
- miss: serverless/kms-via-service/main.tf:5 (kms:* root statement in key policy)
- miss: logging/cis-compliant-trail/main.tf:7 (kms:* root statement in key policy)

checkov:
- miss: iam/github-oidc-no-sub/main.tf:29 (ecr:* on Resource *)
- miss: iam/policy-from-file/main.tf:6 (sqs:* on * in ingest.json)
- miss: iam/wildcard-service-actions/main.tf:10 (s3:* on *)
- miss: iam/wildcard-service-actions/main.tf:47 (kms:* on *)
- miss: serverless/kms-key-policy-resource/main.tf:10 (kms:* root statement in key policy)
- miss: serverless/kms-key-policy-resource/main.tf:42 (kms:* root statement in key policy)
- miss: serverless/kms-shared-key/main.tf:6 (kms:* root statement in key policy)
- miss: serverless/kms-via-service/main.tf:5 (kms:* root statement in key policy)
- miss: logging/cis-compliant-trail/main.tf:7 (kms:* root statement in key policy)
- unlabelled finding: iam/admin-heredoc-single-string/main.tf:13 (CKV_AWS_63)
- unlabelled finding: iam/admin-inline-jsonencode/main.tf:22 (CKV_AWS_63)
- unlabelled finding: iam/admin-policy-document/main.tf:15 (CKV_AWS_49)
- unlabelled finding: iam/admin-policy-document/main.tf:24 (CKV_AWS_49)
- unlabelled finding: iam/allow-and-deny-mix/main.tf:6 (CKV_AWS_63)
- unlabelled finding: iam/star-action-narrow-resource/main.tf:6 (CKV_AWS_63)
- unlabelled finding: iam/star-action-narrow-resource/main.tf:34 (CKV_AWS_63)

### iam-privesc-actions (block; 4 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 4 | 0 | 0 |
| trivy-config | 0 | 4 | 0 | 0 |
| trivy-fs | 0 | 4 | 0 | 0 |
| checkov | 2 | 2 | 9 | 0 |

vorda:
- miss: iam/privesc-attach-put/main.tf:6 (AttachRolePolicy, PutRolePolicy on *)
- miss: iam/privesc-policy-versions/main.tf:6 (CreatePolicyVersion on *)
- miss: iam/privesc-policy-versions/main.tf:29 (UpdateLoginProfile on *)
- miss: iam/role-inline-policy-block/main.tf:34 (CreateAccessKey on *)

trivy-config:
- miss: iam/privesc-attach-put/main.tf:6 (AttachRolePolicy, PutRolePolicy on *)
- miss: iam/privesc-policy-versions/main.tf:6 (CreatePolicyVersion on *)
- miss: iam/privesc-policy-versions/main.tf:29 (UpdateLoginProfile on *)
- miss: iam/role-inline-policy-block/main.tf:34 (CreateAccessKey on *)

trivy-fs:
- miss: iam/privesc-attach-put/main.tf:6 (AttachRolePolicy, PutRolePolicy on *)
- miss: iam/privesc-policy-versions/main.tf:6 (CreatePolicyVersion on *)
- miss: iam/privesc-policy-versions/main.tf:29 (UpdateLoginProfile on *)
- miss: iam/role-inline-policy-block/main.tf:34 (CreateAccessKey on *)

checkov:
- miss: iam/privesc-attach-put/main.tf:6 (AttachRolePolicy, PutRolePolicy on *)
- miss: iam/role-inline-policy-block/main.tf:34 (CreateAccessKey on *)
- unlabelled finding: iam/admin-heredoc-single-string/main.tf:13 (CKV_AWS_286)
- unlabelled finding: iam/admin-inline-jsonencode/main.tf:22 (CKV_AWS_286)
- unlabelled finding: iam/admin-not-actions/main.tf:6 (CKV_AWS_110)
- unlabelled finding: iam/admin-policy-document/main.tf:15 (CKV_AWS_110)
- unlabelled finding: iam/allow-and-deny-mix/main.tf:6 (CKV_AWS_286)
- unlabelled finding: iam/full-iam-jsonencode/main.tf:6 (CKV_AWS_286)
- unlabelled finding: iam/full-iam-narrow-path/main.tf:21 (CKV_AWS_110)
- unlabelled finding: iam/passrole-any-resource/main.tf:6 (CKV_AWS_286)
- unlabelled finding: iam/star-action-narrow-resource/main.tf:34 (CKV_AWS_286)

### lambda-permission-no-source-arn (block; 3 to report, 5 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 3 | 0 | 0 | 0 |
| trivy-fs | 3 | 0 | 0 | 0 |
| checkov | 2 | 1 | 0 | 0 |

vorda:
- miss: serverless/lambda-scheduled-jobs/main.tf:29 (events principal no source_arn)
- miss: serverless/lambda-shared-invoke/main.tf:26 (s3 with source_account only)
- miss: serverless/lambda-triggers/main.tf:52 (sns, neither source_arn nor account)

checkov:
- miss: serverless/lambda-shared-invoke/main.tf:26 (s3 with source_account only)

### ebs-volume-unencrypted (block; 3 to report, 5 not to report, 1 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 3 | 0 | 2 | 1 |
| trivy-fs | 3 | 0 | 2 | 1 |
| checkov | 3 | 0 | 1 | 0 |

vorda:
- miss: compute/ebs-snapshot-and-var/main.tf:28 (encrypted missing, restored from snapshot)
- miss: compute/ebs-volumes-mixed/main.tf:17 (encrypted false)
- miss: compute/ebs-volumes-mixed/main.tf:28 (encrypted missing)

trivy-config:
- false alarm: compute/ebs-default-encryption/main.tf:14 (encryption by default enabled)
- unlabelled finding: variables/count-from-tfvars/main.tf:30 (AWS-0026)

trivy-fs:
- false alarm: compute/ebs-default-encryption/main.tf:14 (encryption by default enabled)
- unlabelled finding: variables/count-from-tfvars/main.tf:30 (AWS-0026)

checkov:
- false alarm: compute/ebs-default-encryption/main.tf:14 (encryption by default enabled)

### instance-volume-unencrypted (block; 3 to report, 13 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 2 | 1 | 0 | 0 |
| trivy-fs | 2 | 1 | 0 | 0 |
| checkov | 2 | 1 | 0 | 0 |

vorda:
- miss: compute/imds-missing-block/main.tf:6 (no root_block_device declared)
- miss: compute/launch-configuration-legacy/main.tf:6 (ebs device encrypted false, root missing)
- miss: compute/launch-template-asg/main.tf:5 (second mapping encrypted false)

trivy-config:
- miss: compute/launch-template-asg/main.tf:5 (second mapping encrypted false)

trivy-fs:
- miss: compute/launch-template-asg/main.tf:5 (second mapping encrypted false)

checkov:
- miss: compute/launch-template-asg/main.tf:5 (second mapping encrypted false)

### rds-unencrypted (block; 3 to report, 16 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 2 | 1 | 4 | 0 |
| trivy-fs | 2 | 1 | 4 | 0 |
| checkov | 2 | 1 | 2 | 0 |

vorda:
- miss: databases/rds-mysql-public/main.tf:11 (storage_encrypted missing)
- miss: databases/rds-var-tfvars-override/main.tf:5 (tfvars encrypted false)
- miss: variables/conditional-encryption/main.tf:19 (env dev so is_prod false)

trivy-config:
- false alarm: secrets/db-password-in-tfvars/main.tf:5 (storage_encrypted true)
- false alarm: secrets/rds-with-secrets-manager/main.tf:59 (storage_encrypted true)
- false alarm: databases/aurora-cluster/main.tf:5 (storage_encrypted true)
- false alarm: databases/aurora-cluster/main.tf:40 (restored from snapshot inherits)
- miss: databases/rds-var-tfvars-override/main.tf:5 (tfvars encrypted false)

trivy-fs:
- false alarm: secrets/db-password-in-tfvars/main.tf:5 (storage_encrypted true)
- false alarm: secrets/rds-with-secrets-manager/main.tf:59 (storage_encrypted true)
- false alarm: databases/aurora-cluster/main.tf:5 (storage_encrypted true)
- false alarm: databases/aurora-cluster/main.tf:40 (restored from snapshot inherits)
- miss: databases/rds-var-tfvars-override/main.tf:5 (tfvars encrypted false)

checkov:
- false alarm: databases/aurora-cluster/main.tf:40 (restored from snapshot inherits)
- false alarm: databases/rds-postgres-stack/main.tf:81 (replica inherits)
- miss: variables/conditional-encryption/main.tf:19 (env dev so is_prod false)

### efs-unencrypted (block; 3 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 2 | 1 | 1 | 0 |
| trivy-fs | 2 | 1 | 1 | 0 |
| checkov | 2 | 1 | 0 | 0 |

vorda:
- miss: compute/efs-shared-storage/main.tf:27 (encrypted missing)
- miss: compute/efs-tfvars/main.tf:24 (encrypted false)
- miss: variables/conditional-encryption/main.tf:29 (cond resolves false)

trivy-config:
- false alarm: compute/efs-tfvars/main.tf:15 (tfvars sets encrypted true)
- miss: variables/conditional-encryption/main.tf:29 (cond resolves false)

trivy-fs:
- false alarm: compute/efs-tfvars/main.tf:15 (tfvars sets encrypted true)
- miss: variables/conditional-encryption/main.tf:29 (cond resolves false)

checkov:
- miss: variables/conditional-encryption/main.tf:29 (cond resolves false)

### elasticache-at-rest-unencrypted (block; 2 to report, 4 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 0 | 0 |
| trivy-fs | 2 | 0 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: databases/elasticache-mixed/main.tf:21 (at rest false)
- miss: databases/elasticache-redis-plain/main.tf:11 (missing)

### elasticache-transit-unencrypted (block; 2 to report, 4 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 0 | 0 |
| trivy-fs | 2 | 0 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: databases/elasticache-mixed/main.tf:10 (transit false)
- miss: databases/elasticache-redis-plain/main.tf:11 (false)

### redshift-unencrypted (block; 4 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 4 | 0 | 0 |
| trivy-config | 4 | 0 | 2 | 0 |
| trivy-fs | 4 | 0 | 2 | 0 |
| checkov | 4 | 0 | 0 | 0 |

vorda:
- miss: discovery/json-tfvars-inputs/main.tf:15 (auto.tfvars.json sets encrypted false)
- miss: databases/redshift-private-encrypted/main.tf:32 (missing, default varies)
- miss: databases/redshift-vars/main.tf:5 (tfvars false)
- miss: databases/redshift-warehouse-public/main.tf:11 (encrypted false)

trivy-config:
- false alarm: secrets/rds-with-secrets-manager/main.tf:80 (encrypted true)
- false alarm: databases/redshift-vars/main.tf:21 (encrypted true)

trivy-fs:
- false alarm: secrets/rds-with-secrets-manager/main.tf:80 (encrypted true)
- false alarm: databases/redshift-vars/main.tf:21 (encrypted true)

### opensearch-at-rest-unencrypted (block; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 0 | 0 |
| trivy-fs | 2 | 0 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: databases/opensearch-domains/main.tf:71 (missing)
- miss: databases/opensearch-logs-domain/main.tf:7 (enabled false)

### opensearch-transit-unencrypted (block; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 1 | 0 |
| trivy-fs | 2 | 0 | 1 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: databases/opensearch-domains/main.tf:71 (no n2n)
- miss: databases/opensearch-logs-domain/main.tf:7 (enforce_https false)

trivy-config:
- false alarm: databases/opensearch-domains/main.tf:48 (n2n true, enforce_https default)

trivy-fs:
- false alarm: databases/opensearch-domains/main.tf:48 (n2n true, enforce_https default)

### dax-unencrypted (block; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 0 | 0 |
| trivy-fs | 2 | 0 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: databases/dax-clusters/main.tf:29 (no sse block)
- miss: databases/dax-clusters/main.tf:37 (enabled false)

### msk-transit-plaintext (block; 3 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 2 | 1 | 1 | 0 |
| trivy-fs | 2 | 1 | 1 | 0 |
| checkov | 3 | 0 | 1 | 0 |

vorda:
- miss: databases/msk-migration/main.tf:14 (TLS_PLAINTEXT)
- miss: databases/msk-migration/main.tf:32 (PLAINTEXT)
- miss: databases/msk-migration/main.tf:52 (in_cluster false)

trivy-config:
- false alarm: databases/msk-cluster-tls/main.tf:44 (missing block defaults ok)
- miss: databases/msk-migration/main.tf:52 (in_cluster false)

trivy-fs:
- false alarm: databases/msk-cluster-tls/main.tf:44 (missing block defaults ok)
- miss: databases/msk-migration/main.tf:52 (in_cluster false)

checkov:
- false alarm: databases/msk-cluster-tls/main.tf:44 (missing block defaults ok)

### cloudtrail-logging-disabled (block; 2 to report, 11 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: logging/trail-logging-disabled/main.tf:11 (enable_logging false)
- miss: logging/trail-logging-from-tfvars/main.tf:16 (tfvars false)

trivy-config:
- miss: logging/trail-logging-disabled/main.tf:11 (enable_logging false)
- miss: logging/trail-logging-from-tfvars/main.tf:16 (tfvars false)

trivy-fs:
- miss: logging/trail-logging-disabled/main.tf:11 (enable_logging false)
- miss: logging/trail-logging-from-tfvars/main.tf:16 (tfvars false)

### cloudtrail-log-validation-off (block; 3 to report, 11 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 3 | 0 | 0 | 0 |
| trivy-fs | 3 | 0 | 0 | 0 |
| checkov | 3 | 0 | 0 | 0 |

vorda:
- miss: logging/minimal-trail-defaults/main.tf:11 (missing)
- miss: logging/trail-validation-off/main.tf:11 (validation false)
- miss: logging/two-trails-mixed/main.tf:18 (missing)

### lb-http-listener-no-redirect (block; 3 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 3 | 0 | 0 | 0 |
| trivy-fs | 3 | 0 | 0 | 0 |
| checkov | 3 | 0 | 1 | 0 |

vorda:
- miss: edge/alb-http-forward/main.tf:58 (HTTP forward, internet-facing)
- miss: edge/alb-legacy-alias/main.tf:29 (HTTP fixed-response)
- miss: edge/internal-alb-http/main.tf:25 (internal ALB HTTP forward)

checkov:
- unlabelled finding: edge/nlb-tcp-tls/main.tf:10 (CKV2_AWS_20)

### lb-outdated-tls-policy (block; 3 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 3 | 0 | 0 | 0 |
| trivy-fs | 3 | 0 | 0 | 0 |
| checkov | 2 | 1 | 3 | 0 |

vorda:
- miss: edge/alb-legacy-alias/main.tf:12 (TLS-1-1-2017-01)
- miss: edge/alb-old-tls-policy/main.tf:28 (2016-08)
- miss: edge/internal-alb-http/main.tf:36 (TLS13-1-1-2021-06)

checkov:
- miss: edge/internal-alb-http/main.tf:36 (TLS13-1-1-2021-06)
- unlabelled finding: edge/alb-http-forward/main.tf:58 (CKV_AWS_103)
- unlabelled finding: edge/alb-legacy-alias/main.tf:29 (CKV_AWS_103)
- unlabelled finding: edge/internal-alb-http/main.tf:25 (CKV_AWS_103)

### cloudfront-http-allowed (block; 2 to report, 4 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 0 | 0 |
| trivy-fs | 2 | 0 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: edge/cloudfront-allow-all/main.tf:6 (allow-all default behavior)
- miss: edge/cloudfront-ordered-behavior/main.tf:10 (allow-all in ordered behavior)

### nacl-admin-or-all-ports-open-to-internet (block; 3 to report, 5 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 2 | 1 | 2 | 0 |
| trivy-fs | 2 | 1 | 2 | 0 |
| checkov | 3 | 0 | 1 | 0 |

vorda:
- miss: edge/nacl-inline/main.tf:11 (inline all-ports ingress open)
- miss: edge/nacl-inline/main.tf:80 (rdp from ::/0)
- miss: edge/nacl-rule-resources/main.tf:35 (ssh from 0.0.0.0/0)

trivy-config:
- miss: edge/nacl-inline/main.tf:11 (inline all-ports ingress open)
- false alarm: edge/nacl-rule-resources/main.tf:57 (ephemeral 1024-65535)
- false alarm: edge/nacl-rule-resources/main.tf:68 (egress)

trivy-fs:
- miss: edge/nacl-inline/main.tf:11 (inline all-ports ingress open)
- false alarm: edge/nacl-rule-resources/main.tf:57 (ephemeral 1024-65535)
- false alarm: edge/nacl-rule-resources/main.tf:68 (egress)

checkov:
- false alarm: edge/nacl-rule-resources/main.tf:57 (ephemeral 1024-65535)

### ecs-task-privileged (block; 3 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 0 | 3 | 0 | 0 |
| trivy-fs | 0 | 3 | 0 | 0 |
| checkov | 0 | 3 | 0 | 0 |

vorda:
- miss: compute/ecs-service-jsonencode/main.tf:51 (privileged true)
- miss: compute/ecs-task-heredoc/main.tf:5 (heredoc privileged true)
- miss: compute/ecs-task-heredoc/main.tf:57 (file() JSON has privileged true)

trivy-config:
- miss: compute/ecs-service-jsonencode/main.tf:51 (privileged true)
- miss: compute/ecs-task-heredoc/main.tf:5 (heredoc privileged true)
- miss: compute/ecs-task-heredoc/main.tf:57 (file() JSON has privileged true)

trivy-fs:
- miss: compute/ecs-service-jsonencode/main.tf:51 (privileged true)
- miss: compute/ecs-task-heredoc/main.tf:5 (heredoc privileged true)
- miss: compute/ecs-task-heredoc/main.tf:57 (file() JSON has privileged true)

checkov:
- miss: compute/ecs-service-jsonencode/main.tf:51 (privileged true)
- miss: compute/ecs-task-heredoc/main.tf:5 (heredoc privileged true)
- miss: compute/ecs-task-heredoc/main.tf:57 (file() JSON has privileged true)

### default-sg-allows-traffic (block; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 0 | 2 | 2 | 0 |

vorda:
- miss: edge/default-sg-with-rules/main.tf:21 (self-only ingress plus egress)
- miss: edge/vpc-module-like/main.tf:91 (ssh from anywhere)

trivy-config:
- miss: edge/default-sg-with-rules/main.tf:21 (self-only ingress plus egress)
- miss: edge/vpc-module-like/main.tf:91 (ssh from anywhere)

trivy-fs:
- miss: edge/default-sg-with-rules/main.tf:21 (self-only ingress plus egress)
- miss: edge/vpc-module-like/main.tf:91 (ssh from anywhere)

checkov:
- miss: edge/default-sg-with-rules/main.tf:21 (self-only ingress plus egress)
- miss: edge/vpc-module-like/main.tf:91 (ssh from anywhere)
- unlabelled finding: edge/default-sg-with-rules/main.tf:5 (CKV2_AWS_12)
- unlabelled finding: edge/vpc-module-like/main.tf:86 (CKV2_AWS_12)

### cloudtrail-not-multi-region (block; 3 to report, 11 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 3 | 0 | 0 | 0 |
| trivy-fs | 3 | 0 | 0 | 0 |
| checkov | 3 | 0 | 0 | 0 |

vorda:
- miss: logging/minimal-trail-defaults/main.tf:11 (missing)
- miss: logging/org-and-regional-trail/main.tf:21 (multi false, deliberate)
- miss: logging/trail-kms-reference/main.tf:17 (missing, deliberate regional)

### cloudtrail-no-kms (block; 2 to report, 12 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 0 | 0 |
| trivy-fs | 2 | 0 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: logging/minimal-trail-defaults/main.tf:11 (missing)
- miss: logging/two-trails-mixed/main.tf:18 (no kms)

### kms-rotation-off (block; 2 to report, 14 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 2 | 0 |
| trivy-fs | 2 | 0 | 2 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: serverless/kms-key-policy-resource/main.tf:5 (rotation false)
- miss: serverless/kms-shared-key/main.tf:6 (missing)

trivy-config:
- false alarm: serverless/kms-key-policy-resource/main.tf:70 (HMAC key)
- false alarm: variables/lookup-locals-chain/main.tf:45 (local resolves true)

trivy-fs:
- false alarm: serverless/kms-key-policy-resource/main.tf:70 (HMAC key)
- false alarm: variables/lookup-locals-chain/main.tf:45 (local resolves true)

### sns-unencrypted (block; 2 to report, 5 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 0 | 0 |
| trivy-fs | 2 | 0 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: serverless/sns-alert-topics/main.tf:6 (no kms key)
- miss: serverless/sns-public-topic/main.tf:5 (no kms key)

### sqs-unencrypted (block; 2 to report, 5 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 5 | 0 |
| trivy-fs | 2 | 0 | 5 | 0 |
| checkov | 2 | 0 | 5 | 0 |

vorda:
- miss: serverless/sqs-inline-policy/main.tf:10 (sse false, no kms)
- miss: serverless/sqs-public-queue/main.tf:5 (sse false, no kms)

trivy-config:
- false alarm: serverless/sns-sqs-fanout/main.tf:36 (default SSE-SQS)
- false alarm: serverless/sqs-s3-notifications/main.tf:9 (default SSE-SQS)
- unlabelled finding: secrets/provider-var-no-default/main.tf:19 (AWS-0096)
- unlabelled finding: secrets/provider-var-no-default/main.tf:24 (AWS-0096)
- unlabelled finding: variables/jsonencode-locals/main.tf:54 (AWS-0096)

trivy-fs:
- false alarm: serverless/sns-sqs-fanout/main.tf:36 (default SSE-SQS)
- false alarm: serverless/sqs-s3-notifications/main.tf:9 (default SSE-SQS)
- unlabelled finding: secrets/provider-var-no-default/main.tf:19 (AWS-0096)
- unlabelled finding: secrets/provider-var-no-default/main.tf:24 (AWS-0096)
- unlabelled finding: variables/jsonencode-locals/main.tf:54 (AWS-0096)

checkov:
- false alarm: serverless/sns-sqs-fanout/main.tf:36 (default SSE-SQS)
- false alarm: serverless/sqs-s3-notifications/main.tf:9 (default SSE-SQS)
- unlabelled finding: secrets/provider-var-no-default/main.tf:19 (CKV_AWS_27)
- unlabelled finding: secrets/provider-var-no-default/main.tf:24 (CKV_AWS_27)
- unlabelled finding: variables/jsonencode-locals/main.tf:54 (CKV_AWS_27)

### cloudfront-outdated-tls (block; 3 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 2 | 1 | 1 | 0 |
| trivy-fs | 2 | 1 | 1 | 0 |
| checkov | 3 | 0 | 0 | 0 |

vorda:
- miss: edge/cloudfront-allow-all/main.tf:6 (default cloudfront certificate)
- miss: edge/cloudfront-tls-versions/main.tf:11 (TLSv1 custom cert)
- miss: edge/cloudfront-tls-versions/main.tf:83 (TLSv1.1_2016 iam cert)

trivy-config:
- miss: edge/cloudfront-allow-all/main.tf:6 (default cloudfront certificate)
- false alarm: edge/cloudfront-tls-versions/main.tf:47 (TLSv1.2_2019)

trivy-fs:
- miss: edge/cloudfront-allow-all/main.tf:6 (default cloudfront certificate)
- false alarm: edge/cloudfront-tls-versions/main.tf:47 (TLSv1.2_2019)

### ecr-mutable-tags (block; 3 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 3 | 0 | 0 |
| trivy-config | 3 | 0 | 0 | 0 |
| trivy-fs | 3 | 0 | 0 | 0 |
| checkov | 3 | 0 | 0 | 0 |

vorda:
- miss: serverless/ecr-public-images/main.tf:6 (default MUTABLE)
- miss: serverless/ecr-registry-scanning/main.tf:18 (MUTABLE)
- miss: serverless/ecr-service-repos/main.tf:25 (missing)

### ecr-scan-on-push-off (block; 2 to report, 4 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 1 | 0 |
| trivy-fs | 2 | 0 | 1 | 0 |
| checkov | 2 | 0 | 1 | 0 |

vorda:
- miss: serverless/ecr-public-images/main.tf:6 (no scanning config)
- miss: serverless/ecr-service-repos/main.tf:10 (scan_on_push false, for_each known)

trivy-config:
- false alarm: serverless/ecr-registry-scanning/main.tf:18 (registry scanning config in root)

trivy-fs:
- false alarm: serverless/ecr-registry-scanning/main.tf:18 (registry scanning config in root)

checkov:
- false alarm: serverless/ecr-registry-scanning/main.tf:18 (registry scanning config in root)

### vpc-no-flow-logs (block; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 2 | 0 | 0 |
| trivy-config | 2 | 0 | 0 | 0 |
| trivy-fs | 2 | 0 | 0 | 0 |
| checkov | 2 | 0 | 0 | 0 |

vorda:
- miss: edge/default-sg-with-rules/main.tf:5 (no flow log)
- miss: edge/vpc-module-like/main.tf:86 (shared vpc no flow log)

### By strength tier (all scored families)

| Tool | must-report hits | debatable hits | hygiene hits | False alarms on labels | Unlabelled findings |
|---|---|---|---|---|---|
| vorda | 0 of 161 | 0 of 31 | 0 of 21 | 0 | 0 |
| trivy-config | 72 of 161 | 15 of 31 | 20 of 21 | 27 | 86 |
| trivy-fs | 72 of 161 | 15 of 31 | 20 of 21 | 28 | 86 |
| checkov | 103 of 161 | 21 of 31 | 20 of 21 | 21 | 34 |

### Rules with no taxonomy family (not scored)

- vorda: none
- trivy-config: AWS-0010 6, AWS-0011 6, AWS-0017 4, AWS-0020 3, AWS-0021 1, AWS-0022 3, AWS-0024 4, AWS-0027 10, AWS-0033 7, AWS-0038 17, AWS-0039 3, AWS-0042 4, AWS-0052 4, AWS-0053 5, AWS-0066 11, AWS-0070 5, AWS-0071 4, AWS-0074 5, AWS-0075 1, AWS-0077 16, AWS-0089 29, AWS-0090 28, AWS-0094 20, AWS-0098 5, AWS-0099 14, AWS-0104 20, AWS-0123 5, AWS-0124 33, AWS-0126 3, AWS-0127 6, AWS-0128 1, AWS-0132 29, AWS-0133 16, AWS-0136 4, AWS-0143 2, AWS-0162 13, AWS-0163 2, AWS-0164 2, AWS-0176 13, AWS-0177 12, AWS-0179 4, AWS-0320 1, AWS-0343 5
- trivy-fs: AWS-0010 6, AWS-0011 6, AWS-0017 4, AWS-0020 3, AWS-0021 1, AWS-0022 3, AWS-0024 4, AWS-0027 10, AWS-0033 7, AWS-0038 17, AWS-0039 3, AWS-0042 4, AWS-0052 4, AWS-0053 5, AWS-0066 11, AWS-0070 5, AWS-0071 4, AWS-0074 5, AWS-0075 1, AWS-0077 16, AWS-0089 29, AWS-0090 28, AWS-0094 20, AWS-0098 5, AWS-0099 14, AWS-0104 20, AWS-0123 5, AWS-0124 33, AWS-0126 3, AWS-0127 6, AWS-0128 1, AWS-0132 29, AWS-0133 16, AWS-0136 4, AWS-0143 2, AWS-0162 13, AWS-0163 2, AWS-0164 2, AWS-0176 13, AWS-0177 12, AWS-0179 4, AWS-0320 1, AWS-0343 5, secret:aws-access-key-id 5, secret:aws-secret-access-key 3
- checkov: CKV2_AWS_1 4, CKV2_AWS_10 15, CKV2_AWS_19 1, CKV2_AWS_27 4, CKV2_AWS_28 4, CKV2_AWS_30 9, CKV2_AWS_32 6, CKV2_AWS_41 11, CKV2_AWS_42 1, CKV2_AWS_47 6, CKV2_AWS_5 35, CKV2_AWS_50 4, CKV2_AWS_52 3, CKV2_AWS_57 5, CKV2_AWS_58 1, CKV2_AWS_59 3, CKV2_AWS_6 27, CKV2_AWS_60 14, CKV2_AWS_61 31, CKV2_AWS_62 30, CKV2_AWS_64 11, CKV2_AWS_65 9, CKV2_AWS_8 5, CKV_AWS_101 1, CKV_AWS_107 4, CKV_AWS_108 2, CKV_AWS_109 7, CKV_AWS_111 5, CKV_AWS_115 11, CKV_AWS_116 11, CKV_AWS_117 11, CKV_AWS_118 16, CKV_AWS_126 11, CKV_AWS_129 14, CKV_AWS_130 1, CKV_AWS_131 4, CKV_AWS_134 1, CKV_AWS_135 11, CKV_AWS_136 6, CKV_AWS_137 3, CKV_AWS_139 5, CKV_AWS_142 6, CKV_AWS_144 32, CKV_AWS_145 32, CKV_AWS_146 2, CKV_AWS_149 5, CKV_AWS_150 6, CKV_AWS_153 2, CKV_AWS_154 6, CKV_AWS_157 13, CKV_AWS_158 4, CKV_AWS_161 13, CKV_AWS_162 5, CKV_AWS_173 5, CKV_AWS_18 30, CKV_AWS_182 3, CKV_AWS_184 5, CKV_AWS_189 9, CKV_AWS_191 5, CKV_AWS_197 4, CKV_AWS_207 5, CKV_AWS_209 5, CKV_AWS_21 29, CKV_AWS_212 4, CKV_AWS_222 4, CKV_AWS_226 16, CKV_AWS_228 3, CKV_AWS_23 35, CKV_AWS_235 1, CKV_AWS_236 2, CKV_AWS_237 1, CKV_AWS_239 3, CKV_AWS_247 3, CKV_AWS_248 3, CKV_AWS_252 14, CKV_AWS_260 4, CKV_AWS_261 3, CKV_AWS_272 11, CKV_AWS_273 2, CKV_AWS_283 3, CKV_AWS_287 7, CKV_AWS_288 6, CKV_AWS_289 11, CKV_AWS_290 9, CKV_AWS_293 12, CKV_AWS_300 1, CKV_AWS_305 5, CKV_AWS_31 4, CKV_AWS_310 6, CKV_AWS_313 5, CKV_AWS_315 1, CKV_AWS_317 4, CKV_AWS_318 3, CKV_AWS_321 6, CKV_AWS_323 2, CKV_AWS_324 5, CKV_AWS_325 1, CKV_AWS_326 1, CKV_AWS_327 5, CKV_AWS_329 1, CKV_AWS_336 6, CKV_AWS_337 1, CKV_AWS_338 4, CKV_AWS_341 1, CKV_AWS_347 1, CKV_AWS_353 16, CKV_AWS_355 13, CKV_AWS_356 7, CKV_AWS_360 2, CKV_AWS_361 1, CKV_AWS_362 1, CKV_AWS_363 1, CKV_AWS_37 4, CKV_AWS_374 5, CKV_AWS_378 2, CKV_AWS_382 13, CKV_AWS_391 1, CKV_AWS_40 3, CKV_AWS_48 4, CKV_AWS_50 11, CKV_AWS_58 3, CKV_AWS_61 5, CKV_AWS_68 6, CKV_AWS_71 7, CKV_AWS_74 1, CKV_AWS_80 5, CKV_AWS_84 4, CKV_AWS_85 3, CKV_AWS_86 6, CKV_AWS_88 1, CKV_AWS_91 6, CKV_SECRET_2 3, CKV_SECRET_6 1, CKV_TF_1 4

### Runs and leaks

- vorda: exit 2
- trivy-config: exit 0
- trivy-fs: exit 0
- checkov: exit 1
- vorda: planted credential values printed 0 times
- trivy-config: planted credential values printed 2 times
- trivy-fs: planted credential values printed 6 times
- checkov: planted credential values printed 6 times

## Real Terraform (unlabelled)

Files with any finding: vorda 0, trivy-config 29, trivy-fs 29, checkov 84

| Family | vorda | trivy-config | trivy-fs | checkov |
|---|---|---|---|---|
| (no family) | 0 | 136 | 138 | 542 |
| cloudtrail-log-validation-off | 0 | 1 | 1 | 0 |
| cloudtrail-no-kms | 0 | 1 | 1 | 1 |
| cloudtrail-not-multi-region | 0 | 1 | 1 | 0 |
| default-sg-allows-traffic | 0 | 0 | 0 | 6 |
| ebs-volume-unencrypted | 0 | 1 | 1 | 14 |
| ecr-mutable-tags | 0 | 1 | 1 | 1 |
| ecr-scan-on-push-off | 0 | 1 | 1 | 1 |
| eks-public-endpoint-open | 0 | 2 | 2 | 2 |
| elasticache-at-rest-unencrypted | 0 | 2 | 2 | 1 |
| elasticache-transit-unencrypted | 0 | 1 | 1 | 1 |
| iam-privesc-actions | 0 | 0 | 0 | 1 |
| iam-wildcard-action | 0 | 1 | 1 | 0 |
| imdsv1-allowed | 0 | 6 | 6 | 6 |
| instance-volume-unencrypted | 0 | 10 | 10 | 8 |
| kms-rotation-off | 0 | 2 | 2 | 2 |
| lb-http-listener-no-redirect | 0 | 1 | 1 | 3 |
| lb-outdated-tls-policy | 0 | 0 | 0 | 3 |
| nacl-admin-or-all-ports-open-to-internet | 0 | 2 | 2 | 0 |
| opensearch-at-rest-unencrypted | 0 | 1 | 1 | 1 |
| opensearch-transit-unencrypted | 0 | 2 | 2 | 0 |
| plaintext-secret-in-environment | 0 | 0 | 0 | 1 |
| provider-hardcoded-credentials | 0 | 0 | 0 | 1 |
| rds-publicly-accessible | 0 | 1 | 1 | 1 |
| rds-unencrypted | 0 | 14 | 14 | 13 |
| s3-public-access-block-disabled | 0 | 64 | 64 | 0 |
| sg-admin-port-open-to-internet | 0 | 1 | 1 | 1 |
| sns-unencrypted | 0 | 2 | 2 | 2 |
| user-data-secrets | 0 | 1 | 1 | 1 |
| vpc-no-flow-logs | 0 | 7 | 7 | 5 |

Places found by one tool and by neither other tool's rules of that family (a place is a file and
line for `line` families, a file for `stage`, `object`, `block` and `file` families):

- only vorda: none
- only trivy-fs: cloudtrail-log-validation-off 1, cloudtrail-not-multi-region 1, iam-wildcard-action 1, instance-volume-unencrypted 1, nacl-admin-or-all-ports-open-to-internet 1, opensearch-transit-unencrypted 1, s3-public-access-block-disabled 3
- only checkov: default-sg-allows-traffic 4, ebs-volume-unencrypted 1, iam-privesc-actions 1, lb-outdated-tls-policy 1, plaintext-secret-in-environment 1, provider-hardcoded-credentials 1

Inline ignore comments in the real files: trivy:ignore 0, checkov:skip 0
Vorda errors: 0, skipped files: 0, unchecked values: 0
- vorda: exit 2
- trivy-config: exit 0
- trivy-fs: exit 0
- checkov: exit 1

## What the misses and false alarms are

- No mapped rule of either tool reports `sg-database-port-open-to-internet` (8 labels), `hardcoded-db-password` (8), `ecs-task-privileged` (3; Checkov has `CKV_AWS_334` for it, but it did not fire on container definitions built with `jsonencode`, a heredoc, or `file()`), or `sns-policy-public` (2; Checkov's `CKV_AWS_283` does fire on the public topic, but it is not mapped because its condition spans several policy families). For `cloudtrail-logging-disabled`, Checkov's `CKV_AWS_251` hits 2 of 2 and Trivy hits 0 of 2.
- Trivy has no IAM policy content checks: `iam-admin-policy` is 0 of 8, `iam-admin-managed-policy-attached` is 0 of 5, `iam-role-trust-public` is 0 of 3, and `iam-full-iam-access` is 0 of 2. It also has no check for public S3 bucket policies (0 of 4), public SQS queue, SNS topic or KMS key policies, public Redshift (0 of 4), public DMS (0 of 2), Lambda function URLs without auth (0 of 2), public Lambda permissions (0 of 2), public DB snapshots, or public AMIs. Checkov covers most of these, such as `iam-admin-policy` (6 of 8), `iam-admin-managed-policy-attached` (5 of 5), and `redshift-publicly-accessible` (4 of 4).
- Trivy over-reports `s3-public-access-block-disabled` with 81 findings that match no label to report. It fires its four public-access-block checks on every bucket with no `aws_s3_bucket_public_access_block` resource, while the taxonomy only counts a block that is explicitly set to false. On the real set Trivy gives 64 such findings and Checkov gives 0.
- Checkov flags only a bare `*` action, so it scores 0 of 9 on `iam-wildcard-action` (service wildcards such as `s3:*`, `ecr:*`, `kms:*`), while Trivy hits 2 of 9 using only its S3 check. Of Checkov's 7 findings in that family, 5 sit on statements the labels count as `iam-admin-policy`; all 7 score as false alarms because they match no `iam-wildcard-action` label to report. Its privilege-escalation checks (`CKV_AWS_286`, `CKV_AWS_110`) hit 2 of 4 with 9 findings that match no label.
- For security groups, `sg-admin-port-open-to-internet` is 15 of 18 with 2 false alarms for Trivy and 11 of 18 with 0 for Checkov. `sg-all-ports-open-to-internet` is 0 of 3 for Trivy and 1 of 3 for Checkov.
- For secrets in configuration, `provider-hardcoded-credentials` is 4 of 4 for Checkov and 0 of 4 for Trivy, `user-data-secrets` is 1 of 2 for Trivy and 0 of 2 for Checkov, and `plaintext-secret-in-environment` is 1 of 4 for Trivy and 0 of 4 for Checkov. Outside scored families, Trivy's secret scanner also reported `aws-access-key-id` 5 times and `aws-secret-access-key` 3 times, and Checkov reported `CKV_SECRET_2` 3 times and `CKV_SECRET_6` once.
- Checkov reports `CKV2_AWS_12` (default security group allows traffic) on the `aws_vpc` block instead of the `aws_default_security_group` block where the labels sit. Because of this location mismatch, both labels count as misses and both findings count as unlabelled.
- In discovery, Checkov reported something in 6 of 6 configuration files and Trivy in 4 of 6; Trivy reported nothing in `mixed-tf-and-json/main.tf` and `mixed-tf-and-json/iam.tf.json`, which is how this benchmark counts a file as read. `trivy fs` also reported a secret in `not-hcl-files/main.tf.bak`, a backup file Terraform does not read.
- Checkov reads `terraform.tfvars` and `*.auto.tfvars` itself, while Trivy reads them only when named with `--tf-vars`, which this run does not do (the taxonomy uses Terraform's own loading order). Both tools read local modules.

## Limits of this benchmark

- Two independent labellers split the groups, and a second reader could judge borderline cases differently. Judgement calls kept as labelled: a key policy granting `kms:*` to the account root is labelled `iam-wildcard-action` (`debatable`); a Redshift cluster missing `publicly_accessible` or `encrypted` is labelled as risky (`debatable`, following the provider defaults stated in the taxonomy); inline SSH rules on `aws_default_security_group` also count as `sg-admin-port-open-to-internet`; placeholder passwords in tfvars count as literal credentials, as in the Kubernetes benchmark.
- The 176 case folders were written by the Vorda maintainers before Vorda had any Terraform rules. Look-alike cases and the real set test for bias.
- The real set is unlabelled, so only per-family counts are compared. Up to 25 evenly spaced files per repository were taken, so a module's variables and resources can be split across the sample.
- Only the AWS provider is covered. Trivy ran offline with embedded checks and without `--tf-vars`, and Checkov ran without `--download-external-modules`, so remote modules are not read by either tool.
- `block` matching credits any finding that overlaps the labelled block, so a tool that reports the right block for a different reason in the same family still scores a hit.
