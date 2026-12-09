# Secrets parity slice 1: provider tokens, 2026-11-27

This note records parity, regression, and speed measurements for the provider-token update, which adds a table-driven matcher for 57 prefixed provider token rule IDs (92 rows across 56 kinds). No fixture sample, synthetic token dump, or dataset file is committed to this repository; all benchmark inputs are fetched or built into scratch or external folders at run time.

## What was run

- **Builds compared**:
  - `branch`: build including the new provider-token table.
  - `main`: baseline build prior to adding the provider-token table.
- **Pinned versions**:
  - Gitleaks `8.30.1` (MIT licence).
  - Samsung CredData commit `9301fa6e` (metadata under Apache-2.0; each data file keeps its own project's licence).
- **Benchmarks**:
  - Gitleaks 8.30.1 rule fixtures (`benchmark/secrets/fixtures.sh` + `fixtures.py`).
  - Samsung CredData (`benchmark/secrets/creddata.sh` + `creddata.py` + `creddata_fetch.py`).
  - Existing 181-case regression benchmark.
  - Speed measurement on 237 MiB of crate sources (Linux RAM disk, 9 interleaved rounds).

## How to reproduce

### Gitleaks fixtures

Run `benchmark/secrets/fixtures.sh` (which drives `fixtures.py`).

- Required env vars and tools: `BENCH_HOME`, `VORDA_BIN`, `GO` (a Go toolchain), and Gitleaks installed via `setup-tools.sh`.
- At run time, the script fetches Gitleaks 8.30.1 source (MIT), runs its sample builder with a small dump patch to collect every rule's true and false samples (220 rules, 6,396 true, 374 false), writes them to a scratch folder, runs both tools on the same files, and prints counts.

### Samsung CredData

Run `benchmark/secrets/creddata.sh` (which drives `creddata.py` and `creddata_fetch.py`).

- Required env vars and tools: `BENCH_HOME`, `VORDA_BIN`, `python3` with `venv`, Gitleaks, and optional `CREDDATA_DIR` to reuse an existing download.
- `creddata_fetch.py` wraps CredData's own download script, performing a shallow fetch without file contents followed by a sparse checkout of only the labelled files (taking minutes rather than hours). CredData's own completeness check still runs and stops if any labelled file is missing.
- Run on a Linux filesystem or RAM disk. An initial run on a Windows NTFS drive lost 6 labelled files across two security-tool repositories (`CrackMapExec` and `PayloadsAllTheThings`), almost certainly to Windows Defender. CredData's completeness check caught the loss; moving the run to a Linux RAM disk passed the check.

## Numbers

### Gitleaks 8.30.1 fixtures

Measured on one fresh sample dump shared by both Vorda builds (220 rules: 6,396 true samples, 374 false samples):

| Subset | `main` | `branch` | Gitleaks 8.30.1 |
| --- | --- | --- | --- |
| Provider rules (210 rules; 6,096 T, 261 F) | 740 T, 18 F | 2,348 T, 22 F | 6,093 T, 29 F |
| Provider rules finding >= 50% of samples (of 210) | 26 | 84 | n/a |
| Generic rules (3 rules; 92 T, 106 F) | 2 T, 1 F | 29 T, 1 F | 92 T, 1 F |
| Checksum rules (GitHub, npm, GitLab, Azure; 208 T) | 0 T | 0 T | 208 T |

- The 4 new false-sample flags on `branch` are real Cloudflare Origin CA keys placed in another rule's false-sample list; Gitleaks flags them too.
- The 18 pre-existing false-sample flags are identical on `main` and `branch` and deferred to a later slice: 15 Google API keys from Gitleaks' `gcp` false list (allowlisted by Gitleaks) and 3 Slack placeholders (`...AccessTokenHere`, `1234-1234-1234`, `####`).
- On generic rules, both Vorda builds and Gitleaks flag the same 1 false sample (a JWT inside a Basic header).

### Samsung CredData (commit `9301fa6e`)

Dataset size: 297 public repositories, 337 meta files, 67,896 labelled lines: 15,748 true (`T`), 48,066 false (`F`), and 4,082 undecided (`X`, excluded from scoring).

| Build | True lines (of 15,748) | False lines (of 48,066) | Precision | Recall |
| --- | ---: | ---: | ---: | ---: |
| `main` | 1,593 | 66 | 96.0% | 10.1% |
| `branch` | 1,608 | 68 | 95.9% | 10.2% |
| Gitleaks 8.30.1 | 7,073 | 1,168 | 85.8% | 44.9% |

- **Added true hits on `branch`**: 15 true labels on 12 lines: Grafana service account and provisioned API keys (8 lines), an Alibaba access key ID (1), a Postman API key (1), and Perplexity API keys (2).
- **Added false flags on `branch`**: 2 flags on lines that CredData labels twice, carrying a true Grafana key and a false "Grafana Access Policy Token" label for another value on the same line. Vorda reports the true key once; line-level scoring counts that hit against the false label too. Gitleaks gets the same 2. Compared finding by finding with `main` over the whole data folder, `branch` adds 12 findings, all on labelled lines, and none on unlabelled lines.
- **Category breakdown**: Most of Gitleaks' lead comes from generic keyword rules planned for slice 4: Key (Gitleaks 3,495 of 4,021 at 77.9% precision vs Vorda 15) and Secret (Gitleaks 1,112 of 1,349 at 99.1% precision vs Vorda 11). On Password, Vorda finds 1 true line and flags 11 false lines, the same 11 as `main` (database URLs and similar, deferred to a later slice).
- **Other fixes not exercised by CredData**: Tenant and `canary.` subdomains for Discord and Microsoft Teams webhook URLs and padded Sentry org tokens are matched on `branch`, though they do not occur in CredData so its counts did not move.
- **CredData wall times (997 MB data folder, Linux RAM disk, two runs at 1-minute load 9 to 12)**: `main` took 6.1 s and 5.9 s; `branch` took 8.6 s and 5.9 s; Gitleaks took 25 s and 28 s. Each run times Gitleaks, then `branch`, then `main`; the 8.6 s first `branch` run came straight after the first Gitleaks run. The second pair is 0.1 s apart and instructions are the steady metric, so wall time does not show a speed difference between the two Vorda builds.

### 181-case regression bench

Every table on `branch` matches `main` apart from run seconds:

- Core suite: 38 of 38 found, 0 false alarms.
- Pattern tier: 54 of 69 found, 0 false alarms on 42 look-alikes.
- Staged, history, and baseline tables: unchanged.

### Speed (237 MiB crate sources)

Measured on a Linux RAM disk across 9 interleaved rounds on a loaded host (1-minute load 15 before and 9 after):

| Metric | `main` | `branch` | Notes |
| --- | ---: | ---: | --- |
| User-space instructions | 16.51 G | 16.61 G | +0.6%; steady metric |
| CPU cycles (fastest run) | 7.33 G | 7.42 G | Varies with host load; does not show a speed difference |
| User CPU seconds (median) | 1.69 s | 1.69 s | Varies with host load; does not show a speed difference |

### Base64 text

33 files (61 MB): `bash`, `libc`, `python3` and 6 DejaVu fonts, each base64-encoded on one line and at 64 and 76 columns. `main` reports 0 findings. `branch` reported 4,034 (all Square `EAAA`) before rows whose characters are not base64 stopped matching between a blob's `+` and `/`; it now reports 7, all Square in the 64-column files: 6 at the start of a line and 1 after a `/` with only 11 base64 characters before it on its line.

## Caveats

- **Fixture samples test parity, not real recall**: Gitleaks fixture samples are random strings shaped by Gitleaks' own regexes and vary slightly between runs.
- **Checksum families**: Random fixture samples for GitHub, npm, GitLab, and Azure fail real checksum validation and are correctly not reported by Vorda.
- **CredData per-line scoring and dual labels**: A finding counts for a labelled line if it falls in that file between `LineStart` and `LineEnd`. A line may carry two labels, so a valid finding on one secret can also be scored against a second false label on the same line.
- **CredData `X` lines**: The 4,082 `X` lines are undecided and not judged; findings on them count neither as true nor as false. An earlier scorer counted them as false; this branch fixes that.
- **Empty CredData meta files**: `creddata_fetch.py` fetches every file of a repository whose meta file is empty, matching CredData's own download script.
- **Load-sensitive speed metrics**: CPU cycles, user CPU seconds, and wall times move with host load and must not be read as a speed win; user-space instructions are the steady number.
- **No committed samples or datasets**: No fixture sample, token value, or CredData file is stored in the repository.
