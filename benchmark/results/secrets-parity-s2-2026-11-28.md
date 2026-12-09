# Secrets parity slice 2: decode layer, 2026-11-28

This note records parity, regression and speed measurements for the decode-layer update, which decodes base64, base64url, hex, percent-encoded and backslash-escaped text and quoted strings joined in code, then runs every rule on the decoded text. No fixture sample, synthetic token dump or dataset file is committed to this repository; all benchmark inputs are fetched or built in scratch folders at run time.

## What was run

- **Builds compared**:
  - `branch`: build including the decode layer on top of the provider-token baseline.
  - `main`: baseline build prior to the decode layer.
- **Pinned versions**: Gitleaks `8.30.1` (MIT licence) and Samsung CredData commit `9301fa6e` (metadata under Apache-2.0; each data file keeps its own project's licence), as in slice 1.
- **Benchmarks**:
  - Gitleaks 8.30.1 rule fixtures, as written and encoded four ways (`benchmark/secrets/fixtures.sh` with `ENCODING`).
  - Samsung CredData (`benchmark/secrets/creddata.sh`), scored per labelled line, plus a finding-by-finding comparison with `main`.
  - The 181-case regression bench (`benchmark/secrets/run.sh`).
  - A base64 spot check of binaries and fonts.
  - Speed on 248 MiB of crate sources (Linux, on disk and read into memory first, 9 interleaved rounds).

## How to reproduce

- Fixtures: run `benchmark/secrets/fixtures.sh` as in slice 1, then again with `ENCODING=base64`, `hex`, `percent` and `unicode`. Each run writes every sample to its own file encoded whole (`unicode` is `\u00XX` escapes), the forms Gitleaks also decodes by default.
- CredData and the 181-case bench: as in slice 1 (`benchmark/secrets/creddata.sh` and `benchmark/secrets/run.sh`).

## Numbers

### Gitleaks 8.30.1 fixtures

One sample dump shared by every run (220 rules: 6,396 true samples, 374 false samples). Each cell is true samples found, false samples flagged:

| Samples | `main` | `branch` | Gitleaks 8.30.1 |
| --- | ---: | ---: | ---: |
| Provider rules (210 rules; 6,096 T, 261 F), as written | 2,348 T, 22 F | 2,416 T, 22 F | 6,093 T, 29 F |
| Provider rules, base64 | 0 T, 0 F | 2,415 T, 22 F | 6,092 T, 29 F |
| Provider rules, hex | 0 T, 0 F | 2,415 T, 22 F | 6,092 T, 29 F |
| Provider rules, percent-encoded | 0 T, 0 F | 2,416 T, 22 F | 6,092 T, 29 F |
| Provider rules, `\u00XX` escapes | 0 T, 0 F | 2,416 T, 22 F | 6,093 T, 29 F |
| Generic rules (3 rules; 92 T, 106 F), as written and each encoding | 29 T, 1 F as written, 0 encoded | 29 T, 1 F | 92 T, 1 F |
| Checksum rules (GitHub, npm, GitLab, Azure; 208 T) | 0 T | 0 T | 208 T |

- Encoded samples are now found as often as plain ones (2,415 or 2,416 of the 2,416 found as written); `main` finds none.
- The 68 more samples found as written are all from Gitleaks' `jwt-base64` rule, whose samples are base64-encoded JWTs.
- The 22 false-sample flags are the same 22 as on `main` (slice 1's note lists them), in every encoding.

### Samsung CredData (commit `9301fa6e`)

67,896 labelled lines: 15,748 true (`T`), 48,066 false (`F`) and 4,082 undecided (`X`, not judged).

| Build | True lines (of 15,748) | False lines (of 48,066) | Precision | Recall |
| --- | ---: | ---: | ---: | ---: |
| `main` | 1,662 | 108 | 93.9% | 10.6% |
| `branch` | 1,687 | 108 | 94.0% | 10.7% |
| Gitleaks 8.30.1 | 7,073 | 1,168 | 85.8% | 44.9% |

- **Added true lines (25)**: PEM private keys (12 more), base64-encoded PEM private keys (4, Gitleaks also finds these 4), and Key (6), Auth (2) and Token (1) lines.
- **Finding by finding**: over the whole data folder, `branch` adds 25 findings to `main`'s 1,546 and drops none. All 25 are on true lines (22 private keys, 2 Google Cloud service account keys, 1 JWT), and none are on unlabelled lines.
- **False lines**: the same 108 as `main`.

### 181-case regression bench

- Core suite: `main` 38, `branch` 39 of 39 expected. The new case, a token base64-encoded in a Basic auth header, was a known miss before this slice.
- Pattern tier: `main` 54, `branch` 59 of 69 expected. The decode layer finds a private key split across quoted strings, a percent-encoded Slack webhook URL, a base64-encoded Google service account key file, a Stripe key split across two strings and an Anthropic API key base64-encoded in a Kubernetes secret. These were labelled known misses and are now labelled as cases to find.
- False alarms: 0 on both builds, across all 42 look-alikes, including MongoDB's documentation example URL (its percent-encoded `@` is kept encoded, so the decoded URL has no password).
- Staged, history and baseline tables: unchanged.

### Base64 text

The 33 files of slice 1's spot check (61 MB: `bash`, `libc`, `python3` and 8 DejaVu fonts, each base64-encoded on one line and at 64 and 76 columns): `main` and `branch` both report the same 7 Square findings. Base64 of a binary does not decode to printable text, so it is never scanned again.

### Speed (248 MiB crate sources)

On Linux, with the crate sources on disk and already read into memory, 9 interleaved rounds on a quiet host (1-minute load 1.0), at the final code:

| Metric | `main` | `branch` | Change |
| --- | ---: | ---: | ---: |
| User-space instructions | 16.83 G | 17.65 G | +4.8% |
| CPU cycles (median) | 7.41 G | 7.97 G | +7.6% |
| Wall seconds (median) | 1.88 s | 1.99 s | +5.9% |

Instructions are the steady number (the same +4.8% on 237 MiB of sources in RAM earlier, under load); cycles and wall time move with host load.

### Findings on the speed corpus

The 237 MiB of crate sources from an earlier speed run, as a check on real code: `main` reports 25 findings, `branch` 49 (24 new, none gone). All 24 new ones are private keys written as C string literals joined across lines, in `aws-lc` test files (`p_kem_test.cc` 11, `p_pqdsa_test.cc` 8, `ssl_common_test.cc` 4, `pem_test.cc` 1). They are real test keys, so they are pattern findings as intended, but C and C++ crypto test code will report more keys than before.

## Caveats

- **Fixture samples test parity, not real recall**: Gitleaks' samples are random strings shaped by its own regexes. The encoded trees encode each sample whole, which is the easy case; real encoded secrets sit inside more text.
- **Where a decoded finding is placed**: at the start of the encoded run; for a percent-encoded span, the start of the run of URL characters around it; for joined strings, up to 64 bytes before the first quote (usually the start of the line).
- **Same rule twice on one line**: a joined-strings finding is dropped when the same rule already found a secret as written anywhere in its span, which includes the line before the first quote, so a second, different secret of that rule on the line is not reported.
- **What is not decoded**: base64 wrapped across lines, spans longer than 8 KiB, text that is not printable ASCII when decoded, and more than two layers.
- **CredData scoring**: per labelled line, as in slice 1; a finding on a line with two labels can count against both.
- **Speed**: one corpus of Rust, C and Markdown sources; text with more quotes or `%` signs costs more.
