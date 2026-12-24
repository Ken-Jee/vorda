# Vorda

Find known vulnerabilities in dependencies and on your machine (offline by default, saved to a local dashboard and agent mailbox), and check code offline for leaked secrets, unsafe GitHub Actions workflows, infrastructure misconfigurations, and selected security risks in Java, Python, TypeScript, and JavaScript source.

<!-- mcp-name: io.github.Ken-Jee/vorda -->

## Get started

1. **Install.** Release v0.4.0 ships signed executables for five targets: Linux (`x86_64` and `arm64`, static musl builds with OpenSSL compiled in), macOS (`arm64` Apple silicon and `x86_64` Intel), and Windows (`x86_64`; Windows on Arm runs it under x64 emulation). Install `minisign` first so the installer checks signatures (key ID `57E5204A70E3811B`); without it, the installer checks SHA-256 only.

   Linux and macOS:

   ```sh
   curl -fsSL https://github.com/Ken-Jee/vorda/releases/latest/download/install.sh | sh
   ```

   Windows (PowerShell):

   ```powershell
   irm https://github.com/Ken-Jee/vorda/releases/latest/download/install.ps1 | iex
   ```

   macOS and Windows executables carry minisign signatures, not Apple or Microsoft code signatures. To build from source instead (Rust 1.90 or newer from [rustup](https://rustup.rs)), run `cargo build --locked --release --manifest-path rust/Cargo.toml --bin vorda` and put `rust/target/release/vorda` (`vorda.exe` on Windows) on your `PATH`. Installer options, manual verification, and build requirements are in [docs/install.md](docs/install.md).

2. **Set up.** Run `vorda setup` (or bare `vorda` in a terminal the first time). Choose offline advisories (the default: one ~310 MB download covering npm, PyPI, crates.io, Go, RubyGems, Packagist, NuGet, Maven, GitHub Actions, CISA KEV, and FIRST EPSS; after that, no package names leave your machine) or online advisories, and optionally turn on scheduled machine scans.

3. **Scan dependencies.** `vorda scan` checks this machine (OS packages, tools, browsers, Windows installed apps, and project lockfiles under your home folder). `vorda scan PATH` checks one project folder or lockfile, for example `vorda scan .`. `vorda scan --oci image.tar --online` checks a local OCI image archive without running it, and `vorda inventory --format cyclonedx` (or `spdx`) prints an SBOM. Scans never change your project.

   Add `--online` to check OS packages, tools, browsers, and ecosystems or manifests that need the network. An online scan sends details of what it found to these services:
   - package names and versions, and the advisory IDs it looks up, to OSV.dev;
   - matched CVE IDs to FIRST's EPSS API (`api.first.org`), for exploit-likelihood scores;
   - for busybox, musl, zlib, and OpenSSL from Alpine, Debian, or Ubuntu, the product name to the NVD API and matching CVE IDs to CVE List V5 on GitHub (`raw.githubusercontent.com`); for Ubuntu packages, CVE IDs to Ubuntu's CVE tracker (`git.launchpad.net`);
   - dependency names and versions to their registries: `pypi.org` for plain Python requirements and Maven Central for `pom.xml` parents, BOMs, and transitive dependencies, in project and machine scans, and, in a project scan, `registry.npmjs.org` for npm versions estimated from a manifest without a supported lockfile.

   Online scans also download catalogs that carry no package names or CVE IDs (the Alpine and Ubuntu ones name your OS release): CISA's known exploited vulnerabilities list, the Debian, Ubuntu, Arch, and Alpine security trackers, and, when Chrome or Chromium is found, NVD's recent Chrome entries and Chrome's release data. [docs/reference.md](docs/reference.md#data-sources) describes each source. Offline scans send nothing after the database download. Vorda has no telemetry.

4. **Check your code and configs (offline, read-only).** These commands never make network requests and never save results to Vorda's state folder. All four support `--format text|json|sarif` (also `--json` and `--sarif`) and reviewed baselines (`--baseline FILE`, `--write-baseline FILE`):
   - **Secrets:** `vorda secrets .` finds leaked tokens, private keys, database URLs, Docker registry logins, and config credentials without printing secret values (including base64, hex, escaped, and joined-string encodings, while skipping vendored folders in folder walks). Use `vorda secrets --staged` before committing (a `.pre-commit-hooks.yaml` hook is included) or `vorda secrets --history` to scan git history.
   - **GitHub Actions workflows:** `vorda workflows .` checks workflows, composite actions, Dependabot settings, and `.pre-commit-config.yaml` for unpinned actions and images, dangerous triggers, excessive permissions, template injection, unsafe guards, secrets exposure, GitHub App token scope, known-vulnerable actions (using the local offline GitHub Actions database), archived or look-alike actions, and unpinned setup tools. Unused `action.yml`/`action.yaml` files in test, example, fixture, or benchmark folders outside `.github` are skipped (and listed in `skipped`) unless referenced by a checked file or passed as a `PATH`.
   - **Infrastructure as code:** `vorda iac .` checks Dockerfiles and Containerfiles, Kubernetes manifests (pod/container security, RBAC, control-plane flags, PodSecurityPolicy), and Terraform files (AWS, Azure, Google Cloud, and HashiCorp `kubernetes_*` resources).
   - **Code scanning (preview):** `vorda scan-code .` checks Java, Python, TypeScript, and JavaScript source for web request input that reaches SQL, shell commands, file paths, or web pages, and for selected unsafe settings such as weak password hashing, with exact CWEs. Which checks each language has is in [docs/cli.md](docs/cli.md#vorda-scan-code). Coverage is always reported as partial.

5. **Browse saved findings.** Run `vorda dashboard` and open the local URL it prints. The dashboard shows saved `vorda scan` and `vorda agentbom` results only (along with any advisory AI triage or review notes recorded over MCP); stateless checks (`vorda secrets`, `vorda workflows`, `vorda iac`, and `vorda scan-code`) are not saved to the dashboard or mailbox.

6. **Update later.** `vorda update` installs the latest signed release for your platform (Linux, macOS, or Windows) and, when offline mode is saved, refreshes the offline advisory database (`vorda db update`). If you built from source, update by pulling the checkout, running the same `cargo build` command, and running `vorda db update`.

`vorda --help` lists the commands and `vorda COMMAND --help` shows a command's options. [docs/cli.md](docs/cli.md) has every command's help and rule details in one page.

Example, in a folder with `package-lock.json` and `Cargo.lock`:

```console
$ vorda scan .
Vorda scan: vulnerable, 3 packages checked
Advisories: local offline database (no network).
5 findings in 2 packages (3 high, 2 medium):
  [high] lodash 4.17.20 (package-lock.json): 4 advisories; advisories list a fix in 4.18.0 (for all 4)
  [medium] time 0.1.44 (Cargo.lock): 1 advisory; advisories list a fix in 0.2.23 (major upgrade)
Next steps:
  Browse saved findings: vorda dashboard
  Full result as JSON:   vorda scan . --json
```

That is the summary at a terminal. Piped or redirected, it keeps the plain format scripts already parse, and `--json` (ending with `schema_version` and `vorda_version`) has everything. Dependency and `agentbom` findings are also saved to a local mailbox that coding agents read with `vorda mail list --reader NAME` or over MCP ([docs/agents.md](docs/agents.md)).

**Exit codes (`vorda scan` and `vorda check`):** `3` findings, `2` unknown, `0` no known findings, `64` usage error. A scan picks the first that applies:

1. Any finding: `3`, even when something else could not be checked (pass `--allow-dev-only` to exit `0`, or `2` with errors, when every finding is in a likely dev-only package). The result lists those gaps too.
2. Any entry under `errors` in `--json`, or `--offline` (an inventory without advisories): `2`. Errors include a file Vorda could not read, a failed lookup, an offline advisory index that was not downloaded, and, in a folder or lockfile you name, a lockfile package outside test, example, or benchmark folders that was not checked. Each one is named.
3. Otherwise `0`, even when coverage is `partial` (`coverage_evidence.status` in `--json`): for example OS packages in an offline machine scan or a package from an `--inventory-file` in an ecosystem Vorda cannot check (both under `not_assessed`), or an unreadable lockfile in a test, example, or benchmark folder of a project you name (under `warnings`).

`vorda secrets`, `vorda workflows`, and `vorda iac` also use `3` (unaccepted findings), `2` (unknown or unreadable files), `0` (clean), and `64` (usage error). `vorda scan-code` exits `3` for unaccepted findings or `2` for partial coverage without unaccepted findings; `vorda agentbom` uses its own exit codes (`0`, `1`, `2`; see [docs/cli.md](docs/cli.md#vorda-agentbom)).

Use `--exclude PATH` to leave a path out on purpose; excluded paths are listed. What the GitHub Action does in each case is in [docs/github-action.md](docs/github-action.md).

## Dashboard, agents and CI

- **Dashboard:** `vorda dashboard` browses saved `scan` and `agentbom` findings in your browser (read-only by default).
- **Coding agents:** `vorda mcp` exposes scans, mailbox reads, and advisory triage/review tools over MCP (`vorda agentbom` inventories local MCP servers, skills, and models as a preview). For Claude Code, install the plugin with `/plugin marketplace add Ken-Jee/vorda` then `/plugin install vorda@vorda` (needs `vorda` on `PATH`). See [docs/agents.md](docs/agents.md).
- **CI and pre-commit:** the GitHub Action scans repositories and uploads SARIF ([docs/github-action.md](docs/github-action.md)), and `.pre-commit-hooks.yaml` provides a `vorda-secrets` hook for staged commits.
- **Self-hosted hub (experimental):** gather results from several machines in one place. Local scans never need it. See [docs/linking.md](docs/linking.md).

## Why not just osv-scanner?

osv-scanner is mature and widely used. Pick Vorda if you want:

- **Coverage is reported.** `coverage_evidence.status` in `--json` says whether a scan was `complete` or `partial`; check it, not only `errors` and `not_assessed`, before treating a clean result as complete. A gap never hides a finding.
- **Offline by default.** npm, PyPI, crates.io, Go, RubyGems, Packagist, NuGet, and Maven dependencies (plus FIRST EPSS, CISA KEV, and GitHub Actions advisories) are checked locally without sending package names out.
- **Code and config checks in the same binary.** Scan secrets, GitHub Actions workflows, Dockerfiles, Kubernetes manifests, Terraform, and Java, Python, TypeScript, and JavaScript code (preview) offline with SARIF and reviewed baselines.
- **Saved results, dashboard, and MCP.** Dependency and `agentbom` findings stay in a local mailbox that people browse with `vorda dashboard` and coding agents query over `vorda mcp`.

## More

- [Every command and flag](docs/cli.md)
- [Install and build options](docs/install.md)
- [Data sources and output reference](docs/reference.md)
- [Agent setup and MCP](docs/agents.md)
- [Changelog](CHANGELOG.md)
- [Reporting a vulnerability](SECURITY.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)

Vorda is MIT licensed.
