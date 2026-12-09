# Vorda native CLI

Vorda scans dependencies, OS packages, tools, browsers and AI agent tooling for
known vulnerabilities (saving results to a local dashboard and MCP mailbox), and
checks code offline for leaked secrets, unsafe GitHub Actions workflows, IaC
misconfigurations (Dockerfiles, Kubernetes, Terraform) and selected Java code
risks (preview). Optional authenticated result linking connects scanners to a
self-hosted Hub. The public advisory site is separate from private inventory.

Build with `cargo build --locked --release --bin vorda` (Rust 1.90 or newer).
The resulting native executable does not require Python. Run `vorda --help` for
commands. GitHub Releases provides signed executables for five targets — static
Linux (`x86_64` and `arm64`, musl with OpenSSL compiled in), macOS (`arm64` and
`x86_64`), and Windows (`x86_64`) — with SHA-256 checksums and minisign
signatures (key ID `57E5204A70E3811B`; macOS and Windows binaries carry minisign
signatures rather than Apple or Microsoft code signatures). Development builds
you compile yourself are not signed. See `../docs/install.md` for verifying.

- MCP Registry name: mcp-name: io.github.Ken-Jee/vorda

Maintainer scripts and native distribution templates are in `release/`.

## Native build prerequisites

Linux source builds need a C/C++ toolchain, `pkg-config` and OpenSSL development
headers/libraries. The GNU/Linux executable uses the system OpenSSL runtime;
it is not a fully static binary. Use an artifact built for a compatible system
ABI. Windows builds use the MSVC toolchain and Windows TLS, while macOS builds
need the platform development tools and use its native TLS facilities.
