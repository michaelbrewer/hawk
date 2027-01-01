# Security Policy

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report vulnerabilities privately via GitHub's **Security → Advisories → Report a vulnerability** form on this repository. Include:
- Affected `keenrule --version` (or commit SHA)
- Minimal reproduction steps or fixture (with **no** real credentials)
- Security impact (e.g., command injection, secret leak, path traversal, supply-chain issue)
- Suggested remediation, if you have one

Expect an initial acknowledgement within a few business days. Please allow time for a fix and release before public disclosure.

## Supported Versions

Only the latest release on `main` (currently `0.6.x`) receives security fixes.

## Threat Model & Security Guarantees

Keenrule is designed to run safely inside developer machines, CI runners, and autonomous AI coding agent loops:

- **Read-only local scanning by default:** `keenrule check` and `keenrule readiness` never modify repository source files. The only local writes during a scan are the optional incremental cache (`.keenrule/cache.json` + `.keenrule/.gitignore`, disabled with `--no-cache` or `KEENRULE_NO_CACHE=1`) and `--dashboard <path>` when requested. Mutating commands (`keenrule init`, `keenrule baseline`, `keenrule hooks install`, `keenrule fix`) only run when explicitly invoked.
- **Zero source telemetry:** Normal scans make zero outbound network requests and send no telemetry. Outbound calls happen **only** on explicit opt-in:
  - `keenrule check --upload <url>` sends the canonical `CheckReport` JSON payload (never raw source code) via `POST <url>/v1/reports` using `KEENRULE_API_KEY`.
  - `keenrule issues --create` creates issues via `gh` (GitHub) or Linear's GraphQL API (`https://api.linear.app/graphql`) using `LINEAR_API_KEY`.
- **Never executes repository code by default:** Core checks (`KEEN001`–`KEEN016`, `KEEN018`, `KEEN020`–`KEEN025`) perform static analysis plus read-only `git` commands for diff/file discovery. Keenrule never runs repo build scripts, test runners, or application code unless you explicitly opt into `[[plugins]]` in `.keenrule.toml` (and over MCP, repo plugins remain disabled unless `KEENRULE_TRUST_PLUGINS=1` is set). `KEEN017` may invoke already-installed local analyzers (`ruff`, `ty`, `pyright`, `mypy`, `bandit`, `vulture`) and skips any tool that is not on `PATH`.
- **Destructive-command hooks are not a sandbox:** `keenrule hook-pretool` pattern-matches a short list of dangerous shell commands and asks or denies them on hosts that support blocking hooks. Agents can still obfuscate commands, skip hooks, or use a host Keenrule does not intercept.
- **Tamper detection (`KEEN010`):** Diff-scoped scans compare `.keenrule.toml`, `.keenrule-baseline.json`, new `keenrule:ignore` comments, and Keenrule hook/CI runners against the base revision. Weakenings are reported even if the working tree tries to disable the check, and the rest of the scan keeps using the base revision's enabled checks, ignores, policy levels, and baseline so the weakening cannot hide the original finding. See [ADR 0007](docs/adr/0007-base-revision-tamper-detection.md).
- **Argv-only plugin execution (no shell):** Configured plugins run via `std::process::Command::new(&plugin.command).args(&plugin.args)` in [src/plugins.rs](src/plugins.rs)—never through `sh -c`, `cmd /C`, or `shell=True`. Output is capped at 200 findings per plugin (`MAX_FINDINGS_PER_PLUGIN`).
- **Redacted secret output (`KEEN007`):** Matched credentials in [src/secrets.rs](src/secrets.rs) are masked before entering any finding (values shorter than 8 characters become `****`; longer values retain only a 4-character prefix plus `****`), keeping raw secrets out of terminal, JSON, SARIF, HTML dashboard, MCP, and LSP output.
- **Supply-chain-hardened CI/CD:** All GitHub Actions in [.github/workflows/ci.yml](.github/workflows/ci.yml), [.github/workflows/release.yml](.github/workflows/release.yml), [.github/workflows/docs.yml](.github/workflows/docs.yml), and [.github/workflows/docs-ci.yml](.github/workflows/docs-ci.yml) are pinned to full 40-character commit SHAs, default to `permissions: contents: read` with minimal job-level write scopes, build with `--locked`, and publish `SHA256SUMS.txt` alongside release archives.

## Known Limits & Trust Boundaries

- **`.keenrule.toml` `[[plugins]]` is a trust boundary:** Because plugins invoke external executables, audit `[[plugins]]` entries when scanning untrusted repositories (or omit/override config with `--config`).
- **Regex/lexical scope:** `KEEN007`, `KEEN008`, `KEEN011`, `KEEN012`, and `KEEN013` are fast static detectors, not replacements for full AST, entropy, CVE, or registry scanners. `KEEN013` never contacts a package registry. Pair them with opt-in plugins such as `trivy`, `zizmor`, or `hadolint` when deep analysis is required.
- **Non-cryptographic cache hash:** `.keenrule/cache.json` uses 64-bit FNV-1a purely for local speedup—never for integrity attestation.
- **Inline suppressions:** `keenrule:ignore` is honored by `KEEN006` (same line or the previous line), `KEEN007` (same line), `KEEN008` (same line), `KEEN011` (same line), and line-scoped `KEEN020`–`KEEN025` checks (`KEEN024` C# `#nullable disable`). It does **not** suppress `KEEN001`–`KEEN005`, `KEEN009`, `KEEN010`, `KEEN012`–`KEEN018`, or config-level `KEEN023`/`KEEN024`. Newly added `keenrule:ignore` comments are reported by `KEEN010` (warning for ordinary suppressions; error when the comment hides a `KEEN007`/`KEEN008`/`KEEN011` match). Diff scans still emit the underlying `KEEN007`/`KEEN008`/`KEEN011`/`KEEN020`–`KEEN025` finding when the ignore is new, so a same-PR comment cannot hide an `error`-promoted rule.
- **Local CLI cannot enforce itself:** `keenrule check` only sees what it is asked to scan. A local agent or developer can skip Git hooks with `git commit --no-verify`, delete or never install hooks, pass `--skip tamper-detection` / `--no-baseline` / `--config`, or simply not run Keenrule. Untracked `.git/hooks/pre-commit` is outside the repository diff. Tamper detection needs a git base revision; it does not run as a full-repo substitute for CI.
- **CI is the enforcement point:** Keep a required GitHub Action / workflow that runs `keenrule check --base <pr-base>` from a trusted Action definition. `KEEN010` flags deleted or weakened in-repo runners, but a workflow that never starts cannot report its own removal.
- **Binary verification:** Download release artifacts only from GitHub Releases and verify them against `SHA256SUMS.txt`.
