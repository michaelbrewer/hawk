# Zero-Dependency Incremental Cache, Stdio LSP, and Regex CI Supply-Chain Checks

Keenrule keeps its direct dependency tree at six crates (`clap`, `regex`, `serde`, `serde_json`, `toml`, `walkdir`) by building four subsystems directly on `std` and existing JSON/regex primitives:

- **Incremental cache (`src/cache.rs`):** 64-bit FNV-1a hashes in `.keenrule/cache.json` keyed by `(lang_id, mtime, size)` with a content-hash fallback after `git checkout`, invalidated on schema/version/config fingerprint changes, written atomically via temp file + rename, and auto-ignored via `.keenrule/.gitignore`.
- **Stdio LSP (`src/lsp.rs`):** Minimal `Content-Length` JSON-RPC 2.0 framing over stdin/stdout supporting `didOpen`/`didSave` scans (`change: 0`), `publishDiagnostics` with stale-URI clearing, and `quickfix` code actions—no `tower-lsp` or async runtime.
- **Argv-only plugins (`src/plugins.rs`):** Parallel `std::thread::scope` execution via `Command::new().args()` (never invoking a shell), built-in SARIF/JSON parsers (`ruff`, `oxlint`, `shellcheck`, `hadolint`, `trivy`, `zizmor`, `sqruff`, and more), and a 200-finding cap per plugin.
- **Static `KEEN008` CI/container rules (`src/ci_sec.rs`):** Regex and line-state checks for GitHub Actions, GitLab CI, Dockerfiles, and Kubernetes YAML—plus diff-aware anti-weakening checks—without YAML or Dockerfile AST crates.

## Considered Options

- **Async LSP framework (`tower-lsp` + `tokio`), cryptographic hashing (`sha2`), and YAML/HCL AST crates:** Adds dozens of transitive dependencies, slows cold release builds, and duplicates deep scanning users can opt into via `[[plugins]]`.
- **Shell-string plugin execution:** Simpler one-liners in `.keenrule.toml`, but introduces shell-quoting bugs and command-injection risk.

## Consequences

- FNV-1a is non-cryptographic and is used strictly for local cache invalidation, never security attestation or tamper detection. Policy tamper detection is a separate diff-aware check (`KEEN010`, ADR 0007).
- LSP scans run on open/save rather than incremental in-memory edits; warm cache hits keep editor feedback fast.
- Regex-based `KEEN008` checks catch high-signal supply-chain bugs offline in milliseconds, while teams needing full semantic or CVE coverage explicitly enable `trivy`, `zizmor`, or `hadolint` plugins (ADR 0002).
- Argv-only execution eliminates shell injection, though `[[plugins]]` itself remains an explicit user trust boundary.
