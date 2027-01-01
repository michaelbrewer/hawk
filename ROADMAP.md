# Hawk Roadmap

This roadmap tracks Hawk's open-source CLI and its open-core boundary. Scope and sequencing may shift based on real-world signal-to-noise and community feedback.

See [CHANGELOG.md](CHANGELOG.md) for shipped release details, [CONTRIBUTING.md](CONTRIBUTING.md) for how to propose changes, [SECURITY.md](SECURITY.md) for vulnerability reporting, and the Architecture Decision Records below for design constraints.

## Shipped (`v0.1`)

- **Guardrail engine (`HAWK001`–`HAWK009`):** test requirement scoped per monorepo sub-project (`HAWK001`), diff-aware deleted/skipped test blocking (`HAWK002`–`HAWK003`), assertion and tautology validation (`HAWK004`–`HAWK005`), lexical dead-code detection (`HAWK006`), redacted secret scanning (`HAWK007`), static CI/Docker/K8s supply-chain and diff-weakening checks (`HAWK008`), and zero-dep LCOV/Cobertura/JaCoCo diff coverage (`HAWK009`).
- **16 built-in languages + config extensibility:** TypeScript, JavaScript, Python, Java, Kotlin, C#, Go, Rust, PHP, C/C++, SQL (Postgres), Terraform (HCL), Swift, Ruby, Bash/Shell, and PowerShell, plus `[frameworks.<lang>]` and `[[custom_languages]]` in `.hawk.toml`.
- **Opt-in structured plugins (`HAWK_PLUGIN`):** parallel, argv-only (no shell, null stdin) runner with 15 built-in SARIF/JSON presets and a 200-finding cap per plugin ([ADR 0002](docs/adr/0002-zero-dependency-rust-core-with-opt-in-plugins.md), [ADR 0005](docs/adr/0005-incremental-cache-lsp-and-ci-supply-chain.md)).
- **Incremental cache (`.hawk/cache.json`):** zero-dep FNV-1a cache keyed by `(lang_id, mtime, size)` with content-hash fallback and atomic writes ([ADR 0005](docs/adr/0005-incremental-cache-lsp-and-ci-supply-chain.md)).
- **Agent, IDE, and CI integrations:** `hawk hooks install` (Antigravity, Claude Code, Cursor, Grok CLI, Codex, Gemini CLI, GitHub Copilot, Git pre-commit), GitLab CI template/component, read-only `hawk mcp`, stdio `hawk lsp` + VS Code extension (`editors/vscode/`), `hawk issues` (GitHub/Linear drafts), composite `action.yml`, non-root `Dockerfile`, and multi-target GitHub Releases with `SHA256SUMS.txt`.
- **Outputs & open-core schema:** versioned `CheckReport` JSON, SARIF 2.1.0, offline HTML dashboard with Agent Fix Prompts, `hawk baseline` ratcheting, expiring `[[policy.overrides]]` waivers, and opt-in `--upload <url>` ([ADR 0001](docs/adr/0001-canonical-report-schema-open-core.md)).

## Shipped (`v0.2`)

- **HAWK010 tamper detection:** base-revision evaluation of policy, ignores, waivers, baseline, and Hawk hook/CI runners ([ADR 0007](docs/adr/0007-base-revision-tamper-detection.md)).
- **Agent, GitLab, and hook enforcement:** Codex, Gemini CLI, and GitHub Copilot hooks; GitLab CI template/component; Stop adapters that return each host's continue payload.
- **Package manager distribution:** Homebrew formula with release `SHA256SUMS.txt` hashes, `cargo-binstall` metadata, and Action/docs pins for `v0.2.0`.
- **Optional AST feature seam (`--features ast`):** Cargo feature gate declared with zero default C/C++ dependencies ([ADR 0003](docs/adr/0003-lexical-scanner-before-tree-sitter.md), [ADR 0006](docs/adr/0006-optional-ast-feature-gate.md)).
- **Rule signal-to-noise tuning:** HAWK001–HAWK006 false-positive reductions on mainstream frameworks, with regression tests.

## In Progress (`v0.3` — trustworthy checks on real PRs)

- **HAWK001–HAWK006 signal on popular stacks:** renamed tests, cross-file assertion helpers, Cypress/Go examples, cross-language and workspace coverage, generated manifests, k6 scripts, Next.js/React/library dead-code noise, `node:assert` hints, and `*.test.sql` pgTAP files.
- **Agent hook verification:** Grok Terminal UI rules path and PreToolUse enforcement, plus live checks of other hosts where the environment allows.

## Planned (after `v0.3` & Commercial Hawk Cloud)

### Open-Source CLI (MIT)

- **Opt-in Tree-sitter language adapters:** graduate high-value languages under `--features ast` in `src/parse.rs` with parity tests against the lexical baseline ([ADR 0006](docs/adr/0006-optional-ast-feature-gate.md)).
- **Optional `+ast` release artifacts:** publish `+ast` binaries alongside the lean default artifact once demand justifies the CI matrix cost ([ADR 0006](docs/adr/0006-optional-ast-feature-gate.md)).
- **Broader ecosystem ergonomics:** additional language/framework entrypoint tuning, plugin presets, and CI/editor integrations requested by users.

### Commercial Hawk Cloud (Separate Private Control Plane)

Hawk CLI stays MIT-licensed, local-first, and free forever. Commercial governance features live in a separate private repository (`hawk-cloud`) that ingests the same canonical `CheckReport` JSON payload via `POST /v1/reports` with zero raw source uploads ([ADR 0001](docs/adr/0001-canonical-report-schema-open-core.md), [ADR 0004](docs/adr/0004-open-core-licensing-and-control-plane-boundary.md)):

- **Locked org policy bundles** (non-bypassable rules across repositories).
- **Governed expiring waivers** with approval workflows and immutable audit logs.
- **Enterprise auth & access:** RBAC (`viewer` / `appsec` / `admin`), JWT/OIDC/SSO, and SCIM.
- **Reporting & alerts:** Agent Reliability Score, SOC 2 / ISO 27001 evidence exports, GitHub PR comments, and Slack/HTTP webhooks.
- **Deployment options:** managed cloud plus Postgres/Kubernetes self-hosted packaging.

## Architecture Decision Records

- [ADR 0001 — Canonical `CheckReport` JSON Schema as the Open-Core Seam](docs/adr/0001-canonical-report-schema-open-core.md)
- [ADR 0002 — Zero-Runtime-Dependency Rust Core with Opt-In External Plugins](docs/adr/0002-zero-dependency-rust-core-with-opt-in-plugins.md)
- [ADR 0003 — Lexical Comment/String-Aware Scanner Before Tree-Sitter ASTs](docs/adr/0003-lexical-scanner-before-tree-sitter.md)
- [ADR 0004 — Open-Core Licensing (MIT) and Control-Plane Repository Boundary](docs/adr/0004-open-core-licensing-and-control-plane-boundary.md)
- [ADR 0005 — Zero-Dependency Incremental Cache, Stdio LSP, and Regex CI Supply-Chain Checks](docs/adr/0005-incremental-cache-lsp-and-ci-supply-chain.md)
- [ADR 0006 — Optional Cargo Feature Gate for Future Tree-Sitter AST Call Graphs](docs/adr/0006-optional-ast-feature-gate.md)
- [ADR 0007 — Base-Revision Tamper Detection for Agent-Edited Policy](docs/adr/0007-base-revision-tamper-detection.md)
- [ADR 0008 — Python Integrity Inventory Without Embedding Ruff's Parser](docs/adr/0008-python-integrity-inventory-and-external-analyzers.md)
