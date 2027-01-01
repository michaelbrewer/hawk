# Keenrule Roadmap

This roadmap tracks Keenrule's open-source CLI and its open-core boundary. Scope and sequencing may shift based on real-world signal-to-noise and community feedback.

See [CHANGELOG.md](CHANGELOG.md) for shipped release details, [CONTRIBUTING.md](CONTRIBUTING.md) for how to propose changes, [SECURITY.md](SECURITY.md) for vulnerability reporting, and the Architecture Decision Records below for design constraints.

## Shipped (`v0.1`)

- **Guardrail engine (`KEEN001`–`KEEN009`):** test requirement scoped per monorepo sub-project (`KEEN001`), diff-aware deleted/skipped test blocking (`KEEN002`–`KEEN003`), assertion and tautology validation (`KEEN004`–`KEEN005`), lexical dead-code detection (`KEEN006`), redacted secret scanning (`KEEN007`), static CI/Docker/K8s supply-chain and diff-weakening checks (`KEEN008`), and zero-dep LCOV/Cobertura/JaCoCo diff coverage (`KEEN009`).
- **16 built-in languages + config extensibility:** TypeScript, JavaScript, Python, Java, Kotlin, C#, Go, Rust, PHP, C/C++, SQL (Postgres), Terraform (HCL), Swift, Ruby, Bash/Shell, and PowerShell, plus `[frameworks.<lang>]` and `[[custom_languages]]` in `.keenrule.toml`.
- **Opt-in structured plugins (`KEEN_PLUGIN`):** parallel, argv-only (no shell, null stdin) runner with 15 built-in SARIF/JSON presets and a 200-finding cap per plugin ([ADR 0002](docs/adr/0002-zero-dependency-rust-core-with-opt-in-plugins.md), [ADR 0005](docs/adr/0005-incremental-cache-lsp-and-ci-supply-chain.md)).
- **Incremental cache (`.keenrule/cache.json`):** zero-dep FNV-1a cache keyed by `(lang_id, mtime, size)` with content-hash fallback and atomic writes ([ADR 0005](docs/adr/0005-incremental-cache-lsp-and-ci-supply-chain.md)).
- **Agent, IDE, and CI integrations:** `keenrule hooks install` (Antigravity, Claude Code, Cursor, Grok CLI, Codex, Gemini CLI, GitHub Copilot, Git pre-commit), GitLab CI template/component, read-only `keenrule mcp`, stdio `keenrule lsp` + VS Code extension (`editors/vscode/`), `keenrule issues` (GitHub/Linear drafts), composite `action.yml`, non-root `Dockerfile`, and multi-target GitHub Releases with `SHA256SUMS.txt`.
- **Outputs & open-core schema:** versioned `CheckReport` JSON, SARIF 2.1.0, offline HTML dashboard with Agent Fix Prompts, `keenrule baseline` ratcheting, expiring `[[policy.overrides]]` waivers, and opt-in `--upload <url>` ([ADR 0001](docs/adr/0001-canonical-report-schema-open-core.md)).

## Shipped (`v0.2`)

- **KEEN010 tamper detection:** base-revision evaluation of policy, ignores, waivers, baseline, and Keenrule hook/CI runners ([ADR 0007](docs/adr/0007-base-revision-tamper-detection.md)).
- **Agent, GitLab, and hook enforcement:** Codex, Gemini CLI, and GitHub Copilot hooks; GitLab CI template/component; Stop adapters that return each host's continue payload.
- **Package manager distribution:** Homebrew formula with release `SHA256SUMS.txt` hashes, `cargo-binstall` metadata, and Action/docs pins for `v0.2.0`.
- **Optional AST feature seam (`--features ast`):** Cargo feature gate declared with zero default C/C++ dependencies ([ADR 0003](docs/adr/0003-lexical-scanner-before-tree-sitter.md), [ADR 0006](docs/adr/0006-optional-ast-feature-gate.md)).
- **Rule signal-to-noise tuning:** `KEEN001`–`KEEN006` false-positive reductions on mainstream frameworks, with regression tests.

## Shipped (`v0.3`)

- **KEEN001–KEEN006 signal on popular stacks:** renamed/retitled tests, cross-file assertion helpers, Cypress/AVA/Go examples, cross-language and workspace coverage, generated manifests, k6 scripts, Next.js/React/library dead-code noise, `node:assert` hints, `*.test.sql` pgTAP files, and Grok Terminal UI PreToolUse enforcement.
- **Builder protections (`KEEN007`, `KEEN011`–`KEEN013`, `keenrule hook-pretool`):** broader SaaS/AI/Supabase secret detection (including committed `.claude/`/`.cursor/`/`.vscode/` configs & `.jsonl` transcripts), backend exposure checks (public secret env vars, client `service_role`, missing/disabled RLS, open Firebase rules), diff-aware agent config review (`KEEN012`), offline dependency typosquats (`KEEN013`), and destructive-command pre-tool hooks across 6 hosts (`ask` on Claude Code, Cursor, Copilot; `deny` on Grok, Codex, Gemini) with HEAD-verified `[pretool].allow` opt-outs.
- **Python test integrity & analyzer diffs (`KEEN014`–`KEEN018`):** Python test inventory diffs, pytest/coverage/conftest settings tampering, test special-casing detection, diff-scoped `ruff`/`ty`/`pyright`/`mypy`/`bandit`/`vulture` findings, and newly added `# noqa`/`# type: ignore` suppressions ([ADR 0008](docs/adr/0008-python-integrity-inventory-and-external-analyzers.md)).
- **AI-slop guardrails (`KEEN020`–`KEEN025`) & 17 plugin presets:** diff-scoped warning checks for type escapes, swallowed errors, over-mocking, opt-in `diff-size` (`max_diff_lines = 800`), compiler strictness weakening, and unvalidated TypeScript boundary parses, plus `knip` and isolated-temp-dir `jscpd` SARIF presets.
- **Zensical documentation site:** dedicated multi-page site (`website/*.md`) with strict CI rule-parity verification, Origami Minimal SVG logo, and social preview.

## Shipped (`v0.4`)

- **Cross-model review handoff (`keenrule review-prompt` & MCP `keenrule_review_prompt`):** emits a deterministic review packet with diff metadata, findings, and unjudged blind spots so frontier models focus tokens on semantic and architectural judgment.
- **Safer onboarding & repo guidance (`keenrule init --dry-run` / `--agents-md`):** previews tailored configs before writing, optionally inserts a delimited `<!-- keenrule-guardrail:start -->` block in `AGENTS.md`, and aligns starter checks and rules.
- **Stronger builder & CI guardrails:** blocks unforced `prisma db push`, `drizzle-kit push`, and `supabase db push` in `keenrule hook-pretool`, narrows `KEEN011` client-exposure exemptions, and flags oversized inline scripts in GitHub Actions `run:` blocks (`KEEN008`).
- **Multi-language signal hardening:** PowerShell `Verb-Noun` + here-strings, Swift Testing inline `@Test func` (including backticked names), Terraform `.tftest.*` + placeholder PEM filtering, Bash heredocs + nested `$(...)`, Homebrew Cask/Formula `KEEN001` skips, Python `pytestmark` alias resolution (`KEEN014`), `KEEN018` 1-based line numbers + `--staged` index reads, and `KEEN020` test/type-test skips.

## Shipped (`v0.5`)

- **Repo posture grading (`keenrule readiness`):** standalone, non-blocking subcommand evaluating 6 statically observable pillars into concrete Tier 0–3 gates, prioritized next steps, explicit local-verification caveats, and a sibling versioned `ReadinessReport` JSON schema ([ADR 0009](docs/adr/0009-readiness-posture-schema-and-tier-model.md)).
- **Claude containment & infra pre-tool guards:** opt-in `keenrule hooks install --harden-claude`, `KEEN012` checks for removed top-level `permissions.deny` and disabled/weakened `sandbox` (including deleted/renamed-away configs), and `terraform-destroy`, `terraform-auto-approve`, `kubectl-delete-namespace`, and `kubectl-delete-all` pre-tool rules.
- **IaC, CI & SQL migration safety:** tracked `*.tfstate*` detection (`KEEN007`), 4-dialect CI `terraform`/`tofu apply -auto-approve` checks (`KEEN008`), `checkov` detection on Kubernetes/Docker repos, and diff-scoped destructive SQL migration DDL warnings (`KEEN011`) with shared lazy `git::added_line_map` caching.

## In Progress (`v0.6`)

- **Unified Keenrule packaging, Origami Minimal identity, and 4-lifecycle Zensical site:** 1:1 parity across `crates.io`, binary, `.keenrule.toml`, `KEENRULE_*` env vars, and fixed-width `KEEN001`–`KEEN025` SARIF rule codes ([ADR 0010](docs/adr/0010-keenrule-brand-and-identifier-unification.md)), paired with Logo 3 (Origami Minimal) and the interactive 4-stage Stealth Console landing site.

## Planned (after `v0.6` & Commercial Keenrule Cloud)

### Open-Source CLI (MIT)

- **Opt-in Tree-sitter language adapters:** graduate high-value languages under `--features ast` in `src/parse.rs` with parity tests against the lexical baseline ([ADR 0006](docs/adr/0006-optional-ast-feature-gate.md)).
- **Optional `+ast` release artifacts:** publish `+ast` binaries alongside the lean default artifact once demand justifies the CI matrix cost ([ADR 0006](docs/adr/0006-optional-ast-feature-gate.md)).
- **Broader ecosystem ergonomics:** additional language/framework entrypoint tuning, plugin presets, and CI/editor integrations requested by users.

### Commercial Keenrule Cloud (Separate Private Control Plane)

Keenrule CLI stays MIT-licensed, local-first, and free forever. Commercial governance features live in a separate private repository (`keenrule-cloud`) that ingests the same canonical `CheckReport` JSON payload via `POST /v1/reports` alongside sibling `ReadinessReport` posture snapshots with zero raw source uploads ([ADR 0001](docs/adr/0001-canonical-report-schema-open-core.md), [ADR 0004](docs/adr/0004-open-core-licensing-and-control-plane-boundary.md), [ADR 0009](docs/adr/0009-readiness-posture-schema-and-tier-model.md)):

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
- [ADR 0009 — Sibling `ReadinessReport` Schema and Tier 0–3 Posture Model](docs/adr/0009-readiness-posture-schema-and-tier-model.md)
- [ADR 0010 — Keenrule Brand and Identifier Unification](docs/adr/0010-keenrule-brand-and-identifier-unification.md)
