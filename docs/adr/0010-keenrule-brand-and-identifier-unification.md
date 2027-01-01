# Keenrule Brand, Packaging, and Identifier Unification

`Keenrule` standardizes on a single, collision-free identifier across every engineering, packaging, and runtime surface: `crates.io` crate (`keenrule`), installed executable (`keenrule`), repository configuration (`.keenrule.toml`), baseline (`.keenrule-baseline.json`), incremental cache (`.keenrule/cache.json`), environment variables (`KEENRULE_*`), inline suppressions (`keenrule:ignore`), MCP tool names (`keenrule_*`), and fixed-width SARIF rule codes (`KEEN001`–`KEEN025`, `KEEN_PLUGIN`).

## Context

Developer guardrails touch four distinct surfaces across a repository's AI coding lifecycle:

1. **Realtime inner loop:** `keenrule hook-pretool`, `keenrule hook-stop`, `keenrule lsp`, and `keenrule mcp` running inside developer terminals, editors, and coding-agent hosts.
2. **Repository onboarding:** `keenrule readiness`, `keenrule init --detect --dry-run --agents-md`, and `keenrule baseline` inspecting and bootstrapping local repo hygiene.
3. **Pull-request CI gates:** `keenrule check --base origin/main`, SARIF 2.1.0 uploads to GitHub Code Scanning / GitLab Security, and base-revision `KEEN010` tamper detection.
4. **Pre-release and cross-model audits:** `keenrule check --all --dashboard`, `keenrule review-prompt`, and `keenrule issues`.

Using a generic or overloaded short name across those four surfaces creates real operational hazards:

- **Registry and `$PATH` collisions:** Generic names collide with existing `crates.io` crates, Homebrew formulae, and unrelated binaries already on developer or CI `$PATH`, forcing split names (installing package `X-cli` to invoke binary `Y` with config `.Z.toml`).
- **CI secret and env-var collisions:** Short environment prefixes risk colliding with unrelated vendor SDKs or CI variables when teams configure `KEENRULE_API_KEY`, `KEENRULE_NO_CACHE`, or `KEENRULE_TRUST_PLUGINS`.
- **SARIF rule-ID instability:** Security scanners ingested by GitHub Code Scanning and GitLab Security index findings by `ruleId`. Changing rule prefixes after broad enterprise adoption breaks alert continuity, alert dismissals, and dashboard trends.

## Considered Options

- **Split crate name vs. binary name (e.g., suffixed crate with a short binary):** Unblocks publishing on `crates.io` quickly, but introduces permanent cognitive friction across `cargo install`, Homebrew, Docker, CI templates, hook installers, and troubleshooting docs, and still leaves `$PATH` and env-var collisions unresolved.
- **Namespace-prefixed rule codes (e.g., `KR-001` or `KEENRULE-001`):** Descriptive, but variable-length or hyphenated prefixes clutter dense terminal output, tabular dashboards, and inline policy tables compared to a compact fixed-width code.
- **Unified `Keenrule` / `keenrule` / `KEEN001`–`KEEN025` contract (selected):** Establishes exact 1:1 parity across every distribution channel and runtime identifier while keeping SARIF rule IDs compact, uppercase, alphanumeric, and 7 characters wide.

## Decision

1. **1:1 package, binary, and repository parity:** Publish and distribute under the single name `keenrule` across `crates.io` (`cargo install keenrule`), Homebrew (`packaging/homebrew/keenrule.rb`), GitHub Releases, GitHub Actions (`michaelbrewer/keenrule`), GitLab CI (`templates/keenrule.yml`, `templates/keenrule.gitlab-ci.yml`), and the Zensical documentation site (`https://michaelbrewer.github.io/keenrule/`).
2. **Scoped repository files, markers, and env vars:** Standardize all repository artifacts on `.keenrule.toml`, `.keenrule-baseline.json`, `.keenrule/cache.json`, `keenrule:ignore`, `<!-- keenrule-guardrail:start -->`, `<!-- keenrule-issue-key: ... -->`, agent rule/hook files (`.agents/rules/keenrule.md`, `.cursor/rules/keenrule.mdc`, `.grok/hooks/keenrule.json`, `.grok/rules/keenrule.md`, `.github/hooks/keenrule.json`), MCP tools (`keenrule_check`, `keenrule_languages`, `keenrule_review_prompt`), and the `KEENRULE_*` env prefix (`KEENRULE_API_KEY`, `KEENRULE_NO_CACHE`, `KEENRULE_TRUST_PLUGINS`).
3. **Fixed-width SARIF-safe rule codes:** Assign built-in numeric guardrails 7-character fixed-width codes (`KEEN001`–`KEEN018`, `KEEN020`–`KEEN025`) plus `KEEN_PLUGIN` for structured external analyzers. Fixed width preserves clean column alignment in terminal and dashboard tables (`tabular-nums`) and remains strictly ASCII alphanumeric/underscore for SARIF 2.1.0 consumers.
4. **Commercial boundary alignment:** Keep the separate private control plane aligned under `Keenrule Cloud` (`keenrule-cloud`, ADR 0004) so trademark protection and `CheckReport` / `ReadinessReport` ingestion (`tool = "keenrule"`) remain unambiguous.

## Consequences

- Every install path (`cargo install keenrule`, Homebrew, GitHub Releases, GitHub Action, GitLab component, Docker) maps 1:1 to the `keenrule` executable and `.keenrule.toml` config with zero name translation.
- `$PATH`, `crates.io`, Homebrew, and CI environment variables (`KEENRULE_*`) avoid collisions with common system or third-party tools across all four agent lifecycles.
- `KEEN001`–`KEEN025` and `KEEN_PLUGIN` are treated as durable public identifiers in `src/sarif.rs`, `CheckReport`, SARIF 2.1.0 exports, and `website/rules.md` (enforced in CI by `scripts/check-site-rules.py`).
- Any future rule additions allocate the next sequential `KEEN0NN` code rather than altering existing codes, preserving GitHub Code Scanning and baseline fingerprint continuity.
