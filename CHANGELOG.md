# Changelog

All notable changes to Hawk are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **HAWK001:** ignore `package.json` / other project markers that live under test or fixture directories (`__tests__/package.json`, `src/test`, `fixtures/`), so fixture manifests no longer isolate real package tests from the production files they cover.
- **HAWK004:** stop treating JavaScript/TypeScript `.test(` method calls as test declarations; recognize Vitest/Playwright `expect.poll` (including multiline `expect` / `.poll`), SuperTest `.expect(`, Next.js e2e `await check(...)`, Go/Java helpers named `test*`, JUnit `@TestParameter` (no longer matched as `@Test`), C# generic `Assert.ThrowsExactly<T>` / nested generics, `CollectionAssert`, and NSubstitute `.Received(`; Cypress `.should(`, Rust `assert_snapshot!` / `assert_*` helpers including turbofish, pytest fixtures and nested `def test_*` views, and wrapped Python/Java signatures (`def test_x(` / `throws`).
- **HAWK006:** keep FastAPI/Flask multi-line decorators attached to the following function; count Python f-string interpolations as references; treat Alembic `upgrade`/`downgrade`, Django `clean_*` / admin `lookups`, and Java serialization hooks (`writeReplace`, `readResolve`, …) as entrypoints.

## [0.1.0] - 2026-12-30

### Added
- **Built-in guardrails (`HAWK001`–`HAWK009`):**
  - `HAWK001` (`require-tests`): flags new/modified production files lacking matching test coverage, scoped per sub-project in monorepos.
  - `HAWK002` / `HAWK003` (`no-removed-tests`): catches deleted and skipped/disabled tests across `--staged` and `--base` diffs.
  - `HAWK004` / `HAWK005` (`require-assertions`): detects assertion-free and tautological-only tests with same-file assertion-helper propagation.
  - `HAWK006` (`dead-code`): detects unreferenced functions/symbols while respecting framework entrypoints, tests, and template references.
  - `HAWK007` (`no-secrets`): scans for hardcoded API keys, tokens, private keys, and database URLs with redacted output (`****` / 4-char prefix + `****`).
  - `HAWK008` (`ci-supply-chain`): flags unpinned GitHub Actions, `pull_request_target` + head checkout, `run:` expression injection, `curl | bash`, secret exfiltration, CI diff weakening (`continue-on-error: true`, `allow_failure: true`, removed `hawk check`), root/unpinned Dockerfiles, and privileged or wildcard-RBAC Kubernetes manifests.
  - `HAWK009` (`diff-coverage`): zero-dependency LCOV, Cobertura XML, and JaCoCo XML ingestion (`--coverage <path> --min-coverage <pct>`) enforcing real line coverage on newly added/modified lines.
- **16 built-in languages & monorepo isolation:** TypeScript, JavaScript, Python, Java, Kotlin, C#, Go, Rust, PHP, C/C++, SQL (Postgres), Terraform (HCL), Swift, Ruby, Bash/Shell, and PowerShell (Pester), plus `.hawk.toml` `[frameworks.<lang>]` and `[[custom_languages]]` extensibility.
- **Distribution & Packaging:** drop-in composite GitHub Action (`action.yml` with SHA-256 checksum verification), hardened non-root multi-stage CLI container (`Dockerfile`), Homebrew formula (`packaging/homebrew/hawk.rb`), `cargo-binstall` metadata, and `mise`-compatible multi-target GitHub Releases.
- **Autofix & Smart Onboarding:** `hawk fix --pin-actions [--dry-run]` resolves mutable GitHub Action tags (`@v4`) to full 40-char peeled commit SHAs; `hawk init --detect` / `--interactive` detects languages, monorepo roots, and installed external analyzers to generate `.hawk.toml`.
- **Incremental cache (`.hawk/cache.json`):** zero-dep 64-bit FNV-1a cache with `(lang_id, mtime, size)` fast path, content-hash fallback after `git checkout`, automatic invalidation on version/schema/config changes, atomic temp-file writes, auto-generated `.hawk/.gitignore`, and `--no-cache`.
- **Structured parallel plugins (`HAWK_PLUGIN`):** opt-in `[[plugins]]` executed in parallel (`std::thread::scope`) strictly argv-only with null stdin (never via a shell), with a 200-finding cap per plugin and 15 built-in parsers/presets for SARIF, Ruff, Oxlint, golangci-lint, PHPStan, SwiftLint, PMD, Detekt, TFLint, Checkov, Wiz CLI, ShellCheck, Hadolint, Trivy, Zizmor, and sqruff (plus `auto`/`generic` custom commands).
- **Native MCP & LSP servers:**
  - `hawk mcp`: read-only newline-delimited JSON-RPC 2.0 stdio server exposing `hawk_check` and `hawk_languages` (baselining stays strictly human/CLI via `hawk baseline`, and untrusted repo plugins are disabled by default unless `HAWK_TRUST_PLUGINS=1`).
  - `hawk lsp`: zero-dep `Content-Length` stdio LSP server publishing diagnostics on open/change/save (including live unsaved buffers and stale-URI clearing) with `WorkspaceEdit` quick-fix code actions, paired with a publish-ready VS Code extension under `editors/vscode/` (plus Neovim and Zed setup).
- **AI agent & Git hooks (`hawk hooks install`):** idempotent setup for `antigravity`, `claude`, `cursor`, `grok`, `git` (`pre-commit`), or `all`.
- **Baseline ratcheting & policy-as-code:** `hawk baseline` (`.hawk-baseline.json`) blocks only new violations on PRs; `.hawk.toml` supports `[policy.rules]` (`off` / `warn` / `error`) and path-scoped `[[policy.overrides]]` with `owner`, `reason`, and expiring `expires` waivers.
- **Issue queue automation (`hawk issues`):** deduplicated agent-ready issue drafts in Markdown dry-run or `--format json`, with `--create` support for GitHub (`gh` CLI) and Linear (`LINEAR_API_KEY` GraphQL API).
- **Outputs & open-core schema:** canonical versioned `CheckReport` JSON (`--format json`), SARIF 2.1.0 (`--format sarif`), self-contained offline HTML dashboard (`--dashboard`) with one-click agent fix prompts, and opt-in `--upload <url>`.
- **CI & release supply chain:** cross-platform test matrix (Linux, macOS, Windows), PR SARIF upload to GitHub Code Scanning, SHA-pinned GitHub Actions, `--locked` builds, and multi-target release archives with `SHA256SUMS.txt`.
