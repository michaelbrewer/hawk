# Hawk

![Hawk — Sub-second Guardrails for AI Coding Agents](./docs/assets/hawk-social-preview.png)

**Fast, zero-config Rust guardrails that keep AI coding agents honest.**

[Live Website &amp; Interactive Demo](https://michaelbrewer.github.io/hawk/) · [60-Second Launch Kit](docs/LAUNCH_KIT.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

AI coding agents are great at shipping code quickly—and notorious for cutting corners when tests fail: skipping tests, deleting failing cases, writing assertion-free "smoke" tests, or leaving dead helper functions behind.

**Hawk** runs locally in milliseconds with zero runtime dependencies, catches those shortcuts deterministically, and emits **actionable fix prompts** designed to be fed straight back to an AI coding agent—along with a self-contained offline HTML dashboard and a canonical JSON report schema.

---

## Built-in Guardrails (`HAWK001`–`HAWK018`, `HAWK020`–`HAWK025`)

| Check | Rule Code | What It Catches |
| --- | --- | --- |
| `require-tests` | `HAWK001` | New or modified production files that lack matching test coverage (scoped per sub-project; counts cross-language and sibling-workspace tests; ignores generated manifests, Homebrew Cask/Formula manifests, and k6 load scripts). |
| `no-removed-tests` | `HAWK002` | Existing test cases deleted in your git diff (`--staged` or `--base`). Renamed or retitled tests are not treated as deletions. |
| `no-removed-tests` | `HAWK003` | Test cases disabled or skipped (e.g. `.skip`, `@Ignore`, `#[ignore]`, `@pytest.mark.skip`). |
| `require-assertions` | `HAWK004` | Test functions that contain no real assertion calls (propagates assertion helpers across files; recognizes Cypress `.contains(` and Go `Example` tests). |
| `require-assertions` | `HAWK005` | Test functions that only contain tautological/trivial assertions (e.g. `assert!(true)`, `expect(true).toBe(true)`). |
| `dead-code` | `HAWK006` | Unreferenced functions/symbols that are not framework entrypoints, tests, public library exports, React components/hooks, or MDX/template refs. |
| `no-secrets` | `HAWK007` | Hardcoded API keys, tokens, private keys, DB connection strings, and tracked Terraform/OpenTofu state files (`*.tfstate`, `*.tfstate.backup`) (redacted in output; scans code + `.env`/YAML/JSON/TOML/Dockerfile, plus committed MCP configs, agent settings, and chat/transcript logs such as `.claude/`, `.cursor/`, `.vscode/mcp.json`, and `.jsonl`). Covers Supabase `sb_secret_` keys and `service_role` JWTs, Stripe `sk_live_`, Anthropic, OpenAI, OpenRouter, xAI, Groq, Linear, Slack, SendGrid, Resend, and Google keys. Intentionally public keys such as Supabase anon/publishable keys, well-known `supabase-demo` JWTs, placeholder/example database URLs, `*.tfstate.example`/`.sample`/`.template` files, Stripe test keys, and test/fixture paths are ignored. |
| `ci-supply-chain` | `HAWK008` | Unpinned GitHub Actions (`@v4` vs 40-char SHA), `pull_request_target` + head checkout, `run:` expression injection, `curl \| bash`, secret exfiltration, CI diff weakening (`continue-on-error: true` / removed `hawk check`), CI `terraform`/`tofu apply -auto-approve` (error on PR/MR triggers, warning on ungated jobs without `environment:`), root/unpinned Dockerfiles, and privileged/wildcard-RBAC Kubernetes manifests. |
| `diff-coverage` | `HAWK009` | Changed executable lines below threshold (`--coverage lcov.info\|coverage.xml\|jacoco.xml --min-coverage 80`) from Jest/Vitest/pytest/Go/Cargo/JaCoCo. |
| `tamper-detection` | `HAWK010` | Diff-aware policy tampering: disabled checks (including `HAWK011`–`HAWK018` and `HAWK020`–`HAWK025`), weakened policy defaults, raised `max_diff_lines`, new ignores, waivers, or `[pretool].allow` entries, baseline edits that hide findings in the same diff, new `hawk:ignore` suppressions (cannot hide `HAWK007`, `HAWK008`, `HAWK011`, or `HAWK020`–`HAWK025` promoted to `error`), `disableAllHooks: true`, and removed or weakened Hawk hook/CI runners (including `hawk hook-pretool`). Evaluated against the **base** revision so the weakening cannot hide the finding. |
| `backend-exposure` | `HAWK011` | Builder backend mistakes: secret-bearing `NEXT_PUBLIC_` / `VITE_` / `EXPO_PUBLIC_` / `REACT_APP_` env vars, Supabase service-role usage in client code, Supabase tables created without RLS, disabled RLS, wide-open Firebase rules, and diff-scoped destructive SQL migrations (`DROP TABLE`, `TRUNCATE`, `ALTER TABLE ... DROP COLUMN`, unguarded `DELETE FROM` — warning). |
| `agent-config` | `HAWK012` | Diff review of agent configs: **error** on `mcp-server-modified`, `permission-bypass`, `hooks-disabled`, `permission-deny-removed`, `sandbox-disabled`, and `sandbox-weakened`; **warning** on `mcp-server-added`, `skill-added`, `skill-modified`, `auto-run`, and `mcp-auto-enable`. |
| `dependency-review` | `HAWK013` | Diff review of offline typosquat names close to popular packages (**error**) across `package.json`, `requirements*.txt`/`requirements*.in`, `pyproject.toml`, and `Cargo.toml`. Ordinary new dependencies are not flagged. No registry lookup; scans stay offline. |
| `test-integrity` | `HAWK014` | Python tests that gain xfail/skipif/expectedFailure or module/class `pytestmark`, lose `parametrize` cases, weaken assertions, return before asserting, or are overwritten in place. Recognizes camelCase unittest names and pytest-check / numpy / pandas / hypothesis-style assertions. |
| `test-settings` | `HAWK015` | Loosened pytest/coverage config (`addopts` filters, `--deselect`, `--ignore`, `testpaths`, `norecursedirs`, `collect_ignore`, coverage floors), conftest hooks that drop tests or rewrite results, and files that shadow pytest or Python startup. |
| `test-special-casing` | `HAWK016` | Production code that checks whether a test runner is active, reads test files, or returns a base test's expected value for its exact input. |
| `python-analyzers` | `HAWK017` | New findings from installed `ruff` and `ty` versus the base revision (warnings). `pyright`, `mypy`, `bandit`, and `vulture` run only when the repo already configures them. Missing tools are skipped. |
| `silenced-checks` | `HAWK018` | Newly added `# noqa`, `# type: ignore`, `# ty: ignore` (and similar) suppressions, plus weakened Ruff/ty/mypy/pyright config. |
| `type-escape` | `HAWK020` | Newly added type-escape hatches: `as any`, `as unknown as`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, and equivalents (`cast(Any`, `@SuppressWarnings("unchecked")`, `#pragma warning disable`, `//nolint`). Python `# type: ignore` / `# noqa` are handled by `HAWK018`. Default: **warning**. |
| `swallowed-errors` | `HAWK021` | Empty `catch` blocks, Python `except: pass`, and unambiguous ignored Go errors (`_ = err`, empty `if err != nil {}`). A nearby explanatory comment waives the finding. Default: **warning**. |
| `over-mocking` | `HAWK022` | Tests that mock the module under test, plus a mock-to-assertion ratio heuristic (≥4 mocks and mocks > 2× assertions). Default: **warning**. |
| `diff-size` | `HAWK023` | Opt-in oversized-diff review flag (`[checks] diff_size = true`, default `max_diff_lines = 800`). Off by default. Default: **warning**. |
| `strictness-weakening` | `HAWK024` | Diffs that weaken compiler/type-checker strictness (`tsconfig`/`jsconfig` `strict`/`noImplicitAny`/`strictNullChecks`/…, Java `failOnWarning`/`-Werror`, C# `Nullable`/`TreatWarningsAsErrors`/`#nullable disable`). Python tool config is handled by `HAWK018`. Default: **warning**. |
| `unvalidated-parse` | `HAWK025` | Narrow TypeScript boundary check for `JSON.parse(...) as T` and `.json() as T` without nearby schema validation. Skips test files and `as unknown`. Default: **warning**. |
| `plugin:<name>` | `HAWK_PLUGIN` | Structured file/line findings from 17 built-in opt-in parallel argv-only external analyzers (`ruff`, `oxlint`, `golangci-lint`, `phpstan`, `swiftlint`, `pmd`, `detekt`, `tflint`, `checkov`, `trivy`, `zizmor`, `wiz`, `shellcheck`, `hadolint`, `sqruff`, `knip`, `jscpd`, or any SARIF tool). |

---

## Supported Languages & Frameworks

Hawk ships with built-in support for **16 languages & IaC/DB stacks**, **monorepo project isolation**, and full `.hawk.toml` extensibility:

| Language | Built-in Framework & Test Awareness |
| --- | --- |
| **TypeScript** | React, Next.js, NestJS, Express, Jest, Vitest, Playwright |
| **JavaScript** | React, Next.js, Express, Jest, Vitest, Mocha, Node test |
| **Python** | pytest, unittest, FastAPI, Flask, Django, Celery, Pydantic |
| **Java** | Spring Boot, Quarkus, Micronaut, JUnit 4/5, Mockito, AssertJ |
| **Kotlin** | Spring Boot, Ktor, JUnit 5, Kotest, MockK, AssertK |
| **C#** | ASP.NET Core, xUnit, NUnit, MSTest, FluentAssertions |
| **Go** | `testing`, testify, `net/http`, Gin, Echo, Fiber |
| **Rust** | `cargo test`, Tokio, Axum, Actix-web, Rocket, Tauri, Serde |
| **PHP** | Laravel, Symfony, PHPUnit, Pest |
| **C / C++** | GoogleTest, Catch2, doctest, CMake/CTest |
| **SQL (Postgres)** | PostgreSQL, pgTAP, dbt, Flyway, Liquibase, Supabase |
| **Terraform (HCL)** | Terraform, OpenTofu, `terraform test`, Terratest |
| **Swift** | SwiftUI, AppKit, UIKit, XCTest, Swift Testing, Vapor |
| **Ruby** | Ruby on Rails, RSpec, Minitest, Sidekiq, Rake |
| **Bash / Shell** | Bash, BATS (`bats-core`), `shunit2`, ShellCheck (opt-in plugin) |
| **PowerShell** | PowerShell, Pester (`*.Tests.ps1`), PSScriptAnalyzer |

### Monorepo Support

- Run `hawk check` at the repo root: `require-tests` automatically scopes coverage per sub-project (detecting `Cargo.toml`, `package.json`, `pom.xml`, `build.gradle*`, `pyproject.toml`, `go.mod`, `composer.json`, `main.tf`, `dbt_project.yml`, or `.hawk.toml`) so tests in `services/billing` never excuse untested changes in `services/auth`.
- Run `hawk check services/billing` to scope scans and `.hawk.toml` lookup directly to a single sub-project.

### Customizing with `.hawk.toml`

Run `hawk init` to generate a starter `.hawk.toml`. You can:
- Extend any built-in language with custom framework annotations, entrypoint names, or assertion patterns (`[frameworks.<lang>]`).
- Register additional languages (`[[custom_languages]]`).
- Plug in external linters or static analyzers (`[[plugins]]`), whose failures surface alongside native rules as `HAWK_PLUGIN` findings.

---

## Quick Start

### Try the 60-Second Interactive Demo

```bash
./scripts/demo.sh
```

Spins up a throwaway repo in `/tmp`, simulates an AI agent cutting corners across `HAWK001`–`HAWK008`, shows Hawk catching every shortcut in ~115 ms with exact Agent Fix Prompts, applies the fixes, and passes cleanly.

### Install

```bash
# From source (Rust 1.85+ / Edition 2024)
cargo install --path .
```

Prebuilt binaries for macOS, Linux, and Windows (`SHA256SUMS.txt` verified, `mise`-compatible) are published on GitHub Releases.

### Run Guardrails

```bash
# PR workflow: diff-scoped check against main (fast default for PRs)
hawk check --base origin/main

# Check working tree changes against HEAD
hawk check

# Check only staged changes (ideal for pre-commit hooks)
hawk check --staged

# Snapshot legacy debt once so future PRs only block NEW violations (ratcheting)
hawk baseline

# Scan the entire repository and generate a self-contained offline HTML dashboard
hawk check --all --dashboard hawk-report.html

# Emit canonical JSON or SARIF 2.1.0 (for GitHub Code Scanning / GitLab Security)
hawk check --format json
hawk check --base origin/main --format sarif > hawk.sarif

# One-command hook setup (Antigravity, Claude Code, Cursor, Grok, Codex, Gemini CLI, Copilot, Git)
hawk hooks install --target all
hawk hooks install --target claude --harden-claude      # also merge baseline permissions.deny rules for .env*/keys/.tfstate*

# Run Hawk as a native MCP stdio server (read-only: hawk_check, hawk_languages; baselining stays human-only CLI)
hawk mcp

# Run Hawk as a native IDE LSP stdio server (VS Code, Cursor, Neovim, Zed — see editors/vscode/)
hawk lsp

# Enforce diff line coverage from LCOV, Cobertura XML, or JaCoCo XML (HAWK009)
hawk check --base origin/main --coverage lcov.info --min-coverage 80

# Disable the local incremental cache (.hawk/cache.json) when needed
hawk check --all --no-cache

# Background agent mode: generate deduplicated, agent-ready GitHub or Linear issues
hawk issues --max 5                                     # dry-run Markdown preview
hawk issues --format json                               # structured work queue for agents
hawk issues --provider github --create                  # create via `gh` CLI (deduplicated)
hawk issues --provider linear --team <TEAM_ID> --create # create via Linear GraphQL API (LINEAR_API_KEY)

# List all built-in + configured languages and frameworks
hawk languages

# Auto-pin unpinned GitHub Actions (@v4 -> 40-char commit SHA # v4)
hawk fix --pin-actions --dry-run
hawk fix --pin-actions

# Create a starter or auto-detected .hawk.toml (detects languages, monorepo roots & installed plugins)
hawk init --detect        # non-interactive auto-detection
hawk init --interactive   # guided onboarding wizard

# Assess static local repo posture for safe AI coding agent workflows (Tier 0–3, non-blocking by default)
hawk readiness
hawk readiness --format json
hawk readiness --min-tier 2   # optional onboarding gate (exits 1 if tier < 2)
```

Open `hawk-report.html` directly in any browser (`file://`) to inspect KPIs, filter findings by check/severity/language, copy single or batched **Agent Fix Prompts**, or download the canonical JSON report.

---

## AI Agent, PR & Git Hook Integration

Run `hawk hooks install --target all` (or pick `antigravity`, `claude`, `cursor`, `grok`, `codex`, `gemini`, `copilot`, `git`) to install hooks automatically. Existing hook files are merged in place, re-running install is idempotent, and older Hawk entries that invoked plain `hawk check` are upgraded to the enforcing adapters below.

Stop / AfterAgent adapters print the host's continue payload and Hawk fix prompts when findings remain. They fail open if `hawk check` itself cannot run, and they honor each host's loop guard (`continuationActive` / `executionNum` for Antigravity, Cursor `loop_count` / `loop_limit`, and `stop_hook_active` / `stopHookActive` on Claude Code, Grok, Codex, Gemini CLI, and Copilot).

- **Antigravity:** `.agents/hooks.json` (`Stop` hook running `hawk hook-antigravity-stop`) + `.agents/rules/hawk.md`. On failure the adapter returns `{"decision":"continue","reason":"..."}`. Currently uses `Stop` hooks only (destructive-command guard tracked in Issue #18).
- **Claude Code:** `.claude/settings.json` (`Stop` hook running `hawk hook-stop --agent claude` + `PreToolUse` hook with matcher `Bash|PowerShell` running `hawk hook-pretool --agent claude`). Claude Code treats exit `1` as non-blocking, so Stop returns `{"decision":"block","reason":"..."}`, and PreToolUse returns `ask` on destructive commands. Pass `--harden-claude` (with `--target claude` or `--target all`) to idempotently merge baseline `permissions.deny` rules for `.env*`, `**/*.pem`, `**/*.key`, and `**/*.tfstate*`.
- **Cursor:** `.cursor/hooks.json` (`stop` hook running `hawk hook-stop --agent cursor` + `beforeShellExecution` hook running `hawk hook-pretool --agent cursor`) + `.cursor/rules/hawk.mdc`. Cursor continues only when `stop` prints a non-empty `followup_message`, and `beforeShellExecution` returns `ask` on destructive commands.
- **Grokbot / Grok CLI:** `.grok/hooks/hawk.json` (`PreToolUse` with matcher `Bash|run_terminal_command` and `failClosed: true` + `Stop`) + `.grok/rules/hawk.md` (Terminal UI loads `*.md` in `.grok/rules/`; a compatibility copy is also written to `.grok/hawk-agent.md`). Project hooks use Grok's official `{ "hooks": { ... } }` schema. In the Grok Terminal UI only `PreToolUse` and `UserPromptSubmit` gate, and `Stop` stdout is ignored, so Hawk denies destructive commands and denies `git commit` / `git push` on `PreToolUse` when the working-tree `hawk check` fails. Agents Window / Grok Build desktop also get a Cursor-style `stop` hook in `.cursor/hooks.json`. Trust the folder with `/hooks-trust` before project hooks run.
- **OpenAI Codex:** `.codex/hooks.json` (`Stop` hook running `hawk hook-stop --agent codex` + `PreToolUse` hook with matcher `Bash|shell|exec_command` running `hawk hook-pretool --agent codex`, returning `deny` on destructive commands). Review and trust the hook with `/hooks` before Codex will run it.
- **Gemini CLI:** `.gemini/settings.json` (`AfterAgent` hook running `hawk hook-stop --agent gemini` + `BeforeTool` hook with matcher `run_shell_command|Shell` running `hawk hook-pretool --agent gemini`, returning `deny` on destructive commands). On failure `AfterAgent` returns `{"decision":"deny","reason":"..."}` so Gemini retries with the fix prompts. Gemini ignores project hooks until the folder is trusted (`GEMINI_CLI_TRUST_WORKSPACE=true` or the interactive trust prompt).
- **GitHub Copilot coding agent / CLI:** `.github/hooks/hawk.json` (`sessionStart` installs a checksum-verified Hawk binary when missing; `preToolUse` runs `hawk hook-pretool --agent copilot`, returning `ask` on destructive commands; `agentStop` runs `hawk hook-stop --agent copilot`), Hawk rules appended to `.github/copilot-instructions.md`, and `.github/workflows/copilot-setup-steps.yml` when that file is not already present (installs Hawk for Copilot sessions that run on GitHub Actions).
- **Destructive-command guard (`hawk hook-pretool`):** matching commands (`recursive-delete`, `git-reset-hard`, `git-clean`, `git-force-push`, `git-force-with-lease`, `schema-reset`, `supabase-db-reset`, `drop-database`, `terraform-destroy`, `terraform-auto-approve`, `kubectl-delete-namespace`, `kubectl-delete-all`) **ask** for human approval on **Claude Code**, **Cursor**, and **GitHub Copilot**, and **deny** (fail closed) on **Grok CLI**, **Codex**, and **Gemini CLI** because those hosts only reliably honor an explicit `deny`. Opt out individual rule IDs via `.hawk.toml` `[pretool] allow = ["git-force-with-lease", "supabase-db-reset"]` (newly added entries in PR diffs are flagged by `HAWK010`). **Antigravity** currently uses Stop hooks only (Issue #18). This is pattern matching, not a sandbox: obfuscated commands can still run, and hosts without a blocking hook are unprotected.
- **Git:** `.git/hooks/pre-commit` (`hawk check --staged`)

### Pull Request CI Gate (GitHub Actions)

Drop Hawk into any GitHub Actions workflow using the included [`action.yml`](action.yml) or [`Dockerfile`](Dockerfile):

```yaml
- name: Run Hawk PR Guardrails
  uses: michaelbrewer/hawk@d3945e1b229b71c03d4528d50f8347609f3497b8 # v0.4.0
  with:
    upload-sarif: true
```

### Pull Request CI Gate (GitLab CI)

Copy [`templates/hawk.gitlab-ci.yml`](templates/hawk.gitlab-ci.yml) into your pipeline, or include it remotely:

```yaml
include:
  - remote: https://raw.githubusercontent.com/michaelbrewer/hawk/main/templates/hawk.gitlab-ci.yml
```

The same job is also packaged as a GitLab CI/CD component in [`templates/hawk.yml`](templates/hawk.yml) (`stage`, `hawk_version`, `hawk_args`, `fail_on_error` inputs). Use the remote include above from this GitHub repository; `include:component` works after the component is published to a GitLab instance.

### Legacy Migration & Policy-as-Code

1. Run `hawk baseline` once to commit `.hawk-baseline.json` (snapshots existing legacy findings).
2. On every PR, `hawk check --base origin/main` blocks **only new violations** and tracks how many legacy findings were fixed.
3. Configure per-rule `off` / `warn` / `error`, path-scoped overrides (`[[policy.overrides]]`), and expiring waivers (`expires = "YYYY-MM-DD"`) in `.hawk.toml`.
4. Diff scans (`hawk check --base origin/main`) also run `HAWK010`. Tightening policy is silent; weakenings are errors. Review those findings instead of treating a green local `--skip` run as approval. After the weakened policy lands on the base branch, it becomes the next baseline.

---

## Open-Core Architecture

Hawk is designed around a canonical, versioned **`CheckReport` JSON schema** (`schema_version`, ADR 0001) for guardrail findings, paired with a sibling versioned **`ReadinessReport` JSON schema** (`hawk readiness --format json`, ADR 0009) for non-blocking repository posture snapshots:

- **Open-Source Core (MIT — this repository):**
  - Fast local Rust CLI (`hawk check`, `hawk readiness`, `hawk baseline`, `hawk hooks install`, `hawk issues`, `hawk mcp`, `hawk lsp`, `hawk languages`, `hawk init`)
  - Built-in multi-language guardrails (`HAWK001`–`HAWK018`, `HAWK020`–`HAWK025`), incremental `.hawk/cache.json`, drop-in [`action.yml`](action.yml) & [`Dockerfile`](Dockerfile), and 17 built-in SARIF/JSON structured plugin presets (`ruff`, `oxlint`, `golangci-lint`, `phpstan`, `swiftlint`, `pmd`, `detekt`, `tflint`, `checkov`, `trivy`, `zizmor`, `wiz`, `shellcheck`, `hadolint`, `sqruff`, `knip`, `jscpd`)
  - Zero-dependency static HTML dashboard (`--dashboard hawk-report.html`) with one-click agent fix prompts and JSON/SARIF export
- **Future Hosted Cloud (Commercial):**
  - Ingests `CheckReport` JSON (`POST /v1/reports`) alongside sibling `ReadinessReport` posture snapshots without uploading raw source code
  - PR quality gates, locked org policies, governed expiring waivers, immutable audit logs, Agent Reliability scoring, and SOC 2 compliance evidence exports

No telemetry is ever sent by the open-source CLI; local scans stay 100% on your machine unless you explicitly pass `--upload`.

See also: [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) · [docs/LAUNCH_KIT.md](docs/LAUNCH_KIT.md) · [editors/vscode/](editors/vscode/README.md)

---

## License

MIT License — see [LICENSE](LICENSE).
