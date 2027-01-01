# Keenrule

![Keenrule — Your coding agent writes fast. Keenrule watches its hands.](./docs/assets/keenrule-social-preview.png)

**Your coding agent writes fast. Keenrule watches its hands.**

*Deterministic Rust guardrails across the full AI coding lifecycle — **~100 ms, 0 LLM tokens, zero runtime dependencies, MIT open source.***

[Live Website &amp; Interactive Demo](https://michaelbrewer.github.io/keenrule/) · [Install &amp; Quick Start](https://michaelbrewer.github.io/keenrule/quick-start/) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

AI coding agents ship features in minutes—and quietly cut corners when something pushes back: deleting failing tests, adding `.skip`, writing `assert True` stubs, leaving dead helpers, pasting credentials, exposing backend keys, running destructive shell commands, or weakening CI so the build turns green.

Asking another LLM to police the first LLM is slow, nondeterministic, and burns tokens on mechanical checks. **Keenrule** compiles to a single native Rust binary that catches those shortcuts deterministically in milliseconds and hands back exact **Agent Fix Prompts**—so frontier models spend tokens on architecture, not babysitting.

---

## Four-Stage AI Lifecycle Coverage

| Lifecycle Stage | Commands &amp; Surfaces | What Keenrule Does (**0 LLM Tokens**) |
| --- | --- | --- |
| **1. Realtime Inner Loop** | `keenrule hook-pretool`, `keenrule hook-stop`, `keenrule lsp`, `keenrule mcp` | Intercepts destructive shell &amp; schema commands (`rm -rf`, `git push --force`, `prisma db push`, `DROP TABLE`) *before* execution, surfaces live editor diagnostics, and feeds deterministic fix prompts back to your agent on Stop. |
| **2. Repo Onboarding** | `keenrule readiness`, `keenrule init --detect --dry-run --agents-md`, `keenrule baseline` | Grades local agent-readiness posture (**Tier 0–3** across 6 static pillars), previews and writes tailored `.keenrule.toml` + `AGENTS.md` guidance, and snapshots legacy debt once so future PRs only block new regressions. |
| **3. Pull-Request Gates** | `keenrule check --base origin/main`, `action.yml`, GitLab CI, SARIF 2.1.0 | Enforces 24 built-in rules (`KEEN001`–`KEEN018`, `KEEN020`–`KEEN025`) + 17 opt-in SARIF/JSON plugins, and runs base-revision `KEEN010` tamper detection so an agent cannot weaken policy or hooks in the same PR. |
| **4. Pre-Release &amp; Cross-Model Audits** | `keenrule check --all --dashboard`, `keenrule review-prompt`, `keenrule issues` | Exports an offline HTML dashboard, packages diff metadata + findings + static blind spots into a cross-model review prompt for frontier reviewers, and generates deduplicated GitHub/Linear cleanup queues. |

---

## Built-in Guardrails (`KEEN001`–`KEEN018`, `KEEN020`–`KEEN025`)

| Check | Rule Code | What It Catches |
| --- | --- | --- |
| `require-tests` | `KEEN001` | New or modified production files that lack matching test coverage (scoped per sub-project; counts cross-language and sibling-workspace tests; ignores generated manifests, Homebrew Cask/Formula manifests, and k6 load scripts). |
| `no-removed-tests` | `KEEN002` | Existing test cases deleted in your git diff (`--staged` or `--base`). Renamed or retitled tests are not treated as deletions. |
| `no-removed-tests` | `KEEN003` | Test cases disabled or skipped (e.g. `.skip`, `@Ignore`, `#[ignore]`, `@pytest.mark.skip`). |
| `require-assertions` | `KEEN004` | Test functions that contain no real assertion calls (propagates assertion helpers across files; recognizes Cypress `.contains(` and Go `Example` tests). |
| `require-assertions` | `KEEN005` | Test functions that only contain tautological/trivial assertions (e.g. `assert!(true)`, `expect(true).toBe(true)`). |
| `dead-code` | `KEEN006` | Unreferenced functions/symbols that are not framework entrypoints, tests, public library exports, React components/hooks, or MDX/template refs. |
| `no-secrets` | `KEEN007` | Hardcoded API keys, tokens, private keys, DB connection strings, and tracked Terraform/OpenTofu state files (`*.tfstate`, `*.tfstate.backup`) (redacted in output; scans code + `.env`/YAML/JSON/TOML/Dockerfile, plus committed MCP configs, agent settings, and chat/transcript logs such as `.claude/`, `.cursor/`, `.vscode/mcp.json`, and `.jsonl`). Covers Supabase `sb_secret_` keys and `service_role` JWTs, Stripe `sk_live_`, Anthropic, OpenAI, OpenRouter, xAI, Groq, Linear, Slack, SendGrid, Resend, and Google keys. Intentionally public keys such as Supabase anon/publishable keys, well-known `supabase-demo` JWTs, placeholder/example database URLs, `*.tfstate.example`/`.sample`/`.template` files, Stripe test keys, and test/fixture paths are ignored. |
| `ci-supply-chain` | `KEEN008` | Unpinned GitHub Actions (`@v4` vs 40-char SHA), `pull_request_target` + head checkout, `run:` expression injection, oversized inline scripts in `run:` blocks, `curl \| bash`, secret exfiltration, CI diff weakening (`continue-on-error: true` / removed `keenrule check`), CI `terraform`/`tofu apply -auto-approve` (error on PR/MR triggers, warning on ungated jobs without `environment:`), root/unpinned Dockerfiles, and privileged/wildcard-RBAC Kubernetes manifests. |
| `diff-coverage` | `KEEN009` | Changed executable lines below threshold (`--coverage lcov.info\|coverage.xml\|jacoco.xml --min-coverage 80`) from Jest/Vitest/pytest/Go/Cargo/JaCoCo. |
| `tamper-detection` | `KEEN010` | Diff-aware policy tampering: disabled checks (including `KEEN011`–`KEEN018` and `KEEN020`–`KEEN025`), weakened policy defaults, raised `max_diff_lines`, new ignores, waivers, or `[pretool].allow` entries, baseline edits that hide findings in the same diff, new `keenrule:ignore` suppressions (cannot hide `KEEN007`, `KEEN008`, `KEEN011`, or `KEEN020`–`KEEN025` promoted to `error`), `disableAllHooks: true`, and removed or weakened Keenrule hook/CI runners (including `keenrule hook-pretool`). Evaluated against the **base** revision so the weakening cannot hide the finding. |
| `backend-exposure` | `KEEN011` | Builder backend mistakes: secret-bearing `NEXT_PUBLIC_` / `VITE_` / `EXPO_PUBLIC_` / `REACT_APP_` env vars, Supabase service-role usage in client code, Supabase tables created without RLS, disabled RLS, wide-open Firebase rules, and diff-scoped destructive SQL migrations (`DROP TABLE`, `TRUNCATE`, `ALTER TABLE ... DROP COLUMN`, unguarded `DELETE FROM` — warning). |
| `agent-config` | `KEEN012` | Diff review of agent configs: **error** on `mcp-server-modified`, `permission-bypass`, `hooks-disabled`, `permission-deny-removed`, `sandbox-disabled`, and `sandbox-weakened`; **warning** on `mcp-server-added`, `skill-added`, `skill-modified`, `auto-run`, and `mcp-auto-enable`. |
| `dependency-review` | `KEEN013` | Diff review of offline typosquat names close to popular packages (**error**) across `package.json`, `requirements*.txt`/`requirements*.in`, `pyproject.toml`, and `Cargo.toml`. Ordinary new dependencies are not flagged. No registry lookup; scans stay offline. |
| `test-integrity` | `KEEN014` | Python tests that gain xfail/skipif/expectedFailure or module/class `pytestmark`, lose `parametrize` cases, weaken assertions, return before asserting, or are overwritten in place. Recognizes camelCase unittest names and pytest-check / numpy / pandas / hypothesis-style assertions. |
| `test-settings` | `KEEN015` | Loosened pytest/coverage config (`addopts` filters, `--deselect`, `--ignore`, `testpaths`, `norecursedirs`, `collect_ignore`, coverage floors), conftest hooks that drop tests or rewrite results, and files that shadow pytest or Python startup. |
| `test-special-casing` | `KEEN016` | Production code that checks whether a test runner is active, reads test files, or returns a base test's expected value for its exact input. |
| `python-analyzers` | `KEEN017` | New findings from installed `ruff` and `ty` versus the base revision (warnings). `pyright`, `mypy`, `bandit`, and `vulture` run only when the repo already configures them. Missing tools are skipped. |
| `silenced-checks` | `KEEN018` | Newly added `# noqa`, `# type: ignore`, `# ty: ignore` (and similar) suppressions, plus weakened Ruff/ty/mypy/pyright config. |
| `type-escape` | `KEEN020` | Newly added type-escape hatches: `as any`, `as unknown as`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, and equivalents (`cast(Any`, `@SuppressWarnings("unchecked")`, `#pragma warning disable`, `//nolint`). Python `# type: ignore` / `# noqa` are handled by `KEEN018`. Default: **warning**. |
| `swallowed-errors` | `KEEN021` | Empty `catch` blocks, Python `except: pass`, and unambiguous ignored Go errors (`_ = err`, empty `if err != nil {}`). A nearby explanatory comment waives the finding. Default: **warning**. |
| `over-mocking` | `KEEN022` | Tests that mock the module under test, plus a mock-to-assertion ratio heuristic (≥4 mocks and mocks > 2× assertions). Default: **warning**. |
| `diff-size` | `KEEN023` | Opt-in oversized-diff review flag (`[checks] diff_size = true`, default `max_diff_lines = 800`). Off by default. Default: **warning**. |
| `strictness-weakening` | `KEEN024` | Diffs that weaken compiler/type-checker strictness (`tsconfig`/`jsconfig` `strict`/`noImplicitAny`/`strictNullChecks`/…, Java `failOnWarning`/`-Werror`, C# `Nullable`/`TreatWarningsAsErrors`/`#nullable disable`). Python tool config is handled by `KEEN018`. Default: **warning**. |
| `unvalidated-parse` | `KEEN025` | Narrow TypeScript boundary check for `JSON.parse(...) as T` and `.json() as T` without nearby schema validation. Skips test files and `as unknown`. Default: **warning**. |
| `plugin:<name>` | `KEEN_PLUGIN` | Structured file/line findings from 17 built-in opt-in parallel argv-only external analyzers (`ruff`, `oxlint`, `golangci-lint`, `phpstan`, `swiftlint`, `pmd`, `detekt`, `tflint`, `checkov`, `trivy`, `zizmor`, `wiz`, `shellcheck`, `hadolint`, `sqruff`, `knip`, `jscpd`, or any SARIF tool). |

---

## Supported Languages & Frameworks

Keenrule ships with built-in support for **16 languages & IaC/DB stacks**, **monorepo project isolation**, and full `.keenrule.toml` extensibility:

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

- Run `keenrule check` at the repo root: `require-tests` automatically scopes coverage per sub-project (detecting `Cargo.toml`, `package.json`, `pom.xml`, `build.gradle*`, `pyproject.toml`, `go.mod`, `composer.json`, `main.tf`, `dbt_project.yml`, or `.keenrule.toml`) so tests in `services/billing` never excuse untested changes in `services/auth`.
- Run `keenrule check services/billing` to scope scans and `.keenrule.toml` lookup directly to a single sub-project.

### Customizing with `.keenrule.toml`

Run `keenrule init --detect --dry-run --agents-md` to preview a tailored `.keenrule.toml` and delimited `AGENTS.md` block (`<!-- keenrule-guardrail:start -->`) before writing. You can:
- Extend any built-in language with custom framework annotations, entrypoint names, or assertion patterns (`[frameworks.<lang>]`).
- Register additional languages (`[[custom_languages]]`).
- Plug in external linters or static analyzers (`[[plugins]]`), whose failures surface alongside native rules as `KEEN_PLUGIN` findings.

---

## Quick Start

### Try the 60-Second Interactive Demo

```bash
./scripts/demo.sh
```

Spins up a throwaway repo in `/tmp`, simulates an AI agent cutting corners across `KEEN001`–`KEEN008`, shows Keenrule catching every shortcut in ~115 ms with exact Agent Fix Prompts, applies the fixes, and passes cleanly.

### Install

```bash
# From Git (Rust 1.88+ / Edition 2024)
cargo install --git https://github.com/michaelbrewer/keenrule

# Or from a local checkout
cargo install --path .
```

Prebuilt binaries for macOS, Linux, and Windows (`SHA256SUMS.txt` verified, `mise`-compatible, plus Homebrew formula [`packaging/homebrew/keenrule.rb`](packaging/homebrew/keenrule.rb)) are published on GitHub Releases starting with `v0.6.0` (and `cargo install keenrule` once published to crates.io).

### Run Guardrails

```bash
# 1. Onboarding: grade local repo readiness for autonomous agents (Tier 0–3, non-blocking)
keenrule readiness
keenrule readiness --format json
keenrule readiness --min-tier 2                         # optional onboarding gate (exits 1 if tier < 2)

# Preview & write starter config + delimited AGENTS.md guardrail block
keenrule init --detect --dry-run --agents-md
keenrule init --detect --agents-md
keenrule init --interactive                             # guided onboarding wizard

# Snapshot legacy debt once so future PRs only block NEW violations (ratcheting)
keenrule baseline

# 2. Inner loop & PR checks
keenrule check --base origin/main                       # diff-scoped PR gate
keenrule check                                          # working tree against HEAD
keenrule check --staged                                 # staged changes (pre-commit)

# Enforce diff line coverage from LCOV, Cobertura XML, or JaCoCo XML (KEEN009)
keenrule check --base origin/main --coverage lcov.info --min-coverage 80

# Disable the local incremental cache (.keenrule/cache.json) when needed (or KEENRULE_NO_CACHE=1)
keenrule check --all --no-cache

# 3. Pre-release audits, dashboards & cross-model review handoff
keenrule check --all --dashboard keenrule-report.html   # self-contained offline HTML dashboard
keenrule check --format json                            # canonical CheckReport JSON
keenrule check --base origin/main --format sarif > keenrule.sarif
keenrule review-prompt --base origin/main               # cross-model review packet (findings + blind spots)

# One-command hook setup (Antigravity, Claude Code, Cursor, Grok, Codex, Gemini CLI, Copilot, Git)
keenrule hooks install --target all
keenrule hooks install --target claude --harden-claude  # also merge baseline permissions.deny rules for .env*/keys/.tfstate*

# Native MCP stdio server (read-only: keenrule_check, keenrule_languages, keenrule_review_prompt)
keenrule mcp                                            # repo plugins stay off unless KEENRULE_TRUST_PLUGINS=1

# Native IDE LSP stdio server (VS Code, Cursor, Neovim, Zed — see editors/vscode/)
keenrule lsp

# Background agent mode: generate deduplicated, agent-ready GitHub or Linear issues
keenrule issues --max 5                                 # dry-run Markdown preview
keenrule issues --format json                           # structured work queue for agents
keenrule issues --provider github --create              # create via `gh` CLI (deduplicated)
keenrule issues --provider linear --team <TEAM_ID> --create # create via Linear GraphQL API (LINEAR_API_KEY)

# List all built-in + configured languages and frameworks
keenrule languages

# Auto-pin unpinned GitHub Actions (@v4 -> 40-char commit SHA # v4)
keenrule fix --pin-actions --dry-run
keenrule fix --pin-actions
```

Open `keenrule-report.html` directly in any browser (`file://`) to inspect KPIs, filter findings by check/severity/language, copy single or batched **Agent Fix Prompts**, or download the canonical JSON report.

---

## AI Agent, PR & Git Hook Integration

Run `keenrule hooks install --target all` (or pick `antigravity`, `claude`, `cursor`, `grok`, `codex`, `gemini`, `copilot`, `git`) to install hooks automatically. Existing hook files are merged in place, re-running install is idempotent, and older Keenrule entries that invoked plain `keenrule check` are upgraded to the enforcing adapters below.

Stop / AfterAgent adapters print the host's continue payload and Keenrule fix prompts when findings remain. They fail open if `keenrule check` itself cannot run, and they honor each host's loop guard (`continuationActive` / `executionNum` for Antigravity, Cursor `loop_count` / `loop_limit`, and `stop_hook_active` / `stopHookActive` on Claude Code, Grok, Codex, Gemini CLI, and Copilot).

- **Antigravity:** `.agents/hooks.json` (`Stop` hook running `keenrule hook-antigravity-stop`) + `.agents/rules/keenrule.md`. On failure the adapter returns `{"decision":"continue","reason":"..."}`. Currently uses `Stop` hooks only (destructive-command guard tracked in Issue #18).
- **Claude Code:** `.claude/settings.json` (`Stop` hook running `keenrule hook-stop --agent claude` + `PreToolUse` hook with matcher `Bash|PowerShell` running `keenrule hook-pretool --agent claude`). Claude Code treats exit `1` as non-blocking, so Stop returns `{"decision":"block","reason":"..."}`, and PreToolUse returns `ask` on destructive commands. Pass `--harden-claude` (with `--target claude` or `--target all`) to idempotently merge baseline `permissions.deny` rules for `.env*`, `**/*.pem`, `**/*.key`, and `**/*.tfstate*`.
- **Cursor:** `.cursor/hooks.json` (`stop` hook running `keenrule hook-stop --agent cursor` + `beforeShellExecution` hook running `keenrule hook-pretool --agent cursor`) + `.cursor/rules/keenrule.mdc`. Cursor continues only when `stop` prints a non-empty `followup_message`, and `beforeShellExecution` returns `ask` on destructive commands.
- **Grokbot / Grok CLI:** `.grok/hooks/keenrule.json` (`PreToolUse` with matcher `Bash|run_terminal_command` and `failClosed: true` + `Stop`) + `.grok/rules/keenrule.md` (Terminal UI loads `*.md` in `.grok/rules/`; a compatibility copy is also written to `.grok/keenrule-agent.md`). Project hooks use Grok's official `{ "hooks": { ... } }` schema. In the Grok Terminal UI only `PreToolUse` and `UserPromptSubmit` gate, and `Stop` stdout is ignored, so Keenrule denies destructive commands and denies `git commit` / `git push` on `PreToolUse` when the working-tree `keenrule check` fails. Agents Window / Grok Build desktop also get a Cursor-style `stop` hook in `.cursor/hooks.json`. Trust the folder with `/hooks-trust` before project hooks run.
- **OpenAI Codex:** `.codex/hooks.json` (`Stop` hook running `keenrule hook-stop --agent codex` + `PreToolUse` hook with matcher `Bash|shell|exec_command` running `keenrule hook-pretool --agent codex`, returning `deny` on destructive commands). Review and trust the hook with `/hooks` before Codex will run it.
- **Gemini CLI:** `.gemini/settings.json` (`AfterAgent` hook running `keenrule hook-stop --agent gemini` + `BeforeTool` hook with matcher `run_shell_command|Shell` running `keenrule hook-pretool --agent gemini`, returning `deny` on destructive commands). On failure `AfterAgent` returns `{"decision":"deny","reason":"..."}` so Gemini retries with the fix prompts. Gemini ignores project hooks until the folder is trusted (`GEMINI_CLI_TRUST_WORKSPACE=true` or the interactive trust prompt).
- **GitHub Copilot coding agent / CLI:** `.github/hooks/keenrule.json` (`sessionStart` installs a checksum-verified Keenrule binary when missing; `preToolUse` runs `keenrule hook-pretool --agent copilot`, returning `ask` on destructive commands; `agentStop` runs `keenrule hook-stop --agent copilot`), Keenrule rules appended to `.github/copilot-instructions.md`, and `.github/workflows/copilot-setup-steps.yml` when that file is not already present (installs Keenrule for Copilot sessions that run on GitHub Actions).
- **Destructive-command guard (`keenrule hook-pretool`):** matching commands (`recursive-delete`, `git-reset-hard`, `git-clean`, `git-force-push`, `git-force-with-lease`, `schema-reset`, `schema-push` for unforced `prisma db push` / `drizzle-kit push`, `supabase-db-reset`, `supabase-db-push`, `drop-database`, `terraform-destroy`, `terraform-auto-approve`, `kubectl-delete-namespace`, `kubectl-delete-all`) **ask** for human approval on **Claude Code**, **Cursor**, and **GitHub Copilot**, and **deny** (fail closed) on **Grok CLI**, **Codex**, and **Gemini CLI** because those hosts only reliably honor an explicit `deny`. Opt out individual rule IDs via `.keenrule.toml` `[pretool] allow = ["git-force-with-lease", "supabase-db-reset"]` (newly added entries in PR diffs are flagged by `KEEN010`). **Antigravity** currently uses Stop hooks only (Issue #18). This is pattern matching, not a sandbox: obfuscated commands can still run, and hosts without a blocking hook are unprotected.
- **Git:** `.git/hooks/pre-commit` (`keenrule check --staged`)

### Pull Request CI Gate (GitHub Actions)

Drop Keenrule into any GitHub Actions workflow using the included [`action.yml`](action.yml) or [`Dockerfile`](Dockerfile):

```yaml
- name: Run Keenrule PR Guardrails
  uses: michaelbrewer/keenrule@7b3d392e59d1c9c0b883918781a093e561836869 # v0.6.0
  with:
    upload-sarif: true
```

### Pull Request CI Gate (GitLab CI)

Copy [`templates/keenrule.gitlab-ci.yml`](templates/keenrule.gitlab-ci.yml) into your pipeline, or include it remotely:

```yaml
include:
  - remote: https://raw.githubusercontent.com/michaelbrewer/keenrule/main/templates/keenrule.gitlab-ci.yml
```

The same job is also packaged as a GitLab CI/CD component in [`templates/keenrule.yml`](templates/keenrule.yml) (`stage`, `keenrule_version`, `keenrule_args`, `fail_on_error` inputs). Use the remote include above from this GitHub repository; `include:component` works after the component is published to a GitLab instance.

### Legacy Migration & Policy-as-Code

1. Run `keenrule baseline` once to commit `.keenrule-baseline.json` (snapshots existing legacy findings).
2. On every PR, `keenrule check --base origin/main` blocks **only new violations** and tracks how many legacy findings were fixed.
3. Configure per-rule `off` / `warn` / `error`, path-scoped overrides (`[[policy.overrides]]`), and expiring waivers (`expires = "YYYY-MM-DD"`) in `.keenrule.toml`.
4. Diff scans (`keenrule check --base origin/main`) also run `KEEN010`. Tightening policy is silent; weakenings are errors. Review those findings instead of treating a green local `--skip` run as approval. After the weakened policy lands on the base branch, it becomes the next baseline.

---

## Open-Core Architecture

Keenrule is designed around a canonical, versioned **`CheckReport` JSON schema** (`schema_version`, ADR 0001) for guardrail findings, paired with a sibling versioned **`ReadinessReport` JSON schema** (`keenrule readiness --format json`, ADR 0009) for non-blocking repository posture snapshots:

- **Open-Source Core (MIT — this repository):**
  - Fast local Rust CLI (`keenrule check`, `keenrule readiness`, `keenrule review-prompt`, `keenrule baseline`, `keenrule hooks install`, `keenrule issues`, `keenrule mcp`, `keenrule lsp`, `keenrule languages`, `keenrule init`, `keenrule fix`)
  - Built-in multi-language guardrails (`KEEN001`–`KEEN018`, `KEEN020`–`KEEN025`), incremental `.keenrule/cache.json`, drop-in [`action.yml`](action.yml) & [`Dockerfile`](Dockerfile), and 17 built-in SARIF/JSON structured plugin presets (`ruff`, `oxlint`, `golangci-lint`, `phpstan`, `swiftlint`, `pmd`, `detekt`, `tflint`, `checkov`, `trivy`, `zizmor`, `wiz`, `shellcheck`, `hadolint`, `sqruff`, `knip`, `jscpd`)
  - Zero-dependency static HTML dashboard (`--dashboard keenrule-report.html`) with one-click agent fix prompts and JSON/SARIF export
- **Future Hosted Cloud (Commercial — `Keenrule Cloud`):**
  - Ingests `CheckReport` JSON (`POST /v1/reports` via `KEENRULE_API_KEY`) alongside sibling `ReadinessReport` posture snapshots without uploading raw source code
  - PR quality gates, locked org policies, governed expiring waivers, immutable audit logs, Agent Reliability scoring, and SOC 2 compliance evidence exports

No telemetry is ever sent by the open-source CLI; local scans stay 100% on your machine unless you explicitly pass `--upload`.

See also: [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) · [editors/vscode/](editors/vscode/README.md)

---

## License

MIT License — see [LICENSE](LICENSE).
