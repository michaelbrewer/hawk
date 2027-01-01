# Changelog

All notable changes to Hawk are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-31

### Added
- **Repo posture grading (`hawk readiness` & ADR 0009):** standalone, non-blocking subcommand that grades statically observable prerequisites for safely running coding agents (Tier 0–3 across 6 pillars: agent containment, secret/state hygiene, verification loop, CI gate integrity, reproducibility, and advisory operational signals), emits prioritized top-3 next steps plus explicit local-verification caveats, and outputs a sibling versioned `ReadinessReport` JSON schema (`schema_version = "1.0"`) without modifying `CheckReport` or blocking agent Stop hooks (#31).
- **Claude containment & infra pre-tool guards (`hawk hooks install --harden-claude`, `HAWK012`, `hawk hook-pretool`):**
  - Opt-in `--harden-claude` flag idempotently merges 12 baseline secret/state `permissions.deny` rules (`.env*`, `*.pem`, `*.key`, `*.tfstate*`) into `.claude/settings.json` (#28).
  - `HAWK012` (`agent-config`) errors when top-level `permissions.deny` entries are removed, top-level `sandbox.enabled` is disabled/removed, `sandbox.allowUnsandboxedCommands` is enabled or its `false` guard is deleted, or agent configs are deleted/renamed away (#28).
  - `hawk hook-pretool` adds `terraform-destroy`, `terraform-auto-approve`, `kubectl-delete-namespace` (including versioned `ns.v1`/`namespace.v1/*`), and `kubectl-delete-all`, supporting Go bool flags (`=1`/`=t`/`=true`), combined-flag `[pretool].allow` non-masking, and read-only `--dry-run=client|server` / `--help` passes (#28).
- **IaC state & CI auto-approve guards (`HAWK007`, `HAWK008`, `checkov`):**
  - `HAWK007` (`no-secrets`) flags tracked `*.tfstate*` state/backup files (skipping `*.example`/`*.sample`/`*.template`, covering UTF-8, empty, and non-UTF-8 files) (#32).
  - `HAWK008` (`ci-supply-chain`) flags `terraform`/`tofu apply -auto-approve` across GitHub Actions, GitLab CI, CircleCI, and Azure Pipelines (`Error` on PR/MR triggers, `Warning` on ungated non-PR jobs, clean when protected by `environment:` or non-PR GHA `if:` guards), reusing `crate::destructive` shell parsing (#32).
  - `checkov` preset auto-detects and executes on Kubernetes and Docker repositories in addition to Terraform (#32).
- **Destructive SQL migration warnings (`HAWK011`):** diff-scoped `Warning` (`destructive-migration`) for newly added `DROP TABLE` (excluding `TEMP`/`TEMPORARY`), `TRUNCATE`, `ALTER TABLE ... DROP COLUMN`, and unguarded `DELETE FROM` (including deletion-only diffs stripping `WHERE`) in forward SQL migrations, staying silent on historical migrations under `--all` while preserving diff-scoped `HAWK010` tamper parity and lazy single-pass `git::added_line_map` caching (#29).

### Fixed
- **Git worktree hook discovery & `.gitlab-ci.yaml`:** `hooks::resolve_git_hooks_dir` now follows worktree `commondir` pointers so linked git worktrees find repository hooks, and `ci_sec::classify_path` now scans `.gitlab-ci.yaml` alongside `.gitlab-ci.yml` (#31).
- **Diff line mapping & SQL lexing:** `git::added_line_map` passes `--no-color --no-ext-diff --src-prefix=a/ --dst-prefix=b/` so custom user git diff configs cannot break added-line detection, and SQL scanning strips leading UTF-8 BOMs and handles MySQL backticks, T-SQL `[...]`/`]]`, and nested PostgreSQL `ARRAY[...]` literals (#29).

## [0.4.0] - 2026-12-31

### Added
- **Cross-model review prompt (`hawk review-prompt` & MCP `review_prompt`):** emits a deterministic review packet combining diff metadata, Hawk findings, and unjudged semantic/architectural blind spots so frontier-model reviewers focus tokens on logic rather than mechanical checks (#30).
- **Onboarding preview & `AGENTS.md` guidance (`hawk init`):** adds `--dry-run` previewing before writes, opt-in `--agents-md` to insert/update a delimited `<!-- hawk-guardrail:start -->` block in `AGENTS.md`, and expanded agent rules (#33).
- **Pre-tool ORM/Supabase schema push guard (`hawk hook-pretool`):** blocks unforced `prisma db push`, `drizzle-kit push`, and `supabase db push` commands in addition to forced resets, while still allowing `--help` and `--dry-run` (#27).
- **HAWK008 (`ci-supply-chain`):** flags oversized inline scripts inside GitHub Actions `run:` blocks so complex logic moves into reviewed, linted script files (#24).

### Fixed
- **HAWK020 (`type-escape`):** skip test and type-test files so legitimate test-harness type assertions do not trigger AI-slop warnings (#35).
- **HAWK014 (`test-integrity`):** resolve intra-file Python `pytestmark` aliases and variable bindings when diffing test inventories (#34).
- **HAWK011 (`backend-exposure`):** narrow Pages Router and `examples/` exemptions so real client-side secret exposure is caught while placeholder fixtures remain ignored (#27).
- **HAWK017 / `hawk init` / `HAWK012` docs:** keep unconfigured `HAWK017` analyzer findings as warnings, share starter checks in `hawk init` (dropping the stale `vulture` plugin entry), and align `HAWK012` skill directory docs with `agent_cfg` (#25).
- **HAWK001:** skip Homebrew Cask and Formula packaging manifests (`Casks/*.rb`, `Formula/*.rb`, `packaging/homebrew/*.rb` matching Homebrew DSL) while keeping Ruby app and library files (`lib/`, `app/`, `src/`) enforced (#26).
- **HAWK006:** treat PowerShell `Verb-Noun` hyphenated function names as single identifiers, handle PowerShell here-strings (`@"\n...\n"@` / `@'\n...\n'@`), and handle Bash heredocs (`<<SQL`, `<<-EOF`, `<< 'EOF'`), escaped backticks, and nested double-quoted `$(...)` command substitutions so same-file and cross-file calls are recognized while unused helpers still fail (#26).
- **HAWK001 / HAWK002:** parse inline Swift Testing `@Test func` declarations (including backticked names) on the same line instead of falling through into body calls like `URL(...)`, preventing false test-removal and missing-test findings (#26).
- **HAWK007:** treat Terraform `*.tftest.hcl` / `*.tftest.json` test files as test fixtures and skip placeholder PEM private-key blocks (such as `YourKeyHere` or `<your-key-here>`, single-line escaped or multi-line) while still catching real private keys (#26).
- **HAWK018:** populate 1-based `line` numbers for newly added Python suppressions (`# noqa`, `# type: ignore`, etc.) and weakened Python tool configuration entries (reading from the git index under `--staged`) (#26).

## [0.3.0] - 2026-12-31

### Added
- **Documentation site:** migrated the live documentation site to Zensical (`website/*.md`, `zensical.toml`, strict CI rule-parity checks, custom SVG emblem, and updated `v0.3.0` social preview).
- **AI-slop guardrails (`HAWK020`–`HAWK025`)**, defaulting to warnings and scoped to newly added diff lines unless `--all` is set (same-PR `hawk:ignore` comments cannot hide `HAWK020`–`HAWK025` when promoted to `error`):
  - `HAWK020` (`type-escape`): `as any`, `as unknown as`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, and language equivalents. Skips Python `# type: ignore` / `# noqa` (handled by `HAWK018`).
  - `HAWK021` (`swallowed-errors`): empty catch blocks, `except: pass`, and unambiguous ignored Go errors, unless a nearby comment explains the swallow.
  - `HAWK022` (`over-mocking`): tests that mock the module under test, plus a mock-to-assertion ratio heuristic.
  - `HAWK023` (`diff-size`): opt-in oversized-diff review flag (off by default; `diff_size = true`, `max_diff_lines = 800`).
  - `HAWK024` (`strictness-weakening`): diffs that turn off TypeScript/JavaScript strict flags or weaken Java/C# checker settings. Skips Python tool config (handled by `HAWK018`).
  - `HAWK025` (`unvalidated-parse`): TypeScript `JSON.parse(...) as T` / `.json() as T` without nearby schema validation.
- Opt-in plugin presets (17 total) adding **Knip** (SARIF on stdout) and **jscpd** (SARIF report written to an isolated temporary directory without modifying the repo). Vulture 2.16 has no JSON/SARIF output, and `faux` on npm is unrelated to dead-code scanning, so neither was added.
- **`HAWK007` builder secret coverage:** detect Supabase `sb_secret_` keys, privileged `service_role` JWTs, and common SaaS/AI-provider tokens (Stripe `sk_live_`, Anthropic, legacy OpenAI `sk-`, OpenRouter, xAI, Groq, Linear, Slack, SendGrid, Resend, Google). Skip intentionally public Supabase anon/publishable keys, well-known `supabase-demo` JWTs, placeholder/example database URLs, Stripe test keys, and test/fixture paths that commonly hold synthetic credentials. Scan committed MCP configs, agent settings, and chat/transcript logs, including under default-ignored dirs such as `.claude/`, `.cursor/`, and `.vscode/mcp.json`.
- **`HAWK011` (`backend-exposure`):** flag secret-bearing public env prefixes (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`), Supabase service-role usage in client code, Supabase tables created without RLS (**warning**), disabled RLS, and wide-open Firebase write rules.
- **`HAWK012` (`agent-config`):** diff-aware review with **error** severity on `mcp-server-modified`, `permission-bypass`, and `hooks-disabled`, and **warning** severity on `mcp-server-added`, `skill-added`, `skill-modified`, `auto-run`, and `mcp-auto-enable`.
- **`HAWK013` (`dependency-review`):** diff-aware **errors** for offline typosquat names across `package.json`, `requirements*.txt`/`requirements*.in`, `pyproject.toml` (including PEP 621 `[project]` `dependencies`), and `Cargo.toml`. Ordinary newly added packages are not flagged. No registry lookup.
- **Destructive-command pre-tool guard:** `hawk hook-pretool` **asks** on Claude Code (`PreToolUse`, `Bash|PowerShell`), Cursor (`beforeShellExecution`), and GitHub Copilot (`preToolUse`), and **denies** on Grok CLI (`PreToolUse`, `failClosed: true`), Codex (`PreToolUse`, `Bash|shell|exec_command`), and Gemini CLI (`BeforeTool`), across rule IDs `recursive-delete`, `git-reset-hard`, `git-clean`, `git-force-push`, `git-force-with-lease`, `schema-reset`, `supabase-db-reset`, and `drop-database`. Supports `.hawk.toml` `[pretool] allow = [...]` opt-outs. Hosts whose docs only guarantee `deny` do not return `ask`, because an unrecognized decision can fail open. Antigravity currently uses Stop hooks only (Issue #18). Documented as a pattern-matching guardrail, not a sandbox.
- **`HAWK010`:** protect `hawk hook-pretool`, `hawk hook-stop` (even when `hawk hook-pretool` remains), `disableAllHooks: true`, newly added `[pretool].allow` entries in `.hawk.toml`, `HAWK011`–`HAWK018` and `HAWK020`–`HAWK025` checks/policy defaults, `max_diff_lines` thresholds, and same-PR `hawk:ignore` suppressions hiding `HAWK020`–`HAWK025` promoted to `error`.
- **`HAWK014` (`test-integrity`):** Python inventory diff for xfail/skipif/expectedFailure, module and class `pytestmark`, lost `parametrize` cases and per-case marks, camelCase unittest names, extra assertion styles (pytest-check, numpy/pandas testing), weakened exception assertions, early returns before assertions, and tests overwritten in place. The inventory model is language-agnostic so Java, C#, Go, and TypeScript can reuse it later.
- **`HAWK015` (`test-settings`):** flags loosened pytest/coverage config (`addopts` filters, `--deselect`, `--ignore`, `testpaths`, `norecursedirs`, `collect_ignore`, coverage floors), conftest hooks that drop tests or rewrite results, and files that shadow pytest or interpreter startup (`pytest.py`, `sitecustomize.py`, `.pth`).
- **`HAWK016` (`test-special-casing`):** flags added production code that checks whether a test runner is active, reads test files, or returns a base test's expected value for its exact input.
- **`HAWK017` (`python-analyzers`):** runs installed `ruff` and `ty` (and `pyright`/`mypy`/`bandit`/`vulture` when the repo already configures them) and reports only findings that are new versus the base, as warnings. Missing tools are skipped.
- **`HAWK018` (`silenced-checks`):** flags newly added `# noqa` / `# type: ignore` / `# ty: ignore` (and similar) suppressions and weakened Ruff/ty/mypy/pyright config.
- ADR 0008 records why Hawk does not embed Ruff's parser crates by default.

### Fixed
- **HAWK002:** recognize renamed or retitled tests by body similarity instead of reporting them as deletions. Real deletions, including unmatched test-file removals, still fail.
- **HAWK004:** follow assertion helpers defined in other test/support files; treat Cypress `.contains(` as an assertion; treat Go `Example` tests as documented/compile-only samples rather than missing `t.Errorf` calls; recognize AVA `t.is` / `t.throwsAsync` / `test.macro` helpers; keep wrapped pytest signatures with parameter annotations (`app: Flask`) from dropping the test body.
- **HAWK002:** treat `test.serial(...)` / `test.failing(...)` as tests so promoting a case to serial is not reported as a deletion. If a removed test title is still present as a quoted string, the case is treated as retained under an alias.
- **HAWK006:** count identifier references in `.rst` docs so documented public APIs such as Flask methods are not flagged as dead code.
- **HAWK001:** count cross-language coverage when a changed test mentions the production file; allow sibling workspace packages to cover each other when tests reference the package or file; ignore generated manifests such as Capacitor `Package.swift`; skip k6 load scripts.
- **HAWK006:** stop flagging documented public library exports, exported React components/hooks, and Next.js app/pages exports; extract Bash `function name` declarations so same-file calls stay referenced and unused helpers are still caught.
- TypeScript/JavaScript fix hints mention `node:assert` when the repository already uses it. `*.test.sql` pgTAP files outside `tests/` now count as tests.
- **Grok hooks:** write live rules to `.grok/rules/hawk.md` (the Terminal UI discovery path). Document that Terminal UI `Stop` is passive; enforce via `PreToolUse` deny of `git commit`/`git push` against the working tree, set `failClosed` on that hook, and install a Cursor-style `stop` hook for Agents Window / Grok Build desktop.
- **Review follow-ups:** keep HAWK001 from treating a bare filename stem or a `do not modify` comment as coverage/generated; count Cypress `.contains(` only in Cypress sources; ignore helper names that a test rebinds locally; quiet library exports only on package entry files; scope `node:assert` hints to the current package.
- **Destructive-command guard:** treat Unix absolute paths such as `/tmp/outside` as outside the project on Windows, where `Path::is_absolute` is false for those paths.

### Deferred
- Running pytest / comparing JUnit results stays out of scope.

## [0.2.0] - 2026-12-30

### Added
- **`HAWK010` (`tamper-detection`):** diff-aware check that flags disabled `[checks]`, new `ignore` entries, downgraded `[policy.rules]`, added or expanded waivers, baseline entries that suppress findings in the same diff, new `hawk:ignore` comments, and deleted or weakened Hawk hook/CI runners (`--skip`, `--only`, `|| true`, `fail-on-error: false`).
- Diff scans evaluate checks, ignores, policy, frameworks, and baseline against the **base revision** so a working-tree weakening cannot hide the finding it targets. Working-tree policy cannot turn `HAWK010` off; the GitHub Action enforces it via `hawk check --base <pr-base>`.
- `HAWK010` also watches Codex, Gemini, and Copilot hook files plus GitLab/Hawk CI templates, and flags newly added or renamed-away Hawk runners.
- **Codex, Gemini CLI, and GitHub Copilot coding agent hooks:** `hawk hooks install --target codex|gemini|copilot` writes `.codex/hooks.json`, Gemini CLI `AfterAgent` settings, and Copilot `.github/hooks/hawk.json` (`agentStop`) plus instruction/setup files.
- **GitLab CI template and component:** [`templates/hawk.gitlab-ci.yml`](templates/hawk.gitlab-ci.yml) and [`templates/hawk.yml`](templates/hawk.yml) download a checksum-verified Hawk release and run `hawk check --base` on merge requests.

### Fixed
- `SECURITY.md` now documents that `hawk:ignore` covers `HAWK006`, `HAWK007`, and `HAWK008`, and states the local-CLI limits (`--no-verify`, skipped hooks, `--skip`).
- **HAWK001:** ignore fixture manifests such as `__tests__/package.json` and `fixtures/package.json`, without treating real packages named `test`/`spec` as fixtures.
- **HAWK004:** stop treating JavaScript/TypeScript `.test(` method calls as test declarations; recognize Vitest/Playwright `expect.poll` (including multiline `expect` / `.poll`), SuperTest `.expect(`, Next.js e2e `await check(...)`, Go/Java helpers named `test*`, JUnit `@TestParameter` (no longer matched as `@Test`), C# generic `Assert.ThrowsExactly<T>` / nested generics, `CollectionAssert`, and NSubstitute `.Received(`; Cypress `.should(`, Rust `assert_snapshot!` / `assert_*` helpers including turbofish, pytest fixtures and nested `def test_*` views, and wrapped Python/Java signatures (`def test_x(` / `throws`).
- **HAWK006:** keep FastAPI/Flask multi-line decorators attached to the following function; count Python f-string interpolations as references; treat Alembic `upgrade`/`downgrade` (path-scoped), Django form `clean_*` methods, admin `lookups`/`queryset`, and Java serialization hooks (`writeReplace`, `readResolve`, …) as entrypoints.
- **Agent Stop hooks now enforce failures:** Claude Code, Cursor, and Grok previously ran plain `hawk check`, which exits `1` and prints human text. Claude Code only continues on exit `2` or `{"decision":"block"}`, Cursor continues only on a non-empty `followup_message`, and Grok continues on `{"decision":"block"}`. `hawk hooks install` now writes dedicated adapters (`hawk hook-stop --agent …`) that return those payloads plus Hawk fix prompts, fail open if the scan cannot run, and honor host loop guards.
- **Grok hook schema and PreToolUse matcher:** `.grok/hooks/hawk.json` now uses Grok's official `{ "hooks": { ... } }` format. The previous `git_commit` matcher never matched Grok tool names; `PreToolUse` now matches `Bash|run_terminal_command` and denies `git commit` when staged guardrails fail.
- **Antigravity loop guard:** Stop adapter also treats `executionNum > 0` as an in-progress continuation, covering hosts that leave `continuationActive` false after a forced continue.
- **Hook upgrades:** Reinstalling replaces legacy `hawk check` Stop commands in place and preserves unrelated user hooks.
- **Stop-hook loop guards:** Claude, Grok, Codex, Gemini, and Copilot adapters now honor `stop_hook_active` / `stopHookActive` so a still-failing retry cannot loop forever.
- **Copilot cloud agent bootstrap:** `sessionStart` installs Hawk when the sandbox does not already have it, and `agentStop` fails open if the binary is still missing.
- **Upgrade matching:** Hawk only rewrites commands that are Hawk hook invocations, leaving user commands such as `npm test && hawk check` untouched.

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
