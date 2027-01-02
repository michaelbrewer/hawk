# Changelog

All notable changes to Keenrule are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.3] - 2027-01-02

### Fixed
- **Multi-language false positives across PHP, Java, Kotlin, Python, and Go:** expanded `KEEN004` assertion matchers (PHP fluent/static/Pest/Mockery/PHPUnit `#[DoesNotPerformAssertions]`/`addToAssertionCount`, Java/Kotlin AssertJ & BDDMockito `then*`/`then`/`expect.that`/Reactor `StepVerifier`/RxJava `.assertComplete`, Kotlin generic `assertFailsWith<T>` and Kotest infix `should*`, Python `pytest.fail`/`RaisesGroup`/`RaisesExc`), added PHP multiline string & heredoc/nowdoc parsing (`CommentStyle::Php` split from `CommentStyle::Hcl`), Java/Swift `\"""` escaped triple-quote handling across all language comment/string strippers, case-insensitive PHP `Tests/` and Kotlin Multiplatform `src/*Test/` test-file detection, `*.gradle.kts` exclusion from source checks, PHP `__*` magic methods + `#[Override]`, Java/Kotlin `@Benchmark`/`@Composable`/`@PublishedApi`, Go stdlib interface methods, and exported Go symbols outside `main`/`cmd/`/`internal/`; bumped `CACHE_SCHEMA_VERSION` (`6` → `7`) (#45).
- **`KEEN001` docstring/block-comment edits & `KEEN004`/`KEEN006` diff-scoping:** replaced hunk-only `KEEN001` checks with full-file stripped substantive-line counts (including standalone Python triple-quoted docstrings) so Javadoc/docstring/comment-only edits stay silent while real code edits still require tests; scoped `KEEN004`/`KEEN005` and `KEEN006` diff scans to modified/new tests, gutted test-support helpers (including renamed helpers), newly added symbols, and un-generated files while keeping `--all` repo-wide; across 40 OSS commit replays blocked commits dropped `24/40` → `8/40` (`KEEN001` `51` → `2`) (#44).
- **Python `KEEN014`/`KEEN018` integrity, deep Java/Kotlin detection, and `golangci-lint` v2:** keyed `KEEN014` on qualified test IDs (fixing false positives on duplicate method names across classes), switched `KEEN018` to per-marker occurrence counting (eliminating moved-suppression false positives), raised `keenrule init --detect` walk depth (`5` → `10`) for deep Maven/Gradle trees, and updated the `golangci-lint` plugin to v2 CLI flags (`--output.sarif.path=stdout`, `--show-stats=false`) (#43).
- **`KEEN016` word/path boundaries & lazy base-test loading:** enforced word-prefix/path-segment matching so identifiers like `latest_rows` no longer false-positive on `test_`, and skipped collecting base-branch Python test assertion pairs when a scan has no added/modified Python files (`2.0×–2.8×` faster Python `--all` scans, e.g. `litestar` `5.3 s` → `1.9 s`) (#42).

### Changed
- **Verification across 16 open-source repositories (`v0.6.2` → `v0.6.3`, `--all --no-cache`):** total errors dropped `1,522` → `835` (`-45.1%`), `KEEN004` `916` → `375` (`-59.1%`), `KEEN006` `440` → `294` (`-33.2%`), `KEEN022` `22` → `18`, while preserving `4/4` `KEEN005` true positives; removed dead `parse::has_substantive_code`.

## [0.6.2] - 2027-01-02

### Added
- **Canonical rule docs URLs & SARIF `helpUri`:** made `src/sarif.rs` (`RULE_DOC_BASE_URL`, `rule_doc_anchor`, `rule_doc_url`) the single source of truth for canonical rule docs URLs, wired additive `docs_url` into JSON reports (`CheckReport::finalize` / `Finding::resolved_docs_url()`) and `helpUri` into SARIF 2.1.0 output, surfaced `Rule docs:` links across Stop hooks, MCP, `review-prompt`, and local HTML dashboards (with errors-first sorting and sanitized `base_ref` verify commands), and updated `scripts/check-site-rules.py` to parse built-in codes and canonical anchors directly from `src/sarif.rs` (#40).

### Fixed
- **Anti-bypass Agent Fix Prompts:** fixed 13 `Finding.fix` hints that previously pointed agents at `KEEN010`-blocked `.keenrule.toml`/`keenrule:ignore` edits or inaccurate syntax (Kotlin `assertThrows`, `KEEN020` inline syntax, `KEEN021`/`KEEN023`/`KEEN006`/`KEEN_PLUGIN`, `KEEN009 --coverage <path>`, `KEEN008` CircleCI/plan, `KEEN012` revert/sandbox, `KEEN015` `addinivalue_line`, and `KEEN010` Stop-hook matcher), and added an anti-bypass guard across hook/MCP/review/dashboard prompts (#40).

### Documentation
- **Expanded reference docs for all built-in rules and plugins:** rewrote all 23 rule sections (`KEEN001`–`KEEN018`, `KEEN020`–`KEEN025`, `KEEN_PLUGIN`) in `website/rules.md` against the Rust implementation with a clickable summary index table, `<small>` metadata bars, rationale, patterns, exemptions, examples, and configuration while preserving all 24 existing `#keen...` anchors; documented JSON `docs_url` and SARIF `helpUri` (#39, #40).
- **Rules index table wrapping:** prevented mid-word wrapping in the `Code`, `Check`, and `Default` columns of the top summary index table on `/rules/` (#41).

## [0.6.1] - 2027-01-01

### Fixed
- **Swift protocols, conformance extensions, and delegate callbacks in `KEEN006`:** track single- and multi-line Swift `protocol` declarations, `extension Type: Protocol` conformance blocks, and `*Delegate`/`*DataSource` callbacks on conforming types (including `&` protocol compositions and Cocoa `*Delegate<Sub>`/`*DataSource<Sub>` sub-protocols such as `CLLocationManagerDelegate`, `URLSession*Delegate`, `WKNavigationDelegate`, `CBCentralManagerDelegate`, `NSTableViewDataSource`, `UICollectionViewDelegateFlowLayout`, and `UITableViewDataSourcePrefetching`) without per-framework allowlist hardcoding, while still catching `private`/`fileprivate` helpers, nested types/functions, plain extensions, and non-delegate conformances (#38).
- **Shared annotation prefix scanning across languages:** parse standalone vs inline `@...` and `#[...]` annotations cleanly so inline-attributed declarations (`@MainActor final class`, `@available(...) func`, `@RestController public class`, `#[cfg(test)] mod ...;`) keep accurate brace depth and symbol extraction, chained Python decorators attach cleanly, same-line attribute string references (`#[serde(default = "...")]`, `@Qualifier("...")`) stay visible, and quoted delimiters inside annotations cannot corrupt balancing; bumped `CACHE_SCHEMA_VERSION` (`5` → `6`) for automatic cache invalidation (#38).

### Documentation
- **Expanded `KEEN021` (`swallowed-errors`) rules reference:** documented detection reasoning, language coverage, and before/after examples in `website/rules.md` (#37).

## [0.6.0] - 2026-12-31

### Changed (Breaking)
- **Unified Keenrule identifier & packaging contract ([ADR 0010](docs/adr/0010-keenrule-brand-and-identifier-unification.md)):** 1:1 parity across `crates.io` (`keenrule`), binary (`keenrule`), config (`.keenrule.toml`), baseline (`.keenrule-baseline.json`), cache (`.keenrule/cache.json`), env vars (`KEENRULE_API_KEY`, `KEENRULE_NO_CACHE`, `KEENRULE_TRUST_PLUGINS`), inline suppressions (`keenrule:ignore`), MCP tools (`keenrule_check`, `keenrule_languages`, `keenrule_review_prompt`), VS Code extension (`keenrule-lsp` / `keenrule.*`), and fixed-width 7-char SARIF-safe rule codes (`KEEN001`–`KEEN018`, `KEEN020`–`KEEN025`, `KEEN_PLUGIN`) (#36).
  - **Upgrading from pre-0.6.0 installs:** Remove prior pre-release config/baseline files and hook entries (`.git/hooks/pre-commit`, `.agents/hooks.json`, `.claude/settings.json`, `.cursor/hooks.json`, `.codex/hooks.json`, `.gemini/settings.json`, `.grok/hooks/`, `.github/hooks/`), then run `keenrule init --detect && keenrule hooks install --target all`.
- **Logo 3 (Origami Minimal) & upgraded Zensical site:** added hand-crafted vector SVG mark/favicon, `1280×640` hero social preview, Obsidian/Cyan/Burnt-Orange palette, and interactive 4-stage lifecycle Stealth Console (`Live Build`, `Onboard`, `PR Gate`, `Pre-Release`) (#36).

### Fixed
- **MSRV & Docker build:** bumped `Dockerfile` builder image to `rust:1.88-slim`, declared `rust-version = "1.88"` in `Cargo.toml`, updated install docs to Rust 1.88+, and ignored `.env*` in `.gitignore`.

## [0.5.0] - 2026-12-31

### Added
- **Repo posture grading (`keenrule readiness` & [ADR 0009](docs/adr/0009-readiness-posture-schema-and-tier-model.md)):** standalone, non-blocking subcommand that grades statically observable prerequisites for safely running coding agents (Tier 0–3 across 6 pillars: agent containment, secret/state hygiene, verification loop, CI gate integrity, reproducibility, and advisory operational signals), emits prioritized top-3 next steps plus explicit local-verification caveats, and outputs a sibling versioned `ReadinessReport` JSON schema (`schema_version = "1.0"`) without modifying `CheckReport` or blocking agent Stop hooks (#31).
- **Claude containment & infra pre-tool guards (`keenrule hooks install --harden-claude`, `KEEN012`, `keenrule hook-pretool`):**
  - Opt-in `--harden-claude` flag idempotently merges 12 baseline secret/state `permissions.deny` rules (`.env*`, `*.pem`, `*.key`, `*.tfstate*`) into `.claude/settings.json` (#28).
  - `KEEN012` (`agent-config`) errors when top-level `permissions.deny` entries are removed, top-level `sandbox.enabled` is disabled/removed, `sandbox.allowUnsandboxedCommands` is enabled or its `false` guard is deleted, or agent configs are deleted/renamed away (#28).
  - `keenrule hook-pretool` adds `terraform-destroy`, `terraform-auto-approve`, `kubectl-delete-namespace` (including versioned `ns.v1`/`namespace.v1/*`), and `kubectl-delete-all`, supporting Go bool flags (`=1`/`=t`/`=true`), combined-flag `[pretool].allow` non-masking, and read-only `--dry-run=client|server` / `--help` passes (#28).
- **IaC state & CI auto-approve guards (`KEEN007`, `KEEN008`, `checkov`):**
  - `KEEN007` (`no-secrets`) flags tracked `*.tfstate*` state/backup files (skipping `*.example`/`*.sample`/`*.template`, covering UTF-8, empty, and non-UTF-8 files) (#32).
  - `KEEN008` (`ci-supply-chain`) flags `terraform`/`tofu apply -auto-approve` across GitHub Actions, GitLab CI, CircleCI, and Azure Pipelines (`Error` on PR/MR triggers, `Warning` on ungated non-PR jobs, clean when protected by `environment:` or non-PR GHA `if:` guards), reusing `crate::destructive` shell parsing (#32).
  - `checkov` preset auto-detects and executes on Kubernetes and Docker repositories in addition to Terraform (#32).
- **Destructive SQL migration warnings (`KEEN011`):** diff-scoped `Warning` (`destructive-migration`) for newly added `DROP TABLE` (excluding `TEMP`/`TEMPORARY`), `TRUNCATE`, `ALTER TABLE ... DROP COLUMN`, and unguarded `DELETE FROM` (including deletion-only diffs stripping `WHERE`) in forward SQL migrations, staying silent on historical migrations under `--all` while preserving diff-scoped `KEEN010` tamper parity and lazy single-pass `git::added_line_map` caching (#29).

### Fixed
- **Git worktree hook discovery & `.gitlab-ci.yaml`:** `hooks::resolve_git_hooks_dir` now follows worktree `commondir` pointers so linked git worktrees find repository hooks, and `ci_sec::classify_path` now scans `.gitlab-ci.yaml` alongside `.gitlab-ci.yml` (#31).
- **Diff line mapping & SQL lexing:** `git::added_line_map` passes `--no-color --no-ext-diff --src-prefix=a/ --dst-prefix=b/` so custom user git diff configs cannot break added-line detection, and SQL scanning strips leading UTF-8 BOMs and handles MySQL backticks, T-SQL `[...]`/`]]`, and nested PostgreSQL `ARRAY[...]` literals (#29).

## [0.4.0] - 2026-12-31

### Added
- **Cross-model review prompt (`keenrule review-prompt` & MCP `keenrule_review_prompt`):** emits a deterministic review packet combining diff metadata, Keenrule findings, and unjudged semantic/architectural blind spots so frontier-model reviewers focus tokens on logic rather than mechanical checks (#30).
- **Onboarding preview & `AGENTS.md` guidance (`keenrule init`):** adds `--dry-run` previewing before writes, opt-in `--agents-md` to insert/update a delimited `<!-- keenrule-guardrail:start -->` block in `AGENTS.md`, and expanded agent rules (#33).
- **Pre-tool ORM/Supabase schema push guard (`keenrule hook-pretool`):** blocks unforced `prisma db push`, `drizzle-kit push`, and `supabase db push` commands in addition to forced resets, while still allowing `--help` and `--dry-run` (#27).
- **KEEN008 (`ci-supply-chain`):** flags oversized inline scripts inside GitHub Actions `run:` blocks so complex logic moves into reviewed, linted script files (#24).

### Fixed
- **KEEN020 (`type-escape`):** skip test and type-test files so legitimate test-harness type assertions do not trigger AI-slop warnings (#35).
- **KEEN014 (`test-integrity`):** resolve intra-file Python `pytestmark` aliases and variable bindings when diffing test inventories (#34).
- **KEEN011 (`backend-exposure`):** narrow Pages Router and `examples/` exemptions so real client-side secret exposure is caught while placeholder fixtures remain ignored (#27).
- **KEEN017 / `keenrule init` / `KEEN012` docs:** keep unconfigured `KEEN017` analyzer findings as warnings, share starter checks in `keenrule init` (dropping the stale `vulture` plugin entry), and align `KEEN012` skill directory docs with `agent_cfg` (#25).
- **KEEN001:** skip Homebrew Cask and Formula packaging manifests (`Casks/*.rb`, `Formula/*.rb`, `packaging/homebrew/*.rb` matching Homebrew DSL) while keeping Ruby app and library files (`lib/`, `app/`, `src/`) enforced (#26).
- **KEEN006:** treat PowerShell `Verb-Noun` hyphenated function names as single identifiers, handle PowerShell here-strings (`@"\n...\n"@` / `@'\n...\n'@`), and handle Bash heredocs (`<<SQL`, `<<-EOF`, `<< 'EOF'`), escaped backticks, and nested double-quoted `$(...)` command substitutions so same-file and cross-file calls are recognized while unused helpers still fail (#26).
- **KEEN001 / KEEN002:** parse inline Swift Testing `@Test func` declarations (including backticked names) on the same line instead of falling through into body calls like `URL(...)`, preventing false test-removal and missing-test findings (#26).
- **KEEN007:** treat Terraform `*.tftest.hcl` / `*.tftest.json` test files as test fixtures and skip placeholder PEM private-key blocks (such as `YourKeyHere` or `<your-key-here>`, single-line escaped or multi-line) while still catching real private keys (#26).
- **KEEN018:** populate 1-based `line` numbers for newly added Python suppressions (`# noqa`, `# type: ignore`, etc.) and weakened Python tool configuration entries (reading from the git index under `--staged`) (#26).

## [0.3.0] - 2026-12-31

### Added
- **Documentation site:** migrated the live documentation site to Zensical (`website/*.md`, `zensical.toml`, strict CI rule-parity checks, custom SVG emblem, and updated `v0.3.0` social preview).
- **AI-slop guardrails (`KEEN020`–`KEEN025`)**, defaulting to warnings and scoped to newly added diff lines unless `--all` is set (same-PR `keenrule:ignore` comments cannot hide `KEEN020`–`KEEN025` when promoted to `error`):
  - `KEEN020` (`type-escape`): `as any`, `as unknown as`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, and language equivalents. Skips Python `# type: ignore` / `# noqa` (handled by `KEEN018`).
  - `KEEN021` (`swallowed-errors`): empty catch blocks, `except: pass`, and unambiguous ignored Go errors, unless a nearby comment explains the swallow.
  - `KEEN022` (`over-mocking`): tests that mock the module under test, plus a mock-to-assertion ratio heuristic.
  - `KEEN023` (`diff-size`): opt-in oversized-diff review flag (off by default; `diff_size = true`, `max_diff_lines = 800`).
  - `KEEN024` (`strictness-weakening`): diffs that turn off TypeScript/JavaScript strict flags or weaken Java/C# checker settings. Skips Python tool config (handled by `KEEN018`).
  - `KEEN025` (`unvalidated-parse`): TypeScript `JSON.parse(...) as T` / `.json() as T` without nearby schema validation.
- Opt-in plugin presets (17 total) adding **Knip** (SARIF on stdout) and **jscpd** (SARIF report written to an isolated temporary directory without modifying the repo). Vulture 2.16 has no JSON/SARIF output, and `faux` on npm is unrelated to dead-code scanning, so neither was added.
- **`KEEN007` builder secret coverage:** detect Supabase `sb_secret_` keys, privileged `service_role` JWTs, and common SaaS/AI-provider tokens (Stripe `sk_live_`, Anthropic, legacy OpenAI `sk-`, OpenRouter, xAI, Groq, Linear, Slack, SendGrid, Resend, Google). Skip intentionally public Supabase anon/publishable keys, well-known `supabase-demo` JWTs, placeholder/example database URLs, Stripe test keys, and test/fixture paths that commonly hold synthetic credentials. Scan committed MCP configs, agent settings, and chat/transcript logs, including under default-ignored dirs such as `.claude/`, `.cursor/`, and `.vscode/mcp.json`.
- **`KEEN011` (`backend-exposure`):** flag secret-bearing public env prefixes (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`), Supabase service-role usage in client code, Supabase tables created without RLS (**warning**), disabled RLS, and wide-open Firebase write rules.
- **`KEEN012` (`agent-config`):** diff-aware review with **error** severity on `mcp-server-modified`, `permission-bypass`, and `hooks-disabled`, and **warning** severity on `mcp-server-added`, `skill-added`, `skill-modified`, `auto-run`, and `mcp-auto-enable`.
- **`KEEN013` (`dependency-review`):** diff-aware **errors** for offline typosquat names across `package.json`, `requirements*.txt`/`requirements*.in`, `pyproject.toml` (including PEP 621 `[project]` `dependencies`), and `Cargo.toml`. Ordinary newly added packages are not flagged. No registry lookup.
- **Destructive-command pre-tool guard:** `keenrule hook-pretool` **asks** on Claude Code (`PreToolUse`, `Bash|PowerShell`), Cursor (`beforeShellExecution`), and GitHub Copilot (`preToolUse`), and **denies** on Grok CLI (`PreToolUse`, `failClosed: true`), Codex (`PreToolUse`, `Bash|shell|exec_command`), and Gemini CLI (`BeforeTool`), across rule IDs `recursive-delete`, `git-reset-hard`, `git-clean`, `git-force-push`, `git-force-with-lease`, `schema-reset`, `supabase-db-reset`, and `drop-database`. Supports `.keenrule.toml` `[pretool] allow = [...]` opt-outs. Hosts whose docs only guarantee `deny` do not return `ask`, because an unrecognized decision can fail open. Antigravity currently uses Stop hooks only (Issue #18). Documented as a pattern-matching guardrail, not a sandbox.
- **`KEEN010`:** protect `keenrule hook-pretool`, `keenrule hook-stop` (even when `keenrule hook-pretool` remains), `disableAllHooks: true`, newly added `[pretool].allow` entries in `.keenrule.toml`, `KEEN011`–`KEEN018` and `KEEN020`–`KEEN025` checks/policy defaults, `max_diff_lines` thresholds, and same-PR `keenrule:ignore` suppressions hiding `KEEN020`–`KEEN025` promoted to `error`.
- **`KEEN014` (`test-integrity`):** Python inventory diff for xfail/skipif/expectedFailure, module and class `pytestmark`, lost `parametrize` cases and per-case marks, camelCase unittest names, extra assertion styles (pytest-check, numpy/pandas testing), weakened exception assertions, early returns before assertions, and tests overwritten in place. The inventory model is language-agnostic so Java, C#, Go, and TypeScript can reuse it later.
- **`KEEN015` (`test-settings`):** flags loosened pytest/coverage config (`addopts` filters, `--deselect`, `--ignore`, `testpaths`, `norecursedirs`, `collect_ignore`, coverage floors), conftest hooks that drop tests or rewrite results, and files that shadow pytest or interpreter startup (`pytest.py`, `sitecustomize.py`, `.pth`).
- **`KEEN016` (`test-special-casing`):** flags added production code that checks whether a test runner is active, reads test files, or returns a base test's expected value for its exact input.
- **`KEEN017` (`python-analyzers`):** runs installed `ruff` and `ty` (and `pyright`/`mypy`/`bandit`/`vulture` when the repo already configures them) and reports only findings that are new versus the base, as warnings. Missing tools are skipped.
- **`KEEN018` (`silenced-checks`):** flags newly added `# noqa` / `# type: ignore` / `# ty: ignore` (and similar) suppressions and weakened Ruff/ty/mypy/pyright config.
- ADR 0008 records why Keenrule does not embed Ruff's parser crates by default.

### Fixed
- **KEEN002:** recognize renamed or retitled tests by body similarity instead of reporting them as deletions. Real deletions, including unmatched test-file removals, still fail.
- **KEEN004:** follow assertion helpers defined in other test/support files; treat Cypress `.contains(` as an assertion; treat Go `Example` tests as documented/compile-only samples rather than missing `t.Errorf` calls; recognize AVA `t.is` / `t.throwsAsync` / `test.macro` helpers; keep wrapped pytest signatures with parameter annotations (`app: Flask`) from dropping the test body.
- **KEEN002:** treat `test.serial(...)` / `test.failing(...)` as tests so promoting a case to serial is not reported as a deletion. If a removed test title is still present as a quoted string, the case is treated as retained under an alias.
- **KEEN006:** count identifier references in `.rst` docs so documented public APIs such as Flask methods are not flagged as dead code.
- **KEEN001:** count cross-language coverage when a changed test mentions the production file; allow sibling workspace packages to cover each other when tests reference the package or file; ignore generated manifests such as Capacitor `Package.swift`; skip k6 load scripts.
- **KEEN006:** stop flagging documented public library exports, exported React components/hooks, and Next.js app/pages exports; extract Bash `function name` declarations so same-file calls stay referenced and unused helpers are still caught.
- TypeScript/JavaScript fix hints mention `node:assert` when the repository already uses it. `*.test.sql` pgTAP files outside `tests/` now count as tests.
- **Grok hooks:** write live rules to `.grok/rules/keenrule.md` (the Terminal UI discovery path). Document that Terminal UI `Stop` is passive; enforce via `PreToolUse` deny of `git commit`/`git push` against the working tree, set `failClosed` on that hook, and install a Cursor-style `stop` hook for Agents Window / Grok Build desktop.
- **Review follow-ups:** keep KEEN001 from treating a bare filename stem or a `do not modify` comment as coverage/generated; count Cypress `.contains(` only in Cypress sources; ignore helper names that a test rebinds locally; quiet library exports only on package entry files; scope `node:assert` hints to the current package.
- **Destructive-command guard:** treat Unix absolute paths such as `/tmp/outside` as outside the project on Windows, where `Path::is_absolute` is false for those paths.

### Deferred
- Running pytest / comparing JUnit results stays out of scope.

## [0.2.0] - 2026-12-30

### Added
- **`KEEN010` (`tamper-detection`):** diff-aware check that flags disabled `[checks]`, new `ignore` entries, downgraded `[policy.rules]`, added or expanded waivers, baseline entries that suppress findings in the same diff, new `keenrule:ignore` comments, and deleted or weakened Keenrule hook/CI runners (`--skip`, `--only`, `|| true`, `fail-on-error: false`).
- Diff scans evaluate checks, ignores, policy, frameworks, and baseline against the **base revision** so a working-tree weakening cannot hide the finding it targets. Working-tree policy cannot turn `KEEN010` off; the GitHub Action enforces it via `keenrule check --base <pr-base>`.
- `KEEN010` also watches Codex, Gemini, and Copilot hook files plus GitLab/Keenrule CI templates, and flags newly added or renamed-away Keenrule runners.
- **Codex, Gemini CLI, and GitHub Copilot coding agent hooks:** `keenrule hooks install --target codex|gemini|copilot` writes `.codex/hooks.json`, Gemini CLI `AfterAgent` settings, and Copilot `.github/hooks/keenrule.json` (`agentStop`) plus instruction/setup files.
- **GitLab CI template and component:** [`templates/keenrule.gitlab-ci.yml`](templates/keenrule.gitlab-ci.yml) and [`templates/keenrule.yml`](templates/keenrule.yml) download a checksum-verified Keenrule release and run `keenrule check --base` on merge requests.

### Fixed
- `SECURITY.md` now documents that `keenrule:ignore` covers `KEEN006`, `KEEN007`, and `KEEN008`, and states the local-CLI limits (`--no-verify`, skipped hooks, `--skip`).
- **KEEN001:** ignore fixture manifests such as `__tests__/package.json` and `fixtures/package.json`, without treating real packages named `test`/`spec` as fixtures.
- **KEEN004:** stop treating JavaScript/TypeScript `.test(` method calls as test declarations; recognize Vitest/Playwright `expect.poll` (including multiline `expect` / `.poll`), SuperTest `.expect(`, Next.js e2e `await check(...)`, Go/Java helpers named `test*`, JUnit `@TestParameter` (no longer matched as `@Test`), C# generic `Assert.ThrowsExactly<T>` / nested generics, `CollectionAssert`, and NSubstitute `.Received(`; Cypress `.should(`, Rust `assert_snapshot!` / `assert_*` helpers including turbofish, pytest fixtures and nested `def test_*` views, and wrapped Python/Java signatures (`def test_x(` / `throws`).
- **KEEN006:** keep FastAPI/Flask multi-line decorators attached to the following function; count Python f-string interpolations as references; treat Alembic `upgrade`/`downgrade` (path-scoped), Django form `clean_*` methods, admin `lookups`/`queryset`, and Java serialization hooks (`writeReplace`, `readResolve`, …) as entrypoints.
- **Agent Stop hooks now enforce failures:** Claude Code, Cursor, and Grok previously ran plain `keenrule check`, which exits `1` and prints human text. Claude Code only continues on exit `2` or `{"decision":"block"}`, Cursor continues only on a non-empty `followup_message`, and Grok continues on `{"decision":"block"}`. `keenrule hooks install` now writes dedicated adapters (`keenrule hook-stop --agent …`) that return those payloads plus Keenrule fix prompts, fail open if the scan cannot run, and honor host loop guards.
- **Grok hook schema and PreToolUse matcher:** `.grok/hooks/keenrule.json` now uses Grok's official `{ "hooks": { ... } }` format. The previous `git_commit` matcher never matched Grok tool names; `PreToolUse` now matches `Bash|run_terminal_command` and denies `git commit` when staged guardrails fail.
- **Antigravity loop guard:** Stop adapter also treats `executionNum > 0` as an in-progress continuation, covering hosts that leave `continuationActive` false after a forced continue.
- **Hook upgrades:** Reinstalling replaces legacy `keenrule check` Stop commands in place and preserves unrelated user hooks.
- **Stop-hook loop guards:** Claude, Grok, Codex, Gemini, and Copilot adapters now honor `stop_hook_active` / `stopHookActive` so a still-failing retry cannot loop forever.
- **Copilot cloud agent bootstrap:** `sessionStart` installs Keenrule when the sandbox does not already have it, and `agentStop` fails open if the binary is still missing.
- **Upgrade matching:** Keenrule only rewrites commands that are Keenrule hook invocations, leaving user commands such as `npm test && keenrule check` untouched.

## [0.1.0] - 2026-12-30

### Added
- **Built-in guardrails (`KEEN001`–`KEEN009`):**
  - `KEEN001` (`require-tests`): flags new/modified production files lacking matching test coverage, scoped per sub-project in monorepos.
  - `KEEN002` / `KEEN003` (`no-removed-tests`): catches deleted and skipped/disabled tests across `--staged` and `--base` diffs.
  - `KEEN004` / `KEEN005` (`require-assertions`): detects assertion-free and tautological-only tests with same-file assertion-helper propagation.
  - `KEEN006` (`dead-code`): detects unreferenced functions/symbols while respecting framework entrypoints, tests, and template references.
  - `KEEN007` (`no-secrets`): scans for hardcoded API keys, tokens, private keys, and database URLs with redacted output (`****` / 4-char prefix + `****`).
  - `KEEN008` (`ci-supply-chain`): flags unpinned GitHub Actions, `pull_request_target` + head checkout, `run:` expression injection, `curl | bash`, secret exfiltration, CI diff weakening (`continue-on-error: true`, `allow_failure: true`, removed `keenrule check`), root/unpinned Dockerfiles, and privileged or wildcard-RBAC Kubernetes manifests.
  - `KEEN009` (`diff-coverage`): zero-dependency LCOV, Cobertura XML, and JaCoCo XML ingestion (`--coverage <path> --min-coverage <pct>`) enforcing real line coverage on newly added/modified lines.
- **16 built-in languages & monorepo isolation:** TypeScript, JavaScript, Python, Java, Kotlin, C#, Go, Rust, PHP, C/C++, SQL (Postgres), Terraform (HCL), Swift, Ruby, Bash/Shell, and PowerShell (Pester), plus `.keenrule.toml` `[frameworks.<lang>]` and `[[custom_languages]]` extensibility.
- **Distribution & Packaging:** drop-in composite GitHub Action (`action.yml` with SHA-256 checksum verification), hardened non-root multi-stage CLI container (`Dockerfile`), Homebrew formula (`packaging/homebrew/keenrule.rb`), `cargo-binstall` metadata, and `mise`-compatible multi-target GitHub Releases.
- **Autofix & Smart Onboarding:** `keenrule fix --pin-actions [--dry-run]` resolves mutable GitHub Action tags (`@v4`) to full 40-char peeled commit SHAs; `keenrule init --detect` / `--interactive` detects languages, monorepo roots, and installed external analyzers to generate `.keenrule.toml`.
- **Incremental cache (`.keenrule/cache.json`):** zero-dep 64-bit FNV-1a cache with `(lang_id, mtime, size)` fast path, content-hash fallback after `git checkout`, automatic invalidation on version/schema/config changes, atomic temp-file writes, auto-generated `.keenrule/.gitignore`, and `--no-cache` (`KEENRULE_NO_CACHE=1`).
- **Structured parallel plugins (`KEEN_PLUGIN`):** opt-in `[[plugins]]` executed in parallel (`std::thread::scope`) strictly argv-only with null stdin (never via a shell), with a 200-finding cap per plugin and 15 built-in parsers/presets for SARIF, Ruff, Oxlint, golangci-lint, PHPStan, SwiftLint, PMD, Detekt, TFLint, Checkov, Wiz CLI, ShellCheck, Hadolint, Trivy, Zizmor, and sqruff (plus `auto`/`generic` custom commands).
- **Native MCP & LSP servers:**
  - `keenrule mcp`: read-only newline-delimited JSON-RPC 2.0 stdio server exposing `keenrule_check` and `keenrule_languages` (baselining stays strictly human/CLI via `keenrule baseline`, and untrusted repo plugins are disabled by default unless `KEENRULE_TRUST_PLUGINS=1`).
  - `keenrule lsp`: zero-dep `Content-Length` stdio LSP server publishing diagnostics on open/change/save (including live unsaved buffers and stale-URI clearing) with `WorkspaceEdit` quick-fix code actions, paired with a publish-ready VS Code extension under `editors/vscode/` (plus Neovim and Zed setup).
- **AI agent & Git hooks (`keenrule hooks install`):** idempotent setup for `antigravity`, `claude`, `cursor`, `grok`, `git` (`pre-commit`), or `all`.
- **Baseline ratcheting & policy-as-code:** `keenrule baseline` (`.keenrule-baseline.json`) blocks only new violations on PRs; `.keenrule.toml` supports `[policy.rules]` (`off` / `warn` / `error`) and path-scoped `[[policy.overrides]]` with `owner`, `reason`, and expiring `expires` waivers.
- **Issue queue automation (`keenrule issues`):** deduplicated agent-ready issue drafts in Markdown dry-run or `--format json`, with `--create` support for GitHub (`gh` CLI) and Linear (`LINEAR_API_KEY` GraphQL API).
- **Outputs & open-core schema:** canonical versioned `CheckReport` JSON (`--format json`), SARIF 2.1.0 (`--format sarif`), self-contained offline HTML dashboard (`--dashboard`) with one-click agent fix prompts, and opt-in `--upload <url>`.
- **CI & release supply chain:** cross-platform test matrix (Linux, macOS, Windows), PR SARIF upload to GitHub Code Scanning, SHA-pinned GitHub Actions, `--locked` builds, and multi-target release archives with `SHA256SUMS.txt`.
