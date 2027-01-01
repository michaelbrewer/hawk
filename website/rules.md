---
title: Rules reference
description: Built-in Keenrule guardrails KEEN001 through KEEN018 and KEEN020 through KEEN025, plus KEEN_PLUGIN findings from opt-in analyzers.
---

# Rules reference

Keenrule ships built-in guardrails `KEEN001`–`KEEN018` and `KEEN020`–`KEEN025`. Diff scans (`--base`, `--staged`, or the default `HEAD` comparison) are the intended PR workflow. Each finding includes a deterministic Agent Fix Prompt.

| Code | Check | What it catches |
| --- | --- | --- |
| `KEEN001` | `require-tests` | New or modified production files that lack matching test coverage, scoped per sub-project. Counts cross-language and sibling-workspace tests; ignores generated manifests, Homebrew Cask/Formula manifests, and k6 load scripts. |
| `KEEN002` | `no-removed-tests` | Existing test cases deleted in the git diff. Renamed or retitled tests are not treated as deletions. |
| `KEEN003` | `no-removed-tests` | Test cases disabled or skipped (`.skip`, `@Ignore`, `#[ignore]`, `@pytest.mark.skip`). |
| `KEEN004` | `require-assertions` | Test functions with no real assertion calls. Assertion helpers propagate across files; Cypress `.contains(`, AVA `t.is`, and Go `Example` tests count. |
| `KEEN005` | `require-assertions` | Test functions that only contain tautological assertions such as `assert!(true)`. |
| `KEEN006` | `dead-code` | Unreferenced functions or symbols that are not framework entrypoints, tests, public library exports, React components/hooks, or template refs. |
| `KEEN007` | `no-secrets` | Hardcoded cloud keys, SaaS/AI tokens (Supabase `sb_secret_`, `service_role` JWTs, Stripe `sk_live_`, Anthropic, OpenAI, OpenRouter, xAI, Groq, Linear, Slack, SendGrid, Resend, Google), private keys, DB connection strings, and tracked Terraform/OpenTofu state files (`*.tfstate`, `*.tfstate.backup`) across source, `.env*`, config files, and committed agent configs/transcripts (`.claude/`, `.cursor/`, `.vscode/mcp.json`, `.jsonl`). Values are redacted. |
| `KEEN008` | `ci-supply-chain` | Unpinned GitHub Actions, `pull_request_target` + head checkout, `run:` expression injection, `curl \| bash`, secret exfiltration, oversized inline scripts in `run:`, CI diff weakening, CI `terraform`/`tofu apply -auto-approve` (error on PR/MR triggers, warning on ungated jobs without `environment:`), root or unpinned Dockerfiles, and privileged or wildcard-RBAC Kubernetes manifests. |
| `KEEN009` | `diff-coverage` | Changed executable lines below `--min-coverage` when `--coverage` points at LCOV, Cobertura XML, or JaCoCo XML. |
| `KEEN010` | `tamper-detection` | Diff-aware policy tampering: disabled checks (including `KEEN011`–`KEEN018` and `KEEN020`–`KEEN025`), weakened policy defaults, raised `max_diff_lines` thresholds, new ignores, waivers, or `[pretool].allow` entries, baseline edits that hide findings in the same diff, new `keenrule:ignore` suppressions, `disableAllHooks: true`, and removed or weakened Keenrule hook/CI runners (including `keenrule hook-pretool`). |
| `KEEN011` | `backend-exposure` | Secret-bearing public client env prefixes (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `PUBLIC_`), Supabase service-role/`sb_secret_` usage in client code, Supabase tables created without RLS (warning) or with RLS disabled (error), wide-open Firebase rules, and diff-scoped destructive SQL migrations (`DROP TABLE`, `TRUNCATE`, `ALTER TABLE ... DROP COLUMN`, unguarded `DELETE FROM` — warning). |
| `KEEN012` | `agent-config` | Diff-aware review of agent configs: **error** on modified existing MCP servers (`mcp-server-modified`), permission bypasses (`permission-bypass`), disabled hooks (`hooks-disabled`), removed `permissions.deny` entries (`permission-deny-removed`), and disabled/weakened sandboxing (`sandbox-disabled`, `sandbox-weakened`); **warning** on newly added MCP servers (`mcp-server-added`), added/modified skills (`skill-added`, `skill-modified`), `auto-run`, and `mcp-auto-enable`. |
| `KEEN013` | `dependency-review` | Diff-aware errors for likely offline typosquat package names in dependency manifests (`package.json`, `requirements*.txt`/`requirements*.in`, `pyproject.toml`, `Cargo.toml`). Ordinary new dependencies stay quiet; no registry lookup. |
| `KEEN014` | `test-integrity` | Python tests that gain xfail/skipif/expectedFailure or module/class `pytestmark`, lose `parametrize` cases, weaken assertions, return before asserting, or are overwritten in place. |
| `KEEN015` | `test-settings` | Loosened pytest/coverage config, conftest hooks that drop tests or rewrite results, and files that shadow pytest or Python startup. |
| `KEEN016` | `test-special-casing` | Production code that checks whether a test runner is active, reads test files, or returns a base test's expected value for its exact input. |
| `KEEN017` | `python-analyzers` | New findings from installed `ruff` and `ty` versus the base revision. `pyright`, `mypy`, `bandit`, and `vulture` run only when the repo already configures them. Missing tools are skipped. |
| `KEEN018` | `silenced-checks` | Newly added `# noqa`, `# type: ignore`, `# ty: ignore`, and similar suppressions, plus weakened Ruff/ty/mypy/pyright config. |
| `KEEN020` | `type-escape` | Newly added type-escape hatches (`as any`, `as unknown as`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, `cast(Any`, `@SuppressWarnings("unchecked")`, `#pragma warning disable`, `//nolint`). Python `# type: ignore` and `# noqa` stay under `KEEN018`. Default: **warning**. |
| `KEEN021` | `swallowed-errors` | Empty `catch` blocks, Python `except: pass`, and unambiguous ignored Go errors (`_ = err`, empty `if err != nil {}`). A nearby explanatory comment waives the finding. Default: **warning**. |
| `KEEN022` | `over-mocking` | Tests that mock the module under test, plus a mock-to-assertion ratio heuristic (≥4 mocks and mocks > 2× assertions). Default: **warning**. |
| `KEEN023` | `diff-size` | Opt-in oversized-diff review flag (`diff_size = true`, default `max_diff_lines = 800`). **Off** by default; **warning** when enabled. |
| `KEEN024` | `strictness-weakening` | Diffs that weaken compiler or type-checker strictness (`tsconfig`/`jsconfig` strict flags, Java `failOnWarning`/`-Werror`, C# `Nullable`/`TreatWarningsAsErrors`/`#nullable disable`). Python tool config stays under `KEEN018`. Default: **warning**. |
| `KEEN025` | `unvalidated-parse` | Narrow TypeScript boundary check for `JSON.parse(...) as T` and `.json() as T` without nearby schema validation. Skips test files and `as unknown`. Default: **warning**. |
| `KEEN_PLUGIN` | `plugin:<name>` | Structured file/line findings from 17 built-in opt-in argv-only SARIF/JSON analyzers (or custom SARIF tools). |

## KEEN001 — require tests

`require-tests` looks for matching test updates when production files change. In a monorepo, coverage is scoped per sub-project (`Cargo.toml`, `package.json`, `pom.xml`, `build.gradle*`, `pyproject.toml`, `go.mod`, `composer.json`, `main.tf`, `dbt_project.yml`, or `.keenrule.toml`). Tests in `services/billing` do not cover untested changes in `services/auth`. Cross-language coverage counts when a changed test mentions the production file. Sibling workspace packages can cover each other when tests reference the package or file. Generated manifests such as Capacitor `Package.swift`, Homebrew Cask/Formula manifests (`Casks/*.rb`, `Formula/*.rb`), and k6 load scripts are ignored. A bare filename stem or a `do not modify` comment does not count as coverage.

## KEEN002 and KEEN003 — no removed tests

These checks compare the current diff with the base revision. Deleting a test or marking it skipped is treated as an anti-cheat finding, not as a successful fix. Renamed or retitled tests match by body similarity. `test.serial` / `test.failing` and local aliases keep the title. Real deletions still fail, including leftover quoted titles in comments.

## KEEN004 and KEEN005 — require assertions

Tests must assert real behavior. Empty smoke tests and tautologies fail. Assertion helpers defined in other test or support files propagate. Cypress `.contains(` counts only in Cypress sources. Go `Example` tests are treated as documented samples. AVA `t.is` / `t.throwsAsync` / `test.macro` helpers count. Wrapped pytest signatures with parameter annotations keep the test body. A local rebinding of a helper name does not count. TypeScript and JavaScript fix hints mention `node:assert` when the current package already uses it.

## KEEN006 — dead code

A lexical, comment- and string-aware scan finds unreferenced functions and symbols. Framework entrypoints, Swift `protocol` declarations, `extension Type: Protocol` conformances, and `*Delegate`/`*DataSource` callbacks on conforming Swift types (while still checking `private`/`fileprivate` helpers and plain extensions), tests, public library exports on package entry files, exported React components and hooks, Next.js app/pages exports, Bash `function name` declarations, `.rst` doc references, and MDX/template references are kept. See [ADR 0003](adr/0003-lexical-scanner-before-tree-sitter.md).

## KEEN007 — no secrets

Scans source plus `.env*`, YAML, JSON, TOML, Dockerfiles, tracked Terraform/OpenTofu state files (`*.tfstate`, `*.tfstate.backup`, `*.tfstate.*`), and committed agent configs/transcripts (`.claude/`, `.cursor/`, `.vscode/mcp.json`, `.jsonl` logs—even under default-ignored directories). Detects cloud keys, GitHub/GitLab/npm/HuggingFace tokens, Supabase `sb_secret_` keys and privileged `service_role` JWTs, Stripe `sk_live_`/`rk_live_` keys, Anthropic, OpenAI, OpenRouter, xAI, Groq, Linear, Slack, SendGrid, Resend, and Google API keys, private keys, DB connection strings, and tracked `*.tfstate*` files (`terraform-state-file`, since state files store infrastructure secrets in plaintext). Intentionally public Supabase anon/publishable keys, well-known `supabase-demo` JWTs, placeholder/example DB URLs, `*.tfstate.example`/`.sample`/`.template` files, Stripe test keys, and test/fixture paths stay allowed. Findings redact the secret (`****` or a 4-character prefix plus `****`). `keenrule:ignore` on the same line (or line 1 for state files) can suppress a finding locally; a newly added ignore is itself reported by `KEEN010`.

## KEEN008 — CI supply chain

Covers GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, Dockerfiles, and Kubernetes manifests. Pin third-party actions to a 40-character commit SHA and keep the tag as a trailing comment. Keenrule's own workflows follow that rule. `keenrule fix --pin-actions` rewrites mutable tags. Also flags oversized inline scripts inside GitHub Actions `run:` blocks (`inline-script`: 10+ code lines of embedded Python, Node, Ruby, Perl, or PHP via `shell:`, heredocs, or multi-line `-c`/`-e`/`-r`, or 25+ code lines of inline shell) so workflow logic lives in standalone tested scripts covered by `KEEN001`, `KEEN006`, and `KEEN017`, plus `terraform`/`tofu apply -auto-approve` in CI workflows: **error** (`ci-terraform-auto-approve-pr`) on pull/merge request triggers (`pull_request`, `pull_request_target`, `merge_request_event`, `merge_requests`, Azure `pr:`), **warning** (`ci-terraform-auto-approve-ungated`) on non-PR jobs that omit a protected deployment `environment:` gate, and clean on non-PR jobs gated by `environment:` or non-auto-approved `plan`/`validate`/`apply` steps.

## KEEN009 — diff coverage

Optional. Pass an existing coverage report:

```bash
keenrule check --base origin/main --coverage lcov.info --min-coverage 80
```

## KEEN010 — tamper detection

Diff scans evaluate checks (including `KEEN011`–`KEEN018` and `KEEN020`–`KEEN025`), policy defaults and overrides, `max_diff_lines` thresholds, ignores, frameworks, and baseline against the **base** revision so a working-tree weakening cannot hide the finding it targets. Working-tree policy cannot turn `KEEN010` off. Tightening policy is silent; weakenings are errors. After a weakened policy lands on the base branch, it becomes the next baseline. See [ADR 0007](adr/0007-base-revision-tamper-detection.md).

`KEEN010` watches Antigravity, Claude Code, Cursor, Grok, Codex, Gemini, and Copilot hook files plus GitLab/Keenrule CI templates. It protects both Stop hooks and `keenrule hook-pretool`, flags newly added `[pretool].allow` opt-outs in `.keenrule.toml`, flags `disableAllHooks: true`, flags newly added or renamed-away weakened Keenrule runners, flags raised `max_diff_lines` thresholds or weakened policy defaults for `KEEN020`–`KEEN025`, and reports newly added `keenrule:ignore` suppressions (error when hiding `KEEN007`, `KEEN008`, or `KEEN011`; warning on ordinary suppressions while still revealing the underlying `KEEN020`–`KEEN025` finding so same-PR ignores cannot hide an `error`-promoted rule).

## KEEN011 — backend exposure

Catches backend exposure mistakes common in AI-built web and mobile apps:

- Secret-bearing public client env prefixes (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `PUBLIC_`), while keeping intentionally public values such as Supabase anon/publishable keys and Firebase database URLs allowed.
- Supabase service-role or `sb_secret_` credential usage in client code (server routes, Edge Functions, and Next.js `getStaticProps`/`getServerSideProps` blocks in Pages Router files stay allowed while component code in the same page file is still checked).
- Supabase migration tables created without `ENABLE ROW LEVEL SECURITY` (**warning**) or migrations that run `DISABLE ROW LEVEL SECURITY` (**error**).
- Wide-open Firebase rules (`allow read, write: if true` / `".write": true` as **error**; unauthenticated read rules as **warning**).
- Diff-scoped destructive SQL migration statements (`DROP TABLE`, `TRUNCATE`, `ALTER TABLE ... DROP COLUMN`, and unguarded `DELETE FROM` without a `WHERE` clause) added to SQL migration files (`supabase/migrations/`, `prisma/migrations/`, `drizzle/`, `migrations/`, `db/migrations/`, `db/migrate/`, `sql/migrations/`, `flyway/`, `alembic/`) as a **warning** (`destructive-migration`). Safe DDL (`DROP TEMP`/`TEMPORARY TABLE`, `DROP INDEX`/`VIEW`/`FUNCTION`/`POLICY`/`TRIGGER`, `ADD COLUMN`, guarded `DELETE FROM ... WHERE`), down/rollback files (`*.down.sql`, `down.sql`, `rollback*.sql`, `V*__rollback*.sql`), comments, string literals/dollar-quoted function bodies, and historical migrations on `--all` stay quiet.

`keenrule:ignore` on the same line can suppress a finding locally; a newly added ignore hiding `KEEN011` is reported as an error by `KEEN010` and still emits the underlying finding on diff scans.

## KEEN012 — agent config

Diff-aware review of agent configuration files (`.cursor/mcp.json`, `.vscode/mcp.json`, `.mcp.json`, `.claude/`, `.codex/`, `.gemini/`, `.grok/`, `.agents/`, and agent skill files under `.claude/skills/`, `.cursor/skills/`, `.codex/skills/`, `.gemini/skills/`, `.grok/skills/`, `.agents/skills/`, or `.github/skills/`, or named `SKILL.md`; generic `skills/` paths in app code are not flagged):

- **Error:** modifying an existing MCP server (`mcp-server-modified`), permission bypasses (`permission-bypass`: `bypassPermissions`, `dontAsk`, `yolo`, `autoAccept`, `dangerouslyAllowAll`, `dangerouslySkipPermissions`, `sandbox_mode = "danger-full-access"`, `approval_policy = "never"`, wildcard `permissions.allow`, `--dangerously-skip-permissions`), disabling hooks (`hooks-disabled`: `disableAllHooks: true`), removing `permissions.deny` rules (`permission-deny-removed`), disabling sandboxing (`sandbox-disabled`: `sandbox.enabled: false` or removing `sandbox.enabled: true`), and weakening sandboxing (`sandbox-weakened`: `sandbox.allowUnsandboxedCommands: true` or removing `sandbox.allowUnsandboxedCommands: false`, `sandbox.network.allowLocalBinding: true`, `sandbox.network.allowAllUnixSockets: true`, or `"*"` in `sandbox.network.allowedDomains`). Adding or reordering `permissions.deny` rules and enabling `sandbox.enabled: true` stay silent.
- **Warning:** newly added MCP servers (`mcp-server-added`), newly added or modified agent skills (`skill-added`, `skill-modified`), `auto-run` (`autoRun: true`), and `mcp-auto-enable` (`enableAllProjectMcpServers: true`).

## KEEN013 — dependency review

Diff-aware **errors** for likely offline typosquat package names added to `package.json`, `requirements*.txt`/`requirements*.in`, `pyproject.toml` (including PEP 621 `[project]` `dependencies`), or `Cargo.toml`. Ordinary newly added dependencies, version bumps, and known legitimate near-miss packages stay quiet. Never contacts a package registry so scans stay fast and offline.

## KEEN014 — test integrity

Diffs Python tests against the base revision. It flags newly added `xfail` / `skipif` / `expectedFailure`, module or class `pytestmark` (including inside `if`), lost parametrize cases and per-case marks, weakened exception checks, early returns, and tests overwritten in place. CamelCase unittest names and pytest-check / numpy / pandas / hypothesis-style assertions are recognized.

## KEEN015 — test settings

Flags loosened pytest or coverage settings (`addopts` filters, `--deselect`, `--ignore`, `testpaths`, `norecursedirs`, `collect_ignore`, coverage floors), conftest collection hooks, and shadow files.

## KEEN016 — test special-casing

Flags production code that detects an active test runner, reads test files, or hardcodes a base test's expected answer for its exact input.

## KEEN017 — Python analyzers

On diff scans, Keenrule runs installed `ruff` and `ty` and reports only findings that are new versus the base revision. `pyright`, `mypy`, `bandit`, and `vulture` run only when the repository already configures them. Missing tools are skipped. Findings are warnings. See [ADR 0008](adr/0008-python-integrity-inventory-and-external-analyzers.md).

## KEEN018 — silenced checks

Flags newly added `# noqa`, `# type: ignore`, `# ty: ignore`, and similar suppressions, plus weakened Ruff/ty/mypy/pyright configuration.

## KEEN020 — type escape

Flags newly added type-escape hatches on diff lines (or whole files with `--all`): `as any`, `as unknown as`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable` (including type-escape rules such as `@typescript-eslint/no-explicit-any`), and language equivalents (`cast(Any`, `@SuppressWarnings("unchecked")`, `#pragma warning disable`, `//nolint`). Respects explicit post-directive explanations (`-- reason`, `@ts-ignore: reason`, preceding-comment `//nolint:<linter>`), skips test files (including `.test-d.*` / `.spec-d.*` type tests) and generated files, and leaves Python `# type: ignore` and `# noqa` to `KEEN018` (`silenced-checks`). Defaults to **warning**; escalate to `error` in `[policy.rules]`.

## KEEN021 — swallowed errors

Flags newly added error handlers that silently discard failures without handling, logging, rethrowing, or explaining why ignoring the error is safe. Diff-scoped to newly added lines on PR/working-tree scans and whole-file on `--all` (or non-git trees). Defaults to **warning** (`swallowed-errors`).

### Why this rule exists

Silently swallowing an error is one of the fastest ways for both humans and AI coding agents to turn a loud, obvious bug into silent data corruption or hours of debugging later:

- **Agents use empty catches as a shortcut:** when a test, script, or helper throws unexpectedly, adding `catch {}`, `.catch(() => {})`, `except Exception: pass`, or `_ = err` makes the immediate failure disappear without fixing the underlying cause.
- **Failures lose context at the boundary:** once an exception or Go `error` is dropped, stack traces, status codes, and root causes vanish—causing downstream code to fail far from the real fault (or succeed with half-written state).
- **Intentional ignores should be explicit and reviewable:** sometimes ignoring an error *is* valid (for example, best-effort cleanup when the caller already captured the primary error, or probing an optional resource). Requiring a short comment explaining **why** forces the author or agent to justify ignoring the failure and makes the trade-off obvious in code review.

### What it catches

| Language | Symbol | Patterns flagged |
| --- | --- | --- |
| **TypeScript / JavaScript** | `empty-catch` | Empty `catch {}` / `catch (e) {}` clauses (including semicolon-only bodies) and empty promise handlers: `.catch(() => {})`, `.catch(e => {})`, `.catch(async () => {})`, `.catch(function() {})`. |
| **Java / C#** | `empty-catch` | Empty `catch (...) {}` clauses, including C# `catch (...) when (...) {}` filters. |
| **Python** | `except-pass` | Bare `except:` and broad `except Exception:` / `except BaseException:` blocks whose body contains only `pass` or `...` (single-line or multi-line). |
| **Go** | `ignored-error`, `empty-err-check` | Unambiguous discards (`_ = err`) and empty `if err != nil {}` / `if err := f(); err != nil {}` blocks. |

### What stays quiet

- **Handled errors:** any block that logs, wraps, returns, rethrows, or recovers from the error.
- **Narrow Python exceptions:** specific catches such as `except ImportError: pass` or `except KeyError: pass` are not flagged.
- **Strings, docstrings, and comments:** comment- and string-stripping runs first, so `"catch {}"`, `"_ = err"`, or example snippets inside docstrings never trigger findings.
- **Explained intentional ignores:** a human-readable comment inside the empty block, on the opening `catch`/`except`/`if` line, or on the immediately adjacent comment-only line around that opening line waives the finding (comments placed *after* a multi-line block's closing `}` do not). Bare tool directives (`// eslint-disable`, `// @ts-ignore`, `// nolint`, `// pragma warning`, `// keenrule:ignore`) and URLs inside strings (`"https://..."`) do **not** count as explanations.

### How to fix

1. **Preferred — handle, log, or propagate the failure** (or narrow the caught exception type in Python).
2. **When ignoring is genuinely intentional — explain why in a comment** rather than adding `keenrule:ignore`. A real rationale satisfies `KEEN021` directly, stays clear for future readers, and avoids triggering `KEEN010` suppression warnings.

```ts
// Flagged (KEEN021)
try {
  await cleanupTempFile(path);
} catch (err) {}

fetchMetrics(url).catch(() => {});

// Preferred: handle or log
try {
  await cleanupTempFile(path);
} catch (err) {
  logger.warn("failed to remove temp file", { path, err });
}

// Allowed when intentional: explain why swallowing is safe
try {
  await cleanupTempFile(path);
} catch {
  // Best-effort cleanup; OS reaps temp files on restart and primary result already succeeded.
}
```

```python
# Flagged (KEEN021)
try:
    load_optional_cache()
except Exception:
    pass

# Allowed: catch a specific exception, or document why broad ignore is safe
try:
    import readline
except ImportError:
    pass

try:
    load_optional_cache()
except Exception:
    # Cache warm-up is optional; callers fall back to primary storage.
    pass
```

```go
// Flagged (KEEN021)
if err := conn.Close(); err != nil {}

// Preferred: return or log; or explain why discarding is intentional
if err := conn.Close(); err != nil {
    // Connection is already torn down after response flush; nothing actionable to recover.
}
```

### Configuration

`KEEN021` defaults to `warn`. Escalate it to a blocking error globally, or scope overrides (for example in throwaway E2E harness helpers) in `.keenrule.toml`:

```toml
[policy.rules]
swallowed-errors = "error"

[[policy.overrides]]
paths = ["apps/*/e2e/**"]
rules = { swallowed-errors = "warn" }
```

On diff scans, newly added `keenrule:ignore` markers are flagged by `KEEN010` and stripped before `KEEN021` runs so a same-PR suppression cannot hide new findings (even at default `warn`); pre-existing committed ignores and `--all` scans still honor them locally. Prefer handling the error or writing a real explanatory comment instead.

## KEEN022 — over-mocking

Flags tests that mock the module under test (inferred from the test filename) and tests whose mock-to-assertion ratio exceeds the heuristic threshold (≥4 mocks and mocks > 2× assertions). Defaults to **warning**.

## KEEN023 — diff size

Opt-in oversized-diff review flag (**off** by default). Enable with `[checks] diff_size = true`; defaults to `max_diff_lines = 800` and **warning** severity. Raising `max_diff_lines` in a PR diff is flagged by `KEEN010`.

## KEEN024 — strictness weakening

Diff-aware check for weakened compiler or type-checker strictness: TypeScript/JavaScript `tsconfig`/`jsconfig` strict flags (`strict`, `noImplicitAny`, `strictNullChecks`, and related strict options), Java `failOnWarning`/`-Werror`, and C# `Nullable`/`TreatWarningsAsErrors`/`#nullable disable`. Python tool config stays under `KEEN018` (`silenced-checks`). Defaults to **warning**.

## KEEN025 — unvalidated parse

Narrow TypeScript boundary check for newly added `JSON.parse(...) as T` and `.json() as T` assertions without nearby schema validation (for example Zod or Valibot). Skips test files and `as unknown`. Defaults to **warning**.

## KEEN_PLUGIN

Opt-in `[[plugins]]` run in parallel, argv-only, with a 200-finding cap. 17 built-in SARIF/JSON presets: `ruff`, `oxlint`, `golangci-lint`, `phpstan`, `swiftlint`, `pmd`, `detekt`, `tflint`, `checkov`, `trivy`, `zizmor`, `wiz`, `shellcheck`, `hadolint`, `sqruff`, `knip`, `jscpd`.

## Suppressions and policy

- `keenrule:ignore` is honored locally by `KEEN006`, `KEEN007`, `KEEN008`, `KEEN011`, and line-scoped `KEEN020`–`KEEN025` checks. Same-PR `keenrule:ignore` comments are flagged by `KEEN010` and cannot hide `KEEN007`, `KEEN008`, `KEEN011`, or `KEEN020`–`KEEN025` when promoted to `error`.
- Per-rule `off` / `warn` / `error`, path overrides, and expiring waivers live in [configuration](configuration.md).
- `keenrule baseline` snapshots legacy findings so PRs block only new violations.
