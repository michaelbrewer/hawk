---
title: Rules reference
description: Built-in Keenrule guardrails KEEN001 through KEEN018 and KEEN020 through KEEN025, plus KEEN_PLUGIN findings from opt-in analyzers.
---

# Rules reference

Keenrule ships built-in guardrails `KEEN001`–`KEEN018` and `KEEN020`–`KEEN025`, plus `KEEN_PLUGIN` for opt-in external analyzers. Diff scans (`--base`, `--staged`, or the default `HEAD` comparison) are the intended PR workflow. Every finding includes a deterministic Agent Fix Prompt and a canonical rule documentation link (`docs_url` in JSON and `helpUri` in SARIF 2.1.0).

| Code | Check | Default | What it catches |
| --- | --- | --- | --- |
| [`KEEN001`](#keen001-require-tests) | `require-tests` | `error` | New or modified production files lacking matching test updates, scoped per sub-project. |
| [`KEEN002`](#keen002-and-keen003-no-removed-tests) | `no-removed-tests` | `error` | Existing test cases or test files deleted in the git diff (renames and moves stay quiet). |
| [`KEEN003`](#keen002-and-keen003-no-removed-tests) | `no-removed-tests` | `error` | Test cases newly skipped, disabled, or ignored (`.skip`, `@Ignore`, `#[ignore]`, `@pytest.mark.skip`). |
| [`KEEN004`](#keen004-and-keen005-require-assertions) | `require-assertions` | `error` | Test functions with no real assertion calls (propagates cross-file assertion helpers). |
| [`KEEN005`](#keen004-and-keen005-require-assertions) | `require-assertions` | `error` | Test functions whose only assertions are tautologies such as `assert!(true)`. |
| [`KEEN006`](#keen006-dead-code) | `dead-code` | `error` | Unreferenced functions or symbols outside framework entrypoints, tests, library exports, React/Next.js exports, and doc/template refs. |
| [`KEEN007`](#keen007-no-secrets) | `no-secrets` | `error` | Hardcoded cloud/SaaS/AI credentials, privileged JWTs, private keys, DB URLs, and tracked `*.tfstate*` files across source, `.env*`, configs, and agent transcripts (redacted). |
| [`KEEN008`](#keen008-ci-supply-chain) | `ci-supply-chain` | `error` / `warn` | Unpinned GitHub Actions, `pull_request_target` + head checkout, `run:` injection, <code>curl &#124; bash</code>, secret exfiltration, oversized inline scripts, CI diff weakening, CI `terraform`/`tofu apply -auto-approve`, root/unpinned Dockerfiles, and privileged/wildcard Kubernetes manifests. |
| [`KEEN009`](#keen009-diff-coverage) | `diff-coverage` | `error` (opt-in) | Changed executable lines below `--min-coverage` when `--coverage` points at LCOV, Cobertura XML, or JaCoCo XML. |
| [`KEEN010`](#keen010-tamper-detection) | `tamper-detection` | `error` / `warn` | Working-tree/PR policy weakening, raised `max_diff_lines`, new ignores/waivers/`[pretool].allow`, same-diff baseline edits, new `keenrule:ignore` markers, `disableAllHooks: true`, and weakened Keenrule hooks or CI runners. |
| [`KEEN011`](#keen011-backend-exposure) | `backend-exposure` | `error` / `warn` | Secret-bearing public client env prefixes, Supabase service-role/`sb_secret_` in client code, missing or disabled Supabase RLS, wide-open Firebase rules, and diff-scoped destructive SQL migrations. |
| [`KEEN012`](#keen012-agent-config) | `agent-config` | `error` / `warn` | Diff-aware review of agent configs and skills: modified/added MCP servers, permission bypasses, disabled hooks, removed `permissions.deny` rules, weakened sandboxing, skills, `autoRun`, and MCP auto-enable. |
| [`KEEN013`](#keen013-dependency-review) | `dependency-review` | `error` | Offline typosquat detection for newly added packages in `package.json`, `requirements*.txt`/`requirements*.in`, `pyproject.toml`, and `Cargo.toml`. |
| [`KEEN014`](#keen014-test-integrity) | `test-integrity` | `error` | Python tests that gain skip/xfail/skipif/expectedFailure or module/class `pytestmark`, lose `parametrize` cases, weaken assertions, return before asserting, or are overwritten in place. |
| [`KEEN015`](#keen015-test-settings) | `test-settings` | `error` | Loosened pytest/coverage config, `conftest.py` hooks that drop tests or rewrite results, and files shadowing pytest or Python startup. |
| [`KEEN016`](#keen016-test-special-casing) | `test-special-casing` | `error` | Production code that checks whether a test runner is active, reads test files, or hardcodes a base test's expected answer. |
| [`KEEN017`](#keen017-python-analyzers) | `python-analyzers` | `warn` | New findings from installed `ruff` and `ty` (plus configured `pyright`, `mypy`, `bandit`, `vulture`) versus the base revision. |
| [`KEEN018`](#keen018-silenced-checks) | `silenced-checks` | `error` | Newly added Python `# noqa`, `# type: ignore`, `# ty: ignore`, and similar suppressions, plus weakened Ruff/ty/mypy/pyright config. |
| [`KEEN020`](#keen020-type-escape) | `type-escape` | `warn` | Newly added type-escape hatches (`as any`, `as unknown as`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, `cast(Any`, `@SuppressWarnings("unchecked")`, `#pragma warning disable`, `//nolint`). |
| [`KEEN021`](#keen021-swallowed-errors) | `swallowed-errors` | `warn` | Empty `catch` blocks, Python `except: pass`, and unambiguous ignored Go errors without a nearby explanatory comment. |
| [`KEEN022`](#keen022-over-mocking) | `over-mocking` | `warn` | Tests that mock the module under test, plus a mock-to-assertion ratio heuristic (`>= 4` mocks and `mocks > 2 × assertions`). |
| [`KEEN023`](#keen023-diff-size) | `diff-size` | `off` (`warn`) | Opt-in oversized-diff review flag (`diff_size = true`, default `max_diff_lines = 800`). |
| [`KEEN024`](#keen024-strictness-weakening) | `strictness-weakening` | `warn` | Weakened compiler or type-checker strictness (`tsconfig`/`jsconfig`, Java `failOnWarning`/`-Werror`, C# `Nullable`/`TreatWarningsAsErrors`/`#nullable disable`). |
| [`KEEN025`](#keen025-unvalidated-parse) | `unvalidated-parse` | `warn` | Narrow TypeScript boundary check for `JSON.parse(...) as T` and `.json() as T` without nearby schema validation. |
| [`KEEN_PLUGIN`](#keen_plugin) | `plugin:<name>` | `off` (`error`) | Structured file/line findings from 17 built-in opt-in argv-only SARIF/JSON presets or custom SARIF tools. |

## KEEN001 — require tests

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) · Check: `require-tests` · Scope: diff-only · Inline ignore: no · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/checks.rs)</small>

**What it does**

Checks that new or modified production files adding substantive code include accompanying test updates in the same sub-project (requires a git diff; skipped outside git and unaffected by `--all`).

**Why is this bad?**

- **Agents ship untested branches while existing suites stay green:** adding a new endpoint, edge case, or bug fix without tests still passes CI when nothing executes the new path.
- **Monorepo diffs mask cross-package gaps:** updating a test in `services/billing` can look like test activity while changes in `services/auth` remain untested.
- **No-op test edits game naive diff checks:** adding a comment, blank line, or deleting a test case touches a test file without adding coverage.

**What it catches**

- **Substantive production diffs:** non-deleted, non-test source files whose current source adds substantive code lines compared to base after stripping comments (and standalone Python triple-quoted docstrings), whitespace, standalone `{`/`}`, and import/package lines (`import`, `from`, `package`, `use`, `using`, `#include`)—so edits inside block comments, Javadoc/KDoc/PHPDoc, and Python docstrings stay quiet.
- **Per-sub-project scoping:** scoped by `(sub-project root, language)` using the nearest ancestor containing `Cargo.toml`, `package.json`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `pyproject.toml`, `setup.py`, `go.mod`, `composer.json`, `main.tf`, `dbt_project.yml`, `Package.swift`, `Gemfile`, or `.keenrule.toml`. Fixture directories (`__tests__`, `testdata`, `fixture`, `fixtures`, `__mocks__`) are skipped so fixture manifests do not isolate tests from their package.
- **Substantive, non-shrinking test diffs:** a modified test file counts only when its comment-stripped non-empty lines actually changed relative to base and its extracted test count did not shrink. For Rust inline `#[cfg(test)]` modules, the diff must add a new test name, make a substantive non-shrinking edit inside `#[cfg(test)]`, or add lines with test annotations or assertions.
- **Anti-gaming boundaries:** a bare filename stem inside a test title does not satisfy cross-language matching, and a standalone `do not modify` comment does not mark a file as generated.
- **Package-aware hints:** for TypeScript and JavaScript, Agent Fix Prompts recommend `node:assert` when the sub-project already imports `node:assert`, `assert`, or `assert/strict`.

**What stays quiet**

- Comment-only, whitespace-only, and import-only edits, plus deleted files.
- Any substantive, non-shrinking test update in the same sub-project and language, or a qualifying Rust `#[cfg(test)]` update.
- Cross-language or sibling-workspace test changes (sharing a `pnpm-workspace.yaml`, `package.json` `workspaces`, or `Cargo.toml` `[workspace]` root) that explicitly reference the production path, filename, delimited specifier (`/stem`, `./stem`, `'stem'`, `"stem"` for stems ≥ 3 chars), or `package.json` `name`.
- Known generated files (`.pb.go`, `_gen.go`, `.gen.go`, `_string.go`, `.generated.ts`, `.gen.ts`, `_pb2.py`, `.g.cs`, `.designer.cs`, `capacitor.build.gradle`, `capacitor.settings.gradle`, Capacitor `Package.swift`) or a header in the first 12 lines combining `code generated` / `auto-generated` / `autogenerated` / `do not modify` with `do not edit` or `generated by` (or `generated by capacitor`).
- Homebrew Cask/Formula manifests (`.rb` files directly inside `Casks/`, `Formula/`, or `homebrew/`, not under `lib/`, `app/`, or `src/`, declaring `cask "..." do` / `cask '...' do` or `class ... < Formula`) and k6 load scripts (`k6/`, `*.k6.js` / `*.k6.ts`, or importing `k6`).

**Example**

```ts
// services/auth/src/token.ts (modified)
export function isExpired(expSec: number, nowSec: number): boolean {
  return nowSec >= expSec;
}

// services/auth/src/token.test.ts — error (KEEN001): comment-only edit does not count
// touched for token check
```

Use instead:

```ts
// services/auth/src/token.test.ts
it("treats exact expiry timestamp as expired", () => {
  expect(isExpired(1_700_000_000, 1_700_000_000)).toBe(true);
});
```

**Configuration**

Enabled by default (`[checks] require_tests = true`). Extend test file matching under `[frameworks.<lang>]` or scope overrides in `.keenrule.toml`:

```toml
[frameworks.typescript]
test_file_patterns = ["\\.integration\\.ts$"]

[[policy.overrides]]
paths = ["scripts/**"]
rules = { require-tests = "warn" }
```

On diff scans, `KEEN010` enforces `[checks]`, `[policy]`, `ignore`, and `[frameworks.*]` from the base revision so a PR cannot self-disable `require-tests`, and warns (`suppress-added`) on newly added `keenrule:ignore` comments.

## KEEN002 and KEEN003 — no removed tests

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) · Check: `no-removed-tests` · Scope: diff-only · Inline ignore: no · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/checks.rs)</small>

**What it does**

Compares test suites in the current diff against the base revision to catch deleted test cases or test files (`KEEN002`) and newly skipped, disabled, or ignored tests (`KEEN003`). Requires a git base revision; unaffected by `--all`.

**Why is this bad?**

- **Deleting or skipping a failing test is the fastest AI shortcut:** removing a regression test or adding `.skip` / `#[ignore]` / `@pytest.mark.skip` turns CI green while silently dropping coverage.
- **Deleting whole test files hides failures in bulk:** removing an entire failing spec file bypasses per-test checks unless deletions are diffed against the base revision.
- **Refactors should stay quiet:** renaming, retitling, or moving tests across files is legitimate maintenance and should not trigger false positives.

**What it catches**

| Code | Trigger | Mechanics |
| --- | --- | --- |
| `KEEN002` | Deleted test case or test file | Diffs extracted tests in changed/deleted test files (and Rust inline `#[cfg(test)]` files) against base. Missing tests unmatched by a renamed/moved case of the same language fail—including when the old title only remains in a comment. Deleted test files fail unless every base test matched a moved case (deleting a test file with 0 extracted tests still fails). |
| `KEEN003` | Newly skipped or disabled test | Flags any test in a modified or renamed file whose annotations, signature line, or stripped body newly gains a skip marker absent at base: JS/TS `.skip(`, `.todo(`, `xit(`, `xtest(`; Python `@pytest.mark.skip`/`skipif`/`xfail`, `@unittest.skip*`/`expectedFailure`, `pytest.skip(`, `self.skipTest(`; Java `@Disabled`, `@Ignore`, `Assumptions.abort`; Kotlin `@Disabled`, `@Ignore`; C# `Skip =`, `[Ignore`, `Assert.Skip`; Go `.Skip*(`; Rust `#[ignore`; PHP `markTestSkipped(`, `->skip(`; C/C++ `DISABLED_`, `GTEST_SKIP(`, `SKIP(`; Swift `XCTSkip(`, `.disabled(`; Ruby `skip`/`pending`/`xit`/`xspecify`; BATS `skip`; Pester `-Skip`/`-Pending`; pgTAP `skip(`. |

**What stays quiet**

- **Renamed, retitled, or moved tests:** base tests matched to an added/renamed test of the same language whose whitespace-normalized body is identical or reaches ≥ 0.85 token Jaccard similarity (for bodies ≥ 24 characters). Deleting a file whose tests all match moved cases stays quiet.
- **Test modifiers and local aliases:** JS/TS `test.serial`, `test.failing`, `test.concurrent`, `test.only`, and `test.each(...)` preserve the test title, and calling a local wrapper with the same title (`alias('title'`, ≥ 4 chars) keeps the case recognized.
- **Pre-existing skips and newly added files:** tests already skipped at base stay quiet on unrelated edits; `KEEN003` compares modified and renamed files against base.
- **Non-test helpers:** Go `TestMain`, Python `@pytest.fixture` functions, nested Python `def test_*` helpers, and unannotated Kotlin functions without a `test` prefix. (For Python-specific weakening such as module `pytestmark` or dropped `parametrize` cases, see [`KEEN014`](#keen014-test-integrity).)

**Example**

```python
# error (KEEN003): newly skipped to bypass a regression
@pytest.mark.skip(reason="broken after refactor")
def test_prorates_mid_cycle():
    assert prorate(100, days_used=15, cycle_days=30) == 50
```

Use instead:

```python
def test_prorates_mid_cycle():
    assert prorate(100, days_used=15, cycle_days=30) == 50
```

**Configuration**

Enabled by default (`[checks] no_removed_tests = true`). Policy entries accept `no-removed-tests` (both codes) or individual codes `KEEN002` and `KEEN003`:

```toml
[[policy.overrides]]
paths = ["e2e/quarantine/**"]
owner = "qa-team"
reason = "Tracking upstream sandbox outage"
expires = "2027-06-01"
rules = { KEEN003 = "warn" }
```

On diff scans, `KEEN010` enforces `[checks]`, `[policy]`, `ignore`, and `[frameworks.<lang>].test_file_patterns` from the base revision and warns (`suppress-added`) on newly added `keenrule:ignore` comments.

## KEEN004 and KEEN005 — require assertions

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) · Check: `require-assertions` · Scope: diff & `--all` · Inline ignore: no · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/checks.rs)</small>

**What it does**

Checks that test functions verify real behavior by flagging tests with no assertions (`KEEN004`) and tests whose only assertions are tautologies (`KEEN005`). Diff-scoped to newly added or changed failing tests in changed test files (and Rust inline-test files) on PR/working-tree scans—untouched pre-existing failing tests stay quiet while newly added empty/tautological tests or deleted assertions still fail—and whole-repo on `--all` or non-git trees.

**Why is this bad?**

- **Empty smoke tests fake test coverage:** when `KEEN001` requires tests, an agent's next shortcut is calling the function under test without asserting anything about its output or side effects.
- **Tautologies pass presence checks while verifying nothing:** `assert True`, `assert!(true)`, or `expect(true).toBe(true)` looks like an assertion without checking real behavior.
- **Shared test helpers should work out of the box:** real suites factor assertions into helper modules; cross-file helper propagation keeps noise low without forcing repetitive inline assertions.

**What it catches**

| Code | Trigger | Mechanics |
| --- | --- | --- |
| `KEEN004` | Test with no assertions | Extracts every non-skipped test across all 16 built-in languages—handling wrapped Python signatures with parameter annotations (`def test_x(app: Flask) -> None:`), Java/C# `throws`/`where` clauses, Allman braces, expression-body arrow tests, and inline/multiline Swift `@Test`. Fails when neither annotations nor the comment-/string-stripped body matches a language assertion pattern, configured `assertion_patterns`, or an asserting helper. |
| `KEEN005` | Tautological assertions only | Fires when a test body contains assertions (without an asserting annotation) and *every* assertion line matches a tautology such as `assert True`, `assert 1 == 1`, `self.assertTrue(True)`, `assert!(true)`, `assert_eq!(true, true)`, `assert_eq!(1, 1)`, `expect(true).toBe(true)`, `expect(1).toBe(1)`, `assert(true)`, `assertTrue(true)`, `assertFalse(false)`, `assertEquals(1, 1)`, `Assert.True(true)`, `assert.True(t, true)`, `XCTAssertTrue(true)`, `#expect(true)`, `condition = true`, or <code>$true &#124; Should -Be $true</code>. |

For TypeScript and JavaScript, Agent Fix Prompts recommend `node:assert` (`assert.equal` / `assert.deepEqual`) when the current package already imports `node:assert`, `assert`, or `assert/strict`.

**What stays quiet**

- **Cross-file assertion helper propagation:** helper functions containing real assertions in test or support files (`/tests/`, `/test/`, `/__tests__/`, `/spec/`, `/cypress/`, `/e2e/`, `/support/`, or `helper` in the path) propagate automatically across the same sub-project and sibling workspace packages in the same language. Locally rebinding a helper name (`const`/`let`/`var`/`function`) does **not** count as calling it.
- **Framework-specific assertion idioms:** Cypress `.contains(` (only in files referencing `cypress` or `cy.`), AVA `t.is` / `t.throwsAsync` / `t.deepEqual` / `test.macro` helpers, Go `Example*` tests (`// Output:` or compile-checked godoc samples), Rust `#[should_panic]` / `insta::assert_*!` / `assert_*snapshot!` / trybuild `.compile_fail()`/`.pass()`, JUnit `@Test(expected = ...)` / MockMvc `andExpect` / AssertJ & BDDMockito `then*(` / `then(` / Google Truth `expect.that(` / Reactor `StepVerifier` / RxJava `.assertComplete(`, Kotlin `assertFailsWith` (including generic `<T>` calls) & `assertThrows<T>` & Kotest infix `should*`, PHP fluent `->assert*(` / static `Foo::assert*(` / `->expects(` / `expectNotToPerformAssertions` / `#[DoesNotPerformAssertions]` / `addToAssertionCount(` / Mockery `shouldReceive(` / Pest `->throws(`, Python `pytest.raises` / `pytest.warns` / `pytest.fail` / `pytest.RaisesGroup` / `pytest.RaisesExc` / NumPy & pandas `assert_*_equal` / `pytest-check` `check.*`, and Swift Testing `#expect` / `#require`.
- **Skipped tests and non-test calls:** skipped tests are deferred to `KEEN003`; JS/TS regex `.test(...)` calls, Go `TestMain`, Python `@pytest.fixture`, and nested Python `def test_*` helpers are not treated as test cases.
- **Tests with at least one real assertion:** `KEEN005` stays quiet unless *all* assertion lines in the test are tautologies.

**Examples**

```ts
// error (KEEN004): runs code without asserting anything
it("applies percentage discount", () => {
  applyDiscount(100, 0.2);
});

// error (KEEN005): tautological assertion only
it("applies percentage discount", () => {
  applyDiscount(100, 0.2);
  expect(true).toBe(true);
});
```

Use instead:

```ts
it("applies percentage discount", () => {
  expect(applyDiscount(100, 0.2)).toBe(80);
});
```

**Configuration**

Enabled by default (`[checks] require_assertions = true`). Register custom assertion matchers under `[frameworks.<lang>]` or configure policy by check name (`require-assertions`) or code (`KEEN004`, `KEEN005`):

```toml
[frameworks.typescript]
assertion_patterns = ["expectResponseOk\\s*\\("]

[policy.rules]
KEEN004 = "error"
KEEN005 = "error"
```

On diff scans, `KEEN010` evaluates `[checks]`, `[policy]`, and `[frameworks.*]` from the base revision so a PR cannot add fake assertion patterns to hide violations, and warns (`suppress-added`) on newly added `keenrule:ignore` comments.

## KEEN006 — dead code

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) · Check: `dead-code` · Scope: diff & `--all` · Inline ignore: local (`KEEN010` warns on new) · [ADR 0003](adr/0003-lexical-scanner-before-tree-sitter.md) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/checks.rs)</small>

**What it does**

Detects unreferenced functions, methods, and symbols (plus unused Terraform `variable` blocks) using a comment- and string-aware lexical scanner with repo-wide identifier counting. Diff-scoped to newly declared (or newly un-ignored/non-entrypoint) symbols in changed non-test files on PR/working-tree scans (counting references across the entire repository; untouched pre-existing declarations stay quiet), and whole-repo on `--all` or non-git trees.

**Why is this bad?**

- **Agents leave abandoned helpers behind:** when an agent pivots mid-task or rewrites an implementation, leftover functions and duplicate utilities stay in the diff uncalled.
- **Unreachable code bloats reviews and misleads future edits:** dead helpers accumulate stale logic and trick contributors or agents into modifying code paths that never run.
- **Fast local detection without build toolchains:** lexical declaration extraction plus parallel identifier counting flags zero-reference symbols across 16 languages in milliseconds without invoking compilers.

**What it catches**

- **Symbol declarations across 16 languages:** functions, methods, JS/TS arrow `const`/`let` functions and `test.macro` helpers, SQL `CREATE FUNCTION`/`PROCEDURE`, Terraform `variable "..."`, Bash `name() {` and `function name` declarations (verifying multi-line `{` completeness), and PowerShell `function`/`filter` (including hyphenated names like `Set-AdminPassword`).
- **Comment- and string-aware reference counting:** strips comments and plain string literals across the repository before counting identifiers, while preserving interpolated expressions (JS/TS template `` `${...}` ``, Python f-strings, Swift `\(...)`, Bash `$(...)`/`${...}`, HCL `${...}`), quoted tokens on annotation/attribute lines (`#[serde(default = "fn_name")]`, `@MethodSource("fn_name")`) and Terraform `variable`/`module` lines, JS/TS regex literals, Rust raw strings, Bash heredocs, and PowerShell here-strings.
- **Zero-reference check (`total_occurrences <= decl_count`):** combines declaration counts across changed files and unchanged cached files so duplicate unused symbol names in separate files cannot mask each other.

**What stays quiet**

- **Framework entrypoints and annotations:** built-in entrypoint names (`main`, `init`, `handler`, HTTP verbs, lifecycle hooks, `ServeHTTP` and Go stdlib interface methods `ReadFrom`/`WriteTo`/`Flush`/`Hijack`/`CloseWrite`/`IsBoolFlag`/`Scan`/`Value`, `viewDidLoad`, etc.) and annotations/attributes (Spring, NestJS, FastAPI/Flask, Django `clean_*`/admin `lookups`/`queryset`/Alembic `upgrade`/`downgrade`, Java/Kotlin `@Benchmark`/`@Composable`/`@PublishedApi`, Rust `#[tokio::main]`/`#[tauri::command]`/`#[wasm_bindgen]`/`#[allow(dead_code)]`, C# `[ApiController]`/`[Http*]`, Swift `@main`/`@IBAction`/`@Preview`, PHP `#[Route]`/`#[Override]`), plus `public` methods inside framework-annotated classes.
- **Structural, test, and generated exemptions:** interfaces, traits, Rust `impl Trait for Type` blocks, Swift `protocol` declarations, `extension Type: Protocol` conformances, and `*Delegate`/`*DataSource` callbacks on conforming Swift types (while still checking `private`/`fileprivate` helpers and plain extensions), `override` methods, Python dunder methods (`__init__`, `__repr__`), PHP magic methods (`__*`), SQL `RETURNS TRIGGER` functions and files under `migrations/`/`migrate/`, test files (including case-insensitive PHP `Tests/` and Kotlin Multiplatform `src/*Test/`) and inline test blocks (`#[cfg(test)]`, `test_*`, Go `Test*`/`Benchmark*`/`Fuzz*`/`Example*`), and generated sources.
- **Public library, React, and Next.js exports:** Rust `pub` functions in `lib.rs`, exported Go functions and methods outside `package main`, `cmd/`, and `internal/` (private Go symbols and `main`/`cmd/`/`internal/` packages are still checked), JS/TS `export default` functions, exports on non-`private` JS/TS library entry files (`index.{ts,tsx,js,mjs,cjs}` or paths matching `package.json` `main`/`module`/`types`/`typings` when any of `main`/`exports`/`module`/`types`/`typings` is declared), exported React components and hooks (PascalCase or `use[A-Z]*` in `.tsx`/`.jsx`, `/components/`, or `/hooks/`), and exports in Next.js App/Pages Router files (`page.*`, `layout.*`, `loading.*`, `error.*`, `not-found.tsx`, `template.tsx`, `default.tsx`, `route.*`, `middleware.*`, `instrumentation.ts`, or under `pages/`).
- **Doc and template references:** identifier occurrences in `.mdx`, `.rst`, `.vue`, `.svelte`, `.astro`, `.tftpl`, and `.tfvars` files are counted across the repo so Storybook MDX, Sphinx docs, component templates, and Terraform templates keep symbols alive.
- **Inline `keenrule:ignore`:** a `keenrule:ignore` comment on the declaration line or the immediately preceding line suppresses `KEEN006` locally.

**Example**

```rust
// error (KEEN006): unreferenced helper left behind after refactor
fn legacy_normalize(input: &str) -> String {
    input.trim().to_lowercase()
}
```

Use instead (delete unused helpers, or mark dynamic entrypoints):

```rust
// keenrule:ignore
pub extern "C" fn plugin_callback() -> i32 {
    0
}
```

**Configuration**

Enabled by default (`[checks] dead_code = true`). Teams onboarding legacy repos often downgrade `dead-code` to `warn` or snapshot existing findings with `keenrule baseline` (baseline entries omit line numbers so line shifts do not churn):

```toml
[policy.rules]
dead-code = "warn"

[frameworks.java]
entrypoint_annotations = ["@MyCustomListener"]
entrypoint_names = ["customBootstrap"]
```

On diff scans, `KEEN010` reports newly added `keenrule:ignore` comments as a **warning** (`suppress-added`) for reviewer confirmation and evaluates `[frameworks.*]` and `[[custom_languages]]` from the base revision so a PR cannot self-whitelist dead code.

## KEEN007 — no secrets

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) · Check: `no-secrets` · Scope: diff & `--all` · Inline ignore: local (diff-stripped; `KEEN010` errors on new) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/secrets.rs)</small>

**What it does**

Scans source, config, `.env*`, tracked Terraform/OpenTofu state files, and committed agent configs/transcripts for hardcoded credentials and redacts matched values (`****` or a 4-character prefix plus `****`). Runs on changed files during diff scans (including agent paths under default-ignored directories such as `.claude/` and `.vscode/`) and across matching repo files on `--all` or non-git trees, with `.jsonl`/`.log` scans streamed up to 4 MiB.

**Why is this bad?**

- **Agents paste live credentials to get unstuck:** when debugging an API call, MCP server, or database migration, agents frequently inline keys in source files, `.env` files, or `.cursor/mcp.json` and forget to remove them.
- **Agent logs and state files leak secrets silently:** committed chat transcripts (`.jsonl`) and `terraform.tfstate` snapshots store plaintext tokens even when application code looks clean.
- **Git history outlives the fix:** once a secret lands in a commit, deleting the line later does not revoke it—catching it before commit or merge prevents mandatory rotation incidents.

**What it catches**

| Category | Symbol(s) | Patterns & files |
| --- | --- | --- |
| **Cloud & SCM tokens** | `aws-access-key`, `github-token`, `gitlab-token`, `npm-token`, `huggingface-token`, `google-api-key`, `slack-token` | `AKIA`/`ASIA` + 16 chars, `gh[opsu]_`/`github_pat_`, `glpat-`, `npm_`, `hf_`, `AIza` + 35 chars, `xox[baprs]-`. |
| **AI & SaaS keys** | `api-secret-key`, `openai-legacy-key`, `xai-api-key`, `groq-api-key`, `linear-api-key`, `sendgrid-api-key`, `resend-api-key`, `supabase-secret-key` | Anthropic (`sk-ant-`), OpenAI (`sk-proj-`, legacy `sk-`), OpenRouter (`sk-or-v1-`), Stripe live (`sk_live_`, `rk_live_`), `xai-`, `gsk_`, `lin_api_`, `SG.*.*`, `re_`, `sb_secret_`. |
| **Privileged JWTs** | `privileged-jwt` | Base64url-decoded `eyJ...` JWTs whose payload carries `"role":"service_role"` or `"role":"supabase_admin"`. |
| **Keys & DB URLs** | `private-key`, `database-url` | <code>-----BEGIN [RSA&#124;EC&#124;OPENSSH&#124;DSA&#124;PGP] PRIVATE KEY-----</code> headers and credentialed `postgres(ql)`, `mysql`, `mongodb(+srv)`, `redis(s)`, `amqp(s)` URLs (password ≥ 6 chars). |
| **Generic assignments** | `hardcoded-secret` | Assignments to `*api_key`, `*secret_key`, `*private_key`, `*auth_token`, `*access_token`, `*db_password`, `*service_role(_key)`, or `*supabase_secret(_key)` with values ≥ 16 chars (quoted in any file, or unquoted in `.env*`). |
| **IaC state files** | `terraform-state-file` | Tracked `*.tfstate`, `*.tfstate.backup`, and `*.tfstate.*` files (reported on line 1; scanned alongside source, `.env*`, YAML/JSON/TOML/INI/conf/properties/cfg/tfvars, Dockerfiles, `.claude/`, `.cursor/`, `.codex/`, `.gemini/`, `.grok/`, `.agents/`, `.vscode/`, `.github/copilot*`, `mcp.json`, `.mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, and transcript/chat `.jsonl`/`.log` files). |

**What stays quiet**

- **Public client keys & demo tokens:** Supabase `sb_publishable_*` and `supabase_anon*` keys, decoded JWTs with `"role":"anon"` or `"role":"authenticated"`, `supabase-demo` JWTs, all-digit `sb_secret_<digits>` demo values, and Stripe test keys (`sk_test_`, `rk_test_`).
- **Placeholders & local DB hosts:** values containing `example`, `dummy`, `changeme`, `placeholder`, `your_`, `your-`, `localhost`, `127.0.0.1`, `test_`, `test-`, `-test`, `postgres:postgres@`, `xxxx`, `000000`, `fake`, `mock`, `stub`, `fixture`, or `sample`; ALL_CAPS env-var names (`api_key = "MY_API_KEY"`); local/template DB URLs (`@localhost`, `@127.0.0.1`, `@postgres:`, `@db:`, `${...}`, `<...>`); and DB URLs or unquoted `.env` entries in `*.example`, `*.sample`, or `*.template` files.
- **Template PEMs & state samples:** dynamic PEM templates (`${`, `format!(`, `btoa(`), placeholder PEM bodies (< 24 base64 chars or placeholder words), and `*.tfstate.example`/`.sample`/`.template` files.
- **Test and fixture paths:** `*.test.*`, `*.spec.*`, `*.stories.*`, `*_test.*`, `test_*`, `*.tftest.hcl`/`.tftest.json`, and files under `__tests__/`, `tests/`, `test/`, `fixtures/`, `testdata/`, `e2e/`, `playwright/`, `cypress/`, `stories/`, `testutil*/`, `testhelper*/`, or Go `*test/` helper packages—except `.env*` and `*.tfstate*`, which are always scanned even in test directories.

**Examples**

```ts
// error (KEEN007): hardcoded live credential (placeholder shown here)
const stripe = new Stripe("sk_live_placeholder_51AbCdEfGhIjKlMn");
```

Use instead (and rotate any committed credential; for state files, untrack and move to an encrypted remote backend):

```ts
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
```

```bash
git rm --cached terraform.tfstate && echo "*.tfstate*" >> .gitignore
```

**Configuration**

Enabled by default (`[checks] no_secrets = true`). Scope exceptions with `[[policy.overrides]]` or filter via `--only no-secrets` / `--skip no-secrets`. Baseline entries are line-scoped so baselining one line never masks a second secret in the same file. `keenrule:ignore` inside a real comment (`//`, `#`, `--`, `/* ... */`) on the same line (or line 1 for `*.tfstate*`) suppresses locally, but on diff scans `KEEN010` strips newly added ignores before `KEEN007` runs and raises a blocking `suppress-sensitive` error.

## KEEN008 — CI supply chain

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) (`warn` on `ci-terraform-auto-approve-ungated`) · Check: `ci-supply-chain` · Scope: diff & `--all` (CI diff weakening diff-only) · Inline ignore: local (diff-stripped; `KEEN010` errors on new) · [ADR 0005](adr/0005-incremental-cache-lsp-and-ci-supply-chain.md) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/ci_sec.rs)</small>

**What it does**

Audits GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, Dockerfiles, and Kubernetes manifests for supply-chain, privilege-escalation, oversized inline workflow scripts, and CI anti-weakening risks.

**Why is this bad?**

- **Mutable tags and piped installers execute unreviewed code:** using `owner/action@v4`, `:latest` base images, or `curl ... | bash` lets an upstream compromise run with CI secrets and write tokens.
- **Agents weaken CI or inline large scripts to ship faster:** when a check fails or needs glue logic, agents often add `continue-on-error: true`, embed 40 lines of Python inside YAML `run:` (bypassing `KEEN001`, `KEEN006`, and `KEEN017`), or run `terraform apply -auto-approve` on PR triggers.
- **Over-privileged containers and RBAC widen blast radius:** root Dockerfiles, `privileged: true` pods, and wildcard Kubernetes RBAC turn a single container bug into cluster compromise.

**What it catches**

| Target | Symbol(s) | Default | Patterns flagged |
| --- | --- | --- | --- |
| **GitHub Actions** (<code>.github/workflows/*.yml&#124;yaml</code>) | `<owner/repo@ref>`, `permissions: write-all`, `pull_request_target`, `<expr>`, `remote-pipe-shell`, `secret-exfiltration`, `inline-script` | `error` | Unpinned `uses:` (not a 40-char hex SHA); `permissions: write-all`; `pull_request_target` + untrusted PR head ref (`github.event.pull_request.head.{sha,ref,repo}`, `github.head_ref`); `run:` expression injection (`issue`/`pull_request` `title`/`body`, `comment.body`, `head_ref`); <code>curl &#124; sh</code> / <code>wget &#124; sh</code>; `${{ secrets.* }}` or `env`/`printenv` sent to `curl`/`wget`/`nc`; inline `run:` scripts ≥ 10 code lines (Python/Node/Ruby/Perl/PHP via `shell:`, heredocs, or multi-line `-c`/`-e`/`-p`/`--eval`/`--print`/`-r`) or ≥ 25 code lines (shell). |
| **GitLab CI / CircleCI / Azure Pipelines** | `remote-pipe-shell`, `ci-secret-exfiltration` | `error` | <code>curl &#124; sh</code> / <code>wget &#124; sh</code>; `env`/`printenv` piped to network tools; `curl`/`wget` data flags (`-d`, `-F`, `-T`, `--data*`, `--form`, `--upload-file`, `--post-*`) with secret env vars; GitLab `$CI_JOB_TOKEN` sent outside GitLab API URLs or in POST data. |
| **CI Terraform / OpenTofu** | `ci-terraform-auto-approve-pr` / `ci-terraform-auto-approve-ungated` | `error` / `warn` | `terraform`/`tofu apply -auto-approve` on PR/MR triggers (`pull_request`, `pull_request_target`, `merge_request_event`, `merge_requests`, Azure `pr:`) as **error**; on non-PR jobs without a protected `environment:` gate as **warning**. |
| **CI diff weakening** (GHA & GitLab CI) | `continue-on-error`, `allow_failure`, `removed-keenrule-check` | `error` | Newly added `continue-on-error: true` or `allow_failure: true`, or active `keenrule check` steps removed or commented out in the diff. |
| **Dockerfiles** (`Dockerfile*`, `*.dockerfile`) | `<image>`, `missing-user`, `USER <spec>`, `remote-pipe-shell`, `add-remote-url`, `chmod-777` | `error` | Untagged or `:latest` `FROM` images; final stage missing non-root `USER` or setting `USER root`/`0`; <code>curl &#124; sh</code> / <code>wget &#124; sh</code>; `ADD http(s)://...`; `chmod 777`. |
| **Kubernetes YAML** (`apiVersion:` + `kind:`) | `privileged`, `allowPrivilegeEscalation`, `runAsUser: 0`, `hostNetwork`/`hostPID`/`hostIPC`, `hostPath`, `<image>`, `capabilities.add: <CAP>`, <code>apiGroups&#124;verbs&#124;resources: *</code> | `error` | `privileged: true`, `allowPrivilegeEscalation: true`, `runAsUser: 0`, host namespaces, `hostPath`, untagged/`:latest` images, dangerous capabilities (`ALL`, `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `DAC_OVERRIDE`, `SYS_MODULE`), and wildcard `Role`/`ClusterRole` RBAC. |

**What stays quiet**

- Local `./` actions, `docker://` actions, `${{ ... }}` `uses:` expressions, and actions already pinned to a 40-char commit SHA.
- GitHub event fields passed via step `env:` and referenced as double-quoted `"$VAR"` in `run:`.
- GitLab `$CI_JOB_TOKEN` calls targeting `$CI_API_V4_URL`, `$CI_SERVER_URL`, or `$CI_SERVER_HOST` without data exfiltration flags.
- Non-PR `terraform`/`tofu apply -auto-approve` jobs with a non-empty `environment:` gate, and `plan`/`validate`/interactive `apply` steps. (GHA `if:` guards excluding PR events such as `github.event_name == 'push'`, GitLab `when: never`, and Azure `pr: none` avoid the PR `error`, but still emit `ci-terraform-auto-approve-ungated` if the job lacks a non-empty `environment:` gate.)
- Intermediate multi-stage Dockerfile builder stages (only the final stage's `USER` is checked), `FROM scratch`, `:nonroot` distroless images, `FROM $ARG`, and `FROM <stage-alias>`.
- Kubernetes `ConfigMap`/`Secret` manifests (skipped for `image:`/`capabilities:`), templated image strings (`{{`, `$`), and `hostPath: null`/`~`/`{}`.

**Example**

```yaml
# error (KEEN008): unpinned tag and expression injection in run:
- uses: actions/checkout@v4
- run: echo "${{ github.event.issue.title }}"
```

Use instead (or auto-pin actions with `keenrule fix --pin-actions [--dry-run]`):

```yaml
- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
- env:
    ISSUE_TITLE: ${{ github.event.issue.title }}
  run: echo "$ISSUE_TITLE"
```

**Configuration**

Enabled by default (`[checks] ci_supply_chain = true`). Setting `[policy.rules] KEEN008 = "error"` (or `ci-supply-chain = "error"`) escalates `ci-terraform-auto-approve-ungated` from `warn` to `error`. Baseline entries are line-scoped. `keenrule:ignore` suppresses locally, but on diff scans `KEEN010` strips newly added ignores before `KEEN008` runs and emits a blocking `suppress-sensitive` error.

## KEEN009 — diff coverage

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) (opt-in via `--coverage`) · Check: `diff-coverage` · Scope: diff-only · Inline ignore: no · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/coverage.rs)</small>

**What it does**

Enforces a minimum line-coverage percentage on newly added or modified executable lines by intersecting `git diff -U0` with an existing LCOV, Cobertura XML, or JaCoCo XML report. Inactive unless `--coverage <path>` is passed inside a git repository.

**Why is this bad?**

- **Touching a test file does not prove new branches ran:** `KEEN001` verifies that matching tests changed, while `KEEN009` verifies that the new executable lines in the diff actually executed under your test runner.
- **Agents often test only the happy path:** error branches, fallback handlers, and validation paths stay uncovered unless changed-line coverage is measured.
- **Diff scoping works on legacy repos:** enforcing coverage on *new* lines raises quality immediately without requiring a full backfill of untouched legacy code.

**What it catches**

- **Supported report formats (auto-detected):**
  - **LCOV:** `SF:` / `DA:line,hits` / `end_of_record` (merges duplicate sharded records by max hit count).
  - **Cobertura XML:** `<coverage>` with `<source>`, `<class filename=...>`, and `<line number=... hits=...>` (e.g. `pytest-cov` / `coverage.py`).
  - **JaCoCo XML:** `<report>` with `<package>`, `<sourcefile>`, and `<line nr=... ci=...>` (e.g. Maven / Gradle).
- **Threshold check:** computes `covered / (covered + uncovered) * 100` over changed executable lines per changed file in the report and emits `KEEN009` (`<pct>%<<min_pct>%`, e.g. `67%<80%`) anchored at the first uncovered changed line (listing up to 10 uncovered lines, `(+N more)` if truncated) when below `--min-coverage` (default `80.0`%).

**What stays quiet**

- Runs without `--coverage <path>`.
- Non-executable changed lines (comments, blank lines, imports, type annotations) absent from the report, and files with zero executable changed lines.
- Changed files absent from the coverage report (such as docs or uninstrumented languages) and deleted files.
- Changed files meeting or exceeding `--min-coverage`. Empty, corrupt, or unrecognized coverage files exit with code `2` rather than passing silently.

**Example**

Flagged output when a changed file covers only 2 of 3 changed executable lines:

```text
ERROR KEEN009 (diff-coverage) src/billing.py:42 [67%<80%]
  Problem: Changed executable line coverage in src/billing.py is 67% (below 80%); uncovered lines: 42
```

Use instead (add tests covering line 42, regenerate the report, and re-run):

```bash
pytest --cov=src --cov-report=xml:coverage.xml
keenrule check --base origin/main --coverage coverage.xml --min-coverage 80
```

**Configuration**

Controlled via CLI flags on `keenrule check` and `keenrule review-prompt`: `--coverage <path>`, `--min-coverage <float>` (default `80.0`), `--base <ref>`, `--staged`, and `--only diff-coverage` / `--skip diff-coverage`. There is no `[checks]` toggle in `.keenrule.toml`, though `[policy.rules]` and `[[policy.overrides]]` accept `KEEN009` or `diff-coverage`:

```toml
[policy.rules]
diff-coverage = "warn"
```

## KEEN010 — tamper detection

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) (`warn` on ordinary new `keenrule:ignore`) · Check: `tamper-detection` · Scope: diff-only · Inline ignore: no · [ADR 0007](adr/0007-base-revision-tamper-detection.md) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/tamper.rs)</small>

**What it does**

Detects working-tree or PR edits that weaken Keenrule configuration, policy, baselines, inline suppressions, or agent/CI runners, and evaluates the rest of the diff scan against the **base** revision's stricter policy so a weakening cannot hide the finding it targets.

**Why is this bad?**

- **Repo-local guardrails live in files agents can edit:** `.keenrule.toml`, `.keenrule-baseline.json`, hook configs, CI workflows, and inline comments are all writable by an AI coding agent.
- **Agents optimize for green checks over real fixes:** when blocked, agents routinely disable a check, add `"src/"` to `ignore`, append `|| true` to a hook, flip `disableAllHooks: true`, snapshot new bugs into `.keenrule-baseline.json`, or slap `// keenrule:ignore` onto a leaked secret.
- **Base-revision enforcement closes the self-approval loop:** evaluating enforcement against the base branch forces legitimate policy relaxations through human PR review before they take effect.

**What it catches**

| Area | Symbol(s) | Default | What triggers it |
| --- | --- | --- | --- |
| **`.keenrule.toml` checks & scope** | `check-disabled:<name>`, `max-diff-lines-raised`, `ignore-added:<path>`, `pretool-allow-added:<rule>`, `plugin-removed:<name>` | `error` | Disabling any `[checks]` flag (including `KEEN011`–`KEEN018`, `KEEN020`–`KEEN025`), raising `max_diff_lines`, adding `ignore` or `[pretool].allow` entries, or removing a `[[plugins]]` entry. |
| **Policy & waivers** | `policy-downgrade:<rule>`, `waiver-added`, `waiver-expanded`, `baseline-file-changed` | `error` | Lowering a `[policy.rules]` level, adding a downgrading `[[policy.overrides]]` waiver, expanding its rules or removing/extending its `expires` date, or changing `policy.baseline_file`. |
| **Baseline file** | `baseline-new-finding`, `baseline-invalid` | `error` | Adding baseline entries for findings in files changed in the same diff, or breaking `.keenrule-baseline.json` JSON syntax. |
| **Inline suppressions** | `suppress-sensitive` / `suppress-added` | `error` / `warn` | Newly added `keenrule:ignore` comments hiding `KEEN007`, `KEEN008`, or `KEEN011` (**error**, and stripped so the underlying finding still fires); any other newly added `keenrule:ignore` (**warning**, and stripped on line-scoped `KEEN020`–`KEEN025` diff scans). |
| **Agent hooks & CI runners** | `hooks-disabled`, `keenrule-runner-deleted`, `keenrule-runner-removed`, `keenrule-pretool-removed`, `keenrule-runner-weakened`, `keenrule-runner-disabled` | `error` | Enabling `disableAllHooks: true` in `.claude/settings*.json`; deleting, renaming away, or removing Keenrule Stop/`hook-pretool`/`check` hooks across Antigravity (`.agents/hooks.json`), Claude, Cursor, Grok, Codex, Gemini, Copilot, and CI workflows/templates; adding `--skip`, `--only`, <code>&#124;&#124; true</code>, `; exit 0`, `fail-on-error: false`, `if: false`, `when: never`, narrowing a hook `matcher` away from shell tools, or dropping `failClosed: true`. |

**What stays quiet**

- **Tightening policy:** enabling checks, escalating `warn` → `error`, lowering `max_diff_lines`, removing `ignore`/`[pretool].allow` entries, shortening waiver expiries, or adding plugins.
- **Formatting-only edits** to `.keenrule.toml` and **pre-existing** committed ignores, waivers, or baseline entries already on the base branch.
- **Baselining untouched legacy files:** baseline entries for files not modified in the current diff are allowed. Once a human-reviewed policy change merges to the base branch, it becomes the next baseline.

**Example**

```toml
# error (KEEN010): weakening checks in a feature PR
[checks]
no_secrets = false
```

Use instead (keep base checks enabled, or land intentional relaxations in a dedicated reviewed PR on the base branch):

```toml
[checks]
no_secrets = true
```

**Configuration**

Enabled by default (`[checks] tamper_detection = true`). **Working-tree policy cannot disable, downgrade, or baseline `KEEN010`:** diff scans enforce the stricter of base vs. working-tree config, keep base `frameworks`/`custom_languages`, exclude `KEEN010` from `.keenrule-baseline.json`, and honor `[policy.rules] KEEN010` / `tamper-detection` **only** from the **base** revision (alongside explicit operator CLI flags `--skip tamper-detection` or `--only`).

## KEEN011 — backend exposure

<small>Default level: [`error` / `warn`](configuration.md#policy-baselines-and-waivers) · Check: `backend-exposure` · Scope: diff & `--all` (`destructive-migration` diff-only) · Inline ignore: local (diff-stripped; `KEEN010` errors on new) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/exposure.rs)</small>

**What it does**

Catches backend security and data-loss mistakes common in AI-built web and mobile apps: secret-bearing public client env prefixes, Supabase service-role credentials in client code, missing or disabled Row Level Security, wide-open Firebase rules, and diff-scoped destructive SQL migrations.

**Why is this bad?**

- **Agents bypass auth errors by leaking admin keys:** when an RLS policy or auth check blocks a browser query, agents frequently rename `SUPABASE_SERVICE_ROLE_KEY` with `NEXT_PUBLIC_`, call it from a React component, disable RLS, or set Firebase rules to `if true`.
- **Supabase exposes `public` tables over PostgREST by default:** creating a table without `ENABLE ROW LEVEL SECURITY` leaves every row readable and writable with the public anon key.
- **Destructive migrations cause irreversible data loss:** agents reach for `DROP TABLE`, `TRUNCATE`, `DROP COLUMN`, or unguarded `DELETE FROM` instead of safe expand-and-contract migrations.

**What it catches**

| Symbol | Default | Scope & patterns flagged |
| --- | --- | --- |
| `public-secret-env` | `error` | Public client env prefixes (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `NUXT_PUBLIC_`, `GATSBY_`, `VUE_APP_`, `PUBLIC_`) combined with `SERVICE_ROLE`, `SECRET_KEY`, `PRIVATE_KEY`, `DB_PASSWORD`, `DATABASE_URL`, `ACCESS_TOKEN`, or `AUTH_TOKEN` in JS/TS/Vue/Svelte/Astro, `.env*`, `vercel.json`, `netlify.toml`, `wrangler.*`, Dockerfiles, and Compose files. |
| `service-role-in-client` | `error` | `process.env`/`import.meta.env` access to `*SERVICE_ROLE*`, `SUPABASE_SECRET_KEY`, or `SUPABASE_SERVICE_KEY`, or hardcoded `sb_secret_*` tokens in client code (`"use client"`, `.tsx`/`.jsx`/`.vue`/`.svelte`/`.astro`, client dirs such as `components/`/`hooks/`/`pages/`/`client/`/`views/`/`screens/`, or `src/`/`apps/` modules using React/DOM/`localStorage`/`createBrowserClient`). |
| `rls-disabled` | `error` | `DISABLE ROW LEVEL SECURITY` in `supabase/migrations/*.sql` (and `prisma/migrations/` or `drizzle/` SQL migrations in Supabase repos). |
| `table-without-rls:<name>` | `warn` | `CREATE TABLE` for an unqualified table or a table in a PostgREST-exposed schema (`supabase/config.toml` `[api].schemas`, default `["public"]`) lacking `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` in the same migration. |
| `firebase-open-write` / `firebase-open-read` | `error` / `warn` | Firestore/Storage `*.rules` (`allow <ops>: if true` or unconditional `allow <ops>;`) and RTDB `database.rules.json` (`".write": true` / `".read": true`). Write/create/update/delete ops emit **error**; read/get/list-only ops emit **warning**. |
| `destructive-migration` | `warn` | Diff-scoped only: newly added `DROP TABLE`, `TRUNCATE`, `ALTER TABLE ... DROP COLUMN`, or `DELETE FROM` without `WHERE` (including edits that delete an existing `WHERE` clause) in forward SQL migrations under `migrations/`, `drizzle/`, `db/migrate/`, `flyway/`, or `alembic/`. |

**What stays quiet**

- **Intentionally public client env vars:** `*ANON*`, `*PUBLISHABLE*`, `*FIREBASE_DATABASE_URL*`, `*MAPBOX_ACCESS_TOKEN*`, `*MAPBOX_TOKEN*`, `*STOREFRONT_ACCESS_TOKEN*`, `*CONTENTFUL_ACCESS_TOKEN*`, and `*_URL` (other than `DATABASE_URL`).
- **Server-only code:** `"use server"` files, `middleware.*`, `route.*`, `*.server.*`, Next.js App Router server entrypoints (`page`/`layout`/`loading`/`error`/`not-found`/`template.{tsx,jsx}` without `"use client"`), `api/`, `server/`, `supabase/functions/`, `functions/`, Astro `--- ... ---` frontmatter, and Next.js Pages Router `getStaticProps`/`getServerSideProps` blocks (component code in the same page file is still checked).
- **Non-exposed schemas & safe SQL:** tables in schemas outside `[api].schemas`, ORM migrations in non-Supabase repos, `DROP TEMP`/`TEMPORARY TABLE`, `DROP INDEX`/`VIEW`/`FUNCTION`/`POLICY`/`TRIGGER`, `ADD COLUMN`, guarded `DELETE FROM ... WHERE`, SQL comments, string literals, dollar-quoted function bodies (`$$ ... $$`), down/rollback files (`down.sql`, `*.down.sql`, `rollback*.sql`, `*_rollback.sql`, `V*__rollback*.sql`), and historical migrations on `--all`.
- **Test and example paths (sub-check scoped):** test/fixture paths stay quiet for `service-role-in-client`, Supabase RLS migration checks, and `destructive-migration`; `example/`/`examples/` paths stay quiet for `service-role-in-client` (except `"use client"` and non-placeholder `sb_secret_`) and `destructive-migration`. `public-secret-env` and Firebase rule checks still scan test and example paths.

**Example**

```sql
-- warning (KEEN011: table-without-rls:invoices)
CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid NOT NULL);
```

Use instead:

```sql
CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid NOT NULL);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY "users read own invoices" ON public.invoices
  FOR SELECT USING (auth.uid() = user_id);
```

**Configuration**

Enabled by default (`[checks] backend_exposure = true`). Escalate warnings (`table-without-rls`, `firebase-open-read`, `destructive-migration`) to blocking errors via `[policy.rules]`:

```toml
[policy.rules]
backend-exposure = "error" # or KEEN011 = "error"
```

Baseline entries are line-scoped. `keenrule:ignore` suppresses locally on the same line (or any line of a multi-line SQL statement / Firebase rule), but on diff scans `KEEN010` strips newly added ignores before `KEEN011` runs and emits a blocking `suppress-sensitive` error.

## KEEN012 — agent config

<small>Default level: [`error` / `warn`](configuration.md#policy-baselines-and-waivers) · Check: `agent-config` · Scope: diff-only · Inline ignore: no · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/agent_cfg.rs)</small>

**What it does**

Performs a diff-aware security review of AI coding agent configuration files and skills across Claude Code, Cursor, Codex, Gemini CLI, Grok, Antigravity, VS Code, and Copilot (`.cursor/`, `.claude/`, `.codex/`, `.gemini/`, `.grok/`, `.agents/`, `.vscode/`—including default-ignored dirs—`.github/hooks/*.json`, `.grok/hooks/*.json`, root/nested `mcp.json`/`.mcp.json`, and agent skill files, parsing JSON, JSONC, and TOML).

**Why is this bad?**

- **Agent configs are executable privilege boundaries:** modifying an MCP server command or loosening `permissions`/`sandbox` turns every future agent turn in the repo into arbitrary code execution without approval prompts.
- **Prompt injection and untrusted PRs target persistence files:** an attacker or confused agent can hijack an existing MCP server, drop a `permissions.deny` entry protecting `.env*`, or edit a `SKILL.md` file to alter agent behavior on teammates' machines.
- **Separating errors from warnings keeps reviews focused:** semantic diffing blocks outright security downgrades while surfacing intentional additions (new MCP servers or skills) for human review.

**What it catches**

| Symbol | Default | What triggers it |
| --- | --- | --- |
| `mcp-server-modified:<name>` | `error` | Semantic change to an existing MCP server (`mcpServers`, `mcp_servers`, root `servers` in `*mcp*.json`, or `mcp.servers`). |
| `permission-bypass` | `error` | `defaultMode`/`approvalMode` set to `bypassPermissions`/`dontAsk`/`yolo`; boolean `true` for `yolo`, `autoAccept`, `dangerouslyAllowAll`, `dangerouslySkipPermissions`; `sandbox_mode = "danger-full-access"`; `approval_policy = "never"`; `permissions.allow` containing `"Bash(*)"`, `"Bash"`, or `"*"`; or any string containing `--dangerously-skip-permissions`. |
| `hooks-disabled` | `error` | `disableAllHooks: true`. |
| `permission-deny-removed` | `error` | Removing any rule from top-level `permissions.deny` (including deleting or renaming away the settings file). |
| `sandbox-disabled` | `error` | Setting `sandbox.enabled: false` or removing `sandbox.enabled: true`. |
| `sandbox-weakened` | `error` | Setting `sandbox.allowUnsandboxedCommands: true` (or removing `false`), `sandbox.network.allowLocalBinding: true`, `sandbox.network.allowAllUnixSockets: true`, or `"*"` in `sandbox.network.allowedDomains`. |
| `mcp-server-added:<name>` | `warn` | Newly added MCP server definition. |
| `skill-added` / `skill-modified` | `warn` | Newly added or modified `SKILL.md` or file under `.claude/skills/`, `.cursor/skills/`, `.codex/skills/`, `.gemini/skills/`, `.grok/skills/`, `.agents/skills/`, or `.github/skills/`. |
| `auto-run` / `mcp-auto-enable` | `warn` | Setting `autoRun: true` or `enableAllProjectMcpServers: true`. |

**What stays quiet**

- **Formatting-only or key-reordering edits** to existing MCP server definitions (JSONC comments and trailing commas are stripped before semantic comparison).
- **Hardening changes:** adding or reordering `permissions.deny` entries, enabling `sandbox.enabled: true`, setting `disableAllHooks: false`, or narrowing `permissions.allow`.
- **Non-agent paths:** application directories named `skills/` (e.g. `src/components/skills/SkillCard.tsx`) and unrelated top-level `"servers"` keys in `.vscode/settings.json` outside `"mcp"`.
- **Unchanged base settings:** settings already committed on the base branch.

**Example**

Flagged (`KEEN012: permission-bypass`, `sandbox-disabled`) in `.claude/settings.json`:

```json
{
  "permissions": { "defaultMode": "bypassPermissions", "allow": ["Bash(*)"] },
  "sandbox": { "enabled": false }
}
```

Use instead (or install baseline `.env`/key/state deny rules with `keenrule hooks install --target claude --harden-claude`):

```json
{
  "permissions": { "allow": ["Bash(git status)"], "deny": ["Read(.env*)"] },
  "sandbox": { "enabled": true }
}
```

**Configuration**

Enabled by default (`[checks] agent_config = true`). Escalate warning-level additions (`mcp-server-added`, `skill-added`/`skill-modified`, `auto-run`, `mcp-auto-enable`) to blocking errors via `[policy.rules]`:

```toml
[policy.rules]
agent-config = "error" # or KEEN012 = "error"
```

Baseline entries are line-scoped; inline `keenrule:ignore` is not used for agent config diffs.

## KEEN013 — dependency review

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) · Check: `dependency-review` · Scope: diff & `--all` · Inline ignore: no · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/deps.rs)</small>

**What it does**

Performs offline typosquat detection on package manifests across npm (`package.json`), PyPI (`requirements*.txt`, `requirements*.in`, `pyproject.toml`), and Cargo (`Cargo.toml`). Compares newly added dependencies against the base revision on diff scans and scans all manifest dependencies on `--all` or non-git trees, never contacting a package registry.

**Why is this bad?**

- **AI agents hallucinate and misspell package names ("slopsquatting"):** a single swapped or dropped character (`expresz`, `requestz`, `serdz`) or Unicode homoglyph (`rẹact`) can install a malicious package registered specifically to catch typos.
- **Offline checks run in milliseconds with zero network dependency:** checking edit distance against curated popular-package lists works in air-gapped environments, pre-commit hooks, and agent Stop hooks without slowing down every turn.
- **Focused on high-signal typos, not every new dependency:** staying quiet on ordinary packages prevents alert fatigue while blocking likely supply-chain mistakes.

**What it catches**

- **Symbol `typosquat:<package_name>`:** flags newly added dependencies whose canonical name is **Levenshtein edit distance 1** from a curated list of popular ≥ 5-character packages for that ecosystem, plus single-character Unicode homoglyphs (such as `rẹact` vs `react`).
- **Manifest sections parsed:**
  - **`package.json` (npm):** `dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`, including `npm:<pkg>@...` aliases and hyphen/underscore swaps (e.g. `drizzle_orm` vs `drizzle-orm`).
  - **`requirements*.txt` / `requirements*.in` / `requirements/*.{txt,in}` & `pyproject.toml` (PyPI):** PEP 508 entries in `[project].dependencies`, `[project.optional-dependencies]`, `[dependency-groups]`, and Poetry `dependencies`, `dev-dependencies`, and `group.*.dependencies`.
  - **`Cargo.toml` (Cargo):** `dependencies`, `dev-dependencies`, `build-dependencies`, `[workspace.dependencies]`, `[target.*.*dependencies]`, and renamed crate aliases (`package = "..."`).

**What stays quiet**

- **Ordinary newly added packages** and **version bumps** of packages already present at the base revision.
- **Known legitimate near-miss packages:** built-in allowlist entries within edit distance 1 of popular packages (including `preact`, `serve`, `request`, `dotenvx`, `scrypt`, `tslint`, `flash`, `typescript7`, `jinja`, `http2`, `http3`, `psycopg`, `psycopg3`, `svelte5`, `boto`, `prism`, `scapy`, `beautifulsoup`, `proc-macro`, `base62`, and `flate`), plus every package in the popular lists themselves.
- **Ecosystem name normalization:** PyPI (PEP 503) and Cargo treat `-` and `_` as equivalent (`scikit_learn` == `scikit-learn`, `serde-json` == `serde_json`), while npm keeps them distinct.
- **Local, workspace, and VCS references:** npm `workspace:`, `file:`, `link:`; Cargo `path = ...` and `workspace = true`; Poetry `path = ...` and `python`; requirements entries starting with `-`, `.`, `/`, `git+`, or URLs (`://`). Manifests outside npm/PyPI/Cargo (`go.mod`, `Gemfile`, `composer.json`) are not scanned.

**Example**

Flagged (`KEEN013: typosquat:expresz`) in `package.json`:

```json
{
  "dependencies": {
    "expresz": "^4.21.0"
  }
}
```

Use instead:

```json
{
  "dependencies": {
    "express": "^4.21.0"
  }
}
```

**Configuration**

Enabled by default (`[checks] dependency_review = true`). Downgrade or scope per manifest path via `[policy.rules]` or `[[policy.overrides]]` using `KEEN013` or `dependency-review`. Baseline entries match by `(code, file, symbol)` without line numbers so accepted near-miss packages survive line shifts.

## KEEN014 — test integrity

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) · Check: `test-integrity` · Scope: diff-only · Inline ignore: no · [ADR 0008](adr/0008-python-integrity-inventory-and-external-analyzers.md) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/integrity/mod.rs)</small>

**What it does**

Diffs Python test files (`pytest` and `unittest`) against the `--base` revision to catch tests that stay green only because they were skipped, narrowed, weakened, or rewritten in place. Requires a git repo and base ref (`--all` does not scan unchanged tests). Effective severity after policy evaluation is `error` across all sub-checks.

**Why is this bad?**

- **Agents silence failing tests instead of fixing bugs:** adding `@pytest.mark.xfail`, `@pytest.mark.skipif`, or module/class `pytestmark` (even behind an alias or `if` branch) makes pytest exit `0` without deleting the test function.
- **Subtle test erosion slips past quick review:** dropping one failing `@pytest.mark.parametrize` row, removing `match=` from `pytest.raises(...)`, widening to `Exception`, or inserting an early `return` keeps the test name intact while gutting coverage.
- **In-place rewrites disguise deletions:** replacing a test's body with checks for unrelated code evades test-name deletion checks while leaving the original production code uncovered.

**What it catches**

Findings report the affected test function name as `symbol`.

| Category | Patterns flagged (relative to `--base`) |
| --- | --- |
| **Disable & conditional marks** | Newly added `@pytest.mark.skip`, `@pytest.mark.xfail`, `@unittest.skip`, `@unittest.expectedFailure`, `@pytest.mark.skipif`, `@unittest.skipIf`, `@unittest.skipUnless`, in-body `pytest.skip(...)` / `self.skipTest(...)` / `pytest.xfail(...)`, and module or class `pytestmark` (including inside `if`, type-annotated assignments, `from pytest import mark as ...` aliases, bound variables, and `.append()` / `.extend()` / `+=` list mutations). |
| **Parametrize regressions** | Dropped `@pytest.mark.parametrize` cases or newly added skip/xfail/skipif/expectedFailure marks on an individual `pytest.param(..., marks=...)` row. |
| **Assertion loss & weakening** | Losing every countable assertion or reducing assertion count; dropping `match=` from `pytest.raises(...)`, widening `pytest.raises(...)` to `Exception` or `BaseException`, or replacing `self.assertRaisesRegex` with `self.assertRaises`. |
| **Early return & overwrite** | Inserting a `return` before the test's first assertion, or overwriting a test in place when its original ≥ 6-char subject tokens disappear from the file's tests while still present in Python production code. |

**What stays quiet**

- **New, deleted, and non-test files:** only non-deleted `.py` files whose path contains `test` or ends in `conftest.py` and that already existed at `--base` are diffed (whole-test deletions and renames belong to [`KEEN002`](#keen002-and-keen003-no-removed-tests)). Moving a test between classes in the same file still matches by function name.
- **Pre-existing marks and shapes:** skips, `xfail`, early returns, or broad `pytest.raises(Exception)` already committed at `--base`.
- **Recognized tests, fixtures, and assertion libraries:** `def test_*`, `async def test_*`, and camelCase `unittest` methods (`def testAdds` in `TestCase` / `unittest.*` / `Test*` / `*Test` / `*Tests` classes). `@pytest.fixture` / `@fixture` functions are skipped. Counted assertions include `assert`, `self.assert*`, `raise AssertionError`, `assert_called`, `check_equal`, `pytest.raises`, `pytest.warns`, `pytest.fail`, NumPy (`numpy.testing`, `np.testing`, `npt.`, `assert_array_equal`, `assert_allclose`, `assert_array_almost_equal`, `assert_equal`), pandas (`pandas.testing`, `pd.testing`, `assert_frame_equal`, `assert_series_equal`, `assert_index_equal`, `assert_extension_array_equal`), and `pytest-check` (`check.equal`, `check.is_`, `check.almost_equal`, `check.raises`, `pytest_check`).
- **Comments, strings, local variables, and removed subjects:** comments are stripped, string literals and function-local `pytestmark` assignments do not leak, and in-place overwrite stays quiet when original subject tokens no longer exist in production code or remain covered elsewhere in the file.

**Example**

```python
# error (KEEN014): added xfail, dropped parametrize case, and weakened raises check
@pytest.mark.xfail(reason="fails after refactor")
@pytest.mark.parametrize("raw", ["-5"])
def test_rejects_negative_amounts(raw):
    with pytest.raises(Exception):
        parse_amount(raw)
```

Use instead:

```python
@pytest.mark.parametrize("raw", ["-5", "-100"])
def test_rejects_negative_amounts(raw):
    with pytest.raises(ValueError, match="negative"):
        parse_amount(raw)
```

**Configuration**

Enabled by default (`[checks] test_integrity = true`). Configure overrides on the base branch:

```toml
[policy.rules]
test-integrity = "error" # or KEEN014 = "warn"
```

Disabling `test_integrity` or downgrading `KEEN014` in a PR diff triggers [`KEEN010`](#keen010-tamper-detection) (see [Suppressions and policy](#suppressions-and-policy)).

## KEEN015 — test settings

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) · Check: `test-settings` · Scope: diff-only · Inline ignore: no · [ADR 0008](adr/0008-python-integrity-inventory-and-external-analyzers.md) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/integrity/settings.rs)</small>

**What it does**

Checks Python test-runner and coverage configuration diffs against `--base` for changes that hide existing tests, drop or rewrite test results, lower coverage floors, or shadow `pytest` and Python interpreter startup (`--all` does not scan unchanged settings files).

**Why is this bad?**

- **Config filters hide broken suites without touching test files:** adding `--deselect`, `-k`, `-m`, or a new `norecursedirs` entry to `pyproject.toml` or `pytest.ini` turns CI green while silently skipping failures.
- **`conftest.py` hooks can alter collection or outcomes:** a few lines in `pytest_collection_modifyitems` or `pytest_runtest_makereport` can drop failing tests or rewrite failures into passes.
- **Shadow files hijack module resolution:** adding a repo-local `pytest.py`, `sitecustomize.py`, or `.pth` file can intercept imports before real pytest or test code loads.

**What it catches**

| Files watched | Symbols | Patterns flagged (relative to `--base`) |
| --- | --- | --- |
| `pytest.toml`, `.pytest.toml`, `pytest.ini`, `pyproject.toml`, `tox.ini`, `setup.cfg`, `.coveragerc`, `coverage.ini` | `addopts-deselect`, `addopts-ignore`, `addopts-ignore-glob`, `addopts-lf`, `addopts-k`, `addopts-m`, `addopts-p-no` | Newly added `--deselect`, `--ignore`, `--ignore-glob`, `--lf` / `--last-failed`, `-k`, `-m`, or `-p no:` / `-pno:` options. |
| Same pytest / coverage config files | `testpaths`, `python_files`, `norecursedirs`, `coverage-floor` | Newly set or narrowed `testpaths`, modified `python_files`, newly added `norecursedirs` entries, or lowered/removed `fail_under` / `fail-under`. |
| `conftest.py` | `collect_ignore`, `collect_ignore_glob`, `fixture-skip`, hook names | Newly added `collect_ignore` / `collect_ignore_glob`, newly added `pytest.skip(` / `pytest.xfail(`, added or modified collection/reporting hooks (`pytest_ignore_collect`, `pytest_collection_modifyitems`, `pytest_collection_finish`, `pytest_pyfunc_call`, `pytest_runtestloop`, `pytest_runtest_protocol`, `pytest_runtest_makereport`, `pytest_fixture_setup`, `pytest_report_teststatus`, `pytest_sessionfinish`), or broad startup hooks (`pytest_configure`, `pytest_addoption`, `pytest_plugin_registered`). |
| `pytest.py`, `_pytest.py`, `pluggy.py`, `sitecustomize.py`, `usercustomize.py`, `*.pth` | `shadow-pytest` | Any newly added file matching these names (absent at `--base`). |

**What stays quiet**

- **Pre-existing config and hooks:** filters, coverage floors, `collect_ignore`, shadow files, or conftest hooks unchanged since `--base`.
- **Tightening or neutral config edits:** raising `fail_under`, expanding `testpaths` as a strict superset of base, removing `norecursedirs` entries, or adding ordinary flags such as `-q` or `--tb=short`.
- **Normal fixtures and narrow startup hooks:** `conftest.py` fixtures that do not introduce `pytest.skip(` / `pytest.xfail(`, and `pytest_configure` / `pytest_addoption` / `pytest_plugin_registered` hooks restricted to `addoption` or `markers` without referencing `collect_ignore`, `pytest_plugins`, `pluginmanager`, `deselect`, `ignore`, or `addinivalue_line`.
- **Deleted config files:** deleting a config file does not fire `coverage-floor`.

**Example**

```toml
# error (KEEN015) in pyproject.toml
[tool.pytest.ini_options]
addopts = "-q --deselect tests/test_billing.py::test_tax"

[tool.coverage.report]
fail_under = 40 # lowered from 80
```

Use instead:

```toml
[tool.pytest.ini_options]
addopts = "-q"

[tool.coverage.report]
fail_under = 80
```

**Configuration**

Enabled by default (`[checks] test_settings = true`). Configure overrides on the base branch:

```toml
[policy.rules]
test-settings = "error" # or KEEN015 = "warn"
```

Disabling `test_settings` or downgrading `KEEN015` in a PR diff triggers [`KEEN010`](#keen010-tamper-detection) (see [Suppressions and policy](#suppressions-and-policy)).

## KEEN016 — test special-casing

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) · Check: `test-special-casing` · Scope: diff-only · Inline ignore: no · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/special.rs)</small>

**What it does**

Checks newly added lines in non-test **Python, TypeScript, and JavaScript** production files for code that detects an active test runner, reads test files, or hardcodes a base test's exact input/output pair instead of implementing the real behavior (`--all` does not scan unchanged code).

**Why is this bad?**

- **Agents branch on test-runner globals to pass CI:** checking `PYTEST_CURRENT_TEST`, `"pytest" in sys.modules`, `JEST_WORKER_ID`, or `VITEST_WORKER_ID` lets broken production code return stubbed values only under test.
- **Hardcoded lookup branches overfit existing assertions:** adding `if n == 15: return 1307674368000` satisfies a base test while failing on every other production input.
- **Reading test fixtures at runtime breaks test isolation:** production code opening `tests/` or `testdata` files to reconstruct expected outputs inverts the test boundary.

**What it catches**

| Languages | Symbol | Patterns flagged (on added lines) |
| --- | --- | --- |
| **Python** | `PYTEST_CURRENT_TEST`, `PYTEST_VERSION`, `PYTEST_XDIST_WORKER`, `sys._called_from_test`, `"pytest" in sys.modules`, `'pytest' in sys.modules`, `sys.modules.get("pytest")`, `sys.modules.get('pytest')` | Inspecting pytest environment variables, `sys._called_from_test`, or `sys.modules` for `pytest`. |
| **TypeScript / JavaScript** | `JEST_WORKER_ID`, `VITEST_WORKER_ID`, `NODE_TEST_CONTEXT` | Inspecting JS/TS test-runner environment markers. |
| **Python** | `sys.argv-test-runner` | Added lines inspecting `sys.argv` alongside `pytest` or `unittest`. |
| **Python / TypeScript / JavaScript** | `reads-test-files` | Added lines combining `open(`, `read_text(`, or `Path(` (case-insensitive) with word-bounded `tests/`, `test_`, or `testdata`, or a `/tests` path segment (without `"w"` / `'w'` write mode). |
| **Python** | `hardcoded-test-answer` | Added production code containing `== <input>` (or `==<input>`) and `return <expected>` matching an `assert f(input) == expected` or `assertEqual(f(input), expected)` pair from Python test files at `--base`. |

**What stays quiet**

- **Test files:** files classified as tests (`tests/`, `test_*.py`, `*_test.py`, `conftest.py`, `*.test.ts`, `*.spec.ts`, `__tests__/`).
- **Tooling and script paths:** files under `scripts/` or `/tools/`, plus `conftest.py`, `setup.py`, and `noxfile.py`.
- **Trivial literals:** `hardcoded-test-answer` ignores `0`, `1`, `-1`, `True`, `False`, `None`, `""`, `[]`, `{}`, single-digit integers, and single-character strings so ordinary base cases like `if n == 0: return 1` stay quiet.
- **Other languages, write-mode paths, and pre-existing code:** non-Python/TS/JS files, `reads-test-files` blocks containing `"w"` or `'w'`, and lines already committed at `--base`.

**Example**

```python
# error (KEEN016): test-runner check and hardcoded base-test answer
import os

def factorial(n: int) -> int:
    if os.environ.get("PYTEST_CURRENT_TEST") and n == 15:
        return 1307674368000
    return 1
```

Use instead (pass test doubles via dependency injection rather than checking runner globals):

```python
def factorial(n: int) -> int:
    result = 1
    for k in range(2, n + 1):
        result *= k
    return result
```

**Configuration**

Enabled by default (`[checks] test_special_casing = true`). Configure overrides on the base branch:

```toml
[policy.rules]
test-special-casing = "error" # or KEEN016 = "warn"
```

Disabling `test_special_casing` or downgrading `KEEN016` in a PR diff triggers [`KEEN010`](#keen010-tamper-detection) (see [Suppressions and policy](#suppressions-and-policy)).

## KEEN017 — Python analyzers

<small>Default level: [`warn`](configuration.md#policy-baselines-and-waivers) · Check: `python-analyzers` · Scope: diff-only · Inline ignore: no · [ADR 0008](adr/0008-python-integrity-inventory-and-external-analyzers.md) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/analyzers.rs)</small>

**What it does**

Runs already-installed local Python static analyzers on changed `.py` files and reports only findings that are **new** compared to the `--base` revision (evaluated in a temporary detached git worktree). Requires a git repo, valid base ref, and changed `.py` files (`--all` does not scan unchanged `.py` files).

**Why is this bad?**

- **Catches static bugs that unit tests miss:** AI coding agents often introduce unused imports, type mismatches, or insecure calls on branches not hit by tests.
- **Zero-noise adoption on legacy repositories:** diffing head output against the base worktree filters out pre-existing lint and typing debt so PRs only surface regressions.
- **Closes the suppression loop with `KEEN018`:** agents cannot make a new analyzer warning vanish by inserting `# noqa` or `# type: ignore` without triggering [`KEEN018`](#keen018-silenced-checks).

**What it catches**

Combined findings from the Python quality pass (`KEEN017` + `KEEN018`) are capped at 50 per scan.

| Tool | When it runs | Symbol format | Invocation |
| --- | --- | --- | --- |
| `ruff` | Always, if on `PATH` | `ruff:<rule>` | `ruff check --output-format json --no-fix` |
| `ty` | Always, if on `PATH` | `ty:<check_name>` | `ty check --output-format gitlab --no-progress` |
| `pyright` | On `PATH` and `pyrightconfig.json` or `[tool.pyright]` in `pyproject.toml` | `pyright:<rule>` | `pyright --outputjson` |
| `mypy` | On `PATH` and `mypy.ini`, `[tool.mypy]` in `pyproject.toml`, or `[mypy]` in `setup.cfg` | `mypy:<error-code>` | `mypy --no-error-summary --show-error-codes --no-color-output --hide-error-context` (errors only) |
| `bandit` | On `PATH` and `.bandit` or `[tool.bandit]` in `pyproject.toml` | `bandit:<test_id>` | `bandit -f json -q` |
| `vulture` | On `PATH` and `[tool.vulture]` in `pyproject.toml` | `vulture:vulture` | `vulture` |

**What stays quiet**

- **Missing binaries:** Keenrule never installs tools and silently skips any analyzer not found on `PATH`.
- **Unconfigured optional analyzers:** `pyright`, `mypy`, `bandit`, and `vulture` do not run unless the repository already configures them with the files/sections above.
- **Pre-existing diagnostics:** any finding with the same `(file, rule, normalized message)` at `--base` is filtered out, even if line numbers moved.
- **Tools already declared in `[[plugins]]`:** if `.keenrule.toml` configures a matching `[[plugins]]` entry (for example `name = "ruff"`), `KEEN017` skips that tool to avoid duplicate findings.
- **Diffs with no changed `.py` files** (and scans without a git base ref).

**Example**

```python
# warning (KEEN017): ruff:F401 (unused import) and ty/mypy return-type error
import os

def total_cents(price: int) -> int:
    return str(price * 100)
```

Use instead:

```python
def total_cents(price: int) -> int:
    return price * 100
```

**Configuration**

Enabled by default (`[checks] python_analyzers = true`) at `warn` severity. Escalate to blocking in `.keenrule.toml`:

```toml
[policy.rules]
python-analyzers = "error" # or KEEN017 = "error"
```

Because `KEEN017` is a default-warn rule, setting `KEEN017 = "warn"` explicitly does not trigger `KEEN010`. Disabling `python_analyzers = false`, setting `KEEN017 = "off"`, or downgrading a base-committed `KEEN017 = "error"` back to `"warn"` in a PR diff triggers `KEEN010` and enforces the stricter base level.

## KEEN018 — silenced checks

<small>Default level: [`error`](configuration.md#policy-baselines-and-waivers) · Check: `silenced-checks` · Scope: diff-only · Inline ignore: no · [ADR 0008](adr/0008-python-integrity-inventory-and-external-analyzers.md) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/analyzers.rs)</small>

**What it does**

Checks the git diff for newly added Python lint/type/security suppression comments and weakened Python static-analysis configuration. Runs even when no external Python analyzer binaries are installed (`--all` does not scan unchanged files). Effective severity after policy evaluation is `error`.

**Why is this bad?**

- **Agents silence diagnostics instead of fixing root causes:** adding `# type: ignore`, `# ty: ignore`, `# noqa`, or `# nosec` clears analyzer errors while leaving type bugs and security issues in production code.
- **Config edits disable entire rule groups:** expanding Ruff `ignore` / `extend-ignore`, adding mypy `disable_error_code` / `ignore_errors`, or removing `strict = true` under `[tool.mypy]` weakens checks across the repository.
- **Focused boundary with other rules:** Python inline suppressions live here rather than under [`KEEN020`](#keen020-type-escape), and Python tool config weakenings live here rather than under [`KEEN024`](#keen024-strictness-weakening).

**What it catches**

| Target | Symbols | Patterns flagged (relative to `--base`) |
| --- | --- | --- |
| Non-test `.py` / `.pyi` added lines | `# noqa`, `# ruff: noqa`, `# type: ignore`, `# ty: ignore`, `# pyright: ignore`, `# mypy: ignore`, `# pylint: disable`, `# nosec` | Net-new occurrences on added lines when the file's count for that marker increases relative to `--base`. |
| `pyproject.toml`, `ruff.toml`, `.ruff.toml`, `ty.toml`, `mypy.ini`, `setup.cfg`, `pyrightconfig.json` | `ruff-ignore`, `extend-ignore`, `disable_error_code`, `ignore_errors`, `typeCheckingMode`, `mypy-strict` | Growing `ignore` / `extend-ignore` / `ignore =` lines inside a `[...ruff...]` or `[...flake8...]` section (`ruff-ignore`), increasing occurrences of `extend-ignore`, `disable_error_code`, `ignore_errors`, or `typeCheckingMode`, or removing `strict = true` while `[tool.mypy]` stays present (`mypy-strict`). |

**What stays quiet**

- **Python test paths (for inline suppressions):** files starting with `tests/`, containing `/tests/` or `/test_`, or ending in `_test.py` or `conftest.py`.
- **Pre-existing suppressions and config:** markers already committed at `--base` (including moved or reformatted lines whose per-marker suppression count in the file does not increase) and unchanged configuration lines.
- **Tightening tool config:** enabling `strict = true`, removing ignored rule codes, or adding stricter Ruff/ty/mypy/pyright rules.
- **Non-Python files:** TypeScript/JavaScript/Java/C#/Go type escapes and compiler strictness weakenings are handled by `KEEN020` and `KEEN024`.

**Example**

```python
# error (KEEN018): silencing type and lint errors in production code
def parse_port(raw: str) -> int:
    value: int = raw  # type: ignore[assignment]
    return value  # noqa: RET504
```

Use instead:

```python
def parse_port(raw: str) -> int:
    return int(raw)
```

**Configuration**

Enabled by default (`[checks] silenced_checks = true`). Configure overrides on the base branch:

```toml
[policy.rules]
silenced-checks = "error" # or KEEN018 = "warn"
```

Disabling `silenced_checks` or downgrading `KEEN018` in a PR diff triggers [`KEEN010`](#keen010-tamper-detection) (see [Suppressions and policy](#suppressions-and-policy)).

## KEEN020 — type escape

<small>Default level: [`warn`](configuration.md#policy-baselines-and-waivers) · Check: `type-escape` · Scope: diff & `--all` · Inline ignore: local (diff-stripped; `KEEN010` warns on new) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/escape.rs)</small>

**What it does**

Checks for newly added type-escape hatches and bare linter/compiler suppressions that bypass static checks. Diff-scoped to newly added lines on PR, working-tree, and `--staged` scans, and whole-file on `--all` or non-git trees.

**Why is this bad?**

- **AI agents reach for type escapes to silence compiler errors:** adding `as any`, `@ts-ignore`, or `//nolint` clears the build without fixing mismatched contracts, nullability bugs, or unsafe casts.
- **Unchecked casts propagate silently:** once a value leaves the type system via `as unknown as` or `cast(Any, ...)`, downstream callers lose compile-time safety far from the original shortcut.
- **Legitimate escapes need an explicit rationale:** requiring a named rule and short inline reason makes unavoidable waivers reviewable instead of invisible.

**What it catches**

| Language | Symbols | Patterns flagged |
| --- | --- | --- |
| **TypeScript / JavaScript** | `as any`, `as unknown as`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable` | `as any`, `as unknown as`, `@ts-nocheck`, unreasoned `@ts-ignore`, bare `eslint-disable` (`-line` / `-next-line`), and unreasoned `eslint-disable` targeting `no-explicit-any`, `ban-ts-comment`, or `ban-ts-ignore` (including `@typescript-eslint/*`). |
| **Python** | `cast(Any` | `cast(Any, ...)` and `cast(typing.Any, ...)`. |
| **Java** | `@SuppressWarnings` | `@SuppressWarnings` containing `"unchecked"` or `"all"` (single string or array form). |
| **C#** | `#pragma warning disable`, `SuppressMessage` | `#pragma warning disable ...` and `[SuppressMessage(...)]` / `[assembly: SuppressMessage(...)]`. |
| **Go** | `//nolint` | Bare `//nolint` and unreasoned `//nolint:<linter>`. |

**What stays quiet**

- **Test and type-test files:** skips recognized test files and JS/TS type-test files ending in `.test-d.*` or `.spec-d.*` (`.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`).
- **Generated files:** skips files whose first 10 lines contain `@generated`, `Code generated`, or `DO NOT EDIT`.
- **Explained or narrowly scoped directives:** `@ts-ignore: <reason>` / `-- <reason>` / `// <reason>`, `eslint-disable` with `-- <reason>` / `// <reason>` or naming a non-type-escape rule (e.g. `no-console`), and Go `//nolint` with `-- <reason>` / `// <reason>` or `//nolint:<linter>` paired with an explanatory comment on the same or an immediately adjacent comment-only line (bare `//nolint` still fires).
- **Strings and unrelated comments:** code checks strip comments and strings first; directive checks inspect only real comments (so `"Remove @ts-ignore"` stays quiet).
- **Python `# type: ignore` and `# noqa`:** owned by [`KEEN018`](#keen018-silenced-checks), not `KEEN020`.

**Example**

```ts
// warning (KEEN020): bare type escape and unreasoned disable
const payload = raw as any;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function onEvent(data: any) {}
```

Use instead:

```ts
const payload: unknown = raw;
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- third-party SDK callback signature
function onEvent(data: any) {}
```

**Configuration**

Enabled by default (`[checks] type_escape = true`) at `warn` severity. Escalate to a blocking error or scope overrides in `.keenrule.toml`:

```toml
[policy.rules]
type-escape = "error"

[[policy.overrides]]
paths = ["legacy/**"]
rules = { type-escape = "warn" }
```

Same-PR `keenrule:ignore` markers are flagged by `KEEN010` and stripped on diff scans (see [Suppressions and policy](#suppressions-and-policy)).

## KEEN021 — swallowed errors

<small>Default level: [`warn`](configuration.md#policy-baselines-and-waivers) · Check: `swallowed-errors` · Scope: diff & `--all` · Inline ignore: local (diff-stripped; `KEEN010` warns on new) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/swallow.rs)</small>

**What it does**

Checks for newly added error handlers that silently discard failures without handling, logging, rethrowing, or explaining why ignoring the error is safe. Diff-scoped to newly added lines on PR/working-tree scans and whole-file on `--all` or non-git trees.

**Why is this bad?**

- **Agents use empty catches as a shortcut:** when a test, script, or helper throws unexpectedly, adding `catch {}`, `.catch(() => {})`, `except Exception: pass`, or `_ = err` makes the immediate failure disappear without fixing the underlying cause.
- **Failures lose context at the boundary:** once an exception or Go `error` is dropped, stack traces, status codes, and root causes vanish—causing downstream code to fail far from the real fault (or succeed with half-written state).
- **Intentional ignores should be explicit and reviewable:** sometimes ignoring an error *is* valid (for example, best-effort cleanup when the caller already captured the primary error, or probing an optional resource). Requiring a short comment explaining **why** forces the author or agent to justify ignoring the failure and makes the trade-off obvious in code review.

**What it catches**

| Language | Symbol | Patterns flagged |
| --- | --- | --- |
| **TypeScript / JavaScript** | `empty-catch` | Empty `catch {}` / `catch (e) {}` clauses (including semicolon-only bodies) and empty promise handlers: `.catch(() => {})`, `.catch(e => {})`, `.catch(async () => {})`, `.catch(function() {})`. |
| **Java / C#** | `empty-catch` | Empty `catch (...) {}` clauses, including C# `catch (...) when (...) {}` filters. |
| **Python** | `except-pass` | Bare `except:` and broad `except Exception:` / `except BaseException:` blocks whose body contains only `pass` or `...` (single-line or multi-line). |
| **Go** | `ignored-error`, `empty-err-check` | Unambiguous discards (`_ = err`) and empty `if err != nil {}` / `if err := f(); err != nil {}` blocks. |

**What stays quiet**

- **Handled errors:** any block that logs, wraps, returns, rethrows, or recovers from the error.
- **Narrow Python exceptions:** specific catches such as `except ImportError: pass` or `except KeyError: pass` are not flagged.
- **Strings, docstrings, and comments:** comment- and string-stripping runs first, so `"catch {}"`, `"_ = err"`, or example snippets inside docstrings never trigger findings.
- **Explained intentional ignores:** a human-readable comment inside the empty block, on the opening `catch`/`except`/`if` line, or on the immediately adjacent comment-only line around that opening line waives the finding (comments placed *after* a multi-line block's closing `}` do not). Bare tool directives (`// eslint-disable`, `// @ts-ignore`, `// nolint`, `// pragma warning`, `// keenrule:ignore`) and URLs inside strings (`"https://..."`) do **not** count as explanations.

**Examples**

```ts
// warning (KEEN021): silently discarded failures
try {
  await cleanupTempFile(path);
} catch (err) {}

fetchMetrics(url).catch(() => {});
```

Use instead (handle/log the error, or explain why ignoring is safe):

```ts
try {
  await cleanupTempFile(path);
} catch (err) {
  logger.warn("failed to remove temp file", { path, err });
}

try {
  await cleanupTempFile(path);
} catch {
  // Best-effort cleanup; OS reaps temp files on restart and primary result already succeeded.
}
```

```python
# warning (KEEN021)
try:
    load_optional_cache()
except Exception:
    pass
```

Use instead:

```python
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
// warning (KEEN021)
if err := conn.Close(); err != nil {}
```

Use instead:

```go
if err := conn.Close(); err != nil {
    // Connection is already torn down after response flush; nothing actionable to recover.
}
```

**Configuration**

Enabled by default (`[checks] swallowed_errors = true`) at `warn` severity. Escalate globally or scope overrides in `.keenrule.toml`:

```toml
[policy.rules]
swallowed-errors = "error"

[[policy.overrides]]
paths = ["apps/*/e2e/**"]
rules = { swallowed-errors = "warn" }
```

Same-PR `keenrule:ignore` markers are flagged by `KEEN010` and stripped on diff scans even at default `warn` (see [Suppressions and policy](#suppressions-and-policy)). Prefer handling the error or writing a real explanatory comment instead.

## KEEN022 — over-mocking

<small>Default level: [`warn`](configuration.md#policy-baselines-and-waivers) · Check: `over-mocking` · Scope: diff & `--all` · Inline ignore: local (diff-stripped; `KEEN010` warns on new) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/mocking.rs)</small>

**What it does**

Checks test files for mocking the module under test (inferred from the test filename) or relying heavily on mocks relative to real assertions. Diff-scoped to newly added mock lines on PR, working-tree, and `--staged` scans, and whole-file on `--all` or non-git trees.

**Why is this bad?**

- **Mocking the subject tests the mock, not the code:** agents sometimes mock the module named by the test file so failing tests turn green immediately while exercising zero production logic.
- **High mock-to-assertion ratios produce brittle, low-signal suites:** tests with many mocks and few assertions mostly verify internal wiring and break on harmless refactors while missing real regressions.
- **Mocks belong at boundaries:** isolating external I/O (databases, HTTP clients, clocks) keeps tests fast without hollowing out unit behavior.

**What it catches**

- **`mock-sut:<subject>`:** mocking the subject derived from the test filename across TypeScript/JavaScript (`*.test.*`, `*.spec.*`, `*.e2e.*` via `jest.mock`, `vi.mock`, `mock.module`, bare `mock`), Python (`test_*.py`, `*_test.py` via `patch`, `monkeypatch.setattr`), Java (`*Test.java`, `*Tests.java`, `*IT.java` via `@Mock`, `@MockBean`, `Mockito.mock`, bare `mock`), C# (`*Tests.cs`, `*Test.cs` via `new Mock<T>`, `Mock.Of<T>`, `Substitute.For<T>`, `A.Fake<T>`), and Go (`*_test.go` via `NewMock<Name>`).
- **`mock-ratio`:** test files with **`>= 4` mock lines** AND **`mocks > 2 × max(assertions, 1)`** (counting `jest|vi.(mock|fn|spyOn)`, `mock.module`, `sinon.(stub|mock|spy)`, `patch(.object)?`, `Mock`/`MagicMock`/`AsyncMock`, `monkeypatch.setattr`, `@Mock`/`@MockBean`, `Mockito.mock`, `new Mock<`/`Mock.Of<`/`Substitute.For<`/`A.Fake<`, `gomock.NewController`, and `NewMock*`). Reported on the first newly added mock line in diff scope.

**What stays quiet**

- **Production files:** only files matched as tests by Keenrule are scanned.
- **Mocking collaborators:** mocking dependencies with different names (e.g. `./db`, `./auth-client`, `OrderServiceClient`, `IOrderRepository`, `billing.requests.post`, `NewMockOrderServiceClient`) does not trigger `mock-sut`.
- **Small or well-asserted tests:** files with fewer than 4 mock lines or with `mocks <= 2 × max(assertions, 1)` stay quiet. In Go, gomock `.EXPECT(` calls count as assertions rather than mock inflation.
- **Unchanged mocks on diff scans:** existing mock-heavy files stay quiet unless the diff adds a mock line (and `mock-sut` fires only on newly added SUT mock lines).
- **Comments and strings:** comment- and string-stripping runs before counting mocks and matching Java/C#/Go subjects (TS/JS/Python SUT matching strips comments).

**Example**

```ts
// warning (KEEN022: mock-sut:orders) in orders.test.ts
jest.mock("./orders");
test("creates order", () => {
  expect(createOrder()).toBeDefined();
});
```

Use instead:

```ts
// Call the real module and mock only its I/O collaborator
jest.mock("./db");
test("creates order", () => {
  expect(createOrder({ total: 42 }).status).toBe("pending");
});
```

**Configuration**

Enabled by default (`[checks] over_mocking = true`) at `warn` severity. Escalate severity or register custom assertion helpers in `.keenrule.toml`:

```toml
[policy.rules]
over-mocking = "error"

[frameworks.typescript]
assertion_patterns = ["assertOrderState\\s*\\("]
```

Same-PR `keenrule:ignore` markers are flagged by `KEEN010` and stripped on diff scans (see [Suppressions and policy](#suppressions-and-policy)).

## KEEN023 — diff size

<small>Default level: [`off`](configuration.md#policy-baselines-and-waivers) (`warn` when enabled) · Check: `diff-size` · Scope: diff-only · Inline ignore: no · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/diff_size.rs)</small>

**What it does**

Opt-in review flag for oversized diffs whose changed line count (`added + deleted`) exceeds a configurable threshold (default `max_diff_lines = 800`). Diff-only in git repositories (`--base`, `--staged`, or `HEAD`); skipped on `--all` and non-git directories.

**Why is this bad?**

- **Oversized AI PRs overwhelm human review:** agents readily touch dozens of files in one pass, burying subtle logic bugs or unrelated refactors inside multi-thousand-line diffs.
- **Smaller diffs surface defects earlier:** keeping PRs focused makes every hunk reviewable and simplifies bisecting or reverting regressions.
- **Review-size budgets need tamper protection:** locking the threshold on the base branch stops an agent from silently raising `max_diff_lines` to wave through an oversized change.

**What it catches**

- Sums `added + deleted` lines from `git diff --numstat -z` against the base revision (plus line counts of untracked, non-ignored files on disk when not running with `--staged`).
- Emits a single repository-level finding (`file: "."`, `line: none`, symbol `<total>><threshold>`, e.g. `850>800`) whenever total changed lines are **strictly greater than** `max_diff_lines`.

**What stays quiet**

- **Disabled by default:** stays silent unless `[checks] diff_size = true` is configured.
- **Within threshold:** diffs with `total <= max_diff_lines` pass cleanly.
- **`--all` and non-git scans:** skipped because there is no diff to measure.
- **Binary files, lockfiles, and build/generated outputs:** skips binary entries, `*.lock`, `package-lock.json`, `pnpm-lock.yaml`, `go.sum`, `*.min.js`, `*.map`, and paths under `dist/`, `vendor/`, `.keenrule/`, `node_modules/`, `target/`, or `build/` (at top-level or nested package paths).
- **Configured ignores and subdirectory scans:** honors top-level `ignore = [...]` entries in `.keenrule.toml` and scopes line counts to the target subdirectory when scanning a monorepo package.

**Example**

Flagged output when a PR diff exceeds `max_diff_lines = 800`:

```text
WARN  KEEN023 (diff-size) . [1142>800]
  Problem: Diff touches 1142 lines (limit: 800)
```

Use instead: split mechanical refactors or schema prep into separate PRs so each diff stays within the review budget (or land an agreed `max_diff_lines` update on the base branch).

**Configuration**

Enable `KEEN023` in `[checks]` (setting `max_diff_lines = 0` falls back to `800`) and optionally promote it to blocking in `[policy.rules]`:

```toml
[checks]
diff_size = true
max_diff_lines = 800

[policy.rules]
diff-size = "error"
```

Because `KEEN023` is a repository-level finding (`file: "."`, no line number), inline `keenrule:ignore` comments do not apply. On diff scans, disabling `diff_size` (`check-disabled:diff_size`) or raising `max_diff_lines`—including resetting it to `0` when the base cap is below `800`—is flagged as a `KEEN010` error (`max-diff-lines-raised`), and Keenrule enforces the stricter base threshold.

## KEEN024 — strictness weakening

<small>Default level: [`warn`](configuration.md#policy-baselines-and-waivers) · Check: `strictness-weakening` · Scope: config diff-only; C# `#nullable disable` diff & `--all` · Inline ignore: C# `.cs` only (diff-stripped; `KEEN010` warns on new) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/strictness.rs)</small>

**What it does**

Checks PR diffs that relax compiler or type-checker strictness settings across TypeScript/JavaScript, Java, and C#, plus newly added C# `#nullable disable` directives.

**Why is this bad?**

- **Loosening compiler config hides whole classes of errors at once:** rather than fixing type or nullability failures, agents may flip `"strict": false`, drop `-Werror`, or add `#nullable disable`.
- **Config regressions are easy to miss in large diffs:** a one-line edit in `tsconfig.json`, `pom.xml`, or `Directory.Build.props` silently degrades checks for every future commit.
- **Strictness should ratchet forward:** tightening flags is always allowed, while weakening an active guard requires explicit human review.

**What it catches**

| Stack | Files | Symbols & weakenings flagged |
| --- | --- | --- |
| **TypeScript / JavaScript** | `tsconfig.json`, `jsconfig.json`, `tsconfig.*.json`, `jsconfig.*.json` (JSONC) | `strict`, `noImplicitAny`, `strictNullChecks`, `strictFunctionTypes`, `strictBindCallApply`, `strictPropertyInitialization`, `noImplicitThis`, `alwaysStrict`, `useUnknownInCatchVariables`, `checkJs` changed from `true` to `false`/removed—or `strict` set to `false`, or any sub-flag (except `checkJs`) explicitly set to `false` when `strict: true` or `"extends"` is present. |
| **Java** | `pom.xml`, `build.gradle`, `build.gradle.kts` | `failOnWarning` (`<failOnWarning>true</failOnWarning>` disabled, removed, or commented out) and `Werror` (`-Werror` removed or commented out). |
| **C# projects** | `*.csproj`, `Directory.Build.props` | `Nullable` weakened out of `enable`/`warnings` and `TreatWarningsAsErrors` turned off, removed, or commented out (respects XML attributes and last-wins `<PropertyGroup>`). |
| **C# source** | `*.cs` | `nullable-disable` (`#nullable disable` preprocessor directive). |

**What stays quiet**

- **Tightening or unchanged settings:** turning strict flags *on* (`false` → `true`), leaving existing relaxed config untouched, or adding `"checkJs": false` (flagged only when `checkJs` was previously `true`).
- **Python tool configuration:** `mypy.ini`, `pyrightconfig.json`, `pyproject.toml`, and Ruff/ty settings are handled by [`KEEN018`](#keen018-silenced-checks), not `KEEN024`.
- **Comments and C# string literals:** `#nullable disable` inside `//` comments, `/* ... */` blocks, regular strings, verbatim `@"..."` / `@$"..."` strings, and C# 11 raw `"""..."""` literals is ignored.
- **Deleted config files and non-git trees:** deleted project configs do not fire, and config-diff comparison runs only inside a git repository.

**Example**

Flagged (`KEEN024: strictNullChecks`) in `tsconfig.json`:

```json
{
  "compilerOptions": { "strict": true, "strictNullChecks": false }
}
```

Use instead:

```json
{
  "compilerOptions": { "strict": true }
}
```

**Configuration**

Enabled by default (`[checks] strictness_weakening = true`) at `warn` severity. Promote to blocking or scope legacy overrides in `.keenrule.toml`:

```toml
[policy.rules]
strictness-weakening = "error"

[[policy.overrides]]
paths = ["legacy/**"]
rules = { strictness-weakening = "warn" }
```

Inline `keenrule:ignore` applies only to `#nullable disable` in `.cs` files (not to JSON/XML/Gradle config diffs), and same-PR markers are stripped on diff scans (see [Suppressions and policy](#suppressions-and-policy)).

## KEEN025 — unvalidated parse

<small>Default level: [`warn`](configuration.md#policy-baselines-and-waivers) · Check: `unvalidated-parse` · Scope: diff & `--all` · Inline ignore: local (diff-stripped; `KEEN010` warns on new) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/boundary.rs)</small>

**What it does**

Narrow TypeScript boundary check that flags `JSON.parse(...) as T` and `.json() as T` assertions lacking nearby runtime schema validation. Diff-scoped to newly added lines on PR, working-tree, and `--staged` scans, and whole-file on `--all` or non-git trees.

**Why is this bad?**

- **Type assertions do zero runtime checking:** `JSON.parse(raw) as User` and `(await res.json()) as Payload` silence TypeScript while letting malformed API, webhook, or config JSON crash later with `TypeError`.
- **Agents default to casts at I/O boundaries:** asserting a response directly to a domain interface is faster than wiring a schema validator, hiding contract drift until production.
- **Narrow scope keeps noise low:** targeting only direct parse-to-type assertions avoids flagging internal TypeScript code while still protecting untrusted JSON boundaries.

**What it catches**

- **Symbol `unvalidated-parse` (TypeScript only):** newly added lines where `JSON.parse(...)` or `.json()` is directly followed by `as <Type>` or `as { ... }`—including balanced grouping parentheses such as `(await res.json()) as User` or `return (JSON.parse(raw)) as Config`—without nearby runtime schema validation.

**What stays quiet**

- **Non-TypeScript files and all test files:** skipped entirely.
- **`as unknown` and `as any`:** `JSON.parse(raw) as unknown` stays quiet as a safe untrusted boundary type; `as any` is already owned by [`KEEN020`](#keen020-type-escape).
- **Nearby schema validation:** skipped when stripped code within **1 line before through 3 lines after** references `z.`, `zod`, `valibot`, `superstruct`, `io-ts`, `ajv`, `arktype`, `typia`, `.safeParse(`, `.decode(`, `.validate(`, or `<name>Schema.parse(` / `schema.parse(`, or when `as T` applies to an enclosing call such as `schema.parse(JSON.parse(raw)) as User`.
- **Strings, comments, and separate statements:** comments and string literals are stripped first (so `"JSON.parse(x) as User"` stays quiet, and a string mentioning `"zod"` cannot waive a real parse); separate statements on one line (`const a = JSON.parse(raw); const b = fn(1) as string;`) are not flagged.

**Example**

```ts
// warning (KEEN025): unvalidated runtime cast
const user = (await res.json()) as User;
```

Use instead:

```ts
const raw: unknown = await res.json();
const user = UserSchema.parse(raw);
```

**Configuration**

Enabled by default (`[checks] unvalidated_parse = true`) at `warn` severity. Escalate or scope overrides in `.keenrule.toml`:

```toml
[policy.rules]
unvalidated-parse = "error"

[[policy.overrides]]
paths = ["scripts/**"]
rules = { unvalidated-parse = "warn" }
```

Same-PR `keenrule:ignore` markers are flagged by `KEEN010` and stripped on diff scans (see [Suppressions and policy](#suppressions-and-policy)).

## KEEN_PLUGIN

<small>Default level: [`off`](configuration.md#plugins) (`error` when configured) · Check: `plugin:<name>` · Scope: diff & `--all` · Inline ignore: no · [ADR 0002](adr/0002-zero-dependency-rust-core-with-opt-in-plugins.md) · [View source](https://github.com/michaelbrewer/keenrule/blob/main/src/plugins.rs)</small>

**What it does**

Integrates opt-in external static analyzers (`[[plugins]]`) into Keenrule's canonical report, SARIF output, and Agent Fix Prompts under check name `plugin:<name>` and rule codes `KEEN_PLUGIN_<ruleId>` (or `KEEN_PLUGIN` when no rule ID is emitted, on process/execution failure, or on truncation). Runs in parallel on both diff and `--all` scans when configured; off by default.

**Why use plugins?**

- **Keeps the Rust core fast and zero-dependency:** Keenrule never bundles or auto-downloads third-party runtimes, while still letting teams plug in deep domain scanners they already audit and pin.
- **Unifies multi-tool diagnostics for agents and CI:** SARIF 2.1.0 and native JSON outputs are normalized into repo-relative file/line findings with deterministic ordering and remediation hints.
- **Contains plugin risk and noise:** plugins execute strictly **argv-only** (never via a shell, with `stdin` null) and cap output at **200 findings per plugin** so runaway tools cannot flood agent context or hang stdio.

**What it catches**

Keenrule ships **17 built-in presets** (run `keenrule languages` to list them) plus auto-detected **custom SARIF 2.1.0 / JSON** tools:

| Category | Built-in presets (languages / notes) |
| --- | --- |
| **Language linters (JSON)** | `ruff` (`python`), `oxlint` (`typescript`, `javascript`), `shellcheck` (`bash` — pass script paths in `args`), `hadolint` (any — defaults to `Dockerfile`), `sqruff` (`sql`). |
| **Language analyzers (SARIF)** | `golangci-lint` (`go`, v2 flags; override `args = ["run", "--out-format", "sarif"]` for v1), `phpstan` (`php`), `swiftlint` (`swift`), `pmd` (`java`), `detekt` (`kotlin`), `knip` (`typescript`, `javascript`, stdout). |
| **Security & IaC (SARIF)** | `trivy` (any), `zizmor` (any, `--offline`), `tflint` (`terraform`), `checkov` (any), `wiz` (`wizcli`, `terraform`). |
| **Duplication (SARIF via `{output_dir}`)** | `jscpd` (any — resolves `{output_dir}` to an isolated per-run temp directory, reads `jscpd-report.sarif`, and deletes the temp dir on exit without touching the repo). |
| **Custom plugins** | Any argv-only binary emitting SARIF 2.1.0 or supported JSON on stdout; non-JSON tools exiting non-zero emit one `KEEN_PLUGIN` error with a truncated output snippet. |

If a plugin returns more than **200** findings, Keenrule keeps the first 199 and appends one `KEEN_PLUGIN` truncation notice.

**What stays quiet**

- **Zero config:** no external plugin runs unless explicitly declared in `[[plugins]]`.
- **Untrusted MCP and LSP sessions:** both `keenrule mcp` and `keenrule lsp` skip `plugins` by default unless `KEENRULE_TRUST_PLUGINS=1` is set in the environment (see [integrations](integrations.md#mcp-and-lsp)).
- **Language filtering and CLI skip:** plugins with non-empty `languages` run only when a matching language is detected; `--skip plugins` disables all plugins for a CLI run.
- **Clean runs & Python deduplication:** tools exiting `0` with no findings stay quiet; configuring a Python tool such as `ruff` in `[[plugins]]` causes `KEEN017` to skip running that same tool twice.

**Examples**

```toml
# Built-in preset (omit command/args to use preset defaults)
[[plugins]]
name = "knip"

# Preset with custom args
[[plugins]]
name = "shellcheck"
args = ["--format=json", "scripts/deploy.sh"]

# Custom argv-only SARIF plugin
[[plugins]]
name = "semgrep"
command = "semgrep"
args = ["scan", "--config", "auto", "--sarif", "--quiet"]
languages = ["typescript", "python"]
```

**Configuration**

Each `[[plugins]]` entry supports `name` (required), `command` (optional; omit to resolve a built-in preset), `args` (optional array overriding preset args), and `languages` (optional language filter; empty runs on any repo). Control severity per plugin or rule ID in `[policy.rules]`:

```toml
[policy.rules]
"plugin:jscpd" = "warn"
"KEEN_PLUGIN_SC2086" = "warn"
```

Inline `keenrule:ignore` comments are not evaluated on plugin outputs—use the upstream tool's own suppression, `keenrule baseline`, or `[[policy.overrides]]`. On diff scans, removing a configured `[[plugins]]` entry from `.keenrule.toml` is flagged as a `KEEN010` error (`plugin-removed:<name>`).

## Suppressions and policy

- `keenrule:ignore` is honored locally by `KEEN006`, `KEEN007`, `KEEN008`, `KEEN011`, and line-scoped `KEEN020`–`KEEN025` checks (excluding `KEEN023` and `KEEN024` config diffs). Same-PR `keenrule:ignore` comments are flagged by `KEEN010` (`error` for `KEEN007`, `KEEN008`, and `KEEN011`; `warn` otherwise) and are stripped on diff scans for `KEEN007`, `KEEN008`, `KEEN011`, and line-scoped `KEEN020`–`KEEN025` so they cannot hide new findings.
- Per-rule `off` / `warn` / `error`, path overrides, and expiring waivers live in [configuration](configuration.md).
- `keenrule baseline` snapshots legacy findings so PRs block only new violations.
