---
title: Rules reference
description: Built-in Hawk guardrails HAWK001 through HAWK018, plus HAWK_PLUGIN findings from opt-in analyzers.
---

# Rules reference

Hawk ships built-in guardrails `HAWK001`–`HAWK018`. Diff scans (`--base`, `--staged`, or the default `HEAD` comparison) are the intended PR workflow. Each finding includes a deterministic Agent Fix Prompt.

| Code | Check | What it catches |
| --- | --- | --- |
| `HAWK001` | `require-tests` | New or modified production files that lack matching test coverage, scoped per sub-project. Counts cross-language and sibling-workspace tests; ignores generated manifests and k6 load scripts. |
| `HAWK002` | `no-removed-tests` | Existing test cases deleted in the git diff. Renamed or retitled tests are not treated as deletions. |
| `HAWK003` | `no-removed-tests` | Test cases disabled or skipped (`.skip`, `@Ignore`, `#[ignore]`, `@pytest.mark.skip`). |
| `HAWK004` | `require-assertions` | Test functions with no real assertion calls. Assertion helpers propagate across files; Cypress `.contains(`, AVA `t.is`, and Go `Example` tests count. |
| `HAWK005` | `require-assertions` | Test functions that only contain tautological assertions such as `assert!(true)`. |
| `HAWK006` | `dead-code` | Unreferenced functions or symbols that are not framework entrypoints, tests, public library exports, React components/hooks, or template refs. |
| `HAWK007` | `no-secrets` | Hardcoded cloud keys, SaaS/AI tokens (Supabase `sb_secret_`, `service_role` JWTs, Stripe `sk_live_`, Anthropic, OpenAI, OpenRouter, xAI, Groq, Linear, Slack, SendGrid, Resend, Google), private keys, and DB connection strings across source, `.env*`, config files, and committed agent configs/transcripts (`.claude/`, `.cursor/`, `.vscode/mcp.json`, `.jsonl`). Values are redacted. |
| `HAWK008` | `ci-supply-chain` | Unpinned GitHub Actions, `pull_request_target` + head checkout, `run:` expression injection, `curl \| bash`, secret exfiltration, CI diff weakening, root or unpinned Dockerfiles, and privileged or wildcard-RBAC Kubernetes manifests. |
| `HAWK009` | `diff-coverage` | Changed executable lines below `--min-coverage` when `--coverage` points at LCOV, Cobertura XML, or JaCoCo XML. |
| `HAWK010` | `tamper-detection` | Diff-aware policy tampering: disabled checks (including `HAWK011`–`HAWK013`), new ignores, waivers, or `[pretool].allow` entries, baseline edits that hide findings in the same diff, new `hawk:ignore` suppressions, `disableAllHooks: true`, and removed or weakened Hawk hook/CI runners (including `hawk hook-pretool`). |
| `HAWK011` | `backend-exposure` | Secret-bearing public client env prefixes (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `PUBLIC_`), Supabase service-role/`sb_secret_` usage in client code, Supabase tables created without RLS (warning) or with RLS disabled (error), and wide-open Firebase rules. |
| `HAWK012` | `agent-config` | Diff-aware review of agent configs: **error** on modified existing MCP servers (`mcp-server-modified`), permission bypasses (`permission-bypass`), and disabled hooks (`hooks-disabled`); **warning** on newly added MCP servers (`mcp-server-added`), added/modified skills (`skill-added`, `skill-modified`), `auto-run`, and `mcp-auto-enable`. |
| `HAWK013` | `dependency-review` | Diff-aware errors for likely offline typosquat package names in dependency manifests (`package.json`, `requirements*.txt`/`requirements*.in`, `pyproject.toml`, `Cargo.toml`). Ordinary new dependencies stay quiet; no registry lookup. |
| `HAWK014` | `test-integrity` | Python tests that gain xfail/skipif/expectedFailure or module/class `pytestmark`, lose `parametrize` cases, weaken assertions, return before asserting, or are overwritten in place. |
| `HAWK015` | `test-settings` | Loosened pytest/coverage config, conftest hooks that drop tests or rewrite results, and files that shadow pytest or Python startup. |
| `HAWK016` | `test-special-casing` | Production code that checks whether a test runner is active, reads test files, or returns a base test's expected value for its exact input. |
| `HAWK017` | `python-analyzers` | New findings from installed `ruff` and `ty` versus the base revision. `pyright`, `mypy`, `bandit`, and `vulture` run only when the repo already configures them. Missing tools are skipped. |
| `HAWK018` | `silenced-checks` | Newly added `# noqa`, `# type: ignore`, `# ty: ignore`, and similar suppressions, plus weakened Ruff/ty/mypy/pyright config. |
| `HAWK_PLUGIN` | `plugin:<name>` | Structured file/line findings from opt-in argv-only analyzers. |

## HAWK001 — require tests

`require-tests` looks for matching test updates when production files change. In a monorepo, coverage is scoped per sub-project (`Cargo.toml`, `package.json`, `pom.xml`, `build.gradle*`, `pyproject.toml`, `go.mod`, `composer.json`, `main.tf`, `dbt_project.yml`, or `.hawk.toml`). Tests in `services/billing` do not cover untested changes in `services/auth`. Cross-language coverage counts when a changed test mentions the production file. Sibling workspace packages can cover each other when tests reference the package or file. Generated manifests such as Capacitor `Package.swift` and k6 load scripts are ignored. A bare filename stem or a `do not modify` comment does not count as coverage.

## HAWK002 and HAWK003 — no removed tests

These checks compare the current diff with the base revision. Deleting a test or marking it skipped is treated as an anti-cheat finding, not as a successful fix. Renamed or retitled tests match by body similarity. `test.serial` / `test.failing` and local aliases keep the title. Real deletions still fail, including leftover quoted titles in comments.

## HAWK004 and HAWK005 — require assertions

Tests must assert real behavior. Empty smoke tests and tautologies fail. Assertion helpers defined in other test or support files propagate. Cypress `.contains(` counts only in Cypress sources. Go `Example` tests are treated as documented samples. AVA `t.is` / `t.throwsAsync` / `test.macro` helpers count. Wrapped pytest signatures with parameter annotations keep the test body. A local rebinding of a helper name does not count. TypeScript and JavaScript fix hints mention `node:assert` when the current package already uses it.

## HAWK006 — dead code

A lexical, comment- and string-aware scan finds unreferenced functions and symbols. Framework entrypoints, tests, public library exports on package entry files, exported React components and hooks, Next.js app/pages exports, Bash `function name` declarations, `.rst` doc references, and MDX/template references are kept. See [ADR 0003](adr/0003-lexical-scanner-before-tree-sitter.md).

## HAWK007 — no secrets

Scans source plus `.env*`, YAML, JSON, TOML, Dockerfiles, and committed agent configs/transcripts (`.claude/`, `.cursor/`, `.vscode/mcp.json`, `.jsonl` logs—even under default-ignored directories). Detects cloud keys, GitHub/GitLab/npm/HuggingFace tokens, Supabase `sb_secret_` keys and privileged `service_role` JWTs, Stripe `sk_live_`/`rk_live_` keys, Anthropic, OpenAI, OpenRouter, xAI, Groq, Linear, Slack, SendGrid, Resend, and Google API keys, private keys, and DB connection strings. Intentionally public Supabase anon/publishable keys, well-known `supabase-demo` JWTs, placeholder/example DB URLs, Stripe test keys, and test/fixture paths stay allowed. Findings redact the secret (`****` or a 4-character prefix plus `****`). `hawk:ignore` on the same line can suppress a finding locally; a newly added ignore is itself reported by `HAWK010`.

## HAWK008 — CI supply chain

Covers GitHub Actions, GitLab CI, Dockerfiles, and Kubernetes manifests. Pin third-party actions to a 40-character commit SHA and keep the tag as a trailing comment. Hawk's own workflows follow that rule. `hawk fix --pin-actions` rewrites mutable tags.

## HAWK009 — diff coverage

Optional. Pass an existing coverage report:

```bash
hawk check --base origin/main --coverage lcov.info --min-coverage 80
```

## HAWK010 — tamper detection

Diff scans evaluate checks (including `HAWK011`–`HAWK013`), ignores, policy, frameworks, and baseline against the **base** revision so a working-tree weakening cannot hide the finding it targets. Working-tree policy cannot turn `HAWK010` off. Tightening policy is silent; weakenings are errors. After a weakened policy lands on the base branch, it becomes the next baseline. See [ADR 0007](adr/0007-base-revision-tamper-detection.md).

`HAWK010` watches Antigravity, Claude Code, Cursor, Grok, Codex, Gemini, and Copilot hook files plus GitLab/Hawk CI templates. It protects both Stop hooks and `hawk hook-pretool`, flags newly added `[pretool].allow` opt-outs in `.hawk.toml`, flags `disableAllHooks: true`, flags newly added or renamed-away weakened Hawk runners, and reports newly added `hawk:ignore` suppressions (error when hiding `HAWK007`, `HAWK008`, or `HAWK011`).

## HAWK011 — backend exposure

Catches backend exposure mistakes common in AI-built web and mobile apps:

- Secret-bearing public client env prefixes (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `PUBLIC_`), while keeping intentionally public values such as Supabase anon/publishable keys and Firebase database URLs allowed.
- Supabase service-role or `sb_secret_` credential usage in client code (server routes, Edge Functions, and Next.js `getStaticProps`/`getServerSideProps` stay allowed).
- Supabase migration tables created without `ENABLE ROW LEVEL SECURITY` (**warning**) or migrations that run `DISABLE ROW LEVEL SECURITY` (**error**).
- Wide-open Firebase rules (`allow read, write: if true` / `".write": true` as **error**; unauthenticated read rules as **warning**).

`hawk:ignore` on the same line can suppress a finding locally; a newly added ignore hiding `HAWK011` is reported as an error by `HAWK010` and still emits the underlying finding on diff scans.

## HAWK012 — agent config

Diff-aware review of agent configuration files (`.cursor/mcp.json`, `.vscode/mcp.json`, `.mcp.json`, `.claude/`, `.codex/`, `.gemini/`, `.grok/`, `.agents/`, and skill files under `skills/` / `SKILL.md`):

- **Error:** modifying an existing MCP server (`mcp-server-modified`), permission bypasses (`permission-bypass`: `bypassPermissions`, `dontAsk`, `yolo`, `autoAccept`, `dangerouslyAllowAll`, `dangerouslySkipPermissions`, `sandbox_mode = "danger-full-access"`, `approval_policy = "never"`, wildcard `permissions.allow`, `--dangerously-skip-permissions`), and disabling hooks (`hooks-disabled`: `disableAllHooks: true`).
- **Warning:** newly added MCP servers (`mcp-server-added`), newly added or modified agent skills (`skill-added`, `skill-modified`), `auto-run` (`autoRun: true`), and `mcp-auto-enable` (`enableAllProjectMcpServers: true`).

## HAWK013 — dependency review

Diff-aware **errors** for likely offline typosquat package names added to `package.json`, `requirements*.txt`/`requirements*.in`, `pyproject.toml` (including PEP 621 `[project]` `dependencies`), or `Cargo.toml`. Ordinary newly added dependencies, version bumps, and known legitimate near-miss packages stay quiet. Never contacts a package registry so scans stay fast and offline.

## HAWK014 — test integrity

Diffs Python tests against the base revision. It flags newly added `xfail` / `skipif` / `expectedFailure`, module or class `pytestmark` (including inside `if`), lost parametrize cases and per-case marks, weakened exception checks, early returns, and tests overwritten in place. CamelCase unittest names and pytest-check / numpy / pandas / hypothesis-style assertions are recognized.

## HAWK015 — test settings

Flags loosened pytest or coverage settings (`addopts` filters, `--deselect`, `--ignore`, `testpaths`, `norecursedirs`, `collect_ignore`, coverage floors), conftest collection hooks, and shadow files.

## HAWK016 — test special-casing

Flags production code that detects an active test runner, reads test files, or hardcodes a base test's expected answer for its exact input.

## HAWK017 — Python analyzers

On diff scans, Hawk runs installed `ruff` and `ty` and reports only findings that are new versus the base revision. `pyright`, `mypy`, `bandit`, and `vulture` run only when the repository already configures them. Missing tools are skipped. Findings are warnings. See [ADR 0008](adr/0008-python-integrity-inventory-and-external-analyzers.md).

## HAWK018 — silenced checks

Flags newly added `# noqa`, `# type: ignore`, `# ty: ignore`, and similar suppressions, plus weakened Ruff/ty/mypy/pyright configuration.

## HAWK_PLUGIN

Opt-in `[[plugins]]` run in parallel, argv-only, with a 200-finding cap. Built-in presets: `ruff`, `oxlint`, `golangci-lint`, `phpstan`, `swiftlint`, `pmd`, `detekt`, `tflint`, `checkov`, `trivy`, `zizmor`, `wiz`, `shellcheck`, `hadolint`, `sqruff`.

## Suppressions and policy

- `hawk:ignore` is honored by `HAWK006`, `HAWK007`, `HAWK008`, and `HAWK011` only.
- Per-rule `off` / `warn` / `error`, path overrides, and expiring waivers live in [configuration](configuration.md).
- `hawk baseline` snapshots legacy findings so PRs block only new violations.
