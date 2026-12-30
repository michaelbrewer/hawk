---
title: Rules reference
description: Built-in Hawk guardrails HAWK001 through HAWK018, plus HAWK_PLUGIN findings from opt-in analyzers.
---

# Rules reference

Hawk ships built-in guardrails `HAWK001`–`HAWK010` and `HAWK014`–`HAWK018`. Codes `HAWK011`–`HAWK013` are reserved for builder-protection work that has not landed yet. Diff scans (`--base`, `--staged`, or the default `HEAD` comparison) are the intended PR workflow. Each finding includes a deterministic Agent Fix Prompt.

| Code | Check | What it catches |
| --- | --- | --- |
| `HAWK001` | `require-tests` | New or modified production files that lack matching test coverage, scoped per sub-project. Counts cross-language and sibling-workspace tests; ignores generated manifests and k6 load scripts. |
| `HAWK002` | `no-removed-tests` | Existing test cases deleted in the git diff. Renamed or retitled tests are not treated as deletions. |
| `HAWK003` | `no-removed-tests` | Test cases disabled or skipped (`.skip`, `@Ignore`, `#[ignore]`, `@pytest.mark.skip`). |
| `HAWK004` | `require-assertions` | Test functions with no real assertion calls. Assertion helpers propagate across files; Cypress `.contains(`, AVA `t.is`, and Go `Example` tests count. |
| `HAWK005` | `require-assertions` | Test functions that only contain tautological assertions such as `assert!(true)`. |
| `HAWK006` | `dead-code` | Unreferenced functions or symbols that are not framework entrypoints, tests, public library exports, React components/hooks, or template refs. |
| `HAWK007` | `no-secrets` | Hardcoded API keys, tokens, private keys, and DB connection strings. Values are redacted. |
| `HAWK008` | `ci-supply-chain` | Unpinned GitHub Actions, `pull_request_target` + head checkout, `run:` expression injection, `curl \| bash`, secret exfiltration, CI diff weakening, root or unpinned Dockerfiles, and privileged or wildcard-RBAC Kubernetes manifests. |
| `HAWK009` | `diff-coverage` | Changed executable lines below `--min-coverage` when `--coverage` points at LCOV, Cobertura XML, or JaCoCo XML. |
| `HAWK010` | `tamper-detection` | Diff-aware policy tampering: disabled checks, new ignores or waivers, baseline edits that hide findings in the same diff, new `hawk:ignore` suppressions, and removed or weakened Hawk hook/CI runners. |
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

Scans source plus `.env*`, YAML, JSON, TOML, and Dockerfiles. Findings redact the secret (`****` or a 4-character prefix plus `****`). `hawk:ignore` on the same line can suppress a finding locally; a newly added ignore is itself reported by `HAWK010`.

## HAWK008 — CI supply chain

Covers GitHub Actions, GitLab CI, Dockerfiles, and Kubernetes manifests. Pin third-party actions to a 40-character commit SHA and keep the tag as a trailing comment. Hawk's own workflows follow that rule. `hawk fix --pin-actions` rewrites mutable tags.

## HAWK009 — diff coverage

Optional. Pass an existing coverage report:

```bash
hawk check --base origin/main --coverage lcov.info --min-coverage 80
```

## HAWK010 — tamper detection

Diff scans evaluate checks, ignores, policy, frameworks, and baseline against the **base** revision so a working-tree weakening cannot hide the finding it targets. Working-tree policy cannot turn `HAWK010` off. Tightening policy is silent; weakenings are errors. After a weakened policy lands on the base branch, it becomes the next baseline. See [ADR 0007](adr/0007-base-revision-tamper-detection.md).

`HAWK010` watches Codex, Gemini, and Copilot hook files plus GitLab/Hawk CI templates, and flags newly added or renamed-away Hawk runners.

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

- `hawk:ignore` is honored by `HAWK006`, `HAWK007`, and `HAWK008` only.
- Per-rule `off` / `warn` / `error`, path overrides, and expiring waivers live in [configuration](configuration.md).
- `hawk baseline` snapshots legacy findings so PRs block only new violations.
