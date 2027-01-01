---
title: Configuration
description: .hawk.toml checks, ignores, policy overrides, frameworks, custom languages, and plugins.
---

# Configuration

Hawk runs with zero config. `hawk init` writes a starter `.hawk.toml`. `hawk init --detect` fills languages, monorepo roots, and installed plugins. Pass `--dry-run` to preview changes before writing, and `--agents-md` to opt into adding Hawk guidance to `AGENTS.md`.

## Checks and ignores

```toml
ignore = [
  "generated/",
]

[checks]
require_tests = true
no_removed_tests = true
require_assertions = true
dead_code = true
no_secrets = true
ci_supply_chain = true
tamper_detection = true
backend_exposure = true
agent_config = true
dependency_review = true
test_integrity = true
test_settings = true
test_special_casing = true
python_analyzers = true
silenced_checks = true
type_escape = true
swallowed_errors = true
over_mocking = true
strictness_weakening = true
unvalidated_parse = true
# Opt-in oversized-diff review flag (HAWK023). Off by default.
# diff_size = true
# max_diff_lines = 800
```

`HAWK017` invokes already-installed local analyzers and skips any tool that is not on `PATH`. It does not install Ruff or ty.

On diff scans, `HAWK010` evaluates this file against the base revision. A working-tree edit that disables a check (including `backend_exposure`, `agent_config`, `dependency_review`, or `HAWK020`–`HAWK025`), weakens policy defaults, raises `max_diff_lines`, adds an ignore, or adds a `[pretool].allow` entry is itself a finding, and the rest of the scan keeps the base policy.

## Policy, baselines, and waivers

```toml
[policy]
baseline_file = ".hawk-baseline.json"

[policy.rules]
dead-code = "warn"
HAWK011 = "error"
HAWK012 = "warn"
HAWK013 = "error"
HAWK020 = "error"

[[policy.overrides]]
paths = ["legacy/**"]
owner = "platform-team"
reason = "JIRA-1234 legacy cleanup"
expires = "2027-06-01"
[policy.overrides.rules]
require-tests = "warn"
dead-code = "off"
backend-exposure = "warn"
```

Rules can be keyed by either rule code (`HAWK008`, `HAWK011`–`HAWK013`, `HAWK017`, `HAWK020`–`HAWK025`) or check name (`ci-supply-chain`, `backend-exposure`, `agent-config`, `dependency-review`, `python-analyzers`, `type-escape`, `swallowed-errors`, `over-mocking`, `diff-size`, `strictness-weakening`, `unvalidated-parse`). By default, critical `HAWK008` findings (including PR/MR-triggered `ci-terraform-auto-approve-pr`), high-risk `HAWK012` findings (`mcp-server-modified`, `permission-bypass`, `hooks-disabled`, `permission-deny-removed`, `sandbox-disabled`, `sandbox-weakened`), `HAWK013`, and critical `HAWK011` findings emit `error`, while ungated non-PR CI `terraform`/`tofu apply -auto-approve` (`HAWK008` `ci-terraform-auto-approve-ungated`), lower-risk `HAWK012` findings (`mcp-server-added`, `skill-added`, `skill-modified`, `auto-run`, `mcp-auto-enable`), Supabase missing-RLS / Firebase open-read / destructive-migration `HAWK011` findings, `HAWK017`, and `HAWK020`–`HAWK025` emit `warn` (`HAWK023` is off unless `diff_size = true`). You can escalate any of `HAWK008`, `HAWK011`, `HAWK012`, `HAWK017`, or `HAWK020`–`HAWK025` to `"error"` in `[policy.rules]` (same-PR `hawk:ignore` comments cannot hide `HAWK008`, `HAWK011`, or `HAWK020`–`HAWK025` once promoted to `error`) or scope temporary waivers in `[[policy.overrides]]`.

1. Run `hawk baseline` once to commit `.hawk-baseline.json`.
2. On every PR, `hawk check --base origin/main` blocks only new violations.
3. Waivers need a strict `YYYY-MM-DD` `expires` date.

## Pre-tool destructive-command guard

```toml
[pretool]
allow = ["git-force-with-lease", "supabase-db-reset"]
```

`hawk hook-pretool` reads `[pretool].allow` from the repository's `.hawk.toml` (walking up to the git root) so teams can opt out specific destructive-command rules (or `"all"`) without disabling the rest of the pre-tool guard. Inside a git repository, only entries already committed in `HEAD` and still present in the working tree take effect, so an agent cannot self-allow a destructive command in the same turn. Supported pre-tool rule IDs:

- `recursive-delete`
- `git-reset-hard`
- `git-clean`
- `git-force-push`
- `git-force-with-lease`
- `schema-reset`
- `schema-push`
- `supabase-db-reset`
- `supabase-db-push`
- `drop-database`
- `terraform-destroy`
- `terraform-auto-approve`
- `kubectl-delete-namespace`
- `kubectl-delete-all`

`HAWK010` flags newly added `[pretool].allow` entries in PR diffs (`pretool-allow-added:<rule>`) so an agent cannot self-whitelist destructive commands mid-PR. Commit intentional opt-outs on the base branch after human review.

## Frameworks and custom languages

```toml
[frameworks.python]
entrypoint_annotations = ["@my_app.task"]

[[custom_languages]]
# See `hawk init` output and src/lang.rs for the full LanguageSpec shape.
```

Built-in languages: TypeScript, JavaScript, Python, Java, Kotlin, C#, Go, Rust, PHP, C/C++, SQL (Postgres), Terraform (HCL), Swift, Ruby, Bash/Shell, and PowerShell.

## Plugins

```toml
[[plugins]]
name = "ruff"

[[plugins]]
name = "knip"

[[plugins]]
name = "jscpd"
```

Hawk includes 17 built-in opt-in SARIF/JSON presets (see [rules](rules.md#hawk_plugin)). `knip` emits SARIF on stdout; `jscpd` writes its SARIF report to an isolated temporary directory without modifying the repository.

Plugins execute argv-only, never through a shell. Treat `[[plugins]]` as a trust boundary when scanning untrusted repositories.

## Cache

Hawk writes `.hawk/cache.json`. Disable it with `--no-cache`. The cache is a local speedup, not an integrity attestation.
