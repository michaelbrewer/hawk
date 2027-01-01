---
title: Configuration
description: .keenrule.toml checks, ignores, policy overrides, frameworks, custom languages, and plugins.
---

# Configuration

Keenrule runs with zero config. `keenrule init` writes a starter `.keenrule.toml`. `keenrule init --detect` fills languages, monorepo roots, and installed plugins. Pass `--dry-run` to preview changes before writing, and `--agents-md` to opt into adding Keenrule guidance to `AGENTS.md`.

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
# Opt-in oversized-diff review flag (KEEN023). Off by default.
# diff_size = true
# max_diff_lines = 800
```

`KEEN017` invokes already-installed local analyzers and skips any tool that is not on `PATH`. It does not install Ruff or ty.

On diff scans, `KEEN010` evaluates this file against the base revision. A working-tree edit that disables a check (including `backend_exposure`, `agent_config`, `dependency_review`, or `KEEN020`–`KEEN025`), weakens policy defaults, raises `max_diff_lines`, adds an ignore, or adds a `[pretool].allow` entry is itself a finding, and the rest of the scan keeps the base policy.

## Policy, baselines, and waivers

```toml
[policy]
baseline_file = ".keenrule-baseline.json"

[policy.rules]
dead-code = "warn"
KEEN011 = "error"
KEEN012 = "warn"
KEEN013 = "error"
KEEN020 = "error"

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

Rules can be keyed by either rule code (`KEEN008`, `KEEN011`–`KEEN013`, `KEEN017`, `KEEN020`–`KEEN025`) or check name (`ci-supply-chain`, `backend-exposure`, `agent-config`, `dependency-review`, `python-analyzers`, `type-escape`, `swallowed-errors`, `over-mocking`, `diff-size`, `strictness-weakening`, `unvalidated-parse`). By default, critical `KEEN008` findings (including PR/MR-triggered `ci-terraform-auto-approve-pr`), high-risk `KEEN012` findings (`mcp-server-modified`, `permission-bypass`, `hooks-disabled`, `permission-deny-removed`, `sandbox-disabled`, `sandbox-weakened`), `KEEN013`, and critical `KEEN011` findings emit `error`, while ungated non-PR CI `terraform`/`tofu apply -auto-approve` (`KEEN008` `ci-terraform-auto-approve-ungated`), lower-risk `KEEN012` findings (`mcp-server-added`, `skill-added`, `skill-modified`, `auto-run`, `mcp-auto-enable`), Supabase missing-RLS / Firebase open-read / destructive-migration `KEEN011` findings, `KEEN017`, and `KEEN020`–`KEEN025` emit `warn` (`KEEN023` is off unless `diff_size = true`). You can escalate any of `KEEN008`, `KEEN011`, `KEEN012`, `KEEN017`, or `KEEN020`–`KEEN025` to `"error"` in `[policy.rules]` (same-PR `keenrule:ignore` comments cannot hide `KEEN008`, `KEEN011`, or `KEEN020`–`KEEN025` once promoted to `error`) or scope temporary waivers in `[[policy.overrides]]`.

1. Run `keenrule baseline` once to commit `.keenrule-baseline.json`.
2. On every PR, `keenrule check --base origin/main` blocks only new violations.
3. Waivers need a strict `YYYY-MM-DD` `expires` date.

## Pre-tool destructive-command guard

```toml
[pretool]
allow = ["git-force-with-lease", "supabase-db-reset"]
```

`keenrule hook-pretool` reads `[pretool].allow` from the repository's `.keenrule.toml` (walking up to the git root) so teams can opt out specific destructive-command rules (or `"all"`) without disabling the rest of the pre-tool guard. Inside a git repository, only entries already committed in `HEAD` and still present in the working tree take effect, so an agent cannot self-allow a destructive command in the same turn. Supported pre-tool rule IDs:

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

`KEEN010` flags newly added `[pretool].allow` entries in PR diffs (`pretool-allow-added:<rule>`) so an agent cannot self-whitelist destructive commands mid-PR. Commit intentional opt-outs on the base branch after human review.

## Frameworks and custom languages

```toml
[frameworks.python]
entrypoint_annotations = ["@my_app.task"]

[[custom_languages]]
# See `keenrule init` output and src/lang.rs for the full LanguageSpec shape.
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

Keenrule includes 17 built-in opt-in SARIF/JSON presets (see [rules](rules.md#keen_plugin)). `knip` emits SARIF on stdout; `jscpd` writes its SARIF report to an isolated temporary directory without modifying the repository.

Plugins execute argv-only, never through a shell. Treat `[[plugins]]` as a trust boundary when scanning untrusted repositories.

## Cache

Keenrule writes `.keenrule/cache.json`. Disable it with `--no-cache`. The cache is a local speedup, not an integrity attestation.
