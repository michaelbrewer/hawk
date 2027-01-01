# Sibling `ReadinessReport` Schema and Tier 0–3 Posture Model

`keenrule readiness` assesses static local repository prerequisites for safe AI coding agent workflows without touching PR-blocking `keenrule check` or agent `Stop`/`PreToolUse` hooks. It emits a sibling versioned `ReadinessReport` JSON schema (`schema_version = "1.0"`) and grades repositories into concrete prerequisite tiers (**Tier 0–3**) rather than a composite 0–100 score.

## Considered Options

- **Embed readiness results in `CheckReport` (`src/report.rs`):** Keeps a single JSON document, but forces a breaking schema change or optional-field bloat on `CheckReport` (ADR 0001) and blurs per-diff enforcement findings with static repository posture snapshots.
- **Run readiness checks inside `keenrule check` / `Stop` hooks:** Surfaces missing repo hygiene automatically on every PR, but traps coding agents in unfixable Stop-hook loops on legacy repositories that lack `CODEOWNERS`, strict compiler flags, or lockfiles, causing developers to disable Keenrule.
- **Compute a 0–100 composite SDLC maturity score:** Easy to chart, but hides critical blockers behind a single gameable number (for example, adding an empty `CLAUDE.md` raises the score while `.env` remains tracked in git or zero tests exist).
- **Poll GitHub/GitLab/AWS APIs from the CLI for branch protection and cloud posture:** Covers SCM and runtime controls directly, but breaks Keenrule's zero-dependency, offline core (ADR 0002), requires long-lived credentials on developer laptops, and crosses the open-core control-plane boundary (ADR 0004).

## Decision

1. **Sibling versioned schema (`ReadinessReport`, `schema_version = "1.0"`):** `keenrule readiness --format json` serializes `ReadinessReport` (`src/readiness.rs`) independently of `CheckReport` (`src/report.rs`), preserving ADR 0001 backward compatibility for existing CLI, SARIF, HTML dashboard, MCP, and `POST /v1/reports` consumers.
2. **Concrete prerequisite tiers (Tier 0–3):** Repositories advance sequentially from **Tier 0** (`Unsafe for Autonomous Agents`) through **Tier 3** (`Hardened Repo Posture`) only by meeting observable local prerequisites across 6 static pillars (`agent-containment`, `secret-state-hygiene`, `verification-loop`, `ci-gate-integrity`, `reproducibility`, and advisory stack-conditional `operational-signals`).
3. **Strictly non-blocking by default:** `keenrule readiness` exits `0` unless `--min-tier <0..3>` is explicitly passed as an onboarding gate, and never executes inside `keenrule check`, `keenrule hook-stop`, or `keenrule hook-pretool`.
4. **Explicit local boundary (`unverifiable_locally`):** Every human and JSON readiness report explicitly lists controls that cannot be proven statically from a checkout — SCM branch protection and required reviewers, developer `~/.claude/settings.json` and credential isolation, live cloud/AWS Well-Architected posture and IaC drift, and database PITR/backups or live rollback alarms. Those multi-layer signals belong in SCM/CSPM tools and Keenrule Cloud (ADR 0004).

## Consequences

- `CheckReport` (`schema_version = "1.0"`) stays untouched and focused strictly on actionable diff/repo guardrail findings.
- `keenrule readiness` runs offline in tens of milliseconds with zero new Cargo dependencies and zero raw source uploads.
- Future Keenrule Cloud posture ingestion can accept `ReadinessReport` alongside `CheckReport` and correlate static tiers with authoritative SCM and cloud runtime telemetry.
