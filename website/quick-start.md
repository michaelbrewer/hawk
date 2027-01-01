---
title: Quick start
description: Run the 60-second demo, scan a repository, and install agent hooks.
---

# Quick start

## 60-second demo

```bash
./scripts/demo.sh
```

The script creates a throwaway repo in `/tmp`, simulates an AI agent cutting corners across `HAWK001`–`HAWK008`, shows Hawk catching every shortcut with Agent Fix Prompts, applies the fixes, and passes cleanly. Add `--dashboard hawk-demo-report.html` to write the offline HTML report.

The same walkthrough is on the [landing page](index.md#demo).

## Scan a repository

```bash
# PR workflow: diff-scoped check against main
hawk check --base origin/main

# Working tree against HEAD
hawk check

# Staged changes only (pre-commit)
hawk check --staged

# Snapshot legacy debt so later PRs only block new findings
hawk baseline

# Full repository scan plus offline dashboard
hawk check --all --dashboard hawk-report.html

# Canonical JSON or SARIF 2.1.0
hawk check --format json
hawk check --base origin/main --format sarif > hawk.sarif

# Focus on builder protections or AI-slop rules on a PR diff
hawk check --base origin/main --only no-secrets,backend-exposure,agent-config,dependency-review
hawk check --base origin/main --only type-escape,swallowed-errors,over-mocking,strictness-weakening,unvalidated-parse
```

Open `hawk-report.html` in a browser to filter findings and copy Agent Fix Prompts.

## First-time setup

```bash
hawk init --detect --dry-run   # preview tailored .hawk.toml without writing
hawk init --detect             # non-interactive auto-detection
hawk init --detect --agents-md # also append/update opt-in guidance in AGENTS.md
hawk init --interactive        # guided wizard (previews before writing)
hawk hooks install --target all
hawk check --base origin/main
```

## Other everyday commands

```bash
hawk readiness            # non-blocking Tier 0–3 repo readiness report
hawk readiness --format json
hawk readiness --min-tier 2
hawk languages
hawk mcp                  # read-only MCP stdio server
hawk lsp                  # IDE diagnostics and quick-fixes
hawk review-prompt --base origin/main  # cross-model review prompt with findings & blind spots
hawk issues --max 5       # dry-run GitHub/Linear issue drafts
hawk fix --pin-actions --dry-run
hawk check --base origin/main --coverage lcov.info --min-coverage 80
```

Continue with the [rules reference](rules.md), [integrations](integrations.md), and [configuration](configuration.md).
