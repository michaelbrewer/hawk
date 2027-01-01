---
title: Quick start
description: Run the 60-second demo, scan a repository, and install agent hooks.
---

# Quick start

## 60-second demo

```bash
./scripts/demo.sh
```

The script creates a throwaway repo in `/tmp`, simulates an AI agent cutting corners across `KEEN001`–`KEEN008`, shows Keenrule catching every shortcut with Agent Fix Prompts, applies the fixes, and passes cleanly. Add `--dashboard keenrule-demo-report.html` to write the offline HTML report.

You can also step through all four lifecycle stages interactively on the [landing page](index.md#demo).

## Scan a repository

```bash
# PR workflow: diff-scoped check against main
keenrule check --base origin/main

# Working tree against HEAD
keenrule check

# Staged changes only (pre-commit)
keenrule check --staged

# Snapshot legacy debt so later PRs only block new findings
keenrule baseline

# Full repository scan plus offline dashboard
keenrule check --all --dashboard keenrule-report.html

# Canonical JSON or SARIF 2.1.0
keenrule check --format json
keenrule check --base origin/main --format sarif > keenrule.sarif

# Focus on builder protections or AI-slop rules on a PR diff
keenrule check --base origin/main --only no-secrets,backend-exposure,agent-config,dependency-review
keenrule check --base origin/main --only type-escape,swallowed-errors,over-mocking,strictness-weakening,unvalidated-parse
```

Open `keenrule-report.html` in a browser to filter findings and copy Agent Fix Prompts.

## First-time setup

```bash
keenrule init --detect --dry-run   # preview tailored .keenrule.toml without writing
keenrule init --detect             # non-interactive auto-detection
keenrule init --detect --agents-md # also append/update opt-in guidance in AGENTS.md
keenrule init --interactive        # guided wizard (previews before writing)
keenrule hooks install --target all
keenrule check --base origin/main
```

## Other everyday commands

```bash
keenrule readiness            # non-blocking Tier 0–3 repo readiness report
keenrule readiness --format json
keenrule readiness --min-tier 2
keenrule languages
keenrule mcp                  # read-only MCP stdio server
keenrule lsp                  # IDE diagnostics and quick-fixes
keenrule review-prompt --base origin/main  # cross-model review prompt with findings & blind spots
keenrule issues --max 5       # dry-run GitHub/Linear issue drafts
keenrule fix --pin-actions --dry-run
keenrule check --base origin/main --coverage lcov.info --min-coverage 80
```

Continue with the [rules reference](rules.md), [integrations](integrations.md), and [configuration](configuration.md).
