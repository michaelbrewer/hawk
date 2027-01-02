---
title: Integrations
description: Agent hooks, Git pre-commit, GitHub Actions, GitLab CI, MCP, LSP, readiness posture, and issue queues.
---

# Integrations

Run `keenrule hooks install --target all`, or pick `antigravity`, `claude`, `cursor`, `grok`, `codex`, `gemini`, `copilot`, or `git`. Existing hook files are merged in place. Re-running install is idempotent. Older Keenrule entries that invoked plain `keenrule check` are upgraded to the enforcing adapters below.

Stop / AfterAgent adapters print the host continue payload and Keenrule fix prompts when findings remain. They fail open if `keenrule check` itself cannot run, and they honor each host's loop guard.

For cross-agent repository guidance in `AGENTS.md`, opt in with `keenrule init --agents-md` (or choose it in `keenrule init --interactive`, previewing first with `--dry-run`). Keenrule merges a delimited `<!-- keenrule-guardrail:start -->` block without overwriting existing instructions.

## Agent and Git hooks

- **Antigravity:** `.agents/hooks.json` (`Stop` hook running `keenrule hook-antigravity-stop`) + `.agents/rules/keenrule.md`. On failure the adapter returns `{"decision":"continue","reason":"..."}`. Currently uses `Stop` hooks only (destructive-command pre-tool guard tracked in Issue #18).
- **Claude Code:** `.claude/settings.json` (`Stop` hook running `keenrule hook-stop --agent claude` + `PreToolUse` hook with matcher `Bash|PowerShell` running `keenrule hook-pretool --agent claude`). Stop returns `{"decision":"block","reason":"..."}`; PreToolUse returns `ask` on destructive commands. Pass `--harden-claude` (with `--target claude` or `--target all`) to also idempotently merge baseline `permissions.deny` rules for `.env*`, `**/*.pem`, `**/*.key`, and `**/*.tfstate*` without overwriting existing settings.
- **Cursor:** `.cursor/hooks.json` (`stop` hook running `keenrule hook-stop --agent cursor` + `beforeShellExecution` hook running `keenrule hook-pretool --agent cursor`) + `.cursor/rules/keenrule.mdc`. Cursor continues only when `stop` prints a non-empty `followup_message`, and `beforeShellExecution` returns `ask` on destructive commands.
- **Grokbot / Grok CLI:** `.grok/hooks/keenrule.json` (`PreToolUse` with matcher `Bash|run_terminal_command` and `failClosed: true` running `keenrule hook-pretool --agent grok` + `Stop`) + `.grok/rules/keenrule.md`. The Terminal UI loads every `*.md` in `.grok/rules/`; a compatibility copy is also written to `.grok/keenrule-agent.md`. Trust the folder with `/hooks-trust` before project hooks run. In the Grok Terminal UI only `PreToolUse` and `UserPromptSubmit` can gate, and `Stop` stdout is ignored, so Keenrule denies destructive commands and denies `git commit` / `git push` on `PreToolUse` when the working-tree `keenrule check` fails. Agents Window / Grok Build desktop also get a Cursor-style `stop` hook in `.cursor/hooks.json`.
- **OpenAI Codex:** `.codex/hooks.json` (`Stop` hook running `keenrule hook-stop --agent codex` + `PreToolUse` hook with matcher `Bash|shell|exec_command` running `keenrule hook-pretool --agent codex`, returning `deny` on destructive commands). Review and trust the hook with `/hooks` before Codex will run it.
- **Gemini CLI:** `.gemini/settings.json` (`AfterAgent` hook running `keenrule hook-stop --agent gemini` + `BeforeTool` hook with matcher `run_shell_command|Shell` running `keenrule hook-pretool --agent gemini`, returning `deny` on destructive commands). On failure `AfterAgent` returns `{"decision":"deny","reason":"..."}`. Gemini ignores project hooks until the folder is trusted (`GEMINI_CLI_TRUST_WORKSPACE=true` or the interactive trust prompt).
- **GitHub Copilot coding agent / CLI:** `.github/hooks/keenrule.json` (`sessionStart` installs a checksum-verified Keenrule binary when missing; `preToolUse` runs `keenrule hook-pretool --agent copilot`, returning `ask` on destructive commands; `agentStop` runs `keenrule hook-stop --agent copilot`), Keenrule rules appended to `.github/copilot-instructions.md`, and `.github/workflows/copilot-setup-steps.yml` when that file is not already present.
- **Git:** `.git/hooks/pre-commit` (`keenrule check --staged`)

## Destructive-command pre-tool guard

`keenrule hook-pretool --agent <host>` intercepts dangerous shell commands before execution. Because host hook protocols differ on whether `ask` is enforced or silently ignored, Keenrule splits the 6 supported hosts explicitly:

| Decision | Hosts & hook wiring |
| --- | --- |
| **`ask`** (interactive prompt) | **Claude Code** (`PreToolUse`, matcher `Bash\|PowerShell`), **Cursor** (`beforeShellExecution`), **GitHub Copilot** (`preToolUse`) |
| **`deny`** (fail closed) | **Grok CLI** (`PreToolUse`, matcher `Bash\|run_terminal_command`, `failClosed: true`), **OpenAI Codex** (`PreToolUse`, matcher `Bash\|shell\|exec_command`), **Gemini CLI** (`BeforeTool`, matcher `run_shell_command\|Shell`) |

Hosts whose hook contract only guarantees `deny` never emit `ask`, so an unrecognized decision cannot fail open. **Antigravity** currently uses `Stop` hooks only (destructive-command guard tracked in Issue #18).

Caught destructive commands (and their `.keenrule.toml` `[pretool]` rule IDs):

- `recursive-delete`: recursive deletes escaping the project root (`rm -rf /`, `rm -rf ~`, `rm -rf ..`, absolute paths outside the workspace, and PowerShell `Remove-Item -Recurse` targeting root, home, or parent paths)
- `git-reset-hard`: `git reset --hard`
- `git-clean`: `git clean -f` (and other `git clean` deletions)
- `git-force-push`: `git push --force`, `-f`, or `+ref` (including when combined with `--force-with-lease`)
- `git-force-with-lease`: `git push --force-with-lease` / `--force-if-includes` without raw `--force`, `-f`, or `+ref`
- `schema-reset`: `prisma` (`prisma migrate reset`, `prisma db push --force-reset` / `--accept-data-loss`) and `drizzle-kit` (`drizzle-kit push --force`) forced pushes/resets
- `schema-push`: unforced `prisma db push` and `drizzle-kit push` (excluding `--dry-run` and `--help`)
- `supabase-db-reset`: `supabase db reset`
- `supabase-db-push`: `supabase db push` targeting remote/linked databases (excluding `--local`, `--dry-run`, and `--help`)
- `drop-database`: `DROP DATABASE` / `DROP SCHEMA ... CASCADE` / `dropdb`
- `terraform-destroy`: `terraform destroy`, `tofu destroy`, `terraform apply -destroy`, and `tofu apply -destroy` (excluding `-help` / `--help`)
- `terraform-auto-approve`: `terraform`/`tofu apply -auto-approve` / `--auto-approve` and `destroy -auto-approve` (excluding `-help` / `--help`)
- `kubectl-delete-namespace`: `kubectl delete namespace|namespaces|ns <name>` and `kubectl delete ns/<name>` / `namespace/<name>` (excluding `--dry-run=client|server` and `--help`)
- `kubectl-delete-all`: `kubectl delete ... --all` (safe single-resource deletes such as `kubectl delete pod my-pod`, `--dry-run=client|server`, and `--help` stay allowed)

Teams that routinely use specific commands (for example, lease-checked force pushes or local Supabase resets) can opt out individual rule IDs in `.keenrule.toml`:

```toml
[pretool]
allow = ["git-force-with-lease", "supabase-db-reset"]
```

All pre-tool rule IDs: `recursive-delete`, `git-reset-hard`, `git-clean`, `git-force-push`, `git-force-with-lease`, `schema-reset`, `schema-push`, `supabase-db-reset`, `supabase-db-push`, `drop-database`, `terraform-destroy`, `terraform-auto-approve`, `kubectl-delete-namespace`, `kubectl-delete-all` (plus `"all"`). Matching is case-insensitive, and allowing one rule still checks any remaining commands in a shell chain.

`keenrule hook-pretool` is a pattern-matching guardrail, not a sandbox: obfuscated commands can still run, and hosts without a blocking pre-tool hook are unprotected. Removing `keenrule hook-pretool` from watched hook files or adding new `[pretool].allow` entries in PR diffs is flagged by `KEEN010`.

## GitHub Actions

```yaml
- name: Run Keenrule PR Guardrails
  uses: michaelbrewer/keenrule@ddbb8f8c4e44e03cbe6a561cfde94510ab4593bb # v0.6.3
  with:
    upload-sarif: true
```

The Action runs `keenrule check --base <pr-base>`, which enforces `KEEN010`. Pin third-party actions to a 40-character SHA.

### Optional check for tests missing at runtime

A test can stay in the source tree but disappear from a run. For example, a
different pytest selection can replace one passing case with another. Both
runs are green and the total is unchanged. Compare the two JUnit reports in
addition to the static checks.

If your CI already produces complete reports, put both files in the workspace
of a separate, read-only Linux job with Python 3.12. Use the same runner,
selection and shard set on both revisions. This optional step compares
`(classname, name)` pairs without running the tests or uploading the reports.

```yaml
- name: Compare JUnit identities
  uses: AryanSaini26/CodeTrials/action/junit@41efa9c139c74dcb183ea7e487b500ddd6ab064e
  with:
    baseline: reports/base.xml
    candidate: reports/head.xml
    enforce: 'false'
```

Inspect the job summary. Replacing one passing case gives one removal, one
addition and one lost clean pass. A rename can look the same. An invalid
report needs investigation. Stable names cannot show whether an assertion
weakened. Keep both original test jobs required, since a failed process can
still leave a passing XML file. This example changes no Keenrule defaults.

## GitLab CI

Copy [`templates/keenrule.gitlab-ci.yml`](https://github.com/michaelbrewer/keenrule/blob/main/templates/keenrule.gitlab-ci.yml) into your pipeline, or include it remotely:

```yaml
include:
  - remote: https://raw.githubusercontent.com/michaelbrewer/keenrule/main/templates/keenrule.gitlab-ci.yml
```

The same job is packaged as a GitLab CI/CD component in [`templates/keenrule.yml`](https://github.com/michaelbrewer/keenrule/blob/main/templates/keenrule.yml). Use the remote include from this GitHub repository until the component is published to a GitLab instance.

## MCP and LSP

```bash
keenrule mcp
keenrule lsp
```

`keenrule mcp` is a read-only newline-delimited JSON-RPC 2.0 stdio server exposing `keenrule_check`, `keenrule_languages`, and `keenrule_review_prompt` (which generates a cross-model review prompt with diff metadata, findings, and unjudged blind spots). Baselining stays a human CLI action. Workspace plugins stay disabled unless `KEENRULE_TRUST_PLUGINS=1`.

`keenrule lsp` publishes diagnostics on open/change/save and offers `WorkspaceEdit` quick-fixes. Editor setup lives in [`editors/vscode/`](https://github.com/michaelbrewer/keenrule/blob/main/editors/vscode/README.md).

## Repository readiness

```bash
keenrule readiness
keenrule readiness --format json
keenrule readiness --min-tier 2
```

`keenrule readiness` runs offline and assesses static local repository posture for safe AI coding agent workflows across 6 pillars (`agent-containment`, `secret-state-hygiene`, `verification-loop`, `ci-gate-integrity`, `reproducibility`, and stack-conditional `operational-signals`), grading repositories into concrete prerequisite tiers (**Tier 0** through **Tier 3**).

- **Strictly non-blocking by default:** exits `0` unless you pass `--min-tier <0..3>` as an explicit onboarding gate, and never runs inside `keenrule check`, `keenrule hook-stop`, or `keenrule hook-pretool`.
- **Honest local boundary:** emits a sibling versioned `ReadinessReport` JSON schema (`schema_version: "1.0"`, leaving `CheckReport` unchanged) and explicitly lists controls that cannot be verified locally (SCM branch protection / required reviewers, developer `~/.claude/settings.json`, live cloud / AWS Well-Architected posture, and DB backups / rollback alarms).

## Issue queues

```bash
keenrule issues --max 5
keenrule issues --format json
keenrule issues --provider github --create
keenrule issues --provider linear --team <TEAM_ID> --create
```

Drafts are deduplicated with `<!-- keenrule-issue-key: ... -->`. GitHub uses the `gh` CLI. Linear uses `LINEAR_API_KEY`.
