# Base-Revision Tamper Detection for Agent-Edited Policy

Keenrule reads enforcement policy from files an AI coding agent can edit: `.keenrule.toml`, `.keenrule-baseline.json`, inline `keenrule:ignore` comments, and the hook/CI files that invoke `keenrule check`. Diff-aware `KEEN010` (`tamper-detection`) flags weakenings of those files and evaluates the rest of the scan against the **base revision's** policy so a working-tree edit cannot hide the finding it is trying to suppress.

## Considered Options

- **Trust the working-tree `.keenrule.toml`:** Matches today's local UX, but an agent can set `no_secrets = false`, add ignores/waivers, or turn `KEEN010` off and make the scan pass.
- **Require an out-of-repo locked policy file:** Stronger, but breaks Keenrule's zero-config, repo-local workflow and duplicates the commercial control-plane boundary in ADR 0004.

## Consequences

- On git diff scans (`--base` / `--staged` / default `HEAD`), checks stay enabled if the base revision enabled them, new `ignore` entries do not take effect, policy levels use the stricter of base vs working tree, and baseline entries added for findings in changed files do not suppress.
- `KEEN010` findings cannot be turned off, downgraded, or baselined by the working-tree policy. Only the **base** revision's `[policy.rules] KEEN010` / `tamper-detection` level is honored, plus the operator CLI flags `--skip tamper-detection` and `--only`.
- Legitimate human weakenings (disable a noisy check, add a waiver, snapshot a baseline) still work, but they surface as reviewable `KEEN010` findings on the PR that introduces them. After merge, the new policy is the next base.
- A local CLI cannot stop `git commit --no-verify`, skipped hooks, or a runner that never invokes Keenrule. The GitHub Action enforces `KEEN010` because it runs `keenrule check --base <pr base>` from the Action definition, not from the workflow file the agent just edited.
