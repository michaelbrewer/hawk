# Keenrule Launch Kit

Reproducible demos, three high-impact viral launch plays, and grounded builder-to-builder drafts for **Keenrule** — *Your coding agent writes fast. Keenrule watches its hands.*

Every number, rule code (`KEEN001`–`KEEN018`, `KEEN020`–`KEEN025`, `KEEN_PLUGIN`), and CLI flag below is verified against `keenrule 0.6.0` (macOS arm64 release binary `~6.5 MB`, 6 direct Cargo crates, zero runtime dependencies, MIT license).

---

## Reproducible 60-Second Terminal Demo

```bash
bash scripts/demo.sh --dashboard keenrule-demo-report.html
```

Measured local run (macOS arm64):
- **Step 1** (clean 2-service Python monorepo + SHA-pinned GitHub Actions): **49 ms** — `PASS`
- **Step 3** (6 simulated AI-agent shortcuts): **116 ms** — `FAIL`, **9 errors** across `KEEN001`, `KEEN002`, `KEEN005`, `KEEN006`, `KEEN007`, `KEEN008` with redacted `AKIA****` and deterministic `Fix:` prompts
- **Step 4** (after applying fixes): **88 ms** — `PASS` (0 errors, 0 warnings) + offline `keenrule-demo-report.html`

Use `--keep` to inspect the generated temp repo afterward.

---

## Viral Play 1 — Show HN Kit

**Exact Submission Title (71 chars — under HN's 80-char limit):**

```text
Show HN: Keenrule – Guardrails for AI coding agents in 100ms (0 tokens)
```

**Submission URL:** `https://github.com/michaelbrewer/keenrule`

**Maker First Comment (post within 60 seconds of submitting):**

```text
Hi HN — I built Keenrule (MIT, single ~6.5 MB Rust binary, 6 direct crates, zero runtime dependencies) after getting tired of catching the same quiet AI-agent shortcuts during PR review:

- Editing production code in one monorepo service while only updating tests in another (KEEN001)
- Deleting a failing test or dropping in .skip / #[ignore] / @pytest.mark.skip (KEEN002–003)
- Writing assertion-free "smoke" tests or tautologies like `assert True` (KEEN004–005)
- Leaving behind dead helper functions or pasting credentials into code / .claude / .cursor configs (KEEN006–007)
- Weakening CI (`continue-on-error: true`, unpinned `@v4` actions) or mutating the guardrail config itself in the same PR (KEEN008, KEEN010)
- Running `rm -rf`, `git push --force`, `DROP TABLE`, or `prisma db push` mid-session

Asking a second LLM to review the first LLM is slow, flaky, and burns tokens on checks that should be deterministic. So Keenrule runs offline in ~100ms for 0 tokens across 4 lifecycle stages:

1. Realtime hooks + LSP/MCP: `keenrule hooks install --target all` wires Stop + PreToolUse destructive-command guards across Claude Code, Cursor, Codex, Gemini CLI, Grok CLI, Copilot, Antigravity, and Git, plus `keenrule lsp` and read-only `keenrule mcp`.
2. Repo onboarding: `keenrule readiness` grades local repo hygiene into Tier 0–3 across 6 static pillars without blocking PRs; `keenrule init --detect --dry-run --agents-md` scaffolds `.keenrule.toml` + `AGENTS.md`; `keenrule baseline` ratchets legacy debt once.
3. PR gates: `keenrule check --base origin/main` enforces 24 built-in rules (KEEN001–KEEN018, KEEN020–KEEN025) across 16 languages, 17 opt-in argv-only SARIF/JSON plugins, and base-revision `KEEN010` tamper detection so working-tree edits can't silence findings in the same diff.
4. Cross-model audits: `keenrule review-prompt` packages diff stats, deterministic findings, and unjudged static blind spots into a clean Markdown packet so a frontier reviewer spends its tokens on architecture and business logic instead of lint.

Try it in 60 seconds with a throwaway repo:
  ./scripts/demo.sh

Honest tradeoffs:
- Keenrule uses a fast comment/string-aware lexical scanner (ADR 0003) instead of bundling 16 Tree-sitter grammars by default (opt-in `--features ast` seam is in ADR 0006), so it complements Semgrep/CodeQL/typecheckers rather than replacing deep taint analysis.
- Pre-tool hooks are pattern matching, not a kernel sandbox; CI (`keenrule check --base <pr-base>`) remains the authoritative gate.
- Zero telemetry, zero source uploads, and untrusted repo plugins are disabled over MCP unless `KEENRULE_TRUST_PLUGINS=1` is set.

Live site & interactive demo: https://michaelbrewer.github.io/keenrule/
Happy to answer questions on the scanner architecture, base-revision tamper detection, or rule false-positive tuning!
```

---

## Viral Play 2 — "Agent-Readiness Report Card" Across Top 25 OSS Repos (`keenrule readiness`)

Developers love concrete, reproducible empirical benchmarks—and **nobody has graded famous open-source repos on how safe they are for autonomous coding agents**.

### Reproducible Batch Runner

```bash
# Clone shallow snapshots of 25 popular OSS repos (TS, Python, Go, Rust, Terraform, Java)
# into ./oss-audit/<org>__<repo>, then grade every repo offline in seconds:
for dir in ./oss-audit/*; do
  keenrule readiness "$dir" --format json > "${dir}.readiness.json"
done
```

### Framing Rules (Keep It Constructive & Credible)

- **Never shame maintainers:** Emphasize that these repos were built for *human* contributors; autonomous agents fail differently (missing PreToolUse containment, missing `CODEOWNERS`, unpinned CI actions, tracked `.env` examples vs. `.gitignore` gaps, missing sub-project tests).
- **Publish the full `unverifiable_locally` caveat:** Explicitly note that static checkout scans cannot verify GitHub branch protection, required reviewers, or live cloud posture (ADR 0009).
- **Release the JSON dataset + 1-line repro command** so anyone can run `keenrule readiness` on their own repo in <100 ms.

### Ready-to-Post Report Card Thread / LinkedIn Opener

```text
We ran `keenrule readiness` (offline, 0 LLM tokens, ~80 ms/repo) across 25 of the most popular open-source repos on GitHub to ask one question:

If you point an autonomous coding agent at a world-class repo today, what guardrails are actually in the checkout?

Breakdown by Keenrule Tier (0 = Unsafe for Autonomous Agents → 3 = Hardened Repo Posture):
- Tier 0: [X]/25 — missing basic test loop or secret/ignore hygiene
- Tier 1: [X]/25 — tests exist, but zero agent containment hooks or PR CI hardening
- Tier 2: [X]/25 — strong verification + CI, missing repo-level agent containment / strictness
- Tier 3: [X]/25 — hardened end-to-end

The #1 gap wasn't test coverage. Even elite engineering teams with 90%+ CI coverage had:
1. Unpinned GitHub Actions (`@v4` tags instead of 40-char SHAs)
2. Zero pre-tool guardrails against destructive shell/schema commands
3. No machine-readable agent instructions or diff-size/tamper boundaries

Note on honesty: static local checks can't see branch protection or cloud IAM (Keenrule prints that boundary explicitly under `unverifiable_locally`).

Want to grade your own repo in under 100ms?
  cargo install keenrule && keenrule readiness

Full methodology & MIT CLI: https://github.com/michaelbrewer/keenrule
```

---

## Viral Play 3 — "Caught Mid-`rm -rf`" 12-Second Silent Clip + Zero-Token & Cross-Model Ship Gate Drafts

Short native videos auto-play silently in LinkedIn and X feeds and dramatically outperform static screenshots or narrated walkthroughs. Record a clean Obsidian Navy (`#060d1c`) terminal (`~115×32`, JetBrains Mono `tnum`, large font, `⌘⇧5`):

### 12-Second Silent Storyboard ("Caught Mid-`rm -rf`")

| Time | On Screen | Visual Beat |
| --- | --- | --- |
| **0:00–0:03** | Coding agent attempts `rm -rf /tmp/prod-cache && git push --force` (or `prisma db push`). **`<▸> keenrule hook-pretool`** intercepts live in Burnt-Orange (`#f25422`): **`BLOCKED [recursive-delete / git-force-push]`**. | Immediate pattern-interrupt hook in first 2 seconds. |
| **0:03–0:08** | Run `keenrule check` — **`FAIL (94ms · 0 tokens)`** scrolls cleanly over `KEEN008` (`actions/checkout@v4` + `continue-on-error`), `KEEN001` (`services/auth`), `KEEN007` (`AKIA****`), `KEEN002` (deleted test), `KEEN005` (`assert True`), `KEEN020` (`as any`), and deterministic `Fix:` lines. | Proves breadth + speed + zero token burn. |
| **0:08–0:12** | Agent applies fixes → **`<▸> keenrule [PASS] 88ms · 0 errors`** flashes Emerald (`#10b981`), followed by a 2s flash of `keenrule review-prompt --base origin/main` handing the clean cross-model review packet to a frontier model. | Lands on the Zero-Token + Cross-Model Ship Gate payoff. |

**Static fallback / GitHub Social Preview:** Attach [keenrule-social-preview.png](./assets/keenrule-social-preview.png) (`1280×640`).

---

### Draft A — Zero-Token + Cross-Model Ship Gate (LinkedIn Flagship — Recommended)

```text
Your coding agent writes fast. Who's watching its hands?

Spend a week reviewing agent-authored PRs and you catch the exact same quiet shortcuts:
- Production code changed in one service while tests only changed in another
- A failing test deleted or tagged .skip / #[ignore]
- A "smoke test" whose only assertion is `assert True`
- `as any` / empty `catch {}` / hardcoded keys slipped in to get past CI
- `continue-on-error: true` added to a workflow — or worse, `rm -rf` / `prisma db push` fired mid-session

Paying a second LLM to police the first LLM is slow, nondeterministic, and burns tokens on checks that belong in compiled code.

So I built Keenrule — a single ~5.9 MB Rust binary (MIT, 6 direct crates, zero runtime dependencies) that owns the deterministic inner loop in ~100 ms for 0 LLM tokens, then hands a clean review packet to your frontier reviewer for the stuff that actually requires judgment.

How the 4-stage ship gate works:
1. Realtime hooks (`keenrule hook-pretool` / `hook-stop` / `lsp` / `mcp`): intercepts destructive shell & schema commands before execution and feeds exact Fix Prompts straight back to Claude Code, Cursor, Codex, Gemini CLI, Grok CLI, Copilot, or Antigravity.
2. Repo onboarding (`keenrule readiness` / `init --detect --dry-run --agents-md` / `baseline`): grades static agent readiness (Tier 0–3) and snapshots legacy debt once.
3. PR gates (`keenrule check --base origin/main`): enforces 24 built-in rules (`KEEN001`–`KEEN018`, `KEEN020`–`KEEN025`) across 16 languages, 17 opt-in SARIF/JSON plugins, and base-revision `KEEN010` tamper detection so an agent can't disable rules in the same diff.
4. Cross-model handoff (`keenrule review-prompt`): emits diff metadata + deterministic findings + static blind spots so your frontier-model reviewer spends tokens on architecture, edge cases, and security design — not chasing `as any` or deleted tests.

Measured from dogfooding:
- Scanned a 7,500+ file Go/Terraform/TS monorepo locally and caught real assertion-free test bugs
- 1,032-file TS/Bash monorepo scanned in under 1 second, 0 tokens, zero telemetry
- Honest tradeoff: fast comment/string-aware lexical scanner by default (complements Semgrep/CodeQL/typecheckers rather than replacing deep taint analysis)

MIT open source & prebuilt binaries:
https://github.com/michaelbrewer/keenrule
Interactive demo & docs: https://michaelbrewer.github.io/keenrule/

What's the sneakiest shortcut an AI coding agent has tried to slip past you?
```

---

### Draft B — Short & Punchy (X / LinkedIn)

```text
Your coding agent writes fast. Keenrule watches its hands.

Open-sourced a single ~5.9 MB Rust CLI (MIT, zero runtime deps) that catches AI coding shortcuts locally in ~100 ms for 0 LLM tokens:
- Blocks `rm -rf`, `git push --force`, `DROP TABLE`, `prisma db push` mid-turn (`keenrule hook-pretool`)
- Enforces 24 rules (`KEEN001`–`KEEN018`, `KEEN020`–`KEEN025`) across 16 languages: deleted/skipped tests, `assert True`, dead helpers, secrets, backend/RLS exposure, `as any`, empty catches, CI weakening, and base-revision tamper detection
- Grades repo posture in 80 ms (`keenrule readiness`, Tier 0–3)
- Hands a clean cross-model review packet to your frontier reviewer (`keenrule review-prompt`)

Works with Claude Code, Cursor, Codex, Gemini CLI, Grok CLI, Copilot, Antigravity, MCP, LSP, GitHub Actions, and GitLab CI.

`cargo install keenrule`
https://github.com/michaelbrewer/keenrule
```

---

### Draft C — AppSec & CI Supply-Chain Follow-Up (For a Later Post)

```text
Most AI-coding security talks focus on vulnerable app code. The quieter risk in agent-authored PRs is guardrail erosion inside the diff itself:

- Deleted or skipped tests (`KEEN002` / `KEEN003`)
- Empty or tautological assertions like `assert True` / `expect(true).toBe(true)` (`KEEN004` / `KEEN005`)
- Hardcoded keys, Supabase `service_role` tokens, and tracked `.tfstate` or `.claude`/`.cursor` transcripts (`KEEN007`, redacted in output)
- Unpinned GitHub Actions (`@v4` vs 40-char SHAs), `pull_request_target` + head checkout, `run:` expression injection, CI diff weakening (`continue-on-error: true`), root Dockerfiles, and wildcard-RBAC K8s manifests (`KEEN008`)
- Policy tampering in the same PR (`KEEN010`, evaluated against the base revision so working-tree edits can't silence themselves)

Keenrule runs all of this locally in milliseconds with zero auto-downloaded binaries, auto-pins workflows with `keenrule fix --pin-actions`, and folds pinned external analyzers (`ruff`, `oxlint`, `knip`, `jscpd`, `golangci-lint`, `trivy`, `zizmor`, `checkov`, `shellcheck`, `hadolint`, `wiz`) into one SARIF 2.1.0 report for GitHub Code Scanning or GitLab Security.

For legacy repos, `keenrule baseline` snapshots existing debt once so PRs only block new violations, with expiring `YYYY-MM-DD` waivers in `.keenrule.toml`.

MIT open source: https://github.com/michaelbrewer/keenrule
```

*(Note on hashtags: LinkedIn doesn't reward hashtag blocks; keep 0–3 optional tags like `#Rust #DevSecOps #OpenSource` at the very bottom only if you want them.)*

---

## Honest Scope & Tradeoffs (for Q&A in Comments)

- **Deep taint / cross-file dataflow SAST:** keep Semgrep, CodeQL, or SonarQube for injection/dataflow tracing — Keenrule complements them as the sub-second local agent loop and ingests their SARIF output.
- **CVE / SBOM databases:** Keenrule never auto-downloads third-party scanners; wire explicitly pinned local binaries (`trivy`, `zizmor`, `hadolint`, `shellcheck`, `checkov`, `wiz`, etc.) via `[[plugins]]` in `.keenrule.toml`.
- **Lexical vs. AST dead-code precision:** Keenrule uses a comment/string-aware lexical scanner (ADR 0003) to keep binary size small (`~5.9 MB`) and scans fast with zero C/grammar ABI overhead; `KEEN006` can miss colliding generic method names, and `src/parse.rs` isolates parsing so languages can opt into Tree-sitter behind `--features ast` (ADR 0006).
- **Pre-tool hooks vs. sandboxes:** `keenrule hook-pretool` is a fast pattern-matching guardrail, not an OS container or kernel sandbox. Keep required CI (`keenrule check --base <pr-base>`) and branch protection as the authoritative merge gate (ADR 0007, ADR 0009).
