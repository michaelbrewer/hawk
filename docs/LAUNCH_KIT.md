# Hawk Launch Kit

Reproducible terminal demo, 15-second LinkedIn clip guide, and grounded builder-to-builder posts for **Hawk** — *sub-second Rust guardrails that keep AI coding agents honest*.

Every number, rule code, and CLI flag below is verified against `hawk 0.3.0` (`main` pre-`v0.4.0`, macOS arm64 release binary `~5.9 MB`, 6 direct Cargo crates, zero runtime dependencies).

---

## Reproducible Demo Command

```bash
bash scripts/demo.sh --dashboard hawk-demo-report.html
```

Measured local run (`hawk 0.1.0`, macOS arm64):
- **Step 1** (clean 2-service Python monorepo + SHA-pinned GitHub Actions): **49 ms** — `PASS`
- **Step 3** (6 simulated AI-agent shortcuts): **116 ms** — `FAIL`, **9 errors** across `HAWK001`, `HAWK002`, `HAWK005`, `HAWK006`, `HAWK007`, `HAWK008` with redacted `AKIA****` and deterministic `Fix:` prompts
- **Step 4** (after applying fixes): **88 ms** — `PASS` (0 errors, 0 warnings) + offline `hawk-demo-report.html`

Use `--keep` to inspect the generated temp repo afterward.

---

## 15-Second Silent-Friendly LinkedIn Clip (`⌘⇧5`)

Short native videos auto-play silently in the LinkedIn feed and outperform static images or long narrated walkthroughs. Record a clean high-contrast terminal (`~120×34`, large font):

| Time | On Screen |
| --- | --- |
| **0:00–0:03** | Run `bash scripts/demo.sh` — **Step 1 PASS (`49ms`)** flashes green. |
| **0:03–0:10** | Hold on **Step 3 FAIL (`116ms`, 9 errors)** — scroll cleanly over `HAWK008` (`actions/checkout@v4` + `continue-on-error`), `HAWK001` (monorepo-scoped `services/auth`), `HAWK007` (`AKIA****`), `HAWK002` (deleted test), `HAWK005` (`assert True`), and the `Fix:` prompt lines. |
| **0:10–0:15** | Land on **Step 4 PASS (`88ms`, 0 errors, 0 warnings)** (optionally 2s flash of `hawk fix --pin-actions --dry-run` pinning `@v4` → 40-char SHA). |

**Static fallback / GitHub Social Preview:** Attach [hawk-social-preview.png](./assets/hawk-social-preview.png) (`1280×640`, built programmatically from real `scripts/demo.sh` output).

---

## Ready-to-Post LinkedIn Drafts

### Option 1 — Balanced builder post (recommended)

```text
Spend enough time reviewing AI-generated PRs and you start catching the same quiet shortcuts:

- Production code edited in one service while tests only changed in another
- A failing test deleted or marked .skip instead of fixed
- A new "smoke test" whose only assertion is assert True
- Dead helper functions left behind after retries
- A credential pasted inline to make a script pass
- A CI workflow edited to continue-on-error: true or left on an unpinned @v4 tag

Asking another LLM to police the first LLM is slow, noisy, and burns tokens on deterministic checks.

So I built Hawk — a single ~5.9 MB Rust binary (MIT, zero runtime dependencies) that catches those shortcuts locally in milliseconds and prints exact Agent Fix Prompts meant to be fed straight back to the coding agent.

What v0.3+ ships out of the box:
- HAWK001–HAWK018 & HAWK020–HAWK025 (24 built-in rules): monorepo-scoped require-tests, deleted/skipped test blocking, empty/tautological assertion checks, lexical dead-code detection, redacted secret scanning (including agent configs & transcripts), CI/Docker/K8s supply-chain + anti-weakening checks, LCOV/Cobertura/JaCoCo diff coverage, base-revision tamper detection, backend exposure & dependency typosquat guards, Python test integrity, and AI-slop guardrails
- Pre-tool destructive-command guard (`hawk hook-pretool`) blocking accidental `rm -rf`, `git push --force`, `DROP TABLE`, and ORM/Supabase schema pushes before execution
- 16 languages & IaC stacks (TS/JS, Python, Java, Kotlin, C#, Go, Rust, PHP, C/C++, SQL, Terraform, Swift, Ruby, Bash, PowerShell) + 17 opt-in parallel SARIF/JSON presets (ruff, oxlint, knip, jscpd, golangci-lint, trivy, zizmor, shellcheck, hadolint, and more)
- `hawk review-prompt` (CLI + MCP) to hand deterministic findings and blind spots to a cross-model reviewer, `hawk fix --pin-actions`, `hawk init --detect --dry-run --agents-md`, `hawk baseline`, offline HTML dashboard, read-only `hawk mcp`, native `hawk lsp`, and one-command hooks for Antigravity, Claude Code, Cursor, Grok CLI, Codex, Gemini CLI, Copilot, and Git

A few real details from dogfooding it:
- Scanned a 7,500+ file Go/Terraform/TS monorepo locally (`coder/coder` `HEAD~10` caught real assertion-free test bugs), a 1,032-file TypeScript/Bash monorepo in under 1 second, and my own Swift/Rust repos in under a second
- Strictly offline by default (no telemetry, untrusted repo plugins disabled in MCP/LSP unless explicitly opted in)
- Honest tradeoff: Hawk uses a fast comment/string-aware lexical scanner instead of heavy AST/taint engines (so it complements Semgrep/CodeQL/SonarQube rather than replacing them)

Open-sourced under MIT if anyone else wants faster guardrails for agent PRs:
https://github.com/michaelbrewer/hawk
Live overview & interactive demo: https://michaelbrewer.github.io/hawk/

What's the sneakiest shortcut an AI coding agent has tried to slip into your repo?
```

---

### Option 2 — Short & punchy

```text
Open-sourced a small Rust CLI I built to keep AI coding agents honest: Hawk (MIT, ~5.9 MB, zero runtime dependencies).

When an agent deletes a failing test, adds .skip, writes assert True, leaves dead helpers, hardcodes a key, slips in `as any` / empty catches, or weakens CI (continue-on-error: true / unpinned @v4 actions), Hawk catches it locally across 16 languages and prints exact Fix Prompts to send straight back to the agent.

Includes 24 built-in rules (HAWK001–HAWK018, HAWK020–HAWK025), pre-tool destructive-command hooks, diff-coverage (LCOV/Cobertura/JaCoCo), `hawk review-prompt`, `hawk fix --pin-actions`, baseline ratcheting, 17 opt-in SARIF/JSON plugin presets, read-only MCP, native LSP, and one-command hooks for Antigravity, Claude Code, Cursor, Grok CLI, Codex, Gemini CLI, Copilot, and Git.

Repo & prebuilt binaries: https://github.com/michaelbrewer/hawk
Overview: https://michaelbrewer.github.io/hawk/

What's one guardrail you refuse to let coding agents bypass?
```

---

### Option 3 — AppSec & CI Supply-Chain follow-up (for a later post)

```text
Most AI coding security conversations focus on vulnerable app code. The quieter risk in agent-authored PRs is guardrail erosion inside the diff itself:

- Deleted or skipped tests (HAWK002 / HAWK003)
- Empty or tautological assertions like assert True / expect(true).toBe(true) (HAWK004 / HAWK005)
- Hardcoded keys, tokens, and DB URIs in code, .env, YAML, or Dockerfiles (HAWK007, redacted in output)
- Unpinned GitHub Actions (@v4 instead of 40-char commit SHAs), pull_request_target + head checkout, run: expression injection, secret exfiltration, root Dockerfiles, privileged/wildcard-RBAC K8s manifests, and diff-aware CI weakening like continue-on-error: true or removed check steps (HAWK008)

Hawk runs these checks locally in milliseconds with zero auto-downloaded binaries, can auto-pin workflows with hawk fix --pin-actions, and ingests existing pinned analyzers (ruff, oxlint, golangci-lint, trivy, zizmor, checkov, shellcheck, hadolint, wiz) into one SARIF 2.1.0 report for GitHub Code Scanning or GitLab Security.

For legacy repos, hawk baseline snapshots existing debt once so PRs only block new violations, with expiring YYYY-MM-DD waivers in .hawk.toml.

MIT open source: https://github.com/michaelbrewer/hawk
```

*(Note on hashtags: LinkedIn doesn't reward hashtag blocks; keep 0–3 optional tags like `#Rust #DevSecOps #OpenSource` at the very bottom only if you want them.)*

---

## Honest Scope & Tradeoffs (for Q&A in comments)

- **Deep taint / cross-file dataflow SAST:** keep Semgrep, CodeQL, or SonarQube for injection/dataflow tracing — Hawk complements them as the sub-second local agent loop and ingests their SARIF output.
- **CVE / SBOM databases:** Hawk never auto-downloads third-party scanners; wire explicitly pinned local binaries (`trivy`, `zizmor`, `hadolint`, `shellcheck`, `checkov`, `wiz`, etc.) via `[[plugins]]` in `.hawk.toml`.
- **Lexical vs. AST dead-code precision:** Hawk uses a comment/string-aware lexical scanner (ADR 0003) to keep binary size small (`~5.9 MB`) and scans fast with zero C/grammar ABI overhead; `HAWK006` can miss colliding generic method names, and `src/parse.rs` isolates parsing so languages can opt into Tree-sitter behind `--features ast` (ADR 0006).
