# Hawk Launch Kit

Reproducible 60-second demo script, LinkedIn drafts, and competitive positioning for **Hawk** — *sub-second guardrails that keep AI coding agents honest*.

Every number, rule code, and CLI flag below matches the current repository (`hawk 0.1.0`, macOS arm64 release binary `4.4 MB` / `4,648,944` bytes).

## Quick-Start Demo Command

```bash
bash scripts/demo.sh --dashboard hawk-demo-report.html
```

Measured run on this repo (macOS, `hawk 0.1.0`):

- End-to-end wall time: **~0.58s** (creates a fresh `mktemp -d` git repo, runs 3 scans, writes a 39 KB offline HTML dashboard, and cleans up automatically)
- Step 1 (clean Python monorepo + SHA-pinned GitHub Actions): **54 ms** — `PASS`
- Step 3 (6 simulated AI-agent shortcuts): **115 ms** — `FAIL`, **9 errors** across `HAWK001`, `HAWK002`, `HAWK005`, `HAWK006`, `HAWK007`, `HAWK008` with copyable Agent Fix Prompts
- Step 4 (after applying fixes): **87 ms** — `PASS` (0 errors, 0 warnings)

Use `--keep` to inspect the generated temp repo afterward.

---

## 60-Second Video / GIF Demo Script

Record a clean terminal (140×38 or similar, high-contrast font) alongside a browser tab ready for `file://.../hawk-demo-report.html`.

| Time | On Screen | Narration / Caption |
| --- | --- | --- |
| **0:00–0:08** | Terminal title card or split screen showing `ls -lh $(which hawk)` (`4.4M`) and `hawk languages` (briefly) | "AI coding agents ship fast — and cut corners when tests fail. Hawk is a 4.4 MB, zero-dependency Rust CLI that stops them locally in milliseconds." |
| **0:08–0:20** | Run `bash scripts/demo.sh --dashboard hawk-demo-report.html`. Hold briefly on **Step 1 PASS (`54ms`)** and **Step 2** shortcut list. | "Here is a clean 2-service Python monorepo with SHA-pinned GitHub Actions. Now we simulate an agent skipping auth tests, deleting a billing test, adding `assert True`, leaving dead code, hardcoding an AWS key, and downgrading CI to `@v4` + `continue-on-error: true`." |
| **0:20–0:33** | Scroll/highlight **Step 3 FAIL (`115ms`, 9 errors)** — point at redacted `AKIA****` (`HAWK007`), `HAWK001` monorepo isolation (`services/auth`), `HAWK002`, `HAWK005`, `HAWK006`, `HAWK008`, and the exact **Fix:** prompt lines. | "In 115 milliseconds, Hawk catches all 6 shortcut classes with redacted secrets and deterministic Agent Fix Prompts you can feed straight back to the agent." |
| **0:33–0:41** | Pause on **Step 4 PASS (`87ms`, 0 errors, 0 warnings)**, then open `hawk-demo-report.html` in the browser and click a finding filter + copy prompt button. | "Once fixed, Hawk goes green in 87 ms — and `--dashboard` emits a self-contained offline HTML report with filters and one-click fix prompts. Zero code leaves your machine." |
| **0:41–0:51** | Quick terminal/editor cut: `hawk hooks install --target all` (or show `hawk mcp` exposing read-only `hawk_check` and `hawk_languages`) and `hawk lsp` diagnostics in VS Code/Cursor. | "Wire it straight into Antigravity, Claude Code, Cursor, Grok CLI, Git pre-commit, MCP (`hawk mcp`), or your editor via native LSP (`hawk lsp`)." |
| **0:51–1:00** | Open the local Hawk Cloud POC UI (`python3 cloud-poc/server.py` → `http://127.0.0.1:8787/`) showing org rollups, locked `.hawk.toml` policies, expiring waivers, and audit log. End on repo URL + `MIT` license line. | "The MIT CLI stays local and emits one versioned `CheckReport` JSON schema. Teams can optionally stream that JSON (`--upload`) to the separate Hawk Cloud control plane for locked policies, waiver approvals, and SOC 2/ISO evidence bundles." |

---

## 3 Ready-to-Post LinkedIn Drafts

### 1. Builder / Engineering Lead Angle

**Why I built a 4.4 MB Rust CLI to stop AI coding agents from cheating on tests**

Spend enough time reviewing AI-generated PRs and you start spotting the same shortcuts:

- Production code changed in one service while tests were only touched in another
- A failing test quietly deleted instead of fixed
- A brand-new "smoke test" whose only assertion is `assert True`
- Dead helper functions left behind after a third retry
- A credential pasted inline to make a local script run
- A CI workflow edited to `continue-on-error: true` or downgraded to an unpinned `@v4` tag

Reviewing for that by hand is exhausting, and asking another LLM to police the first LLM is slow, non-deterministic, and expensive.

So I built **Hawk** — a single 4.4 MB native Rust binary (MIT, zero runtime dependencies) that catches those shortcuts deterministically across 15 languages & IaC stacks (`HAWK001`–`HAWK008`) and emits exact fix prompts meant to be fed straight back to the coding agent.

In a reproducible 4-step demo (`scripts/demo.sh`):
- Clean 2-service Python monorepo + SHA-pinned workflow: **54 ms PASS**
- After simulating all 6 agent shortcuts: **115 ms FAIL** (9 errors, redacted `AKIA****`, monorepo-scoped `HAWK001`, diff-aware `HAWK008`)
- After fixes: **87 ms PASS**

It plugs into Antigravity, Claude Code, Cursor, Grok CLI, Git pre-commit (`hawk hooks install --target all`), MCP (`hawk mcp`), and editors via native LSP (`hawk lsp`).

No telemetry, no runtime setup, MIT licensed. What's the sneakiest shortcut an AI coding agent has tried to slip into your repo?

---

### 2. AppSec / CI Supply-Chain Angle

**Deterministic guardrails against AI slop and CI supply-chain drift (`HAWK001`–`HAWK008`)**

Most teams think about AI coding security in terms of vulnerable app code. The quieter risk is **guardrail erosion** inside the diff itself:

- `HAWK001` / `HAWK002` / `HAWK003` — untested prod edits (scoped per sub-project in monorepos), deleted tests, and newly added `.skip` / `@Disabled` / `#[ignore]`
- `HAWK004` / `HAWK005` — tests with zero real assertions or tautologies like `assert True` / `expect(true).toBe(true)`
- `HAWK006` — unreferenced dead helper functions
- `HAWK007` — hardcoded keys, tokens, private keys, and Postgres URLs (redacted as `AKIA****` in output)
- `HAWK008` — unpinned GitHub Actions (`@v4` instead of 40-char commit SHA), `pull_request_target` + head checkout, `run:` expression injection, secret exfiltration, diff-aware CI weakening (`continue-on-error: true`, `allow_failure: true`, or removed `hawk check` steps), root/unpinned Dockerfiles, and privileged/wildcard-RBAC Kubernetes manifests

Hawk keeps the core offline with zero auto-downloaded binaries. When you need deeper domain analysis (`ruff`, `oxlint`, `shellcheck`, `hadolint`, `trivy`, `zizmor`, `sqruff`, or any SARIF tool), you wire explicitly pinned local binaries via `[[plugins]]` in `.hawk.toml` and emit unified SARIF 2.1.0 (`--format sarif`) for GitHub Code Scanning or GitLab Security.

For legacy repos, `hawk baseline` snapshots existing debt once so PRs only block *new* violations, with expiring waivers (`expires = "YYYY-MM-DD"`) in `.hawk.toml`.

Transparency on tradeoffs: Hawk's v0.1 core uses a fast lexical comment/string-aware scanner rather than full Tree-sitter ASTs or taint analysis, so it complements—not replaces—deep SAST/CVE scanners. Its job is blocking obvious shortcuts and CI drift in milliseconds before review.

---

### 3. Token-Savings & Open-Core Architecture Angle

**Stop burning frontier LLM tokens on repo sweeps: millisecond local Rust guardrails + open-core control plane**

Sending an entire repository through an LLM just to check for dead functions, missing tests, tautological assertions, hardcoded keys, and unpinned GitHub Actions is burning frontier tokens on deterministic work.

On a 982-file monorepo benchmark, Hawk ran locally in **326 ms** for **0 LLM tokens** (an estimated **~1.46M input tokens saved** vs. sweeping those bytes through an LLM, computed conservatively at `bytes_scanned / 4`). On smaller repos and incremental diffs, checks finish in double-digit milliseconds.

The architecture stays deliberately boring around a single contract — a versioned **`CheckReport` JSON schema** (`schema_version: "1.0"`):

- **MIT open-source CLI (this repo):** local `hawk check`, `hawk baseline`, `hawk hooks`, `hawk issues`, `hawk mcp`, `hawk lsp`, SARIF 2.1.0 export, and a zero-dependency offline HTML dashboard (`--dashboard hawk-demo-report.html`). No telemetry; raw source code stays on the machine.
- **Separate closed-source control plane (`hawk-cloud`, prototyped in gitignored `cloud-poc/`):** ingests only `CheckReport` JSON via `POST /v1/reports` (`hawk check --upload <url>`) for org rollups, centralized locked `.hawk.toml` policies, expiring waiver approvals, immutable audit logs, and SOC 2 / ISO 27001 evidence exports.

Why MIT for the CLI instead of BSL/SSPL? Bottom-up adoption and security/legal review move with zero license friction, while the operational value—locked policies, approvals, audit trails, compliance evidence, and self-hosted packaging—lives cleanly in the separate control plane.

---

## Honest Competitive Positioning Table

| Dimension | **Hawk** | **SonarQube** | **Semgrep** | **Skylos** | **HexStrike AI** |
| --- | --- | --- | --- | --- | --- |
| **Primary job** | Deterministic local guardrails against AI-agent test cheating, secrets, dead code & CI drift | Full enterprise code quality, bugs, coverage, maintainability & SAST platform | Pattern-based SAST, custom security rules & taint/dataflow scanning | Python static analysis & CI PR gate for dead code, security & quality | Offensive security / pentesting MCP server orchestrating 150+ tools (`nmap`, `sqlmap`, `nuclei`, etc.) |
| **AI agent loop & fix prompts** | Built-in `Fix:` prompts, `hawk mcp`, `hawk lsp`, one-command hooks (Antigravity, Claude Code, Cursor, Grok CLI, Git), `hawk issues` | IDE plugin (SonarLint) + PR decoration; not built around agent-hook stop loops | Fast CLI + Autofix + MCP/agent integrations on commercial tiers | Used with AI coding assistants to catch dead code/test debt; `LibCST` interactive cleanup | Built specifically as an MCP tool orchestrator for red-team / authorized pentest agents |
| **Runtime & install footprint** | Single `4.4 MB` Rust binary (macOS arm64 release); zero mandatory runtimes or auto-downloads | JVM server + database + scanner CLI (or SonarCloud) | Python-packaged CLI / binary + cloud platform for org policies | `pip install skylos` (Python package) | Python MCP server + external security CLI tool suite |
| **Test anti-cheat (`HAWK001`–`HAWK005`)** | Native: monorepo-scoped `require-tests`, deleted/skipped tests, empty/tautological assertions across 15 stacks | Tracks line/branch coverage & code smells; not diff-aware deleted/tautological-test stop hooks | Possible with custom rules, not its core built-in workflow | Focuses on dead code/security/quality gates (including pytest fixture awareness) | Out of scope (offensive testing, not commit-time test guardrails) |
| **CI supply-chain & secrets (`HAWK007`–`HAWK008`)** | Native GitHub Actions, GitLab CI, Dockerfile & K8s checks + diff-aware anti-weakening (`continue-on-error: true`, removed `hawk check`) + redacted secrets | Broad SAST/IaC/secrets on higher editions | Strong Semgrep Supply Chain / Secrets / CI rules (stronger rule ecosystem) | Security & secret checks focused primarily around Python projects | Out of scope (active target scanning/exploitation) |
| **Parsing & analysis depth** | **Honest limit:** lexical comment/string-aware scanner (ADR 0003) — fast (~326 ms / 982 files), but `HAWK006` can miss colliding symbol names and relies on entrypoint lists; no taint/dataflow or built-in CVE DB (uses opt-in `[[plugins]]`) | Deep AST, cross-file dataflow, taint & coverage reporting (stronger semantic depth) | Deep AST + cross-file taint/dataflow in Semgrep Pro (stronger security depth) | Cross-module Python reference graph + optional `--trace` runtime tracking + `LibCST` edits (deeper Python dead-code precision, narrower language breadth) | Orchestrates live external scanners rather than static AST parsing |
| **Licensing & open-core seam** | MIT CLI + separate closed-source `hawk-cloud` via `CheckReport` JSON (`POST /v1/reports`) | LGPL Community Build + commercial Enterprise/Cloud | LGPL/OSS engine + commercial Semgrep AppSec Platform | Open source (`duriantaco/skylos`) | Open source (`0x4m4/hexstrike-ai`) — dual-use offensive tooling |

### Where Hawk intentionally does **not** compete (yet)

- **Deep taint / cross-file dataflow SAST:** keep Semgrep Pro, CodeQL, or SonarQube for injection/dataflow tracing.
- **CVE / SBOM / container image vulnerability databases:** wire `trivy`, `osv-scanner`, `zizmor`, `hadolint`, or `shellcheck` as explicit opt-in `[[plugins]]` in `.hawk.toml`.
- **AST-exact dead-code elimination:** v0.1 trades AST precision for build speed, binary size, and zero grammar ABI friction (ADR 0003). `src/parse.rs` isolates parsing so individual languages can graduate to Tree-sitter without changing `CheckReport`.
