# Keenrule — Brand & Visual Identity Kit

**Brand Posture:** Sharp, deterministic, zero-fluff engineering instrument. *Your coding agent writes fast. Keenrule watches its hands.*

---

## Logo System — Logo 3 (Origami Minimal)

Keenrule uses **Logo 3 (Origami Minimal)**: a crisp, faceted geometric emblem rendered in Raptor Cyan and Beak Burnt-Orange against Obsidian Navy. The angular folds echo both an alert eye/beak silhouette and a precision drafting rule—instantly legible at 16px favicon scale and crisp on 1280×640 social cards.

### Primary Vector Mark (SVG — Docs, Web, Stickers, Dark UI)

![Keenrule Logo 3 — Origami Minimal SVG](./assets/keenrule-logo.svg)

- File: `./assets/keenrule-logo.svg`

### Avatar / App Icon / Favicon (Raster)

![Keenrule Origami Minimal Logo Mark](./assets/keenrule-logo.jpg)

- File: `./assets/keenrule-logo.jpg`

### Hero Banner (GitHub Social Preview / Launch Post — `1280×640`)

![Keenrule Launch Hero Banner](./assets/keenrule-social-preview.png)

- File: `./assets/keenrule-social-preview.png`

---

## Color Palette

| Token | Name | Hex | Role |
| --- | --- | --- | --- |
| `--kr-navy` | **Obsidian Navy** | `#060d1c` | Primary canvas, terminal backdrop, dark chrome |
| `--kr-cyan` | **Raptor Cyan** | `#0ed2dc` / `#22d3ee` | Primary brand accent, Origami facet edge, rule codes &amp; links |
| `--kr-orange` | **Beak Burnt-Orange** | `#f25422` | Active beak facet, high-contrast catch/block accent, primary CTA |
| `--kr-emerald` | **Verified Emerald** | `#10b981` | `PASS` status, clean diff indicator, Agent-Ready badge |

**Contrast discipline:** Keep backgrounds deep Obsidian Navy (`#060d1c`), use Raptor Cyan (`#0ed2dc` / `#22d3ee`) for structural precision, reserve Beak Burnt-Orange (`#f25422`) for moments Keenrule catches an agent cutting corners or calls the developer to act, and reserve Verified Emerald (`#10b981`) exclusively for passing checks and verified tiers.

---

## Typography & Terminal Signature

| Surface | Typeface | Rules |
| --- | --- | --- |
| **Display &amp; UI** | `Inter` | Tight negative display tracking (`-0.025em` to `-0.03em`), high-contrast weight hierarchy (700/800 headlines over crisp muted body). |
| **Code, Rule IDs &amp; Metrics** | `JetBrains Mono` (`tnum`) | Always enable tabular figures (`font-variant-numeric: tabular-nums`) so fixed-width 7-char codes (`KEEN001`–`KEEN025`), millisecond timings (`94 ms`), and diff stats align vertically. |
| **3-Char CLI Glyph** | `<▸>` | Compact Origami Minimal terminal signature for status lines, CI logs, and micro-badges (e.g., `<▸> keenrule [PASS] 94ms`). |

---

## Sticker & Badge Micro-Copy

Short, high-signal phrases approved for laptop stickers, terminal banners, README shields, and social cards:

- `0 TOKENS · 94 MS`
- `WE WATCH ITS HANDS.`
- `TIER 3 · AGENT-READY`

---

## Core Positioning & Marketing Hooks

- **Primary Hook:** *Your coding agent writes fast. Keenrule watches its hands.*
- **4-Stage Lifecycle Frame:**
  1. **Realtime Inner Loop** (`keenrule hook-pretool`, `keenrule hook-stop`, `keenrule lsp`, `keenrule mcp`) — blocks destructive commands before execution and loops fix prompts back to the agent at **0 tokens**.
  2. **Repo Onboarding** (`keenrule readiness`, `keenrule init --detect --dry-run --agents-md`, `keenrule baseline`) — grades static agent posture (Tier 0–3) and ratchets legacy debt once.
  3. **PR Gates** (`keenrule check --base origin/main`, SARIF 2.1.0, `KEEN010` tamper detection) — keeps CI honest across 24 built-in rules and 17 SARIF/JSON plugins.
  4. **Pre-Release &amp; Cross-Model Audits** (`keenrule check --all --dashboard`, `keenrule review-prompt`, `keenrule issues`) — hands deterministic findings + static blind spots to a frontier reviewer so tokens go to architecture, not lint.
- **Token-Savings Pitch:** *Stop burning frontier-model tokens on deterministic code checks.* (`keenrule` scanned a 982-file monorepo in **326 ms** for **0 tokens**, saving an estimated **~1.46M tokens** vs. a full LLM sweep.)
- **Overnight Background Agent Autopilot:** `keenrule issues` turns scan findings into deduplicated, agent-ready **GitHub** and **Linear** issues with verification checklists (`<!-- keenrule-issue-key: ... -->`).
- **Unified Identifier &amp; Zero-Dependency Portability:** 1:1 parity across `crates.io` (`cargo install keenrule`), binary (`keenrule`), config (`.keenrule.toml`), env vars (`KEENRULE_API_KEY`, `KEENRULE_NO_CACHE`, `KEENRULE_TRUST_PLUGINS`), and fixed-width rule codes (`KEEN001`–`KEEN025`, `KEEN_PLUGIN`) in a single ~6.5 MB Rust binary (6 direct crates, MIT) with one-command `keenrule hooks install` for **Antigravity**, **Claude Code**, **Cursor**, **Grokbot / Grok CLI**, **Codex**, **Gemini CLI**, **GitHub Copilot**, and **Git**.
