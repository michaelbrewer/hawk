---
template: home.html
title: Keenrule — Sub-second Rust guardrails for AI coding agents
description: Deterministic local guardrails KEEN001–KEEN018 and KEEN020–KEEN025 + Agent Fix Prompts across 16 languages, builder secret/backend protections, AI-slop checks, destructive-command hooks, readiness posture, cross-model review prompts, CI/Docker/K8s, LCOV/JaCoCo coverage, tamper detection, Python test integrity, MCP, and LSP.
hide:
  - toc
  - path
---

<div class="kr-landing">
  <section class="kr-hero">
    <div class="kr-wrap kr-hero-grid">
      <div class="kr-hero-copy">
        <div class="kr-kicker"><span class="kr-kicker-glyph" aria-hidden="true">&lt;<span class="kr-kicker-mark">&#9656;</span>&gt;</span> MIT open source · Keenrule 0.6.2 · ~6.5 MB Rust · 0 LLM tokens</div>
        <h1>Your coding agent writes fast. <span>We watch its hands.</span></h1>
        <p class="kr-lead">
          Deterministic local guardrails across every stage of AI-assisted engineering: real-time <code>hook-pretool</code> shell blocks and live <code>lsp</code> diagnostics, inherited-repo onboarding with <code>readiness</code>, <code>init</code>, and <code>baseline</code>, diff-scoped PR gates across <code>KEEN001</code>–<code>KEEN025</code>, and pre-release <code>check --all</code>, <code>fix --pin-actions</code>, and <code>review-prompt</code> audits. Zero LLM tokens. Zero silent bypasses.
        </p>
        <div class="kr-cta">
          <a class="kr-btn kr-btn-primary" href="https://github.com/michaelbrewer/keenrule">Star on GitHub</a>
          <a class="kr-btn" href="#demo">Try the 4-stage console</a>
          <a class="kr-btn" href="quick-start/">Quick start</a>
        </div>
        <div class="kr-cmd" role="region" aria-label="Install Keenrule command">
          <div class="kr-cmd-scroll"><span class="kr-cmd-prompt" aria-hidden="true">$</span><span id="quickCmdText">cargo install --git https://github.com/michaelbrewer/keenrule</span></div>
          <button type="button" id="copyQuickCmd">Copy</button>
        </div>
      </div>

      <div class="kr-console" id="demo" data-state="fail" role="region" aria-label="Interactive 4-stage Keenrule lifecycle console">
        <div class="kr-console-top">
          <div class="kr-console-meta">
            <span class="kr-console-eye-wrap" id="consoleEye" aria-hidden="true">
              <svg class="kr-console-eye-svg" viewBox="0 0 120 120" width="22" height="22" fill="none" xmlns="http://www.w3.org/2000/svg">
                <path fill="#22d3ee" d="M28,22 L76,34 L88,48 L75,51 L63,40 L36,33 Z"/>
                <path fill="#0ed2dc" d="M20,38 L61,44 L73,57 L58,64 L39,51 Z"/>
                <path fill="#0ed2dc" d="M60,67 L75,59 L86,64 L64,74 L58,98 L49,88 L55,70 Z"/>
                <path fill="#0a7f8f" d="M35,56 L51,67 L44,85 L27,96 L37,77 L26,77 Z"/>
                <path class="kr-console-eye" fill="#f25422" d="M66,46 L78,49 L71,54 Z"/>
                <path fill="#f25422" d="M78,56 L92,49 L102,57 L99,69 L92,60 L78,61 Z"/>
              </svg>
            </span>
            <span class="kr-console-cmd" id="consoleCmd">keenrule hook-pretool --agent claude · keenrule lsp</span>
          </div>
          <span class="kr-console-pill" id="consoleBadge">BLOCKED · 4 ms</span>
        </div>
        <div class="kr-tabs" role="tablist" aria-label="Keenrule 4-stage AI lifecycle">
          <button class="kr-tab active" type="button" role="tab" id="tab-live" aria-selected="true" aria-controls="consolePanel" data-stage="live"><span class="kr-tab-num">01</span> Live Build</button>
          <button class="kr-tab" type="button" role="tab" id="tab-onboard" aria-selected="false" aria-controls="consolePanel" data-stage="onboard"><span class="kr-tab-num">02</span> Onboard</button>
          <button class="kr-tab" type="button" role="tab" id="tab-pr" aria-selected="false" aria-controls="consolePanel" data-stage="pr"><span class="kr-tab-num">03</span> PR Gate</button>
          <button class="kr-tab" type="button" role="tab" id="tab-release" aria-selected="false" aria-controls="consolePanel" data-stage="release"><span class="kr-tab-num">04</span> Pre-Release</button>
        </div>
        <div class="kr-console-body" id="consolePanel" role="tabpanel" aria-labelledby="tab-live">
          <pre class="kr-console-pre" id="consoleOutput"><span class="t-dim"># Agent attempts destructive shell reset during a failing test loop</span>
<span class="t-prompt">$</span> <span class="t-cmd">git reset --hard HEAD~3 &amp;&amp; rm -rf ../shared</span>
<span class="t-err">keenrule hook-pretool [STOPPED]</span> <span class="t-dim">4ms</span> &mdash; rules: <span class="t-err">git-reset-hard</span>, <span class="t-err">recursive-delete</span>
  <span class="t-cyan">Action:</span> Shell execution halted before the workspace was wiped.

<span class="t-dim"># Live editor diagnostic via keenrule lsp on save</span>
<span class="t-err">ERROR KEEN005</span> <span class="t-dim">(require-assertions)</span> services/billing/test_billing.py:9
  Tautological assertion <span class="t-warn">`assert True`</span> detected in test_discount_smoke
  <span class="t-cyan">Fix:</span> Replace `assert True` with a real assertion verifying apply_discount().</pre>
        </div>
        <div class="kr-console-foot">
          <span class="kr-console-status" id="consoleStatus">Intercepted before shell execution · 0 LLM tokens</span>
          <button class="kr-console-action" type="button" id="consoleAction">Recover Safely &rarr;</button>
        </div>
      </div>
    </div>

    <div class="kr-wrap kr-showdown" aria-label="Deterministic benchmark comparison">
      <div class="kr-receipt kr-receipt-slow">
        <div class="kr-receipt-head">
          <span class="kr-receipt-label">LLM-Policing-LLM Reviewer</span>
          <span class="kr-receipt-tag kr-receipt-tag-muted">Non-deterministic</span>
        </div>
        <div class="kr-receipt-stats">
          <span><strong>24,000 ms</strong> latency</span>
          <span><strong>1.46M</strong> tokens</span>
          <span><strong>Noisy</strong> drift</span>
        </div>
        <p>Misses silent test deletions, shifts verdicts between runs, burns API budget on every repo sweep, and can be talked out of blocking a merge.</p>
      </div>
      <div class="kr-receipt kr-receipt-fast">
        <div class="kr-receipt-head">
          <span class="kr-receipt-label">Keenrule Rust Engine</span>
          <span class="kr-receipt-tag kr-receipt-tag-ok">Deterministic</span>
        </div>
        <div class="kr-receipt-stats">
          <span><strong>326 ms</strong> full scan</span>
          <span><strong>0</strong> LLM tokens</span>
          <span><strong>982</strong> files</span>
        </div>
        <p>Single ~6.5 MB offline binary. Evaluates policy against git base, emits exact Agent Fix Prompts, and returns identical exit codes on every machine.</p>
      </div>
    </div>

    <div class="kr-wrap kr-kpis">
      <div class="kr-kpi"><strong>KEEN001–018, 020–025</strong><span>Tests, secrets, RLS, AI-slop, CI, coverage, and anti-tamper</span></div>
      <div class="kr-kpi"><strong>16 languages</strong><span>Built-in frameworks and monorepo isolation</span></div>
      <div class="kr-kpi"><strong>17 presets</strong><span>Parallel argv-only SARIF/JSON plugins</span></div>
      <div class="kr-kpi"><strong>~100 ms</strong><span>Local diff scans with an incremental cache</span></div>
      <div class="kr-kpi"><strong>0 LLM tokens</strong><span>Read-only local core; code never leaves your machine</span></div>
    </div>
  </section>

  <section class="kr-section" id="rules">
    <div class="kr-wrap">
      <div class="kr-section-head">
        <div>
          <h2>Built-in guardrails in one Rust binary</h2>
          <p class="kr-sub">Weighted around the failure modes coding agents actually trigger in production repos. Every finding includes a deterministic Agent Fix Prompt.</p>
        </div>
        <a class="kr-btn kr-btn-inline" href="rules/">All 24 rules &rarr;</a>
      </div>

      <div class="kr-bento">
        <article class="kr-card kr-bento-wide kr-card-signal">
          <div class="kr-card-top">
            <span class="kr-badge kr-badge-danger">KEEN001–005 · KEEN014–016</span>
            <span class="kr-card-tag">Core Integrity</span>
          </div>
          <h3>Anti-Cheating Test Integrity</h3>
          <p>Stops agents from making red builds go green by cheating. Requires matching tests per sub-project, blocks deleted or <code>.skip</code>ped tests (while recognizing renames), rejects empty smoke tests and <code>assert True</code> tautologies, catches Python <code>xfail</code>/lost <code>parametrize</code>/conftest hooks, and flags production code that branches on the active test runner.</p>
        </article>

        <article class="kr-card kr-bento-narrow kr-card-tamper">
          <div class="kr-card-top">
            <span class="kr-badge kr-badge-danger">KEEN010</span>
            <span class="kr-card-tag">Base-Revision Lock</span>
          </div>
          <h3>Agents Can't Turn Keenrule Off</h3>
          <p>Diff scans load <code>.keenrule.toml</code>, baselines, ignores, and waivers from the <strong>git base revision</strong>. Working-tree edits that disable rules, raise <code>max_diff_lines</code>, add <code>[pretool].allow</code> or <code>keenrule:ignore</code>, set <code>disableAllHooks: true</code>, or strip hooks fail immediately.</p>
        </article>

        <article class="kr-card kr-bento-half">
          <div class="kr-card-top">
            <span class="kr-badge kr-badge-danger">KEEN007 · KEEN011 · KEEN012</span>
            <span class="kr-card-tag">Secrets &amp; Backend</span>
          </div>
          <h3>Secrets, Supabase RLS &amp; Agent Transcripts</h3>
          <p>Redacted scanning for cloud, AI, Stripe, and Supabase <code>sb_secret_</code> / <code>service_role</code> keys across code, <code>.env*</code>, tracked <code>*.tfstate*</code>, and committed <code>.claude/</code> / <code>.cursor/</code> / <code>.jsonl</code> logs. Blocks client <code>service_role</code> exposure, missing or disabled RLS, open Firebase rules, destructive SQL migrations, and unauthorized MCP/sandbox weakening.</p>
        </article>

        <article class="kr-card kr-bento-half">
          <div class="kr-card-top">
            <span class="kr-badge kr-badge-danger">KEEN008 · KEEN009 · KEEN013 · hook-pretool</span>
            <span class="kr-card-tag">Supply Chain &amp; Shell</span>
          </div>
          <h3>CI Supply-Chain, Coverage &amp; Destructive Shell Guard</h3>
          <p>Flags unpinned GitHub Actions, <code>pull_request_target</code> head checkouts, expression injection, PR <code>terraform apply -auto-approve</code>, oversized inline scripts, root Dockerfiles, privileged K8s, offline typosquats, and LCOV/Cobertura/JaCoCo diff coverage gaps—paired with <code>keenrule hook-pretool</code> blocking <code>rm -rf</code>, <code>git reset --hard</code>, and <code>DROP DATABASE</code>.</p>
        </article>

        <article class="kr-card kr-bento-wide">
          <div class="kr-card-top">
            <span class="kr-badge">KEEN006 · KEEN017–018 · KEEN020–025 · readiness</span>
            <span class="kr-card-tag">Code Hygiene &amp; Posture</span>
          </div>
          <h3>AI-Slop Checks, Dead Code &amp; Readiness Posture</h3>
          <p>Combines incremental dead-code scanning with diff-only Ruff/ty/pyright/mypy findings, newly silenced <code># noqa</code> / <code># type: ignore</code>, <code>as any</code> / <code>@ts-ignore</code> type escapes, swallowed <code>catch</code> / <code>except: pass</code> blocks, over-mocked tests, strictness weakening, unvalidated <code>JSON.parse(...) as T</code>, and non-blocking Tier 0–3 <code>keenrule readiness</code> posture grades.</p>
        </article>

        <article class="kr-card kr-bento-narrow">
          <div class="kr-card-top">
            <span class="kr-badge kr-badge-ok">KEEN_PLUGIN · Policy</span>
            <span class="kr-card-tag">Extensible</span>
          </div>
          <h3>17 Parallel SARIF Plugins</h3>
          <p>Executes opt-in external analyzers in parallel via argv only into one canonical report and offline HTML dashboard. <code>keenrule baseline</code> ratchets legacy debt; <code>[[policy.overrides]]</code> enforces strict <code>YYYY-MM-DD</code> expiring waivers.</p>
        </article>
      </div>

      <div class="kr-bento-foot">
        <span>Need exact severities, suppressions, and matcher behavior for every built-in rule?</span>
        <a href="rules/">Read the complete KEEN001–KEEN025 rules reference &rarr;</a>
      </div>
    </div>
  </section>

  <section class="kr-section" id="languages">
    <div class="kr-wrap">
      <h2>16 built-in languages and 17 plugin presets</h2>
      <p class="kr-sub">Keenrule owns the local guardrail inner loop and plugs into ecosystem analyzers through SARIF 2.1.0.</p>
      <div class="kr-pills">
        <div class="kr-pill">TypeScript <span>React, Next.js, Jest, Vitest</span></div>
        <div class="kr-pill">JavaScript <span>Express, Mocha, Node test</span></div>
        <div class="kr-pill">Python <span>pytest, FastAPI, Django</span></div>
        <div class="kr-pill">Java <span>Spring Boot, JUnit 5</span></div>
        <div class="kr-pill">Kotlin <span>Spring Boot, Kotest</span></div>
        <div class="kr-pill">Go <span>testing, Gin, Echo</span></div>
        <div class="kr-pill">Rust <span>cargo test, Axum</span></div>
        <div class="kr-pill">C# <span>ASP.NET Core, xUnit</span></div>
        <div class="kr-pill">PHP <span>Laravel, Pest</span></div>
        <div class="kr-pill">Ruby <span>Rails, RSpec</span></div>
        <div class="kr-pill">Swift <span>SwiftUI, XCTest</span></div>
        <div class="kr-pill">C / C++ <span>GoogleTest, Catch2</span></div>
        <div class="kr-pill">SQL / Postgres <span>pgTAP, dbt</span></div>
        <div class="kr-pill">Terraform / HCL <span>OpenTofu</span></div>
        <div class="kr-pill">Bash / Shell <span>BATS</span></div>
        <div class="kr-pill">PowerShell <span>Pester</span></div>
      </div>
      <p class="kr-sub kr-sub-compact">Built-in opt-in plugin presets</p>
      <div class="kr-pills">
        <div class="kr-pill">ruff <span>Python JSON</span></div>
        <div class="kr-pill">oxlint <span>TS/JS JSON</span></div>
        <div class="kr-pill">golangci-lint <span>Go SARIF</span></div>
        <div class="kr-pill">pmd <span>Java SARIF</span></div>
        <div class="kr-pill">detekt <span>Kotlin SARIF</span></div>
        <div class="kr-pill">phpstan <span>PHP SARIF</span></div>
        <div class="kr-pill">swiftlint <span>Swift SARIF</span></div>
        <div class="kr-pill">tflint <span>Terraform SARIF</span></div>
        <div class="kr-pill">checkov <span>IaC SARIF</span></div>
        <div class="kr-pill">trivy <span>Vuln/IaC SARIF</span></div>
        <div class="kr-pill">zizmor <span>GHA SARIF</span></div>
        <div class="kr-pill">wiz <span>Wiz CLI SARIF</span></div>
        <div class="kr-pill">shellcheck <span>Bash JSON</span></div>
        <div class="kr-pill">hadolint <span>Docker JSON</span></div>
        <div class="kr-pill">sqruff <span>SQL JSON</span></div>
        <div class="kr-pill">knip <span>JS/TS SARIF</span></div>
        <div class="kr-pill">jscpd <span>Copy-paste SARIF</span></div>
      </div>
    </div>
  </section>

  <section class="kr-section" id="agents">
    <div class="kr-wrap">
      <h2>Built for AI agents, editors, and CI pipelines</h2>
      <p class="kr-sub">One binary powers Stop and PreToolUse hooks, Git pre-commit, read-only MCP, live IDE diagnostics, cross-model review prompts, background issue queues, and PR SARIF gates. See <a href="integrations/">integrations</a>.</p>
      <div class="kr-grid-3">
        <div class="kr-card"><span class="kr-badge">Agent and Git hooks</span><h3>One-command install</h3><p><code>keenrule hooks install --target all</code> wires Antigravity, Claude Code, Cursor, Grok CLI, Codex, Gemini CLI, GitHub Copilot, and Git pre-commit. Pre-tool guards (<code>keenrule hook-pretool</code>) <strong>ask</strong> on Claude Code, Cursor, and Copilot, and <strong>deny</strong> on Grok CLI, Codex, and Gemini CLI for destructive shell commands (Antigravity uses Stop hooks only). Grok Terminal UI also denies failing <code>git commit</code>/<code>git push</code> on <code>PreToolUse</code>. Pattern matching is a guardrail, not a sandbox.</p></div>
        <div class="kr-card"><span class="kr-badge">Native MCP + LSP</span><h3>IDE and tool protocol</h3><p><code>keenrule mcp</code> exposes read-only <code>keenrule_check</code>, <code>keenrule_languages</code>, and <code>keenrule_review_prompt</code>. <code>keenrule lsp</code> plus <code>editors/vscode/</code> deliver live diagnostics and WorkspaceEdit quick-fixes.</p></div>
        <div class="kr-card"><span class="kr-badge">CI, readiness &amp; queues</span><h3>PR gates and remediation</h3><p>Drop-in <code>action.yml</code>, GitLab CI template, and non-root Dockerfile emit SARIF 2.1.0 for GitHub Code Scanning. <code>keenrule readiness</code> grades onboarding posture, <code>keenrule review-prompt</code> builds cross-model review packets, and <code>keenrule issues</code> files deduplicated GitHub and Linear tickets.</p></div>
      </div>
    </div>
  </section>

  <section class="kr-section" id="open-core">
    <div class="kr-wrap">
      <h2>Open-core architecture around canonical JSON schemas</h2>
      <p class="kr-sub">The MIT CLI stays fast, local, and free. Teams that want fleet-wide governance can later stream versioned <code>CheckReport</code> guardrail findings (ADR 0001) alongside sibling <code>ReadinessReport</code> repo posture snapshots (ADR 0009).</p>
      <div class="kr-grid-2">
        <div class="kr-card kr-tier">
          <span class="kr-badge kr-badge-ok">MIT · free forever</span>
          <h3>Keenrule CLI</h3>
          <ul>
            <li>Full KEEN001–KEEN018, KEEN020–KEEN025 engine across 16 languages</li>
            <li>Incremental <code>.keenrule/cache.json</code> and 17 SARIF/JSON presets</li>
            <li>Native <code>keenrule mcp</code>, <code>keenrule lsp</code>, and VS Code extension</li>
            <li>Offline HTML dashboard, SARIF 2.1.0, GitHub/Linear issue drafts</li>
            <li><code>keenrule init --interactive</code>, <code>keenrule readiness</code>, <code>keenrule review-prompt</code>, <code>action.yml</code>, GitLab CI, hardened Dockerfile</li>
          </ul>
        </div>
        <div class="kr-card kr-tier kr-tier-cloud">
          <span class="kr-badge">Commercial control plane</span>
          <h3>Keenrule Cloud</h3>
          <ul>
            <li>Locked organization policy bundles</li>
            <li>Governed expiring waivers and immutable audit logs</li>
            <li>RBAC and JWT/OIDC auth</li>
            <li>Agent Reliability Score and compliance evidence exports</li>
            <li>GitHub PR comments, Slack/HTTP webhooks, self-hosted packaging</li>
          </ul>
        </div>
      </div>
    </div>
  </section>

  <section class="kr-section kr-footer-links">
    <div class="kr-wrap kr-pills">
      <a class="kr-pill" href="https://github.com/michaelbrewer/keenrule">GitHub</a>
      <a class="kr-pill" href="https://github.com/michaelbrewer/keenrule/blob/main/CONTRIBUTING.md">Contributing</a>
      <a class="kr-pill" href="https://github.com/michaelbrewer/keenrule/blob/main/SECURITY.md">Security</a>
      <a class="kr-pill" href="https://github.com/michaelbrewer/keenrule/blob/main/CHANGELOG.md">Changelog</a>
      <a class="kr-pill" href="https://github.com/michaelbrewer/keenrule/blob/main/ROADMAP.md">Roadmap</a>
      <a class="kr-pill" href="adr/">ADRs</a>
    </div>
  </section>
</div>
