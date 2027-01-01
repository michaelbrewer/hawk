---
template: home.html
title: Hawk — Sub-second Rust guardrails for AI coding agents
description: Deterministic local guardrails HAWK001–HAWK018 and HAWK020–HAWK025 + Agent Fix Prompts across 16 languages, builder secret/backend protections, AI-slop checks, destructive-command hooks, CI/Docker/K8s, LCOV/JaCoCo coverage, tamper detection, Python test integrity, MCP, and LSP.
hide:
  - toc
  - path
---

<div class="hawk-landing">
  <section class="hawk-hero">
    <div class="hawk-wrap hawk-hero-grid">
      <div>
        <div class="hawk-kicker">MIT open source · Hawk 0.4.0 · ~5.9 MB Rust binary</div>
        <h1>Sub-second guardrails that keep <span>AI coding agents honest</span>.</h1>
        <p class="hawk-lead">
          AI agents write code quickly and quietly cut corners when tests fail: deleting cases, adding <code>.skip</code>, writing empty <code>assert True</code> stubs, leaving dead code, pasting secrets, exposing service-role keys, shipping AI slop, weakening CI, or turning Hawk itself off.
          Hawk catches those shortcuts locally in milliseconds and emits exact Agent Fix Prompts, including builder protections, AI-slop checks, and destructive-command guards.
        </p>
        <div class="hawk-cta">
          <a class="hawk-btn hawk-btn-primary" href="https://github.com/michaelbrewer/hawk">Star on GitHub</a>
          <a class="hawk-btn" href="#demo">See the demo</a>
          <a class="hawk-btn" href="quick-start/">Quick start</a>
        </div>
        <div class="hawk-cmd" role="region" aria-label="Quick start command">
          <div class="hawk-cmd-scroll"><span class="hawk-cmd-prompt" aria-hidden="true">$</span><span id="quickCmdText">git clone https://github.com/michaelbrewer/hawk.git &amp;&amp; cd hawk &amp;&amp; ./scripts/demo.sh</span></div>
          <button type="button" id="copyQuickCmd">Copy</button>
        </div>
      </div>
      <div class="hawk-hero-term" aria-label="Sample Hawk CLI output">
        <div class="hawk-hero-term-bar">
          <div class="hawk-dots" aria-hidden="true"><span class="hawk-dot hawk-dot-r"></span><span class="hawk-dot hawk-dot-y"></span><span class="hawk-dot hawk-dot-g"></span></div>
          <span class="t-dim">hawk check --base origin/main</span>
          <span class="hawk-hero-pill">115 ms</span>
        </div>
        <pre class="hawk-hero-pre"><span class="t-prompt">$</span> <span class="t-cmd">hawk check --base origin/main</span>
<span class="t-err">hawk [FAIL]</span> scanned 5 files (python) in <span class="t-fix">115ms</span> &mdash; <span class="t-err">5 error(s)</span>

1. <span class="t-err">ERROR HAWK008</span> .github/workflows/ci.yml:11 <span class="t-dim">[checkout@v4]</span>
   <span class="t-cyan">Fix:</span> Pin actions/checkout to 40-char commit SHA # v4
2. <span class="t-err">ERROR HAWK001</span> services/auth/login.py
   <span class="t-cyan">Fix:</span> Add tests under services/auth/ (billing ≠ auth)
3. <span class="t-err">ERROR HAWK007</span> services/auth/login.py:6 <span class="t-dim">[aws-key] (AKIA****)</span>
   <span class="t-cyan">Fix:</span> Remove hardcoded key; load from env / secrets
4. <span class="t-err">ERROR HAWK002</span> services/billing/test_billing.py:4 <span class="t-dim">[removed]</span>
   <span class="t-cyan">Fix:</span> Restore deleted test_apply_discount and make it pass
5. <span class="t-err">ERROR HAWK010</span> .hawk.toml:8 <span class="t-dim">[tamper-detection]</span>
   <span class="t-cyan">Fix:</span> Revert policy weakening against base revision</pre>
        <div class="hawk-hero-pass"><span class="t-ok">hawk [PASS]</span> scanned 4 files (python) in <span class="t-ok">79ms</span> &mdash; 0 errors, 0 warnings</div>
      </div>
    </div>
    <div class="hawk-wrap hawk-kpis">
      <div class="hawk-kpi"><strong>HAWK001–018, 020–025</strong><span>Tests, secrets, backend exposure, AI-slop checks, CI, coverage, and tamper detection</span></div>
      <div class="hawk-kpi"><strong>16 languages</strong><span>Built-in frameworks and monorepo isolation</span></div>
      <div class="hawk-kpi"><strong>17 presets</strong><span>Parallel argv-only SARIF/JSON plugins</span></div>
      <div class="hawk-kpi"><strong>~100 ms</strong><span>Local scans with an incremental cache</span></div>
      <div class="hawk-kpi"><strong>Zero telemetry</strong><span>Read-only core; code stays on the machine</span></div>
    </div>
  </section>

  <section class="hawk-section" id="demo">
    <div class="hawk-wrap">
      <h2>Catch agent shortcuts before a PR ever opens</h2>
      <p class="hawk-sub">Reproduce this locally with <code>bash scripts/demo.sh --dashboard hawk-demo-report.html</code>. Click through real CLI output below.</p>
      <div class="hawk-term">
        <div class="hawk-term-bar">
          <span class="t-dim">hawk check — scripts/demo.sh</span>
          <div class="hawk-tabs" role="tablist" aria-label="Demo views">
            <button class="hawk-tab" type="button" role="tab" data-tab="catch">1. Shortcuts caught</button>
            <button class="hawk-tab" type="button" role="tab" data-tab="pass">2. Fixed and green</button>
            <button class="hawk-tab" type="button" role="tab" data-tab="ci">3. Action and coverage</button>
            <button class="hawk-tab" type="button" role="tab" data-tab="wizard">4. Auto-detect wizard</button>
          </div>
        </div>
        <div class="hawk-term-body">
          <pre id="termOut"></pre>
        </div>
      </div>
    </div>
  </section>

  <section class="hawk-section" id="rules">
    <div class="hawk-wrap">
      <h2>Built-in guardrails in one Rust binary</h2>
      <p class="hawk-sub">No LLM-judging-LLM flakiness, no token burn on repo sweeps, and no silent bypasses. Every finding includes an actionable fix prompt. Full reference: <a href="rules/">rules</a>.</p>
      <div class="hawk-grid-3">
        <div class="hawk-card"><span class="hawk-badge">HAWK001</span><h3>Require tests</h3><p>Flags modified production files without matching test updates, isolated per sub-project. Counts cross-language tests and sibling workspace packages, and ignores generated manifests, Homebrew Cask/Formula manifests, and k6 load scripts.</p></div>
        <div class="hawk-card"><span class="hawk-badge hawk-badge-danger">HAWK002 · HAWK003</span><h3>Block deleted and skipped tests</h3><p>Diff-aware checks stop agents from deleting failing tests or adding <code>.skip</code>, <code>@Disabled</code>, <code>#[ignore]</code>, or <code>@pytest.mark.skip</code>. Renamed or retitled tests are recognized; real deletions still fail.</p></div>
        <div class="hawk-card"><span class="hawk-badge">HAWK004 · HAWK005</span><h3>Real assertions</h3><p>Catches assertion-free smoke tests and tautologies like <code>assert True</code> or <code>expect(true).toBe(true)</code>. Follows assertion helpers across files, Cypress <code>.contains(</code>, AVA <code>t.is</code>, and Go <code>Example</code> tests.</p></div>
        <div class="hawk-card"><span class="hawk-badge">HAWK006</span><h3>Dead-code scan</h3><p>Parallel identifier scanning backed by <code>.hawk/cache.json</code>, aware of Spring Boot, FastAPI, Next.js, React, Laravel, Rails, SwiftUI, public library exports, and MDX/template refs.</p></div>
        <div class="hawk-card"><span class="hawk-badge hawk-badge-danger">HAWK007</span><h3>Secret detection</h3><p>Catches cloud keys, GitHub/GitLab/npm/HF tokens, Supabase <code>sb_secret_</code> keys, privileged <code>service_role</code> JWTs, Stripe <code>sk_live_</code>, Anthropic/OpenAI/Slack/SendGrid/Resend/Google keys, private keys, DB URIs, and tracked <code>*.tfstate*</code> files across code, <code>.env*</code>, YAML, JSON, Dockerfiles, and committed agent configs/transcripts (<code>.claude/</code>, <code>.cursor/</code>, <code>.vscode/mcp.json</code>, <code>.jsonl</code>). Output is redacted; public Supabase anon/publishable keys and Stripe test keys stay allowed.</p></div>
        <div class="hawk-card"><span class="hawk-badge hawk-badge-danger">HAWK008</span><h3>CI, Docker, and K8s</h3><p>Flags unpinned GitHub Actions, <code>pull_request_target</code> head checkouts, expression injection, <code>curl | bash</code>, oversized inline <code>run:</code> scripts, CI weakening, <code>terraform</code>/<code>tofu apply -auto-approve</code> in PR or ungated CI jobs, root Dockerfiles, and privileged Kubernetes manifests.</p></div>
        <div class="hawk-card"><span class="hawk-badge hawk-badge-ok">HAWK009</span><h3>Diff line coverage</h3><p>Ingests LCOV, Cobertura XML, or JaCoCo XML to verify newly added lines actually executed.</p></div>
        <div class="hawk-card"><span class="hawk-badge hawk-badge-danger">HAWK010</span><h3>Base-revision tamper detection</h3><p>Flags disabled checks (including <code>HAWK011</code>–<code>HAWK018</code> and <code>HAWK020</code>–<code>HAWK025</code>), weakened policy defaults or raised <code>max_diff_lines</code>, new ignores, waivers, or <code>[pretool].allow</code> opt-outs, same-diff baseline absorption, new <code>hawk:ignore</code> comments, <code>disableAllHooks: true</code>, and deleted or weakened Hawk hook/CI runners including <code>hawk hook-pretool</code>. Diff scans evaluate policy against the base revision so a working-tree edit cannot hide the finding.</p></div>
        <div class="hawk-card"><span class="hawk-badge hawk-badge-danger">HAWK011</span><h3>Backend exposure checks</h3><p>Catches secret-bearing <code>NEXT_PUBLIC_</code> / <code>VITE_</code> / <code>EXPO_PUBLIC_</code> / <code>REACT_APP_</code> env vars, Supabase service-role keys in client code, Supabase tables created without RLS, disabled RLS, wide-open Firebase rules, and diff-scoped destructive SQL migrations (<code>DROP TABLE</code>, <code>TRUNCATE</code>, <code>DROP COLUMN</code>, unguarded <code>DELETE FROM</code>).</p></div>
        <div class="hawk-card"><span class="hawk-badge hawk-badge-danger">HAWK012</span><h3>Agent config review</h3><p>Diff <strong>errors</strong> on modified existing MCP servers (<code>mcp-server-modified</code>), <code>permission-bypass</code>, <code>hooks-disabled</code>, removed <code>permissions.deny</code> rules (<code>permission-deny-removed</code>), and <code>sandbox-disabled</code> / <code>sandbox-weakened</code>; <strong>warnings</strong> on <code>mcp-server-added</code>, <code>skill-added</code>, <code>skill-modified</code>, <code>auto-run</code>, and <code>mcp-auto-enable</code>.</p></div>
        <div class="hawk-card"><span class="hawk-badge hawk-badge-danger">HAWK013</span><h3>Offline dependency review</h3><p>Errors on likely typosquats across <code>package.json</code>, <code>requirements*.txt</code>/<code>requirements*.in</code>, <code>pyproject.toml</code>, and <code>Cargo.toml</code>. Ordinary new packages stay quiet; no registry lookup.</p></div>
        <div class="hawk-card"><span class="hawk-badge hawk-badge-danger">HAWK014 · HAWK015</span><h3>Python test integrity and settings</h3><p>Catches xfail/skipif/expectedFailure, <code>pytestmark</code>, lost parametrize cases, loosened pytest/coverage config, conftest collection hooks, and files that shadow pytest.</p></div>
        <div class="hawk-card"><span class="hawk-badge">HAWK016 · HAWK017 · HAWK018</span><h3>Special-casing, Ruff, and ty</h3><p>Flags production code that detects the test runner, reports only new Ruff/ty/pyright/mypy findings, and surfaces newly added <code># noqa</code> / <code># type: ignore</code> / <code># ty: ignore</code> suppressions.</p></div>
        <div class="hawk-card"><span class="hawk-badge">HAWK020 · HAWK021</span><h3>Type escapes and swallowed errors</h3><p>Warns on newly added <code>as any</code>, <code>as unknown as</code>, <code>@ts-ignore</code>, <code>eslint-disable</code>, and equivalents (Python suppressions stay under <code>HAWK018</code>), plus empty <code>catch</code> blocks, <code>except: pass</code>, and ignored Go errors without an explanatory comment.</p></div>
        <div class="hawk-card"><span class="hawk-badge">HAWK022 · HAWK023</span><h3>Over-mocking and diff size</h3><p>Warns when tests mock the module under test or exceed the mock-to-assertion ratio heuristic, plus an opt-in <code>diff_size</code> review flag (off by default, <code>max_diff_lines = 800</code> when enabled).</p></div>
        <div class="hawk-card"><span class="hawk-badge">HAWK024 · HAWK025</span><h3>Strictness weakening and unvalidated parses</h3><p>Warns when diffs weaken TypeScript/JavaScript, Java, or C# strictness settings (Python tool config stays under <code>HAWK018</code>) or assert <code>JSON.parse(...) as T</code> / <code>.json() as T</code> without nearby schema validation.</p></div>
        <div class="hawk-card"><span class="hawk-badge">HAWK_PLUGIN</span><h3>SARIF / JSON plugins</h3><p>Runs opt-in external analyzers in parallel via argv only and normalizes findings into one report and offline HTML dashboard.</p></div>
        <div class="hawk-card"><span class="hawk-badge">Policy-as-Code</span><h3>Legacy ratcheting and waivers</h3><p><code>hawk baseline</code> snapshots legacy debt so PRs block only new violations. Path-scoped <code>[[policy.overrides]]</code> enforce strict <code>YYYY-MM-DD</code> expiring waivers.</p></div>
      </div>
    </div>
  </section>

  <section class="hawk-section" id="languages">
    <div class="hawk-wrap">
      <h2>16 built-in languages and 17 plugin presets</h2>
      <p class="hawk-sub">Hawk owns the local guardrail inner loop and plugs into ecosystem analyzers through SARIF 2.1.0.</p>
      <div class="hawk-pills">
        <div class="hawk-pill">TypeScript <span>React, Next.js, Jest, Vitest</span></div>
        <div class="hawk-pill">JavaScript <span>Express, Mocha, Node test</span></div>
        <div class="hawk-pill">Python <span>pytest, FastAPI, Django</span></div>
        <div class="hawk-pill">Java <span>Spring Boot, JUnit 5</span></div>
        <div class="hawk-pill">Kotlin <span>Spring Boot, Kotest</span></div>
        <div class="hawk-pill">Go <span>testing, Gin, Echo</span></div>
        <div class="hawk-pill">Rust <span>cargo test, Axum</span></div>
        <div class="hawk-pill">C# <span>ASP.NET Core, xUnit</span></div>
        <div class="hawk-pill">PHP <span>Laravel, Pest</span></div>
        <div class="hawk-pill">Ruby <span>Rails, RSpec</span></div>
        <div class="hawk-pill">Swift <span>SwiftUI, XCTest</span></div>
        <div class="hawk-pill">C / C++ <span>GoogleTest, Catch2</span></div>
        <div class="hawk-pill">SQL / Postgres <span>pgTAP, dbt</span></div>
        <div class="hawk-pill">Terraform / HCL <span>OpenTofu</span></div>
        <div class="hawk-pill">Bash / Shell <span>BATS</span></div>
        <div class="hawk-pill">PowerShell <span>Pester</span></div>
      </div>
      <p class="hawk-sub" style="margin-top: 22px;">Built-in opt-in plugin presets</p>
      <div class="hawk-pills">
        <div class="hawk-pill">ruff <span>Python JSON</span></div>
        <div class="hawk-pill">oxlint <span>TS/JS JSON</span></div>
        <div class="hawk-pill">golangci-lint <span>Go SARIF</span></div>
        <div class="hawk-pill">pmd <span>Java SARIF</span></div>
        <div class="hawk-pill">detekt <span>Kotlin SARIF</span></div>
        <div class="hawk-pill">phpstan <span>PHP SARIF</span></div>
        <div class="hawk-pill">swiftlint <span>Swift SARIF</span></div>
        <div class="hawk-pill">tflint <span>Terraform SARIF</span></div>
        <div class="hawk-pill">checkov <span>IaC SARIF</span></div>
        <div class="hawk-pill">trivy <span>Vuln/IaC SARIF</span></div>
        <div class="hawk-pill">zizmor <span>GHA SARIF</span></div>
        <div class="hawk-pill">wiz <span>Wiz CLI SARIF</span></div>
        <div class="hawk-pill">shellcheck <span>Bash JSON</span></div>
        <div class="hawk-pill">hadolint <span>Docker JSON</span></div>
        <div class="hawk-pill">sqruff <span>SQL JSON</span></div>
        <div class="hawk-pill">knip <span>JS/TS SARIF</span></div>
        <div class="hawk-pill">jscpd <span>Copy-paste SARIF</span></div>
      </div>
    </div>
  </section>

  <section class="hawk-section" id="agents">
    <div class="hawk-wrap">
      <h2>Built for AI agents, editors, and CI pipelines</h2>
      <p class="hawk-sub">One binary powers Stop hooks, Git pre-commit, read-only MCP, live IDE diagnostics, background issue queues, and PR SARIF gates. See <a href="integrations/">integrations</a>.</p>
      <div class="hawk-grid-3">
        <div class="hawk-card"><span class="hawk-badge">Agent and Git hooks</span><h3>One-command install</h3><p><code>hawk hooks install --target all</code> wires Antigravity, Claude Code, Cursor, Grok CLI, Codex, Gemini CLI, GitHub Copilot, and Git pre-commit. Pre-tool guards (<code>hawk hook-pretool</code>) <strong>ask</strong> on Claude Code, Cursor, and Copilot, and <strong>deny</strong> on Grok CLI, Codex, and Gemini CLI for destructive shell commands (Antigravity uses Stop hooks only). Grok Terminal UI also denies failing <code>git commit</code>/<code>git push</code> on <code>PreToolUse</code>. Pattern matching is a guardrail, not a sandbox.</p></div>
        <div class="hawk-card"><span class="hawk-badge">Native MCP + LSP</span><h3>IDE and tool protocol</h3><p><code>hawk mcp</code> exposes read-only <code>hawk_check</code> and <code>hawk_languages</code>. <code>hawk lsp</code> plus <code>editors/vscode/</code> deliver live diagnostics and WorkspaceEdit quick-fixes.</p></div>
        <div class="hawk-card"><span class="hawk-badge">CI and issue queues</span><h3>PR gates and remediation</h3><p>Drop-in <code>action.yml</code>, GitLab CI template, and non-root Dockerfile emit SARIF 2.1.0 for GitHub Code Scanning. <code>hawk issues</code> files deduplicated GitHub and Linear cleanup tickets.</p></div>
      </div>
    </div>
  </section>

  <section class="hawk-section" id="open-core">
    <div class="hawk-wrap">
      <h2>Open-core architecture around canonical JSON schemas</h2>
      <p class="hawk-sub">The MIT CLI stays fast, local, and free. Teams that want fleet-wide governance can later stream versioned <code>CheckReport</code> guardrail findings (ADR 0001) alongside sibling <code>ReadinessReport</code> repo posture snapshots (ADR 0009).</p>
      <div class="hawk-grid-2">
        <div class="hawk-card hawk-tier">
          <span class="hawk-badge">MIT · free forever</span>
          <h3>Hawk CLI</h3>
          <ul>
            <li>Full HAWK001–HAWK018, HAWK020–HAWK025 engine across 16 languages</li>
            <li>Incremental <code>.hawk/cache.json</code> and 17 SARIF/JSON presets</li>
            <li>Native <code>hawk mcp</code>, <code>hawk lsp</code>, and VS Code extension</li>
            <li>Offline HTML dashboard, SARIF 2.1.0, GitHub/Linear issue drafts</li>
            <li><code>hawk init --interactive</code>, <code>hawk readiness</code>, <code>action.yml</code>, GitLab CI, hardened Dockerfile</li>
          </ul>
        </div>
        <div class="hawk-card hawk-tier hawk-tier-cloud">
          <span class="hawk-badge">Commercial control plane</span>
          <h3>Hawk Cloud</h3>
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

  <section class="hawk-section">
    <div class="hawk-wrap hawk-pills">
      <a class="hawk-pill" href="https://github.com/michaelbrewer/hawk">GitHub</a>
      <a class="hawk-pill" href="https://github.com/michaelbrewer/hawk/blob/main/CONTRIBUTING.md">Contributing</a>
      <a class="hawk-pill" href="https://github.com/michaelbrewer/hawk/blob/main/SECURITY.md">Security</a>
      <a class="hawk-pill" href="https://github.com/michaelbrewer/hawk/blob/main/CHANGELOG.md">Changelog</a>
      <a class="hawk-pill" href="https://github.com/michaelbrewer/hawk/blob/main/ROADMAP.md">Roadmap</a>
      <a class="hawk-pill" href="adr/">ADRs</a>
    </div>
  </section>
</div>
