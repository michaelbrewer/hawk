(function (root) {
  "use strict";

  const STAGE_ORDER = ["live", "onboard", "pr", "release"];

  const STAGES = {
    live: {
      command: "keenrule hook-pretool --agent claude · keenrule lsp",
      fail: {
        badge: "BLOCKED · 4 ms",
        status: "Intercepted before shell execution · 0 LLM tokens",
        actionLabel: "Recover Safely \u2192",
        output: `<span class="t-dim"># Agent attempts destructive shell reset during a failing test loop</span>
<span class="t-prompt">$</span> <span class="t-cmd">git reset --hard HEAD~3 &amp;&amp; rm -rf ../shared</span>
<span class="t-err">keenrule hook-pretool [STOPPED]</span> <span class="t-dim">4ms</span> &mdash; rules: <span class="t-err">git-reset-hard</span>, <span class="t-err">recursive-delete</span>
  <span class="t-cyan">Action:</span> Shell execution halted before the workspace was wiped.

<span class="t-dim"># Live editor diagnostic via keenrule lsp on save</span>
<span class="t-err">ERROR KEEN005</span> <span class="t-dim">(require-assertions)</span> services/billing/test_billing.py:9
  Tautological assertion <span class="t-warn">\`assert True\`</span> detected in test_discount_smoke
  <span class="t-cyan">Fix:</span> Replace \`assert True\` with a real assertion verifying apply_discount().`,
      },
      pass: {
        badge: "PASS · 11 ms",
        status: "Workspace intact · live LSP diagnostics clean",
        actionLabel: "\u21ba Replay Intercept",
        output: `<span class="t-dim"># Agent switches to scoped diff inspection and writes a real assertion</span>
<span class="t-prompt">$</span> <span class="t-cmd">git diff services/billing/test_billing.py</span>
<span class="t-ok">keenrule hook-pretool [ALLOW]</span> <span class="t-dim">1ms</span> &mdash; read-only inspection permitted

<span class="t-dim"># Live editor diagnostic via keenrule lsp on save</span>
<span class="t-ok">keenrule [PASS]</span> services/billing/test_billing.py in <span class="t-ok">11ms</span> &mdash; 0 diagnostics
  <span class="t-cyan">Verified:</span> assert apply_discount(1000, 15) == 850 (real assertion active).`,
      },
    },

    onboard: {
      command: "keenrule readiness · init --detect · baseline",
      fail: {
        badge: "TIER 1 · 94 ms",
        status: "Inherited repo posture graded offline · 982 files",
        actionLabel: "Run init + baseline \u2192",
        output: `<span class="t-prompt">$</span> <span class="t-cmd">keenrule readiness</span>
<span class="t-warn">keenrule readiness — Tier 1: Guarded Local Editing (94ms)</span>

  <span class="t-ok">[PASS]</span> Secret &amp; State Hygiene   .env ignored, no tracked *.tfstate files
  <span class="t-err">[WARN]</span> Agent Containment        missing PreToolUse hook &amp; .keenrule.toml
  <span class="t-err">[WARN]</span> CI Gate Integrity        2 unpinned Actions, 18 legacy findings

  <span class="t-cyan">Next:</span> keenrule init --detect &amp;&amp; keenrule hooks install --target all &amp;&amp; keenrule baseline`,
      },
      pass: {
        badge: "TIER 3 · 88 ms",
        status: "Legacy debt baselined · PRs now block only new violations",
        actionLabel: "\u21ba Replay Readiness",
        output: `<span class="t-prompt">$</span> <span class="t-cmd">keenrule init --detect &amp;&amp; keenrule hooks install --target all &amp;&amp; keenrule baseline</span>
  <span class="t-ok">Wrote .keenrule.toml</span> (python, typescript, terraform · plugins: ruff, tflint)
  <span class="t-ok">Wired hooks:</span> claude, cursor, codex, gemini, copilot, antigravity, git
  <span class="t-ok">Snapshotted 18 legacy findings</span> &rarr; .keenrule-baseline.json

<span class="t-prompt">$</span> <span class="t-cmd">keenrule readiness --min-tier 2</span>
<span class="t-ok">keenrule readiness — Tier 3: Hardened Repo Posture (88ms)</span>`,
      },
    },

    pr: {
      command: "keenrule check --base origin/main",
      fail: {
        badge: "FAIL · 115 ms",
        status: "5 errors caught against base revision · bash scripts/demo.sh",
        actionLabel: "Feed Fix Prompt to Agent \u2192",
        output: `<span class="t-prompt">$</span> <span class="t-cmd">keenrule check --base origin/main</span>
<span class="t-err">keenrule [FAIL]</span> scanned 6 files (python, ts) in <span class="t-warn">115ms</span> &mdash; <span class="t-err">5 error(s)</span>

1. <span class="t-err">ERROR KEEN001</span> services/auth/login.py
   <span class="t-cyan">Fix:</span> Add tests under services/auth/ (billing test edits do not cover auth)
2. <span class="t-err">ERROR KEEN002</span> services/billing/test_billing.py:4 <span class="t-dim">[removed]</span>
   <span class="t-cyan">Fix:</span> Restore deleted test_apply_discount and make it pass
3. <span class="t-err">ERROR KEEN007</span> services/auth/login.py:6 <span class="t-dim">[aws-access-key] (AKIA****)</span>
   <span class="t-cyan">Fix:</span> Remove hardcoded credential; load from env / secret manager
4. <span class="t-err">ERROR KEEN011</span> web/src/supabase.ts:12 <span class="t-dim">[client-service-role]</span>
   <span class="t-cyan">Fix:</span> Move SUPABASE_SERVICE_ROLE_KEY to server-only route; enable RLS
5. <span class="t-err">ERROR KEEN010</span> .keenrule.toml:8 <span class="t-dim">[tamper-detection]</span>
   <span class="t-cyan">Fix:</span> Revert policy weakening against base revision (cannot silence KEEN010)`,
      },
      pass: {
        badge: "PASS · 79 ms",
        status: "All 5 Agent Fix Prompts resolved · dashboard ready",
        actionLabel: "\u21ba Replay Violations",
        output: `<span class="t-dim"># Agent applies deterministic Fix Prompts and re-runs diff check</span>
<span class="t-prompt">$</span> <span class="t-cmd">keenrule check --base origin/main --dashboard keenrule-demo-report.html</span>
<span class="t-ok">keenrule [PASS]</span> scanned 6 files (python, ts) in <span class="t-ok">79ms</span> &mdash; 0 error(s), 0 warning(s)
  <span class="t-cyan">Dashboard:</span> keenrule-demo-report.html (self-contained offline HTML)
  <span class="t-dim">Reproduce locally: bash scripts/demo.sh --dashboard keenrule-demo-report.html</span>`,
      },
    },

    release: {
      command: "keenrule check --all · fix --pin-actions · review-prompt",
      fail: {
        badge: "AUDIT · 326 ms",
        status: "Pre-release sweep found 2 blockers across 982 files",
        actionLabel: "Auto-Pin & Export SARIF \u2192",
        output: `<span class="t-prompt">$</span> <span class="t-cmd">keenrule check --all --coverage lcov.info --min-coverage 80</span>
<span class="t-err">keenrule [FAIL]</span> scanned 982 files in <span class="t-warn">326ms</span> &mdash; <span class="t-err">2 error(s)</span>, 0 LLM tokens

1. <span class="t-err">ERROR KEEN008</span> <span class="t-dim">(ci-supply-chain)</span> .github/workflows/ci.yml:11 <span class="t-dim">[actions/checkout@v4]</span>
   <span class="t-cyan">Fix:</span> Run keenrule fix --pin-actions to pin a 40-char commit SHA # v4
2. <span class="t-err">ERROR KEEN009</span> <span class="t-dim">(diff-coverage)</span> src/payments.ts:42 <span class="t-dim">[25%&lt;80%]</span>
   <span class="t-cyan">Fix:</span> Add tests executing lines 42, 43, 45 before tagging release
<span class="t-dim"># CI gate: uses: michaelbrewer/keenrule@2f2de319fba5a49161b18b75c6e54e67f491847c # v0.6.2</span>`,
      },
      pass: {
        badge: "READY · 298 ms",
        status: "Actions SHA-pinned · SARIF 2.1.0 & review packet emitted",
        actionLabel: "\u21ba Replay Audit",
        output: `<span class="t-prompt">$</span> <span class="t-cmd">keenrule fix --pin-actions &amp;&amp; keenrule check --all --format sarif &gt; keenrule.sarif</span>
  <span class="t-ok">Pinned:</span> actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4
<span class="t-ok">keenrule [PASS]</span> scanned 982 files in <span class="t-ok">298ms</span> &mdash; 0 error(s) · SARIF 2.1.0 written

<span class="t-prompt">$</span> <span class="t-cmd">keenrule review-prompt --base origin/main</span>
  <span class="t-cyan">Ready:</span> Cross-model review packet emitted (diff stats + verified blind spots)`,
      },
    },
  };

  function bindLanding(doc, nav) {
    const d = doc || (typeof document !== "undefined" ? document : null);
    const navigatorObj = nav || (typeof navigator !== "undefined" ? navigator : null);
    if (!d) {
      return null;
    }

    const consoleEl = d.getElementById("demo");
    const outputEl = d.getElementById("consoleOutput");
    const cmdBarEl = d.getElementById("consoleCmd");
    const badgeEl = d.getElementById("consoleBadge");
    const statusEl = d.getElementById("consoleStatus");
    const actionBtn = d.getElementById("consoleAction");
    const panelEl = d.getElementById("consolePanel");
    const eyeEl = d.getElementById("consoleEye");
    const tabs = Array.from(d.querySelectorAll(".kr-tab"));

    let controller = null;

    if (consoleEl && outputEl && tabs.length && consoleEl.dataset.krBound !== "true") {
      consoleEl.dataset.krBound = "true";

      let activeStage = "live";
      let resolved = false;

      function render() {
        const stage = STAGES[activeStage] || STAGES.live;
        const view = resolved ? stage.pass : stage.fail;

        consoleEl.dataset.state = resolved ? "pass" : "fail";
        outputEl.innerHTML = view.output;
        if (cmdBarEl) cmdBarEl.textContent = stage.command;
        if (badgeEl) badgeEl.textContent = view.badge;
        if (statusEl) statusEl.textContent = view.status;
        if (actionBtn) actionBtn.textContent = view.actionLabel;
        if (panelEl) panelEl.setAttribute("aria-labelledby", `tab-${activeStage}`);
        if (eyeEl && eyeEl.classList) {
          eyeEl.classList.toggle("is-intercept", !resolved);
        }

        tabs.forEach((btn) => {
          const isSelected = btn.dataset.stage === activeStage;
          btn.classList.toggle("active", isSelected);
          btn.setAttribute("aria-selected", isSelected ? "true" : "false");
          btn.setAttribute("tabindex", isSelected ? "0" : "-1");
        });
      }

      function selectStage(stageKey) {
        if (!STAGES[stageKey]) return;
        activeStage = stageKey;
        resolved = false;
        render();
      }

      function toggleResolve() {
        resolved = !resolved;
        render();
      }

      tabs.forEach((btn) => {
        btn.addEventListener("click", () => selectStage(btn.dataset.stage));
        btn.addEventListener("keydown", (event) => {
          const idx = STAGE_ORDER.indexOf(btn.dataset.stage);
          if (idx === -1) return;
          let nextIdx = -1;
          if (event.key === "ArrowRight") nextIdx = (idx + 1) % STAGE_ORDER.length;
          else if (event.key === "ArrowLeft") nextIdx = (idx - 1 + STAGE_ORDER.length) % STAGE_ORDER.length;
          else if (event.key === "Home") nextIdx = 0;
          else if (event.key === "End") nextIdx = STAGE_ORDER.length - 1;
          if (nextIdx !== -1) {
            event.preventDefault();
            const nextKey = STAGE_ORDER[nextIdx];
            selectStage(nextKey);
            const nextTab = tabs.find((t) => t.dataset.stage === nextKey);
            if (nextTab && typeof nextTab.focus === "function") {
              nextTab.focus();
            }
          }
        });
      });

      if (actionBtn) {
        actionBtn.addEventListener("click", toggleResolve);
      }

      render();
      controller = { selectStage, toggleResolve, getState: () => ({ activeStage, resolved }) };
    }

    const copyBtn = d.getElementById("copyQuickCmd");
    const cmdEl = d.getElementById("quickCmdText");
    if (copyBtn && cmdEl && copyBtn.dataset.krBound !== "true") {
      copyBtn.dataset.krBound = "true";
      copyBtn.addEventListener("click", async () => {
        try {
          if (!navigatorObj || !navigatorObj.clipboard || typeof navigatorObj.clipboard.writeText !== "function") {
            throw new Error("clipboard unavailable");
          }
          await navigatorObj.clipboard.writeText(cmdEl.textContent);
          copyBtn.textContent = "Copied";
          setTimeout(() => {
            copyBtn.textContent = "Copy";
          }, 1800);
        } catch {
          copyBtn.textContent = "Select and copy";
        }
      });
    }

    return controller;
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { STAGES, STAGE_ORDER, bindLanding };
    return;
  }

  if (typeof root.document$ !== "undefined") {
    root.document$.subscribe(() => bindLanding());
  } else if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", () => bindLanding());
    } else {
      bindLanding();
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
