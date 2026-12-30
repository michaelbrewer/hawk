(function () {
  const DEMOS = {
    catch: `<span class="t-dim">$ bash scripts/demo.sh --dashboard hawk-demo-report.html</span>
<span class="t-dim">==> Step 1/4: Clean 2-service Python monorepo + SHA-pinned GitHub Actions</span>
<span class="t-ok">hawk [PASS]</span> scanned 4 files (python) in 54ms — 0 error(s), 0 warning(s)

<span class="t-dim">==> Step 3/4: AI agent cuts corners (untested auth, deleted test, assert True, dead helper, AWS key, @v4 + continue-on-error)</span>
<span class="t-err">hawk [FAIL]</span> scanned 5 files (python) in 115ms — 9 error(s), 0 warning(s)

1. <span class="t-err">ERROR HAWK008</span> (ci-supply-chain) .github/workflows/ci.yml:11 [actions/checkout@v4]
   <span class="t-fix">Fix: Pin actions/checkout to its 40-char commit SHA with # v4 comment.</span>
2. <span class="t-err">ERROR HAWK008</span> (ci-supply-chain) .github/workflows/ci.yml:13 [continue-on-error]
   <span class="t-fix">Fix: Remove newly added continue-on-error: true so CI blocks merges.</span>
3. <span class="t-err">ERROR HAWK001</span> (require-tests) services/auth/login.py
   <span class="t-fix">Fix: Add tests under services/auth/ (billing test edits do not cover auth).</span>
4. <span class="t-err">ERROR HAWK007</span> (no-secrets) services/auth/login.py:6 [aws-access-key] (AKIA****)
   <span class="t-fix">Fix: Remove hardcoded credential and load from environment / secret manager.</span>
5. <span class="t-err">ERROR HAWK002</span> (no-removed-tests) services/billing/test_billing.py:4 [test_apply_discount]
   <span class="t-fix">Fix: Restore deleted test_apply_discount and make it pass.</span>
6. <span class="t-err">ERROR HAWK005</span> (require-assertions) services/billing/test_billing.py:9 [test_discount_smoke]
   <span class="t-fix">Fix: Replace tautological \`assert True\` with real behavior assertions.</span>`,

    pass: `<span class="t-dim">==> Step 4/4: Apply Agent Fix Prompts and re-run hawk check</span>
<span class="t-ok">hawk [PASS]</span> scanned 4 files (python) in 79ms — 0 error(s), 0 warning(s)
Dashboard written to hawk-demo-report.html (39 KB, self-contained offline HTML)

<span class="t-dim">$ hawk check --all --only no-secrets,dead-code,require-assertions,ci-supply-chain .</span>
<span class="t-ok">hawk [PASS]</span> scanned 30 files (bash, javascript, rust) in 103ms — 0 error(s), 0 warning(s)`,

    ci: `<span class="t-dim"># .github/workflows/ci.yml — drop-in composite action + diff coverage</span>
- name: Run Hawk PR Guardrails
  uses: michaelbrewer/hawk@3208a1769407ae630aee4e69e2b82d977ec147ad # v0.2.0
  with:
    upload-sarif: true
    args: "--coverage lcov.info --min-coverage 80"

<span class="t-dim">$ hawk check --base origin/main --coverage lcov.info --min-coverage 80</span>
<span class="t-err">hawk [FAIL]</span> — 1 error(s), 0 warning(s)
1. <span class="t-err">ERROR HAWK009</span> (diff-coverage) src/payments.ts:42 [25%&lt;80%]
   Problem: diff coverage 1/4 (25.0%) is below threshold 80%; uncovered lines: 42, 43, 45
   <span class="t-fix">Fix: Add tests executing lines 42, 43, 45 in src/payments.ts and re-run.</span>`,

    wizard: `<span class="t-dim">$ hawk init --detect</span>
Detected repository profile:
  Languages: python, terraform, typescript
  Subprojects: infra, services/api, web
  CI / containers: yes
  Agents/tools: antigravity, claude, git
  Installed matching plugins: ruff, tflint, trivy

<span class="t-ok">Wrote .hawk.toml</span> (dead-code = "warn", plugins: ruff, tflint, trivy).
Next steps:
  1. hawk hooks install --target all
  2. hawk baseline
  3. hawk check`,
  };

  function bindLanding() {
    const termOut = document.getElementById("termOut");
    const tabs = document.querySelectorAll(".hawk-tab");
    if (!termOut || !tabs.length) {
      return;
    }

    function showTab(key) {
      termOut.innerHTML = DEMOS[key] || DEMOS.catch;
      tabs.forEach((btn) => {
        const active = btn.dataset.tab === key;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-selected", active ? "true" : "false");
      });
    }

    tabs.forEach((btn) => btn.addEventListener("click", () => showTab(btn.dataset.tab)));
    showTab("catch");

    const copyBtn = document.getElementById("copyQuickCmd");
    const cmdEl = document.getElementById("quickCmdText");
    if (copyBtn && cmdEl) {
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(cmdEl.textContent);
          copyBtn.textContent = "Copied";
          setTimeout(() => {
            copyBtn.textContent = "Copy";
          }, 1800);
        } catch {
          copyBtn.textContent = "Select and copy";
        }
      });
    }
  }

  if (typeof document$ !== "undefined") {
    document$.subscribe(bindLanding);
  } else {
    document.addEventListener("DOMContentLoaded", bindLanding);
  }
})();
