"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const { STAGES, STAGE_ORDER, bindLanding } = require("./demo.js");
const source = fs.readFileSync(path.join(__dirname, "demo.js"), "utf8");
const indexSource = fs.readFileSync(path.join(__dirname, "..", "index.md"), "utf8");

function createFakeElement(id, dataset = {}) {
  const listeners = new Map();
  const attrs = new Map();
  const classes = new Set();
  return {
    id,
    dataset: { ...dataset },
    textContent: "",
    innerHTML: "",
    focused: false,
    classList: {
      toggle(name, force) {
        if (force) classes.add(name);
        else classes.delete(name);
      },
      contains(name) {
        return classes.has(name);
      },
    },
    setAttribute(key, value) {
      attrs.set(key, String(value));
    },
    getAttribute(key) {
      return attrs.get(key) ?? null;
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatch(type, event = {}) {
      const fns = listeners.get(type) || [];
      return fns.map((fn) => fn(event));
    },
    listenerCount(type) {
      return (listeners.get(type) || []).length;
    },
    focus() {
      this.focused = true;
    },
  };
}

function createFakeLandingDom() {
  const elements = {
    demo: createFakeElement("demo", { state: "fail" }),
    consoleOutput: createFakeElement("consoleOutput"),
    consoleCmd: createFakeElement("consoleCmd"),
    consoleBadge: createFakeElement("consoleBadge"),
    consoleStatus: createFakeElement("consoleStatus"),
    consoleAction: createFakeElement("consoleAction"),
    consolePanel: createFakeElement("consolePanel"),
    consoleEye: createFakeElement("consoleEye"),
    copyQuickCmd: createFakeElement("copyQuickCmd"),
    quickCmdText: createFakeElement("quickCmdText"),
  };
  elements.quickCmdText.textContent = "cargo install --git https://github.com/michaelbrewer/keenrule";

  const tabs = STAGE_ORDER.map((stage) => createFakeElement(`tab-${stage}`, { stage }));

  const doc = {
    getElementById(id) {
      return elements[id] || null;
    },
    querySelectorAll(selector) {
      return selector === ".kr-tab" ? tabs : [];
    },
  };

  return { doc, elements, tabs };
}

test("landing demo includes the four interactive views", () => {
  assert.deepEqual(STAGE_ORDER, ["live", "onboard", "pr", "release"]);
  for (const key of STAGE_ORDER) {
    const stage = STAGES[key];
    assert.ok(stage, `missing stage ${key}`);
    assert.ok(stage.command.length > 0);
    for (const mode of ["fail", "pass"]) {
      assert.ok(stage[mode].badge.length > 0);
      assert.ok(stage[mode].status.length > 0);
      assert.ok(stage[mode].actionLabel.length > 0);
      assert.ok(stage[mode].output.length > 0);
    }
  }
});

test("landing demo keeps KEEN001 through KEEN009 examples from the original site", () => {
  for (const code of ["KEEN001", "KEEN002", "KEEN005", "KEEN007", "KEEN008", "KEEN009"]) {
    assert.match(source, new RegExp(code));
  }
});

test("landing demo pins the v0.6.0 GitHub Action placeholder and real readiness tier labels", () => {
  assert.match(source, /michaelbrewer\/keenrule@&lt;40-char-v0\.6\.0-commit-sha&gt; # v0\.6\.0/);
  assert.match(source, /Tier 1: Guarded Local Editing/);
  assert.match(source, /Tier 3: Hardened Repo Posture/);
  assert.equal(STAGES.release.fail.actionLabel, "Auto-Pin & Export SARIF \u2192");
});

test("landing page includes <▸> glyph and inline animated Origami watch eye", () => {
  assert.match(indexSource, /&lt;<span class="kr-kicker-mark">&#9656;<\/span>&gt;/);
  assert.match(indexSource, /class="kr-console-eye"/);
});

test("landing console also highlights KEEN010 tamper detection and KEEN011 backend exposure", () => {
  for (const code of ["KEEN010", "KEEN011"]) {
    assert.match(source, new RegExp(code));
  }
});

test("demo.js and index.md contain zero legacy brand references", () => {
  const legacyBrand = new RegExp(["ha", "wk"].join(""), "i");
  assert.doesNotMatch(source, legacyBrand);
  assert.doesNotMatch(indexSource, legacyBrand);
});

test("bindLanding renders initial live fail state and toggles resolve/replay cleanly", () => {
  const { doc, elements, tabs } = createFakeLandingDom();
  const controller = bindLanding(doc, { clipboard: { writeText: async () => {} } });
  assert.ok(controller);

  assert.equal(elements.demo.dataset.state, "fail");
  assert.equal(elements.consoleBadge.textContent, "BLOCKED · 4 ms");
  assert.equal(tabs[0].getAttribute("aria-selected"), "true");
  assert.equal(tabs[1].getAttribute("aria-selected"), "false");
  assert.match(elements.consoleOutput.innerHTML, /git-reset-hard/);

  // Flip fail -> pass
  elements.consoleAction.dispatch("click");
  assert.equal(elements.demo.dataset.state, "pass");
  assert.equal(elements.consoleBadge.textContent, "PASS · 11 ms");
  assert.match(elements.consoleAction.textContent, /Replay/);
  assert.equal(elements.consoleEye.classList.contains("is-intercept"), false);
  assert.match(elements.consoleOutput.innerHTML, /keenrule \[PASS\]/);

  // Flip pass -> fail (replay)
  elements.consoleAction.dispatch("click");
  assert.equal(elements.demo.dataset.state, "fail");
  assert.equal(elements.consoleEye.classList.contains("is-intercept"), true);
  assert.equal(elements.consoleBadge.textContent, "BLOCKED · 4 ms");
});

test("switching lifecycle tabs resets state to fail and updates aria attributes", () => {
  const { doc, elements, tabs } = createFakeLandingDom();
  bindLanding(doc, { clipboard: { writeText: async () => {} } });

  // Resolve stage 01 first, then switch to 03 PR Gate
  elements.consoleAction.dispatch("click");
  assert.equal(elements.demo.dataset.state, "pass");

  tabs[2].dispatch("click");
  assert.equal(elements.demo.dataset.state, "fail");
  assert.equal(tabs[0].getAttribute("aria-selected"), "false");
  assert.equal(tabs[2].getAttribute("aria-selected"), "true");
  assert.equal(elements.consolePanel.getAttribute("aria-labelledby"), "tab-pr");
  assert.match(elements.consoleOutput.innerHTML, /KEEN010/);
  assert.match(elements.consoleOutput.innerHTML, /KEEN011/);

  // Resolve 03 PR Gate
  elements.consoleAction.dispatch("click");
  assert.equal(elements.demo.dataset.state, "pass");
  assert.match(elements.consoleOutput.innerHTML, /keenrule-demo-report\.html/);
});

test("keyboard arrow navigation cycles between 4 lifecycle tabs", () => {
  const { doc, elements, tabs } = createFakeLandingDom();
  bindLanding(doc, { clipboard: { writeText: async () => {} } });

  let prevented = false;
  tabs[0].dispatch("keydown", {
    key: "ArrowRight",
    preventDefault() {
      prevented = true;
    },
  });

  assert.equal(prevented, true);
  assert.equal(tabs[1].getAttribute("aria-selected"), "true");
  assert.equal(tabs[1].focused, true);
  assert.equal(elements.consoleBadge.textContent, "TIER 1 · 94 ms");

  tabs[1].dispatch("keydown", {
    key: "End",
    preventDefault() {},
  });
  assert.equal(tabs[3].getAttribute("aria-selected"), "true");
  assert.match(elements.consoleOutput.innerHTML, /KEEN008/);
});

test("copyQuickCmd copies install command and handles clipboard failure gracefully", async () => {
  const { doc, elements } = createFakeLandingDom();
  let copied = null;
  bindLanding(doc, {
    clipboard: {
      async writeText(text) {
        copied = text;
      },
    },
  });

  const [pending] = elements.copyQuickCmd.dispatch("click");
  await pending;
  assert.equal(copied, "cargo install --git https://github.com/michaelbrewer/keenrule");
  assert.equal(elements.copyQuickCmd.textContent, "Copied");

  // Failure path on a fresh DOM without clipboard API
  const fallbackDom = createFakeLandingDom();
  bindLanding(fallbackDom.doc, {});
  const [fallbackPending] = fallbackDom.elements.copyQuickCmd.dispatch("click");
  await fallbackPending;
  assert.equal(fallbackDom.elements.copyQuickCmd.textContent, "Select and copy");
});

test("bindLanding is idempotent across Zensical instant navigation reloads", () => {
  const { doc, elements, tabs } = createFakeLandingDom();
  bindLanding(doc, {});
  bindLanding(doc, {});

  assert.equal(tabs[0].listenerCount("click"), 1);
  assert.equal(elements.consoleAction.listenerCount("click"), 1);
  assert.equal(elements.copyQuickCmd.listenerCount("click"), 1);

  // Even when the console is already bound, an unbound copy button still binds.
  elements.copyQuickCmd.dataset.krBound = "";
  bindLanding(doc, {});
  assert.equal(elements.copyQuickCmd.listenerCount("click"), 2);
});
