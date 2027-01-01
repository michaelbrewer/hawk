"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const Module = require("node:module");
const path = require("node:path");

function loadExtension(options = {}) {
  const state = {
    started: 0,
    stopped: 0,
    clientArgs: null,
    commands: new Map(),
    infoMessages: [],
    warningMessages: [],
    errorMessages: [],
    clipboardText: null,
    execFileCalls: [],
  };

  const mockVscode = {
    workspace: {
      workspaceFolders:
        options.workspaceFolders !== undefined
          ? options.workspaceFolders
          : [{ uri: { fsPath: "/repo" } }],
      getConfiguration(section) {
        assert.equal(section, "keenrule");
        return {
          get(key, fallback) {
            assert.equal(key, "binaryPath");
            return options.binaryPath ?? fallback;
          },
        };
      },
    },
    commands: {
      registerCommand(id, handler) {
        state.commands.set(id, handler);
        return { id, dispose() {} };
      },
    },
    window: {
      activeTextEditor:
        options.activeTextEditor !== undefined
          ? options.activeTextEditor
          : { document: { uri: { fsPath: "/repo/app.js", toString: () => "file:///repo/app.js" } } },
      showInformationMessage(msg) {
        state.infoMessages.push(msg);
      },
      showWarningMessage(msg) {
        state.warningMessages.push(msg);
      },
      showErrorMessage(msg) {
        state.errorMessages.push(msg);
      },
    },
    languages: {
      getDiagnostics(uri) {
        assert.ok(uri);
        return options.diagnostics ?? [];
      },
    },
    env: {
      clipboard: {
        writeText(text) {
          state.clipboardText = text;
          return Promise.resolve();
        },
      },
    },
  };

  const originalLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "vscode") {
      return mockVscode;
    }
    if (request === "vscode-languageclient/node") {
      return {
        LanguageClient: class MockLanguageClient {
          constructor(id, name, serverOptions, clientOptions) {
            state.clientArgs = { id, name, serverOptions, clientOptions };
          }
          start() {
            state.started += 1;
            return Promise.resolve("started");
          }
          stop() {
            state.stopped += 1;
            return Promise.resolve("stopped");
          }
        },
      };
    }
    if (request === "node:child_process") {
      return {
        execFile(command, args, execOptions, callback) {
          state.execFileCalls.push({ command, args, execOptions });
          if (options.execFileImpl) {
            options.execFileImpl(command, args, execOptions, callback);
            return;
          }
          callback(null, JSON.stringify({ passed: true, elapsed_ms: 42, summary: { errors: 0, warnings: 0 } }), "");
        },
      };
    }
    return originalLoad.call(this, request, parent, isMain);
  };

  try {
    const extPath = path.resolve(__dirname, "extension.js");
    delete require.cache[extPath];
    const ext = require(extPath);
    return { ext, state };
  } finally {
    Module._load = originalLoad;
  }
}

test("activate spawns keenrule lsp with configured binaryPath and deactivate stops client", async () => {
  const { ext, state } = loadExtension({ binaryPath: "/custom/keenrule" });
  const context = { subscriptions: [] };

  assert.equal(await ext.activate(context), "started");
  assert.equal(state.started, 1);
  assert.deepEqual(state.clientArgs, {
    id: "keenrule",
    name: "Keenrule Language Server",
    serverOptions: { command: "/custom/keenrule", args: ["lsp"] },
    clientOptions: { documentSelector: [{ scheme: "file" }] },
  });
  assert.equal(state.commands.has("keenrule.checkWorkspace"), true);
  assert.equal(state.commands.has("keenrule.copyFixPrompt"), true);
  assert.equal(context.subscriptions.length, 2);

  assert.equal(await ext.deactivate(), "stopped");
  assert.equal(state.stopped, 1);
  assert.equal(await ext.deactivate(), undefined);
});

test("formatFixPrompts handles empty input and formats numbered Agent Fix Prompts", () => {
  const { ext } = loadExtension();

  assert.equal(ext.formatFixPrompts("/repo/app.js", []), "");

  const formatted = ext.formatFixPrompts("/repo/app.js", [
    {
      code: "KEEN004",
      severity: 0,
      range: { start: { line: 9, character: 0 } },
      message: "Empty catch block.\nFix: Rethrow or handle the error.",
    },
    {
      code: { value: "KEEN006" },
      severity: 1,
      range: { start: { line: 24, character: 0 } },
      message: "Unused function helper.",
    },
    {
      message: "Generic guardrail note.",
    },
  ]);

  assert.equal(
    formatted,
    [
      "Fix the following Keenrule guardrail findings in /repo/app.js:",
      "",
      "1. [KEEN004] (error) Line 10: Empty catch block.",
      "   Fix: Rethrow or handle the error.",
      "2. [KEEN006] (warning) Line 25: Unused function helper.",
      "3. Line 1: Generic guardrail note.",
    ].join("\n")
  );
});

test("keenrule.copyFixPrompt filters keenrule diagnostics, writes clipboard, and notifies user", async () => {
  const { ext, state } = loadExtension({
    diagnostics: [
      {
        source: "eslint",
        code: "no-unused-vars",
        severity: 1,
        range: { start: { line: 1 } },
        message: "Ignore me.",
      },
      {
        source: "keenrule",
        code: "KEEN007",
        severity: 0,
        range: { start: { line: 4 } },
        message: "Hardcoded secret.\nFix: Move to environment variable.",
      },
      {
        source: "keenrule",
        code: "KEEN006",
        severity: 1,
        range: { start: { line: 11 } },
        message: "Unused export.",
      },
    ],
  });

  await ext.activate({ subscriptions: [] });
  await state.commands.get("keenrule.copyFixPrompt")();

  assert.equal(
    state.clipboardText,
    [
      "Fix the following Keenrule guardrail findings in /repo/app.js:",
      "",
      "1. [KEEN007] (error) Line 5: Hardcoded secret.",
      "   Fix: Move to environment variable.",
      "2. [KEEN006] (warning) Line 12: Unused export.",
    ].join("\n")
  );
  assert.deepEqual(state.infoMessages, [
    "Keenrule: Copied 2 agent fix prompt(s) to clipboard.",
  ]);
});

test("keenrule.copyFixPrompt notifies without touching clipboard when empty or no editor", async () => {
  const empty = loadExtension({
    diagnostics: [{ source: "eslint", message: "Not keenrule." }],
  });
  await empty.ext.activate({ subscriptions: [] });
  await empty.state.commands.get("keenrule.copyFixPrompt")();
  assert.equal(empty.state.clipboardText, null);
  assert.deepEqual(empty.state.infoMessages, [
    "Keenrule: No guardrail diagnostics found for the active file.",
  ]);

  const noEditor = loadExtension({ activeTextEditor: null });
  await noEditor.ext.activate({ subscriptions: [] });
  await noEditor.state.commands.get("keenrule.copyFixPrompt")();
  assert.equal(noEditor.state.clipboardText, null);
  assert.deepEqual(noEditor.state.infoMessages, [
    "Keenrule: No active file editor.",
  ]);
});

test("keenrule.checkWorkspace runs argv-only execFile and summarizes clean and failing reports", async () => {
  const clean = loadExtension({ binaryPath: "/opt/keenrule" });
  await clean.ext.activate({ subscriptions: [] });
  await clean.state.commands.get("keenrule.checkWorkspace")();

  assert.equal(clean.state.execFileCalls.length, 1);
  assert.equal(clean.state.execFileCalls[0].command, "/opt/keenrule");
  assert.deepEqual(clean.state.execFileCalls[0].args, [
    "check",
    "--format",
    "json",
    "/repo",
  ]);
  assert.deepEqual(clean.state.infoMessages, [
    "Keenrule: 0 error(s), 0 warning(s) in 42ms.",
  ]);
  assert.deepEqual(clean.state.warningMessages, []);

  const failing = loadExtension({
    binaryPath: "/opt/keenrule",
    execFileImpl(_cmd, _args, _opts, cb) {
      const err = new Error("exit status 1");
      err.code = 1;
      cb(
        err,
        JSON.stringify({
          passed: false,
          elapsed_ms: 88,
          summary: { errors: 2, warnings: 1 },
        }),
        ""
      );
    },
  });
  await failing.ext.activate({ subscriptions: [] });
  await failing.state.commands.get("keenrule.checkWorkspace")();

  assert.deepEqual(failing.state.warningMessages, [
    "Keenrule: 2 error(s), 1 warning(s) in 88ms.",
  ]);
  assert.deepEqual(failing.state.errorMessages, []);
});

test("keenrule.checkWorkspace handles missing binary, invalid output, and missing workspace", async () => {
  const missing = loadExtension({
    binaryPath: "/missing/keenrule",
    execFileImpl(_cmd, _args, _opts, cb) {
      const err = new Error("spawn /missing/keenrule ENOENT");
      err.code = "ENOENT";
      cb(err, "", "");
    },
  });
  await missing.ext.activate({ subscriptions: [] });
  await missing.state.commands.get("keenrule.checkWorkspace")();
  assert.deepEqual(missing.state.errorMessages, [
    "Keenrule binary not found: /missing/keenrule. Check the keenrule.binaryPath setting.",
  ]);

  const badJson = loadExtension({
    execFileImpl(_cmd, _args, _opts, cb) {
      cb(new Error("boom"), "not json", "stderr detail");
    },
  });
  await badJson.ext.activate({ subscriptions: [] });
  await badJson.state.commands.get("keenrule.checkWorkspace")();
  assert.deepEqual(badJson.state.errorMessages, [
    "Keenrule check failed: stderr detail",
  ]);

  const noWorkspace = loadExtension({ workspaceFolders: [] });
  await noWorkspace.ext.activate({ subscriptions: [] });
  await noWorkspace.state.commands.get("keenrule.checkWorkspace")();
  assert.equal(noWorkspace.state.execFileCalls.length, 0);
  assert.deepEqual(noWorkspace.state.warningMessages, [
    "Keenrule: Open a workspace folder to run a guardrail check.",
  ]);
});
