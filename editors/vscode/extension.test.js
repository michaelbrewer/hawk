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
        assert.equal(section, "hawk");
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

test("activate spawns hawk lsp with configured binaryPath and deactivate stops client", async () => {
  const { ext, state } = loadExtension({ binaryPath: "/custom/hawk" });
  const context = { subscriptions: [] };

  assert.equal(await ext.activate(context), "started");
  assert.equal(state.started, 1);
  assert.deepEqual(state.clientArgs, {
    id: "hawk",
    name: "Hawk Language Server",
    serverOptions: { command: "/custom/hawk", args: ["lsp"] },
    clientOptions: { documentSelector: [{ scheme: "file" }] },
  });
  assert.equal(state.commands.has("hawk.checkWorkspace"), true);
  assert.equal(state.commands.has("hawk.copyFixPrompt"), true);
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
      code: "HAWK004",
      severity: 0,
      range: { start: { line: 9, character: 0 } },
      message: "Empty catch block.\nFix: Rethrow or handle the error.",
    },
    {
      code: { value: "HAWK006" },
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
      "Fix the following Hawk guardrail findings in /repo/app.js:",
      "",
      "1. [HAWK004] (error) Line 10: Empty catch block.",
      "   Fix: Rethrow or handle the error.",
      "2. [HAWK006] (warning) Line 25: Unused function helper.",
      "3. Line 1: Generic guardrail note.",
    ].join("\n")
  );
});

test("hawk.copyFixPrompt filters hawk diagnostics, writes clipboard, and notifies user", async () => {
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
        source: "hawk",
        code: "HAWK007",
        severity: 0,
        range: { start: { line: 4 } },
        message: "Hardcoded secret.\nFix: Move to environment variable.",
      },
      {
        source: "hawk",
        code: "HAWK006",
        severity: 1,
        range: { start: { line: 11 } },
        message: "Unused export.",
      },
    ],
  });

  await ext.activate({ subscriptions: [] });
  await state.commands.get("hawk.copyFixPrompt")();

  assert.equal(
    state.clipboardText,
    [
      "Fix the following Hawk guardrail findings in /repo/app.js:",
      "",
      "1. [HAWK007] (error) Line 5: Hardcoded secret.",
      "   Fix: Move to environment variable.",
      "2. [HAWK006] (warning) Line 12: Unused export.",
    ].join("\n")
  );
  assert.deepEqual(state.infoMessages, [
    "Hawk: Copied 2 agent fix prompt(s) to clipboard.",
  ]);
});

test("hawk.copyFixPrompt notifies without touching clipboard when empty or no editor", async () => {
  const empty = loadExtension({
    diagnostics: [{ source: "eslint", message: "Not hawk." }],
  });
  await empty.ext.activate({ subscriptions: [] });
  await empty.state.commands.get("hawk.copyFixPrompt")();
  assert.equal(empty.state.clipboardText, null);
  assert.deepEqual(empty.state.infoMessages, [
    "Hawk: No guardrail diagnostics found for the active file.",
  ]);

  const noEditor = loadExtension({ activeTextEditor: null });
  await noEditor.ext.activate({ subscriptions: [] });
  await noEditor.state.commands.get("hawk.copyFixPrompt")();
  assert.equal(noEditor.state.clipboardText, null);
  assert.deepEqual(noEditor.state.infoMessages, [
    "Hawk: No active file editor.",
  ]);
});

test("hawk.checkWorkspace runs argv-only execFile and summarizes clean and failing reports", async () => {
  const clean = loadExtension({ binaryPath: "/opt/hawk" });
  await clean.ext.activate({ subscriptions: [] });
  await clean.state.commands.get("hawk.checkWorkspace")();

  assert.equal(clean.state.execFileCalls.length, 1);
  assert.equal(clean.state.execFileCalls[0].command, "/opt/hawk");
  assert.deepEqual(clean.state.execFileCalls[0].args, [
    "check",
    "--format",
    "json",
    "/repo",
  ]);
  assert.deepEqual(clean.state.infoMessages, [
    "Hawk: 0 error(s), 0 warning(s) in 42ms.",
  ]);
  assert.deepEqual(clean.state.warningMessages, []);

  const failing = loadExtension({
    binaryPath: "/opt/hawk",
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
  await failing.state.commands.get("hawk.checkWorkspace")();

  assert.deepEqual(failing.state.warningMessages, [
    "Hawk: 2 error(s), 1 warning(s) in 88ms.",
  ]);
  assert.deepEqual(failing.state.errorMessages, []);
});

test("hawk.checkWorkspace handles missing binary, invalid output, and missing workspace", async () => {
  const missing = loadExtension({
    binaryPath: "/missing/hawk",
    execFileImpl(_cmd, _args, _opts, cb) {
      const err = new Error("spawn /missing/hawk ENOENT");
      err.code = "ENOENT";
      cb(err, "", "");
    },
  });
  await missing.ext.activate({ subscriptions: [] });
  await missing.state.commands.get("hawk.checkWorkspace")();
  assert.deepEqual(missing.state.errorMessages, [
    "Hawk binary not found: /missing/hawk. Check the hawk.binaryPath setting.",
  ]);

  const badJson = loadExtension({
    execFileImpl(_cmd, _args, _opts, cb) {
      cb(new Error("boom"), "not json", "stderr detail");
    },
  });
  await badJson.ext.activate({ subscriptions: [] });
  await badJson.state.commands.get("hawk.checkWorkspace")();
  assert.deepEqual(badJson.state.errorMessages, [
    "Hawk check failed: stderr detail",
  ]);

  const noWorkspace = loadExtension({ workspaceFolders: [] });
  await noWorkspace.ext.activate({ subscriptions: [] });
  await noWorkspace.state.commands.get("hawk.checkWorkspace")();
  assert.equal(noWorkspace.state.execFileCalls.length, 0);
  assert.deepEqual(noWorkspace.state.warningMessages, [
    "Hawk: Open a workspace folder to run a guardrail check.",
  ]);
});
