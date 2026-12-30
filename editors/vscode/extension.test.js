"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const Module = require("node:module");
const path = require("node:path");

test("activate spawns hawk lsp with configured binaryPath and deactivate stops client", async () => {
  const calls = { started: 0, stopped: 0, clientArgs: null };
  const originalLoad = Module._load;

  Module._load = function (request, parent, isMain) {
    if (request === "vscode") {
      return {
        workspace: {
          getConfiguration(section) {
            assert.equal(section, "hawk");
            return {
              get(key, fallback) {
                assert.equal(key, "binaryPath");
                return fallback === "hawk" ? "/custom/hawk" : fallback;
              },
            };
          },
        },
      };
    }
    if (request === "vscode-languageclient/node") {
      return {
        LanguageClient: class MockLanguageClient {
          constructor(id, name, serverOptions, clientOptions) {
            calls.clientArgs = { id, name, serverOptions, clientOptions };
          }
          start() {
            calls.started += 1;
            return Promise.resolve("started");
          }
          stop() {
            calls.stopped += 1;
            return Promise.resolve("stopped");
          }
        },
      };
    }
    return originalLoad.call(this, request, parent, isMain);
  };

  try {
    const extPath = path.resolve(__dirname, "extension.js");
    delete require.cache[extPath];
    const ext = require(extPath);

    assert.equal(await ext.activate(), "started");
    assert.equal(calls.started, 1);
    assert.deepEqual(calls.clientArgs, {
      id: "hawk",
      name: "Hawk Language Server",
      serverOptions: { command: "/custom/hawk", args: ["lsp"] },
      clientOptions: { documentSelector: [{ scheme: "file" }] },
    });

    assert.equal(await ext.deactivate(), "stopped");
    assert.equal(calls.stopped, 1);
  } finally {
    Module._load = originalLoad;
  }
});
