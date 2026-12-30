"use strict";

const vscode = require("vscode");
const { LanguageClient } = require("vscode-languageclient/node");

let client;

function activate() {
  const command = vscode.workspace
    .getConfiguration("hawk")
    .get("binaryPath", "hawk");

  const serverOptions = {
    command,
    args: ["lsp"],
  };

  const clientOptions = {
    documentSelector: [{ scheme: "file" }],
  };

  client = new LanguageClient(
    "hawk",
    "Hawk Language Server",
    serverOptions,
    clientOptions
  );
  return client.start();
}

function deactivate() {
  return client ? client.stop() : undefined;
}

module.exports = { activate, deactivate };
