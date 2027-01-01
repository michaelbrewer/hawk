"use strict";

const { execFile } = require("node:child_process");
const vscode = require("vscode");
const { LanguageClient } = require("vscode-languageclient/node");

let client;

function getBinaryPath() {
  return vscode.workspace.getConfiguration("keenrule").get("binaryPath", "keenrule");
}

function formatFixPrompts(uriPath, diagnostics) {
  if (!diagnostics || diagnostics.length === 0) {
    return "";
  }
  const lines = diagnostics.map((d, index) => {
    const rawCode =
      typeof d.code === "object" && d.code !== null ? d.code.value : d.code;
    const code = rawCode ? `[${rawCode}] ` : "";
    const severity =
      d.severity === 0 ? "(error) " : d.severity === 1 ? "(warning) " : "";
    const line = (d.range?.start?.line ?? 0) + 1;
    const message = String(d.message ?? "")
      .trim()
      .replace(/\r?\n/g, "\n   ");
    return `${index + 1}. ${code}${severity}Line ${line}: ${message}`;
  });
  return `Fix the following Keenrule guardrail findings in ${uriPath}:\n\n${lines.join("\n")}`;
}

function checkWorkspace() {
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder) {
    vscode.window.showWarningMessage(
      "Keenrule: Open a workspace folder to run a guardrail check."
    );
    return Promise.resolve();
  }

  const command = getBinaryPath();
  const args = ["check", "--format", "json", folder.uri.fsPath];

  return new Promise((resolve) => {
    execFile(
      command,
      args,
      { maxBuffer: 10 * 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err && err.code === "ENOENT") {
          vscode.window.showErrorMessage(
            `Keenrule binary not found: ${command}. Check the keenrule.binaryPath setting.`
          );
          resolve();
          return;
        }

        // keenrule check exits non-zero when findings exist while still emitting JSON on stdout.
        let report;
        try {
          report = JSON.parse(stdout);
        } catch {
          const detail = (
            stderr ||
            err?.message ||
            "Invalid JSON output from keenrule check."
          ).trim();
          vscode.window.showErrorMessage(`Keenrule check failed: ${detail}`);
          resolve();
          return;
        }

        const errors = report?.summary?.errors ?? 0;
        const warnings = report?.summary?.warnings ?? 0;
        const elapsed = report?.elapsed_ms ?? 0;
        const message = `Keenrule: ${errors} error(s), ${warnings} warning(s) in ${elapsed}ms.`;

        if (errors > 0 || warnings > 0 || report?.passed === false) {
          vscode.window.showWarningMessage(message);
        } else {
          vscode.window.showInformationMessage(message);
        }
        resolve();
      }
    );
  });
}

async function copyFixPrompt() {
  const editor = vscode.window.activeTextEditor;
  if (!editor) {
    vscode.window.showInformationMessage("Keenrule: No active file editor.");
    return;
  }

  const uri = editor.document.uri;
  const diagnostics = vscode.languages
    .getDiagnostics(uri)
    .filter((d) => d.source === "keenrule");

  if (diagnostics.length === 0) {
    vscode.window.showInformationMessage(
      "Keenrule: No guardrail diagnostics found for the active file."
    );
    return;
  }

  const prompt = formatFixPrompts(uri.fsPath || uri.toString(), diagnostics);
  await vscode.env.clipboard.writeText(prompt);
  vscode.window.showInformationMessage(
    `Keenrule: Copied ${diagnostics.length} agent fix prompt(s) to clipboard.`
  );
}

function activate(context) {
  const command = getBinaryPath();

  const serverOptions = {
    command,
    args: ["lsp"],
  };

  const clientOptions = {
    documentSelector: [{ scheme: "file" }],
  };

  client = new LanguageClient(
    "keenrule",
    "Keenrule Language Server",
    serverOptions,
    clientOptions
  );

  const checkCmd = vscode.commands.registerCommand(
    "keenrule.checkWorkspace",
    checkWorkspace
  );
  const copyCmd = vscode.commands.registerCommand(
    "keenrule.copyFixPrompt",
    copyFixPrompt
  );
  context?.subscriptions?.push(checkCmd, copyCmd);

  return client.start();
}

function deactivate() {
  const current = client;
  client = undefined;
  return current ? current.stop() : undefined;
}

module.exports = { activate, deactivate, formatFixPrompts };
