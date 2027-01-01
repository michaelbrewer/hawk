# Keenrule LSP Editor Setup

`keenrule lsp` speaks standard Language Server Protocol (JSON-RPC 2.0 over stdio with `Content-Length` framing). It publishes inline diagnostics on open and save and offers real `WorkspaceEdit` quick-fixes where a safe deterministic edit exists.

Ensure the `keenrule` binary is on your `PATH` (or point your editor to its full path).

## Diagnostics & Quick-Fixes

- **Clean-tree on-open scanning:** Opening or saving any file runs workspace diff checks plus a fast single-file scan (`KEEN004`, `KEEN005`, `KEEN007`, `KEEN008`), so committed files show diagnostics immediately even on a clean branch. Findings are deduplicated by `(file, line, code, symbol)`.
- **Real `WorkspaceEdit` quick-fixes:**
  - `KEEN006` (dead code): appends the language-appropriate `keenrule:ignore` comment (`// keenrule:ignore`, `# keenrule:ignore`, or `-- keenrule:ignore`) to mark dynamic entrypoints.
  - `KEEN008` (CI/Kubernetes): replaces `true` with `false` for `privileged`, `allowPrivilegeEscalation`, `continue-on-error`, and `allow_failure`.
  - Findings without a safe deterministic edit emit no lightbulb action — the full `Fix:` instruction is shown directly in the diagnostic message.

## Security & Workspace Trust

- **Workspace Trust:** The VS Code extension sets `capabilities.untrustedWorkspaces.supported: false`, so it only activates in trusted workspaces.
- **External plugins:** `keenrule lsp` skips workspace `[[plugins]]` from `.keenrule.toml` by default so untrusted commands never execute automatically when opening a repo. Set `KEENRULE_TRUST_PLUGINS=1` in your editor environment only for repositories whose `.keenrule.toml` plugins you explicitly trust.

## VS Code / Cursor

Install the client dependency and launch or package the extension from this directory:

```bash
cd editors/vscode
npm install
```

- **Try it locally:** Open `editors/vscode` in VS Code or Cursor and press `F5` (Extension Development Host).
- **Run unit tests:** `npm test` (runs `node --test extension.test.js`).
- **Package as `.vsix`:**

```bash
cd editors/vscode
npx @vscode/vsce package
```

Install the generated `.vsix` via Extensions → *Install from VSIX...*.

### Commands

- **`Keenrule: Run Guardrail Check`** (`keenrule.checkWorkspace`): runs `keenrule check --format json <workspaceFolder>` (using `execFile` with argv only) and displays a summary of errors, warnings, and elapsed time.
- **`Keenrule: Copy Agent Fix Prompts for Active File`** (`keenrule.copyFixPrompt`): collects all `keenrule` diagnostics for the active editor, formats them into a numbered Agent Fix Prompt block, and copies it to the clipboard.

Override the binary path in `settings.json` if `keenrule` is not on `PATH`:

```json
{
  "keenrule.binaryPath": "/path/to/keenrule"
}
```

## Neovim (`vim.lsp.config`)

Neovim 0.11+ supports native LSP configuration in `init.lua`:

```lua
vim.lsp.config("keenrule", {
  cmd = { "keenrule", "lsp" },
  root_markers = { ".keenrule.toml", ".git" },
})
vim.lsp.enable("keenrule")
```

## Zed

Declare a language server in a local Zed extension (`extension.toml`):

```toml
[language_servers.keenrule]
name = "Keenrule"
languages = ["Rust", "TypeScript", "JavaScript", "Python", "Go"]
```

Then configure the binary in Zed's `settings.json`:

```json
{
  "lsp": {
    "keenrule": {
      "binary": {
        "path": "keenrule",
        "arguments": ["lsp"]
      }
    }
  }
}
```
