---
title: Install
description: Install the Keenrule CLI from GitHub Releases, Homebrew, or source, then confirm the binary is on PATH.
---

# Install

Keenrule ships as a single native Rust binary for macOS, Linux, and Windows. Target release: **v0.6.0**.

## From GitHub Releases

Prebuilt archives and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/michaelbrewer/keenrule/releases) once a `keenrule` release tag (starting with `v0.6.0`) is tagged. Verify the checksum before putting `keenrule` on `PATH`. The archives are `mise`-compatible.

Linux x86_64 example:

```bash
curl -fsSL -o keenrule-x86_64-unknown-linux-gnu.tar.gz \
  https://github.com/michaelbrewer/keenrule/releases/latest/download/keenrule-x86_64-unknown-linux-gnu.tar.gz
curl -fsSL -o SHA256SUMS.txt \
  https://github.com/michaelbrewer/keenrule/releases/latest/download/SHA256SUMS.txt
grep ' keenrule-x86_64-unknown-linux-gnu.tar.gz$' SHA256SUMS.txt | sha256sum -c -
tar -xzf keenrule-x86_64-unknown-linux-gnu.tar.gz
install -m 755 keenrule "$HOME/.local/bin/keenrule"
keenrule --version
```

Use the matching archive for your OS and CPU: `keenrule-aarch64-apple-darwin.tar.gz`, `keenrule-x86_64-apple-darwin.tar.gz`, `keenrule-aarch64-unknown-linux-gnu.tar.gz`, or `keenrule-x86_64-pc-windows-msvc.zip`.

## From source

Requires Rust 1.85+ / Edition 2024.

```bash
git clone https://github.com/michaelbrewer/keenrule.git
cd keenrule
cargo install --path .
keenrule --version
```

Or directly via Cargo:

```bash
cargo install --git https://github.com/michaelbrewer/keenrule
```

## Homebrew

The formula template in [`packaging/homebrew/keenrule.rb`](https://github.com/michaelbrewer/keenrule/blob/main/packaging/homebrew/keenrule.rb) pins `SHA256SUMS.txt` hashes once the `v0.6.0` Keenrule release is tagged.

## Upgrading from pre-0.6.0 installs

Remove prior pre-release config/baseline files and hook entries (`.git/hooks/pre-commit`, `.agents/hooks.json`, `.claude/settings.json`, `.cursor/hooks.json`, `.codex/hooks.json`, `.gemini/settings.json`, `.grok/hooks/`, `.github/hooks/`), then run `keenrule init --detect && keenrule hooks install --target all`.

## Confirm the install

```bash
keenrule --version
keenrule languages
```

Next: [Quick start](quick-start.md).
