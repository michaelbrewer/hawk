---
title: Install
description: Install the Hawk CLI from GitHub Releases, Homebrew, or source, then confirm the binary is on PATH.
---

# Install

Hawk ships as a single native Rust binary for macOS, Linux, and Windows. Current release: **v0.2.0**.

## From GitHub Releases

Prebuilt archives and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/michaelbrewer/hawk/releases). Verify the checksum before putting `hawk` on `PATH`. The archives are `mise`-compatible.

Linux x86_64 example:

```bash
curl -fsSL -o hawk-x86_64-unknown-linux-gnu.tar.gz \
  https://github.com/michaelbrewer/hawk/releases/download/v0.2.0/hawk-x86_64-unknown-linux-gnu.tar.gz
curl -fsSL -o SHA256SUMS.txt \
  https://github.com/michaelbrewer/hawk/releases/download/v0.2.0/SHA256SUMS.txt
grep ' hawk-x86_64-unknown-linux-gnu.tar.gz$' SHA256SUMS.txt | sha256sum -c -
tar -xzf hawk-x86_64-unknown-linux-gnu.tar.gz
install -m 755 hawk "$HOME/.local/bin/hawk"
hawk --version
```

Use the matching archive for your OS and CPU: `hawk-aarch64-apple-darwin.tar.gz`, `hawk-x86_64-apple-darwin.tar.gz`, `hawk-aarch64-unknown-linux-gnu.tar.gz`, or `hawk-x86_64-pc-windows-msvc.zip`.

## From source

Requires Rust 1.85+ / Edition 2024.

```bash
git clone https://github.com/michaelbrewer/hawk.git
cd hawk
cargo install --path .
hawk --version
```

## Homebrew

The formula in [`packaging/homebrew/hawk.rb`](https://github.com/michaelbrewer/hawk/blob/main/packaging/homebrew/hawk.rb) pins the v0.2.0 release archives and `SHA256SUMS.txt` hashes.

## Confirm the install

```bash
hawk --version
hawk languages
```

Next: [Quick start](quick-start.md).
