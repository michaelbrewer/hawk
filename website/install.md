---
title: Install
description: Install the Hawk CLI from source or GitHub Releases, then confirm the binary is on PATH.
---

# Install

Hawk ships as a single native Rust binary for macOS, Linux, and Windows. Current release: **v0.2.0**.

## From GitHub Releases

Prebuilt archives and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/michaelbrewer/hawk/releases). Verify the checksum before putting `hawk` on `PATH`. The archives are `mise`-compatible.

## From source

Requires Rust 1.85+ / Edition 2024.

```bash
git clone https://github.com/michaelbrewer/hawk.git
cd hawk
cargo install --path .
hawk --version
```

## Homebrew

A formula template lives in [`packaging/homebrew/hawk.rb`](https://github.com/michaelbrewer/hawk/blob/main/packaging/homebrew/hawk.rb). Use the checksums from the matching release.

## Confirm the install

```bash
hawk --version
hawk languages
```

Next: [Quick start](quick-start.md).
