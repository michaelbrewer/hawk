---
title: Architecture Decision Records
description: Durable design decisions for the Keenrule CLI, schema, plugins, tamper detection, readiness tiers, and unified identifiers.
---

# Architecture Decision Records

These records capture decisions that are hard to reverse, surprising without context, and the result of a real trade-off. The source files live in [`docs/adr/`](https://github.com/michaelbrewer/keenrule/tree/main/docs/adr) so the website and repository stay on the same text.

| ADR | Decision |
| --- | --- |
| [0001](0001-canonical-report-schema-open-core.md) | Canonical `CheckReport` JSON schema as the open-core seam |
| [0002](0002-zero-dependency-rust-core-with-opt-in-plugins.md) | Zero-runtime-dependency Rust core with opt-in plugins |
| [0003](0003-lexical-scanner-before-tree-sitter.md) | Lexical scanner before Tree-sitter ASTs |
| [0004](0004-open-core-licensing-and-control-plane-boundary.md) | MIT CLI and a separate commercial control plane |
| [0005](0005-incremental-cache-lsp-and-ci-supply-chain.md) | Incremental cache, stdio LSP, and regex CI checks |
| [0006](0006-optional-ast-feature-gate.md) | Optional Cargo feature gate for future AST adapters |
| [0007](0007-base-revision-tamper-detection.md) | Base-revision tamper detection for agent-edited policy |
| [0008](0008-python-integrity-inventory-and-external-analyzers.md) | Python integrity inventory without embedding Ruff's parser |
| [0009](0009-readiness-posture-schema-and-tier-model.md) | Sibling `ReadinessReport` schema and Tier 0–3 posture model |
| [0010](0010-keenrule-brand-and-identifier-unification.md) | Keenrule brand, packaging, and identifier unification |
