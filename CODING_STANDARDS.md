# Keenrule Coding Standards

## Core Principles
1. **No paper cuts or workarounds:** Fix root causes in shared modules (`parse.rs`, `lang.rs`, `checks.rs`) rather than patching symptoms or scattering `#[allow(...)]` suppressions.
2. **Zero warnings gate:** All code must pass `cargo clippy --all-targets -- -D warnings` and `cargo test`.
3. **Minimal dependency tree:** Prefer `std` over adding new crates; keep cold release builds fast and the single binary compact.
4. **Canonical schema discipline:** All human, JSON, SARIF, HTML dashboard, and MCP outputs flow from `CheckReport` (`src/report.rs`).
5. **Dogfood first:** Every parser or check change must pass `keenrule check --all` on `keenrule` itself and leave a focused regression unit or integration test.
6. **Record non-obvious trade-offs as ADRs:** Follow `docs/adr/NNNN-slug.md` only when a decision is hard to reverse, surprising without context, and the result of a real trade-off.
7. **Conventional Commits:** Every commit must match `<type>(<scope>)?: <description>` (enforced locally via `.git/hooks/commit-msg`).
