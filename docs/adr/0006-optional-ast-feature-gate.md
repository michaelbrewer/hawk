# Optional Cargo Feature Gate for Future Tree-Sitter AST Call Graphs

Keenrule keeps Tree-sitter grammars and AST-backed call-graph enrichment behind an opt-in Cargo feature (`--features ast`) scoped to `src/parse.rs`, rather than compiling C/C++ grammars into the default build. Default `cargo build --release` stays zero-C-dep, finishes in under 7 seconds, and produces a ~4.4 MB single binary.

## Considered Options

- **Always-on Tree-sitter grammars:** Improves overload resolution, member-call edges, and scope-aware dead-code (`KEEN006`) accuracy out of the box, but adds C/C++ toolchain requirements, grammar ABI drift (notably Kotlin/C#), slower cold builds, and a substantially larger binary for every user.
- **External plugins only (no built-in AST path):** Avoids grammar maintenance entirely, but forces teams to install and configure per-language analyzers (`pmd`, `detekt`, `phpstan`, `golangci-lint`) just to narrow cross-file call-graph false negatives.

## Consequences

- `src/parse.rs` remains the sole parsing seam: `src/checks.rs`, `src/policy.rs`, and `CheckReport` consume the same symbol/reference structs whether produced by the lexical scanner or an opt-in AST backend.
- Builds without `--features ast` continue to match ADR 0003 trade-offs: fast lexical scans with zero C dependencies and opt-in `[[plugins]]` for compiler-grade checks.
- Adding a language grammar under `ast` requires declaring it optional in `Cargo.toml` and gating its adapter inside `src/parse.rs` with parity tests against the lexical baseline.
- Binary distribution can publish a lean default artifact alongside an optional `+ast` build when demand justifies the CI matrix cost.
