# Lexical Comment/String-Aware Scanner Before Tree-Sitter ASTs

v0.1 parses all 12 supported languages using a shared, comment- and string-aware lexical/block scanner (`src/parse.rs`) paired with `git ls-files` and multi-threaded identifier counting, rather than bundling 12 compiled Tree-sitter C/C++ grammars upfront. This keeps release builds under 3 seconds, the binary at ~3.5 MB, and full 1,000-file scans around ~145 ms while we validate rule signal-to-noise across real repositories.

## Considered Options

- **Tree-sitter grammars for all 12 languages in v0.1**: Higher semantic precision for overloaded symbols and complex scopes, but introduces C/C++ build friction, grammar ABI skew (notably Kotlin/C#), and much heavier compile times during early iteration.

## Consequences

- Dead-code detection (`HAWK006`) can miss unused functions whose names collide with common identifiers elsewhere (false negatives) and relies on framework entrypoint lists for reflection-wired methods.
- All parsing sits behind `src/parse.rs` so individual languages can graduate to Tree-sitter incrementally without changing `src/checks.rs` or `CheckReport`.
