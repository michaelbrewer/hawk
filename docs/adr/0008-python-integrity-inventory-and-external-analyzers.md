# Python Integrity Inventory Without Embedding Ruff's Parser

Keenrule matches deeper Python test-integrity checks with a language-agnostic inventory (`src/integrity/`) and a Python adapter that walks comment-stripped logical lines. Lint and type depth come from optional local CLIs (`ruff`, `ty`, `pyright`, `mypy`, `bandit`, `vulture`) that degrade silently when missing. The default binary stays free of Ruff crates, Salsa, and vendored typeshed.

## Lessons from ty / Ruff

ty's speed and Python depth come from a stack Keenrule should not copy wholesale:

- **Hand-written parser (`ruff_python_parser`) + typed AST (`ruff_python_ast`).** Correct Python syntax, Pratt expressions, and error recovery. A probe crate that depended only on those two crates pulled **58** lockfile packages, compiled in ~13s, and produced a 2.2 MB binary. The crates are versioned `0.0.x` with an explicitly unstable Rust API and an MSRV that tracks Ruff (N-2).
- **Salsa incremental queries.** ty recomputes definition- and expression-level work for the language server. Keenrule is a one-shot CLI with a file-level `.keenrule/cache.json`; Ruff's own linter is also one-shot and does not use Salsa.
- **Vendored typeshed (`ty_vendored`).** Needed for a type checker, not for test-integrity inventories. Keenrule invokes `ty` instead of shipping stubs.
- **Corpus tests.** ty/Ruff lock behavior with fixture suites. Keenrule added focused inventory fixtures and git-backed integration tests rather than vendoring their corpus.

Reusing the parser crates would buy more accurate decorator and `parametrize` parsing, but it would break ADR 0002's small dependency tree, pin Keenrule to an unstable API, and still would not replace `ty` for types.

## Considered Options

- **Always-on `ruff_python_parser`:** Highest Python fidelity, but 50+ transitive crates, unstable `0.0.x` API, and a larger default binary for every Keenrule user, including non-Python repos.
- **Optional `--features python-ast` using Ruff's parser:** Fits ADR 0006's feature-gate pattern. Deferred until the structural inventory's real-repo noise justifies a second Python backend and a CI matrix.
- **Shell out to `python -c ast`:** Accurate, but violates the zero-runtime-dependency core (ADR 0002) and fails on machines without Python.
- **Tree-sitter Python under `--features ast`:** Already reserved by ADR 0006 for call graphs. A C grammar is a worse first step than either the current scanner or Ruff's pure-Rust parser.

## Decision

Keep the default lexical/structural path. Implement a Python inventory that understands pytest/unittest names, `pytestmark`, `parametrize` rows, and common assertion libraries. Invoke Ruff and ty as external tools. Record optional Ruff-parser reuse as a later `--features python-ast` candidate, not as a default dependency.

## Consequences

- Java, C#, Go, and TypeScript can fill the same `FileInventory` later without changing the diff rules.
- Integrity checks can miss exotic decorator metaprogramming that a full AST would see; those gaps are preferred over shipping an unstable parser in the default build.
- Analyzer findings are reported only when new versus the base revision. A missing `ruff` or `ty` binary skips that tool.
- Test execution (running pytest and comparing JUnit) stays out of scope / deferred.
