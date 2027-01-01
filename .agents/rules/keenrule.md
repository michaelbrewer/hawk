# Keenrule Guardrail Rules

Before concluding any task, run `keenrule check` and resolve every reported error.

- Never delete, comment out, or skip existing tests to make checks or builds pass.
- Never write assertion-free tests; every test must assert concrete behavior or outputs.
- Add or update tests whenever you add or change production code.
- Remove unused or dead code left behind by refactors.
