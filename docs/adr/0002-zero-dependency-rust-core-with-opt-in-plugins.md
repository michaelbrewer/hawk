# Zero-Runtime-Dependency Rust Core with Opt-In External Plugins

`keenrule` compiles to a single native Rust binary with no mandatory external scanners, runtimes (Python/Node/JVM), or auto-downloaded tools. Deeper domain scanners (Trivy, Semgrep, Gitleaks, Roslyn/dotnet analyzers, OSV-Scanner) are integrated strictly as explicit opt-in `[[plugins]]` in `.keenrule.toml`, backed by 17 built-in structured SARIF/JSON plugin presets.

## Considered Options

- **Bundle or auto-download third-party scanners (e.g., Trivy, Vulture, Knip)**: Broadens day-one coverage, but inherits upstream supply-chain risk, slows local agent loops, and breaks air-gapped enterprise environments.

## Consequences

- Core guardrails (`KEEN001`–`KEEN008`) run offline in tens of milliseconds on any developer machine or CI runner.
- Teams needing CVE/container/deep semantic scanning explicitly pin and audit their own local plugin binaries.
