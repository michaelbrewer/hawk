# Canonical `CheckReport` JSON Schema as the Open-Core Seam

All guardrail findings flow through a single versioned `CheckReport` JSON schema (`src/report.rs`). The open-source CLI writes this schema to stdout (`--format json`), renders it into an offline HTML dashboard (`--dashboard`), and converts it to SARIF 2.1.0, while any future commercial hosted dashboard ingests the exact same payload via `POST /v1/reports` without ever requiring raw source code to leave the developer machine or CI runner.

## Considered Options

- **Separate CLI and cloud data models**: Faster to diverge early, but creates drift between local developer output and hosted dashboards and forces raw code uploads for server-side re-analysis.

## Consequences

- Breaking changes to `CheckReport` require bumping `schema_version` and maintaining backward-compatible ingestion.
- Local and hosted views stay 100% consistent by construction.
