# Open-Core Licensing (MIT) and Control-Plane Repository Boundary

The `keenrule` Rust CLI, local checks, MCP server, agent hooks, and offline HTML dashboard remain permissively licensed under **MIT** in this public repository. The **Keenrule Cloud Hosted Control Plane**—multi-repo analytics, centralized locked org policies, waiver approvals, SSO/SCIM/RBAC, compliance exports, and token-ROI telemetry—lives in a separate private, closed-source repository (`keenrule-cloud`, currently prototyped in gitignored `cloud-poc/`).

This two-repo boundary protects commercial viability and deters cloning better than restrictive CLI licensing:

- **Frictionless distribution**: MIT clears bottom-up developer adoption and enterprise security/legal review with zero BSL/SSPL procurement friction, embedding `keenrule` in CI/PR pipelines and AI agent loops.
- **Operational moat**: Commercial value sits in the control plane—org-wide locked policy sync, audit trails, SOC 2/ISO evidence, SSO/RBAC, VPC self-hosted packaging, and brand/trademark—none of which a fork of the stateless CLI receives.
- **Clean code isolation**: The two repositories meet strictly at the versioned `CheckReport` JSON schema (`POST /v1/reports`, ADR 0001) and sibling `ReadinessReport` schema (ADR 0009), so zero proprietary code ever enters the open-source repo.

## Considered Options

- **Single-repo AGPL / BSL / SSPL license**: Tries to deter clones via source-available or copyleft terms, but triggers enterprise legal bans on developer/CI tooling, slows bottom-up adoption, and complicates contributor licensing inside one repo.

## Consequences

- Clear, durable contributor expectations on the open-source CLI—no surprise relicensing rug-pulls.
- The "Keenrule" name and brand must be protected via trademark policy independently of the MIT code license.
- `CheckReport` `schema_version` backward compatibility (ADR 0001) becomes a hard contract between the public CLI and `keenrule-cloud`.
