# Agent notes

Keenrule is a local Rust guardrail CLI. Follow [CONTRIBUTING.md](CONTRIBUTING.md) and [CODING_STANDARDS.md](CODING_STANDARDS.md).

## User-facing changes must update the site

If a change affects install steps, CLI flags, rule codes, hooks, CI templates, configuration, or other user-facing behavior, update the Zensical site in the same PR:

- Landing and marketing copy: `website/index.md`
- Install, quick start, rules, integrations, configuration: `website/*.md`
- Architecture decisions: `docs/adr/` (published through the `website/adr` symlink)
- Site preview, new pages, Pages switch, first deploy, and rollback: [CONTRIBUTING.md](CONTRIBUTING.md)

Do not treat `docs/index.html` as the live site after the Zensical migration. If a concurrent change still lands on `docs/index.html`, port it with this map:

- Hero, KPI strip, demo, rule cards, languages, agents, open-core: `website/index.md`
- Rule behavior and codes: `website/rules.md`
- Hooks, CI, MCP, LSP: `website/integrations.md`

Keep rule codes in `website/rules.md` aligned with `src/sarif.rs`. Preview with `zensical serve` and verify with `zensical build --strict`.

Internal launch material in `docs/LAUNCH_KIT.md` and `docs/BRAND_KIT.md` stays unpublished.
