# Agent notes

Hawk is a local Rust guardrail CLI. Follow [CONTRIBUTING.md](CONTRIBUTING.md) and [CODING_STANDARDS.md](CODING_STANDARDS.md).

## User-facing changes must update the site

If a change affects install steps, CLI flags, rule codes, hooks, CI templates, configuration, or other user-facing behavior, update the Zensical site in the same PR:

- Landing and marketing copy: `website/index.md`
- Install, quick start, rules, integrations, configuration: `website/*.md`
- Architecture decisions: `docs/adr/` (published through the `website/adr` symlink)

Do not treat `docs/index.html` as the live site after the Zensical migration. Keep rule codes in `website/rules.md` aligned with `src/sarif.rs`. Preview with `zensical serve` and verify with `zensical build --strict`.

Internal launch material in `docs/LAUNCH_KIT.md` and `docs/BRAND_KIT.md` stays unpublished.
