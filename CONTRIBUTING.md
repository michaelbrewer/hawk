# Contributing to Keenrule

Thanks for helping improve Keenrule. Keep changes minimal, root-cause focused, and fast to build—see [CODING_STANDARDS.md](CODING_STANDARDS.md) and [docs/adr/](docs/adr/) before opening a PR.

## Local Setup

Requirements:
- Rust toolchain supporting **edition 2024** (`Cargo.toml`)
- `git` (used by diff-scoped checks and file discovery)

```bash
git clone https://github.com/michaelbrewer/keenrule.git && cd keenrule
cargo build
# Optional: install the `keenrule` binary locally
cargo install --path .
```

Keenrule has only 6 direct crates (`clap`, `regex`, `serde`, `serde_json`, `toml`, `walkdir`). Prefer `std` over adding new dependencies; record non-obvious architectural trade-offs in `docs/adr/NNNN-slug.md`.

## Before You Push

Every PR must pass the same checks CI enforces:

```bash
cargo clippy --all-targets -- -D warnings
cargo test --locked
# Dogfood Keenrule on itself (debug or release build)
./target/debug/keenrule check --all
```

If you touch `editors/vscode/`, run its test suite as well (`node --test editors/vscode/extension.test.js`).

## Website and user-facing docs

The public site is built with [Zensical](https://zensical.org/) from `website/`, `zensical.toml`, and `overrides/`. Architecture Decision Records stay in `docs/adr/` and are published through the `website/adr` symlink.

**User-facing changes must update the site docs in the same PR.** That includes new or changed rule codes, CLI flags, install paths, hooks, CI templates, configuration keys, and landing-page claims. Update `website/rules.md` whenever `src/sarif.rs` gains a built-in `KEEN` code. Do not publish `docs/LAUNCH_KIT.md` or other internal launch material.

```bash
python3 -m pip install "zensical==0.1.8"
python3 scripts/check-site-rules.py
python3 scripts/test_check_site_rules.py
node --test website/javascripts/demo.test.js
zensical serve          # preview at http://localhost:8000
zensical build --strict
```

`docs/index.html` is the legacy GitHub Pages landing page. After Pages is switched to GitHub Actions, the live site is the Zensical build.

### Preview and build locally

```bash
python3 -m pip install "zensical==0.1.8"
zensical serve                 # http://localhost:8000
zensical build --clean --strict
python3 scripts/check-site-rules.py
```

The build writes `site/`. Do not commit that directory.

### Add a rule or a page

1. Add the rule in the CLI and give it a `KEEN` code in `src/sarif.rs`.
2. Document the code in `website/rules.md`. `python3 scripts/check-site-rules.py` fails if a built-in code is missing.
3. Update landing copy in `website/index.md` when the public rule range or behavior changes.
4. For a new docs page, add `website/<page>.md` and list it in `zensical.toml` `nav`.
5. For a new ADR, add `docs/adr/NNNN-slug.md`, link it from `docs/adr/index.md`, and add it to the ADR nav list. The site publishes ADRs through the `website/adr` symlink.

### One-time GitHub Pages switch

The repository currently publishes `main` `/docs`. After this site lands on `main`:

1. Open **Settings → Pages**.
2. Set **Source** to **GitHub Actions**.
3. Leave the custom domain empty unless one is already configured.

Until that switch, GitHub keeps serving the legacy `docs/index.html` site.

### First deploy

The deploy workflow is [`.github/workflows/docs.yml`](.github/workflows/docs.yml). It runs on pushes to `main` that touch the site, and it also accepts **workflow_dispatch**.

After the Pages source switch:

1. Open **Actions → Documentation → Run workflow** on `main`.
2. Wait for **Build and deploy docs** to finish.
3. Confirm `https://michaelbrewer.github.io/keenrule/` shows the Zensical landing page, and that `/rules/` and `/install/` load.
4. Confirm the social preview image still resolves at `https://michaelbrewer.github.io/keenrule/assets/keenrule-social-preview.png`.

Later deploys happen automatically on matching pushes to `main`. Pull requests only run **Documentation CI**; they do not publish.

### Roll back

1. Revert the site commit on `main`, or re-run **Documentation** from the last good `main` commit with **Run workflow**.
2. If the new site must come down immediately, set **Settings → Pages → Source** back to **Deploy from a branch**, branch `main`, folder `/docs`. That restores the legacy `docs/index.html` publish path.
3. Confirm the homepage again serves the intended revision.

## Commit Messages

Commits must follow **Conventional Commits** (enforced locally via `.git/hooks/commit-msg`):

```text
<type>(<scope>)?: <description>
```

Allowed types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.

Examples:
- `fix(parse): handle nested Python decorators in dead-code scan`
- `feat(plugins): add structured parser for mytool`
- `docs: add security policy and issue templates`

## Adding a Language or Framework

- **Project-local (no fork needed):** Extend any built-in language with `[frameworks.<lang>]` or register a new stack with `[[custom_languages]]` in `.keenrule.toml`.
- **Built-in support:**
  1. Add or update the `LanguageSpec` entry in [src/lang.rs](src/lang.rs) (test file patterns, test/entrypoint annotations, skip markers, assertion and tautology patterns, and `suggested_test_hint`).
  2. Fix shared lexer/scanner gaps in [src/parse.rs](src/parse.rs) rather than adding language-specific hacks in [src/checks.rs](src/checks.rs).
  3. Add a focused regression test in [tests/guardrails.rs](tests/guardrails.rs) covering both a true positive and a clean pass.
  4. Verify with `keenrule languages` and `keenrule check --all`.

## Adding a Structured Plugin Preset

External analyzers are opt-in via `[[plugins]]` in `.keenrule.toml` and execute strictly **argv-only** (never via a shell) in [src/plugins.rs](src/plugins.rs). Diff scans also run installed `ruff` and `ty` (and configured pyright/mypy/bandit/vulture) through `src/analyzers.rs`, reporting only findings that are new versus the base and skipping any tool that is not on `PATH`:

1. Add a `PluginPreset` entry to `BUILTIN_PRESETS` (name, command, default args, languages, `PluginFormat`, description).
2. Reuse `PluginFormat::Sarif` whenever the tool supports SARIF output; otherwise add a JSON parser returning `Finding` values using the canonical schema (`src/report.rs`).
3. Add a unit test in `src/plugins.rs` exercising the parser on a small fixture (file, line, severity, rule code, and fix message).
4. Keep output bounded by `MAX_FINDINGS_PER_PLUGIN` (`200`).

## Canonical Schema & Reporting Bugs

- All outputs (human, JSON, SARIF, HTML dashboard, MCP, LSP) flow from `CheckReport` in [src/report.rs](src/report.rs). Breaking schema changes require bumping `schema_version` (see [ADR 0001](docs/adr/0001-canonical-report-schema-open-core.md)).
- For false positives or bugs, use the templates in [.github/ISSUE_TEMPLATE/](.github/ISSUE_TEMPLATE/).
- For security vulnerabilities, **do not open a public issue**—follow [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
