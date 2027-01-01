use crate::report::{Finding, Severity};
use serde_json::Value;
use std::collections::BTreeSet;

pub const RULE_CODE: &str = "KEEN013";
pub const CHECK_NAME: &str = "dependency-review";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ecosystem {
    Npm,
    Pypi,
    Cargo,
}

/// Real packages within edit distance 1 of a `POPULAR_*` entry that must not be treated as typosquats.
const KNOWN_PACKAGES: &[&str] = &[
    "preact",
    "serve",
    "request",
    "dotenvs",
    "dotenvx",
    "scrypt",
    "tslint",
    "flash",
    "typescript7",
    "jinja",
    "http2",
    "http3",
    "psycopg3",
    "psycopg",
    "svelte5",
    "clock",
    "touch",
    "boto",
    "prism",
    "typeform",
    "openapi",
    "reach",
    "slack",
    "scapy",
    "types",
    "beautifulsoup",
    "pytext",
    "socket",
    "sonic",
    "crayon",
    "future",
    "proc-macro",
    "base62",
    "flate",
];

/// Popular npm package names (>=5 chars) used for offline typosquat detection. No registry lookup.
const POPULAR_NPM: &[&str] = &[
    "react",
    "react-dom",
    "svelte",
    "typescript",
    "lodash",
    "express",
    "axios",
    "webpack",
    "eslint",
    "prettier",
    "vitest",
    "mocha",
    "prisma",
    "drizzle-orm",
    "@supabase/supabase-js",
    "firebase",
    "firebase-admin",
    "@angular/core",
    "jquery",
    "moment",
    "dayjs",
    "dotenv",
    "jsonwebtoken",
    "bcrypt",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "eslint-config-next",
    "playwright",
    "cypress",
    "fastify",
    "stripe",
    "openai",
    "@anthropic-ai/sdk",
    "lucide-react",
    "zustand",
    "redux",
    "@reduxjs/toolkit",
    "esbuild",
    "rollup",
    "storybook",
    "mongodb",
    "mongoose",
    "redis",
    "ioredis",
    "graphql",
    "sequelize",
    "typeorm",
    "passport",
    "bcryptjs",
    "chalk",
    "commander",
    "inquirer",
    "nodemon",
    "socket.io",
    "cheerio",
    "multer",
    "helmet",
    "winston",
];

/// Popular PyPI package names (>=5 chars) used for offline typosquat detection.
const POPULAR_PYPI: &[&str] = &[
    "requests",
    "flask",
    "django",
    "fastapi",
    "numpy",
    "pandas",
    "pytest",
    "pydantic",
    "sqlalchemy",
    "alembic",
    "celery",
    "gunicorn",
    "uvicorn",
    "httpx",
    "aiohttp",
    "beautifulsoup4",
    "pillow",
    "scikit-learn",
    "tensorflow",
    "torch",
    "transformers",
    "langchain",
    "streamlit",
    "gradio",
    "black",
    "isort",
    "pylint",
    "pyyaml",
    "cryptography",
    "paramiko",
    "boto3",
    "botocore",
    "psycopg2",
    "pymongo",
    "tiktoken",
    "scipy",
    "matplotlib",
    "seaborn",
    "click",
    "typer",
    "jinja2",
    "werkzeug",
    "urllib3",
    "setuptools",
    "wheel",
];

/// Popular crates.io package names (>=5 chars) used for offline typosquat detection.
const POPULAR_CARGO: &[&str] = &[
    "serde",
    "serde_json",
    "tokio",
    "regex",
    "anyhow",
    "thiserror",
    "reqwest",
    "actix-web",
    "rocket",
    "hyper",
    "tonic",
    "tower",
    "tracing",
    "chrono",
    "walkdir",
    "rayon",
    "futures",
    "diesel",
    "rusqlite",
    "bytes",
    "tempfile",
    "proptest",
    "criterion",
    "openssl",
    "rustls",
    "bindgen",
    "quote",
    "proc-macro2",
    "itertools",
    "rand_core",
    "sha256",
    "base64",
    "flate2",
    "crossbeam",
    "parking_lot",
];

fn is_requirements_path(lower_path: &str, base: &str) -> bool {
    (base.starts_with("requirements") && (base.ends_with(".txt") || base.ends_with(".in")))
        || ((lower_path.starts_with("requirements/")
            || lower_path.contains("/requirements/"))
            && (base.ends_with(".txt") || base.ends_with(".in")))
}

pub fn is_manifest_path(rel_path: &str) -> bool {
    manifest_ecosystem(rel_path).is_some()
}

fn manifest_ecosystem(rel_path: &str) -> Option<Ecosystem> {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let p = p.trim_start_matches("./");
    let base = p.rsplit('/').next().unwrap_or(p);
    match base {
        "package.json" => Some(Ecosystem::Npm),
        "cargo.toml" => Some(Ecosystem::Cargo),
        "pyproject.toml" => Some(Ecosystem::Pypi),
        _ if is_requirements_path(p, base) => Some(Ecosystem::Pypi),
        _ => None,
    }
}

/// Diff-aware dependency review: offline typosquats only.
/// Warning on every newly added package is too noisy for ordinary application PRs.
/// Registry lookups are intentionally omitted so scans stay offline by default.
pub fn scan_dependency_diff(rel_path: &str, old: &str, new: &str) -> Vec<Finding> {
    let Some(ecosystem) = manifest_ecosystem(rel_path) else {
        return Vec::new();
    };
    let old_deps = parse_deps(rel_path, old);
    let new_deps = parse_deps(rel_path, new);
    let mut findings = Vec::new();
    for name in new_deps.difference(&old_deps) {
        if let Some(target) = typosquat_target(ecosystem, name) {
            findings.push(finding(
                rel_path,
                find_dep_line(rel_path, new, name),
                &format!("typosquat:{name}"),
                format!(
                    "Newly added dependency `{name}` looks like a typosquat of popular package `{target}`"
                ),
                format!(
                    "Confirm `{name}` is the intended package. Prefer `{target}` unless this alternate name is deliberate and reviewed."
                ),
                Severity::Error,
            ));
        }
    }
    findings
}

fn parse_deps(rel_path: &str, content: &str) -> BTreeSet<String> {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let p = p.trim_start_matches("./");
    let base = p.rsplit('/').next().unwrap_or(p);
    match base {
        "package.json" => parse_json_deps(content),
        "cargo.toml" => parse_cargo_toml(content),
        "pyproject.toml" => parse_pyproject_toml(content),
        _ if is_requirements_path(p, base) => parse_requirements(content),
        _ => BTreeSet::new(),
    }
}

fn extract_npm_alias(spec: &str) -> Option<&str> {
    let rest = spec.strip_prefix("npm:")?;
    let pkg = if let Some(after_at) = rest.strip_prefix('@') {
        after_at.find('@').map_or(rest, |idx| &rest[..idx + 1])
    } else {
        rest.split('@').next().unwrap_or(rest)
    };
    let pkg = pkg.trim();
    if pkg.is_empty() { None } else { Some(pkg) }
}

fn parse_json_deps(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return out;
    };
    for key in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        if let Some(Value::Object(map)) = value.get(key) {
            for (name, spec) in map {
                if let Some(spec_str) = spec.as_str() {
                    let trimmed = spec_str.trim();
                    if trimmed.starts_with("workspace:")
                        || trimmed.starts_with("file:")
                        || trimmed.starts_with("link:")
                    {
                        continue;
                    }
                    if let Some(aliased) = extract_npm_alias(trimmed) {
                        out.insert(aliased.to_string());
                        continue;
                    }
                }
                out.insert(name.clone());
            }
        }
    }
    out
}

fn collect_cargo_dep_table(table: &toml::Table, out: &mut BTreeSet<String>) {
    for (key, val) in table {
        if let Some(spec) = val.as_table() {
            if spec.contains_key("path")
                || spec.get("workspace").and_then(toml::Value::as_bool) == Some(true)
            {
                continue;
            }
            if let Some(pkg) = spec
                .get("package")
                .and_then(toml::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out.insert(pkg.to_string());
                continue;
            }
        }
        if !key.is_empty() {
            out.insert(key.clone());
        }
    }
}

fn parse_cargo_toml(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(value) = toml::from_str::<toml::Value>(content) else {
        return out;
    };
    let Some(root) = value.as_table() else {
        return out;
    };
    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = root.get(key).and_then(toml::Value::as_table) {
            collect_cargo_dep_table(table, &mut out);
        }
    }
    if let Some(ws_deps) = root
        .get("workspace")
        .and_then(|v| v.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        collect_cargo_dep_table(ws_deps, &mut out);
    }
    if let Some(targets) = root.get("target").and_then(toml::Value::as_table) {
        for cfg in targets.values() {
            if let Some(cfg_table) = cfg.as_table() {
                for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
                    if let Some(table) = cfg_table.get(key).and_then(toml::Value::as_table) {
                        collect_cargo_dep_table(table, &mut out);
                    }
                }
            }
        }
    }
    out
}

fn collect_pep508_array(arr: &[toml::Value], out: &mut BTreeSet<String>) {
    for item in arr {
        if let Some(spec) = item.as_str()
            && let Some(name) = parse_requirement_line(spec)
        {
            out.insert(name);
        }
    }
}

fn collect_poetry_dep_table(table: &toml::Table, out: &mut BTreeSet<String>) {
    for (key, val) in table {
        if key.eq_ignore_ascii_case("python") {
            continue;
        }
        if val.as_table().is_some_and(|spec| spec.contains_key("path")) {
            continue;
        }
        if !key.is_empty() {
            out.insert(key.clone());
        }
    }
}

fn parse_pyproject_toml(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(value) = toml::from_str::<toml::Value>(content) else {
        return out;
    };
    let Some(root) = value.as_table() else {
        return out;
    };
    if let Some(project) = root.get("project").and_then(toml::Value::as_table) {
        if let Some(deps) = project.get("dependencies").and_then(toml::Value::as_array) {
            collect_pep508_array(deps, &mut out);
        }
        if let Some(opt_deps) = project
            .get("optional-dependencies")
            .and_then(toml::Value::as_table)
        {
            for group in opt_deps.values() {
                if let Some(arr) = group.as_array() {
                    collect_pep508_array(arr, &mut out);
                }
            }
        }
    }
    if let Some(dep_groups) = root
        .get("dependency-groups")
        .and_then(toml::Value::as_table)
    {
        for group in dep_groups.values() {
            if let Some(arr) = group.as_array() {
                collect_pep508_array(arr, &mut out);
            }
        }
    }
    if let Some(poetry) = root
        .get("tool")
        .and_then(|v| v.get("poetry"))
        .and_then(toml::Value::as_table)
    {
        for key in ["dependencies", "dev-dependencies"] {
            if let Some(table) = poetry.get(key).and_then(toml::Value::as_table) {
                collect_poetry_dep_table(table, &mut out);
            }
        }
        if let Some(groups) = poetry.get("group").and_then(toml::Value::as_table) {
            for group in groups.values() {
                if let Some(table) = group.get("dependencies").and_then(toml::Value::as_table) {
                    collect_poetry_dep_table(table, &mut out);
                }
            }
        }
    }
    out
}

fn parse_requirement_line(line: &str) -> Option<String> {
    let without_comment = line.split('#').next().unwrap_or("");
    let trimmed = without_comment.trim().trim_end_matches('\\').trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.starts_with('.')
        || trimmed.starts_with('/')
        || trimmed.starts_with("git+")
    {
        return None;
    }
    let before_marker = trimmed.split(';').next().unwrap_or("");
    let before_url = before_marker.split('@').next().unwrap_or("");
    let before_opt = before_url.split(" --").next().unwrap_or("");
    let name = before_opt
        .split(['=', '<', '>', '!', '~', '[', '(', ' ', '\t'])
        .next()
        .unwrap_or("")
        .trim();
    if name.is_empty() || name.contains("://") {
        return None;
    }
    Some(name.to_string())
}

fn parse_requirements(content: &str) -> BTreeSet<String> {
    content.lines().filter_map(parse_requirement_line).collect()
}

fn canonical_name(ecosystem: Ecosystem, name: &str) -> String {
    let lower = name.to_lowercase();
    match ecosystem {
        Ecosystem::Npm => lower,
        // PyPI (PEP 503) and Cargo treat `-` and `_` as the same package name.
        Ecosystem::Pypi | Ecosystem::Cargo => lower.replace('_', "-"),
    }
}

fn typosquat_target(ecosystem: Ecosystem, name: &str) -> Option<&'static str> {
    let popular_list: &[&str] = match ecosystem {
        Ecosystem::Npm => POPULAR_NPM,
        Ecosystem::Pypi => POPULAR_PYPI,
        Ecosystem::Cargo => POPULAR_CARGO,
    };
    let norm = canonical_name(ecosystem, name);
    let is_known = [POPULAR_NPM, POPULAR_PYPI, POPULAR_CARGO, KNOWN_PACKAGES]
        .into_iter()
        .flatten()
        .any(|k| canonical_name(ecosystem, k) == norm);
    if is_known {
        return None;
    }
    popular_list.iter().copied().find(|popular| {
        popular.chars().count() >= 5
            && levenshtein(&norm, &canonical_name(ecosystem, popular)) == 1
    })
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

fn has_quoted_pep508_token(line: &str, name: &str) -> bool {
    for quote in ['"', '\''] {
        let needle = format!("{quote}{name}");
        let mut start = 0;
        while let Some(pos) = line[start..].find(&needle) {
            let after_idx = start + pos + needle.len();
            let next_ok = line.as_bytes().get(after_idx).is_some_and(|&b| {
                matches!(
                    b,
                    b'"' | b'\''
                        | b'='
                        | b'<'
                        | b'>'
                        | b'!'
                        | b'~'
                        | b'['
                        | b'('
                        | b';'
                        | b'@'
                        | b' '
                        | b'\t'
                )
            });
            if next_ok {
                return true;
            }
            start = start + pos + 1;
        }
    }
    false
}

fn find_dep_line(rel_path: &str, content: &str, name: &str) -> usize {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let p = p.trim_start_matches("./");
    let base = p.rsplit('/').next().unwrap_or(p);
    let exact = match base {
        "package.json" => {
            let quoted = format!("\"{name}\"");
            let npm_alias_at = format!("\"npm:{name}@");
            let npm_alias_exact = format!("\"npm:{name}\"");
            content.lines().position(|l| {
                l.contains(&quoted) || l.contains(&npm_alias_at) || l.contains(&npm_alias_exact)
            })
        }
        "cargo.toml" => {
            let dq = format!("\"{name}\"");
            let sq = format!("'{name}'");
            content.lines().position(|l| {
                let trimmed = l.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    return false;
                }
                if let Some(header) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    return header
                        .rsplit('.')
                        .next()
                        .is_some_and(|seg| seg.trim().trim_matches(['"', '\'']) == name);
                }
                trimmed.split_once('=').is_some_and(|(lhs, rhs)| {
                    lhs.trim().trim_matches(['"', '\'']) == name
                        || rhs.contains(&dq)
                        || rhs.contains(&sq)
                })
            })
        }
        "pyproject.toml" => content.lines().position(|l| {
            let trimmed = l.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return false;
            }
            if let Some((lhs, _)) = trimmed.split_once('=')
                && lhs.trim().trim_matches(['"', '\'']) == name
            {
                return true;
            }
            has_quoted_pep508_token(trimmed, name)
        }),
        _ if is_requirements_path(p, base) => content
            .lines()
            .position(|l| parse_requirement_line(l).as_deref() == Some(name)),
        _ => None,
    };
    exact
        .or_else(|| content.lines().position(|l| l.contains(name)))
        .map_or(1, |i| i + 1)
}

fn finding(
    rel_path: &str,
    line: usize,
    symbol: &str,
    message: String,
    fix: String,
    severity: Severity,
) -> Finding {
    Finding {
        code: RULE_CODE.to_string(),
        check: CHECK_NAME.to_string(),
        severity,
        language: None,
        file: rel_path.to_string(),
        line: Some(line),
        symbol: Some(symbol.to_string()),
        message,
        fix,
        docs_url: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_new_dependency_and_typosquat() {
        let old = r#"{ "dependencies": { "react": "18.0.0" } }"#;
        let new = r#"{ "dependencies": { "react": "18.0.0", "lodash": "4.17.21", "expresz": "1.0.0" } }"#;
        let findings = scan_dependency_diff("package.json", old, new);
        assert!(
            findings
                .iter()
                .all(|f| f.symbol.as_deref() != Some("dependency-added:lodash")),
            "ordinary new packages should stay quiet: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("typosquat:expresz")
                    && f.severity == Severity::Error),
            "{findings:?}"
        );
    }

    #[test]
    fn ignores_version_bumps_of_existing_packages() {
        let old = r#"{ "dependencies": { "react": "18.0.0" } }"#;
        let new = r#"{ "dependencies": { "react": "18.3.1" } }"#;
        assert!(scan_dependency_diff("package.json", old, new).is_empty());
    }

    #[test]
    fn does_not_flag_known_near_miss_packages() {
        let old = r#"{ "dependencies": { "react": "18.0.0" } }"#;
        let new = r#"{ "dependencies": { "react": "18.0.0", "preact": "10.0.0", "vuex": "4.0.0", "nuxt": "3.0.0", "serve": "14.0.0", "typescript7": "0.0.1", "ulid": "2.3.0", "core": "1.0.0", "nest": "1.0.0", "scrypt": "6.0.3", "tslint": "6.1.3", "flash": "1.1.0", "clamp": "1.0.0" } }"#;
        let findings = scan_dependency_diff("package.json", old, new);
        assert!(
            findings.is_empty(),
            "known packages must not be typosquats: {findings:?}"
        );
    }

    #[test]
    fn parses_pep621_pyproject_and_requirements_markers() {
        let old_py = "[project]\nname = \"app\"\ndependencies = [\"requests>=2.31\"]\n";
        let new_py = "[project]\nname = \"app\"\ndependencies = [\n  \"requests>=2.31\",\n  \"requestz>=2.0; python_version >= '3.10'\",\n]\n[dependency-groups]\ndev = [\"requests2>=1.0\"]\n";
        let py_findings = scan_dependency_diff("pyproject.toml", old_py, new_py);
        let syms: Vec<_> = py_findings
            .iter()
            .map(|f| (f.symbol.as_deref().unwrap_or(""), f.line.unwrap_or(0)))
            .collect();
        assert_eq!(
            syms,
            vec![("typosquat:requests2", 8), ("typosquat:requestz", 5)],
            "{py_findings:?}"
        );

        let req_new = "# comment mentioning requestz\nrequestz >= 2.0 ; python_version >= \"3.10\" # inline\nrequests2==1.0\n";
        let req_findings = scan_dependency_diff("requirements-dev.txt", "", req_new);
        let req_syms: Vec<_> = req_findings
            .iter()
            .map(|f| (f.symbol.as_deref().unwrap_or(""), f.line.unwrap_or(0)))
            .collect();
        assert_eq!(
            req_syms,
            vec![("typosquat:requests2", 3), ("typosquat:requestz", 2)],
            "{req_findings:?}"
        );
    }

    #[test]
    fn parses_cargo_subtables_renames_and_skips_local_path_deps() {
        let new_cargo = [
            "[package]",
            "name = \"demo\"",
            "[dependencies]",
            "local_dep = { path = \"../serdz\" }",
            "ws_dep = { workspace = true }",
            "my_alias = { package = \"tokiz\", version = \"1.0\" }",
            "[dependencies.serdz]",
            "version = \"1.0\"",
        ]
        .join("\n");
        let findings = scan_dependency_diff("Cargo.toml", "", &new_cargo);
        let syms: Vec<_> = findings
            .iter()
            .map(|f| (f.symbol.as_deref().unwrap_or(""), f.line.unwrap_or(0)))
            .collect();
        assert_eq!(
            syms,
            vec![("typosquat:serdz", 7), ("typosquat:tokiz", 6)],
            "{findings:?}"
        );
    }

    #[test]
    fn catches_npm_aliases_unicode_homoglyphs_and_skips_workspace_deps() {
        let new_pkg = [
            "{",
            "  \"scripts\": { \"start\": \"expreszoid\" },",
            "  \"dependencies\": {",
            "    \"my-express\": \"npm:expresz@^1.0.0\",",
            "    \"expresy\": \"workspace:*\",",
            "    \"rẹact\": \"1.0.0\"",
            "  }",
            "}",
        ]
        .join("\n");
        let findings = scan_dependency_diff("package.json", "{}", &new_pkg);
        let syms: Vec<_> = findings
            .iter()
            .map(|f| (f.symbol.as_deref().unwrap_or(""), f.line.unwrap_or(0)))
            .collect();
        assert_eq!(
            syms,
            vec![("typosquat:expresz", 4), ("typosquat:rẹact", 6)],
            "{findings:?}"
        );
    }

    #[test]
    fn popular_lists_are_at_least_five_chars_and_collision_free() {
        for (eco, list) in [
            (Ecosystem::Npm, POPULAR_NPM),
            (Ecosystem::Pypi, POPULAR_PYPI),
            (Ecosystem::Cargo, POPULAR_CARGO),
        ] {
            let mut seen = BTreeSet::new();
            for &pkg in list {
                assert!(
                    pkg.chars().count() >= 5,
                    "inert <5-char entry `{pkg}` in {eco:?}"
                );
                assert!(seen.insert(pkg), "duplicate entry `{pkg}` in {eco:?}");
                assert_eq!(
                    typosquat_target(eco, pkg),
                    None,
                    "`{pkg}` in {eco:?} triggered typosquat check"
                );
                let norm = canonical_name(eco, pkg);
                for &other in list {
                    if other == pkg {
                        continue;
                    }
                    assert_ne!(
                        levenshtein(&norm, &canonical_name(eco, other)),
                        1,
                        "`{pkg}` collides at distance 1 with `{other}` in {eco:?}"
                    );
                }
            }
        }

        // Only the 4 active manifest ecosystems are tracked.
        assert!(is_manifest_path("package.json"));
        assert!(is_manifest_path("Cargo.toml"));
        assert!(is_manifest_path("pyproject.toml"));
        assert!(is_manifest_path("requirements/prod.in"));
        assert!(!is_manifest_path("go.mod"));
        assert!(!is_manifest_path("Gemfile"));
        assert!(!is_manifest_path("composer.json"));

        // Cargo/PyPI `-` vs `_` equivalence does not trigger FPs, while npm still catches it.
        assert_eq!(typosquat_target(Ecosystem::Cargo, "serde-json"), None);
        assert_eq!(typosquat_target(Ecosystem::Pypi, "scikit_learn"), None);
        assert_eq!(
            typosquat_target(Ecosystem::Npm, "drizzle_orm"),
            Some("drizzle-orm")
        );
    }

    #[test]
    fn known_packages_are_minimal_and_active() {
        let popular_sets = [
            (Ecosystem::Npm, POPULAR_NPM),
            (Ecosystem::Pypi, POPULAR_PYPI),
            (Ecosystem::Cargo, POPULAR_CARGO),
        ];
        let mut seen = BTreeSet::new();
        for &pkg in KNOWN_PACKAGES {
            assert!(
                seen.insert(pkg),
                "duplicate entry `{pkg}` in KNOWN_PACKAGES"
            );
            for (eco, list) in popular_sets {
                let norm = canonical_name(eco, pkg);
                assert!(
                    !list.iter().any(|p| canonical_name(eco, p) == norm),
                    "`{pkg}` in KNOWN_PACKAGES duplicates an entry in {eco:?}"
                );
            }
            let active = popular_sets.iter().any(|&(eco, list)| {
                let norm = canonical_name(eco, pkg);
                list.iter().any(|p| {
                    p.chars().count() >= 5 && levenshtein(&norm, &canonical_name(eco, p)) == 1
                })
            });
            assert!(
                active,
                "unreachable entry `{pkg}` in KNOWN_PACKAGES (distance > 1 from every POPULAR_* item)"
            );
        }
        // Cross-ecosystem popular packages remain exempt without duplicating them in KNOWN_PACKAGES.
        assert_eq!(typosquat_target(Ecosystem::Pypi, "hyper"), None);
        assert_eq!(typosquat_target(Ecosystem::Cargo, "typer"), None);
    }
}
