use crate::report::{Finding, Severity};
use serde_json::Value;
use std::collections::BTreeSet;

pub const RULE_CODE: &str = "HAWK013";
pub const CHECK_NAME: &str = "dependency-review";

/// Real packages that sit near a popular name and must not be treated as typosquats.
const KNOWN_PACKAGES: &[&str] = &[
    "preact",
    "vuex",
    "nuxt",
    "serve",
    "request",
    "jquery",
    "webpack",
    "react-dom",
    "next",
    "vite",
    "@angular/fire",
    "@angular/core",
    "typescript",
    "dotenvs",
];

/// Popular package names used for offline typosquat detection. No registry lookup.
const POPULAR: &[&str] = &[
    "react",
    "react-dom",
    "next",
    "vue",
    "svelte",
    "vite",
    "typescript",
    "lodash",
    "express",
    "axios",
    "webpack",
    "eslint",
    "prettier",
    "jest",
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
    "uuid",
    "dotenv",
    "cors",
    "jsonwebtoken",
    "bcrypt",
    "zod",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "eslint-config-next",
    "requests",
    "flask",
    "django",
    "fastapi",
    "numpy",
    "pandas",
    "pytest",
    "serde",
    "tokio",
    "clap",
    "regex",
    "anyhow",
    "thiserror",
];

pub fn is_manifest_path(rel_path: &str) -> bool {
    let base = rel_path
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "package.json"
            | "cargo.toml"
            | "requirements.txt"
            | "pyproject.toml"
            | "go.mod"
            | "gemfile"
            | "composer.json"
    )
}

/// Diff-aware dependency review: newly added packages (warn) and offline typosquats (error).
/// Registry lookups are intentionally omitted so scans stay offline by default.
pub fn scan_dependency_diff(rel_path: &str, old: &str, new: &str) -> Vec<Finding> {
    if !is_manifest_path(rel_path) {
        return Vec::new();
    }
    let old_deps = parse_deps(rel_path, old);
    let new_deps = parse_deps(rel_path, new);
    let mut findings = Vec::new();
    for name in new_deps.difference(&old_deps) {
        if let Some(target) = typosquat_target(name) {
            findings.push(finding(
                rel_path,
                first_line_containing(new, name),
                &format!("typosquat:{name}"),
                format!(
                    "Newly added dependency `{name}` looks like a typosquat of popular package `{target}`"
                ),
                format!(
                    "Confirm `{name}` is the intended package. Prefer `{target}` unless this alternate name is deliberate and reviewed."
                ),
                Severity::Error,
            ));
        } else {
            findings.push(finding(
                rel_path,
                first_line_containing(new, name),
                &format!("dependency-added:{name}"),
                format!("New dependency `{name}` was added in {rel_path}"),
                format!(
                    "Review newly added dependency `{name}` for necessity, license, and supply-chain risk before merging."
                ),
                Severity::Warning,
            ));
        }
    }
    findings
}

fn parse_deps(rel_path: &str, content: &str) -> BTreeSet<String> {
    let base = rel_path
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    match base.as_str() {
        "package.json" | "composer.json" => parse_json_deps(content),
        "cargo.toml" | "pyproject.toml" => parse_toml_deps(content),
        "requirements.txt" => parse_requirements(content),
        "go.mod" => parse_go_mod(content),
        "gemfile" => parse_gemfile(content),
        _ => BTreeSet::new(),
    }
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
        "require",
        "require-dev",
    ] {
        if let Some(Value::Object(map)) = value.get(key) {
            out.extend(map.keys().cloned());
        }
    }
    out
}

fn parse_toml_deps(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_deps = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_deps = trimmed.contains("dependencies");
            continue;
        }
        if !in_deps || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((name, _)) = trimmed.split_once('=') {
            let name = name.trim().trim_matches('"');
            if !name.is_empty() {
                out.insert(name.to_string());
            }
        }
    }
    out
}

fn parse_requirements(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
            continue;
        }
        let name = trimmed
            .split(['=', '<', '>', '!', '~', '['])
            .next()
            .unwrap_or("")
            .trim();
        if !name.is_empty() {
            out.insert(name.to_string());
        }
    }
    out
}

fn parse_go_mod(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_require = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("require (") {
            in_require = true;
            continue;
        }
        if in_require && trimmed == ")" {
            in_require = false;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("require ") {
            if let Some(name) = rest.split_whitespace().next() {
                out.insert(name.to_string());
            }
            continue;
        }
        if in_require && let Some(name) = trimmed.split_whitespace().next() {
            out.insert(name.to_string());
        }
    }
    out
}

fn parse_gemfile(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gem ") {
            let name = rest
                .trim()
                .trim_start_matches(['\'', '"'])
                .split(['\'', '"', ',', ' '])
                .next()
                .unwrap_or("");
            if !name.is_empty() {
                out.insert(name.to_string());
            }
        }
    }
    out
}

fn typosquat_target(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if POPULAR.iter().any(|p| *p == lower) || KNOWN_PACKAGES.iter().any(|p| *p == lower) {
        return None;
    }
    POPULAR.iter().copied().find(|popular| {
        if lower.starts_with(popular) && lower[popular.len()..].chars().all(|c| c.is_ascii_digit())
        {
            return false;
        }
        let dist = levenshtein(&lower, popular);
        dist == 1 && lower.len().abs_diff(popular.len()) <= 1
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

fn first_line_containing(content: &str, needle: &str) -> usize {
    content
        .lines()
        .position(|l| l.contains(needle))
        .map(|i| i + 1)
        .unwrap_or(1)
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
                .any(|f| f.symbol.as_deref() == Some("dependency-added:lodash")
                    && f.severity == Severity::Warning),
            "{findings:?}"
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
        let new = r#"{ "dependencies": { "react": "18.0.0", "preact": "10.0.0", "vuex": "4.0.0", "nuxt": "3.0.0", "serve": "14.0.0", "typescript7": "0.0.1" } }"#;
        let findings = scan_dependency_diff("package.json", old, new);
        assert!(
            findings.iter().all(|f| f.symbol.as_deref().is_some_and(|s| s.starts_with("dependency-added:"))),
            "known packages must not be typosquats: {findings:?}"
        );
    }
}
