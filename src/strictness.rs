//! `HAWK024`: diffs that weaken compiler or type-checker strictness.
//!
//! Python tool config (`mypy.ini`, `pyrightconfig.json`, `[tool.mypy]`) is skipped;
//! another change owns those files.

use crate::git::{self, FileChange, FileStatus};
use crate::report::{Finding, Severity};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const RULE_CODE: &str = "HAWK024";
pub const CHECK_NAME: &str = "strictness-weakening";

const TS_FLAGS: &[&str] = &[
    "strict",
    "noImplicitAny",
    "strictNullChecks",
    "strictFunctionTypes",
    "strictBindCallApply",
    "strictPropertyInitialization",
    "noImplicitThis",
    "alwaysStrict",
    "useUnknownInCatchVariables",
    "checkJs",
];

pub fn scan(
    root: &Path,
    git_root: &Path,
    base_ref: &str,
    staged: bool,
    changes: &[FileChange],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for change in changes {
        if matches!(change.status, FileStatus::Deleted) {
            continue;
        }
        let rel = change.path.replace('\\', "/");
        if is_python_tool_config(&rel) {
            continue;
        }
        let current = read_current(root, git_root, &rel, staged);
        let Some(current) = current else {
            continue;
        };
        let base = git::file_at_ref(git_root, base_ref, &change.path).unwrap_or_default();
        if is_tsconfig(&rel) {
            findings.extend(diff_ts_flags(&rel, &base, &current));
        } else if is_java_build(&rel) {
            findings.extend(diff_java_flags(&rel, &base, &current));
        } else if is_csharp_project(&rel) {
            findings.extend(diff_csharp_flags(&rel, &base, &current));
        }
    }
    findings
}

pub fn scan_csharp_nullable(
    rel_path: &str,
    content: &str,
    added: Option<&std::collections::BTreeSet<usize>>,
) -> Vec<Finding> {
    if !rel_path.ends_with(".cs") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if let Some(set) = added
            && !set.contains(&line_no)
        {
            continue;
        }
        if line.contains("hawk:ignore") {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("#nullable disable") {
            findings.push(finding(
                rel_path,
                Some(line_no),
                "nullable-disable",
                "C# nullable checking was disabled with `#nullable disable`.",
                "Keep `#nullable enable` and fix nullable warnings instead of disabling the checker.",
            ));
        }
    }
    findings
}

fn diff_ts_flags(rel: &str, base: &str, current: &str) -> Vec<Finding> {
    let before = ts_flags(base);
    let after = ts_flags(current);
    let mut findings = Vec::new();
    for flag in TS_FLAGS {
        let was = before.get(*flag).copied();
        let now = after.get(*flag).copied();
        let weakened = match (was, now) {
            (Some(true), Some(false)) => true,
            (Some(true), None) => true,
            (None, Some(false))
                if *flag == "strict" || *flag == "noImplicitAny" || *flag == "checkJs" =>
            {
                true
            }
            _ => false,
        };
        if weakened {
            findings.push(finding(
                rel,
                line_of_flag(current, flag),
                flag,
                &format!("Type-checker strictness flag `{flag}` was weakened in `{rel}`."),
                &format!("Restore `{flag}` to `true` (or remove an explicit `false`) unless a reviewer accepts the weaker checker."),
            ));
        }
    }
    findings
}

fn diff_java_flags(rel: &str, base: &str, current: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if bool_tag(base, "failOnWarning") == Some(true)
        && bool_tag(current, "failOnWarning") != Some(true)
    {
        findings.push(finding(
            rel,
            None,
            "failOnWarning",
            &format!("Java compiler `failOnWarning` was weakened in `{rel}`."),
            "Keep `<failOnWarning>true</failOnWarning>` so new warnings still fail the build.",
        ));
    }
    if base.contains("-Werror") && !current.contains("-Werror") {
        findings.push(finding(
            rel,
            None,
            "Werror",
            &format!("Java `-Werror` was removed from `{rel}`."),
            "Restore `-Werror` so compiler warnings stay blocking.",
        ));
    }
    findings
}

fn diff_csharp_flags(rel: &str, base: &str, current: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let base_nullable = xml_text(base, "Nullable");
    let now_nullable = xml_text(current, "Nullable");
    if matches!(base_nullable.as_deref(), Some("enable") | Some("warnings"))
        && !matches!(now_nullable.as_deref(), Some("enable") | Some("warnings"))
    {
        findings.push(finding(
            rel,
            None,
            "Nullable",
            &format!("C# `<Nullable>` checking was weakened in `{rel}`."),
            "Restore `<Nullable>enable</Nullable>` and fix nullable warnings.",
        ));
    }
    if bool_tag(base, "TreatWarningsAsErrors") == Some(true)
        && bool_tag(current, "TreatWarningsAsErrors") != Some(true)
    {
        findings.push(finding(
            rel,
            None,
            "TreatWarningsAsErrors",
            &format!("C# `TreatWarningsAsErrors` was turned off in `{rel}`."),
            "Keep `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>` unless a reviewer accepts non-blocking warnings.",
        ));
    }
    findings
}

fn ts_flags(src: &str) -> HashMap<String, bool> {
    let mut out = HashMap::new();
    let stripped = strip_jsonc(src);
    for flag in TS_FLAGS {
        if let Some(val) = json_bool(&stripped, flag) {
            out.insert((*flag).to_string(), val);
        }
    }
    out
}

fn json_bool(src: &str, key: &str) -> Option<bool> {
    let pattern = format!("\"{key}\"");
    let mut search = src;
    while let Some(idx) = search.find(&pattern) {
        let rest = search[idx + pattern.len()..].trim_start();
        if let Some(after) = rest.strip_prefix(':') {
            let value = after.trim_start();
            if value.starts_with("true") {
                return Some(true);
            }
            if value.starts_with("false") {
                return Some(false);
            }
        }
        search = &search[idx + pattern.len()..];
    }
    None
}

fn strip_jsonc(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn bool_tag(src: &str, tag: &str) -> Option<bool> {
    xml_text(src, tag).and_then(|v| match v.to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    })
}

fn xml_text(src: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = src.find(&open)? + open.len();
    let end = src[start..].find(&close)? + start;
    Some(src[start..end].trim().to_string())
}

fn line_of_flag(src: &str, flag: &str) -> Option<usize> {
    let needle = format!("\"{flag}\"");
    src.lines()
        .enumerate()
        .find(|(_, line)| line.contains(&needle))
        .map(|(i, _)| i + 1)
}

fn is_tsconfig(rel: &str) -> bool {
    let name = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel);
    name.eq_ignore_ascii_case("tsconfig.json")
        || name.eq_ignore_ascii_case("jsconfig.json")
        || (name.starts_with("tsconfig.") && name.ends_with(".json"))
        || (name.starts_with("jsconfig.") && name.ends_with(".json"))
}

fn is_java_build(rel: &str) -> bool {
    let name = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel);
    matches!(name, "pom.xml" | "build.gradle" | "build.gradle.kts")
}

fn is_csharp_project(rel: &str) -> bool {
    rel.ends_with(".csproj") || rel.ends_with("Directory.Build.props")
}

fn is_python_tool_config(rel: &str) -> bool {
    let name = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel);
    matches!(
        name,
        "mypy.ini"
            | "pyrightconfig.json"
            | "pyproject.toml"
            | "setup.cfg"
            | "tox.ini"
            | "ruff.toml"
    ) || rel.contains("/mypy.ini")
}

fn read_current(root: &Path, git_root: &Path, rel: &str, staged: bool) -> Option<String> {
    if staged {
        return git::file_at_ref(git_root, "", rel);
    }
    fs::read_to_string(root.join(rel))
        .ok()
        .or_else(|| fs::read_to_string(git_root.join(rel)).ok())
}

fn finding(file: &str, line: Option<usize>, symbol: &str, message: &str, fix: &str) -> Finding {
    Finding {
        code: RULE_CODE.to_string(),
        check: CHECK_NAME.to_string(),
        severity: Severity::Warning,
        language: None,
        file: file.to_string(),
        line,
        symbol: Some(symbol.to_string()),
        message: message.to_string(),
        fix: fix.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_tsconfig_strict_turned_off() {
        let base = "{\n  \"compilerOptions\": {\n    \"strict\": true,\n    \"noImplicitAny\": true\n  }\n}\n";
        let current = "{\n  \"compilerOptions\": {\n    \"strict\": false,\n    \"noImplicitAny\": true\n  }\n}\n";
        let findings = diff_ts_flags("tsconfig.json", base, current);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].symbol.as_deref(), Some("strict"));
        assert_eq!(findings[0].code, "HAWK024");
    }

    #[test]
    fn ignores_tightening_and_python_configs() {
        let base = "{ \"compilerOptions\": { \"strict\": false } }";
        let current = "{ \"compilerOptions\": { \"strict\": true } }";
        assert!(diff_ts_flags("tsconfig.json", base, current).is_empty());
        assert!(is_python_tool_config("pyrightconfig.json"));
        assert!(is_python_tool_config("mypy.ini"));
    }

    #[test]
    fn flags_csharp_nullable_disable() {
        let findings = scan_csharp_nullable("Lib.cs", "#nullable disable\nclass A {}\n", None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].symbol.as_deref(), Some("nullable-disable"));
    }

    #[test]
    fn flags_java_fail_on_warning_off() {
        let base = "<failOnWarning>true</failOnWarning>";
        let current = "<failOnWarning>false</failOnWarning>";
        let findings = diff_java_flags("pom.xml", base, current);
        assert_eq!(findings[0].symbol.as_deref(), Some("failOnWarning"));
    }
}
