//! `KEEN024`: diffs that weaken compiler or type-checker strictness.
//!
//! Python tool config (`mypy.ini`, `pyrightconfig.json`, `[tool.mypy]`) is skipped;
//! another change owns those files.

use crate::agent_cfg;
use crate::git::{self, FileChange, FileStatus};
use crate::lang::CommentStyle;
use crate::parse;
use crate::report::{Finding, Severity};
use crate::secrets;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const RULE_CODE: &str = "KEEN024";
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
        let is_ts = is_tsconfig(&rel);
        let is_java = !is_ts && is_java_build(&rel);
        let is_cs = !is_ts && !is_java && is_csharp_project(&rel);
        if !is_ts && !is_java && !is_cs {
            continue;
        }
        let Some(current) = read_current(root, git_root, &rel, staged) else {
            continue;
        };
        let base = match &change.status {
            FileStatus::Added => String::new(),
            FileStatus::Renamed { old_path } => {
                git::file_at_ref(git_root, base_ref, old_path).unwrap_or_default()
            }
            _ => git::file_at_ref(git_root, base_ref, &change.path).unwrap_or_default(),
        };
        if is_ts {
            findings.extend(diff_ts_flags(&rel, &base, &current));
        } else if is_java {
            findings.extend(diff_java_flags(&rel, &base, &current));
        } else if is_cs {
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
    let stripped = strip_csharp_comments_and_strings(content);
    let mut findings = Vec::new();
    for (idx, (raw, code)) in content.lines().zip(stripped.lines()).enumerate() {
        let line_no = idx + 1;
        if let Some(set) = added
            && !set.contains(&line_no)
        {
            continue;
        }
        if secrets::has_inline_ignore(raw) {
            continue;
        }
        if is_nullable_disable_directive(code) {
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

fn is_nullable_disable_directive(stripped_line: &str) -> bool {
    let Some(after_hash) = stripped_line.trim_start().strip_prefix('#') else {
        return false;
    };
    let mut parts = after_hash.split_whitespace();
    parts.next() == Some("nullable") && parts.next() == Some("disable")
}

/// Strip C# line/block comments and string literals (including multi-line verbatim `@"..."`
/// and raw `"""..."""` strings) while preserving exact line numbers.
fn strip_csharp_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        let next = if i + 1 < len { bytes[i + 1] } else { 0 };

        if b == b'/' && next == b'/' {
            while i < len && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if b == b'/' && next == b'*' {
            out.push(b' ');
            out.push(b' ');
            i += 2;
            while i < len {
                if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        // Verbatim strings: `@"..."` or `@$"..."` (`$@"..."` emits `$` then matches `@"`).
        if b == b'@'
            && (next == b'"' || (next == b'$' && i + 2 < len && bytes[i + 2] == b'"'))
        {
            let prefix_len = if next == b'"' { 2 } else { 3 };
            out.resize(out.len() + prefix_len, b' ');
            i += prefix_len;
            while i < len {
                if bytes[i] == b'"' {
                    if i + 1 < len && bytes[i + 1] == b'"' {
                        out.push(b' ');
                        out.push(b' ');
                        i += 2;
                        continue;
                    }
                    out.push(b' ');
                    i += 1;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        // C# 11 raw string literals: 3+ opening double quotes closed by the same count.
        if b == b'"' && i + 2 < len && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
            let mut quotes = 0;
            while i < len && bytes[i] == b'"' {
                out.push(b' ');
                quotes += 1;
                i += 1;
            }
            while i < len {
                if bytes[i] == b'"' {
                    let mut run = 0;
                    while i + run < len && bytes[i + run] == b'"' {
                        run += 1;
                    }
                    out.resize(out.len() + run, b' ');
                    i += run;
                    if run >= quotes {
                        break;
                    }
                    continue;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        // Regular string or char literal.
        if b == b'"' || b == b'\'' {
            let q = b;
            out.push(b' ');
            i += 1;
            while i < len && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < len {
                    out.push(b' ');
                    out.push(if bytes[i + 1] == b'\n' { b'\n' } else { b' ' });
                    i += 2;
                    continue;
                }
                let done = bytes[i] == q;
                out.push(b' ');
                i += 1;
                if done {
                    break;
                }
            }
            continue;
        }

        out.push(b);
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

#[derive(Default)]
struct TsConfig {
    has_extends: bool,
    flags: HashMap<String, bool>,
}

fn parse_tsconfig(src: &str) -> TsConfig {
    if src.trim().is_empty() {
        return TsConfig::default();
    }
    let stripped = agent_cfg::strip_jsonc(src);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&stripped) else {
        return TsConfig::default();
    };
    let Some(obj) = val.as_object() else {
        return TsConfig::default();
    };
    let has_extends = obj.get("extends").is_some_and(|v| !v.is_null());
    let mut flags = HashMap::new();
    if let Some(opts) = obj.get("compilerOptions").and_then(|v| v.as_object()) {
        for &flag in TS_FLAGS {
            if let Some(b) = opts.get(flag).and_then(|v| v.as_bool()) {
                flags.insert(flag.to_string(), b);
            }
        }
    }
    TsConfig { has_extends, flags }
}

fn diff_ts_flags(rel: &str, base: &str, current: &str) -> Vec<Finding> {
    let before = parse_tsconfig(base);
    let after = parse_tsconfig(current);
    let strict_active = before.flags.get("strict") == Some(&true)
        || after.flags.get("strict") == Some(&true)
        || before.has_extends
        || after.has_extends;
    let mut findings = Vec::new();
    for &flag in TS_FLAGS {
        let was = before.flags.get(flag).copied();
        let now = after.flags.get(flag).copied();
        let weakened = match (was, now) {
            (Some(true), Some(false) | None) => true,
            (None, Some(false)) if flag != "checkJs" && (strict_active || flag == "strict") => true,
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
    let (base_clean, current_clean) = if rel.ends_with(".xml") {
        (strip_xml_comments(base), strip_xml_comments(current))
    } else {
        (
            parse::strip_comments(base, CommentStyle::CStyle),
            parse::strip_comments(current, CommentStyle::CStyle),
        )
    };
    let mut findings = Vec::new();
    if bool_tag(&base_clean, "failOnWarning") == Some(true)
        && bool_tag(&current_clean, "failOnWarning") != Some(true)
    {
        findings.push(finding(
            rel,
            None,
            "failOnWarning",
            &format!("Java compiler `failOnWarning` was weakened in `{rel}`."),
            "Keep `<failOnWarning>true</failOnWarning>` so new warnings still fail the build.",
        ));
    }
    if base_clean.contains("-Werror") && !current_clean.contains("-Werror") {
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
    let base_clean = strip_xml_comments(base);
    let current_clean = strip_xml_comments(current);
    let mut findings = Vec::new();
    let base_nullable = xml_last_text(&base_clean, "Nullable").map(|v| v.to_ascii_lowercase());
    let now_nullable = xml_last_text(&current_clean, "Nullable").map(|v| v.to_ascii_lowercase());
    if matches!(base_nullable.as_deref(), Some("enable" | "warnings"))
        && !matches!(now_nullable.as_deref(), Some("enable" | "warnings"))
    {
        findings.push(finding(
            rel,
            None,
            "Nullable",
            &format!("C# `<Nullable>` checking was weakened in `{rel}`."),
            "Restore `<Nullable>enable</Nullable>` and fix nullable warnings.",
        ));
    }
    if bool_tag(&base_clean, "TreatWarningsAsErrors") == Some(true)
        && bool_tag(&current_clean, "TreatWarningsAsErrors") != Some(true)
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

fn strip_xml_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        match rest[start + 4..].find("-->") {
            Some(end) => rest = &rest[start + 4 + end + 3..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn bool_tag(xml_no_comments: &str, tag: &str) -> Option<bool> {
    xml_last_text(xml_no_comments, tag).and_then(|v| match v.to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    })
}

/// Extract text of the last non-self-closing `<tag ...>...</tag>` element (MSBuild/XML last-wins).
fn xml_last_text(xml: &str, tag: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut last = None;
    let mut i = 0;

    while i < len {
        let Some(rel) = xml[i..].find('<') else {
            break;
        };
        let start = i + rel;
        let after_lt = start + 1;
        if after_lt >= len {
            break;
        }
        if matches!(bytes[after_lt], b'/' | b'!' | b'?') {
            i = after_lt;
            continue;
        }
        let mut name_end = after_lt;
        while name_end < len
            && !bytes[name_end].is_ascii_whitespace()
            && !matches!(bytes[name_end], b'>' | b'/')
        {
            name_end += 1;
        }
        let name = &xml[after_lt..name_end];
        if !name.eq_ignore_ascii_case(tag) {
            i = name_end.max(after_lt);
            continue;
        }
        let mut j = name_end;
        let mut quote: Option<u8> = None;
        let mut open_end = None;
        while j < len {
            let b = bytes[j];
            match quote {
                Some(q) if b == q => quote = None,
                Some(_) => {}
                None if b == b'"' || b == b'\'' => quote = Some(b),
                None if b == b'>' => {
                    open_end = Some(j);
                    break;
                }
                None => {}
            }
            j += 1;
        }
        let Some(gt) = open_end else {
            break;
        };
        if xml[name_end..gt].trim_end().ends_with('/') {
            i = gt + 1;
            continue;
        }
        let body_start = gt + 1;
        let Some((body_end, next_i)) = find_xml_close_tag(xml, body_start, tag) else {
            break;
        };
        last = Some(xml[body_start..body_end].trim().to_string());
        i = next_i;
    }

    last
}

fn find_xml_close_tag(xml: &str, from: usize, tag: &str) -> Option<(usize, usize)> {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut i = from;
    while let Some(rel) = xml[i..].find("</") {
        let close_start = i + rel;
        let name_start = close_start + 2;
        let mut name_end = name_start;
        while name_end < len && !bytes[name_end].is_ascii_whitespace() && bytes[name_end] != b'>' {
            name_end += 1;
        }
        if xml[name_start..name_end].eq_ignore_ascii_case(tag) {
            let mut gt = name_end;
            while gt < len && bytes[gt].is_ascii_whitespace() {
                gt += 1;
            }
            if gt < len && bytes[gt] == b'>' {
                return Some((close_start, gt + 1));
            }
        }
        i = name_start;
    }
    None
}

fn line_of_flag(src: &str, flag: &str) -> Option<usize> {
    let stripped = parse::strip_comments(src, CommentStyle::CStyle);
    let needle = format!("\"{flag}\"");
    stripped
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains(&needle))
        .last()
        .map(|(i, _)| i + 1)
}

fn is_tsconfig(rel: &str) -> bool {
    let name = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel);
    let lower = name.to_ascii_lowercase();
    lower == "tsconfig.json"
        || lower == "jsconfig.json"
        || (lower.starts_with("tsconfig.") && lower.ends_with(".json"))
        || (lower.starts_with("jsconfig.") && lower.ends_with(".json"))
}

fn is_java_build(rel: &str) -> bool {
    let name = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel);
    matches!(name, "pom.xml" | "build.gradle" | "build.gradle.kts")
}

fn is_csharp_project(rel: &str) -> bool {
    let name = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel);
    name.ends_with(".csproj") || name.eq_ignore_ascii_case("Directory.Build.props")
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
        docs_url: None,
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
        assert_eq!(findings[0].code, "KEEN024");
    }

    #[test]
    fn flags_strict_subflags_under_strict_and_ignores_check_js_false() {
        let base = "{ \"compilerOptions\": { \"strict\": true } }";
        let current = "{ \"compilerOptions\": { \"strict\": true, \"strictNullChecks\": false } }";
        let findings = diff_ts_flags("tsconfig.json", base, current);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, "KEEN024");
        assert_eq!(findings[0].symbol.as_deref(), Some("strictNullChecks"));

        // checkJs defaults to false: adding `"checkJs": false` must NOT fire.
        let with_check_js = "{ \"compilerOptions\": { \"strict\": true, \"checkJs\": false } }";
        assert!(diff_ts_flags("tsconfig.json", base, with_check_js).is_empty());

        // Turning checkJs off when it was previously true DOES fire.
        let had_check_js = "{ \"compilerOptions\": { \"checkJs\": true } }";
        let turned_off = "{ \"compilerOptions\": { \"checkJs\": false } }";
        let check_js_findings = diff_ts_flags("tsconfig.json", had_check_js, turned_off);
        assert_eq!(check_js_findings.len(), 1);
        assert_eq!(check_js_findings[0].symbol.as_deref(), Some("checkJs"));
    }

    #[test]
    fn handles_utf8_comments_paths_and_duplicate_keys_in_tsconfig() {
        let base = "{\n  // 日本語コメント\n  \"compilerOptions\": {\n    \"outDir\": \"./dist/café\",\n    \"strict\": true,\n  },\n}\n";
        let current = "{\n  // 日本語コメント\n  \"compilerOptions\": {\n    \"outDir\": \"./dist/café\",\n    \"strict\": true,\n    \"strict\": false,\n  },\n}\n";
        let findings = diff_ts_flags("tsconfig.json", base, current);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, "KEEN024");
        assert_eq!(findings[0].symbol.as_deref(), Some("strict"));
        assert_eq!(findings[0].line, Some(6));
    }

    #[test]
    fn ignores_tightening_and_python_configs() {
        let base = "{ \"compilerOptions\": { \"strict\": false } }";
        let current = "{ \"compilerOptions\": { \"strict\": true } }";
        assert!(diff_ts_flags("tsconfig.json", base, current).is_empty());
        for py in ["pyrightconfig.json", "mypy.ini", "pyproject.toml"] {
            assert!(!is_tsconfig(py) && !is_java_build(py) && !is_csharp_project(py));
        }
    }

    #[test]
    fn flags_commented_out_xml_and_gradle_strictness() {
        let cs_base = "<Project><PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors></PropertyGroup></Project>";
        let cs_cur = "<Project><PropertyGroup><!-- <TreatWarningsAsErrors>true</TreatWarningsAsErrors> --></PropertyGroup></Project>";
        let cs_findings = diff_csharp_flags("App.csproj", cs_base, cs_cur);
        assert_eq!(cs_findings.len(), 1, "{cs_findings:?}");
        assert_eq!(cs_findings[0].code, "KEEN024");
        assert_eq!(
            cs_findings[0].symbol.as_deref(),
            Some("TreatWarningsAsErrors")
        );

        let gradle_base = "tasks.withType(JavaCompile) {\n  options.compilerArgs << \"-Werror\"\n}\n";
        let gradle_cur = "tasks.withType(JavaCompile) {\n  // options.compilerArgs << \"-Werror\"\n}\n";
        let gradle_findings = diff_java_flags("build.gradle", gradle_base, gradle_cur);
        assert_eq!(gradle_findings.len(), 1, "{gradle_findings:?}");
        assert_eq!(gradle_findings[0].code, "KEEN024");
        assert_eq!(gradle_findings[0].symbol.as_deref(), Some("Werror"));
    }

    #[test]
    fn csharp_xml_handles_attributes_case_and_last_wins_property_groups() {
        let base = r#"
<Project>
  <PropertyGroup>
    <Nullable Condition="'$(TargetFramework)' == 'net8.0'">Enable</Nullable>
    <TreatWarningsAsErrors>True</TreatWarningsAsErrors>
  </PropertyGroup>
</Project>
"#;
        let disabled = r#"
<Project>
  <PropertyGroup>
    <Nullable Condition="'$(TargetFramework)' == 'net8.0'">Disable</Nullable>
    <TreatWarningsAsErrors>True</TreatWarningsAsErrors>
  </PropertyGroup>
</Project>
"#;
        let attr_findings = diff_csharp_flags("App.csproj", base, disabled);
        assert_eq!(attr_findings.len(), 1, "{attr_findings:?}");
        assert_eq!(attr_findings[0].code, "KEEN024");
        assert_eq!(attr_findings[0].symbol.as_deref(), Some("Nullable"));

        let second_group = r#"
<Project>
  <PropertyGroup>
    <Nullable>enable</Nullable>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
  </PropertyGroup>
  <PropertyGroup>
    <Nullable>disable</Nullable>
    <TreatWarningsAsErrors>false</TreatWarningsAsErrors>
  </PropertyGroup>
</Project>
"#;
        let override_findings = diff_csharp_flags("Directory.Build.props", base, second_group);
        let symbols: Vec<_> = override_findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(symbols, vec!["Nullable", "TreatWarningsAsErrors"]);
    }

    #[test]
    fn flags_csharp_nullable_disable() {
        let findings = scan_csharp_nullable("Lib.cs", "#nullable disable\nclass A {}\n", None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].symbol.as_deref(), Some("nullable-disable"));
    }

    #[test]
    fn ignores_csharp_nullable_in_comments_raw_strings_and_keenrule_ignore() {
        let benign = r####"
/*
#nullable disable
*/
class A {
    string s = """
#nullable disable
""";
    string v = @"
#nullable disable
";
    // #nullable disable
}
"####;
        assert!(scan_csharp_nullable("Lib.cs", benign, None).is_empty());
        assert!(
            scan_csharp_nullable("Lib.cs", "#nullable disable // keenrule:ignore\n", None).is_empty()
        );
    }

    #[test]
    fn flags_java_fail_on_warning_off() {
        let base = "<failOnWarning>true</failOnWarning>";
        let current = "<failOnWarning>false</failOnWarning>";
        let findings = diff_java_flags("pom.xml", base, current);
        assert_eq!(findings[0].symbol.as_deref(), Some("failOnWarning"));
    }
}
