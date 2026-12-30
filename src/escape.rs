//! `HAWK020`: type-escape hatches on newly added lines.
//!
//! Python `# type: ignore` / `# noqa` are intentionally omitted; another change
//! owns those suppressions.

use crate::lang::LanguageSpec;
use crate::report::{Finding, Severity};
use crate::slop::{self, SlopFile};
use regex::Regex;
use std::sync::OnceLock;

pub const RULE_CODE: &str = "HAWK020";
pub const CHECK_NAME: &str = "type-escape";

pub fn scan_files(files: &[SlopFile<'_>]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file in files {
        scan_file(file, &mut findings);
    }
    findings
}

fn scan_file(file: &SlopFile<'_>, findings: &mut Vec<Finding>) {
    let raw_lines: Vec<&str> = file.content.lines().collect();
    let stripped = slop::stripped_code(&file.content, file.lang);
    let stripped_lines: Vec<&str> = stripped.lines().collect();

    for (idx, raw) in raw_lines.iter().enumerate() {
        let line_no = idx + 1;
        if !slop::line_in_scope(&file.added_lines, line_no) {
            continue;
        }
        if slop::hawk_ignored(raw) {
            continue;
        }
        let code = stripped_lines.get(idx).copied().unwrap_or("");
        if let Some(hit) = match_escape(file.lang, raw, code) {
            findings.push(Finding {
                code: RULE_CODE.to_string(),
                check: CHECK_NAME.to_string(),
                severity: Severity::Warning,
                language: Some(file.lang.id.clone()),
                file: file.rel_path.clone(),
                line: Some(line_no),
                symbol: Some(hit.symbol.to_string()),
                message: format!(
                    "Type-escape hatch `{}` added in '{}'.",
                    hit.symbol, file.rel_path
                ),
                fix: hit.fix.to_string(),
            });
        }
    }
}

struct EscapeHit {
    symbol: &'static str,
    fix: &'static str,
}

fn match_escape(lang: &LanguageSpec, raw: &str, code: &str) -> Option<EscapeHit> {
    match lang.id.as_str() {
        "typescript" | "javascript" => match_js(raw, code),
        "python" => match_python(code),
        "java" => match_java(raw, code),
        "csharp" => match_csharp(raw, code),
        "go" => match_go(raw),
        _ => None,
    }
}

fn match_js(raw: &str, code: &str) -> Option<EscapeHit> {
    if ts_ignore().is_match(raw) && !suppression_has_reason(raw) {
        return Some(EscapeHit {
            symbol: "@ts-ignore",
            fix: "Remove `@ts-ignore` and fix the underlying type error, or use a typed adapter.",
        });
    }
    if ts_nocheck().is_match(raw) {
        return Some(EscapeHit {
            symbol: "@ts-nocheck",
            fix: "Remove `@ts-nocheck` and restore file-level type checking.",
        });
    }
    if eslint_disable().is_match(raw) && !suppression_has_reason(raw) && !eslint_names_rule(raw) {
        return Some(EscapeHit {
            symbol: "eslint-disable",
            fix: "Remove the `eslint-disable` directive and fix the lint finding, or document a reviewed waiver.",
        });
    }
    if as_unknown_as().is_match(code) {
        return Some(EscapeHit {
            symbol: "as unknown as",
            fix: "Replace the `as unknown as` double assertion with a typed conversion or runtime validation.",
        });
    }
    if as_any().is_match(code) {
        return Some(EscapeHit {
            symbol: "as any",
            fix: "Replace `as any` with a precise type, generic, or runtime schema check.",
        });
    }
    None
}

fn match_python(code: &str) -> Option<EscapeHit> {
    if py_cast_any().is_match(code) {
        return Some(EscapeHit {
            symbol: "cast(Any",
            fix: "Replace `cast(Any, ...)` with a precise type or a runtime check.",
        });
    }
    None
}

fn match_java(raw: &str, code: &str) -> Option<EscapeHit> {
    if suppress_unchecked().is_match(raw) || suppress_unchecked().is_match(code) {
        return Some(EscapeHit {
            symbol: "@SuppressWarnings",
            fix: "Remove `@SuppressWarnings(\"unchecked\")` / `all` and fix the underlying type warning.",
        });
    }
    None
}

fn match_csharp(raw: &str, code: &str) -> Option<EscapeHit> {
    if pragma_disable().is_match(raw) {
        return Some(EscapeHit {
            symbol: "#pragma warning disable",
            fix: "Remove `#pragma warning disable` and fix the compiler warning, or restore the warning after the smallest possible span.",
        });
    }
    if suppress_message().is_match(raw) || suppress_message().is_match(code) {
        return Some(EscapeHit {
            symbol: "SuppressMessage",
            fix: "Remove `[SuppressMessage]` and fix the analyzer finding.",
        });
    }
    None
}

fn match_go(raw: &str) -> Option<EscapeHit> {
    if go_nolint().is_match(raw) && !suppression_has_reason(raw) {
        return Some(EscapeHit {
            symbol: "//nolint",
            fix: "Remove `//nolint` and fix the linter finding, or name the specific linter with a reviewed reason.",
        });
    }
    None
}

fn eslint_names_rule(raw: &str) -> bool {
    eslint_named_rule().is_match(raw)
}

fn suppression_has_reason(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if let Some(idx) = lower.find("--") {
        return raw[idx + 2..].chars().any(|c| c.is_alphabetic());
    }
    // `//nolint:revive // intentional copy`
    if let Some(idx) = lower.find("nolint") {
        let rest = &raw[idx..];
        if let Some(comment) = rest.find("//") {
            return rest[comment + 2..].chars().any(|c| c.is_alphabetic());
        }
    }
    false
}

fn ts_ignore() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"@ts-ignore\b").unwrap())
}
fn ts_nocheck() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"@ts-nocheck\b").unwrap())
}
fn eslint_disable() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"eslint-disable(?:-next-line|-line)?\b").unwrap())
}
fn eslint_named_rule() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"eslint-disable(?:-next-line|-line)?\s+[A-Za-z@]").unwrap())
}
fn as_any() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bas\s+any\b").unwrap())
}
fn as_unknown_as() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bas\s+unknown\s+as\b").unwrap())
}
fn py_cast_any() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bcast\s*\(\s*(?:typing\.)?Any\b").unwrap())
}
fn suppress_unchecked() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"@SuppressWarnings\s*\(\s*(?:\{\s*)?"(?:unchecked|all)""#).unwrap()
    })
}
fn pragma_disable() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"#pragma\s+warning\s+disable\b").unwrap())
}
fn suppress_message() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[(?:assembly:\s*)?SuppressMessage\s*\(").unwrap())
}
fn go_nolint() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"//\s*nolint\b").unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::lang::LanguageRegistry;
    use std::collections::BTreeSet;

    fn registry() -> LanguageRegistry {
        LanguageRegistry::build(&Config::default()).unwrap()
    }

    fn file<'a>(
        registry: &'a LanguageRegistry,
        path: &str,
        content: &str,
        added: Option<BTreeSet<usize>>,
    ) -> SlopFile<'a> {
        SlopFile {
            rel_path: path.to_string(),
            lang: registry.for_path(std::path::Path::new(path)).unwrap(),
            content: content.to_string(),
            added_lines: added,
        }
    }

    #[test]
    fn flags_ts_as_any_on_added_line_only() {
        let registry = registry();
        let src = "const a = 1;\nconst b = value as any;\n";
        let mut added = BTreeSet::new();
        added.insert(2);
        let findings = scan_files(&[file(&registry, "src/a.ts", src, Some(added))]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "HAWK020");
        assert_eq!(findings[0].symbol.as_deref(), Some("as any"));
        assert_eq!(findings[0].severity, Severity::Warning);

        let mut only_first = BTreeSet::new();
        only_first.insert(1);
        let clean = scan_files(&[file(&registry, "src/a.ts", src, Some(only_first))]);
        assert!(clean.is_empty());
    }

    #[test]
    fn flags_ts_suppressions_and_double_assert() {
        let registry = registry();
        let src = "// @ts-ignore\nconst x = y as unknown as Foo;\n/* eslint-disable */\n";
        let findings = scan_files(&[file(&registry, "src/a.ts", src, None)]);
        let symbols: Vec<_> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert!(symbols.contains(&"@ts-ignore"));
        assert!(symbols.contains(&"as unknown as"));
        assert!(symbols.contains(&"eslint-disable"));

        let named = scan_files(&[file(
            &registry,
            "src/a.js",
            "// eslint-disable-next-line prefer-promise-reject-errors\nPromise.reject();\n",
            None,
        )]);
        assert!(named.is_empty(), "{named:?}");

        let reasoned = scan_files(&[file(
            &registry,
            "src/a.ts",
            "// eslint-disable-next-line camelcase -- public stack name\nconst x = 1;\n",
            None,
        )]);
        assert!(reasoned.is_empty(), "{reasoned:?}");
    }

    #[test]
    fn skips_python_type_ignore_and_noqa() {
        let registry = registry();
        let src = "x = foo()  # type: ignore\ny = bar()  # noqa\nz = cast(Any, raw)\n";
        let findings = scan_files(&[file(&registry, "app.py", src, None)]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].symbol.as_deref(), Some("cast(Any"));
    }

    #[test]
    fn flags_java_csharp_go_equivalents() {
        let registry = registry();
        let java = scan_files(&[file(
            &registry,
            "A.java",
            "@SuppressWarnings(\"unchecked\")\nclass A {}\n",
            None,
        )]);
        assert_eq!(java[0].symbol.as_deref(), Some("@SuppressWarnings"));

        let cs = scan_files(&[file(
            &registry,
            "A.cs",
            "#pragma warning disable CS8600\n",
            None,
        )]);
        assert_eq!(cs[0].symbol.as_deref(), Some("#pragma warning disable"));

        let go = scan_files(&[file(
            &registry,
            "a.go",
            "package a\nfunc f() { _ = g() } //nolint\n",
            None,
        )]);
        assert_eq!(go[0].symbol.as_deref(), Some("//nolint"));
    }

    #[test]
    fn hawk_ignore_waives_escape() {
        let registry = registry();
        let findings = scan_files(&[file(
            &registry,
            "src/a.ts",
            "const b = value as any; // hawk:ignore\n",
            None,
        )]);
        assert!(findings.is_empty());
    }
}
