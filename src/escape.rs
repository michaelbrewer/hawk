//! `KEEN020`: type-escape hatches on newly added lines.
//!
//! Python `# type: ignore` / `# noqa` are intentionally omitted; another change
//! owns those suppressions.

use crate::lang::{CommentStyle, LanguageSpec};
use crate::parse;
use crate::report::{Finding, Severity};
use crate::secrets;
use crate::slop::{self, SlopFile};
use regex::Regex;
use std::sync::OnceLock;

pub const RULE_CODE: &str = "KEEN020";
pub const CHECK_NAME: &str = "type-escape";

pub fn scan_files(files: &[SlopFile<'_>]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file in files {
        scan_file(file, &mut findings);
    }
    findings
}

fn scan_file(file: &SlopFile<'_>, findings: &mut Vec<Finding>) {
    if file.lang.is_test_file(&file.rel_path) || is_type_test_path(&file.rel_path) {
        return;
    }
    let raw_lines: Vec<&str> = file.content.lines().collect();
    if is_generated_file(&raw_lines) {
        return;
    }
    let stripped = parse::strip_comments_and_strings_lang(&file.content, file.lang);
    let stripped_lines: Vec<&str> = stripped.lines().collect();
    let no_comments = matches!(file.lang.id.as_str(), "java" | "csharp")
        .then(|| parse::strip_comments_lang(&file.content, file.lang));
    let no_comment_lines: Vec<&str> = no_comments
        .as_deref()
        .map(|s| s.lines().collect())
        .unwrap_or_default();

    for (idx, raw) in raw_lines.iter().enumerate() {
        let line_no = idx + 1;
        if !slop::line_in_scope(&file.added_lines, line_no) {
            continue;
        }
        if secrets::has_inline_ignore(raw) {
            continue;
        }
        let code = stripped_lines.get(idx).copied().unwrap_or("");
        let no_comment = no_comment_lines.get(idx).copied().unwrap_or(code);
        if let Some(hit) = match_escape(file.lang, &raw_lines, line_no, raw, code, no_comment) {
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
                docs_url: None,
            });
        }
    }
}

// Kept local rather than in lang.rs::test_file_matchers so KEEN004 does not false-positive
// on type-only assertions like `expectTypeOf` / `assertType`.
fn is_type_test_path(rel_path: &str) -> bool {
    const TYPE_TEST_SUFFIXES: &[&str] = &[
        ".test-d.ts",
        ".test-d.tsx",
        ".test-d.mts",
        ".test-d.cts",
        ".test-d.js",
        ".test-d.jsx",
        ".test-d.mjs",
        ".test-d.cjs",
        ".spec-d.ts",
        ".spec-d.tsx",
        ".spec-d.mts",
        ".spec-d.cts",
        ".spec-d.js",
        ".spec-d.jsx",
        ".spec-d.mjs",
        ".spec-d.cjs",
    ];
    let lower = rel_path.to_ascii_lowercase();
    TYPE_TEST_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn is_generated_file(raw_lines: &[&str]) -> bool {
    raw_lines.iter().take(10).any(|line| {
        line.contains("@generated")
            || line.contains("Code generated")
            || line.contains("DO NOT EDIT")
    })
}

struct EscapeHit {
    symbol: &'static str,
    fix: &'static str,
}

fn match_escape(
    lang: &LanguageSpec,
    raw_lines: &[&str],
    line_no: usize,
    raw: &str,
    code: &str,
    no_comment: &str,
) -> Option<EscapeHit> {
    match lang.id.as_str() {
        "typescript" | "javascript" => match_js(raw, code, lang.comment_style),
        "python" => match_python(code),
        "java" => match_java(no_comment),
        "csharp" => match_csharp(no_comment, code),
        "go" => match_go(raw_lines, line_no, raw),
        _ => None,
    }
}

fn match_js(raw: &str, code: &str, style: CommentStyle) -> Option<EscapeHit> {
    if let Some(comment) = slop::extract_comment(raw, style) {
        if let Some(m) = ts_ignore().find(comment)
            && !suppression_has_reason(&comment[m.end()..], true)
        {
            return Some(EscapeHit {
                symbol: "@ts-ignore",
                fix: "Remove `@ts-ignore` and fix the underlying type error, use a typed adapter, or document why inline with `@ts-ignore: <reason>`.",
            });
        }
        if ts_nocheck().is_match(comment) {
            return Some(EscapeHit {
                symbol: "@ts-nocheck",
                fix: "Remove `@ts-nocheck` and restore file-level type checking.",
            });
        }
        if let Some(m) = eslint_disable().find(comment) {
            let after = &comment[m.end()..];
            if !suppression_has_reason(after, false)
                && (!eslint_names_rule(after) || eslint_type_escape_rule().is_match(after))
            {
                return Some(EscapeHit {
                    symbol: "eslint-disable",
                    fix: "Remove the `eslint-disable` directive and fix the lint finding, or scope it inline with `eslint-disable-next-line <rule> -- <reason>`.",
                });
            }
        }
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

fn match_java(no_comment: &str) -> Option<EscapeHit> {
    if suppress_unchecked().is_match(no_comment) {
        return Some(EscapeHit {
            symbol: "@SuppressWarnings",
            fix: "Remove `@SuppressWarnings(\"unchecked\")` / `all` and fix the underlying type warning.",
        });
    }
    None
}

fn match_csharp(no_comment: &str, code: &str) -> Option<EscapeHit> {
    if pragma_disable().is_match(no_comment) {
        return Some(EscapeHit {
            symbol: "#pragma warning disable",
            fix: "Remove `#pragma warning disable` and fix the compiler warning, or restore the warning after the smallest possible span.",
        });
    }
    if suppress_message().is_match(code) {
        return Some(EscapeHit {
            symbol: "SuppressMessage",
            fix: "Remove `[SuppressMessage]` and fix the analyzer finding.",
        });
    }
    None
}

fn match_go(raw_lines: &[&str], line_no: usize, raw: &str) -> Option<EscapeHit> {
    let comment = slop::extract_comment(raw, CommentStyle::Go)?;
    let m = go_nolint().find(comment)?;
    let after = &comment[m.end()..];
    if suppression_has_reason(after, false) {
        return None;
    }
    if nolint_has_linter(after)
        && slop::has_explanatory_comment(raw_lines, line_no, CommentStyle::Go)
    {
        return None;
    }
    Some(EscapeHit {
        symbol: "//nolint",
        fix: "Remove `//nolint` and fix the linter finding, or name the specific linter with an inline reason (`//nolint:<linter> // <reason>`).",
    })
}

fn eslint_names_rule(after_directive: &str) -> bool {
    let rest = after_directive.trim_end().trim_end_matches("*/").trim();
    rest.starts_with(|c: char| c.is_ascii_alphabetic() || c == '@')
}

fn nolint_has_linter(after_directive: &str) -> bool {
    after_directive
        .strip_prefix(':')
        .and_then(|s| s.chars().next())
        .is_some_and(|c| c.is_ascii_alphabetic())
}

fn suppression_has_reason(after_directive: &str, allow_colon: bool) -> bool {
    let rest = after_directive.trim_end().trim_end_matches("*/").trim();
    if allow_colon
        && let Some(after_colon) = rest.strip_prefix(':')
        && after_colon.chars().any(|c| c.is_alphabetic())
    {
        return true;
    }
    if let Some(idx) = find_double_dash_marker(rest)
        && rest[idx + 2..].chars().any(|c| c.is_alphabetic())
    {
        return true;
    }
    if let Some(idx) = rest.find("//")
        && rest[idx + 2..].chars().any(|c| c.is_alphabetic())
    {
        return true;
    }
    false
}

fn find_double_dash_marker(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut start = 0;
    while let Some(rel) = s[start..].find("--") {
        let abs = start + rel;
        if abs == 0 || bytes[abs - 1].is_ascii_whitespace() {
            return Some(abs);
        }
        start = abs + 2;
    }
    None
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
fn eslint_type_escape_rule() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[\s,/])(?:no-explicit-any|ban-ts-comment|ban-ts-ignore)\b").unwrap()
    })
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
    RE.get_or_init(|| Regex::new(r#"@SuppressWarnings\s*\([^)]*"(?:unchecked|all)""#).unwrap())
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
        assert_eq!(findings[0].code, "KEEN020");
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
        let ts_fix = &findings
            .iter()
            .find(|f| f.symbol.as_deref() == Some("@ts-ignore"))
            .unwrap()
            .fix;
        assert!(ts_fix.contains("@ts-ignore: <reason>"), "{ts_fix}");
        let eslint_fix = &findings
            .iter()
            .find(|f| f.symbol.as_deref() == Some("eslint-disable"))
            .unwrap()
            .fix;
        assert!(
            eslint_fix.contains("eslint-disable-next-line <rule> -- <reason>"),
            "{eslint_fix}"
        );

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
    fn checks_directive_comment_only_and_after_directive_reason() {
        let registry = registry();
        let in_string = scan_files(&[file(
            &registry,
            "src/a.ts",
            "const msg = \"Remove @ts-ignore\";\n",
            None,
        )]);
        assert!(in_string.is_empty(), "{in_string:?}");

        let ts_colon_reason = scan_files(&[file(
            &registry,
            "src/a.ts",
            "// @ts-ignore: Object is possibly null\nconst x = obj.name;\n",
            None,
        )]);
        assert!(ts_colon_reason.is_empty(), "{ts_colon_reason:?}");

        let ts_decrement = scan_files(&[file(
            &registry,
            "src/a.ts",
            "count--; // @ts-ignore\n",
            None,
        )]);
        assert_eq!(ts_decrement.len(), 1, "{ts_decrement:?}");

        let go_decrement = scan_files(&[file(
            &registry,
            "a.go",
            "package a\nfunc f(i int) { i-- //nolint\n}\n",
            None,
        )]);
        assert_eq!(go_decrement.len(), 1, "{go_decrement:?}");

        let go_flag_str = scan_files(&[file(
            &registry,
            "a.go",
            "package a\nfunc f() { fmt.Println(\"--flag\") //nolint\n}\n",
            None,
        )]);
        assert_eq!(go_flag_str.len(), 1, "{go_flag_str:?}");
    }

    #[test]
    fn flags_eslint_type_escape_rules_unless_explained() {
        let registry = registry();
        let flagged = scan_files(&[file(
            &registry,
            "src/a.ts",
            "// eslint-disable-next-line @typescript-eslint/no-explicit-any\nfunction f(x: any) {}\n",
            None,
        )]);
        assert_eq!(flagged.len(), 1, "{flagged:?}");
        assert_eq!(flagged[0].symbol.as_deref(), Some("eslint-disable"));

        let waived = scan_files(&[file(
            &registry,
            "src/a.ts",
            "// eslint-disable-next-line @typescript-eslint/no-explicit-any -- legacy SDK callback\nfunction f(x: any) {}\n",
            None,
        )]);
        assert!(waived.is_empty(), "{waived:?}");

        let non_type = scan_files(&[file(
            &registry,
            "src/a.ts",
            "// eslint-disable-next-line no-console\nconsole.log(1);\n",
            None,
        )]);
        assert!(non_type.is_empty(), "{non_type:?}");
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

        let java_array = scan_files(&[file(
            &registry,
            "A.java",
            "@SuppressWarnings({\"rawtypes\", \"unchecked\"})\nclass A {}\n",
            None,
        )]);
        assert_eq!(java_array.len(), 1, "{java_array:?}");

        let java_commented = scan_files(&[file(
            &registry,
            "A.java",
            "// @SuppressWarnings(\"unchecked\")\nclass A {}\n",
            None,
        )]);
        assert!(java_commented.is_empty(), "{java_commented:?}");

        let cs = scan_files(&[file(
            &registry,
            "A.cs",
            "#pragma warning disable CS8600\n",
            None,
        )]);
        assert_eq!(cs[0].symbol.as_deref(), Some("#pragma warning disable"));

        let cs_commented = scan_files(&[file(
            &registry,
            "A.cs",
            "// #pragma warning disable CS8600\n",
            None,
        )]);
        assert!(cs_commented.is_empty(), "{cs_commented:?}");

        let go = scan_files(&[file(
            &registry,
            "a.go",
            "package a\nfunc f() { _ = g() } //nolint\n",
            None,
        )]);
        assert_eq!(go[0].symbol.as_deref(), Some("//nolint"));
        assert!(
            go[0].fix.contains("//nolint:<linter> // <reason>"),
            "{}",
            go[0].fix
        );

        let go_inline_reason = scan_files(&[file(
            &registry,
            "a.go",
            "package a\nfunc f() { _ = g() } //nolint:gosec // intentional deterministic test seed\n",
            None,
        )]);
        assert!(go_inline_reason.is_empty(), "{go_inline_reason:?}");

        let go_explained = scan_files(&[file(
            &registry,
            "a.go",
            "package a\n// Create deterministic random source\nfunc f() { _ = g() } // nolint:gosec\n",
            None,
        )]);
        assert!(go_explained.is_empty(), "{go_explained:?}");

        let go_bare_with_comment = scan_files(&[file(
            &registry,
            "a.go",
            "package a\n// Create deterministic random source\nfunc f() { _ = g() } //nolint\n",
            None,
        )]);
        assert_eq!(go_bare_with_comment.len(), 1, "{go_bare_with_comment:?}");
    }

    #[test]
    fn skips_generated_files() {
        let registry = registry();
        let ts_gen = scan_files(&[file(
            &registry,
            "src/proto.ts",
            "// Code generated by protoc-gen-ts. DO NOT EDIT.\nexport const x = y as any;\n",
            None,
        )]);
        assert!(ts_gen.is_empty(), "{ts_gen:?}");

        let at_gen = scan_files(&[file(
            &registry,
            "src/gen.ts",
            "/* @generated */\nexport const x = y as any;\n",
            None,
        )]);
        assert!(at_gen.is_empty(), "{at_gen:?}");
    }

    #[test]
    fn skips_test_and_type_test_files() {
        let registry = registry();
        let findings = scan_files(&[
            file(
                &registry,
                "src/app.test.ts",
                "const a = raw as any;\n// @ts-ignore\nconst b = 1;\n",
                None,
            ),
            file(&registry, "tests/test_app.py", "x = cast(Any, raw)\n", None),
            file(
                &registry,
                "src/types.test-d.ts",
                "const a = raw as any;\n// @ts-ignore\n",
                None,
            ),
            file(
                &registry,
                "src/types.SPEC-D.MTS",
                "const a = raw as any;\n",
                None,
            ),
            file(
                &registry,
                "src/types.test-d.js",
                "// @ts-ignore\nconst a = 1;\n",
                None,
            ),
            file(
                &registry,
                "pkg/foo_test.go",
                "package pkg\nfunc TestFoo() { _ = g() } //nolint\n",
                None,
            ),
            file(&registry, "src/app.ts", "const prod = raw as any;\n", None),
            file(
                &registry,
                "src/app-test-d.ts",
                "const nearMiss = raw as any;\n",
                None,
            ),
        ]);
        let files: Vec<&str> = findings.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(files, vec!["src/app.ts", "src/app-test-d.ts"], "{findings:?}");
        assert!(findings.iter().all(|f| f.code == "KEEN020"));
    }

    #[test]
    fn keenrule_ignore_waives_escape() {
        let registry = registry();
        let findings = scan_files(&[file(
            &registry,
            "src/a.ts",
            "const b = value as any; // keenrule:ignore\n",
            None,
        )]);
        assert!(findings.is_empty());
    }

    #[test]
    fn java_escaped_triple_quote_keeps_commented_suppress_warnings_stripped() {
        let registry = registry();
        let src = "class Foo {\n  String s = \"\"\"\n    \\\"\"\"\n    \"\"\";\n  // @SuppressWarnings(\"unchecked\")\n}\n";
        let findings = scan_files(&[file(&registry, "src/Foo.java", src, None)]);
        assert!(findings.is_empty(), "{findings:?}");
    }
}
