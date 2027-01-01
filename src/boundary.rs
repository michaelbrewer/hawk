//! `KEEN025`: unvalidated boundary parsing such as `JSON.parse(x) as T`.
//!
//! Narrow on purpose: only TypeScript assertions on `JSON.parse` / `.json()`
//! results, and only when nearby schema validation is absent.

use crate::parse;
use crate::report::{Finding, Severity};
use crate::secrets;
use crate::slop::{self, SlopFile};
use regex::Regex;
use std::sync::OnceLock;

pub const RULE_CODE: &str = "KEEN025";
pub const CHECK_NAME: &str = "unvalidated-parse";

pub fn scan_files(files: &[SlopFile<'_>]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file in files {
        if file.lang.id == "typescript" && !file.lang.is_test_file(&file.rel_path) {
            scan_file(file, &mut findings);
        }
    }
    findings
}

fn scan_file(file: &SlopFile<'_>, findings: &mut Vec<Finding>) {
    let raw_lines: Vec<&str> = file.content.lines().collect();
    let stripped = parse::strip_comments_and_strings(&file.content, file.lang.comment_style);
    let lines: Vec<&str> = stripped.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        if !slop::line_in_scope(&file.added_lines, line_no) {
            continue;
        }
        let raw = raw_lines.get(idx).copied().unwrap_or("");
        if secrets::has_inline_ignore(raw) {
            continue;
        }
        if !has_unvalidated_parse_assert(line) {
            continue;
        }
        if nearby_schema_validation(&lines, idx) {
            continue;
        }
        findings.push(Finding {
            code: RULE_CODE.to_string(),
            check: CHECK_NAME.to_string(),
            severity: Severity::Warning,
            language: Some(file.lang.id.clone()),
            file: file.rel_path.clone(),
            line: Some(line_no),
            symbol: Some("unvalidated-parse".to_string()),
            message: format!(
                "Boundary parse in '{}' is asserted to a type without schema validation.",
                file.rel_path
            ),
            fix: "Validate the parsed value with a schema (for example Zod/Valibot `parse`) before treating it as a domain type.".to_string(),
            docs_url: None,
        });
    }
}

fn has_unvalidated_parse_assert(line: &str) -> bool {
    for m in json_parse_open().find_iter(line) {
        let Some(after_call) = close_paren_after(line.as_bytes(), m.end() - 1) else {
            continue;
        };
        if assert_follows(line, m.start(), after_call) {
            return true;
        }
    }
    for m in dot_json_call().find_iter(line) {
        if assert_follows(line, m.start(), m.end()) {
            return true;
        }
    }
    false
}

/// Checks if `as <Type>` (not `unknown`/`any`) follows `after_call`, allowing
/// balanced grouping parentheses such as `(await res.json()) as User` without
/// crossing enclosing function calls such as `schema.parse(JSON.parse(raw)) as User`.
fn assert_follows(line: &str, expr_start: usize, after_call: usize) -> bool {
    let bytes = line.as_bytes();
    let mut pos = skip_ws(bytes, after_call);
    let mut search_from = expr_start;
    while bytes.get(pos) == Some(&b')') {
        let Some(open) = enclosing_grouping_paren(bytes, search_from) else {
            return false;
        };
        search_from = open;
        pos = skip_ws(bytes, pos + 1);
    }
    let Some(caps) = leading_as_type().captures(&line[pos..]) else {
        return false;
    };
    !matches!(caps.get(1).map(|m| m.as_str()), Some("unknown" | "any"))
}

fn enclosing_grouping_paren(bytes: &[u8], before: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = before;
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b')' => depth += 1,
            b'(' => {
                if depth == 0 {
                    return is_grouping_paren(bytes, i).then_some(i);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    None
}

fn is_grouping_paren(bytes: &[u8], open: usize) -> bool {
    let mut i = open;
    while i > 0 && bytes[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    if i == 0 {
        return true;
    }
    let prev = bytes[i - 1];
    if !(prev.is_ascii_alphanumeric()
        || prev == b'_'
        || prev == b'$'
        || prev == b')'
        || prev == b']')
    {
        return true;
    }
    let mut start = i;
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    matches!(
        &bytes[start..i],
        b"return" | b"await" | b"yield" | b"throw" | b"typeof" | b"void"
    )
}

fn close_paren_after(bytes: &[u8], open: usize) -> Option<usize> {
    if bytes.get(open) != Some(&b'(') {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn nearby_schema_validation(lines: &[&str], idx: usize) -> bool {
    let start = idx.saturating_sub(1);
    let end = (idx + 3).min(lines.len().saturating_sub(1));
    (start..=end).any(|i| schema_re().is_match(lines[i]))
}

fn json_parse_open() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bJSON\.parse\s*\(").unwrap())
}

fn dot_json_call() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\.json\s*\(\s*\)").unwrap())
}

fn leading_as_type() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^as\s+([A-Za-z_]\w*|\{)").unwrap())
}

fn schema_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:z\.|zod|valibot|superstruct|io-ts|ajv|arktype|typia)\b|\.safeParse\s*\(|\.decode\s*\(|\.validate\s*\(|\b\w*[Ss]chema\.parse\s*\(",
        )
        .unwrap()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::lang::LanguageRegistry;

    fn registry() -> LanguageRegistry {
        LanguageRegistry::build(&Config::default()).unwrap()
    }

    fn file<'a>(registry: &'a LanguageRegistry, path: &str, content: &str) -> SlopFile<'a> {
        SlopFile {
            rel_path: path.to_string(),
            lang: registry.for_path(std::path::Path::new(path)).unwrap(),
            content: content.to_string(),
            added_lines: None,
        }
    }

    #[test]
    fn flags_json_parse_as_type() {
        let registry = registry();
        let findings = scan_files(&[file(
            &registry,
            "src/api.ts",
            "const user = JSON.parse(raw) as User;\n",
        )]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "KEEN025");
    }

    #[test]
    fn flags_res_json_as_type() {
        let registry = registry();
        let findings = scan_files(&[file(
            &registry,
            "src/api.ts",
            "const user = (await res.json()) as User;\n",
        )]);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn skips_schema_validated_and_unknown() {
        let registry = registry();
        let validated = scan_files(&[file(
            &registry,
            "src/api.ts",
            "const user = UserSchema.parse(JSON.parse(raw) as unknown);\n",
        )]);
        assert!(validated.is_empty(), "{validated:?}");

        let bare_schema = scan_files(&[file(
            &registry,
            "src/api.ts",
            "const user = schema.parse(JSON.parse(raw)) as User;\n",
        )]);
        assert!(bare_schema.is_empty(), "{bare_schema:?}");

        let unknown = scan_files(&[file(
            &registry,
            "src/api.ts",
            "const rawValue = JSON.parse(raw) as unknown;\n",
        )]);
        assert!(unknown.is_empty(), "{unknown:?}");
    }

    #[test]
    fn skips_separate_statements_and_strings() {
        let registry = registry();
        let separate = scan_files(&[file(
            &registry,
            "src/api.ts",
            "const a = JSON.parse(raw); const b = fn(1) as string;\n",
        )]);
        assert!(separate.is_empty(), "{separate:?}");

        let in_string = scan_files(&[file(
            &registry,
            "src/api.ts",
            "const doc = \"JSON.parse(x) as User\";\n",
        )]);
        assert!(in_string.is_empty(), "{in_string:?}");

        let zod_in_string = scan_files(&[file(
            &registry,
            "src/api.ts",
            "const note = \"consider zod\";\nconst u = JSON.parse(body) as User;\n",
        )]);
        assert_eq!(zod_in_string.len(), 1, "{zod_in_string:?}");
    }

    #[test]
    fn skips_test_files() {
        let registry = registry();
        let findings = scan_files(&[file(
            &registry,
            "src/api.test.ts",
            "const user = JSON.parse(raw) as User;\n",
        )]);
        assert!(findings.is_empty());
    }
}
