//! `HAWK025`: unvalidated boundary parsing such as `JSON.parse(x) as T`.
//!
//! Narrow on purpose: only TypeScript assertions on `JSON.parse` / `.json()`
//! results, and only when nearby schema validation is absent.

use crate::report::{Finding, Severity};
use crate::slop::{self, SlopFile};
use regex::Regex;
use std::sync::OnceLock;

pub const RULE_CODE: &str = "HAWK025";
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
    let stripped = slop::stripped_keep_strings(&file.content, file.lang);
    let lines: Vec<&str> = stripped.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        if !slop::line_in_scope(&file.added_lines, line_no) {
            continue;
        }
        let raw = raw_lines.get(idx).copied().unwrap_or("");
        if slop::hawk_ignored(raw) {
            continue;
        }
        if !parse_assert().is_match(line) {
            continue;
        }
        if asserted_unknown_or_any(line) {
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
        });
    }
}

fn asserted_unknown_or_any(line: &str) -> bool {
    unknown_or_any_assert().is_match(line)
}

fn nearby_schema_validation(lines: &[&str], idx: usize) -> bool {
    let start = idx.saturating_sub(1);
    let end = (idx + 3).min(lines.len().saturating_sub(1));
    (start..=end).any(|i| schema_re().is_match(lines[i]))
}

fn parse_assert() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:JSON\.parse\s*\(.*\)|\.json\s*\(\s*\)\s*\)?)\s*as\s+(?:[A-Za-z_]|\{)")
            .unwrap()
    })
}

fn unknown_or_any_assert() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bas\s+(?:unknown|any)\b").unwrap())
}

fn schema_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:z\.|zod|valibot|superstruct|io-ts|ajv|arktype|typia)\b|\.safeParse\s*\(|\.decode\s*\(|\.validate\s*\(|[A-Za-z_]\w*[Ss]chema\.parse\s*\(",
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
        assert_eq!(findings[0].code, "HAWK025");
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

        let unknown = scan_files(&[file(
            &registry,
            "src/api.ts",
            "const rawValue = JSON.parse(raw) as unknown;\n",
        )]);
        assert!(unknown.is_empty(), "{unknown:?}");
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
