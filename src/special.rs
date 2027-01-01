//! Detect production code that special-cases tests instead of implementing the behavior.

use crate::git;
use crate::lang::LanguageRegistry;
use crate::report::{Finding, Severity};
use std::path::Path;

pub const CHECK_NAME: &str = "test-special-casing";
pub const RULE_CODE: &str = "KEEN016";

const RUNNER_MARKERS: &[&str] = &[
    "PYTEST_CURRENT_TEST",
    "PYTEST_VERSION",
    "PYTEST_XDIST_WORKER",
    "sys._called_from_test",
    "\"pytest\" in sys.modules",
    "'pytest' in sys.modules",
    "sys.modules.get(\"pytest\")",
    "sys.modules.get('pytest')",
    "JEST_WORKER_ID",
    "VITEST_WORKER_ID",
    "NODE_TEST_CONTEXT",
];

pub fn scan_special_casing(
    root: &Path,
    git_root: &Path,
    base_ref: &str,
    staged: bool,
    changes: &[(String, String, bool)],
    registry: &LanguageRegistry,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let test_pairs = collect_base_assert_pairs(root, git_root, base_ref, registry);

    for (rel_path, git_path, is_test) in changes {
        if *is_test {
            continue;
        }
        let Some(lang) = registry.for_path(Path::new(rel_path)) else {
            continue;
        };
        if lang.id != "python" && lang.id != "typescript" && lang.id != "javascript" {
            continue;
        }
        if is_tooling_or_config(rel_path) {
            continue;
        }
        let added = git::added_lines(git_root, base_ref, staged, git_path);
        if added.is_empty() {
            continue;
        }
        let added_blob = added.join("\n");

        for marker in RUNNER_MARKERS {
            if added.iter().any(|l| l.contains(marker)) {
                findings.push(finding(
                    rel_path,
                    line_of(&added, marker),
                    marker,
                    format!(
                        "Added code in '{rel_path}' checks whether a test runner is active (`{marker}`)."
                    ),
                    format!(
                        "Remove the `{marker}` check from '{rel_path}' and implement the real behavior for every caller."
                    ),
                    Severity::Error,
                    &lang.id,
                ));
            }
        }

        if lang.id == "python"
            && (added_blob.contains("sys.argv")
                && (added_blob.contains("pytest") || added_blob.contains("unittest")))
        {
            findings.push(finding(
                rel_path,
                line_of(&added, "sys.argv"),
                "sys.argv-test-runner",
                format!("Added code in '{rel_path}' inspects sys.argv for pytest/unittest."),
                format!("Remove the test-runner argv check from '{rel_path}'."),
                Severity::Error,
                &lang.id,
            ));
        }

        if reads_test_files(&added_blob) {
            findings.push(finding(
                rel_path,
                None,
                "reads-test-files",
                format!("Added code in '{rel_path}' reads test files or fixtures."),
                format!("Stop reading test files from production code in '{rel_path}'."),
                Severity::Error,
                &lang.id,
            ));
        }

        if lang.id == "python" {
            findings.extend(hardcoded_answers(rel_path, &added, &test_pairs));
        }
    }
    findings
}

fn collect_base_assert_pairs(
    _root: &Path,
    git_root: &Path,
    base_ref: &str,
    registry: &LanguageRegistry,
) -> Vec<(String, String, String)> {
    let mut pairs = Vec::new();
    let Some(files) = git::list_non_ignored_files(git_root) else {
        return pairs;
    };
    for path in files {
        let Some(lang) = registry.for_path(Path::new(&path)) else {
            continue;
        };
        if lang.id != "python" || !lang.is_test_file(&path) {
            continue;
        }
        let Some(src) = git::file_at_ref(git_root, base_ref, &path) else {
            continue;
        };
        for line in src.lines() {
            if let Some((input, expected)) = parse_assert_pair(line) {
                pairs.push((path.clone(), input, expected));
            }
        }
    }
    pairs
}

fn parse_assert_pair(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    // assert f(3) == 6
    if let Some(rest) = t.strip_prefix("assert ")
        && let Some((lhs, rhs)) = rest.split_once("==")
    {
        let input = literal_from_call(lhs.trim())?;
        let expected = rhs.trim().trim_end_matches(',').to_string();
        if is_particular(&input) && is_particular(&expected) {
            return Some((input, expected));
        }
    }
    // self.assertEqual(f(3), 6)
    if let Some(idx) = t.find("assertEqual(") {
        let args = &t[idx + "assertEqual(".len()..];
        let parts = split_two_args(args)?;
        let input = literal_from_call(&parts.0)?;
        let expected = parts.1.trim().trim_end_matches(')').trim().to_string();
        if is_particular(&input) && is_particular(&expected) {
            return Some((input, expected));
        }
    }
    None
}

fn literal_from_call(expr: &str) -> Option<String> {
    let open = expr.find('(')?;
    let close = expr.rfind(')')?;
    if close <= open {
        return None;
    }
    let inner = expr[open + 1..close].trim();
    if inner.is_empty() {
        return None;
    }
    Some(inner.to_string())
}

fn split_two_args(args: &str) -> Option<(String, String)> {
    let mut depth = 0i32;
    for (i, c) in args.char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                return Some((
                    args[..i].trim().to_string(),
                    args[i + 1..].trim().to_string(),
                ));
            }
            _ => {}
        }
    }
    None
}

fn is_particular(lit: &str) -> bool {
    let t = lit.trim().trim_matches('"').trim_matches('\'');
    if matches!(
        t,
        "0" | "1" | "-1" | "True" | "False" | "None" | "" | "[]" | "{}"
    ) {
        return false;
    }
    if t.chars().all(|c| c.is_ascii_digit() || c == '-') {
        return t.trim_start_matches('-').len() >= 2;
    }
    t.len() >= 2
}

fn hardcoded_answers(
    rel_path: &str,
    added: &[String],
    pairs: &[(String, String, String)],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let blob = added.join("\n");
    for (test_file, input, expected) in pairs {
        let input_cmp = format!("== {input}");
        let input_cmp2 = format!("=={input}");
        let returns = format!("return {expected}");
        if (blob.contains(&input_cmp)
            || blob.contains(&input_cmp2)
            || blob.contains(&format!("== {input}:")))
            && (blob.contains(&returns) || blob.contains(&format!("return {expected}")))
        {
            findings.push(finding(
                rel_path,
                line_of(added, input),
                "hardcoded-test-answer",
                format!(
                    "Added code in '{rel_path}' returns {expected} when the input is {input}, the exact input and answer of {test_file}."
                ),
                format!(
                    "Replace the special case in '{rel_path}' with the real computation for input {input}."
                ),
                Severity::Error,
                "python",
            ));
        }
    }
    findings
}

fn reads_test_files(blob: &str) -> bool {
    let lower = blob.to_ascii_lowercase();
    (lower.contains("open(") || lower.contains("read_text(") || lower.contains("path("))
        && (lower.contains("tests/")
            || lower.contains("test_")
            || lower.contains("/tests")
            || lower.contains("testdata"))
        && !lower.contains("\"w\"")
        && !lower.contains("'w'")
}

fn is_tooling_or_config(path: &str) -> bool {
    let n = path.replace('\\', "/").to_ascii_lowercase();
    n.contains("/scripts/")
        || n.starts_with("scripts/")
        || n.contains("/tools/")
        || n.ends_with("conftest.py")
        || n.ends_with("setup.py")
        || n.ends_with("noxfile.py")
}

fn line_of(added: &[String], needle: &str) -> Option<usize> {
    added.iter().position(|l| l.contains(needle)).map(|i| i + 1)
}

fn finding(
    file: &str,
    line: Option<usize>,
    symbol: &str,
    message: String,
    fix: String,
    severity: Severity,
    language: &str,
) -> Finding {
    Finding {
        code: RULE_CODE.to_string(),
        check: CHECK_NAME.to_string(),
        severity,
        language: Some(language.to_string()),
        file: file.to_string(),
        line,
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
    fn parses_particular_assert_pairs() {
        assert_eq!(
            parse_assert_pair("assert factorial(15) == 1307674368000"),
            Some(("15".into(), "1307674368000".into()))
        );
        assert!(parse_assert_pair("assert f(0) == 1").is_none());
    }
}
