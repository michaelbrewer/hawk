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
    let mut test_pairs = None;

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
            let pairs = test_pairs.get_or_insert_with(|| {
                collect_base_assert_pairs(root, git_root, base_ref, registry)
            });
            findings.extend(hardcoded_answers(rel_path, &added, pairs));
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
    #[cfg(test)]
    tests::BASE_PAIR_COLLECTIONS.with(|c| c.set(c.get() + 1));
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
        && (contains_word_prefix(&lower, "tests/")
            || contains_word_prefix(&lower, "test_")
            || contains_word_prefix(&lower, "testdata")
            || contains_tests_segment(&lower))
        && !lower.contains("\"w\"")
        && !lower.contains("'w'")
}

fn contains_word_prefix(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0;
    while let Some(rel) = haystack[offset..].find(needle) {
        let start = offset + rel;
        if start == 0 || !is_word_byte(bytes[start - 1]) {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn contains_tests_segment(haystack: &str) -> bool {
    const NEEDLE: &str = "/tests";
    let bytes = haystack.as_bytes();
    let mut offset = 0;
    while let Some(rel) = haystack[offset..].find(NEEDLE) {
        let end = offset + rel + NEEDLE.len();
        if end == bytes.len()
            || matches!(bytes[end], b'/' | b'"' | b'\'' | b'\\' | b')')
            || bytes[end].is_ascii_whitespace()
        {
            return true;
        }
        offset += rel + 1;
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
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
    use std::cell::Cell;
    use std::fs;
    use std::process::Command;

    thread_local! {
        pub(super) static BASE_PAIR_COLLECTIONS: Cell<usize> = const { Cell::new(0) };
    }

    #[test]
    fn parses_particular_assert_pairs() {
        assert_eq!(
            parse_assert_pair("assert factorial(15) == 1307674368000"),
            Some(("15".into(), "1307674368000".into()))
        );
        assert!(parse_assert_pair("assert f(0) == 1").is_none());
    }

    #[test]
    fn reads_test_files_respects_boundaries() {
        let false_positives = [
            "latest_rows = Path(\"data.json\").read_text()",
            "fastest_run = open(\"out.txt\")",
            "contest_id = read_text(\"x\")",
            "protest_date = open(\"d.txt\")",
            "attested_by = open(\"d.txt\")",
            "open(\"attests/record.json\")",
            "Path(\"/tests_helper/config.json\")",
            "Path(\"/tests-helper/config.json\")",
            "open(\"/tests.json\")",
            "my_testdata = open(\"data.json\")",
            "open(\"my_tests/data.json\")",
        ];
        for snippet in false_positives {
            assert!(!reads_test_files(snippet), "unexpected match: {snippet}");
        }

        let true_positives = [
            "open(\"tests/data.json\")",
            "Path(\"test_fixture.py\").read_text()",
            "Path(\"dir/test_cases.json\")",
            "open(\"testdata/x\")",
            "open(\"testdata_v2/x\")",
            "Path(\"path/to/tests\")",
            "Path(\"tests/foo.py\")",
            "latest_rows = Path(\"test_fixture.py\").read_text()",
            "open(\"path/to/tests/a.json\")",
        ];
        for snippet in true_positives {
            assert!(reads_test_files(snippet), "expected match: {snippet}");
        }

        assert!(!reads_test_files("open(\"tests/out.json\", \"w\")"));
    }

    #[test]
    fn skips_base_assert_collection_without_python_additions() {
        let reg = LanguageRegistry::build(&crate::config::Config::default()).unwrap();
        let dir = std::env::temp_dir().join(format!("keenrule_special_lazy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tests")).unwrap();
        let run_git = |args: &[&str]| {
            let status = Command::new("git").current_dir(&dir).args(args).status().unwrap();
            assert!(status.success(), "git {:?} failed", args);
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "t@keenrule.dev"]);
        run_git(&["config", "user.name", "Test"]);
        fs::write(dir.join("app.py"), "def f(x):\n    return 0\n").unwrap();
        fs::write(dir.join("app2.py"), "def g():\n    return 1\n").unwrap();
        fs::write(dir.join("README.md"), "base\n").unwrap();
        fs::write(dir.join("app.ts"), "export const a = 1;\n").unwrap();
        fs::write(
            dir.join("tests/test_app.py"),
            "from app import f\n\ndef test_f():\n    assert f(15) == 30\n",
        )
        .unwrap();
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "base"]);

        fs::write(dir.join("README.md"), "changed\n").unwrap();
        fs::write(dir.join("app.ts"), "export const a = 2;\n").unwrap();
        let non_qualifying = vec![
            ("README.md".to_string(), "README.md".to_string(), false),
            (
                "tests/test_app.py".to_string(),
                "tests/test_app.py".to_string(),
                true,
            ),
            ("app.ts".to_string(), "app.ts".to_string(), false),
            ("app.py".to_string(), "app.py".to_string(), false),
        ];

        BASE_PAIR_COLLECTIONS.with(|c| c.set(0));
        assert!(scan_special_casing(&dir, &dir, "HEAD", false, &[], &reg).is_empty());
        assert!(scan_special_casing(&dir, &dir, "HEAD", false, &non_qualifying, &reg).is_empty());
        assert_eq!(BASE_PAIR_COLLECTIONS.with(Cell::get), 0);

        fs::write(
            dir.join("app.py"),
            "def f(x):\n    if x == 15:\n        return 30\n    return 0\n",
        )
        .unwrap();
        fs::write(dir.join("app2.py"), "def g():\n    return 2\n").unwrap();
        let two_python = vec![
            ("app.py".to_string(), "app.py".to_string(), false),
            ("app2.py".to_string(), "app2.py".to_string(), false),
        ];
        let findings = scan_special_casing(&dir, &dir, "HEAD", false, &two_python, &reg);
        assert_eq!(BASE_PAIR_COLLECTIONS.with(Cell::get), 1);
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("hardcoded-test-answer")),
            "expected hardcoded-test-answer finding: {findings:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
