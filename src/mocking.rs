//! `HAWK022`: over-mocked tests — mocking the module under test, and a mock-to-assertion ratio.

use crate::lang::LanguageSpec;
use crate::report::{Finding, Severity};
use crate::slop::{self, SlopFile};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

pub const RULE_CODE: &str = "HAWK022";
pub const CHECK_NAME: &str = "over-mocking";

const MIN_MOCKS_FOR_RATIO: usize = 4;
const MOCK_TO_ASSERT_FACTOR: usize = 2;

pub fn scan_files(files: &[SlopFile<'_>]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file in files {
        if file.lang.is_test_file(&file.rel_path) {
            scan_file(file, &mut findings);
        }
    }
    findings
}

fn scan_file(file: &SlopFile<'_>, findings: &mut Vec<Finding>) {
    let raw_lines: Vec<&str> = file.content.lines().collect();
    let stripped = slop::stripped_keep_strings(&file.content, file.lang);
    let subject = module_under_test(&file.rel_path, file.lang);

    if let Some(subject) = subject.as_deref()
        && let Some(line) = mock_of_subject(&stripped, file.lang, subject)
        && slop::line_in_scope(&file.added_lines, line)
        && !raw_lines
            .get(line - 1)
            .is_some_and(|r| slop::hawk_ignored(r))
    {
        findings.push(Finding {
            code: RULE_CODE.to_string(),
            check: CHECK_NAME.to_string(),
            severity: Severity::Warning,
            language: Some(file.lang.id.clone()),
            file: file.rel_path.clone(),
            line: Some(line),
            symbol: Some(format!("mock-sut:{subject}")),
            message: format!(
                "Test '{}' mocks the module under test (`{subject}`).",
                file.rel_path
            ),
            fix: format!(
                "Exercise `{subject}` directly and mock collaborators or I/O boundaries instead of the unit under test."
            ),
        });
    }

    let mocks = count_mocks(&stripped, file.lang);
    let asserts = count_assertions(&stripped, file.lang);
    if mocks >= MIN_MOCKS_FOR_RATIO && mocks > MOCK_TO_ASSERT_FACTOR * asserts.max(1) {
        let line = first_mock_line(&stripped, file.lang).unwrap_or(1);
        if file.added_lines.is_some()
            && !file.added_lines.as_ref().is_some_and(|set| {
                set.iter()
                    .any(|n| mock_line_match(&stripped, file.lang, *n))
            })
        {
            return;
        }
        if raw_lines
            .get(line.saturating_sub(1))
            .is_some_and(|r| slop::hawk_ignored(r))
        {
            return;
        }
        findings.push(Finding {
            code: RULE_CODE.to_string(),
            check: CHECK_NAME.to_string(),
            severity: Severity::Warning,
            language: Some(file.lang.id.clone()),
            file: file.rel_path.clone(),
            line: Some(line),
            symbol: Some("mock-ratio".to_string()),
            message: format!(
                "Test '{}' has {mocks} mock(s) and {asserts} assertion(s); mocks dominate the file.",
                file.rel_path
            ),
            fix: "Assert observable behavior and reduce internal mocks. Keep mocks at integration boundaries.".to_string(),
        });
    }
}

fn module_under_test(rel_path: &str, lang: &LanguageSpec) -> Option<String> {
    let name = Path::new(rel_path).file_name()?.to_str()?;
    let stem = match lang.id.as_str() {
        "typescript" | "javascript" => name
            .strip_suffix(".test.ts")
            .or_else(|| name.strip_suffix(".spec.ts"))
            .or_else(|| name.strip_suffix(".test.tsx"))
            .or_else(|| name.strip_suffix(".spec.tsx"))
            .or_else(|| name.strip_suffix(".test.js"))
            .or_else(|| name.strip_suffix(".spec.js"))
            .or_else(|| name.strip_suffix(".test.jsx"))
            .or_else(|| name.strip_suffix(".spec.jsx"))
            .or_else(|| name.strip_suffix(".e2e.ts"))
            .or_else(|| name.strip_suffix(".e2e.js"))?,
        "python" => name
            .strip_prefix("test_")
            .and_then(|s| s.strip_suffix(".py"))
            .or_else(|| name.strip_suffix("_test.py"))?,
        "java" => name
            .strip_suffix("Test.java")
            .or_else(|| name.strip_suffix("Tests.java"))
            .or_else(|| name.strip_suffix("IT.java"))?,
        "csharp" => name
            .strip_suffix("Tests.cs")
            .or_else(|| name.strip_suffix("Test.cs"))?,
        "go" => name.strip_suffix("_test.go")?,
        _ => return None,
    };
    if stem.is_empty() {
        None
    } else {
        Some(stem.to_string())
    }
}

fn mock_of_subject(stripped: &str, lang: &LanguageSpec, subject: &str) -> Option<usize> {
    let subject_l = subject.to_ascii_lowercase();
    for (idx, line) in stripped.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        let mocked = match lang.id.as_str() {
            "typescript" | "javascript" => {
                (lower.contains("jest.mock(")
                    || lower.contains("vi.mock(")
                    || lower.contains("mock("))
                    && path_mentions_subject(&lower, &subject_l)
            }
            "python" => {
                (lower.contains("patch(") || lower.contains("mock.patch"))
                    && (lower.contains(&format!("'{subject_l}"))
                        || lower.contains(&format!("\"{subject_l}"))
                        || lower.contains(&format!(".{subject_l}"))
                        || lower.contains(&format!("/{subject_l}")))
            }
            "java" | "csharp" => {
                let type_name = subject.to_string();
                (lower.contains("mock(")
                    || lower.contains("@mock")
                    || lower.contains("substitute.for"))
                    && line.contains(&type_name)
            }
            "go" => false,
            _ => false,
        };
        if mocked {
            return Some(idx + 1);
        }
    }
    None
}

fn path_mentions_subject(line: &str, subject: &str) -> bool {
    line.contains(&format!("/{subject}'"))
        || line.contains(&format!("/{subject}\""))
        || line.contains(&format!("'./{subject}"))
        || line.contains(&format!("\"./{subject}"))
        || line.contains(&format!("'../{subject}"))
        || line.contains(&format!("\"../{subject}"))
        || line.contains(&format!("'{subject}'"))
        || line.contains(&format!("\"{subject}\""))
}

fn count_mocks(stripped: &str, lang: &LanguageSpec) -> usize {
    stripped
        .lines()
        .filter(|line| mock_line_match_text(line, lang))
        .count()
}

fn count_assertions(stripped: &str, lang: &LanguageSpec) -> usize {
    stripped
        .lines()
        .filter(|line| lang.assertion_matchers.iter().any(|re| re.is_match(line)))
        .count()
}

fn first_mock_line(stripped: &str, lang: &LanguageSpec) -> Option<usize> {
    stripped
        .lines()
        .enumerate()
        .find(|(_, line)| mock_line_match_text(line, lang))
        .map(|(i, _)| i + 1)
}

fn mock_line_match(stripped: &str, lang: &LanguageSpec, line_no: usize) -> bool {
    stripped
        .lines()
        .nth(line_no.saturating_sub(1))
        .is_some_and(|line| mock_line_match_text(line, lang))
}

fn mock_line_match_text(line: &str, lang: &LanguageSpec) -> bool {
    mock_re(lang).is_match(line)
}

fn mock_re(lang: &LanguageSpec) -> &'static Regex {
    match lang.id.as_str() {
        "typescript" | "javascript" => js_mock(),
        "python" => py_mock(),
        "java" => java_mock(),
        "csharp" => cs_mock(),
        "go" => go_mock(),
        _ => never_mock(),
    }
}

fn js_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:jest|vi)\.mock\s*\(|\bsinon\.(?:stub|mock|spy)\s*\(|\bmock\s*\(").unwrap()
    })
}
fn py_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:unittest\.mock\.)?patch\s*\(|\b(?:MagicMock|Mock|AsyncMock)\s*\(")
            .unwrap()
    })
}
fn java_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"@Mock(?:Bean)?\b|\bMockito\.mock\s*\(|\bmock\s*\(|\bwhen\s*\(").unwrap()
    })
}
fn cs_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bMock\s*<|\bSubstitute\.For\s*<|\bA\.Fake\s*<|\.Setup\s*\(").unwrap()
    })
}
fn go_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bgomock\.|\.EXPECT\s*\(|\bmock\.\w+").unwrap())
}
fn never_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"$^").unwrap())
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
    fn flags_mocking_module_under_test() {
        let registry = registry();
        let findings = scan_files(&[file(
            &registry,
            "src/orders.test.ts",
            "jest.mock('./orders');\ntest('x', () => { expect(1).toBe(1); });\n",
        )]);
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("mock-sut:orders")),
            "{findings:?}"
        );
    }

    #[test]
    fn allows_mocking_collaborator() {
        let registry = registry();
        let findings = scan_files(&[file(
            &registry,
            "src/orders.test.ts",
            "jest.mock('./db');\ntest('x', () => { expect(load()).toEqual([]); });\n",
        )]);
        assert!(
            findings
                .iter()
                .all(|f| f.symbol.as_deref() != Some("mock-sut:orders")),
            "{findings:?}"
        );
    }

    #[test]
    fn flags_high_mock_to_assertion_ratio() {
        let registry = registry();
        let src = "\
jest.mock('./a');\n\
jest.mock('./b');\n\
jest.mock('./c');\n\
jest.mock('./d');\n\
test('x', () => { run(); });\n";
        let findings = scan_files(&[file(&registry, "src/service.test.ts", src)]);
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("mock-ratio")),
            "{findings:?}"
        );
    }

    #[test]
    fn python_patch_of_module_under_test() {
        let registry = registry();
        let findings = scan_files(&[file(
            &registry,
            "tests/test_billing.py",
            "from unittest.mock import patch\n@patch('billing.charge')\ndef test_charge(m):\n    assert True\n",
        )]);
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("mock-sut:billing")),
            "{findings:?}"
        );
    }
}
