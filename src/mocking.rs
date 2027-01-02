//! `KEEN022`: over-mocked tests — mocking the module under test, and a mock-to-assertion ratio.

use crate::lang::LanguageSpec;
use crate::parse;
use crate::report::{Finding, Severity};
use crate::secrets;
use crate::slop::{self, SlopFile};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

pub const RULE_CODE: &str = "KEEN022";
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
    let stripped_code = parse::strip_comments_and_strings_lang(&file.content, file.lang);
    let code_lines: Vec<&str> = stripped_code.lines().collect();
    let no_comments = matches!(
        file.lang.id.as_str(),
        "typescript" | "javascript" | "python"
    )
    .then(|| parse::strip_comments(&file.content, file.lang.comment_style));
    let nc_lines: Vec<&str> = no_comments
        .as_deref()
        .map(|s| s.lines().collect())
        .unwrap_or_default();
    let subject = module_under_test(&file.rel_path, file.lang);

    if let Some(subject) = subject.as_deref() {
        for line in mocks_of_subject(&nc_lines, &code_lines, file.lang, subject) {
            if slop::line_in_scope(&file.added_lines, line)
                && !raw_lines
                    .get(line - 1)
                    .is_some_and(|r| secrets::has_inline_ignore(r))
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
                    docs_url: None,
                });
            }
        }
    }

    let mock_lines: Vec<usize> = code_lines
        .iter()
        .enumerate()
        .filter_map(|(idx, line)| mock_line_match_text(line, file.lang).then_some(idx + 1))
        .collect();
    let mocks = mock_lines.len();
    let asserts = count_assertions(&code_lines, file.lang);
    if mocks >= MIN_MOCKS_FOR_RATIO && mocks > MOCK_TO_ASSERT_FACTOR * asserts.max(1) {
        let scoped_mock_lines: Vec<usize> = mock_lines
            .iter()
            .copied()
            .filter(|&line| slop::line_in_scope(&file.added_lines, line))
            .collect();
        let Some(&report_line) = scoped_mock_lines.first() else {
            return;
        };
        if scoped_mock_lines.iter().any(|&line| {
            raw_lines
                .get(line - 1)
                .is_some_and(|r| secrets::has_inline_ignore(r))
        }) {
            return;
        }
        findings.push(Finding {
            code: RULE_CODE.to_string(),
            check: CHECK_NAME.to_string(),
            severity: Severity::Warning,
            language: Some(file.lang.id.clone()),
            file: file.rel_path.clone(),
            line: Some(report_line),
            symbol: Some("mock-ratio".to_string()),
            message: format!(
                "Test '{}' has {mocks} mock(s) and {asserts} assertion(s); mocks dominate the file.",
                file.rel_path
            ),
            fix: "Assert observable behavior and reduce internal mocks. Keep mocks at integration boundaries.".to_string(),
            docs_url: None,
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

fn mocks_of_subject(
    nc_lines: &[&str],
    code_lines: &[&str],
    lang: &LanguageSpec,
    subject: &str,
) -> Vec<usize> {
    match lang.id.as_str() {
        "typescript" | "javascript" => js_sut_mock_lines(nc_lines, subject),
        "python" => py_sut_mock_lines(nc_lines, subject),
        "java" => java_sut_mock_lines(code_lines, subject),
        "csharp" => cs_sut_mock_lines(code_lines, subject),
        "go" => go_sut_mock_lines(code_lines, subject),
        _ => Vec::new(),
    }
}

fn js_sut_mock_lines(lines: &[&str], subject: &str) -> Vec<usize> {
    let subject_l = subject.to_ascii_lowercase();
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let hit = js_sut_mock_call().find_iter(line).any(|m| {
            extract_quoted_arg(&line[m.end()..])
                .is_some_and(|spec| js_specifier_matches_subject(spec, &subject_l))
        });
        if hit {
            out.push(idx + 1);
        }
    }
    out
}

fn js_specifier_matches_subject(specifier: &str, subject_lower: &str) -> bool {
    let lower = specifier.trim().to_ascii_lowercase();
    let without_ext = [".tsx", ".ts", ".mts", ".cts", ".jsx", ".js", ".mjs", ".cjs"]
        .iter()
        .find_map(|ext| lower.strip_suffix(ext))
        .unwrap_or(&lower);
    let last = without_ext.rsplit('/').next().unwrap_or(without_ext);
    if last == subject_lower {
        return true;
    }
    if let Some(dir) = without_ext.strip_suffix("/index") {
        let dir_last = dir.rsplit('/').next().unwrap_or(dir);
        return dir_last == subject_lower;
    }
    false
}

fn py_sut_mock_lines(lines: &[&str], subject: &str) -> Vec<usize> {
    let subject_l = subject.to_ascii_lowercase();
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let hit = py_sut_mock_call().find_iter(line).any(|m| {
            let after = &line[m.end()..];
            if let Some(target) = extract_quoted_arg(after) {
                py_target_matches_subject(target, &subject_l)
            } else if m.as_str().contains("monkeypatch.setattr") {
                after
                    .split(',')
                    .next()
                    .map(str::trim)
                    .is_some_and(|ident| ident.eq_ignore_ascii_case(subject))
            } else {
                false
            }
        });
        if hit {
            out.push(idx + 1);
        }
    }
    out
}

fn py_target_matches_subject(target: &str, subject_lower: &str) -> bool {
    let segs: Vec<&str> = target.trim().split('.').collect();
    if segs.is_empty() || segs.iter().any(|s| s.is_empty()) {
        return false;
    }
    let last = segs[segs.len() - 1];
    if last.eq_ignore_ascii_case(subject_lower) {
        return true;
    }
    segs.len() >= 2 && segs[segs.len() - 2].eq_ignore_ascii_case(subject_lower)
}

fn java_sut_mock_lines(lines: &[&str], subject: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let mut hit = false;
        if let Some(m) = java_at_mock().find(line) {
            let rest = skip_optional_paren_group(&line[m.end()..]).trim();
            if !rest.is_empty() {
                hit = contains_word(rest, subject);
            } else if let Some(decl) = next_java_field_line(lines, idx + 1) {
                hit = contains_word(decl, subject);
            }
        }
        if !hit {
            hit = java_mock_call().find_iter(line).any(|m| {
                let open = m.end() - 1;
                paren_arg_slice(line, open).is_some_and(|arg| contains_word(arg, subject))
            });
        }
        if hit {
            out.push(idx + 1);
        }
    }
    out
}

fn next_java_field_line<'a>(lines: &[&'a str], start: usize) -> Option<&'a str> {
    for line in &lines[start..] {
        let t = line.trim();
        if t.is_empty() || t.starts_with('@') {
            continue;
        }
        return Some(t);
    }
    None
}

fn cs_sut_mock_lines(lines: &[&str], subject: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let hit = cs_sut_mock_call().find_iter(line).any(|m| {
            let open = m.end() - 1;
            angle_arg_slice(line, open).is_some_and(|args| top_level_type_matches(args, subject))
        });
        if hit {
            out.push(idx + 1);
        }
    }
    out
}

fn go_sut_mock_lines(lines: &[&str], subject: &str) -> Vec<usize> {
    let target = normalize_go_ident(subject);
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let hit = go_new_mock().captures_iter(line).any(|caps| {
            caps.get(1)
                .is_some_and(|m| normalize_go_ident(m.as_str()) == target)
        });
        if hit {
            out.push(idx + 1);
        }
    }
    out
}

fn normalize_go_ident(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '_' && c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn extract_quoted_arg(s: &str) -> Option<&str> {
    let trimmed = s.trim_start();
    let quote = *trimmed.as_bytes().first()?;
    if !matches!(quote, b'\'' | b'"' | b'`') {
        return None;
    }
    let rest = &trimmed[1..];
    let end = rest.find(quote as char)?;
    Some(&rest[..end])
}

fn skip_optional_paren_group(s: &str) -> &str {
    let trimmed = s.trim_start();
    if !trimmed.starts_with('(') {
        return trimmed;
    }
    let bytes = trimmed.as_bytes();
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return &trimmed[i + 1..];
            }
        }
    }
    ""
}

fn paren_arg_slice(line: &str, open: usize) -> Option<&str> {
    delimited_slice(line, open, b'(', b')')
}

fn angle_arg_slice(line: &str, open: usize) -> Option<&str> {
    delimited_slice(line, open, b'<', b'>')
}

fn delimited_slice(line: &str, open: usize, open_ch: u8, close_ch: u8) -> Option<&str> {
    let bytes = line.as_bytes();
    if bytes.get(open) != Some(&open_ch) {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open + 1;
    while i < bytes.len() {
        if bytes[i] == open_ch {
            depth += 1;
        } else if bytes[i] == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some(&line[open + 1..i]);
            }
        }
        i += 1;
    }
    None
}

fn top_level_type_matches(args: &str, subject: &str) -> bool {
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in args.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if base_type_name(&args[start..i]) == subject {
                    return true;
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    base_type_name(&args[start..]) == subject
}

fn base_type_name(type_arg: &str) -> &str {
    let outer = type_arg.split('<').next().unwrap_or(type_arg).trim();
    outer.rsplit('.').next().unwrap_or(outer).trim()
}

fn contains_word(hay: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let bytes = hay.as_bytes();
    let mut start = 0;
    while let Some(rel) = hay[start..].find(word) {
        let abs = start + rel;
        let before_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        let after = abs + word.len();
        let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn count_assertions(lines: &[&str], lang: &LanguageSpec) -> usize {
    let is_go = lang.id == "go";
    lines
        .iter()
        .filter(|line| {
            lang.assertion_matchers.iter().any(|re| re.is_match(line))
                || (is_go && go_gomock_expect().is_match(line))
        })
        .count()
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

fn js_sut_mock_call() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:\b(?:jest|vi)\.mock|\bmock\.module|(?:^|[^.\w])mock)\s*\(").unwrap()
    })
}
fn py_sut_mock_call() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:\b(?:[\w.]+\.)?patch|\bmonkeypatch\.setattr)\s*\(").unwrap())
}
fn java_at_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"@Mock(?:Bean)?\b").unwrap())
}
fn java_mock_call() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:\bMockito\.mock|(?:^|[^.\w])mock)\s*\(").unwrap())
}
fn cs_sut_mock_call() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:new\s+Mock|Mock\.Of|Substitute\.For|A\.Fake)\s*<").unwrap())
}
fn go_new_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bNewMock([A-Za-z0-9_]+)\s*\(").unwrap())
}
fn go_gomock_expect() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\.EXPECT\s*\(").unwrap())
}

fn js_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:jest|vi)\.(?:mock|fn|spyOn)\s*\(|\bmock\.module\s*\(|\bsinon\.(?:stub|mock|spy)\s*\(|(?:^|[^.\w])mock\s*\(",
        )
        .unwrap()
    })
}
fn py_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:[\w.]+\.)?patch(?:\.object)?\s*\(|\b(?:MagicMock|Mock|AsyncMock)\s*\(|\bmonkeypatch\.setattr\s*\(",
        )
        .unwrap()
    })
}
fn java_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"@Mock(?:Bean)?\b|\bMockito\.mock\s*\(|(?:^|[^.\w])mock\s*\(").unwrap()
    })
}
fn cs_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bnew\s+Mock\s*<|\bMock\.Of\s*<|\bSubstitute\.For\s*<|\bA\.Fake\s*<").unwrap()
    })
}
fn go_mock() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bgomock\.NewController\s*\(|\bNewMock[A-Za-z0-9_]*\s*\(").unwrap()
    })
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
    use std::collections::BTreeSet;

    fn registry() -> LanguageRegistry {
        LanguageRegistry::build(&Config::default()).unwrap()
    }

    fn file<'a>(registry: &'a LanguageRegistry, path: &str, content: &str) -> SlopFile<'a> {
        file_with_added(registry, path, content, None)
    }

    fn file_with_added<'a>(
        registry: &'a LanguageRegistry,
        path: &str,
        content: &str,
        added_lines: Option<BTreeSet<usize>>,
    ) -> SlopFile<'a> {
        SlopFile {
            rel_path: path.to_string(),
            lang: registry.for_path(std::path::Path::new(path)).unwrap(),
            content: content.to_string(),
            added_lines,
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

        let with_ext = scan_files(&[file(
            &registry,
            "src/auth.test.ts",
            "vi.mock('./auth.ts');\nmock.module('../auth/index', () => ({}));\n",
        )]);
        assert_eq!(with_ext.len(), 2, "{with_ext:?}");
    }

    #[test]
    fn allows_mocking_collaborator() {
        let registry = registry();
        let findings = scan_files(&[file(
            &registry,
            "src/auth.test.ts",
            "\
jest.mock('./db');\n\
jest.mock('./auth-client');\n\
jest.mock('./auth/db');\n\
const fake = createMock('./auth');\n\
test('x', () => { expect(fake).toBeDefined(); });\n",
        )]);
        assert!(
            findings
                .iter()
                .all(|f| f.symbol.as_deref() != Some("mock-sut:auth")),
            "{findings:?}"
        );
    }

    #[test]
    fn flags_second_sut_mock_added_below_existing_one() {
        let registry = registry();
        let src = "\
jest.mock('./orders');\n\
test('a', () => { expect(1).toBe(1); });\n\
jest.mock('./orders.ts');\n";
        let mut added = BTreeSet::new();
        added.insert(3);
        let findings = scan_files(&[file_with_added(
            &registry,
            "src/orders.test.ts",
            src,
            Some(added),
        )]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].line, Some(3));
        assert_eq!(findings[0].symbol.as_deref(), Some("mock-sut:orders"));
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
    fn mock_ratio_reports_first_newly_added_mock_line() {
        let registry = registry();
        let src = concat!(
            "jest.mock('./a'); // keenrule:ignore\n",
            "jest.mock('./b');\n",
            "jest.mock('./c');\n",
            "jest.mock('./d');\n",
            "test('x', () => { run(); });\n",
        );
        let mut added = BTreeSet::new();
        added.insert(4);
        let findings = scan_files(&[file_with_added(
            &registry,
            "src/service.test.ts",
            src,
            Some(added),
        )]);
        let ratio = findings
            .iter()
            .find(|f| f.symbol.as_deref() == Some("mock-ratio"));
        assert!(ratio.is_some(), "{findings:?}");
        assert_eq!(ratio.unwrap().line, Some(4));
    }

    #[test]
    fn python_patch_of_module_under_test() {
        let registry = registry();
        let hit = scan_files(&[file(
            &registry,
            "tests/test_billing.py",
            "from unittest.mock import patch\n@patch('billing.charge')\ndef test_charge(m):\n    assert True\n",
        )]);
        assert!(
            hit.iter()
                .any(|f| f.symbol.as_deref() == Some("mock-sut:billing")),
            "{hit:?}"
        );

        let clean = scan_files(&[file(
            &registry,
            "tests/test_billing.py",
            "\
from unittest.mock import patch\n\
@patch('billing.requests.post')\n\
@patch('billing_client.send')\n\
def test_charge(m1, m2):\n\
    assert True\n",
        )]);
        assert!(
            clean
                .iter()
                .all(|f| f.symbol.as_deref() != Some("mock-sut:billing")),
            "{clean:?}"
        );
    }

    #[test]
    fn java_multiline_at_mock_and_word_boundaries() {
        let registry = registry();
        let hit = scan_files(&[file(
            &registry,
            "src/test/java/OrderServiceTest.java",
            "class OrderServiceTest {\n    @Mock\n    private OrderService sut;\n}\n",
        )]);
        assert_eq!(hit.len(), 1, "{hit:?}");
        assert_eq!(hit[0].symbol.as_deref(), Some("mock-sut:OrderService"));

        let clean = scan_files(&[file(
            &registry,
            "src/test/java/OrderServiceTest.java",
            "\
class OrderServiceTest {\n\
    @Mock\n\
    private OrderServiceClient client;\n\
    void t() {\n\
        OrderService sut = new OrderService(mock(OrderServiceClient.class));\n\
    }\n\
}\n",
        )]);
        assert!(clean.is_empty(), "{clean:?}");
    }

    #[test]
    fn csharp_moq_and_nsubstitute_sut_mocks() {
        let registry = registry();
        let hit = scan_files(&[file(
            &registry,
            "Tests/OrderServiceTests.cs",
            "var sut = new Mock<OrderService>();\nvar alt = Substitute.For<OrderService>();\n",
        )]);
        assert_eq!(hit.len(), 2, "{hit:?}");

        let clean = scan_files(&[file(
            &registry,
            "Tests/OrderServiceTests.cs",
            "var repo = new Mock<IOrderRepository>();\nvar client = Substitute.For<OrderServiceClient>();\n",
        )]);
        assert!(clean.is_empty(), "{clean:?}");
    }

    #[test]
    fn go_gomock_expect_is_not_mock_inflation_and_sut_mock_is_caught() {
        let registry = registry();
        let clean_ratio = scan_files(&[file(
            &registry,
            "orders_test.go",
            "\
package orders\n\
func TestPlace(t *testing.T) {\n\
    ctrl := gomock.NewController(t)\n\
    a := NewMockRepoA(ctrl)\n\
    b := NewMockRepoB(ctrl)\n\
    a.EXPECT().Get(1)\n\
    a.EXPECT().Get(2)\n\
    a.EXPECT().Get(3)\n\
    a.EXPECT().Get(4)\n\
    a.EXPECT().Get(5)\n\
    b.EXPECT().Put(1)\n\
    b.EXPECT().Put(2)\n\
    b.EXPECT().Put(3)\n\
    b.EXPECT().Put(4)\n\
    b.EXPECT().Put(5)\n\
}\n",
        )]);
        assert!(clean_ratio.is_empty(), "{clean_ratio:?}");

        let sut_hit = scan_files(&[file(
            &registry,
            "order_service_test.go",
            "package orders\nfunc TestSvc(t *testing.T) {\n    svc := NewMockOrderService(ctrl)\n    _ = svc\n}\n",
        )]);
        assert_eq!(sut_hit.len(), 1, "{sut_hit:?}");
        assert_eq!(sut_hit[0].symbol.as_deref(), Some("mock-sut:order_service"));

        let collab_clean = scan_files(&[file(
            &registry,
            "order_service_test.go",
            "package orders\nfunc TestSvc(t *testing.T) {\n    c := NewMockOrderServiceClient(ctrl)\n    _ = c\n}\n",
        )]);
        assert!(collab_clean.is_empty(), "{collab_clean:?}");
    }

    #[test]
    fn java_escaped_triple_quote_does_not_hide_mocks() {
        let registry = registry();
        let src = concat!(
            "class FooTest {\n",
            "  String s = \"\"\"\n    \\\"\"\"\n    \"\"\";\n",
            "  void t() {\n",
            "    Mockito.mock(A.class);\n",
            "    Mockito.mock(B.class);\n",
            "    Mockito.mock(C.class);\n",
            "    Mockito.mock(D.class);\n",
            "  }\n",
            "}\n",
        );
        let findings = scan_files(&[file(&registry, "src/test/FooTest.java", src)]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, "KEEN022");
    }
}
