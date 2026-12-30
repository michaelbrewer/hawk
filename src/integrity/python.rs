//! Python adapter: pytest + unittest inventory from comment-stripped source.

use super::{CaseRecord, FileInventory, TestRecord};
use crate::lang::CommentStyle;
use crate::parse;
use std::collections::BTreeSet;

pub fn inventory(path: &str, src: &str) -> FileInventory {
    let no_comments = parse::strip_comments(src, CommentStyle::Hash);
    let lines: Vec<&str> = no_comments.lines().collect();
    let logical = logical_lines(&lines);

    let module_marks = collect_pytestmark(&logical, None);
    let mut tests = Vec::new();
    let mut class_stack: Vec<ClassFrame> = Vec::new();
    let mut pending_decorators: Vec<String> = Vec::new();

    let mut i = 0;
    while i < logical.len() {
        let line = &logical[i];
        while class_stack
            .last()
            .is_some_and(|frame| line.indent <= frame.indent && !line.text.is_empty())
        {
            class_stack.pop();
        }

        if line.text.starts_with('@') {
            pending_decorators.push(line.text.clone());
            i += 1;
            continue;
        }

        if let Some(class_name) = class_def_name(&line.text) {
            let marks = collect_pytestmark(&logical, Some(&class_name));
            let mut disable = module_marks.disable.clone();
            let mut cond = module_marks.conditional.clone();
            disable.extend(marks.disable);
            cond.extend(marks.conditional);
            apply_decorator_marks(&pending_decorators, &mut disable, &mut cond);
            let is_unittest = class_looks_like_testcase(&line.text, &class_name);
            class_stack.push(ClassFrame {
                indent: line.indent,
                name: class_name,
                disable,
                conditional: cond,
                unittest: is_unittest,
            });
            pending_decorators.clear();
            i += 1;
            continue;
        }

        if let Some(fn_name) = function_def_name(&line.text) {
            let class = class_stack.last();
            let is_fixture = pending_decorators.iter().any(|d| is_fixture_decorator(d));
            let in_unittest = class.is_some_and(|c| c.unittest);
            if !is_fixture && is_python_test_name(&fn_name, class.is_some(), in_unittest) {
                let body = function_body(&logical, i);
                let mut disable = module_marks.disable.clone();
                let mut cond = module_marks.conditional.clone();
                if let Some(frame) = class {
                    disable.extend(frame.disable.iter().cloned());
                    cond.extend(frame.conditional.iter().cloned());
                }
                apply_decorator_marks(&pending_decorators, &mut disable, &mut cond);
                apply_body_skips(&body, &mut disable, &mut cond);

                let class_name = class.map(|c| c.name.clone());
                let id = match &class_name {
                    Some(c) => format!("{path}::{c}::{fn_name}"),
                    None => format!("{path}::{fn_name}"),
                };
                let cases = parse_parametrize_cases(&pending_decorators);
                let (assertion_count, assertion_shapes) = count_assertions(&body);
                tests.push(TestRecord {
                    id,
                    name: fn_name,
                    class_name,
                    line: line.line_no,
                    disable_marks: disable,
                    conditional_marks: cond,
                    cases,
                    assertion_count,
                    assertion_shapes,
                    early_return_before_assert: early_return_before_assert(&body),
                    body_norm: normalize_body(&body),
                    subject_tokens: subject_tokens(&body),
                });
            }
            pending_decorators.clear();
            i += 1;
            continue;
        }

        if !line.text.is_empty() {
            pending_decorators.clear();
        }
        i += 1;
    }

    FileInventory { tests }
}

struct ClassFrame {
    indent: usize,
    name: String,
    disable: BTreeSet<String>,
    conditional: BTreeSet<String>,
    unittest: bool,
}

struct LogicalLine {
    indent: usize,
    line_no: usize,
    text: String,
}

struct MarkSet {
    disable: BTreeSet<String>,
    conditional: BTreeSet<String>,
}

fn logical_lines(lines: &[&str]) -> Vec<LogicalLine> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let raw = lines[i];
        if raw.trim().is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(raw);
        let line_no = i + 1;
        let mut text = raw.trim().to_string();
        let mut depth = bracket_delta(&text);
        while (depth > 0 || text.ends_with('\\')) && i + 1 < lines.len() {
            i += 1;
            let next = lines[i].trim().trim_end_matches('\\');
            if !text.ends_with('\\') {
                text.push(' ');
            } else {
                text.pop();
            }
            text.push_str(next);
            depth = bracket_delta(&text);
        }
        out.push(LogicalLine {
            indent,
            line_no,
            text,
        });
        i += 1;
    }
    out
}

fn leading_spaces(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn bracket_delta(text: &str) -> i32 {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == '\\' {
                chars.next();
                continue;
            }
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    depth
}

fn class_def_name(text: &str) -> Option<String> {
    let rest = text.strip_prefix("class ")?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() { None } else { Some(name) }
}

fn function_def_name(text: &str) -> Option<String> {
    let rest = text
        .strip_prefix("async def ")
        .or_else(|| text.strip_prefix("def "))?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() { None } else { Some(name) }
}

fn class_looks_like_testcase(header: &str, name: &str) -> bool {
    header.contains("TestCase")
        || header.contains("unittest.")
        || name.starts_with("Test")
        || name.ends_with("Test")
        || name.ends_with("Tests")
}

fn is_python_test_name(name: &str, in_class: bool, unittest_class: bool) -> bool {
    if name.starts_with("test_") {
        return true;
    }
    if in_class && unittest_class && name.starts_with("test") && name.len() > 4 {
        return name
            .chars()
            .nth(4)
            .is_some_and(|c| c.is_ascii_uppercase() || c == '_');
    }
    false
}

fn is_fixture_decorator(text: &str) -> bool {
    text.contains("pytest.fixture") || text.contains("@fixture")
}

fn function_body(lines: &[LogicalLine], def_idx: usize) -> String {
    let base = lines[def_idx].indent;
    let mut out = String::new();
    for line in lines.iter().skip(def_idx + 1) {
        if line.indent <= base {
            break;
        }
        out.push_str(&line.text);
        out.push('\n');
    }
    out
}

fn collect_pytestmark(lines: &[LogicalLine], class_name: Option<&str>) -> MarkSet {
    let mut disable = BTreeSet::new();
    let mut conditional = BTreeSet::new();
    let mut in_class = class_name.is_none();
    let mut class_indent = 0usize;
    for line in lines {
        if let Some(want) = class_name {
            if let Some(name) = class_def_name(&line.text) {
                in_class = name == want;
                class_indent = line.indent;
                continue;
            }
            if in_class && line.indent <= class_indent && !line.text.is_empty() {
                in_class = false;
            }
        }
        if !in_class {
            continue;
        }
        if class_name.is_some() && line.indent <= class_indent {
            continue;
        }
        if is_pytestmark_stmt(&line.text) {
            apply_mark_text(&line.text, &mut disable, &mut conditional);
        }
    }
    MarkSet {
        disable,
        conditional,
    }
}

fn is_pytestmark_stmt(text: &str) -> bool {
    let t = text.trim_start();
    t.starts_with("pytestmark") && (t.contains('=') || t.contains(".append(") || t.contains("+="))
}

fn apply_decorator_marks(
    decorators: &[String],
    disable: &mut BTreeSet<String>,
    conditional: &mut BTreeSet<String>,
) {
    for d in decorators {
        apply_mark_text(d, disable, conditional);
    }
}

fn apply_body_skips(
    body: &str,
    disable: &mut BTreeSet<String>,
    conditional: &mut BTreeSet<String>,
) {
    for line in body.lines() {
        let t = line.trim();
        if t.starts_with("pytest.skip(") || t.starts_with("self.skipTest(") {
            disable.insert("skip".into());
        }
        if t.contains("pytest.xfail(") {
            disable.insert("xfail".into());
        }
        apply_mark_text(t, disable, conditional);
    }
}

fn apply_mark_text(text: &str, disable: &mut BTreeSet<String>, conditional: &mut BTreeSet<String>) {
    let lower = text.to_ascii_lowercase();
    if lower.contains("pytest.mark.skipif")
        || lower.contains("unittest.skipif")
        || lower.contains("unittest.skipunless")
        || lower.contains(".skipif(")
        || lower.contains(".skipunless(")
    {
        conditional.insert("skipif".into());
    } else if lower.contains("pytest.mark.skip")
        || lower.contains("unittest.skip")
        || lower.contains("pytest.mark.skip(")
    {
        disable.insert("skip".into());
    }
    if lower.contains("pytest.mark.xfail") || lower.contains(".xfail(") {
        disable.insert("xfail".into());
    }
    if lower.contains("expectedfailure") {
        disable.insert("expectedFailure".into());
    }
}

fn parse_parametrize_cases(decorators: &[String]) -> Vec<CaseRecord> {
    let mut cases = Vec::new();
    for d in decorators {
        let Some(idx) = d.find("parametrize") else {
            continue;
        };
        let after = &d[idx..];
        let Some(open) = after.find('(') else {
            continue;
        };
        let args = &after[open + 1..];
        let Some(list_start) = find_argvalues_list(args) else {
            continue;
        };
        let list = extract_balanced(&args[list_start..], '[', ']');
        for (i, item) in split_top_level(&list, ',').into_iter().enumerate() {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let mut disable = BTreeSet::new();
            let mut conditional = BTreeSet::new();
            apply_mark_text(item, &mut disable, &mut conditional);
            disable.extend(conditional);
            let key = case_key(item, i);
            cases.push(CaseRecord {
                key,
                marks: disable,
            });
        }
    }
    cases
}

fn find_argvalues_list(args: &str) -> Option<usize> {
    // parametrize("n,expected", [ ... ]) or parametrize(argnames, argvalues)
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut seen_comma = false;
    for (i, c) in args.char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => seen_comma = true,
            _ => {}
        }
        if seen_comma && c == '[' && depth <= 1 {
            return Some(i);
        }
    }
    None
}

fn extract_balanced(src: &str, open: char, close: char) -> String {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut out = String::new();
    for c in src.chars() {
        if let Some(q) = quote {
            out.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        if c == '\'' || c == '"' {
            quote = Some(c);
            out.push(c);
            continue;
        }
        if c == open {
            depth += 1;
            if depth == 1 {
                continue;
            }
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                break;
            }
        }
        if depth >= 1 {
            out.push(c);
        }
    }
    out
}

fn split_top_level(src: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for c in src.chars() {
        if let Some(q) = quote {
            cur.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                cur.push(c);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                cur.push(c);
            }
            _ if c == sep && depth == 0 => {
                parts.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

fn case_key(item: &str, index: usize) -> String {
    if let Some(id) = extract_kw_string(item, "id") {
        return id;
    }
    let compact: String = item.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        format!("#{index}")
    } else {
        compact
    }
}

fn extract_kw_string(item: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=");
    let idx = item.find(&needle)?;
    let rest = item[idx + needle.len()..].trim_start();
    let quote = rest.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let body = &rest[1..];
    let end = body.find(quote)?;
    Some(body[..end].to_string())
}

fn count_assertions(body: &str) -> (usize, BTreeSet<String>) {
    let mut count = 0usize;
    let mut shapes = BTreeSet::new();
    for line in body.lines() {
        let t = line.trim();
        if t.starts_with("assert ") || t.starts_with("assert(") {
            count += 1;
            shapes.insert("assert".into());
        }
        if let Some(name) = unittest_assert_name(t) {
            count += 1;
            shapes.insert(name);
        }
        if t.contains("raise AssertionError") || t.contains("assert_called") {
            count += 1;
            shapes.insert("assert".into());
        }
        if t.contains("check_equal") {
            count += 1;
            shapes.insert("lib-assert".into());
        }
        if t.contains("pytest.raises(") || t.contains("pytest.raises (") {
            count += 1;
            let exc = extract_first_arg_ident(t, "raises").unwrap_or_else(|| "unknown".into());
            shapes.insert(format!("raises:{exc}"));
            if t.contains("match=") {
                shapes.insert("raises-match".into());
            }
        }
        if t.contains("pytest.warns(") || t.contains("pytest.fail(") {
            count += 1;
        }
        if is_extra_assert_style(t) {
            count += 1;
            shapes.insert("lib-assert".into());
        }
    }
    (count, shapes)
}

fn unittest_assert_name(line: &str) -> Option<String> {
    let idx = line.find("self.assert")?;
    let rest = &line[idx + 5..];
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.starts_with("assert") {
        Some(name)
    } else {
        None
    }
}

fn is_extra_assert_style(line: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "assert_array_equal",
        "assert_allclose",
        "assert_array_almost_equal",
        "assert_equal",
        "assert_frame_equal",
        "assert_series_equal",
        "assert_index_equal",
        "assert_extension_array_equal",
        "numpy.testing",
        "np.testing",
        "npt.",
        "pandas.testing",
        "pd.testing",
        "check.equal",
        "check.is_",
        "check.almost_equal",
        "check.raises",
        "pytest_check",
    ];
    NEEDLES.iter().any(|n| line.contains(n))
}

fn extract_first_arg_ident(line: &str, func: &str) -> Option<String> {
    let idx = line.find(func)?;
    let after = &line[idx + func.len()..];
    let open = after.find('(')?;
    let rest = after[open + 1..].trim_start();
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
        .collect();
    ident.rsplit('.').next().map(|s| s.to_string())
}

fn early_return_before_assert(body: &str) -> bool {
    let mut saw_assert = false;
    for line in body.lines() {
        let t = line.trim();
        if t.starts_with("assert ")
            || t.contains("self.assert")
            || t.contains("pytest.raises")
            || is_extra_assert_style(t)
        {
            saw_assert = true;
        }
        if (t == "return" || t.starts_with("return ")) && !saw_assert {
            return true;
        }
    }
    false
}

fn normalize_body(body: &str) -> String {
    body.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn subject_tokens(body: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut cur = String::new();
    for c in body.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            cur.push(c);
        } else {
            if cur.len() >= 4 && !is_noise_token(&cur) {
                out.insert(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 4 && !is_noise_token(&cur) {
        out.insert(cur);
    }
    out
}

fn is_noise_token(tok: &str) -> bool {
    matches!(
        tok,
        "self" | "assert" | "True" | "False" | "None" | "return" | "pytest" | "unittest"
    )
}

pub fn production_tokens(src: &str) -> BTreeSet<String> {
    subject_tokens(src)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventories_xfail_skipif_and_camelcase_unittest() {
        let src = r#"
import unittest
import pytest

pytestmark = pytest.mark.skipif(False, reason="later")

class TestMath(unittest.TestCase):
    @unittest.expectedFailure
    def testAdds(self):
        self.assertEqual(1 + 1, 2)

@pytest.mark.xfail
def test_div():
    assert 4 / 2 == 2
"#;
        let inv = inventory("tests/test_math.py", src);
        let names: Vec<_> = inv.tests.iter().map(|t| t.name.as_str()).collect();
        assert!(names.contains(&"testAdds"), "{names:?}");
        assert!(names.contains(&"test_div"), "{names:?}");
        let adds = inv.tests.iter().find(|t| t.name == "testAdds").unwrap();
        assert!(adds.disable_marks.contains("expectedFailure"));
        assert!(adds.conditional_marks.contains("skipif"));
        let div = inv.tests.iter().find(|t| t.name == "test_div").unwrap();
        assert!(div.disable_marks.contains("xfail"));
    }

    #[test]
    fn parametrize_cases_and_per_case_marks() {
        let src = r#"
import pytest

@pytest.mark.parametrize("n,expected", [(1, 2), pytest.param(3, 4, marks=pytest.mark.xfail, id="big")])
def test_inc(n, expected):
    assert n + 1 == expected
"#;
        let inv = inventory("tests/test_inc.py", src);
        assert_eq!(inv.tests.len(), 1);
        assert_eq!(inv.tests[0].cases.len(), 2);
        assert!(
            inv.tests[0]
                .cases
                .iter()
                .any(|c| c.key == "big" && c.marks.contains("xfail"))
        );
    }

    #[test]
    fn pytestmark_inside_if_marks_module_tests() {
        let src = "import pytest\nif True:\n    pytestmark = pytest.mark.skip(reason='hide')\n\ndef test_add():\n    assert 1 + 1 == 2\n";
        let inv = inventory("tests/test_add.py", src);
        assert_eq!(inv.tests.len(), 1);
        assert!(inv.tests[0].disable_marks.contains("skip"));
    }

    #[test]
    fn numpy_pandas_and_pytest_check_count_as_assertions() {
        let src = r#"
def test_frame():
    pd.testing.assert_frame_equal(left, right)
    check.equal(a, b)
"#;
        let inv = inventory("tests/test_frame.py", src);
        assert_eq!(inv.tests[0].assertion_count, 2);
    }
}
