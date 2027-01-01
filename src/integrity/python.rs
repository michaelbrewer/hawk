//! Python adapter: pytest + unittest inventory from comment-stripped source.

use super::{CaseRecord, FileInventory, TestRecord};
use crate::lang::CommentStyle;
use crate::parse;
use std::collections::{BTreeMap, BTreeSet};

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

#[derive(Clone, Default)]
struct MarkSet {
    disable: BTreeSet<String>,
    conditional: BTreeSet<String>,
}

impl MarkSet {
    fn extend(&mut self, other: &MarkSet) {
        self.disable.extend(other.disable.iter().cloned());
        self.conditional.extend(other.conditional.iter().cloned());
    }

    fn is_empty(&self) -> bool {
        self.disable.is_empty() && self.conditional.is_empty()
    }
}

enum AssignOp {
    Assign,
    AddAssign,
}

struct ScopeState {
    mark_aliases: BTreeSet<String>,
    bindings: BTreeMap<String, MarkSet>,
    pytestmark_aliases: BTreeSet<String>,
    pytestmark: MarkSet,
}

impl ScopeState {
    fn new() -> Self {
        let mut pytestmark_aliases = BTreeSet::new();
        pytestmark_aliases.insert("pytestmark".to_string());
        Self {
            mark_aliases: BTreeSet::new(),
            bindings: BTreeMap::new(),
            pytestmark_aliases,
            pytestmark: MarkSet::default(),
        }
    }

    fn enter_class_scope(&mut self) {
        self.pytestmark = MarkSet::default();
        self.pytestmark_aliases.clear();
        self.pytestmark_aliases.insert("pytestmark".to_string());
    }

    fn process_line(&mut self, text: &str) {
        let t = text.trim();
        let imports = parse_pytest_mark_imports(t);
        if !imports.is_empty() {
            for alias in imports {
                self.bindings.remove(alias);
                self.pytestmark_aliases.remove(alias);
                self.mark_aliases.insert(alias.to_string());
            }
            return;
        }

        if let Some((receiver, arg)) = split_list_mutation(t) {
            let clean_arg = strip_string_contents(&arg);
            let marks = self.eval_marks(&clean_arg);
            if !marks.is_empty() {
                if self.pytestmark_aliases.contains(receiver) {
                    self.pytestmark.extend(&marks);
                }
                if receiver != "pytestmark" {
                    self.bindings
                        .entry(receiver.to_string())
                        .or_default()
                        .extend(&marks);
                }
            }
            return;
        }

        let Some((raw_lhs, rhs, op)) = split_assignment(t) else {
            return;
        };
        // Strip optional Python type annotation (`pytestmark: list = ...`).
        let lhs = raw_lhs
            .split_once(':')
            .map_or(raw_lhs, |(name, _)| name.trim());
        if !is_valid_ident(lhs) {
            return;
        }
        let clean_rhs = strip_string_contents(rhs);
        let rhs_trim = clean_rhs.trim();

        if self.pytestmark_aliases.contains(lhs)
            && (matches!(op, AssignOp::AddAssign) || lhs == "pytestmark")
        {
            let marks = self.eval_marks(&clean_rhs);
            self.pytestmark.extend(&marks);
            if lhs == "pytestmark" && matches!(op, AssignOp::Assign) {
                self.pytestmark_aliases.clear();
                self.pytestmark_aliases.insert("pytestmark".to_string());
                if is_valid_ident(rhs_trim) && !self.mark_aliases.contains(rhs_trim) {
                    self.pytestmark_aliases.insert(rhs_trim.to_string());
                }
            } else if lhs != "pytestmark" && !marks.is_empty() {
                self.bindings
                    .entry(lhs.to_string())
                    .or_default()
                    .extend(&marks);
            }
            return;
        }

        if matches!(op, AssignOp::AddAssign) {
            let marks = self.eval_marks(&clean_rhs);
            if !marks.is_empty() {
                self.bindings
                    .entry(lhs.to_string())
                    .or_default()
                    .extend(&marks);
            }
            return;
        }

        let is_mark_ns = is_mark_namespace_expr(rhs_trim, &self.mark_aliases);
        let is_pm_alias = self.pytestmark_aliases.contains(rhs_trim);
        let marks = if is_mark_ns || is_pm_alias {
            MarkSet::default()
        } else {
            self.eval_marks(&clean_rhs)
        };

        self.mark_aliases.remove(lhs);
        self.pytestmark_aliases.remove(lhs);
        self.bindings.remove(lhs);

        if is_mark_ns {
            self.mark_aliases.insert(lhs.to_string());
        } else if is_pm_alias {
            self.pytestmark_aliases.insert(lhs.to_string());
        } else if !marks.is_empty() {
            self.bindings.insert(lhs.to_string(), marks);
        }
    }

    fn eval_marks(&self, clean_text: &str) -> MarkSet {
        let mut marks = MarkSet::default();
        apply_mark_text_clean(clean_text, &mut marks.disable, &mut marks.conditional);
        for alias in &self.mark_aliases {
            if contains_ident_phrase(clean_text, &format!("{alias}.skipif"))
                || contains_ident_phrase(clean_text, &format!("{alias}.skipunless"))
            {
                marks.conditional.insert("skipif".into());
            }
            if contains_ident_phrase(clean_text, &format!("{alias}.skip")) {
                marks.disable.insert("skip".into());
            }
            if contains_ident_phrase(clean_text, &format!("{alias}.xfail")) {
                marks.disable.insert("xfail".into());
            }
        }
        for ident in bare_idents(clean_text) {
            if let Some(bound) = self.bindings.get(ident) {
                marks.extend(bound);
            }
        }
        marks
    }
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
    let mut state = ScopeState::new();
    let mut skip_indent: Option<usize> = None;
    let mut other_class_indent: Option<usize> = None;
    let mut target_indent: Option<usize> = None;

    for line in lines {
        if target_indent.is_some_and(|base| line.indent <= base) {
            break;
        }
        if let Some(base) = skip_indent {
            if line.indent > base {
                continue;
            }
            skip_indent = None;
        }
        if let Some(base) = other_class_indent
            && line.indent <= base
        {
            other_class_indent = None;
        }
        if target_indent.is_none()
            && class_name.is_some_and(|want| class_def_name(&line.text).as_deref() == Some(want))
        {
            target_indent = Some(line.indent);
            other_class_indent = None;
            state.enter_class_scope();
            continue;
        }
        if function_def_name(&line.text).is_some() {
            skip_indent = Some(line.indent);
            continue;
        }
        if class_def_name(&line.text).is_some() {
            if class_name.is_none() || target_indent.is_some() {
                skip_indent = Some(line.indent);
            } else if other_class_indent.is_none() {
                other_class_indent = Some(line.indent);
            }
            continue;
        }
        if other_class_indent.is_some() {
            continue;
        }
        state.process_line(&line.text);
    }

    if class_name.is_some() && target_indent.is_none() {
        MarkSet::default()
    } else {
        state.pytestmark
    }
}

fn parse_pytest_mark_imports(text: &str) -> Vec<&str> {
    let Some(rest) = text.trim().strip_prefix("from pytest import ") else {
        return Vec::new();
    };
    let rest = rest.trim();
    let rest = rest
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(rest);
    let mut aliases = Vec::new();
    for part in rest.split(',') {
        let parts: Vec<&str> = part.split_whitespace().collect();
        match parts.as_slice() {
            ["mark"] => aliases.push("mark"),
            ["mark", "as", alias] if is_valid_ident(alias) => aliases.push(alias),
            _ => {}
        }
    }
    aliases
}

fn split_list_mutation(text: &str) -> Option<(&str, String)> {
    let t = text.trim();
    for method in [".append(", ".extend("] {
        let Some(dot) = t.find(method) else {
            continue;
        };
        let receiver = t[..dot].trim();
        if is_valid_ident(receiver) {
            let open = dot + method.len() - 1;
            return Some((receiver, extract_balanced(&t[open..], '(', ')')));
        }
    }
    None
}

fn split_assignment(text: &str) -> Option<(&str, &str, AssignOp)> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<(u8, bool)> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                if !triple {
                    quote = None;
                } else if bytes.get(i + 1) == Some(&q) && bytes.get(i + 2) == Some(&q) {
                    quote = None;
                    i += 3;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => {
                let triple = bytes.get(i + 1) == Some(&b) && bytes.get(i + 2) == Some(&b);
                quote = Some((b, triple));
                i += if triple { 3 } else { 1 };
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'+' if depth == 0 && bytes.get(i + 1) == Some(&b'=') => {
                return Some((text[..i].trim(), text[i + 2..].trim(), AssignOp::AddAssign));
            }
            b'=' if depth == 0 => {
                let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
                let next = bytes.get(i + 1).copied();
                let compound_or_cmp = matches!(
                    prev,
                    Some(
                        b'!' | b'<'
                            | b'>'
                            | b'='
                            | b'+'
                            | b'-'
                            | b'*'
                            | b'/'
                            | b'%'
                            | b'&'
                            | b'|'
                            | b'^'
                            | b':'
                    )
                ) || next == Some(b'=');
                if !compound_or_cmp {
                    return Some((text[..i].trim(), text[i + 1..].trim(), AssignOp::Assign));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn strip_string_contents(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut iter = text.char_indices();
    let mut quote: Option<(char, bool)> = None;
    while let Some((i, c)) = iter.next() {
        if let Some((q, triple)) = quote {
            if c == '\\' {
                iter.next();
                continue;
            }
            if c == q {
                let delim = if q == '"' { "\"\"\"" } else { "'''" };
                if !triple {
                    out.push(c);
                    quote = None;
                } else if text[i..].starts_with(delim) {
                    out.push_str(delim);
                    iter.next();
                    iter.next();
                    quote = None;
                }
            }
            continue;
        }
        if c == '\'' || c == '"' {
            let delim = if c == '"' { "\"\"\"" } else { "'''" };
            let triple = text[i..].starts_with(delim);
            if triple {
                out.push_str(delim);
                iter.next();
                iter.next();
            } else {
                out.push(c);
            }
            quote = Some((c, triple));
            continue;
        }
        out.push(c);
    }
    out
}

fn contains_ident_phrase(text: &str, phrase: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0;
    while let Some(rel) = text[start..].find(phrase) {
        let idx = start + rel;
        let end = idx + phrase.len();
        let before_ok = idx == 0 || (!is_ident_byte(bytes[idx - 1]) && bytes[idx - 1] != b'.');
        let after_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        start = end;
    }
    false
}

fn bare_idents(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if is_ident_start(bytes[i]) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let preceded_by_dot = start > 0 && bytes[start - 1] == b'.';
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let is_kwarg = bytes.get(j) == Some(&b'=') && bytes.get(j + 1) != Some(&b'=');
            if !preceded_by_dot && !is_kwarg {
                out.push(&text[start..i]);
            }
            continue;
        }
        i += 1;
    }
    out
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_valid_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty() && is_ident_start(bytes[0]) && bytes[1..].iter().copied().all(is_ident_byte)
}

fn is_mark_namespace_expr(rhs: &str, mark_aliases: &BTreeSet<String>) -> bool {
    let t = rhs.trim();
    t == "pytest.mark" || mark_aliases.contains(t)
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
    let clean = strip_string_contents(text);
    apply_mark_text_clean(&clean, disable, conditional);
}

fn apply_mark_text_clean(
    clean: &str,
    disable: &mut BTreeSet<String>,
    conditional: &mut BTreeSet<String>,
) {
    let lower = clean.to_ascii_lowercase();
    if contains_ident_phrase(&lower, "pytest.mark.skipif")
        || contains_ident_phrase(&lower, "unittest.skipif")
        || contains_ident_phrase(&lower, "unittest.skipunless")
        || lower.contains(".skipif(")
        || lower.contains(".skipunless(")
    {
        conditional.insert("skipif".into());
    }
    if contains_ident_phrase(&lower, "pytest.mark.skip")
        || contains_ident_phrase(&lower, "unittest.skip")
    {
        disable.insert("skip".into());
    }
    if contains_ident_phrase(&lower, "pytest.mark.xfail") || lower.contains(".xfail(") {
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

    #[test]
    fn pytestmark_resolves_bound_variables_and_keeps_both_skip_and_skipif() {
        let single_src = r#"
import pytest

skip_var = pytest.mark.skip(reason="wip")
pytestmark = skip_var

def test_one():
    assert True
"#;
        let single = inventory("tests/test_single.py", single_src);
        assert!(single.tests[0].disable_marks.contains("skip"));
        assert!(!single.tests[0].conditional_marks.contains("skipif"));

        let both_src = r#"
import pytest

skip_var = pytest.mark.skip(reason="wip")
skipif_var = pytest.mark.skipif(False, reason="cond")
pytestmark = [skip_var, skipif_var]

def test_two():
    assert True
"#;
        let both = inventory("tests/test_both.py", both_src);
        assert!(both.tests[0].disable_marks.contains("skip"));
        assert!(both.tests[0].conditional_marks.contains("skipif"));

        let direct_both_src = r#"
import pytest

pytestmark = [pytest.mark.skipif(False, reason="cond"), pytest.mark.skip(reason="wip")]

def test_three():
    assert True
"#;
        let direct_both = inventory("tests/test_direct_both.py", direct_both_src);
        assert!(direct_both.tests[0].disable_marks.contains("skip"));
        assert!(direct_both.tests[0].conditional_marks.contains("skipif"));

        let only_skipif_src = r#"
import pytest

pytestmark = pytest.mark.skipif(False, reason="cond")

def test_four():
    assert True
"#;
        let only_skipif = inventory("tests/test_skipif.py", only_skipif_src);
        assert!(only_skipif.tests[0].conditional_marks.contains("skipif"));
        assert!(!only_skipif.tests[0].disable_marks.contains("skip"));
    }

    #[test]
    fn pytestmark_resolves_mark_aliases_and_reassignment() {
        let src = r#"
from pytest import mark as pm
import pytest

m = pytest.mark
m2 = m
pytestmark = pm.xfail(reason="later")
pytestmark = m2.skipif(False, reason="cond")

pm = other_obj
skip_var = pytest.mark.skip(reason="gone")
skip_var = None
pytestmark = [pm.skip("no"), skip_var]

def test_alias():
    assert True
"#;
        let inv = inventory("tests/test_alias.py", src);
        let test = &inv.tests[0];
        assert!(test.disable_marks.contains("xfail"));
        assert!(test.conditional_marks.contains("skipif"));
        assert!(!test.disable_marks.contains("skip"));
    }

    #[test]
    fn pytestmark_list_aliases_track_append_extend_and_iadd() {
        let append_src = r#"
import pytest

pytestmark = []
marks = pytestmark
marks.append(pytest.mark.skip(reason="hide"))

def test_append():
    assert True
"#;
        let append_inv = inventory("tests/test_append.py", append_src);
        assert!(append_inv.tests[0].disable_marks.contains("skip"));

        let bound_list_src = r#"
import pytest

skip_var = pytest.mark.skip(reason="a")
alias = [skip_var]
pytestmark = alias
alias.extend([pytest.mark.xfail(reason="b")])
alias += [pytest.mark.skipif(False, reason="c")]

def test_extend():
    assert True
"#;
        let bound_inv = inventory("tests/test_extend.py", bound_list_src);
        let test = &bound_inv.tests[0];
        assert!(test.disable_marks.contains("skip"));
        assert!(test.disable_marks.contains("xfail"));
        assert!(test.conditional_marks.contains("skipif"));
    }

    #[test]
    fn class_pytestmark_uses_module_bindings_and_ignores_nested_def() {
        let src = r#"
import pytest

skip_var = pytest.mark.skip(reason="class-level")

class TestA:
    pytestmark = skip_var

    def helper(self):
        pytestmark = pytest.mark.xfail(reason="nested")

    def test_in_a(self):
        assert True

class TestB:
    def test_in_b(self):
        assert True
"#;
        let inv = inventory("tests/test_cls.py", src);
        let test_a = inv.tests.iter().find(|t| t.name == "test_in_a").unwrap();
        let test_b = inv.tests.iter().find(|t| t.name == "test_in_b").unwrap();
        assert!(test_a.disable_marks.contains("skip"));
        assert!(!test_a.disable_marks.contains("xfail"));
        assert!(!test_b.disable_marks.contains("skip"));
    }

    #[test]
    fn local_pytestmark_and_unrelated_skip_do_not_leak() {
        let src = r#"
import pytest

def helper():
    pytestmark = pytest.mark.skip(reason="local only")
    return pytestmark

helper.skip("x")
pytestmark = helper.skip("x")
note = "pytest.mark.skip"
pytestmark = note

def test_ok():
    assert True
"#;
        let inv = inventory("tests/test_scope.py", src);
        assert_eq!(inv.tests.len(), 1);
        assert!(inv.tests[0].disable_marks.is_empty());
        assert!(inv.tests[0].conditional_marks.is_empty());
    }

    #[test]
    fn pytestmark_handles_prebinding_append_type_annotations_and_alias_reassignment() {
        let src = r#"
import pytest

pre_marks: list = []
pre_marks.append(pytest.mark.xfail(reason="pre-bound"))
pytestmark: list = pre_marks

other = []
pytestmark = other
pre_marks.append(pytest.mark.skip(reason="stale alias must not taint"))

def test_pre():
    assert True
"#;
        let inv = inventory("tests/test_pre.py", src);
        assert_eq!(inv.tests.len(), 1);
        assert!(inv.tests[0].disable_marks.contains("xfail"));
        assert!(!inv.tests[0].disable_marks.contains("skip"));

        let nested_cls = r#"
import pytest

class Outer:
    pytestmark = pytest.mark.xfail(reason="outer only")

    class Inner:
        pytestmark = pytest.mark.skip(reason="inner only")
        def test_inner(self):
            assert True
"#;
        let nested_inv = inventory("tests/test_nested.py", nested_cls);
        let t = nested_inv.tests.iter().find(|t| t.name == "test_inner").unwrap();
        assert!(t.disable_marks.contains("skip"));
        assert!(!t.disable_marks.contains("xfail"));
    }
}
