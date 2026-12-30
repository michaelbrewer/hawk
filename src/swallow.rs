//! `HAWK021`: swallowed errors — empty catch blocks, `except: pass`, ignored Go errors.

use crate::lang::BlockStyle;
use crate::report::{Finding, Severity};
use crate::slop::{self, SlopFile};
use regex::Regex;
use std::sync::OnceLock;

pub const RULE_CODE: &str = "HAWK021";
pub const CHECK_NAME: &str = "swallowed-errors";

pub fn scan_files(files: &[SlopFile<'_>]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file in files {
        scan_file(file, &mut findings);
    }
    findings
}

fn scan_file(file: &SlopFile<'_>, findings: &mut Vec<Finding>) {
    match file.lang.block_style {
        BlockStyle::Indent => scan_python(file, findings),
        BlockStyle::Braces => {
            if file.lang.id == "go" {
                scan_go(file, findings);
            } else if matches!(
                file.lang.id.as_str(),
                "typescript" | "javascript" | "java" | "csharp"
            ) {
                scan_brace_catch(file, findings);
            }
        }
    }
}

fn scan_brace_catch(file: &SlopFile<'_>, findings: &mut Vec<Finding>) {
    let raw_lines: Vec<&str> = file.content.lines().collect();
    let stripped = slop::stripped_keep_strings(&file.content, file.lang);
    let bytes = stripped.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(rel) = find_keyword(&stripped[i..], "catch") {
            let catch_at = i + rel;
            if let Some((body_start, body_end)) = brace_body(bytes, catch_at) {
                let start_line = line_of(bytes, catch_at);
                let end_line = line_of(bytes, body_end.saturating_sub(1).max(catch_at));
                if slop::range_in_scope(&file.added_lines, start_line, end_line)
                    && body_is_empty(&stripped[body_start..body_end])
                    && !raw_range_ignored(&raw_lines, start_line, end_line)
                    && !slop::block_has_explanatory_comment(
                        &raw_lines,
                        start_line,
                        end_line,
                        file.lang.comment_style,
                    )
                {
                    findings.push(finding(
                        file,
                        start_line,
                        "empty-catch",
                        "Empty catch block swallows the error.",
                        "Handle, log, or rethrow the error. If swallowing is intentional, add a comment that explains why.",
                    ));
                }
                i = body_end.max(catch_at + 5);
                continue;
            }
            i = catch_at + 5;
            continue;
        }
        break;
    }
}

fn scan_python(file: &SlopFile<'_>, findings: &mut Vec<Finding>) {
    let raw_lines: Vec<&str> = file.content.lines().collect();
    let stripped = slop::stripped_keep_strings(&file.content, file.lang);
    let lines: Vec<&str> = stripped.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if !except_line().is_match(trimmed) || !broad_except(trimmed) {
            continue;
        }
        let line_no = idx + 1;
        if trimmed.contains("pass") {
            if slop::line_in_scope(&file.added_lines, line_no)
                && !raw_lines.get(idx).is_some_and(|r| slop::hawk_ignored(r))
                && !slop::has_explanatory_comment(&raw_lines, line_no, file.lang.comment_style)
            {
                findings.push(finding(
                    file,
                    line_no,
                    "except-pass",
                    "Bare or broad `except` swallows the error with `pass`.",
                    "Catch a specific exception and handle or log it. If ignoring is intentional, add a comment that explains why.",
                ));
            }
            continue;
        }

        let indent = leading_ws(line);
        let mut body_end = idx;
        let mut only_pass = true;
        let mut saw_stmt = false;
        for (j, next) in lines.iter().enumerate().skip(idx + 1) {
            if next.trim().is_empty() {
                body_end = j;
                continue;
            }
            if leading_ws(next) <= indent {
                break;
            }
            body_end = j;
            saw_stmt = true;
            let stmt = next.trim();
            if stmt != "pass" && stmt != "..." {
                only_pass = false;
                break;
            }
        }
        let end_line = body_end + 1;
        if saw_stmt
            && only_pass
            && slop::range_in_scope(&file.added_lines, line_no, end_line)
            && !raw_range_ignored(&raw_lines, line_no, end_line)
            && !slop::block_has_explanatory_comment(
                &raw_lines,
                line_no,
                end_line,
                file.lang.comment_style,
            )
        {
            findings.push(finding(
                file,
                line_no,
                "except-pass",
                "`except` block swallows the error with `pass`.",
                "Catch a specific exception and handle or log it. If ignoring is intentional, add a comment that explains why.",
            ));
        }
    }
}

fn scan_go(file: &SlopFile<'_>, findings: &mut Vec<Finding>) {
    let raw_lines: Vec<&str> = file.content.lines().collect();
    let stripped = slop::stripped_keep_strings(&file.content, file.lang);
    let lines: Vec<&str> = stripped.lines().collect();
    let bytes = stripped.as_bytes();

    for (idx, raw) in raw_lines.iter().enumerate() {
        let line_no = idx + 1;
        if !slop::line_in_scope(&file.added_lines, line_no) {
            continue;
        }
        if slop::hawk_ignored(raw) {
            continue;
        }
        let code = lines.get(idx).copied().unwrap_or("");
        if ignore_err().is_match(code)
            && !slop::has_explanatory_comment(&raw_lines, line_no, file.lang.comment_style)
        {
            findings.push(finding(
                file,
                line_no,
                "ignored-error",
                "Go error is discarded with `_ = err`.",
                "Handle or return the error. If discarding is intentional, add a comment that explains why.",
            ));
        }
    }

    let mut i = 0;
    while i < bytes.len() {
        if let Some(rel) = find_keyword(&stripped[i..], "if") {
            let if_at = i + rel;
            let after = &stripped[if_at..];
            if err_nil_if().is_match(after)
                && let Some((body_start, body_end)) = brace_body(bytes, if_at)
            {
                let start_line = line_of(bytes, if_at);
                let end_line = line_of(bytes, body_end.saturating_sub(1).max(if_at));
                if slop::range_in_scope(&file.added_lines, start_line, end_line)
                    && body_is_empty(&stripped[body_start..body_end])
                    && !raw_range_ignored(&raw_lines, start_line, end_line)
                    && !slop::block_has_explanatory_comment(
                        &raw_lines,
                        start_line,
                        end_line,
                        file.lang.comment_style,
                    )
                {
                    findings.push(finding(
                        file,
                        start_line,
                        "empty-err-check",
                        "Empty `if err != nil` block ignores the error.",
                        "Handle or return the error. If ignoring is intentional, add a comment that explains why.",
                    ));
                }
                i = body_end.max(if_at + 2);
                continue;
            }
            i = if_at + 2;
            continue;
        }
        break;
    }
}

fn finding(file: &SlopFile<'_>, line: usize, symbol: &str, message: &str, fix: &str) -> Finding {
    Finding {
        code: RULE_CODE.to_string(),
        check: CHECK_NAME.to_string(),
        severity: Severity::Warning,
        language: Some(file.lang.id.clone()),
        file: file.rel_path.clone(),
        line: Some(line),
        symbol: Some(symbol.to_string()),
        message: format!("{message} ('{}')", file.rel_path),
        fix: fix.to_string(),
    }
}

fn raw_range_ignored(raw_lines: &[&str], start: usize, end: usize) -> bool {
    let last = end.min(raw_lines.len());
    (start..=last)
        .any(|line| line > 0 && line <= raw_lines.len() && slop::hawk_ignored(raw_lines[line - 1]))
}

fn find_keyword(hay: &str, keyword: &str) -> Option<usize> {
    let bytes = hay.as_bytes();
    let key = keyword.as_bytes();
    let mut i = 0;
    while i + key.len() <= bytes.len() {
        if &bytes[i..i + key.len()] == key {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let after = i + key.len();
            let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);
            if before_ok && after_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn brace_body(bytes: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i < bytes.len() && bytes[i] != b'{' {
        if bytes[i] == b';' {
            return None;
        }
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let body_start = i + 1;
    let mut depth = 1;
    i += 1;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((body_start, i));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn body_is_empty(body: &str) -> bool {
    body.chars()
        .all(|c| c.is_whitespace() || c == ';' || c == '\0')
}

fn line_of(bytes: &[u8], offset: usize) -> usize {
    bytes[..offset.min(bytes.len())]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

fn leading_ws(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ' || *c == '\t').count()
}

fn except_line() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^except\b").unwrap())
}

fn broad_except(trimmed: &str) -> bool {
    let head = trimmed.split(':').next().unwrap_or(trimmed).trim();
    matches!(
        head,
        "except" | "except Exception" | "except BaseException" | "except:"
    ) || head.starts_with("except Exception ")
        || head.starts_with("except BaseException ")
        || head == "except Exception"
}
fn ignore_err() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b_\s*=\s*err\b").unwrap())
}
fn err_nil_if() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^if\s+err\s*!=\s*nil\s*\{").unwrap())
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
    fn flags_empty_catch_and_respects_comment() {
        let registry = registry();
        let bad = scan_files(&[file(
            &registry,
            "src/a.ts",
            "try { work(); } catch (e) {}\n",
        )]);
        assert_eq!(bad.len(), 1);
        assert_eq!(bad[0].symbol.as_deref(), Some("empty-catch"));

        let explained = scan_files(&[file(
            &registry,
            "src/a.ts",
            "try { work(); } catch (e) {\n  // best-effort cleanup; caller already recorded the failure\n}\n",
        )]);
        assert!(explained.is_empty(), "{explained:?}");
    }

    #[test]
    fn flags_python_except_pass() {
        let registry = registry();
        let findings = scan_files(&[file(
            &registry,
            "app.py",
            "try:\n    work()\nexcept Exception:\n    pass\n",
        )]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].symbol.as_deref(), Some("except-pass"));

        let explained = scan_files(&[file(
            &registry,
            "app.py",
            "try:\n    work()\nexcept Exception:\n    # cache miss is fine; caller retries\n    pass\n",
        )]);
        assert!(explained.is_empty(), "{explained:?}");

        let specific = scan_files(&[file(
            &registry,
            "app.py",
            "try:\n    import readline\nexcept ImportError:\n    pass\n",
        )]);
        assert!(specific.is_empty(), "{specific:?}");
    }

    #[test]
    fn flags_go_ignored_errors() {
        let registry = registry();
        let discarded = scan_files(&[file(
            &registry,
            "main.go",
            "package main\nfunc f() {\n    _ = err\n}\n",
        )]);
        assert!(
            discarded
                .iter()
                .any(|f| f.symbol.as_deref() == Some("ignored-error"))
        );

        let empty = scan_files(&[file(
            &registry,
            "main.go",
            "package main\nfunc f() {\n    if err != nil {\n    }\n}\n",
        )]);
        assert!(
            empty
                .iter()
                .any(|f| f.symbol.as_deref() == Some("empty-err-check"))
        );

        let handled = scan_files(&[file(
            &registry,
            "main.go",
            "package main\nfunc f() {\n    if err != nil {\n        return err\n    }\n}\n",
        )]);
        assert!(handled.is_empty(), "{handled:?}");
    }
}
