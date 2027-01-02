//! `KEEN021`: swallowed errors — empty catch blocks, `except: pass`, ignored Go errors.

use crate::lang::BlockStyle;
use crate::parse;
use crate::report::{Finding, Severity};
use crate::secrets;
use crate::slop::{self, SlopFile};
use regex::Regex;
use std::sync::OnceLock;

pub const RULE_CODE: &str = "KEEN021";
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
    let stripped = parse::strip_comments_and_strings_lang(&file.content, file.lang);
    let bytes = stripped.as_bytes();
    let is_js = matches!(file.lang.id.as_str(), "typescript" | "javascript");
    let mut i = 0;
    while i < bytes.len() {
        let Some(rel) = find_keyword(&stripped[i..], "catch") else {
            break;
        };
        let catch_at = i + rel;
        let body = if is_member_access(bytes, catch_at) {
            if is_js {
                promise_catch_body(bytes, catch_at + 5)
            } else {
                None
            }
        } else {
            catch_clause_body(bytes, catch_at + 5)
        };
        if let Some(body) = body
            && let Some(start_line) = empty_brace_line(file, &raw_lines, &stripped, catch_at, body)
        {
            findings.push(finding(
                file,
                start_line,
                "empty-catch",
                "Empty catch block swallows the error.",
                "Handle, log, or rethrow the error. If swallowing is intentional, add a comment that explains why (do not use keenrule:ignore; it is stripped on diff scans).",
            ));
        }
        i = catch_at + 5;
    }
}

fn scan_python(file: &SlopFile<'_>, findings: &mut Vec<Finding>) {
    let raw_lines: Vec<&str> = file.content.lines().collect();
    let stripped = parse::strip_comments_and_strings_lang(&file.content, file.lang);
    let lines: Vec<&str> = stripped.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if !except_line().is_match(trimmed) || !broad_except(trimmed) {
            continue;
        }
        let line_no = idx + 1;
        let after_colon = trimmed
            .split_once(':')
            .map_or("", |(_, rest)| rest.trim().trim_end_matches(';').trim());
        if !after_colon.is_empty() {
            if (after_colon == "pass" || after_colon == "...")
                && slop::line_in_scope(&file.added_lines, line_no)
                && !raw_lines
                    .get(idx)
                    .is_some_and(|r| secrets::has_inline_ignore(r))
                && !slop::has_explanatory_comment(&raw_lines, line_no, file.lang.comment_style)
            {
                findings.push(finding(
                    file,
                    line_no,
                    "except-pass",
                    "Bare or broad `except` swallows the error with `pass`.",
                    "Catch a specific exception and handle or log it. If ignoring is intentional, add a comment that explains why (do not use keenrule:ignore; it is stripped on diff scans).",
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
                let raw_next = raw_lines.get(j).copied().unwrap_or("");
                if !raw_next.trim().is_empty() {
                    if leading_ws(raw_next) > indent {
                        body_end = j;
                    } else if saw_stmt {
                        break;
                    }
                }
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
                "Catch a specific exception and handle or log it. If ignoring is intentional, add a comment that explains why (do not use keenrule:ignore; it is stripped on diff scans).",
            ));
        }
    }
}

fn scan_go(file: &SlopFile<'_>, findings: &mut Vec<Finding>) {
    let raw_lines: Vec<&str> = file.content.lines().collect();
    let stripped = parse::strip_comments_and_strings_lang(&file.content, file.lang);
    let lines: Vec<&str> = stripped.lines().collect();
    let bytes = stripped.as_bytes();

    for (idx, raw) in raw_lines.iter().enumerate() {
        let line_no = idx + 1;
        if !slop::line_in_scope(&file.added_lines, line_no) {
            continue;
        }
        if secrets::has_inline_ignore(raw) {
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
                "Handle or return the error. If discarding is intentional, add a comment that explains why (do not use keenrule:ignore; it is stripped on diff scans).",
            ));
        }
    }

    let mut i = 0;
    while i < bytes.len() {
        let Some(rel) = find_keyword(&stripped[i..], "if") else {
            break;
        };
        let if_at = i + rel;
        let after = &stripped[if_at..];
        if let Some(m) = err_nil_if().find(after)
            && let Some(body) = brace_block(bytes, if_at + m.end() - 1)
            && let Some(start_line) = empty_brace_line(file, &raw_lines, &stripped, if_at, body)
        {
            findings.push(finding(
                file,
                start_line,
                "empty-err-check",
                "Empty `if err != nil` block ignores the error.",
                "Handle or return the error. If ignoring is intentional, add a comment that explains why (do not use keenrule:ignore; it is stripped on diff scans).",
            ));
        }
        i = if_at + 2;
    }
}

fn empty_brace_line(
    file: &SlopFile<'_>,
    raw_lines: &[&str],
    stripped: &str,
    keyword_at: usize,
    body: (usize, usize),
) -> Option<usize> {
    let (body_start, body_end) = body;
    if !body_is_empty(&stripped[body_start..body_end]) {
        return None;
    }
    let bytes = stripped.as_bytes();
    let start_line = line_of(bytes, keyword_at);
    let end_line = line_of(bytes, body_end.saturating_sub(1).max(keyword_at));
    if slop::range_in_scope(&file.added_lines, start_line, end_line)
        && !raw_range_ignored(raw_lines, start_line, end_line)
        && !slop::block_has_explanatory_comment(
            raw_lines,
            start_line,
            end_line,
            file.lang.comment_style,
        )
    {
        Some(start_line)
    } else {
        None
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
        docs_url: None,
    }
}

fn raw_range_ignored(raw_lines: &[&str], start: usize, end: usize) -> bool {
    let last = end.min(raw_lines.len());
    (start..=last).any(|line| {
        line > 0 && line <= raw_lines.len() && secrets::has_inline_ignore(raw_lines[line - 1])
    })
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

fn is_member_access(bytes: &[u8], pos: usize) -> bool {
    let mut i = pos;
    while i > 0 && bytes[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    i > 0 && bytes[i - 1] == b'.'
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn match_keyword_at(bytes: &[u8], pos: usize, kw: &[u8]) -> Option<usize> {
    let end = pos + kw.len();
    if end <= bytes.len()
        && &bytes[pos..end] == kw
        && (end == bytes.len() || !is_ident_byte(bytes[end]))
    {
        Some(end)
    } else {
        None
    }
}

/// Returns `(open + 1, close)` for a balanced delimiter pair starting at `open`.
fn balanced_span(bytes: &[u8], open: usize, open_ch: u8, close_ch: u8) -> Option<(usize, usize)> {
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
                return Some((open + 1, i));
            }
        }
        i += 1;
    }
    None
}

fn brace_block(bytes: &[u8], open_brace: usize) -> Option<(usize, usize)> {
    balanced_span(bytes, open_brace, b'{', b'}')
}

/// Matches `catch [(...)] [when (...)] { ... }` without scanning across statements.
fn catch_clause_body(bytes: &[u8], after_catch: usize) -> Option<(usize, usize)> {
    let mut i = skip_ws(bytes, after_catch);
    if bytes.get(i) == Some(&b'(') {
        let (_, close) = balanced_span(bytes, i, b'(', b')')?;
        i = skip_ws(bytes, close + 1);
    }
    if let Some(after_when) = match_keyword_at(bytes, i, b"when") {
        let open = skip_ws(bytes, after_when);
        let (_, close) = balanced_span(bytes, open, b'(', b')')?;
        i = skip_ws(bytes, close + 1);
    }
    brace_block(bytes, i)
}

/// Matches JS/TS `.catch(() => {})` / `.catch(e => {})` / `.catch(function() {})`
/// strictly inside the `.catch(...)` call argument list.
fn promise_catch_body(bytes: &[u8], after_catch: usize) -> Option<(usize, usize)> {
    let open_call = skip_ws(bytes, after_catch);
    let (arg_start, call_close) = balanced_span(bytes, open_call, b'(', b')')?;
    let mut i = skip_ws(bytes, arg_start);
    if let Some(after_async) = match_keyword_at(bytes, i, b"async") {
        i = skip_ws(bytes, after_async);
    }
    if let Some(after_fn) = match_keyword_at(bytes, i, b"function") {
        i = skip_ws(bytes, after_fn);
        while i < call_close && is_ident_byte(bytes[i]) {
            i += 1;
        }
        i = skip_ws(bytes, i);
        let (_, params_close) = balanced_span(bytes, i, b'(', b')')?;
        i = skip_ws(bytes, params_close + 1);
        if i < call_close && bytes[i] == b':' {
            while i < call_close && !matches!(bytes[i], b'{' | b';' | b',') {
                i += 1;
            }
        }
    } else {
        if bytes.get(i) == Some(&b'(') {
            let (_, params_close) = balanced_span(bytes, i, b'(', b')')?;
            i = skip_ws(bytes, params_close + 1);
            if i < call_close && bytes[i] == b':' {
                while i + 1 < call_close
                    && !(bytes[i] == b'=' && bytes[i + 1] == b'>')
                    && !matches!(bytes[i], b'{' | b';' | b',')
                {
                    i += 1;
                }
            }
        } else if i < call_close && is_ident_byte(bytes[i]) {
            while i < call_close && is_ident_byte(bytes[i]) {
                i += 1;
            }
            i = skip_ws(bytes, i);
        } else {
            return None;
        }
        if i + 1 >= call_close || &bytes[i..i + 2] != b"=>" {
            return None;
        }
        i = skip_ws(bytes, i + 2);
    }
    if i >= call_close || bytes[i] != b'{' {
        return None;
    }
    let (body_start, body_end) = brace_block(bytes, i)?;
    if body_end < call_close
        && bytes[body_end + 1..call_close]
            .iter()
            .all(u8::is_ascii_whitespace)
    {
        Some((body_start, body_end))
    } else {
        None
    }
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
    matches!(head, "except" | "except Exception" | "except BaseException")
        || head.starts_with("except Exception ")
        || head.starts_with("except BaseException ")
}

fn ignore_err() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b_\s*=\s*err\b").unwrap())
}

fn err_nil_if() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^if\s+(?:[^;{}]+;\s*)?err\s*!=\s*nil\s*\{").unwrap())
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
        assert!(bad[0].fix.contains("do not use keenrule:ignore; it is stripped on diff scans"));

        let explained = scan_files(&[file(
            &registry,
            "src/a.ts",
            "try { work(); } catch (e) {\n  // best-effort cleanup; caller already recorded the failure\n}\n",
        )]);
        assert!(explained.is_empty(), "{explained:?}");
    }

    #[test]
    fn ignores_strings_and_docstrings_with_swallow_keywords() {
        let registry = registry();
        let ts = scan_files(&[file(
            &registry,
            "src/a.ts",
            "console.log(\"catch {}\", {});\ntest(\"should catch\", () => {});\n",
        )]);
        assert!(ts.is_empty(), "{ts:?}");

        let go = scan_files(&[file(
            &registry,
            "main.go",
            "package main\nfunc f() { msg := \"_ = err\"; _ = msg }\n",
        )]);
        assert!(go.is_empty(), "{go:?}");

        let py = scan_files(&[file(
            &registry,
            "app.py",
            "def f():\n    \"\"\"\n    except Exception:\n        pass\n    \"\"\"\n    return 1\n",
        )]);
        assert!(py.is_empty(), "{py:?}");
    }

    #[test]
    fn handles_promise_catch_without_crossing_statements() {
        let registry = registry();
        let clean = scan_files(&[file(
            &registry,
            "src/a.ts",
            "fetch(url).catch(handleErr)\nconst opts = {}\n",
        )]);
        assert!(clean.is_empty(), "{clean:?}");

        let arrow = scan_files(&[file(&registry, "src/a.ts", "fetch(url).catch(() => {})\n")]);
        assert_eq!(arrow.len(), 1, "{arrow:?}");

        let fn_expr = scan_files(&[file(
            &registry,
            "src/a.js",
            "fetch(url).catch(function() {})\n",
        )]);
        assert_eq!(fn_expr.len(), 1, "{fn_expr:?}");
    }

    #[test]
    fn url_on_same_line_does_not_waive_empty_catch() {
        let registry = registry();
        let findings = scan_files(&[file(
            &registry,
            "src/a.ts",
            "try { fetch(\"https://example.com\"); } catch (e) {}\n",
        )]);
        assert_eq!(findings.len(), 1, "{findings:?}");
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
        assert!(
            findings[0]
                .fix
                .contains("do not use keenrule:ignore; it is stripped on diff scans")
        );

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

        let password_var = scan_files(&[file(
            &registry,
            "app.py",
            "try:\n    work()\nexcept Exception as password_err:\n    log(password_err)\n",
        )]);
        assert!(password_var.is_empty(), "{password_var:?}");

        let trailing_comment = scan_files(&[file(
            &registry,
            "app.py",
            "try:\n    work()\nexcept Exception:\n    pass\n\n# next fn\ndef other():\n    return 1\n",
        )]);
        assert_eq!(trailing_comment.len(), 1, "{trailing_comment:?}");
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
                .any(|f| f.symbol.as_deref() == Some("ignored-error")
                    && f.fix.contains("do not use keenrule:ignore; it is stripped on diff scans"))
        );

        let empty = scan_files(&[file(
            &registry,
            "main.go",
            "package main\nfunc f() {\n    if err != nil {\n    }\n}\n",
        )]);
        assert!(
            empty
                .iter()
                .any(|f| f.symbol.as_deref() == Some("empty-err-check")
                    && f.fix.contains("do not use keenrule:ignore; it is stripped on diff scans"))
        );

        let init_empty = scan_files(&[file(
            &registry,
            "main.go",
            "package main\nfunc f() {\n    if err := g(); err != nil {}\n}\n",
        )]);
        assert!(
            init_empty
                .iter()
                .any(|f| f.symbol.as_deref() == Some("empty-err-check")),
            "{init_empty:?}"
        );

        let handled = scan_files(&[file(
            &registry,
            "main.go",
            "package main\nfunc f() {\n    if err != nil {\n        return err\n    }\n}\n",
        )]);
        assert!(handled.is_empty(), "{handled:?}");
    }

    #[test]
    fn java_escaped_triple_quote_does_not_hide_empty_catch() {
        let registry = registry();
        let src = "class Foo {\n  String s = \"\"\"\n    \\\"\"\"\n    \"\"\";\n  void f() { try { work(); } catch (Exception e) {} }\n}\n";
        let findings = scan_files(&[file(&registry, "src/Foo.java", src)]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].symbol.as_deref(), Some("empty-catch"));
    }
}
