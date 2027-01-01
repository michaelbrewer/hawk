// shortcut: lexical comment/string-aware block analyzer rather than full compiler AST/LSP;
// upgrade to tree-sitter or external compiler plugins in .keenrule.toml if overload/dynamic dispatch precision is needed.

use crate::lang::{BlockStyle, CommentStyle, LanguageSpec};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct TestCase {
    pub name: String,
    pub line: usize,
    pub skipped: bool,
    pub has_assertion: bool,
    pub tautological_only: bool,
    /// Whitespace-normalized test body used to recognize renamed/retitled cases.
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct DeclaredSymbol {
    pub name: String,
    pub line: usize,
    pub is_entrypoint: bool,
    pub is_test: bool,
    pub is_ignored: bool,
}

/// Strips comments while preserving string literals and exact line numbers.
pub fn strip_comments(src: &str, style: CommentStyle) -> String {
    strip_inner(src, style, false, false)
}

/// Strips comments AND string literal contents while preserving exact line numbers.
/// Preserves identifiers inside quoted strings on annotation/attribute lines (e.g.
/// `#[serde(default = "fn_name")]`, `@MethodSource("fn_name")`) when counting references.
pub fn strip_comments_and_strings(src: &str, style: CommentStyle) -> String {
    strip_inner(src, style, true, false)
}

/// Like `strip_comments_and_strings`, but keeps quoted tokens on annotation/attribute lines
/// and HCL/Terraform `variable "..."` declarations so framework string-hooked functions
/// (Serde defaults, JUnit `@MethodSource`, Spring `@Qualifier`) are counted as referenced.
pub fn strip_for_references(src: &str, style: CommentStyle) -> String {
    strip_for_references_ex(src, style, false)
}

/// Same as [`strip_for_references`], but preserves Python f-string interpolations
/// when `python_fstrings` is true. Other Hash-comment languages treat `f"..."` as a call.
pub fn strip_for_references_lang(src: &str, lang: &LanguageSpec) -> String {
    strip_for_references_ex(src, lang.comment_style, lang.id == "python")
}

fn strip_for_references_ex(src: &str, style: CommentStyle, python_fstrings: bool) -> String {
    let no_comments = strip_inner(src, style, false, python_fstrings);
    let stripped = strip_inner(src, style, true, python_fstrings);
    let mut out = String::with_capacity(stripped.len());
    for (nc, st) in no_comments.lines().zip(stripped.lines()) {
        let t = st.trim_start();
        if is_annotation_line(t) || t.starts_with("variable ") || t.starts_with("module ") {
            out.push_str(nc);
        } else {
            out.push_str(st);
        }
        out.push('\n');
    }
    out
}

fn strip_inner(src: &str, style: CommentStyle, blank_strings: bool, python_fstrings: bool) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut pending_heredoc: Option<HeredocSpan> = None;
    let mut i = 0;

    while i < len {
        if let Some(hd) = pending_heredoc
            && i >= hd.nl
        {
            if i == hd.nl {
                out.push(b'\n');
                i += 1;
            }
            while i < hd.end {
                out.push(if bytes[i] == b'\n' {
                    b'\n'
                } else if blank_strings {
                    b' '
                } else {
                    bytes[i]
                });
                i += 1;
            }
            pending_heredoc = None;
            continue;
        }

        let b = bytes[i];
        let next = if i + 1 < len { bytes[i + 1] } else { 0 };

        // Line comment: //
        if matches!(style, CommentStyle::CStyle | CommentStyle::Go | CommentStyle::Php)
            && b == b'/'
            && next == b'/'
        {
            while i < len && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        // SQL line comment: --
        if style == CommentStyle::Sql && b == b'-' && next == b'-' {
            while i < len && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        // Block comment: /* ... */
        if matches!(
            style,
            CommentStyle::CStyle | CommentStyle::Go | CommentStyle::Php | CommentStyle::Sql
        ) && b == b'/'
            && next == b'*'
        {
            out.push(b' ');
            out.push(b' ');
            i += 2;
            while i < len {
                if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }

        // Hash comment: # (note: in PHP 8+, #[Attribute] is NOT a comment!)
        if (style == CommentStyle::Hash && b == b'#')
            || (style == CommentStyle::Php && b == b'#' && next != b'[')
        {
            while i < len && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        // Bash/Ruby heredocs: <<EOF, <<-EOF, <<'EOF', <<"EOF", <<\EOF
        if style == CommentStyle::Hash
            && pending_heredoc.is_none()
            && b == b'<'
            && next == b'<'
            && let Some(hd) = parse_heredoc(bytes, i)
        {
            if blank_strings {
                out.push(b'<');
                out.push(b'<');
                out.resize(out.len() + (hd.tok_end - i - 2), b' ');
            } else {
                out.extend_from_slice(&bytes[i..hd.tok_end]);
            }
            pending_heredoc = Some(hd);
            i = hd.tok_end;
            continue;
        }

        // Shell backslash-escaped quotes/backticks outside strings (e.g. \`cmd\`, \", \')
        if style == CommentStyle::Hash
            && b == b'\\'
            && i + 1 < len
            && matches!(next, b'`' | b'\'' | b'"' | b'\\')
        {
            out.push(if blank_strings { b' ' } else { b });
            out.push(if blank_strings { b' ' } else { next });
            i += 2;
            continue;
        }

        // PowerShell here-strings: @"...\n"@ and @'...\n'@
        if style == CommentStyle::Hash
            && b == b'@'
            && (next == b'"' || next == b'\'')
            && i + 2 < len
            && (bytes[i + 2] == b'\n'
                || (bytes[i + 2] == b'\r' && i + 3 < len && bytes[i + 3] == b'\n'))
        {
            let nl = if bytes[i + 2] == b'\r' { i + 3 } else { i + 2 };
            if let Some(end) = find_heredoc_end(bytes, nl + 1, &[next, b'@'], false) {
                for &c in &bytes[i..end] {
                    out.push(if c == b'\n' {
                        b'\n'
                    } else if blank_strings {
                        b' '
                    } else {
                        c
                    });
                }
                i = end;
                continue;
            }
        }

        // Python triple-quoted strings (""" or ''')
        if style == CommentStyle::Hash
            && (b == b'"' || b == b'\'')
            && i + 2 < len
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            let q = b;
            let fstring = python_fstrings && python_fstring_at(bytes, i);
            for _ in 0..3 {
                out.push(if blank_strings { b' ' } else { q });
            }
            i += 3;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    out.push(if blank_strings { b' ' } else { bytes[i] });
                    out.push(if bytes[i + 1] == b'\n' {
                        b'\n'
                    } else if blank_strings {
                        b' '
                    } else {
                        bytes[i + 1]
                    });
                    i += 2;
                    continue;
                }
                if i + 2 < len && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                    for _ in 0..3 {
                        out.push(if blank_strings { b' ' } else { q });
                    }
                    i += 3;
                    break;
                }
                if fstring && bytes[i] == b'{' {
                    i = emit_python_fstring_expr(bytes, i, blank_strings, &mut out);
                    continue;
                }
                out.push(if bytes[i] == b'\n' {
                    b'\n'
                } else if blank_strings {
                    b' '
                } else {
                    bytes[i]
                });
                i += 1;
            }
            continue;
        }

        // Rust raw strings: r"...", r#"..."#, r##"..."##
        if style == CommentStyle::CStyle
            && b == b'r'
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = i + 1;
            while j < len && bytes[j] == b'#' {
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                let hashes = j - (i + 1);
                // Emit opening prefix (`r#..."`)
                out.extend_from_slice(&bytes[i..=j]);
                i = j + 1;
                while i < len {
                    if bytes[i] == b'"'
                        && i + hashes < len
                        && bytes[i + 1..=i + hashes].iter().all(|&c| c == b'#')
                    {
                        out.extend_from_slice(&bytes[i..=i + hashes]);
                        i += hashes + 1;
                        break;
                    }
                    out.push(if bytes[i] == b'\n' {
                        b'\n'
                    } else if blank_strings {
                        b' '
                    } else {
                        bytes[i]
                    });
                    i += 1;
                }
                continue;
            }
        }

        // JS/TS regex literals: /pattern/flags (prevents quotes inside /[",\r\n]/ from opening strings)
        if style == CommentStyle::CStyle
            && b == b'/'
            && next != b'/'
            && next != b'*'
            && is_regex_start(&out)
            && let Some(end_slash) = find_regex_end(bytes, i)
        {
            out.push(b'/');
            for &c in &bytes[i + 1..end_slash] {
                out.push(if blank_strings { b' ' } else { c });
            }
            out.push(b'/');
            i = end_slash + 1;
            continue;
        }

        // Quoted strings: "...", '...', `...`
        // Note: in Rust, single quote can be a lifetime like 'a or 'static, so only treat
        // single quote as char literal when a closing ' appears on the same line.
        if b == b'"' || b == b'`' || b == b'\'' {
            if b == b'\'' && style == CommentStyle::CStyle {
                let mut has_closing = false;
                let mut j = i + 1;
                while j < len && bytes[j] != b'\n' {
                    if bytes[j] == b'\\' {
                        j += 2;
                        continue;
                    }
                    if bytes[j] == b'\'' {
                        has_closing = true;
                        break;
                    }
                    j += 1;
                }
                if !has_closing {
                    out.push(b);
                    i += 1;
                    continue;
                }
            }

            let q = b;
            let python_fstring = python_fstrings && python_fstring_at(bytes, i);
            out.push(q);
            i += 1;
            if python_fstring {
                while i < len {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < len {
                        out.push(if blank_strings { b' ' } else { c });
                        out.push(if bytes[i + 1] == b'\n' {
                            b'\n'
                        } else if blank_strings {
                            b' '
                        } else {
                            bytes[i + 1]
                        });
                        i += 2;
                        continue;
                    }
                    if c == q {
                        out.push(q);
                        i += 1;
                        break;
                    }
                    if c == b'\n' {
                        out.push(b'\n');
                        i += 1;
                        break;
                    }
                    if c == b'{' {
                        i = emit_python_fstring_expr(bytes, i, blank_strings, &mut out);
                        continue;
                    }
                    out.push(if blank_strings { b' ' } else { c });
                    i += 1;
                }
                continue;
            }
            if q == b'`' && style == CommentStyle::Go {
                // Go raw string literal: no escape sequences, no `${...}` interpolation.
                while i < len {
                    let c = bytes[i];
                    if c == b'`' {
                        out.push(b'`');
                        i += 1;
                        break;
                    }
                    out.push(if c == b'\n' {
                        b'\n'
                    } else if blank_strings {
                        b' '
                    } else {
                        c
                    });
                    i += 1;
                }
                continue;
            }
            if q == b'`' {
                // JS/TS template literal: blank text parts, but preserve `${...}` code expressions
                // so calls like `${dropsLine(m)}` are counted as real references.
                while i < len {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < len {
                        let c2 = bytes[i + 1];
                        out.push(if blank_strings { b' ' } else { c });
                        out.push(if c2 == b'\n' {
                            b'\n'
                        } else if blank_strings {
                            b' '
                        } else {
                            c2
                        });
                        i += 2;
                        continue;
                    }
                    if c == b'`' {
                        out.push(b'`');
                        i += 1;
                        break;
                    }
                    if c == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                        out.push(b'$');
                        out.push(b'{');
                        i += 2;
                        let mut depth = 1i32;
                        while i < len && depth > 0 {
                            let ec = bytes[i];
                            if ec == b'{' {
                                depth += 1;
                                out.push(ec);
                                i += 1;
                            } else if ec == b'}' {
                                depth -= 1;
                                out.push(ec);
                                i += 1;
                            } else if ec == b'/'
                                && i + 1 < len
                                && bytes[i + 1] != b'/'
                                && bytes[i + 1] != b'*'
                                && is_regex_start(&out)
                            {
                                if let Some(end_slash) = find_regex_end(bytes, i) {
                                    out.push(b'/');
                                    for &rc in &bytes[i + 1..end_slash] {
                                        out.push(if blank_strings { b' ' } else { rc });
                                    }
                                    out.push(b'/');
                                    i = end_slash + 1;
                                } else {
                                    out.push(ec);
                                    i += 1;
                                }
                            } else if ec == b'\'' || ec == b'"' {
                                // Preserve quote delimiters inside `${...}` while blanking inner text
                                let eq = ec;
                                out.push(eq);
                                i += 1;
                                while i < len && bytes[i] != b'\n' {
                                    if bytes[i] == b'\\' && i + 1 < len {
                                        out.push(if blank_strings { b' ' } else { bytes[i] });
                                        out.push(if blank_strings { b' ' } else { bytes[i + 1] });
                                        i += 2;
                                        continue;
                                    }
                                    if bytes[i] == eq {
                                        out.push(eq);
                                        i += 1;
                                        break;
                                    }
                                    out.push(if blank_strings { b' ' } else { bytes[i] });
                                    i += 1;
                                }
                            } else {
                                out.push(ec);
                                i += 1;
                            }
                        }
                        continue;
                    }
                    out.push(if c == b'\n' {
                        b'\n'
                    } else if blank_strings {
                        b' '
                    } else {
                        c
                    });
                    i += 1;
                }
                continue;
            }

            while i < len {
                let c = bytes[i];
                // Preserve Swift `\(expr)`, Bash `$(cmd)`, and HCL/Bash/Kotlin `${expr}` inside double-quoted strings
                if q == b'"' && c == b'\\' && i + 1 < len && bytes[i + 1] == b'(' {
                    out.push(b' ');
                    out.push(b'(');
                    i += 2;
                    let mut depth = 1i32;
                    while i < len && depth > 0 && bytes[i] != b'\n' {
                        let ec = bytes[i];
                        if ec == b'(' {
                            depth += 1;
                        } else if ec == b')' {
                            depth -= 1;
                        }
                        out.push(ec);
                        i += 1;
                    }
                    continue;
                }
                if q == b'"'
                    && c == b'$'
                    && i + 1 < len
                    && (bytes[i + 1] == b'{' || bytes[i + 1] == b'(')
                {
                    let (open, close) = if bytes[i + 1] == b'{' {
                        (b'{', b'}')
                    } else {
                        (b'(', b')')
                    };
                    let mut ctx = InterpCtx {
                        bytes,
                        blank_strings,
                        out: &mut out,
                    };
                    i = emit_dollar_interp(&mut ctx, i, open, close, 16);
                    continue;
                }
                if c == b'\\' && i + 1 < len {
                    let c2 = bytes[i + 1];
                    out.push(if blank_strings { b' ' } else { c });
                    out.push(if c2 == b'\n' {
                        b'\n'
                    } else if blank_strings {
                        b' '
                    } else {
                        c2
                    });
                    i += 2;
                    continue;
                }
                if c == q {
                    out.push(q);
                    i += 1;
                    break;
                }
                if c == b'\n' {
                    out.push(b'\n');
                    i += 1;
                    break;
                }
                out.push(if c == b'\n' {
                    b'\n'
                } else if blank_strings {
                    b' '
                } else {
                    c
                });
                i += 1;
            }
            continue;
        }

        out.push(b);
        i += 1;
    }

    // Safety: we only replace ASCII bytes with ASCII spaces, preserving all valid UTF-8 sequences.
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

#[inline]
fn bump_ident(counts: &mut HashMap<String, usize>, ident: &str) {
    if let Some(c) = counts.get_mut(ident) {
        *c += 1;
    } else {
        counts.insert(ident.to_string(), 1);
    }
}

/// Ultra-fast single-pass ASCII identifier counter (no regex in the hot loop).
pub fn count_identifiers(stripped: &str, counts: &mut HashMap<String, usize>) {
    let bytes = stripped.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let first_end = i;
            bump_ident(counts, &stripped[start..first_end]);

            // Also count hyphenated compound identifiers (e.g. PowerShell `Set-AdminPassword`)
            // while keeping each individual segment counted so `a-b` subtraction is unaffected.
            while i + 1 < len
                && bytes[i] == b'-'
                && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
            {
                let seg_start = i + 1;
                i = seg_start + 1;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                bump_ident(counts, &stripped[seg_start..i]);
            }
            if i > first_end {
                bump_ident(counts, &stripped[start..i]);
            }
        } else {
            i += 1;
        }
    }
}

/// Extracts all test cases from a source file along with skip/assertion status.
pub fn extract_tests(src: &str, lang: &LanguageSpec) -> Vec<TestCase> {
    extract_tests_with_helpers(src, lang, &[])
}

/// Like [`extract_tests`], but also treats calls to asserting helpers defined in
/// other files as real assertions.
pub fn extract_tests_with_helpers(
    src: &str,
    lang: &LanguageSpec,
    extra_helpers: &[String],
) -> Vec<TestCase> {
    let no_comments = strip_comments(src, lang.comment_style);
    let stripped = strip_comments_and_strings(src, lang.comment_style);
    let nc_lines: Vec<&str> = no_comments.lines().collect();
    let st_lines: Vec<&str> = stripped.lines().collect();
    let mut asserting_helpers = find_asserting_helpers(&st_lines, lang);
    for helper in extra_helpers {
        if !asserting_helpers.iter().any(|h| h == helper) {
            asserting_helpers.push(helper.clone());
        }
    }

    let mut tests = Vec::new();
    let mut pending_annotations: Vec<String> = Vec::new();
    let mut annotation_paren_depth: i32 = 0;
    let mut python_scopes: Vec<(usize, bool)> = Vec::new();

    for idx in 0..nc_lines.len() {
        let line = nc_lines[idx];
        let st_line = st_lines.get(idx).copied().unwrap_or("");
        let trimmed = st_line.trim();

        if trimmed.is_empty() {
            continue;
        }

        if lang.id == "python" {
            update_python_scopes(&mut python_scopes, st_line);
        }

        let inline_swift_after_ann = lang.id == "swift"
            && annotation_paren_depth > 0
            && extract_swift_func_name(line.trim(), annotation_paren_depth).is_some();
        if (is_annotation_line(trimmed) || annotation_paren_depth > 0) && !inline_swift_after_ann {
            pending_annotations.push(line.trim().to_string());
            annotation_paren_depth =
                (annotation_paren_depth + paren_delta(trimmed)).max(0);
            continue;
        }

        let mut matched_name: Option<String> = None;
        let has_test_ann = pending_annotations
            .iter()
            .any(|a| lang.is_test_annotation(a))
            || lang.is_test_annotation(trimmed);

        // 1. Direct test function pattern match (e.g. def test_x, it("...", ...), func TestX, TEST(A, B))
        for re in &lang.test_fn_matchers {
            if let Some(caps) = re.captures(line)
                && let Some(m) = caps.get(1)
            {
                // For Kotlin, fun `...` only counts as a test if preceded by @Test or starts with test
                let candidate = m.as_str().trim().to_string();
                if lang.id == "kotlin" && !has_test_ann && !candidate.starts_with("test") {
                    continue;
                }
                // Go's `TestMain(m *testing.M)` is a package test harness, not an assertion test
                if lang.id == "go" && candidate == "TestMain" {
                    continue;
                }
                if lang.id == "python" && !python_test_scope_ok(&python_scopes, st_line) {
                    continue;
                }
                if lang.id == "python" && is_python_fixture(&pending_annotations) {
                    continue;
                }
                matched_name = Some(candidate);
                break;
            }
        }

        // 2. Annotation-driven test function (Java @Test, Rust #[test], C# [Fact], Kotlin @Test, PHP #[Test])
        if matched_name.is_none() && has_test_ann {
            for re in &lang.fn_decl_matchers {
                if let Some(caps) = re.captures(line)
                    && let Some(m) = caps.get(1)
                {
                    matched_name = Some(m.as_str().to_string());
                    break;
                }
            }
            // Fallback for Swift/Kotlin/Java/C# signature spanning multiple lines or unusual return type
            let fallback_src = if lang.id == "swift" || lang.id == "kotlin" {
                line.trim()
            } else {
                trimmed
            };
            if matched_name.is_none()
                && let Some(name) = extract_fn_name_fallback(fallback_src, &lang.id)
            {
                matched_name = Some(name);
            }
        }

        if let Some(name) = matched_name {
            let ann_blob = pending_annotations.join("\n");
            let body_nc = if lang.id == "sql" && trimmed.to_ascii_uppercase().starts_with("SELECT ") {
                nc_lines[idx..].join("\n")
            } else {
                extract_body(&nc_lines, idx, lang)
            };
            let body_st = if lang.id == "sql" && trimmed.to_ascii_uppercase().starts_with("SELECT ") {
                st_lines[idx..].join("\n")
            } else {
                extract_body(&st_lines, idx, lang)
            };

            let skipped = lang.is_skip_marker(&ann_blob)
                || lang.is_skip_marker(line)
                || lang.is_skip_marker(&body_st);

            let ann_asserts = lang.assertion_matchers.iter().any(|re| re.is_match(&ann_blob));
            let body_asserts = lang.assertion_matchers.iter().any(|re| re.is_match(&body_st));
            let helper_asserts = !body_asserts
                && !ann_asserts
                && calls_any_helper(&body_st, &asserting_helpers);
            let cypress_asserts = !body_asserts
                && (lang.id == "javascript" || lang.id == "typescript")
                && cypress_source(src)
                && body_st.contains(".contains(");
            let mut has_assertion = ann_asserts || body_asserts || helper_asserts || cypress_asserts;
            // Go Example tests assert via `// Output:` comments, or are compile-only
            // godoc samples. Neither form uses `t.Errorf`.
            if lang.id == "go" && name.starts_with("Example") {
                has_assertion = true;
            }

            // Detect tests whose ONLY assertions are tautologies (e.g. `assert True`, `assert!(true)`)
            let tautological_only = if body_asserts && !ann_asserts {
                let mut total_assert_lines = 0usize;
                let mut tautology_lines = 0usize;
                for (bl_nc, bl_st) in body_nc.lines().zip(body_st.lines()) {
                    if lang.assertion_matchers.iter().any(|re| re.is_match(bl_st)) {
                        total_assert_lines += 1;
                        if lang.tautology_matchers.iter().any(|re| re.is_match(bl_nc)) {
                            tautology_lines += 1;
                        }
                    }
                }
                total_assert_lines > 0 && total_assert_lines == tautology_lines
            } else {
                false
            };

            let body = normalize_test_body(&body_st.replace(&name, ""));
            tests.push(TestCase {
                name,
                line: idx + 1,
                skipped,
                has_assertion,
                tautological_only,
                body,
            });
            pending_annotations.clear();
            annotation_paren_depth = 0;
            continue;
        }

        // Clear pending annotations on non-annotation lines so they cannot leak into bodies.
        pending_annotations.clear();
        annotation_paren_depth = 0;
    }

    tests
}

/// Extracts declared functions/methods for dead-code analysis.
/// Extracts declared symbols and, when `root` is set, marks JS/TS framework and library exports.
pub fn extract_symbols_in(
    root: Option<&Path>,
    src: &str,
    lang: &LanguageSpec,
    rel_path: &str,
) -> Vec<DeclaredSymbol> {
    let raw_lines: Vec<&str> = src.lines().collect();
    let stripped = strip_for_references_lang(src, lang);
    let st_lines: Vec<&str> = stripped.lines().collect();

    let mut symbols = Vec::new();
    let mut pending_annotations: Vec<String> = Vec::new();
    let mut annotation_paren_depth: i32 = 0;
    let mut in_cfg_test_mod = false;
    let mut cfg_test_brace_depth: i32 = 0;
    let mut in_trait_or_interface = false;
    let mut trait_brace_depth: i32 = 0;
    let mut in_impl_trait = false;
    let mut impl_trait_depth: i32 = 0;
    let mut class_is_entrypoint = false;
    let mut class_brace_depth: i32 = 0;
    let mut brace_depth: i32 = 0;

    let is_rust_lib = lang.id == "rust" && (rel_path.ends_with("lib.rs") || rel_path.contains("/src/"));

    for idx in 0..st_lines.len() {
        let line = st_lines[idx];
        let trimmed = line.trim();
        let raw_line = raw_lines.get(idx).copied().unwrap_or("");
        let prev_raw = if idx > 0 { raw_lines[idx - 1] } else { "" };

        if trimmed.is_empty() {
            continue;
        }

        if is_annotation_line(trimmed) || annotation_paren_depth > 0 {
            pending_annotations.push(trimmed.to_string());
            annotation_paren_depth =
                (annotation_paren_depth + paren_delta(trimmed)).max(0);
            continue;
        }

        let open_braces = trimmed.bytes().filter(|&b| b == b'{').count() as i32;
        let close_braces = trimmed.bytes().filter(|&b| b == b'}').count() as i32;

        // Track Rust #[cfg(test)] mod ... blocks so inline test helpers are marked as test code
        if lang.id == "rust"
            && pending_annotations.iter().any(|a| a.contains("cfg(test)"))
            && trimmed.contains("mod ")
        {
            in_cfg_test_mod = true;
            cfg_test_brace_depth = brace_depth;
        }

        // Track trait/interface blocks (abstract signatures aren't dead code)
        if trimmed.starts_with("interface ")
            || trimmed.contains(" interface ")
            || trimmed.starts_with("pub trait ")
            || trimmed.starts_with("trait ")
        {
            in_trait_or_interface = true;
            trait_brace_depth = brace_depth;
        }

        // Track Rust `impl Trait for Type` blocks (trait methods are called via trait dispatch)
        if lang.id == "rust" && trimmed.starts_with("impl") && trimmed.contains(" for ") {
            in_impl_trait = true;
            impl_trait_depth = brace_depth;
        }

        // Track framework-annotated classes (e.g. @RestController, @Configuration, [ApiController])
        if trimmed.contains("class ") && pending_annotations.iter().any(|a| lang.is_entrypoint_annotation(a)) {
            class_is_entrypoint = true;
            class_brace_depth = brace_depth;
        }

        let has_inline_ignore = raw_line.contains("keenrule:ignore") || prev_raw.contains("keenrule:ignore");
        let is_test_ann = pending_annotations.iter().any(|a| lang.is_test_annotation(a))
            || lang.is_test_annotation(trimmed);
        let is_entry_ann = pending_annotations
            .iter()
            .any(|a| lang.is_entrypoint_annotation(a))
            || lang.is_entrypoint_annotation(trimmed);

        // Skip SQL trigger functions (`RETURNS TRIGGER`) and migration files (`migrations/`, `V1__...`)
        let is_sql_entrypoint = lang.id == "sql"
            && (rel_path.contains("migrations/")
                || rel_path.contains("migrate/")
                || line.to_ascii_uppercase().contains("RETURNS TRIGGER")
                || st_lines
                    .get(idx + 1)
                    .is_some_and(|next| next.to_ascii_uppercase().contains("RETURNS TRIGGER")));

        for re in &lang.fn_decl_matchers {
            if let Some(caps) = re.captures(line)
                && let Some(m) = caps.get(1)
            {
                if lang.id == "bash" && !bash_decl_looks_complete(&st_lines, idx, trimmed) {
                    break;
                }
                let name = m.as_str().to_string();
                    if lang.keywords.contains(&name) {
                        break;
                    }
                    // Skip Python dunder methods (__init__, __repr__, etc.)
                    if lang.id == "python" && name.starts_with("__") && name.ends_with("__") {
                        break;
                    }
                    // Skip interface/trait declarations and Rust trait impl methods
                    if in_trait_or_interface || in_impl_trait {
                        break;
                    }
                    // Skip JS/TS/Java/Kotlin `override` methods (invoked via polymorphism)
                    let is_override = trimmed.starts_with("override ")
                        || trimmed.contains(" override ");
                    // Exported functions in JS/TS `export default` or Rust `pub fn` in lib.rs
                    let is_lib_export = (lang.id == "typescript" || lang.id == "javascript")
                        && trimmed.starts_with("export default ");
                    let is_rust_pub_lib = is_rust_lib
                        && rel_path.ends_with("lib.rs")
                        && trimmed.starts_with("pub ");
                    // Go exported functions in non-main packages may be library APIs,
                    // still check private funcs; for app files (package main), check all non-main.
                    let is_python_framework_hook = lang.id == "python"
                        && (python_clean_method(line, &name)
                            || python_admin_hook(rel_path, &name)
                            || ((name == "upgrade" || name == "downgrade")
                                && (rel_path.contains("alembic/")
                                    || rel_path.contains("migrations/"))));
                    let is_entrypoint = is_entry_ann
                        || is_override
                        || is_lib_export
                        || is_rust_pub_lib
                        || is_sql_entrypoint
                        || is_python_framework_hook
                        || lang.entrypoint_names.contains(&name)
                        || (class_is_entrypoint && trimmed.starts_with("public "));

                    let is_test = is_test_ann
                        || in_cfg_test_mod
                        || (lang.id == "python" && name.starts_with("test_"))
                        || (lang.id == "go"
                            && (name.starts_with("Test")
                                || name.starts_with("Benchmark")
                                || name.starts_with("Fuzz")
                                || name.starts_with("Example")));

                    symbols.push(DeclaredSymbol {
                        name,
                        line: idx + 1,
                        is_entrypoint,
                        is_test,
                        is_ignored: has_inline_ignore,
                    });
                    break;
            }
        }

        brace_depth += open_braces - close_braces;
        if in_cfg_test_mod && brace_depth <= cfg_test_brace_depth && close_braces > 0 {
            in_cfg_test_mod = false;
        }
        if in_trait_or_interface && brace_depth <= trait_brace_depth && close_braces > 0 {
            in_trait_or_interface = false;
        }
        if in_impl_trait && brace_depth <= impl_trait_depth && close_braces > 0 {
            in_impl_trait = false;
        }
        if class_is_entrypoint && brace_depth <= class_brace_depth && close_braces > 0 {
            class_is_entrypoint = false;
        }

        pending_annotations.clear();
        annotation_paren_depth = 0;
    }

    if let Some(root) = root {
        apply_js_ts_entrypoints(root, rel_path, src, lang, &mut symbols);
    }

    symbols
}

fn apply_js_ts_entrypoints(
    root: &std::path::Path,
    rel_path: &str,
    src: &str,
    lang: &LanguageSpec,
    symbols: &mut [DeclaredSymbol],
) {
    if lang.id != "typescript" && lang.id != "javascript" {
        return;
    }
    let next_file = is_next_special_file(rel_path);
    let library_entry = is_library_entry_file(root, rel_path);
    for sym in symbols.iter_mut() {
        if sym.is_entrypoint {
            continue;
        }
        if !file_exports_name(src, &sym.name) {
            continue;
        }
        if next_file || library_entry || is_react_component_or_hook(rel_path, &sym.name) {
            sym.is_entrypoint = true;
        }
    }
}

fn is_next_special_file(rel_path: &str) -> bool {
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        file,
        "page.tsx"
            | "page.ts"
            | "page.jsx"
            | "page.js"
            | "layout.tsx"
            | "layout.ts"
            | "layout.jsx"
            | "layout.js"
            | "loading.tsx"
            | "loading.jsx"
            | "error.tsx"
            | "error.jsx"
            | "not-found.tsx"
            | "template.tsx"
            | "default.tsx"
            | "route.ts"
            | "route.js"
            | "middleware.ts"
            | "middleware.js"
            | "instrumentation.ts"
    ) || lower.contains("/pages/")
        || lower.starts_with("pages/")
}

fn is_react_component_or_hook(rel_path: &str, name: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let reactish = lower.ends_with(".tsx")
        || lower.ends_with(".jsx")
        || lower.contains("/components/")
        || lower.contains("/hooks/");
    if !reactish {
        return false;
    }
    (name.starts_with("use") && name.chars().nth(3).is_some_and(|c| c.is_ascii_uppercase()))
        || name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
}

fn file_exports_name(src: &str, name: &str) -> bool {
    src.lines().any(|line| {
        let t = line.trim();
        t.starts_with("export ")
            && (t.contains(&format!("function {name}"))
                || t.contains(&format!("const {name}"))
                || t.contains(&format!("let {name}"))
                || t.contains(&format!("class {name}"))
                || t.contains(&format!("{{ {name}"))
                || t.contains(&format!("{{{name}"))
                || t.contains(&format!(", {name}"))
                || t.contains(&format!("{name} }}"))
                || t.contains(&format!("{name},")))
    }) || src.contains(&format!("export default {name}"))
}

fn is_library_entry_file(root: &std::path::Path, rel_path: &str) -> bool {
    let file = rel_path.rsplit('/').next().unwrap_or(rel_path).to_ascii_lowercase();
    let entry_name = matches!(
        file.as_str(),
        "index.ts" | "index.tsx" | "index.js" | "index.mjs" | "index.cjs"
    );
    if !entry_name && !package_main_matches(root, rel_path) {
        return false;
    }
    is_library_package(root, rel_path)
}

fn package_main_matches(root: &std::path::Path, rel_path: &str) -> bool {
    let mut cur = std::path::Path::new(rel_path).parent();
    let mut pkg_dir = root.to_path_buf();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        if root.join(dir).join("package.json").is_file() {
            pkg_dir = root.join(dir);
            break;
        }
        cur = dir.parent();
    }
    let Ok(raw) = std::fs::read_to_string(pkg_dir.join("package.json")) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    for key in ["main", "module", "types", "typings"] {
        if let Some(main) = val.get(key).and_then(|v| v.as_str()) {
            let main = main.trim_start_matches("./");
            if rel_path.ends_with(main) || rel_path.ends_with(&format!("{main}.ts")) {
                return true;
            }
        }
    }
    false
}

fn is_library_package(root: &std::path::Path, rel_path: &str) -> bool {
    let mut cur = std::path::Path::new(rel_path).parent();
    let mut pkg_path = root.join("package.json");
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        let candidate = root.join(dir).join("package.json");
        if candidate.is_file() {
            pkg_path = candidate;
            break;
        }
        cur = dir.parent();
    }
    let Ok(raw) = std::fs::read_to_string(pkg_path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    if val.get("private").and_then(|v| v.as_bool()) == Some(true) {
        return false;
    }
    val.get("main").is_some()
        || val.get("exports").is_some()
        || val.get("module").is_some()
        || val.get("types").is_some()
        || val.get("typings").is_some()
}

/// Checks whether added lines contain real code (ignoring blanks, comments, and imports).
pub fn has_substantive_code(lines: &[String], lang: &LanguageSpec) -> bool {
    let joined = lines.join("\n");
    let stripped = strip_comments(&joined, lang.comment_style);
    for line in stripped.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("import ")
            || t.starts_with("from ")
            || t.starts_with("package ")
            || t.starts_with("use ")
            || t.starts_with("using ")
            || t.starts_with("#include")
            || t == "{"
            || t == "}"
        {
            continue;
        }
        return true;
    }
    false
}

/// Collect asserting helper names defined in `src`.
pub fn asserting_helpers(src: &str, lang: &LanguageSpec) -> Vec<String> {
    let stripped = strip_comments_and_strings(src, lang.comment_style);
    let st_lines: Vec<&str> = stripped.lines().collect();
    find_asserting_helpers(&st_lines, lang)
}

/// True when two test bodies are similar enough to treat a rename/retitle as the same case.
pub fn tests_are_rename_equivalent(old_body: &str, new_body: &str) -> bool {
    if old_body.is_empty() || new_body.is_empty() {
        return false;
    }
    if old_body == new_body {
        return true;
    }
    if old_body.len() < 24 || new_body.len() < 24 {
        return false;
    }
    token_jaccard(old_body, new_body) >= 0.85
}

fn normalize_test_body(body: &str) -> String {
    body.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn token_jaccard(a: &str, b: &str) -> f64 {
    let left: HashMap<&str, usize> = token_counts(a);
    let right: HashMap<&str, usize> = token_counts(b);
    if left.is_empty() && right.is_empty() {
        return 1.0;
    }
    let mut intersection = 0usize;
    let mut union = 0usize;
    let mut keys: Vec<&str> = left.keys().copied().chain(right.keys().copied()).collect();
    keys.sort_unstable();
    keys.dedup();
    for key in keys {
        let l = left.get(key).copied().unwrap_or(0);
        let r = right.get(key).copied().unwrap_or(0);
        intersection += l.min(r);
        union += l.max(r);
    }
    if union == 0 {
        0.0
    } else {
        intersection as f64 / union as f64
    }
}

fn token_counts(body: &str) -> HashMap<&str, usize> {
    let mut counts = HashMap::new();
    for tok in body.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if tok.is_empty() {
            continue;
        }
        *counts.entry(tok).or_insert(0) += 1;
    }
    counts
}

fn find_asserting_helpers(st_lines: &[&str], lang: &LanguageSpec) -> Vec<String> {
    let mut helpers = Vec::new();
    for (idx, &line) in st_lines.iter().enumerate() {
        let mut helper_name: Option<String> = None;
        for re in &lang.fn_decl_matchers {
            if let Some(caps) = re.captures(line)
                && let Some(m) = caps.get(1)
            {
                helper_name = Some(m.as_str().to_string());
                break;
            }
        }
        // Java/C# helpers often wrap parameters across lines, so the strict
        // `... ) {` matcher misses them. Fall back to the signature name.
        if helper_name.is_none()
            && matches!(lang.id.as_str(), "java" | "csharp" | "kotlin")
            && line.contains('(')
            && !line.trim_end().ends_with(';')
        {
            let t = line.trim_start();
            if t.starts_with("public ")
                || t.starts_with("private ")
                || t.starts_with("protected ")
                || t.starts_with("internal ")
                || t.starts_with("static ")
                || t.contains(" void ")
            {
                helper_name = extract_fn_name_fallback(line.trim(), &lang.id);
            }
        }
        let Some(name) = helper_name else {
            continue;
        };
        if lang.keywords.contains(&name) || is_extracted_test_helper_name(&name, lang) {
            continue;
        }
        let body = extract_body(st_lines, idx, lang);
        if lang.assertion_matchers.iter().any(|are| are.is_match(&body)) {
            helpers.push(name);
        }
    }
    helpers
}

fn cypress_source(src: &str) -> bool {
    let lower = src.to_ascii_lowercase();
    lower.contains("cypress") || lower.contains("cy.")
}

fn calls_any_helper(body: &str, helpers: &[String]) -> bool {
    helpers.iter().any(|h| {
        // A local rebinding (`const expectEqual = 1`) is not a helper call.
        if declares_local(body, h) {
            return false;
        }
        identifier_referenced(body, h)
    })
}

fn declares_local(body: &str, name: &str) -> bool {
    ["const ", "let ", "var ", "function "].iter().any(|kw| {
        let needle = format!("{kw}{name}");
        body.match_indices(&needle).any(|(pos, _)| {
            let after = pos + needle.len();
            after >= body.len()
                || !body.as_bytes()[after].is_ascii_alphanumeric() && body.as_bytes()[after] != b'_'
        })
    })
}

fn identifier_referenced(body: &str, name: &str) -> bool {
    body.match_indices(name).any(|(pos, _)| {
        let before_ok = pos == 0 || {
            let prev = body.as_bytes()[pos - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_')
        };
        let after = pos + name.len();
        let after_ok = after >= body.len() || {
            let next = body.as_bytes()[after];
            !(next.is_ascii_alphanumeric() || next == b'_')
        };
        before_ok && after_ok
    })
}

fn is_annotation_line(trimmed: &str) -> bool {
    if trimmed.starts_with("@test ") || trimmed.starts_with("@test\t") {
        return false;
    }
    if trimmed.starts_with('@') && extract_swift_func_name(trimmed, 0).is_some() {
        return false;
    }
    trimmed.starts_with('@')
        || trimmed.starts_with("#[")
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
}

/// Extracts the function name from a Swift `func <name>(` or `func <name><...>` declaration
/// at paren depth 0, ignoring any `func` tokens nested inside attribute arguments like `@Test(...)`.
fn extract_swift_func_name(trimmed: &str, init_paren_depth: i32) -> Option<String> {
    let bytes = trimmed.as_bytes();
    let len = bytes.len();
    let mut depth = init_paren_depth;
    let mut i = 0;

    while i < len {
        match bytes[i] {
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = (depth - 1).max(0);
                i += 1;
            }
            b'f' if depth == 0 && bytes[i..].starts_with(b"func") => {
                let before_ok = i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b')');
                let after_kw = i + 4;
                let after_ok = after_kw < len && matches!(bytes[after_kw], b' ' | b'\t');
                if before_ok && after_ok {
                    let mut j = after_kw;
                    while j < len && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    let (name, next_idx) = if j < len && bytes[j] == b'`' {
                        let start = j + 1;
                        let mut end = start;
                        while end < len && bytes[end] != b'`' {
                            end += 1;
                        }
                        if end < len && end > start {
                            (&trimmed[start..end], end + 1)
                        } else {
                            i += 4;
                            continue;
                        }
                    } else if j < len && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
                        let start = j;
                        let mut end = j + 1;
                        while end < len
                            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                        {
                            end += 1;
                        }
                        (&trimmed[start..end], end)
                    } else {
                        i += 4;
                        continue;
                    };
                    let mut k = next_idx;
                    while k < len && matches!(bytes[k], b' ' | b'\t') {
                        k += 1;
                    }
                    if k < len && (bytes[k] == b'(' || bytes[k] == b'<') {
                        return Some(name.to_string());
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn extract_fn_name_fallback(trimmed: &str, lang_id: &str) -> Option<String> {
    if lang_id == "rust" {
        let after = trimmed.split("fn ").nth(1)?;
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        return if name.is_empty() { None } else { Some(name) };
    }
    if lang_id == "kotlin" {
        let after = trimmed.split("fun ").nth(1)?;
        if let Some(rest) = after.strip_prefix('`') {
            let name = rest.split('`').next()?.trim();
            return if name.is_empty() {
                None
            } else {
                Some(name.to_string())
            };
        }
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        return if name.is_empty() { None } else { Some(name) };
    }
    if lang_id == "swift" {
        return extract_swift_func_name(trimmed, 0);
    }
    // Java / C# / PHP fallback: `[modifiers] ReturnType methodName(`
    let (before_paren, _) = trimmed.split_once('(')?;
    let before_paren = before_paren.trim();
    if before_paren.contains('=') || before_paren.contains(';') {
        return None;
    }
    let mut toks = before_paren.split_whitespace();
    let first_tok = toks.next()?;
    let last_tok = toks.last()?;
    if matches!(
        first_tok,
        "let" | "var" | "const" | "return" | "throw" | "new" | "if" | "else" | "for" | "while"
            | "switch" | "catch" | "case" | "await" | "yield"
    ) || last_tok.contains('.')
    {
        return None;
    }
    let clean = last_tok.trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    if !clean.is_empty() && clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Some(clean.to_string())
    } else {
        None
    }
}

fn extract_body(lines: &[&str], start_idx: usize, lang: &LanguageSpec) -> String {
    match lang.block_style {
        BlockStyle::Indent => {
            let base_indent = leading_spaces(lines[start_idx]);
            let mut out = String::new();
            out.push_str(lines[start_idx]);
            out.push('\n');
            // Python signatures may wrap across lines (`def test_x(` ... `) -> None:`).
            // Keep consuming until the signature colon so the real body is visible.
            let mut sig_depth = 0i32;
            let mut in_signature = lang.id == "python"
                && !python_signature_complete(lines[start_idx], &mut sig_depth);
            for &line in &lines[(start_idx + 1)..] {
                if line.trim().is_empty() {
                    out.push('\n');
                    continue;
                }
                if in_signature {
                    out.push_str(line);
                    out.push('\n');
                    if python_signature_complete(line, &mut sig_depth) {
                        in_signature = false;
                    }
                    continue;
                }
                if leading_spaces(line) <= base_indent {
                    break;
                }
                out.push_str(line);
                out.push('\n');
            }
            out
        }
        BlockStyle::Braces => {
            let mut out = String::new();
            let mut brace_depth: i32 = 0;
            let mut paren_depth: i32 = 0;
            let mut saw_brace = false;
            let mut saw_paren = false;
            for (offset, &line) in lines[start_idx..].iter().enumerate() {
                out.push_str(line);
                out.push('\n');
                for b in line.bytes() {
                    match b {
                        b'{' => {
                            brace_depth += 1;
                            saw_brace = true;
                        }
                        b'}' => brace_depth -= 1,
                        b'(' => {
                            paren_depth += 1;
                            saw_paren = true;
                        }
                        b')' => paren_depth -= 1,
                        _ => {}
                    }
                }
                if saw_brace && brace_depth <= 0 {
                    break;
                }
                // Handle expression-body arrow tests like `test('...', () =>\n  assert.deepEqual(...));`
                // and single-expression Kotlin `fun foo() = assertEquals(...)`,
                // while preserving Allman brace style (PHP PSR-12 / C# where `{` is on the next line).
                if !saw_brace {
                    let next_sig = lines
                        .get(start_idx + offset + 1..)
                        .and_then(|rest| rest.iter().find(|l| !l.trim().is_empty()))
                        .map(|l| l.trim_start());
                    let next_continues_sig = next_sig.is_some_and(|l| {
                        l.starts_with('{')
                            || l.starts_with("throws ")
                            || l.starts_with("where ")
                    });
                    if !next_continues_sig {
                        if saw_paren && paren_depth <= 0 && !line.trim_end().ends_with("=>") {
                            break;
                        }
                        if !saw_paren && offset == 0 && line.contains('=') && !line.trim_end().ends_with('=') {
                            break;
                        }
                    }
                }
                if offset > 5_000 {
                    break;
                }
            }
            out
        }
    }
}

fn leading_spaces(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn find_regex_end(bytes: &[u8], start_slash: usize) -> Option<usize> {
    let len = bytes.len();
    let mut j = start_slash + 1;
    let mut in_class = false;
    while j < len && bytes[j] != b'\n' {
        let c = bytes[j];
        if c == b'\\' {
            j += 2;
            continue;
        }
        if c == b'[' {
            in_class = true;
        } else if c == b']' {
            in_class = false;
        } else if c == b'/' && !in_class {
            return if j > start_slash + 1 { Some(j) } else { None };
        }
        j += 1;
    }
    None
}

fn paren_delta(line: &str) -> i32 {
    let mut depth = 0i32;
    for b in line.bytes() {
        match b {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
    }
    depth
}

fn python_signature_complete(line: &str, depth: &mut i32) -> bool {
    for b in line.bytes() {
        match b {
            b'(' => *depth += 1,
            b')' => *depth -= 1,
            // Parameter annotations (`app: Flask`) contain `:` while the
            // signature paren depth is still open; only a colon at depth 0 ends it.
            b':' if *depth <= 0 => return true,
            _ => {}
        }
    }
    false
}

fn is_extracted_test_helper_name(name: &str, lang: &LanguageSpec) -> bool {
    match lang.id.as_str() {
        "python" => name.starts_with("test_"),
        "go" => {
            name.starts_with("Test")
                || name.starts_with("Benchmark")
                || name.starts_with("Fuzz")
                || name.starts_with("Example")
        }
        // Java/C# helpers are often named test* and are not themselves test cases
        // unless annotated; keep those eligible as asserting helpers.
        "java" | "csharp" | "kotlin" => false,
        _ => name.starts_with("test") || name.starts_with("Test"),
    }
}

fn bash_decl_looks_complete(st_lines: &[&str], idx: usize, trimmed: &str) -> bool {
    if trimmed.contains('{') || trimmed.starts_with("function ") {
        return true;
    }
    st_lines
        .iter()
        .skip(idx + 1)
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
        .is_some_and(|next| next.starts_with('{'))
}

fn python_clean_method(line: &str, name: &str) -> bool {
    name.starts_with("clean_")
        && (line.contains("(self") || line.contains("( self"))
}

fn python_admin_hook(rel_path: &str, name: &str) -> bool {
    matches!(name, "lookups" | "queryset")
        && (rel_path.ends_with("admin.py") || rel_path.contains("/admin/"))
}

fn python_fstring_at(bytes: &[u8], quote_idx: usize) -> bool {
    if quote_idx == 0 {
        return false;
    }
    let mut j = quote_idx;
    let mut saw_f = false;
    let mut n = 0;
    while j > 0 && n < 2 {
        match bytes[j - 1] {
            b'f' | b'F' => {
                saw_f = true;
                j -= 1;
                n += 1;
            }
            b'r' | b'R' => {
                j -= 1;
                n += 1;
            }
            _ => break,
        }
    }
    if !saw_f {
        return false;
    }
    if j > 0 {
        let prev = bytes[j - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy)]
struct HeredocSpan {
    tok_end: usize,
    nl: usize,
    end: usize,
}

struct InterpCtx<'a> {
    bytes: &'a [u8],
    blank_strings: bool,
    out: &'a mut Vec<u8>,
}

/// Parses a shell heredoc introducer at `start` (`<<[-][ ]['|"|\][A-Za-z_][A-Za-z0-9_]*['|"]`)
/// and returns a `HeredocSpan` only when preceded by a shell token boundary and matched by a
/// closing delimiter line later in `bytes`.
fn parse_heredoc(bytes: &[u8], start: usize) -> Option<HeredocSpan> {
    let len = bytes.len();
    if start + 2 >= len || bytes[start] != b'<' || bytes[start + 1] != b'<' {
        return None;
    }
    if (start > 0 && bytes[start - 1] == b'<') || bytes[start + 2] == b'<' {
        return None;
    }
    // Require a shell redirection boundary before `<<` (prevents Ruby `arr<<"end"` and Python `1<<mask`).
    let before_ok = start == 0
        || matches!(
            bytes[start - 1],
            b' ' | b'\t' | b';' | b'|' | b'&' | b'(' | b'\n'
        );
    if !before_ok {
        return None;
    }
    let mut j = start + 2;
    let strip_tabs = bytes[j] == b'-';
    if strip_tabs {
        j += 1;
    }
    while j < len && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    if j >= len {
        return None;
    }
    let quote = match bytes[j] {
        b'\'' | b'"' => {
            let q = bytes[j];
            j += 1;
            Some(q)
        }
        b'\\' => {
            j += 1;
            None
        }
        _ => None,
    };
    if j >= len || !(bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
        return None;
    }
    let delim_start = j;
    j += 1;
    while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    let delim = &bytes[delim_start..j];
    // Never treat Ruby's `end` keyword as a shell heredoc delimiter.
    if delim == b"end" {
        return None;
    }
    if let Some(q) = quote {
        if j >= len || bytes[j] != q {
            return None;
        }
        j += 1;
    }
    let tok_end = j;
    if tok_end < len
        && !matches!(
            bytes[tok_end],
            b'\n' | b'\r' | b' ' | b'\t' | b';' | b'|' | b'&' | b'>' | b'<' | b')' | b'#'
        )
    {
        return None;
    }
    let nl = bytes[tok_end..].iter().position(|&c| c == b'\n')? + tok_end;
    let end = find_heredoc_end(bytes, nl + 1, delim, strip_tabs)?;
    Some(HeredocSpan { tok_end, nl, end })
}

fn find_heredoc_end(bytes: &[u8], mut pos: usize, delim: &[u8], strip_tabs: bool) -> Option<usize> {
    let len = bytes.len();
    while pos < len {
        let line_end = bytes[pos..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(len, |p| pos + p);
        let mut content = &bytes[pos..line_end];
        if content.last() == Some(&b'\r') {
            content = &content[..content.len() - 1];
        }
        if strip_tabs {
            while content.first() == Some(&b'\t') {
                content = &content[1..];
            }
        }
        if content == delim {
            return Some(line_end);
        }
        pos = if line_end < len { line_end + 1 } else { len };
    }
    None
}

fn emit_dollar_interp(
    ctx: &mut InterpCtx<'_>,
    start: usize,
    open: u8,
    close: u8,
    depth_limit: usize,
) -> usize {
    let bytes = ctx.bytes;
    let len = bytes.len();
    ctx.out.push(b'$');
    ctx.out.push(open);
    let mut i = start + 2;
    let mut depth = 1i32;
    while i < len && depth > 0 && bytes[i] != b'\n' {
        let ec = bytes[i];
        if ec == b'\\' && i + 1 < len && bytes[i + 1] != b'\n' {
            ctx.out.push(ec);
            ctx.out.push(bytes[i + 1]);
            i += 2;
        } else if ec == open {
            depth += 1;
            ctx.out.push(ec);
            i += 1;
        } else if ec == close {
            depth -= 1;
            ctx.out.push(ec);
            i += 1;
        } else if ec == b'"' {
            i = emit_nested_double_quote(ctx, i, depth_limit);
        } else if ec == b'\'' {
            ctx.out.push(b'\'');
            i += 1;
            while i < len && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < len && bytes[i + 1] != b'\n' {
                    ctx.out.push(if ctx.blank_strings { b' ' } else { bytes[i] });
                    ctx.out.push(if ctx.blank_strings { b' ' } else { bytes[i + 1] });
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    ctx.out.push(b'\'');
                    i += 1;
                    break;
                }
                ctx.out.push(if ctx.blank_strings { b' ' } else { bytes[i] });
                i += 1;
            }
        } else {
            ctx.out.push(ec);
            i += 1;
        }
    }
    i
}

fn emit_nested_double_quote(ctx: &mut InterpCtx<'_>, start: usize, depth_limit: usize) -> usize {
    let bytes = ctx.bytes;
    let len = bytes.len();
    ctx.out.push(b'"');
    let mut i = start + 1;
    while i < len && bytes[i] != b'\n' {
        let c = bytes[i];
        if c == b'\\' && i + 1 < len && bytes[i + 1] != b'\n' {
            ctx.out.push(if ctx.blank_strings { b' ' } else { c });
            ctx.out.push(if ctx.blank_strings { b' ' } else { bytes[i + 1] });
            i += 2;
            continue;
        }
        if depth_limit > 0
            && c == b'$'
            && i + 1 < len
            && (bytes[i + 1] == b'(' || bytes[i + 1] == b'{')
        {
            let (open, close) = if bytes[i + 1] == b'{' {
                (b'{', b'}')
            } else {
                (b'(', b')')
            };
            i = emit_dollar_interp(ctx, i, open, close, depth_limit - 1);
            continue;
        }
        if c == b'"' {
            ctx.out.push(b'"');
            i += 1;
            break;
        }
        ctx.out.push(if ctx.blank_strings { b' ' } else { c });
        i += 1;
    }
    i
}

fn emit_python_fstring_expr(
    bytes: &[u8],
    start: usize,
    blank_strings: bool,
    out: &mut Vec<u8>,
) -> usize {
    let len = bytes.len();
    // Escaped brace `{{` / `}}` is literal text, not an interpolation.
    if start + 1 < len && bytes[start + 1] == b'{' {
        out.push(if blank_strings { b' ' } else { b'{' });
        out.push(if blank_strings { b' ' } else { b'{' });
        return start + 2;
    }
    out.push(b'{');
    let mut i = start + 1;
    let mut depth = 1i32;
    while i < len && depth > 0 {
        let c = bytes[i];
        if c == b'{' {
            depth += 1;
            out.push(c);
        } else if c == b'}' {
            depth -= 1;
            out.push(c);
        } else if c == b'\n' {
            out.push(b'\n');
        } else {
            out.push(c);
        }
        i += 1;
    }
    i
}

fn update_python_scopes(scopes: &mut Vec<(usize, bool)>, line: &str) {
    let indent = leading_spaces(line);
    while scopes.last().is_some_and(|(scope_indent, _)| indent <= *scope_indent) {
        scopes.pop();
    }
    let trimmed = line.trim_start();
    if trimmed.starts_with("class ") {
        scopes.push((indent, true));
    } else if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
        scopes.push((indent, false));
    }
}

fn python_test_scope_ok(scopes: &[(usize, bool)], line: &str) -> bool {
    let indent = leading_spaces(line);
    // Nested `def test_*` inside another function is a local helper/view, not a pytest test.
    !scopes
        .iter()
        .rev()
        .find(|(scope_indent, _)| *scope_indent < indent)
        .is_some_and(|(_, is_class)| !*is_class)
}

fn is_python_fixture(annotations: &[String]) -> bool {
    annotations.iter().any(|a| a.contains("fixture"))
}

fn is_regex_start(out: &[u8]) -> bool {
    let mut k = out.len();
    while k > 0 && out[k - 1].is_ascii_whitespace() {
        k -= 1;
    }
    if k == 0 {
        return true;
    }
    let last = out[k - 1];
    if matches!(
        last,
        b'(' | b',' | b'=' | b':' | b'?' | b'!' | b'&' | b'|' | b'{' | b';' | b'[' | b'~'
    ) {
        return true;
    }
    // Keywords that can precede a regex literal (e.g. `return /foo/`)
    let end = k;
    while k > 0 && (out[k - 1].is_ascii_alphanumeric() || out[k - 1] == b'_') {
        k -= 1;
    }
    matches!(
        &out[k..end],
        b"return" | b"case" | b"throw" | b"in" | b"of" | b"typeof" | b"yield" | b"await"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_literal_preserves_interpolated_calls() {
        let src = r#"
const dropsLine = (m) => `hello ${plural(m)}`;
export function hostOffWarning(m) {
  return `${dropsLine(m)} warning`;
}
"#;
        let stripped = strip_comments_and_strings(src, CommentStyle::CStyle);
        let mut counts = HashMap::new();
        count_identifiers(&stripped, &mut counts);
        assert_eq!(counts.get("dropsLine").copied(), Some(2));
        assert_eq!(counts.get("plural").copied(), Some(1));
        assert_eq!(counts.get("warning").copied(), None);
    }

    #[test]
    fn js_regex_with_quote_does_not_swallow_following_code() {
        let src = r#"
function csvCell(v) {
  return /[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}
const csvRow = (cells) => cells.map(csvCell).join(',');
"#;
        let stripped = strip_comments_and_strings(src, CommentStyle::CStyle);
        let mut counts = HashMap::new();
        count_identifiers(&stripped, &mut counts);
        assert_eq!(counts.get("csvCell").copied(), Some(2));
    }

    #[test]
    fn python_fstring_interpolations_count_as_references() {
        let src = "version = _get_werkzeug_version()\nagent = f\"Werkzeug/{_get_werkzeug_version()}\"\n";
        let cfg = crate::config::Config::default();
        let registry = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let lang = registry.for_path(std::path::Path::new("app.py")).unwrap();
        let stripped = strip_for_references_lang(src, lang);
        let mut counts = HashMap::new();
        count_identifiers(&stripped, &mut counts);
        assert_eq!(counts.get("_get_werkzeug_version").copied(), Some(2));
    }

    #[test]
    fn ruby_f_prefix_string_does_not_count_as_python_fstring() {
        let src = "def unused_widget\n  1\nend\nmsg = f\"hello {unused_widget}\"\n";
        let stripped = strip_for_references(src, CommentStyle::Hash);
        let mut counts = HashMap::new();
        count_identifiers(&stripped, &mut counts);
        assert_eq!(counts.get("unused_widget").copied(), Some(1));
    }

    #[test]
    fn python_oneliner_test_body_does_not_absorb_next_test() {
        let cfg = crate::config::Config::default();
        let registry = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let lang = registry.for_path(std::path::Path::new("tests/test_app.py")).unwrap();
        let src = "def test_empty(): x = 1\ndef test_ok():\n    assert 2 + 2 == 4\n";
        let tests = extract_tests(src, lang);
        assert_eq!(tests.len(), 2, "{tests:?}");
        assert!(!tests[0].has_assertion, "one-liner empty test must stay assertion-free: {tests:?}");
        assert!(tests[1].has_assertion);
    }

    #[test]
    fn python_multiline_signature_includes_assert_body() {
        let cfg = crate::config::Config::default();
        let registry = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let lang = registry.for_path(std::path::Path::new("tests/test_app.py")).unwrap();
        let src = "def test_create_item(\n    client,\n) -> None:\n    assert client is not None\n";
        let tests = extract_tests(src, lang);
        assert_eq!(tests.len(), 1);
        assert!(tests[0].has_assertion, "wrapped pytest signatures must see body asserts: {tests:?}");
    }

    #[test]
    fn js_regex_dot_test_is_not_a_test_case() {
        let cfg = crate::config::Config::default();
        let registry = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let lang = registry.for_path(std::path::Path::new("src/filter.spec.ts")).unwrap();
        let src = "test('matches url', () => {\n  expect(re.test(`new URL('./asset.png')`)).toBe(true);\n});\n";
        let tests = extract_tests(src, lang);
        assert_eq!(tests.len(), 1, "`.test(` must not be extracted as a test: {tests:?}");
        assert_eq!(tests[0].name, "matches url");
        assert!(tests[0].has_assertion);
    }

    #[test]
    fn java_multiline_throws_signature_includes_assertions() {
        let cfg = crate::config::Config::default();
        let registry = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let lang = registry.for_path(std::path::Path::new("ReaderTest.java")).unwrap();
        let src = "class T {\n  @Test\n  public void testSurrogates(\n      String value)\n      throws Exception {\n    assertThrows(Exception.class, () -> {});\n  }\n}\n";
        let tests = extract_tests(src, lang);
        assert_eq!(tests.len(), 1, "{tests:?}");
        assert!(tests[0].has_assertion, "throws-clause signatures must include the body: {tests:?}");
    }

    #[test]
    fn rust_raw_string_braces_are_blanked() {
        let src = r####"
fn sample() {
    let s = r#"{ "a": "}" }"#;
    assert_eq!(s.len(), 12);
}
"####;
        let stripped = strip_comments_and_strings(src, CommentStyle::CStyle);
        assert!(stripped.contains("assert_eq!"));
        assert_eq!(stripped.bytes().filter(|&b| b == b'{').count(), 1);
        assert_eq!(stripped.bytes().filter(|&b| b == b'}').count(), 1);
    }

    #[test]
    fn count_identifiers_tracks_hyphenated_powershell_and_preserves_subtraction() {
        let src = r#"
function Set-AdminPassword {
    Get-DiagnosticError
    Get-VirtualDisplayDriverRequired
}
Set-AdminPassword -Force
let diff = a-b;
let prev = x-1;
"#;
        let mut counts = HashMap::new();
        count_identifiers(src, &mut counts);
        assert_eq!(counts.get("Set-AdminPassword").copied(), Some(2));
        assert_eq!(counts.get("Get-DiagnosticError").copied(), Some(1));
        assert_eq!(
            counts.get("Get-VirtualDisplayDriverRequired").copied(),
            Some(1)
        );
        assert_eq!(counts.get("Set").copied(), Some(2));
        assert_eq!(counts.get("AdminPassword").copied(), Some(2));
        assert_eq!(counts.get("a").copied(), Some(1));
        assert_eq!(counts.get("b").copied(), Some(1));
        assert_eq!(counts.get("x").copied(), Some(1));
        assert_eq!(counts.get("x-1").copied(), None);
    }

    #[test]
    fn swift_testing_inline_and_multiline_test_annotations() {
        let cfg = crate::config::Config::default();
        let registry = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let lang = registry
            .for_path(std::path::Path::new("Tests/LinkTests.swift"))
            .unwrap();
        let src = r#"
import Testing
import Foundation

struct LinkTests {
    @Test func allowsFragmentLinks() {
        let target = URL(fileURLWithPath: "/tmp/guide.md")
        #expect(target.path == "/tmp/guide.md")
    }

    @Test("handles query params") func allowsQueryLinks() async throws {
        let target = URL(fileURLWithPath: "/tmp/query.md")
        #expect(target.lastPathComponent == "query.md")
    }

    @Test(.tags(.links)) private func taggedLinks() {
        #require(1 + 1 == 2)
    }

    @Test(.disabled("wip")) func skippedLink() {
        let target = URL(fileURLWithPath: "/tmp/skip.md")
    }

    @Test
    func multilineAttr() {
        let target = URL(fileURLWithPath: "/tmp/multi.md")
        #expect(target.isFileURL)
    }

    @Test("with description")
    func multilineDesc() async throws {
        #expect(2 * 2 == 4)
    }
}
"#;
        let tests = extract_tests(src, lang);
        let names: Vec<&str> = tests.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "allowsFragmentLinks",
                "allowsQueryLinks",
                "taggedLinks",
                "skippedLink",
                "multilineAttr",
                "multilineDesc",
            ],
            "unexpected Swift tests extracted: {tests:?}"
        );
        assert!(tests[0].has_assertion);
        assert!(tests[1].has_assertion);
        assert!(tests[2].has_assertion);
        assert!(tests[3].skipped);
        assert!(tests[4].has_assertion);
        assert!(tests[5].has_assertion);

        // Pending @Test must never attach to a non-function call like `let x = URL(...)`
        let orphan = "@Test\nlet target = URL(fileURLWithPath: \"/tmp/orphan.md\")\n";
        assert!(extract_tests(orphan, lang).is_empty());
    }

    #[test]
    fn bash_heredoc_and_escaped_backticks_preserve_following_calls() {
        let src = concat!(
            "repair_plan() {\n",
            "  echo ok\n",
            "}\n",
            "cat <<SQL\n",
            "\\`supabase migration repair --status applied 20240101\\`\n",
            "SELECT 1;\n",
            "SQL\n",
            "repair_plan\n",
            "cat <<-EOF | header_fn\n",
            "\tindented body\n",
            "\tEOF\n",
            "after_tab_heredoc\n",
            "cat <<'QUOTED'\n",
            "don't break on `backticks` or \"quotes\n",
            "QUOTED\n",
            "after_quoted_heredoc\n",
            "echo \\`standalone_escaped\\`\n",
            "after_escaped_backtick\n",
            "grep x <<<HERE\n",
            "after_herestring\n",
            "HERE\n",
        );
        let stripped = strip_comments_and_strings(src, CommentStyle::Hash);
        assert_eq!(src.lines().count(), stripped.lines().count());
        let mut counts = HashMap::new();
        count_identifiers(&stripped, &mut counts);
        assert_eq!(counts.get("repair_plan").copied(), Some(2));
        assert_eq!(counts.get("supabase").copied(), None);
        assert_eq!(counts.get("header_fn").copied(), Some(1));
        assert_eq!(counts.get("after_tab_heredoc").copied(), Some(1));
        assert_eq!(counts.get("after_quoted_heredoc").copied(), Some(1));
        assert_eq!(counts.get("after_escaped_backtick").copied(), Some(1));
        assert_eq!(counts.get("after_herestring").copied(), Some(1));
    }

    #[test]
    fn python_left_shift_and_ruby_append_are_not_heredocs() {
        let py = "def shift(mask, bits):\n    x = 1 << mask\n    y = 1<<bits\n    return x + y\n";
        let py_stripped = strip_comments_and_strings(py, CommentStyle::Hash);
        let mut py_counts = HashMap::new();
        count_identifiers(&py_stripped, &mut py_counts);
        assert_eq!(py_counts.get("mask").copied(), Some(2));
        assert_eq!(py_counts.get("bits").copied(), Some(2));
        assert_eq!(py_counts.get("x").copied(), Some(2));
        assert_eq!(py_counts.get("y").copied(), Some(2));

        let rb = "def build\n  arr = []\n  arr << \"end\"\n  helper_call\nend\n";
        let rb_stripped = strip_comments_and_strings(rb, CommentStyle::Hash);
        let mut rb_counts = HashMap::new();
        count_identifiers(&rb_stripped, &mut rb_counts);
        assert_eq!(rb_counts.get("helper_call").copied(), Some(1));
    }

    #[test]
    fn bash_nested_command_substitution_in_double_quotes_preserves_calls() {
        let src = r#"
project_root() {
  git rev-parse --show-toplevel
}
PROJECT_ROOT="$(cd "$DIR" && realpath "$(project_root)")"
echo "\$(escaped_call)"
"#;
        let stripped = strip_comments_and_strings(src, CommentStyle::Hash);
        let mut counts = HashMap::new();
        count_identifiers(&stripped, &mut counts);
        assert_eq!(counts.get("project_root").copied(), Some(2));
        assert_eq!(counts.get("escaped_call").copied(), None);
    }

    #[test]
    fn powershell_herestring_with_backticks_preserves_following_calls() {
        let src = concat!(
            "function Write-SamplerError { param($e) }\n",
            "$command = @\"\n",
            "`$ErrorActionPreference = 'Stop'\n",
            "@{ type = `$_.Exception }\n",
            "\"@\n",
            "Write-SamplerError $err\n",
        );
        let stripped = strip_comments_and_strings(src, CommentStyle::Hash);
        assert_eq!(src.lines().count(), stripped.lines().count());
        let mut counts = HashMap::new();
        count_identifiers(&stripped, &mut counts);
        assert_eq!(counts.get("Write-SamplerError").copied(), Some(2));
    }

    #[test]
    fn code_review_edge_cases_swift_backtick_spaced_heredoc_and_ruby_unspaced() {
        let cfg = crate::config::Config::default();
        let reg = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let swift = reg
            .for_path(std::path::Path::new("Tests/BacktickTests.swift"))
            .unwrap();
        let swift_src = "@Test func `handles backtick names`() {\n    #expect(1 == 1)\n}\n";
        let tests = extract_tests(swift_src, swift);
        assert_eq!(tests.len(), 1);
        assert_eq!(tests[0].name, "handles backtick names");

        // Spaced Bash heredoc works, while unspaced Ruby `arr<<"end"` and Python `1<<mask` do not blank code.
        let bash = "cat << 'SQL'\n\\`ignored\\`\nSQL\nkept_call\n";
        let bash_s = strip_comments_and_strings(bash, CommentStyle::Hash);
        let mut bc = HashMap::new();
        count_identifiers(&bash_s, &mut bc);
        assert_eq!(bc.get("kept_call").copied(), Some(1));
        assert_eq!(bc.get("ignored").copied(), None);

        let rb = "def f(arr)\n  arr<<\"end\"\n  kept_rb\nend\n";
        let rb_s = strip_comments_and_strings(rb, CommentStyle::Hash);
        let mut rc = HashMap::new();
        count_identifiers(&rb_s, &mut rc);
        assert_eq!(rc.get("kept_rb").copied(), Some(1));

        let py = "def f(mask):\n    v = 1<<mask\n    kept_py(v)\n    \"\"\"\nmask\n    \"\"\"\n";
        let py_s = strip_comments_and_strings(py, CommentStyle::Hash);
        let mut pc = HashMap::new();
        count_identifiers(&py_s, &mut pc);
        assert_eq!(pc.get("kept_py").copied(), Some(1));
    }
}
