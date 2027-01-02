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
    strip_inner(src, style, false, false, false)
}

/// Like [`strip_comments`], using language-specific triple-quote escaping (Java/Swift).
pub fn strip_comments_lang(src: &str, lang: &LanguageSpec) -> String {
    strip_inner(src, lang.comment_style, false, false, escape_triple(lang))
}

/// Strips comments AND string literal contents while preserving exact line numbers.
/// Preserves identifiers inside quoted strings on annotation/attribute lines (e.g.
/// `#[serde(default = "fn_name")]`, `@MethodSource("fn_name")`) when counting references.
pub fn strip_comments_and_strings(src: &str, style: CommentStyle) -> String {
    strip_inner(src, style, true, false, false)
}

/// Like [`strip_comments_and_strings`], using language-specific triple-quote escaping (Java/Swift).
pub fn strip_comments_and_strings_lang(src: &str, lang: &LanguageSpec) -> String {
    strip_inner(src, lang.comment_style, true, false, escape_triple(lang))
}

fn escape_triple(lang: &LanguageSpec) -> bool {
    matches!(lang.id.as_str(), "java" | "swift")
}

/// Like `strip_comments_and_strings`, but keeps quoted tokens on annotation/attribute lines
/// and HCL/Terraform `variable "..."` declarations so framework string-hooked functions
/// (Serde defaults, JUnit `@MethodSource`, Spring `@Qualifier`) are counted as referenced.
pub fn strip_for_references(src: &str, style: CommentStyle) -> String {
    strip_for_references_ex(src, style, false, false)
}

/// Same as [`strip_for_references`], but preserves Python f-string interpolations
/// when `python_fstrings` is true. Other Hash-comment languages treat `f"..."` as a call.
pub fn strip_for_references_lang(src: &str, lang: &LanguageSpec) -> String {
    strip_for_references_ex(
        src,
        lang.comment_style,
        lang.id == "python",
        escape_triple(lang),
    )
}

fn strip_for_references_ex(
    src: &str,
    style: CommentStyle,
    python_fstrings: bool,
    escape_triple: bool,
) -> String {
    let no_comments = strip_inner(src, style, false, python_fstrings, escape_triple);
    let stripped = strip_inner(src, style, true, python_fstrings, escape_triple);
    let mut out = String::with_capacity(stripped.len());
    for (nc, st) in no_comments.lines().zip(stripped.lines()) {
        let leading_ws = st.len() - st.trim_start().len();
        let t = &st[leading_ws..];
        if t.starts_with("variable ")
            || t.starts_with("module ")
            || (t.starts_with('[') && t.trim_end().ends_with(']'))
        {
            out.push_str(nc);
        } else {
            match scan_annotation_prefix(t) {
                AttrScan::Unclosed => out.push_str(nc),
                AttrScan::Complete(end) => {
                    let split = leading_ws + end;
                    if nc.len() == st.len() && nc.is_char_boundary(split) {
                        out.push_str(&nc[..split]);
                        out.push_str(&st[split..]);
                    } else {
                        out.push_str(st);
                    }
                }
                AttrScan::Invalid => out.push_str(st),
            }
        }
        out.push('\n');
    }
    out
}

fn strip_inner(
    src: &str,
    style: CommentStyle,
    blank_strings: bool,
    python_fstrings: bool,
    escape_triple: bool,
) -> String {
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
        if matches!(
            style,
            CommentStyle::CStyle | CommentStyle::Go | CommentStyle::Php | CommentStyle::Hcl
        ) && b == b'/'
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
            CommentStyle::CStyle
                | CommentStyle::Go
                | CommentStyle::Php
                | CommentStyle::Hcl
                | CommentStyle::Sql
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
        if (matches!(style, CommentStyle::Hash | CommentStyle::Hcl) && b == b'#')
            || (style == CommentStyle::Php && b == b'#' && next != b'[')
        {
            while i < len && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        // PHP heredoc / nowdoc: <<<EOF, <<<'NOWDOC', <<<"HEREDOC"
        if style == CommentStyle::Php
            && pending_heredoc.is_none()
            && b == b'<'
            && next == b'<'
            && bytes.get(i + 2) == Some(&b'<')
            && let Some(hd) = parse_php_heredoc(bytes, i)
        {
            if blank_strings {
                out.extend_from_slice(b"<<<");
                out.resize(out.len() + (hd.tok_end - i - 3), b' ');
            } else {
                out.extend_from_slice(&bytes[i..hd.tok_end]);
            }
            pending_heredoc = Some(hd);
            i = hd.tok_end;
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

        // Triple-quoted strings: Python """ / ''' and C-style (Java text blocks, Kotlin/C#/Swift raw strings) """
        // shortcut: closes on first """ run (plus trailing quotes); handle 4+-quote C# delimiters if reported.
        let is_triple = (style == CommentStyle::Hash && (b == b'"' || b == b'\''))
            || (style == CommentStyle::CStyle && b == b'"');
        if is_triple && i + 2 < len && bytes[i + 1] == b && bytes[i + 2] == b {
            let q = b;
            let fstring = python_fstrings && python_fstring_at(bytes, i);
            for _ in 0..3 {
                out.push(if blank_strings { b' ' } else { q });
            }
            i += 3;
            while i < len {
                if (style == CommentStyle::Hash || escape_triple)
                    && bytes[i] == b'\\'
                    && i + 1 < len
                {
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
                    if style == CommentStyle::CStyle {
                        while i < len && bytes[i] == q {
                            out.push(if blank_strings { b' ' } else { q });
                            i += 1;
                        }
                    }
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
                // PHP single- and double-quoted strings may span multiple lines.
                if c == b'\n' && style != CommentStyle::Php {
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
    let no_comments = strip_comments_lang(src, lang);
    let stripped = strip_comments_and_strings_lang(src, lang);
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
    // Only Terraform declares symbols inside quoted strings (`variable "name"`).
    // Blank strings for all other languages so quoted `)`/`]`/`{` inside annotations
    // cannot break annotation balancing or brace depth.
    let stripped = if lang.id == "terraform" {
        strip_for_references_lang(src, lang)
    } else {
        strip_comments_and_strings_lang(src, lang)
    };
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
    let mut swift_blocks: Vec<SwiftBlock> = Vec::new();
    let mut class_is_entrypoint = false;
    let mut class_brace_depth: i32 = 0;
    let mut brace_depth: i32 = 0;

    let is_rust_lib = lang.id == "rust" && (rel_path.ends_with("lib.rs") || rel_path.contains("/src/"));
    let is_go_lib_pkg = lang.id == "go" && !is_go_internal_or_main(rel_path, &st_lines);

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
            && (pending_annotations.iter().any(|a| a.contains("cfg(test)"))
                || trimmed.contains("cfg(test)"))
            && trimmed.contains("mod ")
            && !trimmed.ends_with(';')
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

        // Track Swift protocols, conformance extensions (`extension Type: Proto`),
        // and types conforming to `*Delegate` / `*DataSource` protocols (single- or multi-line).
        if lang.id == "swift"
            && let Some(header) = read_swift_block_header(&st_lines, idx)
        {
            if header.starts_with("protocol ") {
                in_trait_or_interface = true;
                trait_brace_depth = brace_depth;
            } else if let Some(kind) = classify_swift_block(&header) {
                swift_blocks.push(SwiftBlock {
                    kind,
                    open_depth: brace_depth,
                });
            }
        }

        // Track framework-annotated classes (e.g. @RestController, @Configuration, [ApiController])
        if trimmed.contains("class ")
            && (pending_annotations.iter().any(|a| lang.is_entrypoint_annotation(a))
                || lang.is_entrypoint_annotation(trimmed))
        {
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

        if let Some(name) = match_fn_decl(line, lang) {
            let skip = (lang.id == "bash" && !bash_decl_looks_complete(&st_lines, idx, trimmed))
                || lang.keywords.contains(&name)
                // Skip Python dunder methods (__init__, __repr__, etc.) and PHP magic methods (__construct, __debugInfo, etc.)
                || (lang.id == "python" && name.starts_with("__") && name.ends_with("__"))
                || (lang.id == "php" && name.starts_with("__"))
                // Skip interface/trait declarations and Rust trait impl methods
                || in_trait_or_interface
                || in_impl_trait;
            if !skip {
                // Skip JS/TS/Java/Kotlin `override` methods (invoked via polymorphism)
                let is_override = trimmed.starts_with("override ")
                    || trimmed.contains(" override ");
                // Exported functions in JS/TS `export default` or Rust `pub fn` in lib.rs
                let is_lib_export = (lang.id == "typescript" || lang.id == "javascript")
                    && trimmed.starts_with("export default ");
                let is_rust_pub_lib = is_rust_lib
                    && rel_path.ends_with("lib.rs")
                    && trimmed.starts_with("pub ");
                // Go exported functions/methods in non-main, non-internal, non-cmd packages are library APIs.
                let is_go_lib_export = is_go_lib_pkg
                    && name.as_bytes().first().is_some_and(u8::is_ascii_uppercase);
                let is_python_framework_hook = lang.id == "python"
                    && (python_clean_method(line, &name)
                        || python_admin_hook(rel_path, &name)
                        || ((name == "upgrade" || name == "downgrade")
                            && (rel_path.contains("alembic/")
                                || rel_path.contains("migrations/"))));
                let is_swift_conformance_method = lang.id == "swift"
                    && !is_swift_private_decl(trimmed)
                    && swift_blocks.last().is_some_and(|block| {
                        brace_depth == block.open_depth + 1
                            && match &block.kind {
                                SwiftBlockKind::ConformanceExtension => true,
                                SwiftBlockKind::DelegateType(protos) => {
                                    swift_matches_delegate(&name, &st_lines, idx, protos)
                                }
                            }
                    });
                let is_entrypoint = is_entry_ann
                    || is_override
                    || is_lib_export
                    || is_rust_pub_lib
                    || is_go_lib_export
                    || is_sql_entrypoint
                    || is_python_framework_hook
                    || is_swift_conformance_method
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
        if close_braces > 0 {
            while swift_blocks
                .last()
                .is_some_and(|block| brace_depth <= block.open_depth)
            {
                swift_blocks.pop();
            }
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

fn is_go_internal_or_main(rel_path: &str, st_lines: &[&str]) -> bool {
    let norm = rel_path.replace('\\', "/");
    let in_private_dir = norm
        .rsplit_once('/')
        .is_some_and(|(dir, _)| dir.split('/').any(|s| s == "cmd" || s == "internal"));
    in_private_dir
        || st_lines.iter().find_map(|l| {
            let mut parts = l.split_whitespace();
            (parts.next() == Some("package"))
                .then(|| parts.next().unwrap_or("").trim_end_matches(';'))
        }) == Some("main")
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
    let stripped = strip_comments_lang(&joined, lang);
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
    let stripped = strip_comments_and_strings_lang(src, lang);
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
        let mut helper_name = match_fn_decl(line, lang);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrScan {
    Complete(usize),
    Unclosed,
    Invalid,
}

fn match_fn_decl(line: &str, lang: &LanguageSpec) -> Option<String> {
    let target = if lang.id == "swift" {
        strip_swift_decl_prefix(line.trim())
    } else {
        line
    };
    lang.fn_decl_matchers.iter().find_map(|re| {
        re.captures(target)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().to_string())
    })
}

/// Advances past a balanced `open`..`close` pair starting at `bytes[start] == open`.
/// Returns `None` if the delimiter is left open at end-of-line (multi-line construct).
fn skip_balanced(bytes: &[u8], start: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 1i32;
    let mut i = start + 1;
    while i < bytes.len() && depth > 0 {
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
        }
        i += 1;
    }
    (depth == 0).then_some(i)
}

/// Scans one `@Ident` annotation plus chained `.Ident`, `:Ident`, `(...)`, or `[...]` suffixes.
fn scan_at_annotation(bytes: &[u8], start: usize) -> AttrScan {
    if bytes.get(start) != Some(&b'@') {
        return AttrScan::Invalid;
    }
    let mut i = start + 1;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i == start + 1 {
        return AttrScan::Invalid;
    }
    while i < bytes.len() {
        if matches!(bytes[i], b'(' | b'[') {
            let close = if bytes[i] == b'(' { b')' } else { b']' };
            match skip_balanced(bytes, i, bytes[i], close) {
                Some(next) => i = next,
                None => return AttrScan::Unclosed,
            }
        } else if matches!(bytes[i], b'.' | b':')
            && bytes
                .get(i + 1)
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            i += 2;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
        } else {
            break;
        }
    }
    AttrScan::Complete(i)
}

/// Scans one or more leading `@...` or `#[...]` annotations on a line.
fn scan_annotation_prefix(trimmed: &str) -> AttrScan {
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    let mut saw = false;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r') {
            i += 1;
        }
        let next = if bytes.get(i) == Some(&b'@') {
            scan_at_annotation(bytes, i)
        } else if bytes.get(i..i + 2) == Some(b"#[") {
            match skip_balanced(bytes, i + 1, b'[', b']') {
                Some(end) => AttrScan::Complete(end),
                None => AttrScan::Unclosed,
            }
        } else {
            break;
        };
        match next {
            AttrScan::Complete(end) => {
                saw = true;
                i = end;
            }
            AttrScan::Unclosed => return AttrScan::Unclosed,
            AttrScan::Invalid => break,
        }
    }
    if saw {
        AttrScan::Complete(i)
    } else {
        AttrScan::Invalid
    }
}

/// Returns true only when `trimmed` consists solely of standalone annotation/attribute
/// syntax (or opens an unclosed multi-line annotation), so inline-annotated declarations
/// like `@MainActor final class Foo {`, `@Test func bar()`, or `#[inline] fn baz()`
/// are still parsed for declarations and brace depth.
fn is_annotation_line(trimmed: &str) -> bool {
    match scan_annotation_prefix(trimmed) {
        AttrScan::Complete(end) => trimmed[end..].trim().is_empty(),
        AttrScan::Unclosed => true,
        AttrScan::Invalid => trimmed.starts_with('[') && trimmed.ends_with(']'),
    }
}

struct SwiftBlock {
    kind: SwiftBlockKind,
    open_depth: i32,
}

enum SwiftBlockKind {
    ConformanceExtension,
    DelegateType(Vec<SwiftDelegateProto>),
}

struct SwiftDelegateProto {
    base: String,
    stems: Vec<String>,
}

fn leading_upper_run(s: &str) -> usize {
    s.bytes().take_while(|b| b.is_ascii_uppercase()).count()
}

fn lower_camel(s: &str) -> String {
    let upper = leading_upper_run(s);
    let lower_len = if upper <= 1 || upper == s.len() {
        upper
    } else {
        upper - 1
    };
    format!("{}{}", s[..lower_len].to_ascii_lowercase(), &s[lower_len..])
}

impl SwiftDelegateProto {
    fn from_protocol_name(proto: &str) -> Option<Self> {
        let base = proto
            .strip_suffix("Delegate")
            .or_else(|| proto.strip_suffix("DataSource"))
            .or_else(|| {
                ["Delegate", "DataSource"].into_iter().find_map(|kw| {
                    let (head, tail) = proto.split_once(kw)?;
                    let upper = leading_upper_run(head);
                    (upper >= 3
                        && upper < head.len()
                        && tail.as_bytes().first().is_some_and(u8::is_ascii_uppercase))
                    .then_some(head)
                })
            })?;
        if base.is_empty() {
            return None;
        }
        let mut stems = vec![lower_camel(base)];
        // Apple ObjC delegate protocols carry a 2-letter prefix (`CL`, `NS`, `UI`, `CB`, ...)
        // or 3-letter prefix (`XML`, `URL`) that callbacks omit (`CLLocationManagerDelegate` -> `locationManager`).
        let upper = leading_upper_run(base);
        if upper >= 3 && upper < base.len() {
            let prefix_len = upper - 1;
            let remainder = &base[prefix_len..];
            if prefix_len == 2 || (prefix_len == 3 && remainder.len() >= 6) {
                let stripped = lower_camel(remainder);
                if !stems.contains(&stripped) {
                    stems.push(stripped);
                }
            }
        }
        Some(Self {
            base: base.to_string(),
            stems,
        })
    }
}

fn strip_swift_decl_prefix(trimmed: &str) -> &str {
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r') {
            i += 1;
        }
        if let AttrScan::Complete(next) = scan_at_annotation(bytes, i)
            && next < bytes.len()
            && matches!(bytes[next], b' ' | b'\t')
        {
            i = next;
            continue;
        }
        let end = bytes[i..]
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
            .count()
            + i;
        if end < bytes.len()
            && matches!(bytes[end], b' ' | b'\t')
            && matches!(
                &trimmed[i..end],
                "public"
                    | "internal"
                    | "package"
                    | "private"
                    | "fileprivate"
                    | "open"
                    | "final"
                    | "nonisolated"
                    | "indirect"
                    | "distributed"
            )
        {
            i = end;
            continue;
        }
        break;
    }
    &trimmed[i..]
}

fn read_swift_block_header(st_lines: &[&str], idx: usize) -> Option<String> {
    let first = strip_swift_decl_prefix(st_lines[idx].trim());
    let kw = ["protocol ", "extension ", "class ", "struct ", "actor ", "enum "]
        .into_iter()
        .find(|k| first.starts_with(k))?;

    let after_kw = first[kw.len()..].trim_start();
    if !after_kw
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || matches!(*b, b'_' | b'`' | b'[' | b'('))
    {
        return None;
    }
    if kw == "class " {
        let first_end = if let Some(rest) = after_kw.strip_prefix('`') {
            rest.find('`').map_or(0, |p| p + 2)
        } else {
            after_kw
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count()
        };
        let first_word = &after_kw[..first_end];
        let tail = after_kw[first_end..].trim_start();
        let valid_type_tail = tail.is_empty()
            || tail.starts_with(':')
            || tail.starts_with('<')
            || tail.starts_with('{')
            || tail.starts_with("where ")
            || tail.starts_with("where\t");
        if matches!(first_word, "func" | "var" | "let" | "subscript" | "init") || !valid_type_tail {
            return None;
        }
    }

    if first.contains('{') {
        return Some(first.to_string());
    }
    let mut header = first.to_string();
    for next in &st_lines[(idx + 1)..(idx + 12).min(st_lines.len())] {
        let t = next.trim();
        if t.is_empty() {
            continue;
        }
        if t.contains(';') || t.starts_with("func ") {
            return None;
        }
        header.push(' ');
        header.push_str(t);
        if t.contains('{') {
            return Some(header);
        }
    }
    None
}

fn parse_swift_conformances(header: &str) -> Option<Vec<String>> {
    let after_kw = ["extension ", "class ", "struct ", "actor ", "enum "]
        .into_iter()
        .find_map(|k| header.strip_prefix(k))?;
    let bytes = after_kw.as_bytes();
    let mut depth = 0i32;
    let mut colon = None;
    let mut end = bytes.len();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'{' => {
                end = i;
                break;
            }
            b'[' | b'<' | b'(' => depth += 1,
            b']' | b'>' | b')' => depth = (depth - 1).max(0),
            b':' if depth == 0 && colon.is_none() => colon = Some(i),
            b'w' if depth == 0
                && bytes[i..].starts_with(b"where")
                && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
                && bytes
                    .get(i + 5)
                    .is_none_or(|n| !n.is_ascii_alphanumeric() && *n != b'_') =>
            {
                end = i;
                break;
            }
            _ => {}
        }
    }

    let list = &after_kw[colon? + 1..end];
    let mut out = Vec::new();
    let mut start = 0;
    depth = 0;
    for (i, b) in list.bytes().enumerate() {
        match b {
            b'[' | b'<' | b'(' => depth += 1,
            b']' | b'>' | b')' => depth = (depth - 1).max(0),
            b',' | b'&' if depth == 0 => {
                if let Some(name) = extract_swift_protocol_name(&list[start..i]) {
                    out.push(name);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if let Some(name) = extract_swift_protocol_name(&list[start..]) {
        out.push(name);
    }
    (!out.is_empty()).then_some(out)
}

fn extract_swift_protocol_name(raw: &str) -> Option<String> {
    let mut rest = strip_swift_decl_prefix(raw.trim());
    for kw in ["any ", "some "] {
        if let Some(r) = rest.strip_prefix(kw) {
            rest = r.trim_start();
        }
    }
    let ident = rest
        .split(['<', '(', '&', ' ', '\t'])
        .next()
        .unwrap_or("")
        .rsplit('.')
        .next()
        .unwrap_or("");
    (!ident.is_empty() && ident.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .then(|| ident.to_string())
}

fn classify_swift_block(header: &str) -> Option<SwiftBlockKind> {
    let conformances = parse_swift_conformances(header)?;
    if header.starts_with("extension ") {
        return Some(SwiftBlockKind::ConformanceExtension);
    }
    let delegates: Vec<SwiftDelegateProto> = conformances
        .iter()
        .filter_map(|p| SwiftDelegateProto::from_protocol_name(p))
        .collect();
    (!delegates.is_empty()).then_some(SwiftBlockKind::DelegateType(delegates))
}

fn starts_with_camel_prefix(text: &str, prefix: &str) -> bool {
    text.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.as_bytes()[0].is_ascii_uppercase())
}

fn read_swift_signature(st_lines: &[&str], idx: usize) -> String {
    let mut sig = strip_swift_decl_prefix(st_lines[idx].trim()).to_string();
    let mut depth = paren_delta(&sig);
    for next in &st_lines[(idx + 1)..(idx + 8).min(st_lines.len())] {
        if depth <= 0 {
            break;
        }
        let t = next.trim();
        if !t.is_empty() {
            sig.push(' ');
            sig.push_str(t);
            depth += paren_delta(t);
        }
    }
    sig
}

fn swift_params_mention_type(sig: &str, base: &str) -> bool {
    let Some(open) = sig.find('(') else {
        return false;
    };
    let close = skip_balanced(sig.as_bytes(), open, b'(', b')').map_or(sig.len(), |end| end - 1);
    let params = &sig[open + 1..close];
    params.match_indices(base).any(|(pos, _)| {
        let before = &params[..pos];
        let after_colon = before.rfind(':').is_some_and(|c| !before[c + 1..].contains(','));
        let before_ok = pos == 0
            || (!params.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && params.as_bytes()[pos - 1] != b'_');
        let after_ok = params.as_bytes().get(pos + base.len()).is_none_or(|&n| {
            n.is_ascii_uppercase() || (!n.is_ascii_alphanumeric() && n != b'_')
        });
        after_colon && before_ok && after_ok
    })
}

fn swift_matches_delegate(
    name: &str,
    st_lines: &[&str],
    idx: usize,
    protos: &[SwiftDelegateProto],
) -> bool {
    let name_match = protos.iter().any(|proto| {
        proto.stems.iter().any(|stem| {
            starts_with_camel_prefix(name, stem)
                || (name.bytes().any(|b| b.is_ascii_uppercase())
                    && starts_with_camel_prefix(stem, name))
        }) || (name.len() > proto.base.len()
            && name.ends_with(&proto.base)
            && proto.base.as_bytes()[0].is_ascii_uppercase())
    });
    if name_match {
        return true;
    }
    // Cocoa callbacks whose name omits the stem still take the delegating type in their parameters
    // (e.g. `webView(_:didFinish navigation: WKNavigation!)`, `numberOfRows(in tableView: NSTableView)`).
    let sig = read_swift_signature(st_lines, idx);
    protos
        .iter()
        .any(|proto| swift_params_mention_type(&sig, &proto.base))
}

fn is_swift_private_decl(trimmed: &str) -> bool {
    trimmed
        .split_whitespace()
        .take_while(|&tok| tok != "func")
        .any(|tok| tok == "private" || tok == "fileprivate")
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
    let trimmed = match scan_annotation_prefix(trimmed) {
        AttrScan::Complete(end) => trimmed[end..].trim_start(),
        _ => trimmed,
    };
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

fn parse_php_heredoc(bytes: &[u8], start: usize) -> Option<HeredocSpan> {
    let len = bytes.len();
    let mut j = start + 3;
    while j < len && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    let quote = match bytes.get(j) {
        Some(&q @ (b'\'' | b'"')) => {
            j += 1;
            Some(q)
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
    if let Some(q) = quote {
        if bytes.get(j) != Some(&q) {
            return None;
        }
        j += 1;
    }
    let tok_end = j;
    if bytes.get(tok_end) == Some(&b'\r') {
        j += 1;
    }
    if bytes.get(j) != Some(&b'\n') {
        return None;
    }
    let nl = j;
    let mut pos = nl + 1;
    while pos < len {
        let line_end = bytes[pos..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(len, |p| pos + p);
        let mut lead = pos;
        while lead < line_end && matches!(bytes[lead], b' ' | b'\t') {
            lead += 1;
        }
        let rest = &bytes[lead..line_end];
        if rest.starts_with(delim)
            && rest
                .get(delim.len())
                .is_none_or(|c| !c.is_ascii_alphanumeric() && *c != b'_')
        {
            return Some(HeredocSpan {
                tok_end,
                nl,
                end: lead + delim.len(),
            });
        }
        pos = if line_end < len { line_end + 1 } else { len };
    }
    None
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

    #[test]
    fn swift_protocol_and_conformance_extension_entrypoints() {
        let cfg = crate::config::Config::default();
        let reg = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let swift = reg
            .for_path(std::path::Path::new("Sources/App/LocationMonitor.swift"))
            .unwrap();
        let src = r#"import CoreBluetooth
import CoreLocation
import Foundation
import MetalKit
import WebKit

protocol CustomDelegate:
    AnyObject
{
    var active: Bool { get }
    func didFinishCustomWork()
}

@objc protocol LegacyDelegate {
    func handleLegacyEvent()
}

@MainActor final class InlineMonitor:
    NSObject,
    CLLocationManagerDelegate,
    CBCentralManagerDelegate
{
    struct Inner {
        func deadInnerClassHelper() {}
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {}
    nonisolated func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {}
    func centralManagerDidUpdateState(_ central: CBCentralManager) {}
    private func deadPrivateInDelegateClass(_ manager: CLLocationManager) {}
    func deadClassHelper() {}
}

final class MultiFrameworkDelegate: NSObject, URLSessionDataDelegate, WKNavigationDelegate, NSTableViewDataSource, MTKViewDelegate, UICollectionViewDelegateFlowLayout {
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {}
    @available(macOS 14.0, *) func webView(
        _ webView: WKWebView,
        didFinish navigation: WKNavigation!
    ) {
        func deadLocalFuncInDelegate() {}
    }
    @available(macOS 14.0, *) func numberOfRows(in tableView: NSTableView) -> Int { 0 }
    func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {}
    func collectionView(_ cv: UICollectionView, layout: UICollectionViewLayout, sizeForItemAt indexPath: IndexPath) -> CGSize { .zero }
    func viewProfile() {}
}

final class ComposedDelegate: NSObject, Sendable & CLLocationManagerDelegate, UITableViewDataSourcePrefetching {
    nonisolated func locationManagerDidPauseLocationUpdates(_ manager: CLLocationManager) {}
    func tableView(_ tableView: UITableView, prefetchRowsAt indexPaths: [IndexPath]) {}
    class dynamic var activeDelegate: CLLocationManagerDelegate { fatalError() }
    func deadComposedHelper() {}
}

final class SubclassNotDelegate: AppDelegateBase {
    func appDeadHelper() {}
}

@available(macOS 14.0, *) func deadAvailSameLine() {}
@inline(__always) func deadInlineAlwaysSameLine() {}

final class ExtMonitor: NSObject {}

extension ExtMonitor
    : CoreLocation.CLLocationManagerDelegate
{
    struct Nested {
        func deadNestedHelper() {}
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {}
    nonisolated func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {}
    private func deadPrivateHelper() {}
    fileprivate func deadFileprivateHelper() {}
}

@MainActor extension ExtMonitor: URLSessionDelegate {
    func urlSession(_ session: URLSession, didBecomeInvalidWithError error: Error?) {}
}

extension ExtMonitor: Equatable {}

extension ExtMonitor {
    func deadPlainExtensionHelper() {}
}

extension Array where Element: Equatable {
    func deadWhereExtensionHelper() {}
}

extension [String: Int] {
    func deadDictExtensionHelper() {}
}
"#;
        let syms = extract_symbols_in(None, src, swift, "Sources/App/LocationMonitor.swift");
        let by_name = |name: &str| -> Vec<&DeclaredSymbol> {
            syms.iter().filter(|s| s.name == name).collect()
        };

        // Protocol signatures (single- or multi-line) are abstract declarations, not dead code.
        assert!(by_name("didFinishCustomWork").is_empty(), "protocol method leaked: {syms:?}");
        assert!(by_name("handleLegacyEvent").is_empty(), "@objc protocol method leaked: {syms:?}");

        // Delegate callbacks on conforming types & conformance extensions are entrypoints
        // with zero per-framework hardcoding.
        let auth_syms = by_name("locationManagerDidChangeAuthorization");
        assert_eq!(auth_syms.len(), 2, "expected both auth callbacks: {syms:?}");
        assert!(auth_syms.iter().all(|s| s.is_entrypoint), "{auth_syms:?}");

        let lm_syms = by_name("locationManager");
        assert_eq!(lm_syms.len(), 2, "expected both locationManager callbacks: {syms:?}");
        assert!(lm_syms.iter().all(|s| s.is_entrypoint), "{lm_syms:?}");

        for expected_entry in [
            "centralManagerDidUpdateState",
            "urlSession",
            "webView",
            "numberOfRows",
            "mtkView",
            "collectionView",
            "locationManagerDidPauseLocationUpdates",
            "tableView",
        ] {
            let found = by_name(expected_entry);
            assert!(!found.is_empty(), "missing {expected_entry}: {syms:?}");
            assert!(
                found.iter().all(|s| s.is_entrypoint),
                "{expected_entry} must be marked entrypoint: {found:?}"
            );
        }

        // Real dead helpers (including `viewProfile` on MTKViewDelegate and private helpers)
        // must stay non-entrypoint.
        for dead in [
            "deadInnerClassHelper",
            "deadPrivateInDelegateClass",
            "deadClassHelper",
            "deadLocalFuncInDelegate",
            "deadComposedHelper",
            "viewProfile",
            "appDeadHelper",
            "deadAvailSameLine",
            "deadInlineAlwaysSameLine",
            "deadNestedHelper",
            "deadPrivateHelper",
            "deadFileprivateHelper",
            "deadPlainExtensionHelper",
            "deadWhereExtensionHelper",
            "deadDictExtensionHelper",
        ] {
            let found = by_name(dead);
            assert_eq!(found.len(), 1, "missing expected symbol {dead}: {syms:?}");
            assert!(
                !found[0].is_entrypoint,
                "{dead} must not be marked entrypoint: {:?}",
                found[0]
            );
        }
    }

    #[test]
    fn annotation_prefix_preserves_refs_handles_quoted_delims_and_non_swift_paths() {
        let cfg = crate::config::Config::default();
        let reg = crate::lang::LanguageRegistry::build(&cfg).unwrap();

        // 1. Quoted `)` / `]` / `{` inside annotations must not drop preceding entrypoints or drift braces.
        let swift = reg.for_path(std::path::Path::new("Sources/App/A.swift")).unwrap();
        let swift_src = concat!(
            "@objc\n",
            "@available(*, deprecated, message: \"1) use {newApi}\")\n",
            "func objcWithQuotedParen() {}\n",
            "func deadAfterQuotedBrace() {}\n",
        );
        let swift_syms = extract_symbols_in(None, swift_src, swift, "Sources/App/A.swift");
        assert!(swift_syms.iter().any(|s| s.name == "objcWithQuotedParen" && s.is_entrypoint));
        assert!(swift_syms.iter().any(|s| s.name == "deadAfterQuotedBrace" && !s.is_entrypoint));

        let rust = reg.for_path(std::path::Path::new("src/lib.rs")).unwrap();
        let rust_src = concat!(
            "#[export_name = \"sym]1\"]\n",
            "fn exported_c_sym() {}\n",
            "#[cfg(test)] mod test_helpers;\n",
            "fn dead_prod_after_mod_decl() {}\n",
            "#[serde(default = \"default_port\")] pub port: u16 = \"not_a_ref\";\n",
        );
        let rust_syms = extract_symbols_in(None, rust_src, rust, "src/bin/app.rs");
        assert!(rust_syms.iter().any(|s| s.name == "exported_c_sym" && s.is_entrypoint));
        assert!(
            rust_syms
                .iter()
                .any(|s| s.name == "dead_prod_after_mod_decl" && !s.is_test && !s.is_entrypoint),
            "same-line `#[cfg(test)] mod foo;` must not hide later prod funcs: {rust_syms:?}"
        );

        // 2. Same-line attribute strings stay visible for identifier counting while trailing code strings stay blanked.
        let rust_refs = strip_for_references_lang(rust_src, rust);
        let mut counts = HashMap::new();
        count_identifiers(&rust_refs, &mut counts);
        assert_eq!(counts.get("default_port").copied(), Some(1));
        assert_eq!(counts.get("not_a_ref").copied(), None);

        // 3. Same-line Java `@Qualifier(...)` preserves refs and `@RestController public class` marks public methods.
        let java = reg.for_path(std::path::Path::new("src/Api.java")).unwrap();
        let java_src = concat!(
            "@RestController public class Api {\n",
            "    @Qualifier(\"myBean\") private final Svc svc;\n",
            "    public void handleRequest() {}\n",
            "    private void deadPrivate() {}\n",
            "}\n",
        );
        let java_refs = strip_for_references_lang(java_src, java);
        let mut jcounts = HashMap::new();
        count_identifiers(&java_refs, &mut jcounts);
        assert_eq!(jcounts.get("myBean").copied(), Some(1));
        let java_syms = extract_symbols_in(None, java_src, java, "src/Api.java");
        assert!(java_syms.iter().any(|s| s.name == "handleRequest" && s.is_entrypoint));
        assert!(java_syms.iter().any(|s| s.name == "deadPrivate" && !s.is_entrypoint));

        // 4. Chained Python decorators attach to the following function.
        let py = reg.for_path(std::path::Path::new("app/routes.py")).unwrap();
        let py_src = concat!(
            "@app.router().get(\"/users\")\n",
            "def list_users():\n",
            "    return []\n",
            "@decorators[0].route(\"/health\")\n",
            "def health():\n",
            "    return \"ok\"\n",
        );
        let py_syms = extract_symbols_in(None, py_src, py, "app/routes.py");
        assert!(py_syms.iter().any(|s| s.name == "list_users" && s.is_entrypoint));
        assert!(py_syms.iter().any(|s| s.name == "health" && !s.is_entrypoint));
        assert!(is_annotation_line("@app.router().get(\"/users\")"));
        assert!(is_annotation_line("@decorators[0].route(\"/health\")"));

        // 5. Inline-annotated Swift asserting helper is recognized by `extract_tests`.
        let swift_test_src = concat!(
            "@available(macOS 14.0, *) func assertValid(_ v: Int) {\n",
            "    #expect(v > 0)\n",
            "}\n",
            "@Test func checksValue() {\n",
            "    assertValid(1)\n",
            "}\n",
        );
        let swift_tests = extract_tests(swift_test_src, swift);
        assert_eq!(swift_tests.len(), 1);
        assert!(swift_tests[0].has_assertion, "inline @available helper should propagate assertions");
    }

    #[test]
    fn cstyle_triple_quoted_strings_and_empty_strings() {
        let cfg = crate::config::Config::default();
        let reg = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let kt = reg.for_path(Path::new("src/commonTest/kotlin/SampleTest.kt")).unwrap();
        let kt_src = concat!(
            "@Test fun handlesRawAndEmpty() {\n",
            "    val empty = \"\"\n",
            "    val emptyRaw = \"\"\"\"\"\"\n",
            "    val winPath = \"\"\"C:\\temp\\\"\"\"\n",
            "    val quoted = \"\"\"hello\"\"\"\"\n",
            "    val json = \"\"\"\n",
            "        // not a comment\n",
            "        {\"k\": \"}\", \"a\": \"b\"}\n",
            "    \"\"\"\n",
            "    assertEquals(empty, json)\n",
            "}\n",
            "@Test fun emptyTest() {\n",
            "    val x = \"\"\n",
            "}\n",
        );
        let stripped = strip_comments_and_strings(kt_src, CommentStyle::CStyle);
        assert_eq!(kt_src.lines().count(), stripped.lines().count());
        assert!(stripped.contains("assertEquals"));
        assert!(!stripped.contains("not a comment"));
        let tests = extract_tests(kt_src, kt);
        assert_eq!(tests.len(), 2, "{tests:?}");
        assert!(tests[0].has_assertion, "{tests:?}");
        assert!(!tests[1].has_assertion, "empty Kotlin test must still fail KEEN004: {tests:?}");

        let java_src = "class T {\n  @Test void textBlock() {\n    String s = \"\"\"\n      \"\" + }\n      \\n  \\\"\"\"\n      \"\"\";\n    assertNotNull(s);\n  }\n}\n";
        let java = reg.for_path(Path::new("TTest.java")).unwrap();
        let java_tests = extract_tests(java_src, java);
        assert_eq!(java_tests.len(), 1);
        assert!(java_tests[0].has_assertion, "Java \\\"\"\" escape must not break text block: {java_tests:?}");
        let helper_src = java_src.replace("@Test void textBlock()", "static void checkBlock()");
        assert_eq!(asserting_helpers(&helper_src, java), vec!["checkBlock"]);
    }

    #[test]
    fn php_multiline_strings_and_hcl_heredoc_isolation() {
        let cfg = crate::config::Config::default();
        let reg = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let php = reg.for_path(Path::new("Tests/DateTimeTest.php")).unwrap();
        let php_src = concat!(
            "public function testMultiline(): void {\n",
            "    $a = 'line 1\n",
            "    } // still string\n",
            "    line 3';\n",
            "    $b = \"line 1\n",
            "    } /* still string */\n",
            "    line 3\";\n",
            "    $c = <<<'SQL'\n",
            "    -- don't swallow the rest of the file\n",
            "    SQL;\n",
            "    $this->assertSame($a, $b);\n",
            "}\n",
        );
        let php_stripped = strip_comments_and_strings(php_src, CommentStyle::Php);
        assert_eq!(php_src.lines().count(), php_stripped.lines().count());
        assert!(php_stripped.contains("assertSame"));
        let tests = extract_tests(php_src, php);
        assert_eq!(tests.len(), 1);
        assert!(tests[0].has_assertion, "{tests:?}");

        let tf_src = "resource \"a\" \"b\" {\n  user_data = <<-EOF\n    # don't break\n  EOF\n}\nvariable \"kept\" {}\n";
        let tf_stripped = strip_comments_and_strings(tf_src, CommentStyle::Hcl);
        assert!(tf_stripped.contains("variable"));
    }

    #[test]
    fn go_exported_library_symbols_vs_main_internal_cmd() {
        let cfg = crate::config::Config::default();
        let reg = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let go = reg.for_path(Path::new("pkg/router.go")).unwrap();

        let lib_src = "package router\nfunc NewRouter() {}\nfunc (r *Router) Serve() {}\nfunc helper() {}\n";
        let lib_syms = extract_symbols_in(None, lib_src, go, "pkg/router/router.go");
        assert!(lib_syms.iter().any(|s| s.name == "NewRouter" && s.is_entrypoint));
        assert!(lib_syms.iter().any(|s| s.name == "Serve" && s.is_entrypoint));
        assert!(lib_syms.iter().any(|s| s.name == "helper" && !s.is_entrypoint));

        let rec_syms = extract_symbols_in(None, "package recommend\nfunc Suggest() {}\n", go, "pkg/recommend/rec.go");
        assert!(rec_syms.iter().any(|s| s.name == "Suggest" && s.is_entrypoint));

        for (path, src, name) in [
            ("main.go", "package main\nfunc UnusedExported() {}\n", "UnusedExported"),
            ("internal/db/db.go", "package db\nfunc Query() {}\n", "Query"),
            ("services/api/internal/auth/auth.go", "package auth\nfunc Verify() {}\n", "Verify"),
            ("cmd/cli/run.go", "package cli\nfunc Run() {}\n", "Run"),
        ] {
            let syms = extract_symbols_in(None, src, go, path);
            assert!(
                syms.iter().any(|s| s.name == name && !s.is_entrypoint),
                "{path}::{name} must stay checked in KEEN006: {syms:?}"
            );
        }
    }

    #[test]
    fn php_magic_methods_and_override_stay_quiet() {
        let cfg = crate::config::Config::default();
        let reg = crate::lang::LanguageRegistry::build(&cfg).unwrap();
        let php = reg.for_path(Path::new("src/Model.php")).unwrap();
        let src = concat!(
            "class Model {\n",
            "    public function __construct() {}\n",
            "    public function __debugInfo(): array { return []; }\n",
            "    public function __serialize(): array { return []; }\n",
            "    #[Override]\n",
            "    public function overridden(): void {}\n",
            "    #[\\Override]\n",
            "    public function globalOverridden(): void {}\n",
            "    public function unusedHelper(): void {}\n",
            "}\n",
        );
        let syms = extract_symbols_in(None, src, php, "src/Model.php");
        for magic in ["__construct", "__debugInfo", "__serialize"] {
            assert!(!syms.iter().any(|s| s.name == magic), "{magic} should be skipped: {syms:?}");
        }
        assert!(syms.iter().any(|s| s.name == "overridden" && s.is_entrypoint));
        assert!(syms.iter().any(|s| s.name == "globalOverridden" && s.is_entrypoint));
        assert!(syms.iter().any(|s| s.name == "unusedHelper" && !s.is_entrypoint));
    }

    #[test]
    fn multilang_assertions_and_tautology_regression() {
        let cfg = crate::config::Config::default();
        let reg = crate::lang::LanguageRegistry::build(&cfg).unwrap();

        let php = reg.for_path(Path::new("Tests/ApiTest.php")).unwrap();
        let php_src = concat!(
            "public function testFluent(): void { $res->assertJsonPath('a', 1); }\n",
            "public function testStatic(): void { TestCase::assertSame(1, $x); }\n",
            "public function testExpects(): void { $m->expects($this->once()); }\n",
            "public function testNoAssert(): void { $this->expectNotToPerformAssertions(); }\n",
            "#[DoesNotPerformAssertions]\n",
            "public function testAttrNoAssert(): void { work(); }\n",
            "public function testCount(): void { $this->addToAssertionCount(1); }\n",
            "public function testMockery(): void { $m->shouldReceive('foo'); }\n",
            "it('throws', function () { boom(); })->throws(RuntimeException::class);\n",
            "public function testEmpty(): void { $x = 1; }\n",
            "public function testTautology(): void { $this->assertTrue(true); }\n",
        );
        let php_tests = extract_tests(php_src, php);
        assert_eq!(php_tests.len(), 10, "{php_tests:?}");
        for t in &php_tests[..8] {
            assert!(t.has_assertion, "PHP test should pass: {t:?}");
        }
        assert!(!php_tests[8].has_assertion, "empty PHP test must fail KEEN004: {:?}", php_tests[8]);
        assert!(php_tests[9].tautological_only, "PHP tautology must fail KEEN005: {:?}", php_tests[9]);

        let java = reg.for_path(Path::new("src/test/ServiceTest.java")).unwrap();
        let java_src = concat!(
            "@Test void assertjThen() { then(res).isEqualTo(1); }\n",
            "@Test void assertjThenThrown() { thenThrownBy(this::run).isInstanceOf(Exception.class); }\n",
            "@Test void truth() { expect.that(res).isTrue(); }\n",
            "@Test void reactor() { StepVerifier.create(flux).verifyComplete(); }\n",
            "@Test void rx() { obs.assertComplete(); }\n",
            "@Test(expected = IllegalArgumentException.class) void junit4() { run(); }\n",
            "@Test void mockitoStubOnly() { when(svc.get()).thenReturn(1); }\n",
            "@Test void futureCallbackOnly() { future.thenApply(x -> x + 1); }\n",
            "@Test void empty() { int x = 1; }\n",
            "@Test void tautology() { assertTrue(true); }\n",
        );
        let java_tests = extract_tests(java_src, java);
        assert_eq!(java_tests.len(), 10, "{java_tests:?}");
        for t in &java_tests[..6] {
            assert!(t.has_assertion, "Java test should pass: {t:?}");
        }
        assert!(!java_tests[6].has_assertion, "Mockito thenReturn must fail KEEN004: {:?}", java_tests[6]);
        assert!(!java_tests[7].has_assertion, "CompletableFuture thenApply must fail KEEN004: {:?}", java_tests[7]);
        assert!(!java_tests[8].has_assertion);
        assert!(java_tests[9].tautological_only);

        let kt = reg.for_path(Path::new("src/commonTest/kotlin/AppTest.kt")).unwrap();
        let kt_src = concat!(
            "@Test fun failsWith() { assertFailsWith<IllegalArgumentException> { boom() } }\n",
            "@Test fun throwsGeneric() { assertThrows<IOException> { boom() } }\n",
            "@Test fun kotestNot() { x shouldNot beNull() }\n",
            "@Test fun kotestStart() { s shouldStartWith \"a\" }\n",
            "@Test fun kotestEnd() { s shouldEndWith \"z\" }\n",
            "@Test(expected = IOException::class) fun junit4Kt() { boom() }\n",
            "@Test fun shouldNotifyIsNotAssert() { val shouldNotify = true }\n",
            "@Test fun tautologyKt() { true shouldBe true }\n",
        );
        let kt_tests = extract_tests(kt_src, kt);
        assert_eq!(kt_tests.len(), 8, "{kt_tests:?}");
        for t in &kt_tests[..6] {
            assert!(t.has_assertion, "Kotlin test should pass: {t:?}");
        }
        assert!(!kt_tests[6].has_assertion, "shouldNotify must not match shouldNot: {:?}", kt_tests[6]);
        assert!(kt_tests[7].tautological_only);

        let py = reg.for_path(Path::new("tests/test_api.py")).unwrap();
        let py_src = concat!(
            "def test_fail():\n    pytest.fail('boom')\n",
            "def test_group():\n    with pytest.RaisesGroup(ValueError):\n        run()\n",
            "def test_exc():\n    with pytest.RaisesExc(KeyError):\n        run()\n",
            "def test_empty():\n    x = 1\n",
            "def test_tautology():\n    assert True\n",
        );
        let py_tests = extract_tests(py_src, py);
        assert_eq!(py_tests.len(), 5, "{py_tests:?}");
        for t in &py_tests[..3] {
            assert!(t.has_assertion, "Python test should pass: {t:?}");
        }
        assert!(!py_tests[3].has_assertion);
        assert!(py_tests[4].tautological_only);
    }
}
