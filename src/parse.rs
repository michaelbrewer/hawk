// shortcut: lexical comment/string-aware block analyzer rather than full compiler AST/LSP;
// upgrade to tree-sitter or external compiler plugins in .hawk.toml if overload/dynamic dispatch precision is needed.

use crate::lang::{BlockStyle, CommentStyle, LanguageSpec};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct TestCase {
    pub name: String,
    pub line: usize,
    pub skipped: bool,
    pub has_assertion: bool,
    pub tautological_only: bool,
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
    strip_inner(src, style, false)
}

/// Strips comments AND string literal contents while preserving exact line numbers.
/// Preserves identifiers inside quoted strings on annotation/attribute lines (e.g.
/// `#[serde(default = "fn_name")]`, `@MethodSource("fn_name")`) when counting references.
pub fn strip_comments_and_strings(src: &str, style: CommentStyle) -> String {
    strip_inner(src, style, true)
}

/// Like `strip_comments_and_strings`, but keeps quoted tokens on annotation/attribute lines
/// and HCL/Terraform `variable "..."` declarations so framework string-hooked functions
/// (Serde defaults, JUnit `@MethodSource`, Spring `@Qualifier`) are counted as referenced.
pub fn strip_for_references(src: &str, style: CommentStyle) -> String {
    let no_comments = strip_inner(src, style, false);
    let stripped = strip_inner(src, style, true);
    let mut out = String::with_capacity(stripped.len());
    for (nc, st) in no_comments.lines().zip(stripped.lines()) {
        let t = nc.trim_start();
        if is_annotation_line(t) || t.starts_with("variable ") || t.starts_with("module ") {
            out.push_str(nc);
        } else {
            out.push_str(st);
        }
        out.push('\n');
    }
    out
}

fn strip_inner(src: &str, style: CommentStyle, blank_strings: bool) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0;

    while i < len {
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

        // Python triple-quoted strings (""" or ''')
        if style == CommentStyle::Hash
            && (b == b'"' || b == b'\'')
            && i + 2 < len
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            let q = b;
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
            out.push(q);
            i += 1;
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
                    out.push(b'$');
                    out.push(open);
                    i += 2;
                    let mut depth = 1i32;
                    while i < len && depth > 0 && bytes[i] != b'\n' {
                        let ec = bytes[i];
                        if ec == open {
                            depth += 1;
                            out.push(ec);
                            i += 1;
                        } else if ec == close {
                            depth -= 1;
                            out.push(ec);
                            i += 1;
                        } else if ec == b'"' || ec == b'\'' {
                            // Consume nested quoted strings inside `${regex(".../*$", ...)}` or `"$(fn "$arg")"`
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
            let ident = &stripped[start..i];
            if let Some(c) = counts.get_mut(ident) {
                *c += 1;
            } else {
                counts.insert(ident.to_string(), 1);
            }
        } else {
            i += 1;
        }
    }
}

/// Extracts all test cases from a source file along with skip/assertion status.
pub fn extract_tests(src: &str, lang: &LanguageSpec) -> Vec<TestCase> {
    let no_comments = strip_comments(src, lang.comment_style);
    let stripped = strip_comments_and_strings(src, lang.comment_style);
    let nc_lines: Vec<&str> = no_comments.lines().collect();
    let st_lines: Vec<&str> = stripped.lines().collect();
    let asserting_helpers = find_asserting_helpers(&st_lines, lang);

    let mut tests = Vec::new();
    let mut pending_annotations: Vec<String> = Vec::new();

    for idx in 0..nc_lines.len() {
        let line = nc_lines[idx];
        let st_line = st_lines.get(idx).copied().unwrap_or("");
        let trimmed = st_line.trim();

        if trimmed.is_empty() {
            continue;
        }

        if is_annotation_line(trimmed) {
            pending_annotations.push(line.trim().to_string());
            continue;
        }

        let mut matched_name: Option<String> = None;
        let has_test_ann = pending_annotations
            .iter()
            .any(|a| lang.is_test_annotation(a));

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
            // Fallback for Kotlin/Java/C# signature spanning multiple lines or unusual return type
            if matched_name.is_none()
                && let Some(name) = extract_fn_name_fallback(trimmed, &lang.id)
            {
                matched_name = Some(name);
            }
        }

        if let Some(name) = matched_name {
            let ann_blob = pending_annotations.join("\n");
            let body_nc = if lang.id == "sql" && trimmed.to_ascii_uppercase().starts_with("SELECT ") {
                nc_lines[idx..].join("\n")
            } else {
                extract_body(&nc_lines, idx, lang.block_style)
            };
            let body_st = if lang.id == "sql" && trimmed.to_ascii_uppercase().starts_with("SELECT ") {
                st_lines[idx..].join("\n")
            } else {
                extract_body(&st_lines, idx, lang.block_style)
            };

            let skipped = lang.is_skip_marker(&ann_blob)
                || lang.is_skip_marker(line)
                || lang.is_skip_marker(&body_st);

            let ann_asserts = lang.assertion_matchers.iter().any(|re| re.is_match(&ann_blob));
            let body_asserts = lang.assertion_matchers.iter().any(|re| re.is_match(&body_st));
            let helper_asserts = !body_asserts
                && !ann_asserts
                && calls_any_helper(&body_st, &asserting_helpers);
            let has_assertion = ann_asserts || body_asserts || helper_asserts;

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

            tests.push(TestCase {
                name,
                line: idx + 1,
                skipped,
                has_assertion,
                tautological_only,
            });
            pending_annotations.clear();
            continue;
        }

        // Clear annotations on non-annotation lines (unless it's a Kotlin/Java/C# modifier line)
        if !trimmed.ends_with(')') && !is_annotation_line(trimmed) {
            pending_annotations.clear();
        }
    }

    tests
}

/// Extracts declared functions/methods for dead-code analysis.
pub fn extract_symbols(src: &str, lang: &LanguageSpec, rel_path: &str) -> Vec<DeclaredSymbol> {
    let raw_lines: Vec<&str> = src.lines().collect();
    let stripped = strip_for_references(src, lang.comment_style);
    let st_lines: Vec<&str> = stripped.lines().collect();

    let mut symbols = Vec::new();
    let mut pending_annotations: Vec<String> = Vec::new();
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

        if is_annotation_line(trimmed) {
            pending_annotations.push(trimmed.to_string());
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

        let has_inline_ignore = raw_line.contains("hawk:ignore") || prev_raw.contains("hawk:ignore");
        let is_test_ann = pending_annotations.iter().any(|a| lang.is_test_annotation(a));
        let is_entry_ann = pending_annotations
            .iter()
            .any(|a| lang.is_entrypoint_annotation(a));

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
                    let is_entrypoint = is_entry_ann
                        || is_override
                        || is_lib_export
                        || is_rust_pub_lib
                        || is_sql_entrypoint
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
    }

    symbols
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

fn find_asserting_helpers(st_lines: &[&str], lang: &LanguageSpec) -> Vec<String> {
    let mut helpers = Vec::new();
    for (idx, &line) in st_lines.iter().enumerate() {
        for re in &lang.fn_decl_matchers {
            if let Some(caps) = re.captures(line)
                && let Some(m) = caps.get(1)
            {
                let name = m.as_str();
                if lang.keywords.contains(name) || name.starts_with("test") || name.starts_with("Test") {
                    break;
                }
                let body = extract_body(st_lines, idx, lang.block_style);
                if lang.assertion_matchers.iter().any(|are| are.is_match(&body)) {
                    helpers.push(name.to_string());
                }
                break;
            }
        }
    }
    helpers
}

fn calls_any_helper(body: &str, helpers: &[String]) -> bool {
    helpers.iter().any(|h| {
        let needle = format!("{h}(");
        body.match_indices(&needle).any(|(pos, _)| {
            pos == 0 || {
                let prev = body.as_bytes()[pos - 1];
                !(prev.is_ascii_alphanumeric() || prev == b'_')
            }
        })
    })
}

fn is_annotation_line(trimmed: &str) -> bool {
    if trimmed.starts_with("@test ") || trimmed.starts_with("@test\t") {
        return false;
    }
    trimmed.starts_with('@')
        || trimmed.starts_with("#[")
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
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
    // Java / C# fallback: token right before `(`
    let before_paren = trimmed.split('(').next()?.trim();
    let last_tok = before_paren.split_whitespace().last()?;
    let clean = last_tok.trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    if !clean.is_empty() && clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Some(clean.to_string())
    } else {
        None
    }
}

fn extract_body(lines: &[&str], start_idx: usize, style: BlockStyle) -> String {
    match style {
        BlockStyle::Indent => {
            let base_indent = leading_spaces(lines[start_idx]);
            let mut out = String::new();
            out.push_str(lines[start_idx]);
            out.push('\n');
            for &line in &lines[(start_idx + 1)..] {
                if line.trim().is_empty() {
                    out.push('\n');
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
                    let next_opens_brace = lines
                        .get(start_idx + offset + 1..)
                        .and_then(|rest| rest.iter().find(|l| !l.trim().is_empty()))
                        .is_some_and(|l| l.trim_start().starts_with('{'));
                    if !next_opens_brace {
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
}
