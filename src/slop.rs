//! Shared helpers for diff-scoped AI-slop checks (`HAWK020`–`HAWK022`).
//!
//! These checks look at newly added lines when a git diff is available, and at
//! whole files for `--all`. Comment-only explanations and `hawk:ignore` waive a
//! finding so intentional suppressions stay reviewable.

use crate::git;
use crate::lang::{CommentStyle, LanguageRegistry, LanguageSpec};
use crate::parse;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;

pub const SLOP_LANGS: &[&str] = &["typescript", "javascript", "python", "java", "csharp", "go"];

pub struct SlopFile<'a> {
    pub rel_path: String,
    pub lang: &'a LanguageSpec,
    pub content: String,
    /// `None` means every line is in scope (`--all` or a non-git tree).
    pub added_lines: Option<BTreeSet<usize>>,
}

pub fn is_slop_language(lang_id: &str) -> bool {
    SLOP_LANGS.contains(&lang_id)
}

pub fn line_in_scope(added: &Option<BTreeSet<usize>>, line: usize) -> bool {
    added.as_ref().is_none_or(|set| set.contains(&line))
}

pub fn range_in_scope(added: &Option<BTreeSet<usize>>, start: usize, end: usize) -> bool {
    match added {
        None => true,
        Some(set) => (start..=end).any(|line| set.contains(&line)),
    }
}

pub fn hawk_ignored(raw_line: &str) -> bool {
    raw_line.contains("hawk:ignore")
}

/// True when `line` (1-based) or a nearby comment explains why the smell is intentional.
pub fn has_explanatory_comment(raw_lines: &[&str], line: usize, style: CommentStyle) -> bool {
    if line == 0 || line > raw_lines.len() {
        return false;
    }
    if comment_explains(raw_lines[line - 1], style) {
        return true;
    }
    if line >= 2
        && comment_explains(raw_lines[line - 2], style)
        && is_comment_only(raw_lines[line - 2], style)
    {
        return true;
    }
    if line < raw_lines.len()
        && comment_explains(raw_lines[line], style)
        && is_comment_only(raw_lines[line], style)
    {
        return true;
    }
    false
}

pub fn block_has_explanatory_comment(
    raw_lines: &[&str],
    start: usize,
    end: usize,
    style: CommentStyle,
) -> bool {
    if has_explanatory_comment(raw_lines, start, style) {
        return true;
    }
    let last = end.min(raw_lines.len());
    for line in start..=last {
        if line == 0 || line > raw_lines.len() {
            continue;
        }
        if comment_explains(raw_lines[line - 1], style) {
            return true;
        }
    }
    false
}

fn comment_explains(raw_line: &str, style: CommentStyle) -> bool {
    let Some(comment) = extract_comment(raw_line, style) else {
        return false;
    };
    let text = comment
        .trim()
        .trim_start_matches('/')
        .trim_start_matches('*')
        .trim_start_matches('#')
        .trim_end_matches("*/")
        .trim();
    if text.is_empty() || text.eq_ignore_ascii_case("hawk:ignore") {
        return false;
    }
    // Bare linter directives are the smell, not an explanation.
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("@ts-")
        || lower.starts_with("eslint-disable")
        || lower.starts_with("nolint")
        || lower.starts_with("pragma warning")
    {
        return false;
    }
    text.chars().any(|c| c.is_alphabetic())
}

fn is_comment_only(raw_line: &str, style: CommentStyle) -> bool {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return false;
    }
    match style {
        CommentStyle::Hash => trimmed.starts_with('#'),
        CommentStyle::Sql => trimmed.starts_with("--") || trimmed.starts_with("/*"),
        CommentStyle::Php => {
            trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*")
        }
        CommentStyle::CStyle | CommentStyle::Go => {
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*')
        }
    }
}

fn extract_comment(raw_line: &str, style: CommentStyle) -> Option<&str> {
    let line = raw_line;
    match style {
        CommentStyle::Hash => line.find('#').map(|i| &line[i..]),
        CommentStyle::Sql => line.find("--").map(|i| &line[i..]),
        CommentStyle::Php | CommentStyle::CStyle | CommentStyle::Go => {
            if let Some(i) = line.find("//") {
                Some(&line[i..])
            } else if let Some(i) = line.find('#')
                && matches!(style, CommentStyle::Php)
            {
                Some(&line[i..])
            } else {
                line.find("/*").map(|i| &line[i..])
            }
        }
    }
}

pub struct CollectCtx<'a> {
    pub root: &'a Path,
    pub git_root: Option<&'a Path>,
    pub base_ref: &'a str,
    pub staged: bool,
    pub all: bool,
    pub in_git_repo: bool,
    pub changes: &'a [(String, String, bool)],
    pub repo_files: &'a [(String, &'a LanguageSpec, bool)],
    pub registry: &'a LanguageRegistry,
}

pub fn collect_slop_files<'a>(ctx: CollectCtx<'a>) -> Vec<SlopFile<'a>> {
    let CollectCtx {
        root,
        git_root,
        base_ref,
        staged,
        all,
        in_git_repo,
        changes,
        repo_files,
        registry,
    } = ctx;
    let mut out = Vec::new();
    if all || !in_git_repo {
        for (rel_path, lang, _) in repo_files {
            if !is_slop_language(&lang.id) {
                continue;
            }
            let abs = root.join(rel_path);
            let Ok(content) = fs::read_to_string(&abs) else {
                continue;
            };
            out.push(SlopFile {
                rel_path: rel_path.clone(),
                lang,
                content,
                added_lines: None,
            });
        }
        return out;
    }

    let added_map = git_root
        .map(|gr| added_line_map(gr, base_ref, staged))
        .unwrap_or_default();

    for (rel_path, git_path, deleted) in changes {
        if *deleted {
            continue;
        }
        let Some(lang) = registry.for_path(Path::new(rel_path)) else {
            continue;
        };
        if !is_slop_language(&lang.id) {
            continue;
        }
        let abs = root.join(rel_path);
        let Ok(content) = fs::read_to_string(&abs) else {
            continue;
        };
        let added = added_map
            .get(git_path)
            .cloned()
            .or_else(|| added_map.get(rel_path).cloned())
            .unwrap_or_else(|| all_line_numbers(&content));
        if added.is_empty() {
            continue;
        }
        out.push(SlopFile {
            rel_path: rel_path.clone(),
            lang,
            content,
            added_lines: Some(added),
        });
    }
    out
}

fn all_line_numbers(content: &str) -> BTreeSet<usize> {
    (1..=content.lines().count().max(1)).collect()
}

fn added_line_map(
    git_root: &Path,
    base_ref: &str,
    staged: bool,
) -> HashMap<String, BTreeSet<usize>> {
    let mut map = HashMap::new();
    if git::has_ref(git_root, base_ref) {
        let mut cmd = std::process::Command::new("git");
        cmd.arg("-C")
            .arg(git_root)
            .args(["-c", "core.quotepath=false", "diff", "-U0"]);
        if staged {
            cmd.arg("--cached");
        }
        cmd.arg(base_ref);
        if let Ok(out) = cmd.output()
            && out.status.success()
        {
            let diff = String::from_utf8_lossy(&out.stdout);
            map.extend(crate::coverage::parse_unified_diff_added_lines(&diff));
        }
    }

    if !staged && let Some(files) = git::list_non_ignored_files(git_root) {
        for rel in files {
            if map.contains_key(&rel) {
                continue;
            }
            if git::file_at_ref(git_root, base_ref, &rel).is_some() {
                continue;
            }
            let abs = git_root.join(&rel);
            if let Ok(content) = fs::read_to_string(&abs) {
                map.insert(rel, all_line_numbers(&content));
            }
        }
    }
    map
}

pub fn stripped_code(content: &str, lang: &LanguageSpec) -> String {
    parse::strip_comments_and_strings(content, lang.comment_style)
}

pub fn stripped_keep_strings(content: &str, lang: &LanguageSpec) -> String {
    parse::strip_comments(content, lang.comment_style)
}
