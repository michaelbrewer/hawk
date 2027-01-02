//! Shared helpers for diff-scoped AI-slop checks (`KEEN020`–`KEEN022`).
//!
//! These checks look at newly added lines when a git diff is available, and at
//! whole files for `--all`. Comment-only explanations and inline ignore markers waive a
//! finding so intentional suppressions stay reviewable.

use crate::git::{self, FileStatus};
use crate::lang::{CommentStyle, LanguageRegistry, LanguageSpec};
use crate::secrets;
use crate::tamper;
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

pub struct SlopChange {
    pub rel_path: String,
    pub git_path: String,
    pub status: FileStatus,
}

pub struct SlopRepoFile<'a> {
    pub rel_path: String,
    pub lang: &'a LanguageSpec,
}

pub struct CollectCtx<'a> {
    pub root: &'a Path,
    pub git_root: Option<&'a Path>,
    pub base_ref: &'a str,
    pub staged: bool,
    pub all: bool,
    pub in_git_repo: bool,
    pub changes: &'a [SlopChange],
    pub repo_files: &'a [SlopRepoFile<'a>],
    pub registry: &'a LanguageRegistry,
    pub added_line_map: Option<&'a HashMap<String, BTreeSet<usize>>>,
}

pub fn is_slop_language(lang_id: &str) -> bool {
    SLOP_LANGS.contains(&lang_id)
}

pub(crate) fn has_slop_change(changes: &[SlopChange], registry: &LanguageRegistry) -> bool {
    changes.iter().any(|ch| {
        !matches!(ch.status, FileStatus::Deleted)
            && registry
                .for_path(Path::new(&ch.rel_path))
                .is_some_and(|l| is_slop_language(&l.id))
    })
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
    if secrets::has_inline_ignore(raw_line) {
        return false;
    }
    let Some(comment) = extract_comment(raw_line, style) else {
        return false;
    };
    let text = comment
        .trim()
        .trim_start_matches('/')
        .trim_start_matches('*')
        .trim_start_matches('#')
        .trim_start_matches('-')
        .trim_end_matches("*/")
        .trim();
    if text.is_empty() || text.eq_ignore_ascii_case("keenrule:ignore") {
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
        CommentStyle::Sql => {
            trimmed.starts_with("--") || trimmed.starts_with("/*") || trimmed.starts_with('*')
        }
        CommentStyle::Php => {
            trimmed.starts_with("//")
                || (trimmed.starts_with('#') && !trimmed.starts_with("#["))
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
        }
        CommentStyle::Hcl => {
            trimmed.starts_with("//")
                || trimmed.starts_with('#')
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
        }
        CommentStyle::CStyle | CommentStyle::Go => {
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*')
        }
    }
}

/// Extract the comment portion of `raw_line`, ignoring comment markers inside string literals
/// and recognizing `*` continuation lines in multi-line `/* ... */` block comments.
pub fn extract_comment(raw_line: &str, style: CommentStyle) -> Option<&str> {
    let trimmed = raw_line.trim_start();
    if matches!(
        style,
        CommentStyle::CStyle | CommentStyle::Go | CommentStyle::Php | CommentStyle::Hcl
    ) && trimmed.starts_with('*')
    {
        return Some(match trimmed.find("*/") {
            Some(end) => &trimmed[..end + 2],
            None => trimmed,
        });
    }

    let bytes = raw_line.as_bytes();
    let len = bytes.len();
    let mut quote: Option<u8> = None;
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if let Some(q) = quote {
            // Go backtick raw strings have no backslash escape sequences.
            if b == b'\\' && !(q == b'`' && style == CommentStyle::Go) {
                i = (i + 2).min(len);
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }

        match b {
            b'"' | b'`' => {
                quote = Some(b);
                i += 1;
            }
            b'\'' => {
                if style != CommentStyle::CStyle || has_closing_single_quote(bytes, i + 1) {
                    quote = Some(b'\'');
                }
                i += 1;
            }
            b'/' if matches!(
                style,
                CommentStyle::CStyle | CommentStyle::Go | CommentStyle::Php | CommentStyle::Hcl
            ) && i + 1 < len
                && bytes[i + 1] == b'/' =>
            {
                return Some(&raw_line[i..]);
            }
            b'/' if matches!(
                style,
                CommentStyle::CStyle
                    | CommentStyle::Go
                    | CommentStyle::Php
                    | CommentStyle::Hcl
                    | CommentStyle::Sql
            ) && i + 1 < len
                && bytes[i + 1] == b'*' =>
            {
                let end = raw_line[i + 2..]
                    .find("*/")
                    .map_or(len, |rel| i + 2 + rel + 2);
                return Some(&raw_line[i..end]);
            }
            b'#' if matches!(style, CommentStyle::Hash | CommentStyle::Hcl)
                || (style == CommentStyle::Php && bytes.get(i + 1) != Some(&b'[')) =>
            {
                return Some(&raw_line[i..]);
            }
            b'-' if style == CommentStyle::Sql && i + 1 < len && bytes[i + 1] == b'-' => {
                return Some(&raw_line[i..]);
            }
            _ => {
                i += 1;
            }
        }
    }

    None
}

fn has_closing_single_quote(bytes: &[u8], start: usize) -> bool {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'\'' {
            return true;
        }
        i += 1;
    }
    false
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
        added_line_map,
    } = ctx;
    let mut out = Vec::new();
    if all || !in_git_repo {
        for rf in repo_files {
            if !is_slop_language(&rf.lang.id) {
                continue;
            }
            let abs = root.join(&rf.rel_path);
            let Ok(content) = fs::read_to_string(&abs) else {
                continue;
            };
            out.push(SlopFile {
                rel_path: rf.rel_path.clone(),
                lang: rf.lang,
                content,
                added_lines: None,
            });
        }
        return out;
    }

    if !has_slop_change(changes, registry) {
        return out;
    }

    let owned_map;
    let added_map = match added_line_map {
        Some(map) => map,
        None => {
            owned_map = git_root
                .map(|gr| git::added_line_map(gr, base_ref, staged))
                .unwrap_or_default();
            &owned_map
        }
    };

    for ch in changes {
        if matches!(ch.status, FileStatus::Deleted) {
            continue;
        }
        let Some(lang) = registry.for_path(Path::new(&ch.rel_path)) else {
            continue;
        };
        if !is_slop_language(&lang.id) {
            continue;
        }
        let mut content = if staged
            && let Some(gr) = git_root
        {
            let Some(s) = git::file_at_ref(gr, "", &ch.git_path) else {
                continue;
            };
            s
        } else {
            let Ok(s) = fs::read_to_string(root.join(&ch.rel_path)) else {
                continue;
            };
            s
        };
        let added = match added_map
            .get(&ch.git_path)
            .or_else(|| added_map.get(&ch.rel_path))
        {
            Some(set) => set.clone(),
            None if matches!(ch.status, FileStatus::Added) => all_line_numbers(&content),
            None => continue,
        };
        if added.is_empty() {
            continue;
        }
        // Strip newly added inline ignore markers so suppressions cannot hide new slop findings
        // without review on the base branch.
        if let Some(gr) = git_root
            && content.contains("keenrule:ignore")
        {
            let old = match &ch.status {
                FileStatus::Added => String::new(),
                FileStatus::Renamed { old_path } => {
                    git::file_at_ref(gr, base_ref, old_path).unwrap_or_default()
                }
                _ => git::file_at_ref(gr, base_ref, &ch.git_path).unwrap_or_default(),
            };
            content = tamper::reveal_new_suppressions(&old, &content);
        }
        out.push(SlopFile {
            rel_path: ch.rel_path.clone(),
            lang,
            content,
            added_lines: Some(added),
        });
    }
    out
}

fn all_line_numbers(content: &str) -> BTreeSet<usize> {
    (1..=content.lines().count()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempGitRepo {
        dir: PathBuf,
    }

    impl TempGitRepo {
        fn new(name: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "keenrule_slop_unit_{name}_{}_{}",
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            run_git(&dir, &["init", "-q"]);
            run_git(&dir, &["config", "user.email", "test@keenrule.dev"]);
            run_git(&dir, &["config", "user.name", "Keenrule Test"]);
            Self { dir }
        }

        fn write(&self, rel: &str, content: &str) {
            let path = self.dir.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, content).unwrap();
        }

        fn commit(&self, msg: &str) {
            run_git(&self.dir, &["add", "-A"]);
            run_git(&self.dir, &["commit", "-q", "-m", msg]);
        }
    }

    impl Drop for TempGitRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git must be installed");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn slop_changes_from(repo: &Path, base_ref: &str, staged: bool) -> Vec<SlopChange> {
        git::changed_files(repo, base_ref, staged)
            .unwrap()
            .into_iter()
            .map(|c| SlopChange {
                rel_path: c.path.clone(),
                git_path: c.path,
                status: c.status,
            })
            .collect()
    }

    #[test]
    fn extract_comment_ignores_strings_and_reads_block_continuations() {
        assert_eq!(
            extract_comment(r#"fetch("https://example.com");"#, CommentStyle::CStyle),
            None
        );
        assert_eq!(
            extract_comment(r#"const u = 'https://example.com';"#, CommentStyle::CStyle),
            None
        );
        assert_eq!(
            extract_comment("const u = `https://example.com`;", CommentStyle::CStyle),
            None
        );
        assert_eq!(
            extract_comment(
                r#"const s = "escaped \" // not comment"; // real"#,
                CommentStyle::CStyle
            ),
            Some("// real")
        );
        assert_eq!(
            extract_comment(r#"url = "http://example.com#frag""#, CommentStyle::Hash),
            None
        );
        assert_eq!(
            extract_comment("#[attr] // not php", CommentStyle::Hcl),
            Some("#[attr] // not php")
        );
        assert!(has_explanatory_comment(
            &["#[attr] comment in hcl"],
            1,
            CommentStyle::Hcl
        ));
        assert_eq!(
            extract_comment("SELECT 'a -- b'", CommentStyle::Sql),
            None
        );
        assert_eq!(
            extract_comment("  * intentional fallback for legacy callers", CommentStyle::CStyle),
            Some("* intentional fallback for legacy callers")
        );
        assert_eq!(
            extract_comment("  * closes comment */ trailing()", CommentStyle::CStyle),
            Some("* closes comment */")
        );

        assert!(!has_explanatory_comment(
            &[r#"fetch("https://example.com");"#],
            1,
            CommentStyle::CStyle
        ));
        assert!(!has_explanatory_comment(
            &["// keenrule:ignore"],
            1,
            CommentStyle::CStyle
        ));
        assert!(has_explanatory_comment(
            &["  * intentional fallback for legacy callers"],
            1,
            CommentStyle::CStyle
        ));
    }

    #[test]
    fn collect_slop_files_handles_deletions_untracked_staged_and_tamper() {
        let registry = LanguageRegistry::build(&Config::default()).unwrap();
        let repo = TempGitRepo::new("collect");
        repo.write(
            "src/keep.ts",
            "const a = 1;\nconst old = x as any; // keenrule:ignore\nconst removeMe = 2;\n",
        );
        repo.write("src/staged.ts", "const base = 1;\n");
        repo.commit("init");

        // 1) Deletion-only edit must produce 0 files (never fall back to scanning whole file).
        repo.write(
            "src/keep.ts",
            "const a = 1;\nconst old = x as any; // keenrule:ignore\n",
        );
        let del_changes = slop_changes_from(&repo.dir, "HEAD", false);
        let del_files = collect_slop_files(CollectCtx {
            root: &repo.dir,
            git_root: Some(&repo.dir),
            base_ref: "HEAD",
            staged: false,
            all: false,
            in_git_repo: true,
            changes: &del_changes,
            repo_files: &[],
            registry: &registry,
            added_line_map: None,
        });
        assert!(
            del_files.is_empty(),
            "deletion-only diff should not scan file: {:?}",
            del_files.iter().map(|f| &f.rel_path).collect::<Vec<_>>()
        );

        // 2) Untracked file scans all lines, and newly added inline ignore markers are stripped
        //    while pre-existing committed ones on another file are preserved.
        repo.write("src/new.ts", "const n = 1;\nconst bad = y as any; // keenrule:ignore\n");
        repo.write(
            "src/keep.ts",
            "const a = 1;\nconst old = x as any; // keenrule:ignore\nconst added = z as any; // keenrule:ignore\n",
        );
        let changes = slop_changes_from(&repo.dir, "HEAD", false);
        let files = collect_slop_files(CollectCtx {
            root: &repo.dir,
            git_root: Some(&repo.dir),
            base_ref: "HEAD",
            staged: false,
            all: false,
            in_git_repo: true,
            changes: &changes,
            repo_files: &[],
            registry: &registry,
            added_line_map: None,
        });

        let new_file = files.iter().find(|f| f.rel_path == "src/new.ts").unwrap();
        assert_eq!(new_file.added_lines, Some(BTreeSet::from([1, 2])));
        assert!(
            !new_file.content.contains("keenrule:ignore"),
            "new file keenrule:ignore must be stripped: {}",
            new_file.content
        );

        let keep_file = files.iter().find(|f| f.rel_path == "src/keep.ts").unwrap();
        assert_eq!(keep_file.added_lines, Some(BTreeSet::from([3])));
        let keep_lines: Vec<&str> = keep_file.content.lines().collect();
        assert!(
            keep_lines[1].contains("keenrule:ignore"),
            "pre-existing committed keenrule:ignore must be preserved: {}",
            keep_lines[1]
        );
        assert!(
            !keep_lines[2].contains("keenrule:ignore"),
            "newly added keenrule:ignore must be stripped: {}",
            keep_lines[2]
        );

        // 3) `--staged` reads staged index content, ignoring unstaged working-tree edits.
        repo.write("src/staged.ts", "const base = 1;\nconst stagedVal = 2;\n");
        run_git(&repo.dir, &["add", "src/staged.ts"]);
        repo.write(
            "src/staged.ts",
            "const base = 1;\nconst unstagedEdit = x as any;\n",
        );
        let staged_changes = slop_changes_from(&repo.dir, "HEAD", true);
        let staged_files = collect_slop_files(CollectCtx {
            root: &repo.dir,
            git_root: Some(&repo.dir),
            base_ref: "HEAD",
            staged: true,
            all: false,
            in_git_repo: true,
            changes: &staged_changes,
            repo_files: &[],
            registry: &registry,
            added_line_map: None,
        });
        assert_eq!(staged_files.len(), 1);
        assert_eq!(staged_files[0].rel_path, "src/staged.ts");
        assert!(staged_files[0].content.contains("stagedVal"));
        assert!(!staged_files[0].content.contains("unstagedEdit"));
    }
}
