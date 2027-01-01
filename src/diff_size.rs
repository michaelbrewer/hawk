//! `KEEN023`: opt-in diff-size threshold for oversized pull requests.

use crate::checks;
use crate::git;
use crate::report::{Finding, Severity};
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

pub const RULE_CODE: &str = "KEEN023";
pub const CHECK_NAME: &str = "diff-size";
pub const DEFAULT_MAX_DIFF_LINES: usize = 800;

pub fn scan(
    root: &Path,
    git_root: &Path,
    base_ref: &str,
    staged: bool,
    max_lines: usize,
    user_ignores: &[String],
) -> Vec<Finding> {
    let threshold = if max_lines == 0 {
        DEFAULT_MAX_DIFF_LINES
    } else {
        max_lines
    };
    let stats = diff_numstat(root, git_root, base_ref, staged, user_ignores);
    let total: usize = stats.iter().map(|s| s.added + s.deleted).sum();
    if total <= threshold {
        return Vec::new();
    }
    vec![Finding {
        code: RULE_CODE.to_string(),
        check: CHECK_NAME.to_string(),
        severity: Severity::Warning,
        language: None,
        file: ".".to_string(),
        line: None,
        symbol: Some(format!("{total}>{threshold}")),
        message: format!(
            "Diff changes {total} line(s), above the configured review threshold of {threshold}."
        ),
        fix: "Split the change into smaller pull requests. Do not raise `max_diff_lines` in the same PR (blocked by `KEEN010`); only update it in a separate reviewed PR on the base branch.".to_string(),
        docs_url: None,
    }]
}

struct FileStat {
    added: usize,
    deleted: usize,
}

fn diff_numstat(
    root: &Path,
    git_root: &Path,
    base_ref: &str,
    staged: bool,
    user_ignores: &[String],
) -> Vec<FileStat> {
    let subdir = subdir_prefix(root, git_root);
    let mut stats = Vec::new();
    let mut seen = HashSet::new();

    if git::has_ref(git_root, base_ref) {
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(git_root)
            .args(["-c", "core.quotepath=false", "diff", "--numstat", "-z"]);
        if staged {
            cmd.arg("--cached");
        }
        cmd.arg(base_ref);
        if let Some(ref sub) = subdir {
            cmd.arg("--").arg(sub);
        }
        if let Ok(out) = cmd.output()
            && out.status.success()
        {
            stats.extend(parse_numstat_z(
                &out.stdout,
                subdir.as_deref(),
                user_ignores,
                &mut seen,
            ));
        }

        if !staged {
            let mut ls = Command::new("git");
            ls.arg("-C").arg(git_root).args([
                "-c",
                "core.quotepath=false",
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
            ]);
            if let Some(ref sub) = subdir {
                ls.arg("--").arg(sub);
            }
            if let Ok(out) = ls.output()
                && out.status.success()
            {
                collect_disk_file_stats(
                    git_root,
                    &out.stdout,
                    subdir.as_deref(),
                    user_ignores,
                    &mut seen,
                    &mut stats,
                );
            }
        }
    } else if staged {
        // Unborn HEAD with --staged: diff index against empty tree without per-file git show.
        let mut cmd = Command::new("git");
        cmd.arg("-C").arg(git_root).args([
            "-c",
            "core.quotepath=false",
            "diff",
            "--cached",
            "--numstat",
            "-z",
            "--root",
        ]);
        if let Some(ref sub) = subdir {
            cmd.arg("--").arg(sub);
        }
        if let Ok(out) = cmd.output()
            && out.status.success()
        {
            stats.extend(parse_numstat_z(
                &out.stdout,
                subdir.as_deref(),
                user_ignores,
                &mut seen,
            ));
        }
    } else {
        // Unborn HEAD without --staged: count staged and untracked files in one ls-files pass.
        let mut ls = Command::new("git");
        ls.arg("-C").arg(git_root).args([
            "-c",
            "core.quotepath=false",
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ]);
        if let Some(ref sub) = subdir {
            ls.arg("--").arg(sub);
        }
        if let Ok(out) = ls.output()
            && out.status.success()
        {
            collect_disk_file_stats(
                git_root,
                &out.stdout,
                subdir.as_deref(),
                user_ignores,
                &mut seen,
                &mut stats,
            );
        }
    }

    stats
}

fn collect_disk_file_stats(
    git_root: &Path,
    nul_paths: &[u8],
    subdir: Option<&str>,
    user_ignores: &[String],
    seen: &mut HashSet<String>,
    stats: &mut Vec<FileStat>,
) {
    for raw in nul_paths.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let git_path = String::from_utf8_lossy(raw).replace('\\', "/");
        if !seen.insert(git_path.clone()) {
            continue;
        }
        let Some(rel) = to_root_rel(&git_path, subdir) else {
            continue;
        };
        if skip_path(&rel) || checks::is_ignored(&rel, &[], user_ignores) {
            continue;
        }
        let added = std::fs::read_to_string(git_root.join(&git_path))
            .map(|s| s.lines().count())
            .unwrap_or(0);
        stats.push(FileStat { added, deleted: 0 });
    }
}

fn parse_numstat_z(
    stdout: &[u8],
    subdir: Option<&str>,
    user_ignores: &[String],
    seen: &mut HashSet<String>,
) -> Vec<FileStat> {
    let mut out = Vec::new();
    let mut iter = stdout.split(|&b| b == 0);
    while let Some(rec) = iter.next() {
        if rec.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(rec);
        let mut parts = text.split('\t');
        let Some(added_s) = parts.next() else {
            continue;
        };
        let Some(deleted_s) = parts.next() else {
            continue;
        };
        let Some(path_s) = parts.next() else {
            continue;
        };
        // Rename entries under `-z` emit `<add>\t<del>\t\0<old>\0<new>\0`.
        let git_path = if path_s.is_empty() {
            let _old = iter.next();
            let Some(new_raw) = iter.next() else {
                break;
            };
            String::from_utf8_lossy(new_raw).replace('\\', "/")
        } else {
            path_s.replace('\\', "/")
        };
        seen.insert(git_path.clone());
        if added_s == "-" || deleted_s == "-" {
            continue;
        }
        let Some(rel) = to_root_rel(&git_path, subdir) else {
            continue;
        };
        if skip_path(&rel) || checks::is_ignored(&rel, &[], user_ignores) {
            continue;
        }
        let (Ok(added), Ok(deleted)) = (added_s.parse::<usize>(), deleted_s.parse::<usize>())
        else {
            continue;
        };
        out.push(FileStat { added, deleted });
    }
    out
}

fn subdir_prefix(root: &Path, git_root: &Path) -> Option<String> {
    let rel = root
        .canonicalize()
        .ok()
        .zip(git_root.canonicalize().ok())
        .and_then(|(r, g)| r.strip_prefix(&g).ok().map(Path::to_path_buf))
        .or_else(|| root.strip_prefix(git_root).ok().map(Path::to_path_buf))?;
    let norm = rel
        .to_string_lossy()
        .replace('\\', "/")
        .trim_matches('/')
        .trim_start_matches("./")
        .to_string();
    (!norm.is_empty() && norm != ".").then_some(norm)
}

fn to_root_rel(git_path: &str, subdir: Option<&str>) -> Option<String> {
    let norm = git_path.trim_start_matches("./");
    match subdir {
        Some(prefix) => norm
            .strip_prefix(&format!("{prefix}/"))
            .map(str::to_string),
        None => Some(norm.to_string()),
    }
}

fn skip_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let lower = lower.trim_start_matches("./");
    if lower.rsplit_once('/').is_some_and(|(dir, _)| {
        dir.split('/').any(|seg| {
            matches!(
                seg,
                "dist" | "vendor" | ".keenrule" | "node_modules" | "target" | "build"
            )
        })
    }) {
        return true;
    }
    let base = lower.rsplit('/').next().unwrap_or(lower);
    base.ends_with(".lock")
        || matches!(base, "package-lock.json" | "pnpm-lock.yaml" | "go.sum")
        || base.ends_with(".min.js")
        || base.ends_with(".map")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempGitRepo {
        dir: PathBuf,
    }

    impl TempGitRepo {
        fn new(name: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "keenrule_diff_size_{name}_{}_{}",
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            run_git(&dir, &["init", "-q", "-b", "main"]);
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

    #[test]
    fn parse_numstat_skips_lockfiles_and_binaries() {
        let mut seen = HashSet::new();
        let raw = b"10\t2\tsrc/a.ts\x00-\t-\timage.png\x004\t0\tCargo.lock\x00";
        let stats = parse_numstat_z(raw, None, &[], &mut seen);
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].added + stats[0].deleted, 12);
        assert!(seen.contains("image.png"));
        assert!(seen.contains("Cargo.lock"));
    }

    #[test]
    fn skip_path_handles_top_level_and_nested_generated_dirs() {
        assert!(skip_path("dist/app.js"));
        assert!(skip_path("vendor/pkg/a.go"));
        assert!(skip_path(".keenrule/cache.json"));
        assert!(skip_path("packages/web/dist/app.js"));
        assert!(skip_path("node_modules/foo/index.js"));
        assert!(skip_path("target/debug/keenrule"));
        assert!(skip_path("build/out.js"));
        assert!(skip_path("Cargo.lock"));
        assert!(skip_path("yarn.lock"));
        assert!(skip_path("package-lock.json"));
        assert!(skip_path("pnpm-lock.yaml"));
        assert!(skip_path("go.sum"));
        assert!(!skip_path("src/clock.rs"));
        assert!(!skip_path("src/app.ts"));
        assert!(!skip_path("BUILD"));
    }

    #[test]
    fn pr_branch_does_not_double_count_and_honors_ignores_and_subdir() {
        let repo = TempGitRepo::new("pr_branch");
        repo.write("README.md", "base\n");
        repo.write("packages/app/base.ts", "export const x = 1;\n");
        repo.commit("init");

        run_git(&repo.dir, &["checkout", "-q", "-b", "feature"]);
        let lines_450 = "const line = 1;\n".repeat(450);
        repo.write("packages/app/feature.ts", &lines_450);
        repo.commit("add 450-line feature");

        // 450 committed lines against main with max_lines = 800 must NOT double-count to 900.
        let committed_only = scan(&repo.dir, &repo.dir, "main", false, 800, &[]);
        assert!(committed_only.is_empty(), "{committed_only:?}");

        // Adding a 400-line untracked file brings total to 850 > 800.
        let lines_400 = "const extra = 2;\n".repeat(400);
        repo.write("other/untracked.ts", &lines_400);
        let over = scan(&repo.dir, &repo.dir, "main", false, 800, &[]);
        assert_eq!(over.len(), 1, "{over:?}");
        assert_eq!(over[0].symbol.as_deref(), Some("850>800"));
        assert!(over[0].fix.contains("blocked by `KEEN010`"));

        // user_ignores skips the untracked file, dropping total back to 450.
        let ignored = scan(
            &repo.dir,
            &repo.dir,
            "main",
            false,
            800,
            &["other/".to_string()],
        );
        assert!(ignored.is_empty(), "{ignored:?}");

        // Subdir scoping (`root != git_root`): scanning `packages/app` ignores `other/untracked.ts`
        // (450 <= 800) while still flagging when threshold is 400 (450 > 400).
        let sub_root = repo.dir.join("packages/app");
        assert!(scan(&sub_root, &repo.dir, "main", false, 800, &[]).is_empty());
        let sub_over = scan(&sub_root, &repo.dir, "main", false, 400, &[]);
        assert_eq!(sub_over.len(), 1, "{sub_over:?}");
        assert_eq!(sub_over[0].symbol.as_deref(), Some("450>400"));
    }
}
