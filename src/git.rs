use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileStatus {
    Added,
    Modified,
    Deleted,
    Renamed { old_path: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: String,
    pub status: FileStatus,
}

pub fn repo_root(path: &Path) -> Option<PathBuf> {
    let out = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let root = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if root.is_empty() {
        None
    } else {
        Some(PathBuf::from(root))
    }
}

pub fn has_ref(root: &Path, git_ref: &str) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", "--quiet", git_ref])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn changed_files(root: &Path, base: &str, staged: bool) -> Result<Vec<FileChange>, String> {
    let mut changes = Vec::new();
    let mut seen = HashSet::new();

    if has_ref(root, base) {
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(root)
            .args(["-c", "core.quotepath=false", "diff", "--name-status", "-M"]);
        if staged {
            cmd.arg("--cached");
        }
        cmd.arg(base);

        let out = cmd
            .output()
            .map_err(|e| format!("failed to run git diff: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("git diff failed: {err}"));
        }

        let stdout = String::from_utf8_lossy(&out.stdout);
        for change in parse_name_status(&stdout) {
            if seen.insert(change.path.clone()) {
                changes.push(change);
            }
        }
    } else {
        // Repo has no commits yet: treat tracked staged files as Added.
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["-c", "core.quotepath=false", "ls-files"])
            .output()
            .map_err(|e| format!("failed to run git ls-files: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("git ls-files failed: {err}"));
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let path = line.trim();
            if !path.is_empty() && seen.insert(path.to_string()) {
                changes.push(FileChange {
                    path: path.to_string(),
                    status: FileStatus::Added,
                });
            }
        }
    }

    if !staged {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args([
                "-c",
                "core.quotepath=false",
                "ls-files",
                "--others",
                "--exclude-standard",
            ])
            .output()
            .map_err(|e| format!("failed to run git ls-files --others: {e}"))?;
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let path = line.trim();
                if !path.is_empty() && seen.insert(path.to_string()) {
                    changes.push(FileChange {
                        path: path.to_string(),
                        status: FileStatus::Added,
                    });
                }
            }
        }
    }

    Ok(changes)
}

/// Returns line additions/deletions keyed by git-root-relative path (forward slashes),
/// preserving lockfiles, binaries (`(None, None)`), and rename targets.
pub fn diff_numstat_all(
    root: &Path,
    base: &str,
    staged: bool,
) -> HashMap<String, (Option<usize>, Option<usize>)> {
    let has_base = has_ref(root, base);
    if !has_base && !staged {
        return HashMap::new();
    }

    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(root)
        .args(["-c", "core.quotepath=false", "diff", "--numstat", "-M", "-z"]);
    if staged {
        cmd.arg("--cached");
    }
    if has_base {
        cmd.arg(base);
    } else {
        cmd.arg("--root");
    }

    let Ok(out) = cmd.output() else {
        return HashMap::new();
    };
    if !out.status.success() {
        return HashMap::new();
    }

    parse_numstat_z(&out.stdout)
}

pub fn file_at_ref(root: &Path, git_ref: &str, rel_path: &str) -> Option<String> {
    let spec = format!("{git_ref}:{rel_path}");
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["show", &spec])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Lists all tracked files under `root` via a single `git ls-files -z` call.
pub fn list_tracked_files(root: &Path) -> Option<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "core.quotepath=false", "ls-files", "-z"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_nul_paths(&out.stdout))
}

/// Lists all tracked and non-ignored untracked files under `root` respecting `.gitignore`.
pub fn list_non_ignored_files(root: &Path) -> Option<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.quotepath=false",
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_nul_paths(&out.stdout))
}

fn parse_nul_paths(stdout: &[u8]) -> Vec<String> {
    stdout
        .split(|&b| b == 0)
        .filter(|raw| !raw.is_empty())
        .map(|raw| String::from_utf8_lossy(raw).replace('\\', "/"))
        .collect()
}

pub fn added_line_map(
    git_root: &Path,
    base_ref: &str,
    staged: bool,
) -> HashMap<String, BTreeSet<usize>> {
    if !has_ref(git_root, base_ref) {
        return HashMap::new();
    }
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(git_root).args([
        "-c",
        "core.quotepath=false",
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "-U0",
        "-M",
    ]);
    if staged {
        cmd.arg("--cached");
    }
    cmd.arg(base_ref);
    match cmd.output() {
        Ok(out) if out.status.success() => {
            let diff = String::from_utf8_lossy(&out.stdout);
            crate::coverage::parse_unified_diff_added_lines(&diff)
        }
        _ => HashMap::new(),
    }
}

pub fn added_lines_with_numbers(
    root: &Path,
    base: &str,
    staged: bool,
    rel_path: &str,
) -> Vec<(usize, String)> {
    if has_ref(root, base) {
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(root)
            .args(["-c", "core.quotepath=false", "diff", "-U0"]);
        if staged {
            cmd.arg("--cached");
        }
        cmd.arg(base).arg("--").arg(rel_path);

        if let Ok(out) = cmd.output()
            && out.status.success()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if !stdout.trim().is_empty() {
                return parse_added_lines_with_numbers(&stdout);
            }
            // Empty diff on a file that didn't exist at base means it's untracked.
            if !staged && file_at_ref(root, base, rel_path).is_none() {
                return read_lines_with_numbers(&root.join(rel_path));
            }
            return Vec::new();
        }
    }

    // No base ref (unborn HEAD) or diff unavailable: return all lines of the file.
    if staged && let Some(staged_content) = file_at_ref(root, "", rel_path) {
        return numbered_lines(&staged_content);
    }
    read_lines_with_numbers(&root.join(rel_path))
}

pub fn added_lines(root: &Path, base: &str, staged: bool, rel_path: &str) -> Vec<String> {
    added_lines_with_numbers(root, base, staged, rel_path)
        .into_iter()
        .map(|(_, line)| line)
        .collect()
}

fn parse_added_lines_with_numbers(diff: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut next_line: usize = 0;
    let mut remaining_new: usize = 0;

    for line in diff.lines() {
        if remaining_new > 0 {
            if let Some(added) = line.strip_prefix('+') {
                out.push((next_line, added.to_string()));
                next_line += 1;
                remaining_new -= 1;
                continue;
            } else if line.starts_with(' ') {
                next_line += 1;
                remaining_new -= 1;
                continue;
            } else if line.starts_with('-') || line.starts_with('\\') {
                continue;
            } else {
                // Truncated hunk fallback: allow header parsing below.
                remaining_new = 0;
            }
        }

        if line.starts_with("@@ ")
            && let Some((start, count)) = parse_hunk_new_range(line)
        {
            next_line = start;
            remaining_new = count;
        }
    }

    out
}

fn parse_hunk_new_range(header: &str) -> Option<(usize, usize)> {
    let body = header.strip_prefix("@@ ")?;
    let end = body.find(" @@")?;
    let plus_part = body[..end]
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix('+'))?;
    if let Some((start, count)) = plus_part.split_once(',') {
        Some((start.parse().ok()?, count.parse().ok()?))
    } else {
        Some((plus_part.parse().ok()?, 1))
    }
}

fn numbered_lines(content: &str) -> Vec<(usize, String)> {
    content
        .lines()
        .enumerate()
        .map(|(idx, line)| (idx + 1, line.to_string()))
        .collect()
}

fn read_lines_with_numbers(path: &Path) -> Vec<(usize, String)> {
    fs::read_to_string(path)
        .map(|s| numbered_lines(&s))
        .unwrap_or_default()
}

fn parse_numstat_z(raw: &[u8]) -> HashMap<String, (Option<usize>, Option<usize>)> {
    let mut stats = HashMap::new();
    let mut iter = raw.split(|&b| b == 0);

    while let Some(rec) = iter.next() {
        if rec.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(rec);
        let mut parts = text.splitn(3, '\t');
        let (Some(added_s), Some(deleted_s), Some(path_s)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };

        // Rename entries under `-M -z` emit `<add>\t<del>\t\0<old_path>\0<new_path>\0`.
        let path = if path_s.is_empty() {
            let _old = iter.next();
            let Some(new_raw) = iter.next() else {
                break;
            };
            String::from_utf8_lossy(new_raw).replace('\\', "/")
        } else {
            path_s.replace('\\', "/")
        };
        if path.is_empty() {
            continue;
        }

        let counts = if added_s == "-" || deleted_s == "-" {
            (None, None)
        } else {
            let (Ok(added), Ok(deleted)) = (added_s.parse::<usize>(), deleted_s.parse::<usize>())
            else {
                continue;
            };
            (Some(added), Some(deleted))
        };
        stats.insert(path, counts);
    }

    stats
}

fn parse_name_status(stdout: &str) -> Vec<FileChange> {
    let mut changes = Vec::new();
    for line in stdout.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split('\t');
        let Some(code) = parts.next() else {
            continue;
        };
        let status_char = code.as_bytes().first().copied().unwrap_or(0);
        match status_char {
            b'A' => {
                if let Some(path) = parts.next() {
                    changes.push(FileChange {
                        path: path.to_string(),
                        status: FileStatus::Added,
                    });
                }
            }
            b'M' | b'T' => {
                if let Some(path) = parts.next() {
                    changes.push(FileChange {
                        path: path.to_string(),
                        status: FileStatus::Modified,
                    });
                }
            }
            b'D' => {
                if let Some(path) = parts.next() {
                    changes.push(FileChange {
                        path: path.to_string(),
                        status: FileStatus::Deleted,
                    });
                }
            }
            b'R' => {
                if let (Some(old_path), Some(new_path)) = (parts.next(), parts.next()) {
                    changes.push(FileChange {
                        path: new_path.to_string(),
                        status: FileStatus::Renamed {
                            old_path: old_path.to_string(),
                        },
                    });
                }
            }
            b'C' => {
                if let (Some(_old_path), Some(new_path)) = (parts.next(), parts.next()) {
                    changes.push(FileChange {
                        path: new_path.to_string(),
                        status: FileStatus::Added,
                    });
                }
            }
            _ => {}
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_name_status_variants() {
        let sample = "A\tsrc/new.rs\nM\tsrc/lib.rs\nD\ttests/old_test.rs\nR100\tsrc/a.rs\tsrc/b.rs\nC095\tsrc/b.rs\tsrc/c.rs\n";
        let parsed = parse_name_status(sample);
        assert_eq!(
            parsed,
            vec![
                FileChange {
                    path: "src/new.rs".into(),
                    status: FileStatus::Added,
                },
                FileChange {
                    path: "src/lib.rs".into(),
                    status: FileStatus::Modified,
                },
                FileChange {
                    path: "tests/old_test.rs".into(),
                    status: FileStatus::Deleted,
                },
                FileChange {
                    path: "src/b.rs".into(),
                    status: FileStatus::Renamed {
                        old_path: "src/a.rs".into(),
                    },
                },
                FileChange {
                    path: "src/c.rs".into(),
                    status: FileStatus::Added,
                },
            ]
        );
    }

    #[test]
    fn parses_added_lines_with_exact_hunk_numbers() {
        let diff = "\
diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -2,0 +3,2 @@ def existing():
+a = 1  # noqa: F841
+++not-a-header
@@ -8,2 +10,0 @@ def removed():
-old_one()
-old_two()
@@ -15 +15 @@ def replaced():
-old()
+new()  # type: ignore
@@ -20,2 +20,3 @@ def with_context():
 keep()
+added_ctx()
 keep_after()
";
        assert_eq!(
            parse_added_lines_with_numbers(diff),
            vec![
                (3, "a = 1  # noqa: F841".to_string()),
                (4, "++not-a-header".to_string()),
                (15, "new()  # type: ignore".to_string()),
                (21, "added_ctx()".to_string()),
            ]
        );
    }

    #[test]
    fn added_lines_with_numbers_handles_diffs_untracked_and_unborn_head() {
        let tmp = std::env::temp_dir().join(format!("keenrule_git_lines_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let git = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&tmp)
                .args(args)
                .output()
                .expect("git failed");
            assert!(out.status.success(), "git {args:?} failed");
        };

        git(&["init", "-q"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);

        // Unborn HEAD: staged content comes from index, unstaged from disk.
        fs::write(tmp.join("app.py"), "a = 1\nb = 2\nc = 3\n").unwrap();
        git(&["add", "app.py"]);
        fs::write(tmp.join("app.py"), "a = 1\nb = 2\nc = 3\nd = 4\n").unwrap();
        assert_eq!(
            added_lines_with_numbers(&tmp, "HEAD", true, "app.py"),
            vec![
                (1, "a = 1".to_string()),
                (2, "b = 2".to_string()),
                (3, "c = 3".to_string()),
            ]
        );
        assert_eq!(
            added_lines_with_numbers(&tmp, "HEAD", false, "app.py"),
            vec![
                (1, "a = 1".to_string()),
                (2, "b = 2".to_string()),
                (3, "c = 3".to_string()),
                (4, "d = 4".to_string()),
            ]
        );

        git(&["add", "app.py"]);
        git(&["commit", "-q", "-m", "init"]);

        // Modified tracked file: exact 1-based line numbers from diff hunks.
        fs::write(
            tmp.join("app.py"),
            "a = 1\nb = 2\nc = 3\nd = 4\ne = 5  # noqa: BLE001\n",
        )
        .unwrap();
        assert_eq!(
            added_lines_with_numbers(&tmp, "HEAD", false, "app.py"),
            vec![(5, "e = 5  # noqa: BLE001".to_string())]
        );

        // Untracked file: all lines 1-based.
        fs::write(tmp.join("new.py"), "x = 1\ny = 2  # type: ignore\n").unwrap();
        assert_eq!(
            added_lines_with_numbers(&tmp, "HEAD", false, "new.py"),
            vec![
                (1, "x = 1".to_string()),
                (2, "y = 2  # type: ignore".to_string()),
            ]
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_numstat_z_normal_renames_binary_and_spaces() {
        let raw = b"12\t3\tsrc/lib.rs\x00\
            5\t2\t\x00src/old name.rs\x00src/new name.rs\x00\
            0\t0\t\x00a.rs\x00b.rs\x00\
            -\t-\tassets/logo.png\x00\
            -\t-\t\x00assets/old.png\x00assets/new.png\x00\
            1\t0\tdir with spaces/my file.txt\x00\
            4\t1\tCargo.lock\x00\
            2\t1\tdir/a\tb.txt\x00";

        let parsed = parse_numstat_z(raw);
        assert_eq!(parsed.get("src/lib.rs"), Some(&(Some(12), Some(3))));
        assert_eq!(parsed.get("src/new name.rs"), Some(&(Some(5), Some(2))));
        assert!(!parsed.contains_key("src/old name.rs"));
        assert_eq!(parsed.get("b.rs"), Some(&(Some(0), Some(0))));
        assert!(!parsed.contains_key("a.rs"));
        assert_eq!(parsed.get("assets/logo.png"), Some(&(None, None)));
        assert_eq!(parsed.get("assets/new.png"), Some(&(None, None)));
        assert!(!parsed.contains_key("assets/old.png"));
        assert_eq!(
            parsed.get("dir with spaces/my file.txt"),
            Some(&(Some(1), Some(0)))
        );
        assert_eq!(parsed.get("Cargo.lock"), Some(&(Some(4), Some(1))));
        assert_eq!(parsed.get("dir/a\tb.txt"), Some(&(Some(2), Some(1))));
        assert_eq!(parsed.len(), 8);
    }

    #[test]
    fn parses_numstat_z_ignores_empty_and_truncated_entries() {
        let raw = b"\x00bad\x00abc\tdef\tsrc/x.rs\x003\t1\t\x00only_old.rs";
        let parsed = parse_numstat_z(raw);
        assert!(parsed.is_empty());
    }

    #[test]
    fn diff_numstat_all_handles_real_repo_and_non_git_dir() {
        let base = std::env::temp_dir().join(format!("keenrule-git-numstat-{}", std::process::id()));
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let _guard = Cleanup(base.clone());

        assert!(diff_numstat_all(&base, "HEAD", false).is_empty());

        let run = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&base)
                .args(args)
                .output()
                .expect("git must be installed");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run(&["init", "-q", "-b", "main"]);
        run(&["config", "user.email", "test@keenrule.dev"]);
        run(&["config", "user.name", "Keenrule Test"]);
        fs::write(base.join("old name.rs"), "fn a() {}\nfn b() {}\n").unwrap();
        fs::write(base.join("Cargo.lock"), "v1\n").unwrap();
        run(&["add", "-A"]);

        // Unborn HEAD + --staged must read index line counts even if disk diverges.
        fs::write(base.join("Cargo.lock"), "v1\nv2\nv3\n").unwrap();
        let unborn_staged = diff_numstat_all(&base, "HEAD", true);
        assert_eq!(unborn_staged.get("old name.rs"), Some(&(Some(2), Some(0))));
        assert_eq!(unborn_staged.get("Cargo.lock"), Some(&(Some(1), Some(0))));
        fs::write(base.join("Cargo.lock"), "v1\n").unwrap();

        run(&["commit", "-q", "-m", "init"]);

        run(&["mv", "old name.rs", "new name.rs"]);
        fs::write(base.join("Cargo.lock"), "v1\nv2\n").unwrap();
        fs::write(base.join("blob.bin"), [0u8, 1, 2, 3]).unwrap();
        run(&["add", "blob.bin"]);

        let staged = diff_numstat_all(&base, "HEAD", true);
        assert_eq!(staged.get("new name.rs"), Some(&(Some(0), Some(0))));
        assert_eq!(staged.get("blob.bin"), Some(&(None, None)));
        assert!(!staged.contains_key("Cargo.lock"));

        let working = diff_numstat_all(&base, "HEAD", false);
        assert_eq!(working.get("new name.rs"), Some(&(Some(0), Some(0))));
        assert_eq!(working.get("Cargo.lock"), Some(&(Some(1), Some(0))));
        assert_eq!(working.get("blob.bin"), Some(&(None, None)));

        let tracked = list_tracked_files(&base).unwrap();
        assert!(tracked.contains(&"new name.rs".to_string()));
        assert!(tracked.contains(&"blob.bin".to_string()));
        fs::write(base.join("untracked.txt"), "hi\n").unwrap();
        let tracked_after = list_tracked_files(&base).unwrap();
        assert!(!tracked_after.contains(&"untracked.txt".to_string()));
        let non_ignored = list_non_ignored_files(&base).unwrap();
        assert!(non_ignored.contains(&"untracked.txt".to_string()));
    }

    #[test]
    fn added_line_map_ignores_mnemonic_prefix_ext_diff_and_tracks_renames() {
        let base = std::env::temp_dir().join(format!(
            "keenrule_git_added_map_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("migrations")).unwrap();

        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = Cleanup(base.clone());

        let run = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&base)
                .args(args)
                .output()
                .expect("git must be installed");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run(&["init", "-q", "-b", "main"]);
        run(&["config", "user.email", "test@keenrule.dev"]);
        run(&["config", "user.name", "Keenrule Test"]);
        // Enable mnemonic prefixes (i/, w/), forced color, and a broken external diff tool to verify overrides.
        run(&["config", "diff.mnemonicPrefix", "true"]);
        run(&["config", "diff.external", "false"]);
        run(&["config", "color.diff", "always"]);

        fs::write(base.join("migrations/001.sql"), "CREATE TABLE a (id int);\n").unwrap();
        fs::write(
            base.join("migrations/002_old.sql"),
            "CREATE TABLE b (id int);\nCREATE INDEX idx_b ON b(id);\n",
        )
        .unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "init"]);

        // Stage a rename + appended line and modify another file in working tree.
        run(&["mv", "migrations/002_old.sql", "migrations/002_new.sql"]);
        fs::write(
            base.join("migrations/002_new.sql"),
            "CREATE TABLE b (id int);\nCREATE INDEX idx_b ON b(id);\nDROP TABLE b;\n",
        )
        .unwrap();
        run(&["add", "migrations/002_new.sql"]);
        fs::write(
            base.join("migrations/001.sql"),
            "CREATE TABLE a (id int);\nTRUNCATE a;\n",
        )
        .unwrap();

        let staged = added_line_map(&base, "HEAD", true);
        assert_eq!(
            staged.get("migrations/002_new.sql"),
            Some(&BTreeSet::from([3usize])),
            "staged map: {staged:?}"
        );
        assert!(!staged.contains_key("migrations/001.sql"), "{staged:?}");

        let working = added_line_map(&base, "HEAD", false);
        assert_eq!(
            working.get("migrations/001.sql"),
            Some(&BTreeSet::from([2usize])),
            "working map: {working:?}"
        );
        assert_eq!(
            working.get("migrations/002_new.sql"),
            Some(&BTreeSet::from([3usize])),
            "working map: {working:?}"
        );
    }
}
