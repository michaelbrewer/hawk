use std::collections::HashSet;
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
    let mut files = Vec::new();
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(raw).replace('\\', "/");
        files.push(s);
    }
    Some(files)
}

pub fn added_lines(root: &Path, base: &str, staged: bool, rel_path: &str) -> Vec<String> {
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
                return stdout
                    .lines()
                    .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
                    .map(|l| l[1..].to_string())
                    .collect();
            }
            // Empty diff on a file that didn't exist at base means it's untracked.
            if !staged && file_at_ref(root, base, rel_path).is_none() {
                return read_lines_from_disk(&root.join(rel_path));
            }
            return Vec::new();
        }
    }

    // No base ref (unborn HEAD) or diff unavailable: return all lines of the file.
    if staged && let Some(staged_content) = file_at_ref(root, "", rel_path) {
        return staged_content.lines().map(String::from).collect();
    }
    read_lines_from_disk(&root.join(rel_path))
}

fn read_lines_from_disk(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .map(|s| s.lines().map(String::from).collect())
        .unwrap_or_default()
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
}
