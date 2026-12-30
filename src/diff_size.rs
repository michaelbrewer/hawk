//! `HAWK023`: opt-in diff-size threshold for oversized pull requests.

use crate::git;
use crate::report::{Finding, Severity};
use std::path::Path;
use std::process::Command;

pub const RULE_CODE: &str = "HAWK023";
pub const CHECK_NAME: &str = "diff-size";
pub const DEFAULT_MAX_DIFF_LINES: usize = 800;

pub fn scan(git_root: &Path, base_ref: &str, staged: bool, max_lines: usize) -> Vec<Finding> {
    let threshold = if max_lines == 0 {
        DEFAULT_MAX_DIFF_LINES
    } else {
        max_lines
    };
    let stats = diff_numstat(git_root, base_ref, staged);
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
        fix: "Split the change into smaller pull requests, or raise `max_diff_lines` after a reviewer agrees the size is justified.".to_string(),
    }]
}

struct FileStat {
    added: usize,
    deleted: usize,
}

fn diff_numstat(git_root: &Path, base_ref: &str, staged: bool) -> Vec<FileStat> {
    let mut stats = Vec::new();
    if git::has_ref(git_root, base_ref) {
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(git_root)
            .args(["-c", "core.quotepath=false", "diff", "--numstat"]);
        if staged {
            cmd.arg("--cached");
        }
        cmd.arg(base_ref);
        if let Ok(out) = cmd.output()
            && out.status.success()
        {
            stats.extend(parse_numstat(&String::from_utf8_lossy(&out.stdout)));
        }
    }

    if !staged && let Some(files) = git::list_non_ignored_files(git_root) {
        for rel in files {
            if git::has_ref(git_root, base_ref)
                && git::file_at_ref(git_root, base_ref, &rel).is_some()
            {
                continue;
            }
            if skip_path(&rel) {
                continue;
            }
            let added = std::fs::read_to_string(git_root.join(&rel))
                .map(|s| s.lines().count())
                .unwrap_or(0);
            stats.push(FileStat { added, deleted: 0 });
        }
    }
    stats
}

fn parse_numstat(stdout: &str) -> Vec<FileStat> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let mut parts = line.split('\t');
        let Some(added) = parts.next() else {
            continue;
        };
        let Some(deleted) = parts.next() else {
            continue;
        };
        let Some(path) = parts.next() else {
            continue;
        };
        if added == "-" || deleted == "-" || skip_path(path) {
            continue;
        }
        let Ok(added) = added.parse::<usize>() else {
            continue;
        };
        let Ok(deleted) = deleted.parse::<usize>() else {
            continue;
        };
        out.push(FileStat { added, deleted });
    }
    out
}

fn skip_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    lower.ends_with("lock")
        || lower.ends_with(".lock")
        || lower.ends_with("package-lock.json")
        || lower.ends_with("cargo.lock")
        || lower.ends_with("pnpm-lock.yaml")
        || lower.ends_with("yarn.lock")
        || lower.ends_with("go.sum")
        || lower.contains("/dist/")
        || lower.contains("/vendor/")
        || lower.ends_with(".min.js")
        || lower.ends_with(".map")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_numstat_skips_lockfiles_and_binaries() {
        let stats = parse_numstat("10\t2\tsrc/a.ts\n-\t-\timage.png\n4\t0\tCargo.lock\n");
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].added + stats[0].deleted, 12);
    }
}
