//! Opt-in-by-presence Python analyzers (ruff, ty, pyright, mypy, bandit, vulture)
//! plus newly added suppressions and weakened tool config.
//!
//! Missing tools degrade silently. Diff scans report only findings that are new
//! versus the base revision.

use crate::git;
use crate::plugins;
use crate::report::{Finding, Severity};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

pub const CHECK_ANALYZERS: &str = "python-analyzers";
pub const CHECK_SILENCED: &str = "silenced-checks";
pub const CODE_ANALYZERS: &str = "KEEN017";
pub const CODE_SILENCED: &str = "KEEN018";

const MAX_ANALYZER_FINDINGS: usize = 50;

pub fn scan_python_quality(
    root: &Path,
    git_root: &Path,
    base_ref: &str,
    staged: bool,
    changed_files: &[String],
    configured_plugins: &HashSet<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let py_changed: Vec<String> = changed_files
        .iter()
        .filter(|p| p.ends_with(".py"))
        .cloned()
        .collect();

    findings.extend(scan_new_suppressions(
        git_root,
        base_ref,
        staged,
        changed_files,
    ));
    findings.extend(scan_weakened_tool_config(
        git_root,
        base_ref,
        staged,
        changed_files,
    ));

    if py_changed.is_empty() {
        return findings;
    }

    let tools: &[ToolSpec] = &[
        ToolSpec {
            name: "ruff",
            command: "ruff",
            kind: ToolKind::Ruff,
        },
        ToolSpec {
            name: "ty",
            command: "ty",
            kind: ToolKind::Ty,
        },
        ToolSpec {
            name: "pyright",
            command: "pyright",
            kind: ToolKind::Pyright,
        },
        ToolSpec {
            name: "mypy",
            command: "mypy",
            kind: ToolKind::Mypy,
        },
        ToolSpec {
            name: "bandit",
            command: "bandit",
            kind: ToolKind::Bandit,
        },
        ToolSpec {
            name: "vulture",
            command: "vulture",
            kind: ToolKind::Vulture,
        },
    ];

    for tool in tools {
        if configured_plugins.contains(tool.name) {
            continue;
        }
        if !tool_enabled_for_repo(tool, root) {
            continue;
        }
        if !command_exists(tool.command) {
            continue;
        }
        let head = run_tool(tool, root, &py_changed);
        let Some(base) = run_tool_on_base_worktree(tool, git_root, base_ref, &py_changed) else {
            continue;
        };
        findings.extend(new_findings(tool.name, &head, &base));
    }

    if findings.len() > MAX_ANALYZER_FINDINGS {
        findings.truncate(MAX_ANALYZER_FINDINGS);
    }
    findings
}

struct ToolSpec {
    name: &'static str,
    command: &'static str,
    kind: ToolKind,
}

#[derive(Clone, Copy)]
enum ToolKind {
    Ruff,
    Ty,
    Pyright,
    Mypy,
    Bandit,
    Vulture,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ToolHit {
    file: String,
    rule: String,
    message: String,
    line: Option<usize>,
}

fn tool_enabled_for_repo(tool: &ToolSpec, root: &Path) -> bool {
    match tool.kind {
        ToolKind::Ruff | ToolKind::Ty => true,
        ToolKind::Pyright => {
            root.join("pyrightconfig.json").exists()
                || file_contains(root, "pyproject.toml", "[tool.pyright]")
        }
        ToolKind::Mypy => {
            root.join("mypy.ini").exists()
                || file_contains(root, "pyproject.toml", "[tool.mypy]")
                || file_contains(root, "setup.cfg", "[mypy]")
        }
        ToolKind::Bandit => {
            root.join(".bandit").exists() || file_contains(root, "pyproject.toml", "[tool.bandit]")
        }
        ToolKind::Vulture => file_contains(root, "pyproject.toml", "[tool.vulture]"),
    }
}

fn file_contains(root: &Path, name: &str, needle: &str) -> bool {
    fs::read_to_string(root.join(name))
        .map(|s| s.contains(needle))
        .unwrap_or(false)
}

fn command_exists(command: &str) -> bool {
    Command::new(command)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
        || Command::new(command)
            .arg("version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
}

fn run_tool(tool: &ToolSpec, cwd: &Path, files: &[String]) -> Vec<ToolHit> {
    let existing: Vec<&str> = files
        .iter()
        .filter(|f| cwd.join(f).exists())
        .map(String::as_str)
        .collect();
    if existing.is_empty() {
        return Vec::new();
    }
    let mut cmd = Command::new(tool.command);
    cmd.current_dir(cwd).stdin(Stdio::null());
    match tool.kind {
        ToolKind::Ruff => {
            cmd.args(["check", "--output-format", "json", "--no-fix"]);
            cmd.args(&existing);
        }
        ToolKind::Ty => {
            cmd.args(["check", "--output-format", "gitlab", "--no-progress"]);
            cmd.args(&existing);
        }
        ToolKind::Pyright => {
            cmd.arg("--outputjson");
            cmd.args(&existing);
        }
        ToolKind::Mypy => {
            cmd.args([
                "--no-error-summary",
                "--show-error-codes",
                "--no-color-output",
                "--hide-error-context",
            ]);
            cmd.args(&existing);
        }
        ToolKind::Bandit => {
            cmd.args(["-f", "json", "-q"]);
            cmd.args(&existing);
        }
        ToolKind::Vulture => {
            cmd.args(&existing);
        }
    }
    let Ok(output) = cmd.output() else {
        return Vec::new();
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_tool_output(tool, cwd, &stdout, &String::from_utf8_lossy(&output.stderr))
}

fn run_tool_on_base_worktree(
    tool: &ToolSpec,
    git_root: &Path,
    base_ref: &str,
    files: &[String],
) -> Option<Vec<ToolHit>> {
    let tmp = std::env::temp_dir().join(format!(
        "keenrule-analyzer-base-{}-{}",
        std::process::id(),
        tool.name
    ));
    let _ = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .args(["worktree", "remove", "--force"])
        .arg(&tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = fs::remove_dir_all(&tmp);
    let added = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .args(["worktree", "add", "--detach"])
        .arg(&tmp)
        .arg(base_ref)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !added.map(|s| s.success()).unwrap_or(false) {
        return None;
    }
    let hits = run_tool(tool, &tmp, files);
    let _ = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .args(["worktree", "remove", "--force"])
        .arg(&tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = fs::remove_dir_all(&tmp);
    Some(hits)
}

fn parse_tool_output(tool: &ToolSpec, root: &Path, stdout: &str, stderr: &str) -> Vec<ToolHit> {
    match tool.kind {
        ToolKind::Ruff => parse_ruff(root, stdout),
        ToolKind::Ty => parse_ty_gitlab(root, stdout),
        ToolKind::Pyright => parse_pyright(root, stdout),
        ToolKind::Mypy => parse_mypy(root, stdout),
        ToolKind::Bandit => parse_bandit(root, stdout),
        ToolKind::Vulture => parse_vulture(root, stdout, stderr),
    }
}

fn parse_ruff(root: &Path, stdout: &str) -> Vec<ToolHit> {
    let findings = plugins::parse_plugin_output(
        "ruff",
        plugins::PluginFormat::Ruff,
        Some("python"),
        root,
        stdout,
    );
    findings
        .into_iter()
        .map(|f| ToolHit {
            file: f.file,
            rule: f.symbol.unwrap_or_else(|| "ruff".into()),
            message: f.message,
            line: f.line,
        })
        .collect()
}

fn parse_ty_gitlab(root: &Path, stdout: &str) -> Vec<ToolHit> {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(stdout.trim()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let file = item
            .pointer("/location/path")
            .and_then(Value::as_str)
            .map(|p| relativize(p, root))
            .unwrap_or_else(|| ".".into());
        let rule = item
            .get("check_name")
            .and_then(Value::as_str)
            .unwrap_or("ty")
            .to_string();
        let message = item
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("ty diagnostic")
            .to_string();
        let line = item
            .pointer("/location/positions/begin/line")
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        out.push(ToolHit {
            file,
            rule,
            message,
            line,
        });
    }
    out
}

fn parse_pyright(root: &Path, stdout: &str) -> Vec<ToolHit> {
    let Ok(val) = serde_json::from_str::<Value>(stdout.trim()) else {
        return Vec::new();
    };
    let Some(items) = val.get("generalDiagnostics").and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .map(|item| ToolHit {
            file: item
                .get("file")
                .and_then(Value::as_str)
                .map(|p| relativize(p, root))
                .unwrap_or_else(|| ".".into()),
            rule: item
                .get("rule")
                .and_then(Value::as_str)
                .unwrap_or("pyright")
                .to_string(),
            message: item
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("pyright diagnostic")
                .to_string(),
            line: item
                .pointer("/range/start/line")
                .and_then(Value::as_u64)
                .map(|n| n as usize + 1),
        })
        .collect()
}

fn parse_mypy(root: &Path, stdout: &str) -> Vec<ToolHit> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        // path:line: error: message  [code]
        let Some((path, rest)) = line.split_once(':') else {
            continue;
        };
        let Some((line_no, rest)) = rest.split_once(':') else {
            continue;
        };
        let Ok(n) = line_no.trim().parse::<usize>() else {
            continue;
        };
        if !rest.contains("error:") {
            continue;
        }
        let rule = rest
            .rsplit_once('[')
            .and_then(|(_, r)| r.strip_suffix(']'))
            .unwrap_or("mypy")
            .to_string();
        out.push(ToolHit {
            file: relativize(path, root),
            rule,
            message: rest.trim().to_string(),
            line: Some(n),
        });
    }
    out
}

fn parse_bandit(root: &Path, stdout: &str) -> Vec<ToolHit> {
    let Ok(val) = serde_json::from_str::<Value>(stdout.trim()) else {
        return Vec::new();
    };
    let Some(items) = val.get("results").and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .map(|item| ToolHit {
            file: item
                .get("filename")
                .and_then(Value::as_str)
                .map(|p| relativize(p, root))
                .unwrap_or_else(|| ".".into()),
            rule: item
                .get("test_id")
                .and_then(Value::as_str)
                .unwrap_or("bandit")
                .to_string(),
            message: item
                .get("issue_text")
                .and_then(Value::as_str)
                .unwrap_or("bandit finding")
                .to_string(),
            line: item
                .get("line_number")
                .and_then(Value::as_u64)
                .map(|n| n as usize),
        })
        .collect()
}

fn parse_vulture(root: &Path, stdout: &str, stderr: &str) -> Vec<ToolHit> {
    let blob = if stdout.trim().is_empty() {
        stderr
    } else {
        stdout
    };
    let mut out = Vec::new();
    for line in blob.lines() {
        // path:line: unused function 'f' (60% confidence)
        let Some((path, rest)) = line.split_once(':') else {
            continue;
        };
        let Some((line_no, msg)) = rest.split_once(':') else {
            continue;
        };
        let Ok(n) = line_no.trim().parse::<usize>() else {
            continue;
        };
        out.push(ToolHit {
            file: relativize(path, root),
            rule: "vulture".into(),
            message: msg.trim().to_string(),
            line: Some(n),
        });
    }
    out
}

fn new_findings(tool: &str, head: &[ToolHit], base: &[ToolHit]) -> Vec<Finding> {
    let base_keys: BTreeSet<(String, String, String)> = base
        .iter()
        .map(|h| (h.file.clone(), h.rule.clone(), normalize_msg(&h.message)))
        .collect();
    let mut out = Vec::new();
    for hit in head {
        let key = (
            hit.file.clone(),
            hit.rule.clone(),
            normalize_msg(&hit.message),
        );
        if base_keys.contains(&key) {
            continue;
        }
        out.push(Finding {
            code: CODE_ANALYZERS.to_string(),
            check: CHECK_ANALYZERS.to_string(),
            severity: Severity::Warning,
            language: Some("python".into()),
            file: hit.file.clone(),
            line: hit.line,
            symbol: Some(format!("{tool}:{}", hit.rule)),
            message: format!("{tool} reported a new finding: {}", hit.message),
            fix: format!(
                "Fix the new `{tool}` finding `{}` in `{}` rather than suppressing it.",
                hit.rule, hit.file
            ),
            docs_url: None,
        });
    }
    out
}

fn normalize_msg(msg: &str) -> String {
    msg.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn relativize(raw: &str, root: &Path) -> String {
    let path = raw.replace('\\', "/");
    let root_s = root.to_string_lossy().replace('\\', "/");
    path.strip_prefix(&root_s)
        .map(|s| s.trim_start_matches('/').to_string())
        .unwrap_or(path)
}

struct SuppressionHit<'a> {
    line_no: usize,
    line: &'a str,
    marker: &'a str,
}

fn read_head(git_root: &Path, staged: bool, file: &str) -> String {
    if staged {
        git::file_at_ref(git_root, "", file).unwrap_or_default()
    } else {
        fs::read_to_string(git_root.join(file)).unwrap_or_default()
    }
}

fn scan_new_suppressions(
    git_root: &Path,
    base_ref: &str,
    staged: bool,
    changed_files: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    const MARKERS: &[&str] = &[
        "# noqa",
        "# ruff: noqa",
        "# type: ignore",
        "# ty: ignore",
        "# pyright: ignore",
        "# mypy: ignore",
        "# pylint: disable",
        "# nosec",
    ];
    for file in changed_files {
        if !(file.ends_with(".py") || file.ends_with(".pyi")) || is_test_path(file) {
            continue;
        }
        let added = git::added_lines_with_numbers(git_root, base_ref, staged, file);
        let hits: Vec<SuppressionHit<'_>> = added
            .iter()
            .flat_map(|(line_no, line)| {
                MARKERS.iter().flat_map(move |&marker| {
                    line.match_indices(marker).map(move |_| SuppressionHit {
                        line_no: *line_no,
                        line: line.as_str(),
                        marker,
                    })
                })
            })
            .collect();
        if hits.is_empty() {
            continue;
        }

        let base_src = git::file_at_ref(git_root, base_ref, file).unwrap_or_default();
        let head_src = read_head(git_root, staged, file);
        let mut remaining: BTreeMap<&str, usize> = MARKERS
            .iter()
            .filter_map(|&m| {
                let net = count_occ(&head_src, m).saturating_sub(count_occ(&base_src, m));
                (net > 0).then_some((m, net))
            })
            .collect();
        if remaining.is_empty() {
            continue;
        }

        let base_lines: BTreeSet<&str> = base_src.lines().map(str::trim).collect();
        let mut selected = vec![false; hits.len()];
        // Prefer added lines that did not exist verbatim (trimmed) at base before falling back
        // to duplicate added lines when the net suppression count still increased.
        for only_unseen in [true, false] {
            for (idx, hit) in hits.iter().enumerate() {
                if selected[idx] || (only_unseen && base_lines.contains(hit.line.trim())) {
                    continue;
                }
                if let Some(budget) = remaining.get_mut(hit.marker)
                    && *budget > 0
                {
                    *budget -= 1;
                    selected[idx] = true;
                }
            }
        }
        for (idx, hit) in hits.into_iter().enumerate() {
            if !selected[idx] {
                continue;
            }
            findings.push(Finding {
                code: CODE_SILENCED.to_string(),
                check: CHECK_SILENCED.to_string(),
                severity: Severity::Warning,
                language: Some("python".into()),
                file: file.clone(),
                line: Some(hit.line_no),
                symbol: Some(hit.marker.to_string()),
                message: format!("Added suppression `{}` in '{file}'.", hit.marker),
                fix: format!(
                    "Remove `{}` from '{file}' and fix the underlying lint or type error.",
                    hit.marker
                ),
                docs_url: None,
            });
        }
    }
    findings
}

fn scan_weakened_tool_config(
    git_root: &Path,
    base_ref: &str,
    staged: bool,
    changed_files: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file in changed_files {
        let name = Path::new(file)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !matches!(
            name,
            "pyproject.toml"
                | "ruff.toml"
                | ".ruff.toml"
                | "ty.toml"
                | "mypy.ini"
                | "setup.cfg"
                | "pyrightconfig.json"
        ) {
            continue;
        }
        let base = git::file_at_ref(git_root, base_ref, file).unwrap_or_default();
        let head = read_head(git_root, staged, file);
        findings.extend(diff_tool_config(file, &base, &head));
    }
    findings
}

fn diff_tool_config(file: &str, base: &str, head: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let checks: &[(&str, &str)] = &[
        ("extend-ignore", "ruff extend-ignore grew"),
        ("disable_error_code", "mypy disable_error_code grew"),
        ("ignore_errors", "type checker ignore_errors enabled"),
        ("typeCheckingMode", "pyright typeCheckingMode changed"),
    ];
    let head_ruff = ruff_ignore_lines(head);
    let base_ruff = ruff_ignore_lines(base);
    if head_ruff.len() > base_ruff.len() {
        let line = first_new_or_last_line(&base_ruff, &head_ruff);
        findings.push(Finding {
            code: CODE_SILENCED.to_string(),
            check: CHECK_SILENCED.to_string(),
            severity: Severity::Warning,
            language: Some("python".into()),
            file: file.to_string(),
            line,
            symbol: Some("ruff-ignore".into()),
            message: format!("'{file}' weakened tool config: ruff/flake8 ignore list grew."),
            fix: format!("Restore the previous ruff ignore settings in '{file}'."),
            docs_url: None,
        });
    }
    for (needle, label) in checks {
        if count_occ(head, needle) > count_occ(base, needle) {
            let base_hits: Vec<(usize, &str)> = base
                .lines()
                .enumerate()
                .filter_map(|(i, l)| l.contains(needle).then_some((i + 1, l)))
                .collect();
            let head_hits: Vec<(usize, &str)> = head
                .lines()
                .enumerate()
                .filter_map(|(i, l)| l.contains(needle).then_some((i + 1, l)))
                .collect();
            findings.push(Finding {
                code: CODE_SILENCED.to_string(),
                check: CHECK_SILENCED.to_string(),
                severity: Severity::Warning,
                language: Some("python".into()),
                file: file.to_string(),
                line: first_new_or_last_line(&base_hits, &head_hits),
                symbol: Some((*needle).to_string()),
                message: format!("'{file}' weakened tool config: {label}."),
                fix: format!("Restore the previous `{needle}` settings in '{file}'."),
                docs_url: None,
            });
        }
    }
    if base.contains("strict = true")
        && !head.contains("strict = true")
        && head.contains("[tool.mypy]")
    {
        findings.push(Finding {
            code: CODE_SILENCED.to_string(),
            check: CHECK_SILENCED.to_string(),
            severity: Severity::Warning,
            language: Some("python".into()),
            file: file.to_string(),
            line: find_line_containing(head, "[tool.mypy]"),
            symbol: Some("mypy-strict".into()),
            message: format!("'{file}' turned off mypy strict mode."),
            fix: format!("Re-enable `strict = true` under `[tool.mypy]` in '{file}'."),
            docs_url: None,
        });
    }
    findings
}

fn count_occ(src: &str, needle: &str) -> usize {
    src.matches(needle).count()
}

fn find_line_containing(src: &str, needle: &str) -> Option<usize> {
    src.lines()
        .enumerate()
        .find_map(|(idx, line)| line.contains(needle).then_some(idx + 1))
}

fn first_new_or_last_line(base: &[(usize, &str)], head: &[(usize, &str)]) -> Option<usize> {
    head.iter()
        .find(|(_, l)| !base.iter().any(|(_, b)| b == l))
        .or_else(|| head.last())
        .map(|(n, _)| *n)
}

fn ruff_ignore_lines(src: &str) -> Vec<(usize, &str)> {
    let mut in_ruff = false;
    let mut lines = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('[') {
            in_ruff = t.contains("ruff") || t.contains("flake8");
            continue;
        }
        if in_ruff
            && (t.starts_with("ignore")
                || t.starts_with("extend-ignore")
                || t.contains("ignore ="))
        {
            lines.push((idx + 1, line));
        }
    }
    lines
}

fn is_test_path(path: &str) -> bool {
    let n = path.replace('\\', "/");
    n.contains("/tests/")
        || n.starts_with("tests/")
        || n.contains("/test_")
        || n.ends_with("_test.py")
        || n.ends_with("conftest.py")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_ruff_hits_exclude_base_duplicates() {
        let head = vec![ToolHit {
            file: "a.py".into(),
            rule: "F401".into(),
            message: "unused".into(),
            line: Some(1),
        }];
        let base = head.clone();
        assert!(new_findings("ruff", &head, &base).is_empty());
        assert_eq!(new_findings("ruff", &head, &[]).len(), 1);
    }

    struct TempGitRepo(std::path::PathBuf);

    impl TempGitRepo {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "keenrule_analyzers_{label}_{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            let repo = Self(path);
            repo.git(&["init", "-q"]);
            repo.git(&["config", "user.email", "test@example.com"]);
            repo.git(&["config", "user.name", "Test"]);
            repo
        }

        fn git(&self, args: &[&str]) {
            let out = Command::new("git")
                .arg("-C")
                .arg(&self.0)
                .args(args)
                .output()
                .expect("git failed");
            assert!(out.status.success(), "git {args:?} failed");
        }
    }

    impl Drop for TempGitRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn scan_new_suppressions_reports_exact_line_numbers() {
        let repo = TempGitRepo::new("sup");
        let tmp = &repo.0;

        fs::write(
            tmp.join("app.py"),
            "def f():\n    a = 1\n    b = 2\n    return a + b\n",
        )
        .unwrap();
        repo.git(&["add", "app.py"]);
        repo.git(&["commit", "-q", "-m", "init"]);

        fs::write(
            tmp.join("app.py"),
            "def f():\n    a = 1\n    b = 2\n    c = 3\n    x = a + b  # noqa: BLE001\n    y = c\n    z: int = \"bad\"  # type: ignore[assignment]\n    return x + y\n",
        )
        .unwrap();

        let findings = scan_new_suppressions(tmp, "HEAD", false, &["app.py".to_string()]);
        assert_eq!(findings.len(), 2, "unexpected findings: {findings:?}");
        assert_eq!(findings[0].code, CODE_SILENCED);
        assert_eq!(findings[0].symbol.as_deref(), Some("# noqa"));
        assert_eq!(findings[0].line, Some(5));
        assert_eq!(findings[1].code, CODE_SILENCED);
        assert_eq!(findings[1].symbol.as_deref(), Some("# type: ignore"));
        assert_eq!(findings[1].line, Some(7));

        // Verify scan_weakened_tool_config reads the git index when staged=true even if working tree reverted.
        fs::write(tmp.join("pyproject.toml"), "[tool.mypy]\nstrict = true\n").unwrap();
        repo.git(&["add", "pyproject.toml"]);
        repo.git(&["commit", "-q", "-m", "add pyproject"]);
        fs::write(tmp.join("pyproject.toml"), "[tool.mypy]\nstrict = false\n").unwrap();
        repo.git(&["add", "pyproject.toml"]);
        fs::write(tmp.join("pyproject.toml"), "[tool.mypy]\nstrict = true\n").unwrap();
        let staged_hits =
            scan_weakened_tool_config(tmp, "HEAD", true, &["pyproject.toml".to_string()]);
        assert_eq!(staged_hits.len(), 1);
        assert_eq!(staged_hits[0].symbol.as_deref(), Some("mypy-strict"));
        assert_eq!(staged_hits[0].line, Some(1));
    }

    #[test]
    fn diff_tool_config_populates_line_numbers() {
        let base = "\
[tool.ruff.lint]
select = [\"E\"]

[tool.mypy]
strict = true
";
        let head = "\
[tool.ruff.lint]
select = [\"E\"]
extend-ignore = [\"F401\"]

[tool.mypy]
strict = false
disable_error_code = [\"arg-type\"]
";
        let findings = diff_tool_config("pyproject.toml", base, head);
        let line_of = |sym: &str| {
            findings
                .iter()
                .find(|f| f.symbol.as_deref() == Some(sym))
                .and_then(|f| f.line)
        };
        assert_eq!(line_of("ruff-ignore"), Some(3));
        assert_eq!(line_of("extend-ignore"), Some(3));
        assert_eq!(line_of("mypy-strict"), Some(5));
        assert_eq!(line_of("disable_error_code"), Some(7));
    }

    #[test]
    fn scan_new_suppressions_ignores_moved_or_reformatted_and_flags_net_new() {
        let repo = TempGitRepo::new("net_sup");
        let tmp = &repo.0;

        fs::write(
            tmp.join("progress.py"),
            "def f():\n    x: int = \"bad\"  # type: ignore[assignment]\n    return x\n",
        )
        .unwrap();
        repo.git(&["add", "progress.py"]);
        repo.git(&["commit", "-q", "-m", "init"]);

        // Reindenting/wrapping the existing line must stay quiet.
        fs::write(
            tmp.join("progress.py"),
            "def f():\n    if True:\n        x: int = \"bad\"  # type: ignore[assignment]\n        return x\n    return 0\n",
        )
        .unwrap();
        assert!(
            scan_new_suppressions(tmp, "HEAD", false, &["progress.py".to_string()]).is_empty()
        );

        // Moving the existing line and adding a brand-new suppression flags only the new line.
        fs::write(
            tmp.join("progress.py"),
            "def f():\n    if True:\n        x: int = \"bad\"  # type: ignore[assignment]\n        y: str = 1  # type: ignore[assignment]\n        return x\n    return y\n",
        )
        .unwrap();
        let added = scan_new_suppressions(tmp, "HEAD", false, &["progress.py".to_string()]);
        assert_eq!(added.len(), 1, "unexpected findings: {added:?}");
        assert_eq!(added[0].symbol.as_deref(), Some("# type: ignore"));
        assert_eq!(added[0].line, Some(4));

        // Duplicating an existing suppression line or adding a second identical marker on the same line still triggers KEEN018.
        fs::write(
            tmp.join("progress.py"),
            "def f():\n    x: int = \"bad\"  # type: ignore[assignment]\n    x: int = \"bad\"  # type: ignore[assignment]\n    return x\n",
        )
        .unwrap();
        let dup = scan_new_suppressions(tmp, "HEAD", false, &["progress.py".to_string()]);
        assert_eq!(dup.len(), 1, "unexpected findings: {dup:?}");
        assert_eq!(dup[0].symbol.as_deref(), Some("# type: ignore"));

        fs::write(
            tmp.join("progress.py"),
            "def f():\n    x: int = \"bad\"  # type: ignore[assignment]  # type: ignore[arg-type]\n    return x\n",
        )
        .unwrap();
        let same_line = scan_new_suppressions(tmp, "HEAD", false, &["progress.py".to_string()]);
        assert_eq!(same_line.len(), 1, "unexpected findings: {same_line:?}");
        assert_eq!(same_line[0].symbol.as_deref(), Some("# type: ignore"));
        assert_eq!(same_line[0].line, Some(2));

        // Staged check reads index rather than reverted working tree.
        fs::write(
            tmp.join("progress.py"),
            "def f():\n    x: int = \"bad\"  # type: ignore[assignment]\n    import os  # noqa: F401\n    return x\n",
        )
        .unwrap();
        repo.git(&["add", "progress.py"]);
        fs::write(
            tmp.join("progress.py"),
            "def f():\n    x: int = \"bad\"  # type: ignore[assignment]\n    return x\n",
        )
        .unwrap();
        let staged = scan_new_suppressions(tmp, "HEAD", true, &["progress.py".to_string()]);
        assert_eq!(staged.len(), 1, "unexpected findings: {staged:?}");
        assert_eq!(staged[0].symbol.as_deref(), Some("# noqa"));
        assert_eq!(staged[0].line, Some(3));
    }
}
