use crate::config::{self, Config};
use crate::git;
use crate::policy;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use walkdir::WalkDir;

#[derive(Debug, Clone, Default)]
pub struct PinReport {
    pub files_scanned: usize,
    pub files_modified: usize,
    pub actions_pinned: usize,
    pub changes: Vec<PinChange>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinChange {
    pub file: String,
    pub line: usize,
    pub original: String,
    pub pinned: String,
}

/// Scans GitHub Actions workflow and composite action files under `root` and pins
/// unpinned `uses:` references to 40-character commit SHAs.
pub fn pin_actions_in_repo(
    root: &Path,
    cfg: &Config,
    dry_run: bool,
) -> Result<PinReport, String> {
    let files = list_action_files(root, config::default_ignore_dirs(), &cfg.ignore);
    let mut cache: HashMap<(String, String), Result<String, String>> = HashMap::new();
    let mut resolve_cached = |owner_repo: &str, git_ref: &str| -> Result<String, String> {
        cache
            .entry((owner_repo.to_string(), git_ref.to_string()))
            .or_insert_with(|| resolve_github_sha(owner_repo, git_ref))
            .clone()
    };

    let mut report = PinReport::default();
    for (rel_path, abs_path) in files {
        let content = fs::read_to_string(&abs_path)
            .map_err(|e| format!("failed to read {rel_path}: {e}"))?;
        let (rewritten, changes, warnings) =
            pin_workflow_content(&rel_path, &content, &mut resolve_cached);

        report.files_scanned += 1;
        report.warnings.extend(warnings);
        if !changes.is_empty() && rewritten != content {
            if !dry_run {
                fs::write(&abs_path, &rewritten)
                    .map_err(|e| format!("failed to write {rel_path}: {e}"))?;
            }
            report.files_modified += 1;
            report.actions_pinned += changes.len();
            report.changes.extend(changes);
        }
    }

    Ok(report)
}

/// Rewrites unpinned GitHub Actions `uses:` lines in `content` using `resolve_sha`.
///
/// Preserves indentation, `- ` list prefixes, and exact line endings (`\r\n` vs `\n`).
pub fn pin_workflow_content<F>(
    rel_path: &str,
    content: &str,
    resolve_sha: &mut F,
) -> (String, Vec<PinChange>, Vec<String>)
where
    F: FnMut(&str, &str) -> Result<String, String>,
{
    let mut out = String::with_capacity(content.len());
    let mut changes = Vec::new();
    let mut warnings = Vec::new();
    let mut run_block_indent: Option<usize> = None;

    for (idx, raw_line) in content.split_inclusive('\n').enumerate() {
        let line_num = idx + 1;
        let (without_nl, nl) = split_line_ending(raw_line);
        let indent = leading_horizontal_ws(without_nl);

        if let Some(block_indent) = run_block_indent {
            if without_nl.trim().is_empty() || indent > block_indent {
                out.push_str(raw_line);
                continue;
            }
            run_block_indent = None;
        }

        let code = strip_yaml_comment(without_nl);
        if code.trim().is_empty() {
            out.push_str(raw_line);
            continue;
        }

        if parse_run_block_start(code) {
            run_block_indent = Some(indent);
            out.push_str(raw_line);
            continue;
        }

        let Some((prefix, rest)) = split_uses_line(without_nl) else {
            out.push_str(raw_line);
            continue;
        };

        let Some(action) = extract_action_value(rest) else {
            out.push_str(raw_line);
            continue;
        };

        let Some((action_path, owner_repo, git_ref)) = unpinned_action_target(action) else {
            out.push_str(raw_line);
            continue;
        };

        match resolve_sha(owner_repo, git_ref) {
            Ok(raw_sha) => {
                let sha = raw_sha.trim();
                if !is_40_char_hex(sha) {
                    warnings.push(format!(
                        "{rel_path}:{line_num}: resolved SHA `{sha}` for `{action}` is not 40 hex characters"
                    ));
                    out.push_str(raw_line);
                    continue;
                }
                let pinned = format!("{action_path}@{sha} # {git_ref}");
                out.push_str(prefix);
                out.push_str(&pinned);
                out.push_str(nl);
                changes.push(PinChange {
                    file: rel_path.to_string(),
                    line: line_num,
                    original: action.to_string(),
                    pinned,
                });
            }
            Err(err) => {
                warnings.push(format!(
                    "{rel_path}:{line_num}: could not resolve `{action}`: {err}"
                ));
                out.push_str(raw_line);
            }
        }
    }

    (out, changes, warnings)
}

/// Resolves a GitHub `owner/repo` tag or branch ref to a 40-character commit SHA via
/// `git ls-remote`, preferring peeled annotated tag commits (`^{}`) over tag objects.
pub fn resolve_github_sha(owner_repo: &str, git_ref: &str) -> Result<String, String> {
    validate_owner_repo(owner_repo)?;
    validate_git_ref(git_ref)?;

    let url = format!("https://github.com/{owner_repo}.git");
    let tag_peeled = format!("refs/tags/{git_ref}^{{}}");
    let tag_ref = format!("refs/tags/{git_ref}");
    let head_ref = format!("refs/heads/{git_ref}");

    let out = Command::new("git")
        .args(["ls-remote", &url, &tag_peeled, &tag_ref, &head_ref])
        .stdin(Stdio::null())
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| format!("failed to run git ls-remote: {e}"))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("git ls-remote exited with {}", out.status)
        } else {
            err
        });
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_ls_remote_sha(&stdout, git_ref)
        .ok_or_else(|| format!("ref `{git_ref}` not found in {url}"))
}

fn parse_ls_remote_sha(stdout: &str, git_ref: &str) -> Option<String> {
    let want_peeled = format!("refs/tags/{git_ref}^{{}}");
    let want_tag = format!("refs/tags/{git_ref}");
    let want_head = format!("refs/heads/{git_ref}");

    let mut peeled = None;
    let mut tag = None;
    let mut head = None;

    for raw in stdout.lines() {
        let line = raw.trim_end_matches('\r');
        let Some((sha, ref_name)) = line.split_once('\t') else {
            continue;
        };
        if !is_40_char_hex(sha) {
            continue;
        }
        if ref_name == want_peeled {
            peeled = Some(sha.to_string());
        } else if ref_name == want_tag {
            tag = Some(sha.to_string());
        } else if ref_name == want_head {
            head = Some(sha.to_string());
        }
    }

    peeled.or(tag).or(head)
}

fn validate_owner_repo(owner_repo: &str) -> Result<(), String> {
    let mut parts = owner_repo.split('/');
    let (Some(owner), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!("invalid GitHub repository `{owner_repo}`"));
    };
    for seg in [owner, repo] {
        let valid = !seg.is_empty()
            && seg != "."
            && seg != ".."
            && !seg.starts_with('-')
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if !valid {
            return Err(format!("invalid GitHub repository `{owner_repo}`"));
        }
    }
    Ok(())
}

fn validate_git_ref(git_ref: &str) -> Result<(), String> {
    let valid = !git_ref.is_empty()
        && !git_ref.starts_with('-')
        && !git_ref.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control());
    if !valid {
        return Err(format!("invalid git ref `{git_ref}`"));
    }
    Ok(())
}

fn split_line_ending(raw_line: &str) -> (&str, &str) {
    if let Some(s) = raw_line.strip_suffix("\r\n") {
        (s, "\r\n")
    } else if let Some(s) = raw_line.strip_suffix('\n') {
        (s, "\n")
    } else {
        (raw_line, "")
    }
}

fn leading_horizontal_ws(s: &str) -> usize {
    s.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count()
}

fn skip_horizontal_ws(s: &str) -> &str {
    &s[leading_horizontal_ws(s)..]
}

fn strip_optional_list_prefix(s: &str) -> Option<&str> {
    let after_dash = s.strip_prefix('-')?;
    let after_ws = skip_horizontal_ws(after_dash);
    (after_ws.len() < after_dash.len()).then_some(after_ws)
}

fn parse_run_block_start(code: &str) -> bool {
    let s = skip_horizontal_ws(code);
    let s = if s.starts_with('-') {
        strip_optional_list_prefix(s)
    } else {
        Some(s)
    };
    let Some(s) = s else {
        return false;
    };
    let Some(after_run) = s.strip_prefix("run") else {
        return false;
    };
    let Some(after_colon) = skip_horizontal_ws(after_run).strip_prefix(':') else {
        return false;
    };
    let rhs = after_colon.trim();
    rhs.is_empty() || is_yaml_block_scalar(rhs)
}

fn is_yaml_block_scalar(rhs: &str) -> bool {
    let Some(first) = rhs.bytes().next() else {
        return false;
    };
    (first == b'|' || first == b'>')
        && rhs[1..]
            .bytes()
            .all(|b| matches!(b, b'-' | b'+' | b'0'..=b'9'))
}

fn split_uses_line(line: &str) -> Option<(&str, &str)> {
    let after_indent = skip_horizontal_ws(line);
    if after_indent.starts_with('#') {
        return None;
    }
    let key_slice = if after_indent.starts_with('-') {
        strip_optional_list_prefix(after_indent)?
    } else {
        after_indent
    };
    let after_uses = key_slice.strip_prefix("uses")?;
    let after_colon = skip_horizontal_ws(after_uses).strip_prefix(':')?;
    let rest = skip_horizontal_ws(after_colon);
    let prefix_len = line.len() - rest.len();
    Some((&line[..prefix_len], rest))
}

fn extract_action_value(rest: &str) -> Option<&str> {
    let first = rest.as_bytes().first().copied()?;
    if first == b'"' || first == b'\'' {
        let bytes = rest.as_bytes();
        let mut i = 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if first == b'"' => {
                    i += 2;
                    continue;
                }
                b'\'' if first == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' => {
                    i += 2;
                    continue;
                }
                b if b == first => {
                    let after_quote = rest[i + 1..].trim_start();
                    if !after_quote.is_empty() && !after_quote.starts_with('#') {
                        return None;
                    }
                    let inner = &rest[1..i];
                    return (!inner.chars().any(char::is_whitespace)).then_some(inner);
                }
                _ => i += 1,
            }
        }
        None
    } else {
        let val = strip_yaml_comment(rest).trim();
        (!val.is_empty() && !val.chars().any(char::is_whitespace)).then_some(val)
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &line[..i];
            }
            _ => {}
        }
        i += 1;
    }
    line
}

fn is_40_char_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn unpinned_action_target(action: &str) -> Option<(&str, &str, &str)> {
    if action.is_empty()
        || action.starts_with("./")
        || action.starts_with("docker://")
        || action.contains("${{")
    {
        return None;
    }
    let (action_path, git_ref) = action.rsplit_once('@')?;
    if git_ref.is_empty() || is_40_char_hex(git_ref) {
        return None;
    }
    let owner_repo = extract_owner_repo(action_path)?;
    Some((action_path, owner_repo, git_ref))
}

fn extract_owner_repo(action_path: &str) -> Option<&str> {
    let mut parts = action_path.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some(&action_path[..owner.len() + 1 + repo.len()])
}

fn list_action_files(
    root: &Path,
    default_ignores: &[&str],
    user_ignores: &[String],
) -> Vec<(String, PathBuf)> {
    let mut files = if let Some(git_files) = git::list_non_ignored_files(root) {
        let mut seen = HashSet::with_capacity(git_files.len());
        git_files
            .into_iter()
            .filter(|rel| seen.insert(rel.clone()))
            .filter(|rel| !is_ignored(rel, default_ignores, user_ignores))
            .filter(|rel| is_github_actions_file(rel))
            .filter_map(|rel| {
                let abs = root.join(&rel);
                abs.is_file().then_some((rel, abs))
            })
            .collect()
    } else {
        let mut out = Vec::new();
        let walker = WalkDir::new(root).into_iter().filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let Ok(rel) = entry.path().strip_prefix(root) else {
                return false;
            };
            !is_ignored(&normalize_rel(rel), default_ignores, user_ignores)
        });
        for entry in walker.flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(rel) = entry.path().strip_prefix(root) else {
                continue;
            };
            let rel_path = normalize_rel(rel);
            if is_github_actions_file(&rel_path) {
                out.push((rel_path, entry.into_path()));
            }
        }
        out
    };

    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

fn is_github_actions_file(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let lower = norm.trim_start_matches("./").to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    if base == "action.yml" || base == "action.yaml" {
        return true;
    }
    let rest = if let Some(r) = lower.strip_prefix(".github/workflows/") {
        r
    } else if let Some(idx) = lower.rfind("/.github/workflows/") {
        &lower[idx + "/.github/workflows/".len()..]
    } else {
        return false;
    };
    !rest.is_empty()
        && !rest.contains('/')
        && (rest.ends_with(".yml") || rest.ends_with(".yaml"))
}

fn normalize_rel(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn is_ignored(rel_path: &str, default_ignores: &[&str], user_ignores: &[String]) -> bool {
    let rel = rel_path.trim_start_matches("./");
    if rel.split('/').any(|seg| default_ignores.contains(&seg)) {
        return true;
    }

    for raw in user_ignores {
        let pat = raw.trim().replace('\\', "/");
        let pat = pat.trim_start_matches("./");
        if pat.is_empty() {
            continue;
        }
        if policy::path_matches_glob(pat, rel) {
            return true;
        }
        let clean = pat.trim_end_matches('/');
        if !clean.contains('/')
            && rel
                .split('/')
                .any(|seg| policy::path_matches_glob(clean, seg))
        {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "11d5960a326750d5838078e36cf38b85af677262";
    const SHA_B: &str = "2222222222222222222222222222222222222222";
    const SHA_C: &str = "3333333333333333333333333333333333333333";

    #[test]
    fn pins_standard_subaction_quoted_and_list_prefix() {
        let input = "\
steps:
  - name: Checkout
    uses: actions/checkout@v4
  - uses: github/codeql-action/upload-sarif@v3
  - name: Cache
    uses: \"Swatinem/rust-cache@v2\"
  - uses: 'actions/setup-node@v4' # old comment
";
        let mut seen = Vec::new();
        let mut resolve = |owner_repo: &str, git_ref: &str| {
            seen.push((owner_repo.to_string(), git_ref.to_string()));
            match (owner_repo, git_ref) {
                ("actions/checkout", "v4") => Ok(SHA_A.to_string()),
                ("github/codeql-action", "v3") => Ok(SHA_B.to_string()),
                ("Swatinem/rust-cache", "v2") => Ok(SHA_C.to_string()),
                ("actions/setup-node", "v4") => Ok(SHA_A.to_string()),
                _ => Err("unexpected ref".to_string()),
            }
        };

        let (out, changes, warnings) =
            pin_workflow_content(".github/workflows/ci.yml", input, &mut resolve);

        assert!(warnings.is_empty());
        assert_eq!(
            seen,
            vec![
                ("actions/checkout".into(), "v4".into()),
                ("github/codeql-action".into(), "v3".into()),
                ("Swatinem/rust-cache".into(), "v2".into()),
                ("actions/setup-node".into(), "v4".into()),
            ]
        );
        let expected = format!(
            "\
steps:
  - name: Checkout
    uses: actions/checkout@{SHA_A} # v4
  - uses: github/codeql-action/upload-sarif@{SHA_B} # v3
  - name: Cache
    uses: Swatinem/rust-cache@{SHA_C} # v2
  - uses: actions/setup-node@{SHA_A} # v4
"
        );
        assert_eq!(out, expected);
        assert_eq!(
            changes,
            vec![
                PinChange {
                    file: ".github/workflows/ci.yml".into(),
                    line: 3,
                    original: "actions/checkout@v4".into(),
                    pinned: format!("actions/checkout@{SHA_A} # v4"),
                },
                PinChange {
                    file: ".github/workflows/ci.yml".into(),
                    line: 4,
                    original: "github/codeql-action/upload-sarif@v3".into(),
                    pinned: format!("github/codeql-action/upload-sarif@{SHA_B} # v3"),
                },
                PinChange {
                    file: ".github/workflows/ci.yml".into(),
                    line: 6,
                    original: "Swatinem/rust-cache@v2".into(),
                    pinned: format!("Swatinem/rust-cache@{SHA_C} # v2"),
                },
                PinChange {
                    file: ".github/workflows/ci.yml".into(),
                    line: 7,
                    original: "actions/setup-node@v4".into(),
                    pinned: format!("actions/setup-node@{SHA_A} # v4"),
                },
            ]
        );
    }

    #[test]
    fn skips_pinned_local_docker_expressions_comments_and_run_blocks() {
        let input = format!(
            "\
steps:
  - uses: actions/checkout@{SHA_A} # v4
  - uses: ./local-action
  - uses: docker://alpine:3.19
  - uses: ${{{{ inputs.ref }}}}
  - uses: actions/checkout@${{{{ inputs.ref }}}}
  # uses: actions/checkout@v4
  - run: |
      cat <<EOF
      uses: actions/checkout@v4
      EOF
  - uses: actions/upload-artifact@v4
"
        );
        let mut called = 0;
        let mut resolve = |owner_repo: &str, git_ref: &str| {
            called += 1;
            assert_eq!(owner_repo, "actions/upload-artifact");
            assert_eq!(git_ref, "v4");
            Ok(SHA_B.to_string())
        };

        let (out, changes, warnings) =
            pin_workflow_content(".github/workflows/ci.yml", &input, &mut resolve);

        assert_eq!(called, 1);
        assert!(warnings.is_empty());
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].line, 12);
        assert!(out.contains(&format!("  - uses: actions/upload-artifact@{SHA_B} # v4\n")));
        assert!(out.contains("      uses: actions/checkout@v4\n"));
        assert!(out.contains("  # uses: actions/checkout@v4\n"));
    }

    #[test]
    fn preserves_crlf_and_missing_trailing_newline() {
        let input = "jobs:\r\n  build:\r\n    steps:\r\n      - uses: actions/checkout@v4";
        let mut resolve = |_owner_repo: &str, _git_ref: &str| Ok(SHA_A.to_string());

        let (out, changes, warnings) =
            pin_workflow_content(".github/workflows/win.yml", input, &mut resolve);

        assert!(warnings.is_empty());
        assert_eq!(changes.len(), 1);
        assert_eq!(
            out,
            format!("jobs:\r\n  build:\r\n    steps:\r\n      - uses: actions/checkout@{SHA_A} # v4")
        );
    }

    #[test]
    fn warns_without_modifying_on_resolve_error_or_invalid_sha() {
        let input = "\
steps:
  - uses: private/action@v1
  - uses: bad/sha@v1
  - uses: actions/checkout@v4
";
        let mut resolve = |owner_repo: &str, _git_ref: &str| match owner_repo {
            "private/action" => Err("authentication failed".to_string()),
            "bad/sha" => Ok("not-a-sha".to_string()),
            _ => Ok(SHA_A.to_string()),
        };

        let (out, changes, warnings) =
            pin_workflow_content(".github/workflows/ci.yml", input, &mut resolve);

        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].contains("private/action@v1"));
        assert!(warnings[0].contains("authentication failed"));
        assert!(warnings[1].contains("bad/sha@v1"));
        assert!(warnings[1].contains("40 hex characters"));
        assert_eq!(changes.len(), 1);
        assert_eq!(
            out,
            format!(
                "\
steps:
  - uses: private/action@v1
  - uses: bad/sha@v1
  - uses: actions/checkout@{SHA_A} # v4
"
            )
        );
    }

    #[test]
    fn parse_ls_remote_prefers_peeled_tag_commit_over_tag_object() {
        let ls_remote = format!(
            "\
{SHA_B}\trefs/tags/v2
{SHA_A}\trefs/tags/v2^{{}}
{SHA_C}\trefs/heads/v2
"
        );
        assert_eq!(parse_ls_remote_sha(&ls_remote, "v2"), Some(SHA_A.into()));

        let lightweight = format!("{SHA_B}\trefs/tags/v2\n{SHA_C}\trefs/heads/v2\n");
        assert_eq!(parse_ls_remote_sha(&lightweight, "v2"), Some(SHA_B.into()));

        let branch_only = format!("{SHA_C}\trefs/heads/main\n");
        assert_eq!(parse_ls_remote_sha(&branch_only, "main"), Some(SHA_C.into()));

        assert_eq!(parse_ls_remote_sha("shortsha\trefs/tags/v2\n", "v2"), None);
    }

    #[test]
    fn detects_action_paths_and_validates_repo_names() {
        assert!(is_github_actions_file(".github/workflows/ci.yml"));
        assert!(is_github_actions_file(".github/workflows/release.yaml"));
        assert!(is_github_actions_file("pkg/.github/workflows/test.yml"));
        assert!(is_github_actions_file("action.yml"));
        assert!(is_github_actions_file(".github/actions/setup/action.yaml"));
        assert!(!is_github_actions_file(".github/workflows/sub/ci.yml"));
        assert!(!is_github_actions_file("src/interaction.yml"));

        assert!(validate_owner_repo("actions/checkout").is_ok());
        assert!(validate_owner_repo("-bad/repo").is_err());
        assert!(validate_owner_repo("../repo").is_err());
        assert!(validate_owner_repo("only-one").is_err());
        assert!(validate_owner_repo("a/b/c").is_err());
    }

    #[test]
    fn pin_actions_in_repo_respects_ignores_without_network() {
        let dir = std::env::temp_dir().join(format!("keenrule-fix-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::create_dir_all(dir.join("examples")).unwrap();
        fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();

        fs::write(
            dir.join(".github/workflows/ci.yml"),
            format!("steps:\n  - uses: actions/checkout@{SHA_A} # v4\n"),
        )
        .unwrap();
        fs::write(
            dir.join("action.yml"),
            format!("runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@{SHA_A}\n"),
        )
        .unwrap();
        fs::write(
            dir.join("examples/action.yml"),
            "runs:\n  steps:\n    - uses: actions/checkout@v4\n",
        )
        .unwrap();
        fs::write(
            dir.join("node_modules/pkg/action.yml"),
            "runs:\n  steps:\n    - uses: actions/checkout@v4\n",
        )
        .unwrap();

        let cfg = Config {
            ignore: vec!["examples/".to_string()],
            ..Config::default()
        };
        let report = pin_actions_in_repo(&dir, &cfg, true).unwrap();
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.files_modified, 0);
        assert_eq!(report.actions_pinned, 0);
        assert!(report.warnings.is_empty());
    }
}
