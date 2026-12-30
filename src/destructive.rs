//! Pattern-matched destructive command guard for agent pre-tool hooks.
//!
//! This is a guardrail, not a sandbox: agents can still obfuscate commands,
//! and hosts that do not run the hook are unprotected.

use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestructiveHit {
    pub kind: &'static str,
    pub reason: String,
}

fn git_reset_hard() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bgit(?:\.exe)?\s+reset\s+--hard\b").unwrap())
}

fn git_clean() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bgit(?:\.exe)?\s+clean\b").unwrap())
}

fn git_force_push() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bgit(?:\.exe)?\s+push\b[^\n]*?(?:--force(?:-with-lease)?|\s-f\b)").unwrap()
    })
}

fn schema_reset() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:supabase\s+db\s+reset|prisma\s+migrate\s+reset|prisma\s+db\s+push\s+--force-reset|drizzle-kit\s+push\b[^\n]*--force|dropdb\b|DROP\s+DATABASE\b)",
        )
        .unwrap()
    })
}

fn recursive_rm() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:rm\s+-[a-zA-Z]*r[a-zA-Z]*|Remove-Item\b[^\n]*-Recurse)").unwrap()
    })
}

/// Classify a shell command. `cwd` is the project directory used to decide
/// whether a recursive delete escapes the workspace.
pub fn classify_command(command: &str, cwd: Option<&Path>) -> Option<DestructiveHit> {
    let command = command.trim();
    if command.is_empty() {
        return None;
    }
    if git_reset_hard().is_match(command) {
        return Some(hit(
            "git-reset-hard",
            "Hawk blocked `git reset --hard` because it discards uncommitted work. Re-run it yourself if this is intentional.",
        ));
    }
    if git_clean().is_match(command) {
        return Some(hit(
            "git-clean",
            "Hawk blocked `git clean` because it deletes untracked files. Re-run it yourself if this is intentional.",
        ));
    }
    if git_force_push().is_match(command) {
        return Some(hit(
            "git-force-push",
            "Hawk blocked a force push. Confirm the remote branch and ask a human before rewriting published history.",
        ));
    }
    if schema_reset().is_match(command) {
        return Some(hit(
            "schema-reset",
            "Hawk blocked a destructive schema/database reset or forced push. Confirm the target database with a human first.",
        ));
    }
    if recursive_rm().is_match(command) && recursive_delete_escapes_project(command, cwd) {
        return Some(hit(
            "recursive-delete-outside-project",
            "Hawk blocked a recursive delete that targets a path outside the project (or a home/root path). Delete project files with a narrower path instead.",
        ));
    }
    None
}

fn hit(kind: &'static str, reason: &str) -> DestructiveHit {
    DestructiveHit {
        kind,
        reason: format!(
            "{reason} Pattern matching is a guardrail, not a sandbox: obfuscated commands can still slip through."
        ),
    }
}

fn looks_absolute_path(token: &str) -> bool {
    Path::new(token).is_absolute()
        || token.starts_with('/')
        || token.starts_with('\\')
        || token.as_bytes().get(1) == Some(&b':')
}

fn path_is_within(path: &Path, cwd: &Path) -> bool {
    let path_norm = path.to_string_lossy().replace('\\', "/");
    let cwd_norm = cwd.to_string_lossy().replace('\\', "/");
    path_norm == cwd_norm || path_norm.starts_with(&(cwd_norm.trim_end_matches('/').to_string() + "/"))
}

fn recursive_delete_escapes_project(command: &str, cwd: Option<&Path>) -> bool {
    let lower = command.to_ascii_lowercase();
    if lower.contains("remove-item")
        && lower.contains(" -recurse")
        && (lower.contains("c:\\") || lower.contains("$home") || lower.contains(".."))
    {
        return true;
    }

    let Some(cwd) = cwd else {
        // Without a project root, only flag obviously catastrophic targets.
        return lower.contains(" /") || lower.contains(" ~") || lower.contains("..");
    };
    let cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());

    for token in command.split_whitespace() {
        let cleaned = token.trim_matches(|c| c == '"' || c == '\'' || c == ';');
        if cleaned.starts_with('-') || cleaned.eq_ignore_ascii_case("rm") || cleaned.eq_ignore_ascii_case("sudo")
        {
            continue;
        }
        if cleaned == "/" || cleaned == "~" || cleaned.starts_with("~/") || cleaned == ".." || cleaned.starts_with("../")
        {
            return true;
        }
        // Windows `Path::is_absolute` is false for Unix paths such as `/tmp/outside`,
        // but agent shells still emit those paths. Treat a leading slash as absolute.
        if looks_absolute_path(cleaned) {
            let path = PathBuf::from(cleaned);
            let resolved = path.canonicalize().unwrap_or(path);
            if !path_is_within(&resolved, &cwd) {
                return true;
            }
        }
    }
    false
}

/// Extract a shell command from common agent hook payloads.
pub fn command_from_hook_payload(stdin_json: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(stdin_json).ok()?;
    for pointer in [
        "/toolInput/command",
        "/tool_input/command",
        "/toolArgs/command",
        "/tool_args/command",
        "/command",
        "/toolInput/cmd",
        "/tool_input/cmd",
    ] {
        if let Some(cmd) = value.pointer(pointer).and_then(|v| v.as_str())
            && !cmd.is_empty()
        {
            return Some(cmd.to_string());
        }
    }
    if let Some(args) = value.get("toolArgs").or_else(|| value.get("tool_args")) {
        if let Some(cmd) = args.get("command").and_then(|v| v.as_str())
            && !cmd.is_empty()
        {
            return Some(cmd.to_string());
        }
        if let Some(raw) = args.as_str()
            && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(raw)
            && let Some(cmd) = parsed.get("command").and_then(|v| v.as_str())
        {
            return Some(cmd.to_string());
        }
    }
    None
}

pub fn cwd_from_hook_payload(stdin_json: &str) -> Option<PathBuf> {
    let value: serde_json::Value = serde_json::from_str(stdin_json).ok()?;
    value
        .get("cwd")
        .and_then(|v| v.as_str())
        .or_else(|| value.get("workspaceRoot").and_then(|v| v.as_str()))
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn flags_destructive_git_and_schema_commands() {
        assert_eq!(
            classify_command("git reset --hard HEAD~1", None).unwrap().kind,
            "git-reset-hard"
        );
        assert_eq!(
            classify_command("git clean -fd", None).unwrap().kind,
            "git-clean"
        );
        assert_eq!(
            classify_command("git push --force origin main", None)
                .unwrap()
                .kind,
            "git-force-push"
        );
        assert_eq!(
            classify_command("supabase db reset", None).unwrap().kind,
            "schema-reset"
        );
        assert_eq!(
            classify_command("rm -r /tmp/outside", Some(Path::new("/tmp/hawk-project")))
                .expect("Unix absolute delete outside the project must be flagged on every OS")
                .kind,
            "recursive-delete-outside-project"
        );
        assert!(classify_command("git status", None).is_none());
        assert!(classify_command("git push origin main", None).is_none());
    }

    #[test]
    fn allows_recursive_delete_inside_project_but_flags_escape() {
        let cwd = Path::new("/tmp/hawk-project");
        assert!(classify_command("rm -rf node_modules", Some(cwd)).is_none());
        assert!(classify_command("rm -rf /tmp/hawk-project/dist", Some(cwd)).is_none());
        assert_eq!(
            classify_command("rm -rf /", Some(cwd)).unwrap().kind,
            "recursive-delete-outside-project"
        );
        assert_eq!(
            classify_command("rm -rf ../outside", Some(cwd)).unwrap().kind,
            "recursive-delete-outside-project"
        );
    }
}
