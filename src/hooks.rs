use crate::report::{CheckReport, Finding, Severity};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookTarget {
    All,
    Antigravity,
    Claude,
    Cursor,
    Grok,
    Git,
}

/// Install or idempotently update AI agent and Git guardrail hooks under `root`.
/// Returns the list of written file paths.
pub fn install_hooks(root: &Path, target: HookTarget) -> Result<Vec<PathBuf>, String> {
    let mut written = Vec::new();
    match target {
        HookTarget::All => {
            written.extend(install_antigravity(root)?);
            written.extend(install_claude(root)?);
            written.extend(install_cursor(root)?);
            written.extend(install_grok(root)?);
            written.extend(install_git(root, false)?);
        }
        HookTarget::Antigravity => written.extend(install_antigravity(root)?),
        HookTarget::Claude => written.extend(install_claude(root)?),
        HookTarget::Cursor => written.extend(install_cursor(root)?),
        HookTarget::Grok => written.extend(install_grok(root)?),
        HookTarget::Git => written.extend(install_git(root, true)?),
    }
    Ok(written)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AntigravityStopInput {
    #[serde(default)]
    continuation_active: bool,
}

#[derive(Debug, Serialize)]
struct AntigravityStopDecision {
    decision: &'static str,
    reason: String,
}

/// Format the JSON response for an Antigravity `Stop` hook invocation.
///
/// Allows stopping (`"{}"`) if `report.passed` is true or `continuationActive` is
/// already true (preventing infinite continuation loops). Otherwise instructs
/// Antigravity to continue and fix the top 10 findings.
pub fn format_antigravity_stop_response(stdin_json: &str, report: &CheckReport) -> String {
    let input: AntigravityStopInput = serde_json::from_str(stdin_json).unwrap_or_default();

    if input.continuation_active || report.passed {
        return "{}".to_string();
    }

    let mut ordered: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .chain(
            report
                .findings
                .iter()
                .filter(|f| f.severity != Severity::Error),
        )
        .collect();

    let error_count = if report.summary.errors > 0 {
        report.summary.errors
    } else {
        let counted = ordered
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count();
        if counted > 0 { counted } else { ordered.len() }
    };

    let total = ordered.len();
    ordered.truncate(10);

    let mut reason = format!(
        "Hawk guardrail check failed with {error_count} error(s). Fix these before stopping:"
    );
    for (idx, f) in ordered.iter().enumerate() {
        let loc = match f.line {
            Some(line) => format!("{}:{line}", f.file),
            None => f.file.clone(),
        };
        reason.push_str(&format!(
            "\n{}. {} ({loc}): {} — Fix: {}",
            idx + 1,
            f.code,
            f.message,
            f.fix
        ));
    }
    if total > 10 {
        reason.push_str(&format!(
            "\n... and {} more finding(s). Run `hawk check` for full output.",
            total - 10
        ));
    }

    let payload = AntigravityStopDecision {
        decision: "continue",
        reason,
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
}

fn install_antigravity(root: &Path) -> Result<Vec<PathBuf>, String> {
    let hooks_path = root.join(".agents/hooks.json");
    let mut hooks_obj = read_json_object(&hooks_path)?;
    hooks_obj.insert(
        "hawk-guardrail".to_string(),
        json!({
            "Stop": [
                {
                    "type": "command",
                    "command": "hawk hook-antigravity-stop",
                    "timeout": 20
                }
            ]
        }),
    );
    let hooks_written = write_json_object(&hooks_path, &hooks_obj)?;

    let rules_path = root.join(".agents/rules/hawk.md");
    let rules_written = write_text_file(&rules_path, ANTIGRAVITY_RULE_MD)?;

    Ok(vec![hooks_written, rules_written])
}

fn install_claude(root: &Path) -> Result<Vec<PathBuf>, String> {
    let settings_path = root.join(".claude/settings.json");
    let mut root_obj = read_json_object(&settings_path)?;
    let hooks = ensure_object_field(&mut root_obj, "hooks", &settings_path)?;
    let stop = ensure_array_field(hooks, "Stop", &settings_path)?;

    let already_present = stop.iter().any(|entry| {
        entry.get("command").and_then(Value::as_str) == Some("hawk check")
            || entry
                .get("hooks")
                .and_then(Value::as_array)
                .is_some_and(|list| {
                    list.iter()
                        .any(|h| h.get("command").and_then(Value::as_str) == Some("hawk check"))
                })
    });

    if !already_present {
        stop.push(json!({
            "hooks": [
                {
                    "type": "command",
                    "command": "hawk check"
                }
            ]
        }));
    }

    let written = write_json_object(&settings_path, &root_obj)?;
    Ok(vec![written])
}

fn install_cursor(root: &Path) -> Result<Vec<PathBuf>, String> {
    let hooks_path = root.join(".cursor/hooks.json");
    let mut root_obj = read_json_object(&hooks_path)?;
    root_obj
        .entry("version".to_string())
        .or_insert_with(|| json!(1));
    let hooks = ensure_object_field(&mut root_obj, "hooks", &hooks_path)?;
    let stop = ensure_array_field(hooks, "stop", &hooks_path)?;

    let already_present = stop
        .iter()
        .any(|entry| entry.get("command").and_then(Value::as_str) == Some("hawk check"));
    if !already_present {
        stop.push(json!({ "command": "hawk check" }));
    }

    let hooks_written = write_json_object(&hooks_path, &root_obj)?;
    let rules_path = root.join(".cursor/rules/hawk.mdc");
    let rules_written = write_text_file(&rules_path, CURSOR_RULE_MDC)?;

    Ok(vec![hooks_written, rules_written])
}

fn install_grok(root: &Path) -> Result<Vec<PathBuf>, String> {
    let hooks_path = root.join(".grok/hooks/hawk.json");
    let mut root_obj = read_json_object(&hooks_path)?;

    let pre_tool_use = ensure_array_field(&mut root_obj, "PreToolUse", &hooks_path)?;
    let has_pre = pre_tool_use.iter().any(|entry| {
        entry.get("matcher").and_then(Value::as_str) == Some("git_commit")
            && entry.get("command").and_then(Value::as_str) == Some("hawk check --staged")
    });
    if !has_pre {
        pre_tool_use.push(json!({
            "matcher": "git_commit",
            "type": "command",
            "command": "hawk check --staged",
            "description": "Run hawk guardrails on staged changes before git commits (scoped so unrelated shell commands are skipped)"
        }));
    }

    let stop = ensure_array_field(&mut root_obj, "Stop", &hooks_path)?;
    let has_stop = stop
        .iter()
        .any(|entry| entry.get("command").and_then(Value::as_str) == Some("hawk check"));
    if !has_stop {
        stop.push(json!({
            "type": "command",
            "command": "hawk check",
            "description": "Run hawk guardrails before concluding an agent turn"
        }));
    }

    let hooks_written = write_json_object(&hooks_path, &root_obj)?;
    let doc_path = root.join(".grok/hawk-agent.md");
    let doc_written = write_text_file(&doc_path, GROK_AGENT_MD)?;

    Ok(vec![hooks_written, doc_written])
}

fn install_git(root: &Path, required: bool) -> Result<Vec<PathBuf>, String> {
    let Some(hooks_dir) = resolve_git_hooks_dir(root)? else {
        if required {
            return Err(format!(
                "not a git repository: {} does not exist",
                root.join(".git").display()
            ));
        }
        return Ok(Vec::new());
    };

    fs::create_dir_all(&hooks_dir)
        .map_err(|e| format!("failed to create {}: {e}", hooks_dir.display()))?;

    let hook_path = hooks_dir.join("pre-commit");
    if hook_path.exists() {
        let existing = fs::read_to_string(&hook_path)
            .map_err(|e| format!("failed to read {}: {e}", hook_path.display()))?;
        if !existing.contains("hawk check") {
            let mut updated = existing;
            if !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str("\n# hawk-guardrail\nhawk check --staged\n");
            fs::write(&hook_path, updated)
                .map_err(|e| format!("failed to write {}: {e}", hook_path.display()))?;
        }
    } else {
        fs::write(&hook_path, GIT_PRE_COMMIT_SH)
            .map_err(|e| format!("failed to write {}: {e}", hook_path.display()))?;
    }

    make_executable(&hook_path)?;
    Ok(vec![hook_path])
}

fn resolve_git_hooks_dir(root: &Path) -> Result<Option<PathBuf>, String> {
    let dot_git = root.join(".git");
    if !dot_git.exists() {
        return Ok(None);
    }
    if dot_git.is_dir() {
        return Ok(Some(dot_git.join("hooks")));
    }
    let content = fs::read_to_string(&dot_git)
        .map_err(|e| format!("failed to read {}: {e}", dot_git.display()))?;
    let gitdir = content
        .lines()
        .find_map(|line| line.strip_prefix("gitdir:").map(str::trim))
        .ok_or_else(|| format!("invalid .git file at {}", dot_git.display()))?;
    let resolved = Path::new(gitdir);
    let git_path = if resolved.is_absolute() {
        resolved.to_path_buf()
    } else {
        root.join(resolved)
    };
    Ok(Some(git_path.join("hooks")))
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let metadata =
        fs::metadata(path).map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    let mut perms = metadata.permissions();
    let mode = perms.mode();
    perms.set_mode(mode | 0o755);
    fs::set_permissions(path, perms)
        .map_err(|e| format!("failed to chmod {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn read_json_object(path: &Path) -> Result<Map<String, Value>, String> {
    if !path.exists() {
        return Ok(Map::new());
    }
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(Map::new());
    }
    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err(format!("{} must contain a top-level JSON object", path.display())),
    }
}

fn write_json_object(path: &Path, map: &Map<String, Value>) -> Result<PathBuf, String> {
    let mut json = serde_json::to_string_pretty(&Value::Object(map.clone()))
        .map_err(|e| format!("failed to serialize {}: {e}", path.display()))?;
    json.push('\n');
    write_text_file(path, &json)
}

fn write_text_file(path: &Path, content: &str) -> Result<PathBuf, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    fs::write(path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(path.to_path_buf())
}

fn ensure_object_field<'a>(
    map: &'a mut Map<String, Value>,
    key: &str,
    path: &Path,
) -> Result<&'a mut Map<String, Value>, String> {
    let entry = map
        .entry(key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    entry
        .as_object_mut()
        .ok_or_else(|| format!("expected JSON object at `{key}` in {}", path.display()))
}

fn ensure_array_field<'a>(
    map: &'a mut Map<String, Value>,
    key: &str,
    path: &Path,
) -> Result<&'a mut Vec<Value>, String> {
    let entry = map
        .entry(key.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    entry
        .as_array_mut()
        .ok_or_else(|| format!("expected JSON array at `{key}` in {}", path.display()))
}

const ANTIGRAVITY_RULE_MD: &str = r#"# Hawk Guardrail Rules

Before concluding any task, run `hawk check` and resolve every reported error.

- Never delete, comment out, or skip existing tests to make checks or builds pass.
- Never write assertion-free tests; every test must assert concrete behavior or outputs.
- Add or update tests whenever you add or change production code.
- Remove unused or dead code left behind by refactors.
"#;

const CURSOR_RULE_MDC: &str = r#"---
description: Hawk guardrail rules for test integrity, assertions, and dead code
alwaysApply: true
---

# Hawk Guardrail Rules

Before finishing a change, run `hawk check` and fix all reported errors.

- Do not delete, comment out, or skip existing tests.
- Every test must include meaningful assertions — never write assertion-free tests.
- Add or update tests for modified or newly added production code.
- Clean up unused symbols and dead code introduced by your edits.
"#;

const GROK_AGENT_MD: &str = r#"# Hawk Guardrails for Grok CLI & Grokbot

## Agent Rules

Run `hawk check` before concluding any turn and resolve all errors:

- Never delete, comment out, or skip existing tests.
- Never write assertion-free tests; assert real behavior and edge cases.
- Pair production code changes with tests and remove dead code.

## Grok CLI (`.grok/config.toml`)

Wire `.grok/hooks/hawk.json` and these instructions into `.grok/config.toml`:

```toml
[hooks]
config = ".grok/hooks/hawk.json"

[instructions]
files = [".grok/hawk-agent.md"]
```

The installed hook runs `hawk check --staged` on `PreToolUse` (`matcher = "git_commit"`) before commits (avoiding overhead on every shell command) and `hawk check` on `Stop`.

## Grokbot PR / CI Integration

Use machine-readable output in automated PR review and CI workflows:

```sh
# Structured JSON for PR bot comments and automated triage
hawk check --base origin/main --format json

# SARIF for code-scanning annotations (GitHub Code Scanning / CI)
hawk check --base origin/main --format sarif
```
"#;

const GIT_PRE_COMMIT_SH: &str = r#"#!/usr/bin/env sh
# hawk-guardrail pre-commit hook
set -e
hawk check --staged
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::ReportSummary;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hawk-hooks-test-{}-{}-{id}",
                label,
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_finding(idx: usize, severity: Severity) -> Finding {
        Finding {
            code: format!("HAWK{:03}", (idx % 6) + 1),
            check: "require-assertions".to_string(),
            severity,
            language: Some("rust".to_string()),
            file: format!("src/mod_{idx}.rs"),
            line: Some(10 + idx),
            symbol: Some(format!("test_case_{idx}")),
            message: format!("Test {idx} has no assertions"),
            fix: format!("Add an assert! verifying behavior in test_case_{idx}"),
        }
    }

    fn make_report(findings: Vec<Finding>) -> CheckReport {
        CheckReport {
            schema_version: "1".to_string(),
            tool: "hawk".to_string(),
            repo_name: "demo".to_string(),
            base_ref: Some("HEAD".to_string()),
            passed: true,
            elapsed_ms: 12,
            files_scanned: 3,
            bytes_scanned: 0,
            tokens_saved_estimate: 0,
            languages_detected: vec!["rust".to_string()],
            checks_run: vec!["require-assertions".to_string()],
            summary: ReportSummary::default(),
            findings,
        }
        .finalize()
    }

    #[test]
    fn install_all_creates_expected_files_and_valid_json() {
        let dir = TempDir::new("all");
        fs::create_dir_all(dir.path().join(".git")).expect("create .git");

        let written = install_hooks(dir.path(), HookTarget::All).expect("install all hooks");
        assert_eq!(written.len(), 8);

        // Antigravity
        let ag_hooks: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".agents/hooks.json")).unwrap(),
        )
        .expect("valid .agents/hooks.json");
        assert_eq!(
            ag_hooks["hawk-guardrail"]["Stop"][0]["command"],
            "hawk hook-antigravity-stop"
        );
        assert_eq!(ag_hooks["hawk-guardrail"]["Stop"][0]["type"], "command");
        assert_eq!(ag_hooks["hawk-guardrail"]["Stop"][0]["timeout"], 20);
        assert!(dir.path().join(".agents/rules/hawk.md").exists());

        // Claude Code
        let claude: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap(),
        )
        .expect("valid .claude/settings.json");
        assert_eq!(
            claude["hooks"]["Stop"][0]["hooks"][0]["command"],
            "hawk check"
        );

        // Cursor
        let cursor: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".cursor/hooks.json")).unwrap(),
        )
        .expect("valid .cursor/hooks.json");
        assert_eq!(cursor["hooks"]["stop"][0]["command"], "hawk check");
        assert!(dir.path().join(".cursor/rules/hawk.mdc").exists());

        // Grok
        let grok: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".grok/hooks/hawk.json")).unwrap(),
        )
        .expect("valid .grok/hooks/hawk.json");
        assert_eq!(grok["PreToolUse"][0]["matcher"], "git_commit");
        assert_eq!(grok["PreToolUse"][0]["command"], "hawk check --staged");
        assert_eq!(grok["Stop"][0]["command"], "hawk check");
        let grok_doc = fs::read_to_string(dir.path().join(".grok/hawk-agent.md")).unwrap();
        assert!(grok_doc.contains(".grok/config.toml"));
        assert!(grok_doc.contains("git_commit"));
        assert!(grok_doc.contains("--format json"));
        assert!(grok_doc.contains("--format sarif"));

        // Git pre-commit
        let git_hook_path = dir.path().join(".git/hooks/pre-commit");
        let git_hook = fs::read_to_string(&git_hook_path).unwrap();
        assert!(git_hook.contains("hawk check --staged"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&git_hook_path).unwrap().permissions().mode();
            assert_ne!(mode & 0o111, 0, "pre-commit hook must be executable");
        }
    }

    #[test]
    fn git_hook_skips_in_all_and_errors_when_explicit_without_git_dir() {
        let dir = TempDir::new("nogit");
        let written = install_hooks(dir.path(), HookTarget::All).expect("all skips missing .git");
        assert_eq!(written.len(), 7);
        assert!(!dir.path().join(".git/hooks/pre-commit").exists());

        let err = install_hooks(dir.path(), HookTarget::Git).unwrap_err();
        assert!(err.contains("not a git repository"));
    }

    #[test]
    fn idempotent_merge_preserves_existing_hooks() {
        let dir = TempDir::new("merge");

        write_text_file(
            &dir.path().join(".agents/hooks.json"),
            r#"{
  "existing-linter": {
    "Stop": [{ "type": "command", "command": "npm run lint" }]
  }
}
"#,
        )
        .unwrap();

        write_text_file(
            &dir.path().join(".claude/settings.json"),
            r#"{
  "permissions": { "allow": ["Bash(git status)"] },
  "hooks": {
    "PreToolUse": [{ "matcher": "Write", "hooks": [{ "type": "command", "command": "echo pre" }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "echo done" }] }]
  }
}
"#,
        )
        .unwrap();

        // Install twice to verify idempotency.
        install_hooks(dir.path(), HookTarget::Antigravity).unwrap();
        install_hooks(dir.path(), HookTarget::Antigravity).unwrap();
        install_hooks(dir.path(), HookTarget::Claude).unwrap();
        install_hooks(dir.path(), HookTarget::Claude).unwrap();

        let ag: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".agents/hooks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            ag["existing-linter"]["Stop"][0]["command"],
            "npm run lint"
        );
        assert_eq!(
            ag["hawk-guardrail"]["Stop"][0]["command"],
            "hawk hook-antigravity-stop"
        );

        let claude: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(claude["permissions"]["allow"][0], "Bash(git status)");
        assert_eq!(
            claude["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            "echo pre"
        );
        let stop_hooks = claude["hooks"]["Stop"].as_array().unwrap();
        assert_eq!(stop_hooks.len(), 2, "should keep existing hook + one hawk hook");
        assert_eq!(stop_hooks[0]["hooks"][0]["command"], "echo done");
        assert_eq!(stop_hooks[1]["hooks"][0]["command"], "hawk check");
    }

    #[test]
    fn antigravity_stop_response_handles_pass_continuation_and_failure() {
        let passing = make_report(vec![]);
        assert_eq!(
            format_antigravity_stop_response(r#"{"continuationActive":false,"terminationReason":"end_turn"}"#, &passing),
            "{}"
        );

        let failing_many = make_report((1..=12).map(|i| make_finding(i, Severity::Error)).collect());
        assert!(!failing_many.passed);

        // Already in continuation -> allow stop to prevent infinite loop.
        assert_eq!(
            format_antigravity_stop_response(
                r#"{"continuationActive":true,"terminationReason":"end_turn"}"#,
                &failing_many
            ),
            "{}"
        );

        // First stop on failing report -> continue with compact top-10 reason.
        let out = format_antigravity_stop_response(
            r#"{"continuationActive":false,"terminationReason":"end_turn"}"#,
            &failing_many,
        );
        let parsed: Value = serde_json::from_str(&out).expect("valid stop decision JSON");
        assert_eq!(parsed["decision"], "continue");
        let reason = parsed["reason"].as_str().unwrap();
        assert!(reason.starts_with(
            "Hawk guardrail check failed with 12 error(s). Fix these before stopping:\n1. HAWK002 (src/mod_1.rs:11):"
        ));
        assert!(reason.contains("Add an assert! verifying behavior in test_case_1"));
        assert!(reason.contains("10. "));
        assert!(!reason.contains("11. "));
        assert!(reason.contains("2 more finding(s)"));
    }
}
