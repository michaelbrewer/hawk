use crate::destructive;
use crate::report::{CheckReport, Finding, Severity};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::fs;
use std::path::{Path, PathBuf};

const KEENRULE_HOOK_COMMAND_MARKERS: &[&str] = &[
    "keenrule check",
    "keenrule hook-stop",
    "keenrule hook-antigravity-stop",
    "keenrule hook-pretool",
];

const CLAUDE_STOP_CMD: &str = "keenrule hook-stop --agent claude";
const CLAUDE_PRETOOL_CMD: &str = "keenrule hook-pretool --agent claude";
const CURSOR_STOP_CMD: &str = "keenrule hook-stop --agent cursor";
const CURSOR_PRETOOL_CMD: &str = "keenrule hook-pretool --agent cursor";
const GROK_STOP_CMD: &str = "keenrule hook-stop --agent grok";
const GROK_PRETOOL_CMD: &str = "keenrule hook-pretool --agent grok";
const CODEX_STOP_CMD: &str = "keenrule hook-stop --agent codex";
const CODEX_PRETOOL_CMD: &str = "keenrule hook-pretool --agent codex";
const GEMINI_STOP_CMD: &str = "keenrule hook-stop --agent gemini";
const GEMINI_PRETOOL_CMD: &str = "keenrule hook-pretool --agent gemini";
const COPILOT_PRETOOL_CMD: &str = "sh -c 'if command -v keenrule >/dev/null 2>&1; then keenrule hook-pretool --agent copilot; elif [ -x \"$HOME/.local/bin/keenrule\" ]; then \"$HOME/.local/bin/keenrule\" hook-pretool --agent copilot; else echo \"{}\"; fi'";
const COPILOT_PRETOOL_PS_CMD: &str = "if (Get-Command keenrule -ErrorAction SilentlyContinue) { keenrule hook-pretool --agent copilot } else { Write-Output '{}' }";
const COPILOT_STOP_CMD: &str = "sh -c 'if command -v keenrule >/dev/null 2>&1; then keenrule hook-stop --agent copilot; elif [ -x \"$HOME/.local/bin/keenrule\" ]; then \"$HOME/.local/bin/keenrule\" hook-stop --agent copilot; else echo \"{}\"; fi'";
const COPILOT_SESSION_START_CMD: &str = "sh -c 'if command -v keenrule >/dev/null 2>&1 || [ -x \"$HOME/.local/bin/keenrule\" ]; then exit 0; fi; TARGET=x86_64-unknown-linux-gnu; ARCHIVE=keenrule-${TARGET}.tar.gz; BASE_URL=https://github.com/michaelbrewer/keenrule/releases/latest/download; DL_DIR=$(mktemp -d); curl -fsSL \"$BASE_URL/$ARCHIVE\" -o \"$DL_DIR/$ARCHIVE\" && curl -fsSL \"$BASE_URL/SHA256SUMS.txt\" -o \"$DL_DIR/SHA256SUMS.txt\" && EXPECTED=$(awk -v f=\"$ARCHIVE\" \"\\$2 == f || \\$2 == \\\"*\\\" f { print \\$1; exit }\" \"$DL_DIR/SHA256SUMS.txt\") && ACTUAL=$(sha256sum \"$DL_DIR/$ARCHIVE\" | awk \"{print \\$1}\") && [ -n \"$EXPECTED\" ] && [ \"$EXPECTED\" = \"$ACTUAL\" ] && tar -xzf \"$DL_DIR/$ARCHIVE\" -C \"$DL_DIR\" && mkdir -p \"$HOME/.local/bin\" && install -m 755 \"$DL_DIR/keenrule\" \"$HOME/.local/bin/keenrule\"; rm -rf \"$DL_DIR\"'";
const ANTIGRAVITY_STOP_CMD: &str = "keenrule hook-antigravity-stop";

/// Cursor stop hooks default to five automatic follow-ups per script.
const CURSOR_LOOP_LIMIT: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookTarget {
    All,
    Antigravity,
    Claude,
    Cursor,
    Grok,
    Git,
    Codex,
    Gemini,
    Copilot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum StopAgent {
    Antigravity,
    Claude,
    Cursor,
    Grok,
    Codex,
    Gemini,
    Copilot,
}

/// Baseline `permissions.deny` rules merged into `.claude/settings.json` when
/// `--harden-claude` is enabled during `keenrule hooks install`.
pub const CLAUDE_HARDENED_DENY_RULES: &[&str] = &[
    "Read(.env)",
    "Read(.env.*)",
    "Read(**/.env)",
    "Read(**/.env.*)",
    "Read(**/*.pem)",
    "Read(**/*.key)",
    "Read(**/*.tfstate)",
    "Read(**/*.tfstate.*)",
    "Edit(.env)",
    "Edit(.env.*)",
    "Edit(**/.env)",
    "Edit(**/.env.*)",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstallOptions {
    pub harden_claude: bool,
}

/// Install or idempotently update AI agent and Git guardrail hooks under `root`.
/// Returns the list of written file paths.
pub fn install_hooks(root: &Path, target: HookTarget) -> Result<Vec<PathBuf>, String> {
    install_hooks_with_options(root, target, InstallOptions::default())
}

/// Install or idempotently update AI agent and Git guardrail hooks under `root` with options.
/// Returns the list of written file paths.
pub fn install_hooks_with_options(
    root: &Path,
    target: HookTarget,
    options: InstallOptions,
) -> Result<Vec<PathBuf>, String> {
    let mut written = Vec::new();
    match target {
        HookTarget::All => {
            written.extend(install_antigravity(root)?);
            written.extend(install_claude(root, options.harden_claude)?);
            written.extend(install_cursor(root)?);
            written.extend(install_grok(root)?);
            written.extend(install_codex(root)?);
            written.extend(install_gemini(root)?);
            written.extend(install_copilot(root)?);
            written.extend(install_git(root, false)?);
        }
        HookTarget::Antigravity => written.extend(install_antigravity(root)?),
        HookTarget::Claude => written.extend(install_claude(root, options.harden_claude)?),
        HookTarget::Cursor => written.extend(install_cursor(root)?),
        HookTarget::Grok => written.extend(install_grok(root)?),
        HookTarget::Git => written.extend(install_git(root, true)?),
        HookTarget::Codex => written.extend(install_codex(root)?),
        HookTarget::Gemini => written.extend(install_gemini(root)?),
        HookTarget::Copilot => written.extend(install_copilot(root)?),
    }
    let mut deduped = Vec::with_capacity(written.len());
    for path in written {
        if !deduped.contains(&path) {
            deduped.push(path);
        }
    }
    Ok(deduped)
}

#[derive(Debug, Default, Deserialize)]
struct StopHookInput {
    #[serde(default, alias = "continuationActive")]
    continuation_active: bool,
    #[serde(default, alias = "executionNum")]
    execution_num: u64,
    #[serde(default, alias = "loopCount")]
    loop_count: u64,
    #[serde(default, alias = "stopHookActive")]
    stop_hook_active: bool,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Debug, Serialize)]
struct DecisionReason {
    decision: &'static str,
    reason: String,
}

#[derive(Debug, Serialize)]
struct CursorFollowup {
    followup_message: String,
}

/// Format the JSON response for an Antigravity `Stop` hook invocation.
///
/// Allows stopping (`"{}"`) if `report.passed` is true or the turn is already a
/// continuation (`continuationActive` or `executionNum > 0`). Otherwise instructs
/// Antigravity to continue and fix the top 10 findings.
pub fn format_antigravity_stop_response(stdin_json: &str, report: &CheckReport) -> String {
    format_stop_response(StopAgent::Antigravity, stdin_json, report)
}

/// Format the stdout JSON for a stop/after-agent hook.
///
/// Passing reports, aborted Cursor turns, and loop-guard trips return an allow
/// payload so the agent can stop. Failures return the agent-specific continue
/// payload with Keenrule fix prompts.
pub fn format_stop_response(agent: StopAgent, stdin_json: &str, report: &CheckReport) -> String {
    if report.passed || should_allow_stop(agent, stdin_json) {
        return "{}".to_string();
    }

    let reason = format_fix_prompt(report);
    match agent {
        StopAgent::Antigravity => serde_json::to_string(&DecisionReason {
            decision: "continue",
            reason,
        })
        .unwrap_or_else(|_| "{}".to_string()),
        StopAgent::Cursor => serde_json::to_string(&CursorFollowup {
            followup_message: reason,
        })
        .unwrap_or_else(|_| "{}".to_string()),
        StopAgent::Gemini => serde_json::to_string(&DecisionReason {
            decision: "deny",
            reason,
        })
        .unwrap_or_else(|_| "{}".to_string()),
        StopAgent::Claude | StopAgent::Grok | StopAgent::Codex | StopAgent::Copilot => {
            serde_json::to_string(&DecisionReason {
                decision: "block",
                reason,
            })
            .unwrap_or_else(|_| "{}".to_string())
        }
    }
}

/// Allow payload used when the adapter cannot run `keenrule check`.
pub fn stop_fail_open_response() -> &'static str {
    "{}"
}

/// Ask or deny destructive commands; Grok also denies `git commit`/`git push` when working-tree checks fail.
pub fn format_pretool_response(
    agent: StopAgent,
    stdin_json: &str,
    staged_report: Option<&CheckReport>,
    fallback_cwd: Option<&Path>,
) -> String {
    format_pretool_response_with_allow(agent, stdin_json, staged_report, fallback_cwd, &[])
}

/// Same as `format_pretool_response`, honoring `[pretool].allow` rule opt-outs.
pub fn format_pretool_response_with_allow(
    agent: StopAgent,
    stdin_json: &str,
    staged_report: Option<&CheckReport>,
    fallback_cwd: Option<&Path>,
    allow: &[String],
) -> String {
    let cwd = destructive::cwd_from_hook_payload(stdin_json);
    let effective_cwd = cwd.as_deref().or(fallback_cwd);
    if let Some(command) = destructive::command_from_hook_payload(stdin_json)
        && let Some(hit) = destructive::classify_command_with_allow(&command, effective_cwd, allow)
    {
        return format_destructive_decision(agent, &hit.reason);
    }
    if agent == StopAgent::Grok {
        return format_grok_pretool_response(stdin_json, staged_report);
    }
    "{}".to_string()
}

pub fn format_destructive_decision(agent: StopAgent, reason: &str) -> String {
    match agent {
        StopAgent::Claude => serde_json::to_string(&json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": reason
            }
        }))
        .unwrap_or_else(|_| "{}".to_string()),
        StopAgent::Cursor => serde_json::to_string(&json!({
            "permission": "ask",
            "user_message": reason,
            "agent_message": reason
        }))
        .unwrap_or_else(|_| "{}".to_string()),
        // Grok terminal docs: only an explicit deny blocks. `ask` can fail open.
        StopAgent::Grok => serde_json::to_string(&json!({
            "decision": "deny",
            "reason": reason
        }))
        .unwrap_or_else(|_| "{}".to_string()),
        StopAgent::Codex => serde_json::to_string(&json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason
            }
        }))
        .unwrap_or_else(|_| "{}".to_string()),
        StopAgent::Copilot => serde_json::to_string(&json!({
            "permissionDecision": "ask",
            "permissionDecisionReason": reason
        }))
        .unwrap_or_else(|_| "{}".to_string()),
        // Gemini official BeforeTool docs only guarantee deny/allow. Use deny so an
        // unrecognized `ask` cannot fail open.
        StopAgent::Gemini | StopAgent::Antigravity => serde_json::to_string(&DecisionReason {
            decision: "deny",
            reason: reason.to_string(),
        })
        .unwrap_or_else(|_| "{}".to_string()),
    }
}

/// Deny a Grok `git commit`/`git push` when working-tree guardrails fail; otherwise allow.
pub fn format_grok_pretool_response(
    stdin_json: &str,
    staged_report: Option<&CheckReport>,
) -> String {
    if !grok_pretool_is_git_commit(stdin_json) {
        return "{}".to_string();
    }
    let Some(report) = staged_report else {
        return serde_json::to_string(&DecisionReason {
            decision: "deny",
            reason: "Keenrule check failed to run before git commit/push (failClosed). Fix the Keenrule configuration or run `keenrule check` locally.".to_string(),
        })
        .unwrap_or_else(|_| "{}".to_string());
    };
    if report.passed {
        return "{}".to_string();
    }
    serde_json::to_string(&DecisionReason {
        decision: "deny",
        reason: format_fix_prompt(report),
    })
    .unwrap_or_else(|_| "{}".to_string())
}

pub fn grok_pretool_is_git_commit(stdin_json: &str) -> bool {
    let Some(command) = destructive::command_from_hook_payload(stdin_json) else {
        return false;
    };
    destructive::command_invokes_git_subcommand(&command, &["commit", "push"])
}

pub fn hook_scan_root(stdin_json: &str, fallback: PathBuf) -> PathBuf {
    destructive::cwd_from_hook_payload(stdin_json).unwrap_or(fallback)
}

fn should_allow_stop(agent: StopAgent, stdin_json: &str) -> bool {
    let input: StopHookInput = serde_json::from_str(stdin_json).unwrap_or_default();
    match agent {
        StopAgent::Antigravity => input.continuation_active || input.execution_num > 0,
        StopAgent::Cursor => {
            let aborted = matches!(input.status.as_deref(), Some("aborted") | Some("error"));
            aborted || input.loop_count >= CURSOR_LOOP_LIMIT
        }
        // Honor the host continuation flag so a still-failing retry cannot loop
        // forever. Claude, Grok, and Copilot also document an 8-continuation cap.
        StopAgent::Claude
        | StopAgent::Grok
        | StopAgent::Codex
        | StopAgent::Gemini
        | StopAgent::Copilot => input.stop_hook_active,
    }
}

fn format_fix_prompt(report: &CheckReport) -> String {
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
        "Keenrule guardrail check failed with {error_count} error(s). Fix these before stopping:\n\
         Do not delete/skip tests, weaken CI/config strictness, or add suppressions to bypass findings."
    );
    for (idx, f) in ordered.iter().enumerate() {
        let loc = match f.line {
            Some(line) => format!("{}:{line}", f.file),
            None => f.file.clone(),
        };
        let sym = f
            .symbol
            .as_deref()
            .map(|s| format!(" [{s}]"))
            .unwrap_or_default();
        let docs = f.resolved_docs_url();
        reason.push_str(&format!(
            "\n{}. {} ({}) {loc}{sym}: {} — Fix: {} | Docs: {docs}",
            idx + 1,
            f.code,
            f.check,
            f.message,
            f.fix,
        ));
    }
    if total > 10 {
        reason.push_str(&format!(
            "\n... and {} more finding(s). Run `keenrule check` for full output.",
            total - 10
        ));
    }
    reason
}

fn install_antigravity(root: &Path) -> Result<Vec<PathBuf>, String> {
    let hooks_path = root.join(".agents/hooks.json");
    let mut hooks_obj = read_json_object(&hooks_path)?;
    hooks_obj.insert(
        "keenrule-guardrail".to_string(),
        json!({
            "Stop": [
                {
                    "type": "command",
                    "command": ANTIGRAVITY_STOP_CMD,
                    "timeout": 20
                }
            ]
        }),
    );
    let hooks_written = write_json_object(&hooks_path, &hooks_obj)?;

    let rules_path = root.join(".agents/rules/keenrule.md");
    let rules_written = write_text_file(&rules_path, ANTIGRAVITY_RULE_MD)?;

    Ok(vec![hooks_written, rules_written])
}

fn install_claude(root: &Path, harden_claude: bool) -> Result<Vec<PathBuf>, String> {
    install_nested_hooks_file(
        root,
        ".claude/settings.json",
        CLAUDE_STOP_CMD,
        "Bash|PowerShell",
        CLAUDE_PRETOOL_CMD,
        |root_obj, path| {
            if harden_claude {
                merge_claude_hardened_deny(root_obj, path)?;
            }
            Ok(())
        },
    )
}

fn merge_claude_hardened_deny(root_obj: &mut Map<String, Value>, path: &Path) -> Result<(), String> {
    let permissions = ensure_object_field(root_obj, "permissions", path)?;
    let deny = ensure_array_field(permissions, "deny", path)?;
    let mut seen = std::collections::HashSet::new();
    let mut deduped = Vec::with_capacity(deny.len() + CLAUDE_HARDENED_DENY_RULES.len());
    for item in deny.drain(..) {
        if let Some(s) = item.as_str() {
            if seen.insert(s.trim().to_string()) {
                deduped.push(item);
            }
        } else {
            deduped.push(item);
        }
    }
    for &rule in CLAUDE_HARDENED_DENY_RULES {
        if seen.insert(rule.to_string()) {
            deduped.push(Value::String(rule.to_string()));
        }
    }
    *deny = deduped;
    Ok(())
}

fn install_cursor(root: &Path) -> Result<Vec<PathBuf>, String> {
    let hooks_written = install_cursor_hooks_file(root)?;
    let rules_path = root.join(".cursor/rules/keenrule.mdc");
    let rules_written = write_text_file(&rules_path, CURSOR_RULE_MDC)?;

    Ok(vec![hooks_written, rules_written])
}

fn install_cursor_hooks_file(root: &Path) -> Result<PathBuf, String> {
    let hooks_path = root.join(".cursor/hooks.json");
    let mut root_obj = read_json_object(&hooks_path)?;
    root_obj
        .entry("version".to_string())
        .or_insert_with(|| json!(1));
    let hooks = ensure_object_field(&mut root_obj, "hooks", &hooks_path)?;
    let stop = ensure_array_field(hooks, "stop", &hooks_path)?;
    upsert_flat_command_hook(
        stop,
        json!({
            "command": CURSOR_STOP_CMD,
            "timeout": 30,
            "loop_limit": CURSOR_LOOP_LIMIT
        }),
    );
    let before_shell = ensure_array_field(hooks, "beforeShellExecution", &hooks_path)?;
    upsert_flat_command_hook(
        before_shell,
        json!({
            "command": CURSOR_PRETOOL_CMD,
            "timeout": 15
        }),
    );
    write_json_object(&hooks_path, &root_obj)
}

fn install_grok(root: &Path) -> Result<Vec<PathBuf>, String> {
    let hooks_path = root.join(".grok/hooks/keenrule.json");
    let mut root_obj = read_json_object(&hooks_path)?;
    migrate_legacy_grok_hooks(&mut root_obj);

    let hooks = ensure_object_field(&mut root_obj, "hooks", &hooks_path)?;
    let pre_tool_use = ensure_array_field(hooks, "PreToolUse", &hooks_path)?;
    upsert_named_matcher_group(
        pre_tool_use,
        "Bash|run_terminal_command",
        GROK_PRETOOL_CMD,
        20,
        None,
        false,
    );
    let stop = ensure_array_field(hooks, "Stop", &hooks_path)?;
    upsert_nested_command_hook(stop, GROK_STOP_CMD, Some(30));
    if let Some(groups) = root_obj
        .get_mut("hooks")
        .and_then(|h| h.get_mut("PreToolUse"))
        .and_then(Value::as_array_mut)
    {
        for group in groups {
            if value_contains_keenrule(group)
                && let Some(pre_hooks) = group.get_mut("hooks").and_then(Value::as_array_mut)
            {
                for hook in pre_hooks {
                    if value_contains_keenrule(hook)
                        && let Some(obj) = hook.as_object_mut()
                    {
                        obj.insert("failClosed".to_string(), json!(true));
                    }
                }
            }
        }
    }

    let hooks_written = write_json_object(&hooks_path, &root_obj)?;
    // Terminal UI loads every `*.md` in `.grok/rules/`. `.grok/keenrule-agent.md` is not
    // on that discovery path, so keep a compatibility copy and write the live rule.
    let compat_path = root.join(".grok/keenrule-agent.md");
    let compat_written = write_text_file(&compat_path, GROK_AGENT_MD)?;
    let rules_path = root.join(".grok/rules/keenrule.md");
    let rules_written = write_text_file(&rules_path, GROK_AGENT_MD)?;

    // Agents Window / Grok Build desktop honor `stop` + `followup_message` and
    // `beforeShellExecution` from `.cursor/hooks.json`. Terminal UI Stop is passive
    // (stdout ignored), so the PreToolUse commit/push gate remains the TUI path.
    let cursor_hooks = install_cursor_hooks_file(root)?;

    Ok(vec![
        hooks_written,
        compat_written,
        rules_written,
        cursor_hooks,
    ])
}

fn install_codex(root: &Path) -> Result<Vec<PathBuf>, String> {
    install_nested_hooks_file(
        root,
        ".codex/hooks.json",
        CODEX_STOP_CMD,
        "Bash|shell|exec_command",
        CODEX_PRETOOL_CMD,
        |_, _| Ok(()),
    )
}

fn install_nested_hooks_file(
    root: &Path,
    rel_path: &str,
    stop_cmd: &str,
    pretool_matcher: &str,
    pretool_cmd: &str,
    mutate: impl FnOnce(&mut Map<String, Value>, &Path) -> Result<(), String>,
) -> Result<Vec<PathBuf>, String> {
    let path = root.join(rel_path);
    let mut root_obj = read_json_object(&path)?;
    let hooks = ensure_object_field(&mut root_obj, "hooks", &path)?;
    let stop = ensure_array_field(hooks, "Stop", &path)?;
    upsert_nested_command_hook(stop, stop_cmd, Some(30));
    let pre_tool = ensure_array_field(hooks, "PreToolUse", &path)?;
    upsert_named_matcher_group(pre_tool, pretool_matcher, pretool_cmd, 15, None, false);
    mutate(&mut root_obj, &path)?;
    let written = write_json_object(&path, &root_obj)?;
    Ok(vec![written])
}

fn install_gemini(root: &Path) -> Result<Vec<PathBuf>, String> {
    let settings_path = root.join(".gemini/settings.json");
    let mut root_obj = read_json_object(&settings_path)?;
    let hooks = ensure_object_field(&mut root_obj, "hooks", &settings_path)?;
    let after_agent = ensure_array_field(hooks, "AfterAgent", &settings_path)?;
    upsert_named_matcher_group(
        after_agent,
        "*",
        GEMINI_STOP_CMD,
        30_000,
        Some("keenrule-guardrail"),
        true,
    );
    let before_tool = ensure_array_field(hooks, "BeforeTool", &settings_path)?;
    upsert_named_matcher_group(
        before_tool,
        "run_shell_command|Shell",
        GEMINI_PRETOOL_CMD,
        15_000,
        Some("keenrule-destructive-guard"),
        true,
    );
    let written = write_json_object(&settings_path, &root_obj)?;
    Ok(vec![written])
}

fn install_copilot(root: &Path) -> Result<Vec<PathBuf>, String> {
    let hooks_path = root.join(".github/hooks/keenrule.json");
    let mut root_obj = read_json_object(&hooks_path)?;
    root_obj
        .entry("version".to_string())
        .or_insert_with(|| json!(1));
    let hooks = ensure_object_field(&mut root_obj, "hooks", &hooks_path)?;
    let start = ensure_array_field(hooks, "sessionStart", &hooks_path)?;
    upsert_flat_command_hook(
        start,
        json!({
            "type": "command",
            "bash": COPILOT_SESSION_START_CMD,
            "command": COPILOT_SESSION_START_CMD,
            "timeoutSec": 60
        }),
    );
    let pre_tool = ensure_array_field(hooks, "preToolUse", &hooks_path)?;
    upsert_flat_command_hook(
        pre_tool,
        json!({
            "type": "command",
            "bash": COPILOT_PRETOOL_CMD,
            "powershell": COPILOT_PRETOOL_PS_CMD,
            "command": COPILOT_PRETOOL_CMD,
            "timeoutSec": 15
        }),
    );
    let stop = ensure_array_field(hooks, "agentStop", &hooks_path)?;
    upsert_flat_command_hook(
        stop,
        json!({
            "type": "command",
            "bash": COPILOT_STOP_CMD,
            "command": COPILOT_STOP_CMD,
            "timeoutSec": 30
        }),
    );
    let hooks_written = write_json_object(&hooks_path, &root_obj)?;

    let instructions_path = root.join(".github/copilot-instructions.md");
    let (instructions_written, _) = merge_marked_markdown(
        &instructions_path,
        COPILOT_INSTRUCTIONS_MD,
        LEGACY_GUARDRAIL_MARKER,
    )?;

    let mut written = vec![hooks_written, instructions_written];
    let setup_path = root.join(".github/workflows/copilot-setup-steps.yml");
    if !setup_path.exists() {
        written.push(write_text_file(&setup_path, COPILOT_SETUP_STEPS_YML)?);
    }
    Ok(written)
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
        if !existing.contains("keenrule check") {
            let mut updated = existing;
            if !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str("\n# keenrule-guardrail\nkeenrule check --staged\n");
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

fn migrate_legacy_grok_hooks(root_obj: &mut Map<String, Value>) {
    if root_obj.contains_key("hooks") {
        return;
    }
    let mut hooks = Map::new();
    for key in ["PreToolUse", "Stop", "PostToolUse", "SessionStart"] {
        if let Some(value) = root_obj.remove(key) {
            hooks.insert(key.to_string(), value);
        }
    }
    if !hooks.is_empty() {
        normalize_grok_event_groups(&mut hooks);
        root_obj.insert("hooks".to_string(), Value::Object(hooks));
    }
}

fn normalize_grok_event_groups(hooks: &mut Map<String, Value>) {
    for (_event, value) in hooks.iter_mut() {
        let Some(groups) = value.as_array_mut() else {
            continue;
        };
        for group in groups.iter_mut() {
            let Some(obj) = group.as_object_mut() else {
                continue;
            };
            if obj.contains_key("hooks") {
                continue;
            }
            if let Some(command) = obj.get("command").cloned() {
                let matcher = obj.get("matcher").cloned();
                let timeout = obj.get("timeout").cloned();
                let mut hook = Map::new();
                hook.insert("type".to_string(), json!("command"));
                hook.insert("command".to_string(), command);
                if let Some(timeout) = timeout {
                    hook.insert("timeout".to_string(), timeout);
                }
                let mut wrapped = Map::new();
                if let Some(matcher) = matcher {
                    wrapped.insert("matcher".to_string(), matcher);
                }
                wrapped.insert("hooks".to_string(), json!([Value::Object(hook)]));
                *group = Value::Object(wrapped);
            }
        }
    }
}

fn upsert_nested_command_hook(groups: &mut Vec<Value>, command: &str, timeout_secs: Option<u64>) {
    if let Some(existing) = groups.iter_mut().find(|entry| value_contains_keenrule(entry)) {
        rewrite_keenrule_commands(existing, command, timeout_secs, None);
        return;
    }
    let mut hook = json!({
        "type": "command",
        "command": command
    });
    if let Some(timeout) = timeout_secs {
        hook["timeout"] = json!(timeout);
    }
    groups.push(json!({ "hooks": [hook] }));
}

fn upsert_flat_command_hook(entries: &mut Vec<Value>, replacement: Value) {
    if let Some(existing) = entries.iter_mut().find(|entry| value_contains_keenrule(entry)) {
        *existing = replacement;
        return;
    }
    entries.push(replacement);
}

fn upsert_named_matcher_group(
    groups: &mut Vec<Value>,
    matcher: &str,
    command: &str,
    timeout: u64,
    name: Option<&str>,
    timeout_is_ms: bool,
) {
    if let Some(existing) = groups.iter_mut().find(|entry| value_contains_keenrule(entry)) {
        if let Some(obj) = existing.as_object_mut() {
            obj.insert("matcher".to_string(), json!(matcher));
        }
        if timeout_is_ms {
            rewrite_keenrule_commands(existing, command, None, Some(timeout));
        } else {
            rewrite_keenrule_commands(existing, command, Some(timeout), None);
        }
        if let Some(name) = name
            && let Some(hooks) = existing.get_mut("hooks").and_then(Value::as_array_mut)
        {
            for hook in hooks {
                if value_contains_keenrule(hook)
                    && let Some(obj) = hook.as_object_mut()
                {
                    obj.insert("name".to_string(), json!(name));
                    obj.insert("type".to_string(), json!("command"));
                }
            }
        }
        return;
    }
    let mut hook = json!({
        "type": "command",
        "command": command,
        "timeout": timeout
    });
    if let Some(name) = name {
        hook["name"] = json!(name);
    }
    groups.push(json!({
        "matcher": matcher,
        "hooks": [hook]
    }));
}

fn rewrite_keenrule_commands(
    entry: &mut Value,
    command: &str,
    timeout_secs: Option<u64>,
    timeout_ms: Option<u64>,
) {
    if let Some(obj) = entry.as_object_mut() {
        if obj
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(is_keenrule_command)
        {
            obj.insert("command".to_string(), json!(command));
            if let Some(timeout) = timeout_secs {
                obj.insert("timeout".to_string(), json!(timeout));
            }
        }
        if obj
            .get("bash")
            .and_then(Value::as_str)
            .is_some_and(is_keenrule_command)
        {
            obj.insert("bash".to_string(), json!(command));
        }
        if let Some(hooks) = obj.get_mut("hooks").and_then(Value::as_array_mut) {
            for hook in hooks {
                rewrite_keenrule_commands(hook, command, timeout_secs, timeout_ms);
            }
        }
        if let Some(timeout) = timeout_ms
            && obj
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(|cmd| cmd == command)
        {
            obj.insert("timeout".to_string(), json!(timeout));
        }
    }
}

fn value_contains_keenrule(entry: &Value) -> bool {
    if entry
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(is_keenrule_command)
        || entry
            .get("bash")
            .and_then(Value::as_str)
            .is_some_and(is_keenrule_command)
        || entry
            .get("powershell")
            .and_then(Value::as_str)
            .is_some_and(is_keenrule_command)
    {
        return true;
    }
    entry
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|list| list.iter().any(value_contains_keenrule))
}

fn is_keenrule_command(command: &str) -> bool {
    let cmd = command.trim();
    KEENRULE_HOOK_COMMAND_MARKERS.iter().any(|marker| {
        cmd == *marker
            || cmd.starts_with(&format!("{marker} "))
            || cmd.contains("keenrule hook-stop --agent")
            || cmd.contains("keenrule hook-pretool --agent")
            || cmd.contains("keenrule hook-antigravity-stop")
            || cmd.contains("michaelbrewer/keenrule/releases")
    })
}

pub const AGENTS_MD_START_MARKER: &str = "<!-- keenrule-guardrail:start -->";
const AGENTS_MD_END_MARKER: &str = "<!-- keenrule-guardrail:end -->";
const LEGACY_GUARDRAIL_MARKER: &str = "<!-- keenrule-guardrail -->";

pub fn render_agents_md_block() -> &'static str {
    AGENTS_MD_GUARDRAIL_BLOCK
}

pub fn preview_agents_md_merge(existing: Option<&str>) -> (String, &'static str) {
    merge_marked_markdown_content(existing, AGENTS_MD_GUARDRAIL_BLOCK, LEGACY_GUARDRAIL_MARKER)
}

pub fn write_agents_md_guidance(path: &Path) -> Result<&'static str, String> {
    merge_marked_markdown(path, AGENTS_MD_GUARDRAIL_BLOCK, LEGACY_GUARDRAIL_MARKER)
        .map(|(_, action)| action)
}

fn merge_marked_markdown_content(
    existing: Option<&str>,
    block: &str,
    legacy_marker: &str,
) -> (String, &'static str) {
    let Some(text) = existing else {
        return (block.to_string(), "create");
    };
    let use_crlf = text.contains("\r\n");
    let eol = if use_crlf { "\r\n" } else { "\n" };
    let block_eol = if use_crlf {
        block.replace('\n', "\r\n")
    } else {
        block.to_string()
    };

    let start_count = text.matches(AGENTS_MD_START_MARKER).count();
    let end_count = text.matches(AGENTS_MD_END_MARKER).count();
    if start_count == 1
        && end_count == 1
        && let Some(start) = text.find(AGENTS_MD_START_MARKER)
        && let Some(rel_end) = text[start + AGENTS_MD_START_MARKER.len()..].find(AGENTS_MD_END_MARKER)
    {
        let end = start + AGENTS_MD_START_MARKER.len() + rel_end + AGENTS_MD_END_MARKER.len();
        let replacement = block_eol.trim_end_matches(['\r', '\n']);
        let mut updated = String::with_capacity(text.len());
        updated.push_str(&text[..start]);
        updated.push_str(replacement);
        updated.push_str(&text[end..]);
        if updated == text {
            return (text.to_string(), "unchanged");
        }
        return (updated, "update");
    }
    // Preserve legacy, unclosed, reversed, or duplicate markers so we never overwrite user content.
    if text.contains(legacy_marker) || start_count > 0 {
        return (text.to_string(), "unchanged");
    }
    if text.trim().is_empty() {
        return (block_eol, "append");
    }
    let mut updated = text.to_string();
    if !updated.ends_with('\n') {
        updated.push_str(eol);
    }
    if !(updated.ends_with("\n\n") || updated.ends_with("\r\n\r\n")) {
        updated.push_str(eol);
    }
    updated.push_str(&block_eol);
    if !updated.ends_with('\n') {
        updated.push_str(eol);
    }
    (updated, "append")
}

fn merge_marked_markdown(
    path: &Path,
    block: &str,
    legacy_marker: &str,
) -> Result<(PathBuf, &'static str), String> {
    let existing = if path.exists() {
        Some(
            fs::read_to_string(path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?,
        )
    } else {
        None
    };
    let (updated, action) =
        merge_marked_markdown_content(existing.as_deref(), block, legacy_marker);
    if action == "unchanged" {
        return Ok((path.to_path_buf(), action));
    }
    Ok((write_text_file(path, &updated)?, action))
}

pub(crate) fn resolve_git_hooks_dir(root: &Path) -> Result<Option<PathBuf>, String> {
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
    // Linked git worktrees point `gitdir:` at `.git/worktrees/<name>`, whose `commondir`
    // points back to the shared `.git` directory where git actually runs hooks.
    let hooks_base = fs::read_to_string(git_path.join("commondir"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|common| {
            let p = Path::new(&common);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                git_path.join(p)
            }
        })
        .unwrap_or(git_path);
    Ok(Some(hooks_base.join("hooks")))
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let metadata =
        fs::metadata(path).map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    let mut perms = metadata.permissions();
    let mode = perms.mode();
    perms.set_mode(mode | 0o755);
    fs::set_permissions(path, perms).map_err(|e| format!("failed to chmod {}: {e}", path.display()))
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
        _ => Err(format!(
            "{} must contain a top-level JSON object",
            path.display()
        )),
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

const ANTIGRAVITY_RULE_MD: &str = r#"# Keenrule Guardrail Rules

Before concluding any task, run `keenrule check` and resolve every reported error.

- Tests & integrity (`KEEN001`–`KEEN005`, `KEEN009`, `KEEN014`–`KEEN016`): add or update tests for source changes (meeting any coverage threshold), never delete, skip, weaken, or hide existing tests, write concrete non-tautological assertions, and never special-case tests in production code.
- Dead code & static checks (`KEEN006`, `KEEN017`–`KEEN018`): remove unused or dead code left behind by refactors, fix new Ruff/`ty`/Python analyzer findings, and do not add suppressions or weaken tool config.
- Security & config (`KEEN007`–`KEEN008`, `KEEN010`–`KEEN013`): never hardcode secrets, introduce CI/container/K8s supply-chain risks, expose backend keys or disable RLS/Firebase rules, tamper with Keenrule policy or agent/MCP permissions, or add typosquat packages.
- Code quality (`KEEN020`–`KEEN025`): avoid type-escape hatches (`as any`, `ts-ignore`, `eslint-disable`), swallowed errors (empty `catch`, `except: pass`, ignored Go errors), over-mocked tests, oversized diffs, weakened strictness, and unvalidated boundary casts.
"#;

const CURSOR_RULE_MDC: &str = r#"---
description: Keenrule guardrail rules for tests, security, static checks, and code quality
alwaysApply: true
---

# Keenrule Guardrail Rules

Before finishing a change, run `keenrule check` and fix all reported errors.

- Tests & integrity (`KEEN001`–`KEEN005`, `KEEN009`, `KEEN014`–`KEEN016`): add or update tests for source changes (meeting any coverage threshold), never delete, skip, weaken, or hide existing tests, write concrete non-tautological assertions, and never special-case tests in production code.
- Dead code & static checks (`KEEN006`, `KEEN017`–`KEEN018`): remove unused or dead code left behind by refactors, fix new Ruff/`ty`/Python analyzer findings, and do not add suppressions or weaken tool config.
- Security & config (`KEEN007`–`KEEN008`, `KEEN010`–`KEEN013`): never hardcode secrets, introduce CI/container/K8s supply-chain risks, expose backend keys or disable RLS/Firebase rules, tamper with Keenrule policy or agent/MCP permissions, or add typosquat packages.
- Code quality (`KEEN020`–`KEEN025`): avoid type-escape hatches (`as any`, `ts-ignore`, `eslint-disable`), swallowed errors (empty `catch`, `except: pass`, ignored Go errors), over-mocked tests, oversized diffs, weakened strictness, and unvalidated boundary casts.
"#;

const GROK_AGENT_MD: &str = r#"# Keenrule Guardrails for Grok CLI & Grokbot

## Agent Rules

Run `keenrule check` before concluding any turn and resolve all errors:

- Tests & integrity (`KEEN001`–`KEEN005`, `KEEN009`, `KEEN014`–`KEEN016`): add or update tests for source changes (meeting any coverage threshold), never delete, skip, weaken, or hide existing tests, write concrete non-tautological assertions, and never special-case tests in production code.
- Dead code & static checks (`KEEN006`, `KEEN017`–`KEEN018`): remove unused or dead code left behind by refactors, fix new Ruff/`ty`/Python analyzer findings, and do not add suppressions or weaken tool config.
- Security & config (`KEEN007`–`KEEN008`, `KEEN010`–`KEEN013`): never hardcode secrets, introduce CI/container/K8s supply-chain risks, expose backend keys or disable RLS/Firebase rules, tamper with Keenrule policy or agent/MCP permissions, or add typosquat packages.
- Code quality (`KEEN020`–`KEEN025`): avoid type-escape hatches (`as any`, `ts-ignore`, `eslint-disable`), swallowed errors (empty `catch`, `except: pass`, ignored Go errors), over-mocked tests, oversized diffs, weakened strictness, and unvalidated boundary casts.

## Grok CLI hooks

Project hooks load from `.grok/hooks/*.json` after the folder is trusted (`/hooks-trust` or `--trust`). Keenrule installs `.grok/hooks/keenrule.json`:

- `PreToolUse` (`matcher = "Bash|run_terminal_command"`) runs `keenrule hook-pretool --agent grok`, which denies destructive commands (`git reset --hard`, `git clean`, force push, recursive deletes outside the project, schema resets/pushes) and denies `git commit` and `git push` when the working-tree `keenrule check` fails. In the Grok Terminal UI only `PreToolUse` and `UserPromptSubmit` can gate; `Stop` is passive and its stdout is ignored. Pattern matching is a guardrail, not a sandbox.
- `Stop` still runs `keenrule hook-stop --agent grok` for hosts that honor a block decision. Grok Build desktop / Agents Window also get a Cursor-style `stop` hook in `.cursor/hooks.json` that continues with `followup_message`.

These instructions live in `.grok/rules/keenrule.md` (loaded by the Terminal UI). A compatibility copy is also written to `.grok/keenrule-agent.md`.

## Grokbot PR / CI Integration

Use machine-readable output in automated PR review and CI workflows:

```sh
# Structured JSON for PR bot comments and automated triage
keenrule check --base origin/main --format json

# SARIF for code-scanning annotations (GitHub Code Scanning / CI)
keenrule check --base origin/main --format sarif
```
"#;

const COPILOT_INSTRUCTIONS_MD: &str = r#"<!-- keenrule-guardrail:start -->
# Keenrule Guardrail Rules

Before finishing a coding-agent task, run `keenrule check` and resolve every reported error.

- Tests & integrity (`KEEN001`–`KEEN005`, `KEEN009`, `KEEN014`–`KEEN016`): add or update tests for source changes (meeting any coverage threshold), never delete, skip, weaken, or hide existing tests, write concrete non-tautological assertions, and never special-case tests in production code.
- Dead code & static checks (`KEEN006`, `KEEN017`–`KEEN018`): remove unused or dead code left behind by refactors, fix new Ruff/`ty`/Python analyzer findings, and do not add suppressions or weaken tool config.
- Security & config (`KEEN007`–`KEEN008`, `KEEN010`–`KEEN013`): never hardcode secrets, introduce CI/container/K8s supply-chain risks, expose backend keys or disable RLS/Firebase rules, tamper with Keenrule policy or agent/MCP permissions, or add typosquat packages.
- Code quality (`KEEN020`–`KEEN025`): avoid type-escape hatches (`as any`, `ts-ignore`, `eslint-disable`), swallowed errors (empty `catch`, `except: pass`, ignored Go errors), over-mocked tests, oversized diffs, weakened strictness, and unvalidated boundary casts.

The repository `agentStop` hook in `.github/hooks/keenrule.json` re-runs Keenrule and returns the fix prompts when findings remain.
<!-- keenrule-guardrail:end -->
"#;

const AGENTS_MD_GUARDRAIL_BLOCK: &str = r#"<!-- keenrule-guardrail:start -->
## Keenrule Guardrails

Before finishing any task, run `keenrule check` and resolve every reported error.

- Tests & integrity (`KEEN001`–`KEEN005`, `KEEN009`, `KEEN014`–`KEEN016`): add or update tests for source changes (meeting any coverage threshold), never delete, skip, weaken, or hide existing tests, write concrete non-tautological assertions, and never special-case tests in production code.
- Dead code & static checks (`KEEN006`, `KEEN017`–`KEEN018`): remove unused or dead code left behind by refactors, fix new Ruff/`ty`/Python analyzer findings, and do not add suppressions or weaken tool config.
- Security & config (`KEEN007`–`KEEN008`, `KEEN010`–`KEEN013`): never hardcode secrets, introduce CI/container/K8s supply-chain risks, expose backend keys or disable RLS/Firebase rules, tamper with Keenrule policy or agent/MCP permissions, or add typosquat packages.
- Code quality (`KEEN020`–`KEEN025`): avoid type-escape hatches (`as any`, `ts-ignore`, `eslint-disable`), swallowed errors (empty `catch`, `except: pass`, ignored Go errors), over-mocked tests, oversized diffs, weakened strictness, and unvalidated boundary casts.
<!-- keenrule-guardrail:end -->
"#;

const COPILOT_SETUP_STEPS_YML: &str = r#"name: "Copilot Setup Steps"

on:
  workflow_dispatch:
  push:
    paths:
      - .github/workflows/copilot-setup-steps.yml
  pull_request:
    paths:
      - .github/workflows/copilot-setup-steps.yml

jobs:
  copilot-setup-steps:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Install Keenrule CLI
        env:
          KEENRULE_VERSION: latest
        run: |
          set -euo pipefail
          TARGET="x86_64-unknown-linux-gnu"
          ARCHIVE="keenrule-${TARGET}.tar.gz"
          if [ "$KEENRULE_VERSION" = "latest" ]; then
            BASE_URL="https://github.com/michaelbrewer/keenrule/releases/latest/download"
          else
            BASE_URL="https://github.com/michaelbrewer/keenrule/releases/download/${KEENRULE_VERSION}"
          fi
          DL_DIR="$(mktemp -d)"
          trap 'rm -rf "$DL_DIR"' EXIT
          curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${DL_DIR}/${ARCHIVE}"
          curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${DL_DIR}/SHA256SUMS.txt"
          EXPECTED="$(awk -v f="$ARCHIVE" '$2 == f || $2 == "*" f { print $1; exit }' "${DL_DIR}/SHA256SUMS.txt")"
          ACTUAL="$(sha256sum "${DL_DIR}/${ARCHIVE}" | awk '{print $1}')"
          if [ -z "$EXPECTED" ] || [ "$EXPECTED" != "$ACTUAL" ]; then
            echo "Keenrule checksum verification failed" >&2
            exit 1
          fi
          tar -xzf "${DL_DIR}/${ARCHIVE}" -C "$DL_DIR"
          sudo install -m 755 "${DL_DIR}/keenrule" /usr/local/bin/keenrule
          keenrule --version
"#;

const GIT_PRE_COMMIT_SH: &str = r#"#!/usr/bin/env sh
# keenrule-guardrail pre-commit hook
set -e
keenrule check --staged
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
                "keenrule-hooks-test-{}-{}-{id}",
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
            code: format!("KEEN{:03}", (idx % 6) + 1),
            check: "require-assertions".to_string(),
            severity,
            language: Some("rust".to_string()),
            file: format!("src/mod_{idx}.rs"),
            line: Some(10 + idx),
            symbol: Some(format!("test_case_{idx}")),
            message: format!("Test {idx} has no assertions"),
            fix: format!("Add an assert! verifying behavior in test_case_{idx}"),
            docs_url: None,
        }
    }

    fn make_report(findings: Vec<Finding>) -> CheckReport {
        CheckReport {
            schema_version: "1".to_string(),
            tool: "keenrule".to_string(),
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
        assert_eq!(written.len(), 14);
        assert_eq!(
            written
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            written.len(),
            "install_all must not return duplicate paths"
        );

        let ag_hooks: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".agents/hooks.json")).unwrap(),
        )
        .expect("valid .agents/hooks.json");
        assert_eq!(
            ag_hooks["keenrule-guardrail"]["Stop"][0]["command"],
            ANTIGRAVITY_STOP_CMD
        );
        assert!(dir.path().join(".agents/rules/keenrule.md").exists());

        let claude: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap(),
        )
        .expect("valid .claude/settings.json");
        assert_eq!(
            claude["hooks"]["Stop"][0]["hooks"][0]["command"],
            CLAUDE_STOP_CMD
        );
        assert_eq!(
            claude["hooks"]["PreToolUse"][0]["matcher"],
            "Bash|PowerShell"
        );
        assert_eq!(
            claude["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            CLAUDE_PRETOOL_CMD
        );

        let cursor: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".cursor/hooks.json")).unwrap(),
        )
        .expect("valid .cursor/hooks.json");
        assert_eq!(cursor["hooks"]["stop"][0]["command"], CURSOR_STOP_CMD);
        assert_eq!(cursor["hooks"]["stop"][0]["loop_limit"], 5);
        assert_eq!(
            cursor["hooks"]["beforeShellExecution"][0]["command"],
            CURSOR_PRETOOL_CMD
        );
        assert!(dir.path().join(".cursor/rules/keenrule.mdc").exists());

        let grok: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".grok/hooks/keenrule.json")).unwrap(),
        )
        .expect("valid .grok/hooks/keenrule.json");
        assert_eq!(
            grok["hooks"]["PreToolUse"][0]["matcher"],
            "Bash|run_terminal_command"
        );
        assert_eq!(
            grok["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            GROK_PRETOOL_CMD
        );
        assert_eq!(
            grok["hooks"]["PreToolUse"][0]["hooks"][0]["failClosed"],
            true
        );
        assert_eq!(
            grok["hooks"]["Stop"][0]["hooks"][0]["command"],
            GROK_STOP_CMD
        );
        let grok_doc = fs::read_to_string(dir.path().join(".grok/rules/keenrule.md")).unwrap();
        assert!(grok_doc.contains(".grok/hooks/keenrule.json"));
        assert!(grok_doc.contains("git commit"));
        assert!(grok_doc.contains("schema resets/pushes"));
        assert!(grok_doc.contains("--format json"));
        assert!(grok_doc.contains("--format sarif"));
        assert!(dir.path().join(".grok/keenrule-agent.md").exists());
        assert!(dir.path().join(".cursor/hooks.json").exists());

        let codex: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".codex/hooks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            codex["hooks"]["Stop"][0]["hooks"][0]["command"],
            CODEX_STOP_CMD
        );
        assert_eq!(
            codex["hooks"]["PreToolUse"][0]["matcher"],
            "Bash|shell|exec_command"
        );
        assert_eq!(
            codex["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            CODEX_PRETOOL_CMD
        );

        let gemini: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".gemini/settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            gemini["hooks"]["AfterAgent"][0]["hooks"][0]["command"],
            GEMINI_STOP_CMD
        );
        assert_eq!(
            gemini["hooks"]["BeforeTool"][0]["hooks"][0]["command"],
            GEMINI_PRETOOL_CMD
        );
        assert_eq!(
            gemini["hooks"]["AfterAgent"][0]["hooks"][0]["timeout"],
            30000
        );

        let copilot: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".github/hooks/keenrule.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(copilot["version"], 1);
        assert_eq!(
            copilot["hooks"]["preToolUse"][0]["command"],
            COPILOT_PRETOOL_CMD
        );
        assert_eq!(
            copilot["hooks"]["preToolUse"][0]["powershell"],
            COPILOT_PRETOOL_PS_CMD
        );
        assert_eq!(
            copilot["hooks"]["agentStop"][0]["command"],
            COPILOT_STOP_CMD
        );
        assert_eq!(
            copilot["hooks"]["sessionStart"][0]["command"],
            COPILOT_SESSION_START_CMD
        );
        let instructions =
            fs::read_to_string(dir.path().join(".github/copilot-instructions.md")).unwrap();
        assert!(instructions.contains(AGENTS_MD_START_MARKER));
        assert!(instructions.contains(AGENTS_MD_END_MARKER));
        assert!(!dir.path().join("AGENTS.md").exists());
        assert!(
            dir.path()
                .join(".github/workflows/copilot-setup-steps.yml")
                .exists()
        );

        let git_hook_path = dir.path().join(".git/hooks/pre-commit");
        let git_hook = fs::read_to_string(&git_hook_path).unwrap();
        assert!(git_hook.contains("keenrule check --staged"));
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
        assert_eq!(written.len(), 13);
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

        write_text_file(
            &dir.path().join(".codex/hooks.json"),
            r#"{
  "hooks": {
    "Stop": [{ "hooks": [{ "type": "command", "command": "echo codex-done" }] }]
  }
}
"#,
        )
        .unwrap();

        write_text_file(
            &dir.path().join(".gemini/settings.json"),
            r#"{
  "hooks": {
    "BeforeTool": [{ "matcher": "write_file", "hooks": [{ "type": "command", "command": "echo gemini-pre" }] }]
  }
}
"#,
        )
        .unwrap();

        write_text_file(
            &dir.path().join(".github/copilot-instructions.md"),
            "# Team instructions\n\nKeep PRs small.\n",
        )
        .unwrap();

        write_text_file(
            &dir.path().join(".github/workflows/copilot-setup-steps.yml"),
            "name: existing setup\n",
        )
        .unwrap();

        install_hooks(dir.path(), HookTarget::Antigravity).unwrap();
        install_hooks(dir.path(), HookTarget::Antigravity).unwrap();
        let claude_written = install_hooks(dir.path(), HookTarget::Claude).unwrap();
        assert_eq!(claude_written.len(), 1);
        let claude_written_again = install_hooks(dir.path(), HookTarget::Claude).unwrap();
        assert_eq!(claude_written_again.len(), 1);
        let codex_written = install_hooks(dir.path(), HookTarget::Codex).unwrap();
        assert_eq!(codex_written.len(), 1);
        let codex_written_again = install_hooks(dir.path(), HookTarget::Codex).unwrap();
        assert_eq!(codex_written_again.len(), 1);
        install_hooks(dir.path(), HookTarget::Gemini).unwrap();
        install_hooks(dir.path(), HookTarget::Gemini).unwrap();
        install_hooks(dir.path(), HookTarget::Copilot).unwrap();
        install_hooks(dir.path(), HookTarget::Copilot).unwrap();

        let ag: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".agents/hooks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(ag["existing-linter"]["Stop"][0]["command"], "npm run lint");
        assert_eq!(
            ag["keenrule-guardrail"]["Stop"][0]["command"],
            ANTIGRAVITY_STOP_CMD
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
        let claude_pretool = claude["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(claude_pretool.len(), 2);
        assert_eq!(claude_pretool[1]["matcher"], "Bash|PowerShell");
        assert_eq!(
            claude_pretool[1]["hooks"][0]["command"],
            CLAUDE_PRETOOL_CMD
        );
        let stop_hooks = claude["hooks"]["Stop"].as_array().unwrap();
        assert_eq!(
            stop_hooks.len(),
            2,
            "should keep existing hook + one keenrule hook"
        );
        assert_eq!(stop_hooks[0]["hooks"][0]["command"], "echo done");
        assert_eq!(stop_hooks[1]["hooks"][0]["command"], CLAUDE_STOP_CMD);

        let codex: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".codex/hooks.json")).unwrap(),
        )
        .unwrap();
        let codex_stop = codex["hooks"]["Stop"].as_array().unwrap();
        assert_eq!(codex_stop.len(), 2);
        assert_eq!(codex_stop[0]["hooks"][0]["command"], "echo codex-done");
        let codex_pretool = codex["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(codex_pretool.len(), 1);
        assert_eq!(codex_pretool[0]["matcher"], "Bash|shell|exec_command");

        let gemini: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".gemini/settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            gemini["hooks"]["BeforeTool"][0]["hooks"][0]["command"],
            "echo gemini-pre"
        );

        let instructions =
            fs::read_to_string(dir.path().join(".github/copilot-instructions.md")).unwrap();
        assert!(instructions.contains("Keep PRs small."));
        assert!(instructions.contains(AGENTS_MD_START_MARKER));
        assert!(instructions.contains(AGENTS_MD_END_MARKER));
        assert_eq!(instructions.matches(AGENTS_MD_START_MARKER).count(), 1);
        assert_eq!(
            fs::read_to_string(dir.path().join(".github/workflows/copilot-setup-steps.yml"))
                .unwrap(),
            "name: existing setup\n"
        );
    }

    #[test]
    fn upgrades_legacy_keenrule_check_hooks() {
        let dir = TempDir::new("upgrade");
        write_text_file(
            &dir.path().join(".claude/settings.json"),
            r#"{
  "hooks": {
    "Stop": [{ "hooks": [{ "type": "command", "command": "keenrule check" }] }]
  }
}
"#,
        )
        .unwrap();
        write_text_file(
            &dir.path().join(".cursor/hooks.json"),
            r#"{
  "version": 1,
  "hooks": { "stop": [{ "command": "keenrule check" }] }
}
"#,
        )
        .unwrap();
        write_text_file(
            &dir.path().join(".grok/hooks/keenrule.json"),
            r#"{
  "PreToolUse": [{ "matcher": "git_commit", "type": "command", "command": "keenrule check --staged" }],
  "Stop": [{ "type": "command", "command": "keenrule check" }]
}
"#,
        )
        .unwrap();

        install_hooks(dir.path(), HookTarget::Claude).unwrap();
        install_hooks(dir.path(), HookTarget::Cursor).unwrap();
        install_hooks(dir.path(), HookTarget::Grok).unwrap();

        let claude: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(claude["hooks"]["Stop"].as_array().unwrap().len(), 1);
        assert_eq!(
            claude["hooks"]["Stop"][0]["hooks"][0]["command"],
            CLAUDE_STOP_CMD
        );

        let cursor: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".cursor/hooks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(cursor["hooks"]["stop"].as_array().unwrap().len(), 1);
        assert_eq!(cursor["hooks"]["stop"][0]["command"], CURSOR_STOP_CMD);

        let grok: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".grok/hooks/keenrule.json")).unwrap(),
        )
        .unwrap();
        assert!(grok.get("PreToolUse").is_none());
        assert_eq!(
            grok["hooks"]["Stop"][0]["hooks"][0]["command"],
            GROK_STOP_CMD
        );
    }

    #[test]
    fn antigravity_stop_response_handles_pass_continuation_and_failure() {
        let passing = make_report(vec![]);
        assert_eq!(
            format_antigravity_stop_response(
                r#"{"continuationActive":false,"terminationReason":"end_turn"}"#,
                &passing
            ),
            "{}"
        );

        let failing_many =
            make_report((1..=12).map(|i| make_finding(i, Severity::Error)).collect());
        assert!(!failing_many.passed);

        assert_eq!(
            format_antigravity_stop_response(
                r#"{"continuationActive":true,"terminationReason":"end_turn"}"#,
                &failing_many
            ),
            "{}"
        );
        assert_eq!(
            format_antigravity_stop_response(
                r#"{"continuationActive":false,"executionNum":1,"terminationReason":"NO_TOOL_CALL"}"#,
                &failing_many
            ),
            "{}"
        );

        let out = format_antigravity_stop_response(
            r#"{"continuationActive":false,"terminationReason":"end_turn"}"#,
            &failing_many,
        );
        let parsed: Value = serde_json::from_str(&out).expect("valid stop decision JSON");
        assert_eq!(parsed["decision"], "continue");
        let reason = parsed["reason"].as_str().unwrap();
        assert!(reason.starts_with(
            "Keenrule guardrail check failed with 12 error(s). Fix these before stopping:\n\
             Do not delete/skip tests, weaken CI/config strictness, or add suppressions to bypass findings.\n\
             1. KEEN002 (require-assertions) src/mod_1.rs:11 [test_case_1]:"
        ));
        assert!(reason.contains("Add an assert! verifying behavior in test_case_1"));
        assert!(reason.contains(
            "| Docs: https://michaelbrewer.github.io/keenrule/rules/#keen002-and-keen003-no-removed-tests"
        ));
        assert!(reason.contains("10. "));
        assert!(!reason.contains("11. "));
        assert!(reason.contains("2 more finding(s)"));

        // Findings without a symbol must omit the `[symbol]` tag while still including check and Docs URL.
        let mut no_sym = make_finding(0, Severity::Error);
        no_sym.symbol = None;
        let single_out = format_antigravity_stop_response(
            r#"{"continuationActive":false,"terminationReason":"end_turn"}"#,
            &make_report(vec![no_sym]),
        );
        let single_parsed: Value = serde_json::from_str(&single_out).unwrap();
        let single_reason = single_parsed["reason"].as_str().unwrap();
        assert!(single_reason.contains(
            "\n1. KEEN001 (require-assertions) src/mod_0.rs:10: Test 0 has no assertions — Fix: "
        ));
        assert!(single_reason.contains(
            "| Docs: https://michaelbrewer.github.io/keenrule/rules/#keen001-require-tests"
        ));
    }

    #[test]
    fn stop_adapters_emit_agent_specific_continue_payloads() {
        let failing = make_report(vec![make_finding(1, Severity::Error)]);

        let claude: Value = serde_json::from_str(&format_stop_response(
            StopAgent::Claude,
            r#"{"stop_hook_active":false}"#,
            &failing,
        ))
        .unwrap();
        assert_eq!(claude["decision"], "block");
        assert!(claude["reason"].as_str().unwrap().contains("Fix:"));

        let grok: Value = serde_json::from_str(&format_stop_response(
            StopAgent::Grok,
            r#"{"stopHookActive":false}"#,
            &failing,
        ))
        .unwrap();
        assert_eq!(grok["decision"], "block");

        let cursor: Value = serde_json::from_str(&format_stop_response(
            StopAgent::Cursor,
            r#"{"status":"completed","loop_count":0}"#,
            &failing,
        ))
        .unwrap();
        assert!(
            cursor["followup_message"]
                .as_str()
                .unwrap()
                .contains("Keenrule guardrail check failed")
        );

        let gemini: Value = serde_json::from_str(&format_stop_response(
            StopAgent::Gemini,
            r#"{"stop_hook_active":false}"#,
            &failing,
        ))
        .unwrap();
        assert_eq!(gemini["decision"], "deny");

        let copilot: Value = serde_json::from_str(&format_stop_response(
            StopAgent::Copilot,
            r#"{"stop_hook_active":false}"#,
            &failing,
        ))
        .unwrap();
        assert_eq!(copilot["decision"], "block");
    }

    #[test]
    fn stop_adapters_allow_pass_and_cursor_loop_guards() {
        let passing = make_report(vec![]);
        let failing = make_report(vec![make_finding(1, Severity::Error)]);

        assert_eq!(
            format_stop_response(StopAgent::Claude, r#"{"stop_hook_active":true}"#, &passing),
            "{}"
        );
        assert_eq!(
            format_stop_response(
                StopAgent::Cursor,
                r#"{"status":"completed","loop_count":5}"#,
                &failing
            ),
            "{}"
        );
        assert_eq!(
            format_stop_response(
                StopAgent::Cursor,
                r#"{"status":"aborted","loop_count":0}"#,
                &failing
            ),
            "{}"
        );
        assert!(
            format_stop_response(
                StopAgent::Cursor,
                r#"{"status":"completed","loop_count":1}"#,
                &failing
            )
            .contains("followup_message")
        );
        assert_eq!(
            format_stop_response(StopAgent::Codex, r#"{"stop_hook_active":true}"#, &failing),
            "{}"
        );
        assert_eq!(
            format_stop_response(StopAgent::Gemini, r#"{"stop_hook_active":true}"#, &failing),
            "{}"
        );
        assert_eq!(
            format_stop_response(StopAgent::Grok, r#"{"stopHookActive":true}"#, &failing),
            "{}"
        );
    }

    #[test]
    fn keenrule_command_match_ignores_unrelated_user_commands() {
        assert!(is_keenrule_command("keenrule check"));
        assert!(is_keenrule_command("keenrule hook-stop --agent claude"));
        assert!(is_keenrule_command(COPILOT_STOP_CMD));
        assert!(!is_keenrule_command("npm test && keenrule check"));
        assert!(!is_keenrule_command("echo keenrule check later"));
    }

    #[test]
    fn grok_pretool_denies_failing_git_commit_only() {
        let failing = make_report(vec![make_finding(1, Severity::Error)]);
        let passing = make_report(vec![]);
        let commit =
            r#"{"toolName":"run_terminal_command","toolInput":{"command":"git commit -m wip"}}"#;
        let commit_flag =
            r#"{"toolName":"Bash","toolInput":{"cmd":"git -C repo commit -m wip"}}"#;
        let push = r#"{"toolName":"Bash","toolInput":{"command":"git push origin HEAD"}}"#;
        let other = r#"{"toolName":"run_terminal_command","toolInput":{"command":"ls"}}"#;

        assert_eq!(format_grok_pretool_response(other, Some(&failing)), "{}");
        assert_eq!(format_grok_pretool_response(other, None), "{}");
        assert_eq!(format_grok_pretool_response(commit, Some(&passing)), "{}");

        let denied: Value =
            serde_json::from_str(&format_grok_pretool_response(commit, Some(&failing))).unwrap();
        assert_eq!(denied["decision"], "deny");
        assert!(denied["reason"].as_str().unwrap().contains("Fix:"));

        let flag_denied: Value =
            serde_json::from_str(&format_grok_pretool_response(commit_flag, Some(&failing)))
                .unwrap();
        assert_eq!(flag_denied["decision"], "deny");

        let push_denied: Value =
            serde_json::from_str(&format_grok_pretool_response(push, Some(&failing))).unwrap();
        assert_eq!(push_denied["decision"], "deny");

        // Fail closed when `run_hook_check` returns `None` for git commit/push.
        let fail_closed: Value =
            serde_json::from_str(&format_grok_pretool_response(commit, None)).unwrap();
        assert_eq!(fail_closed["decision"], "deny");
        assert_eq!(
            fail_closed["reason"],
            "Keenrule check failed to run before git commit/push (failClosed). Fix the Keenrule configuration or run `keenrule check` locally."
        );
    }

    #[test]
    fn pretool_asks_before_destructive_commands() {
        let payload = r#"{"cwd":"/tmp/proj","toolInput":{"command":"git reset --hard"}}"#;

        let claude: Value = serde_json::from_str(&format_pretool_response(
            StopAgent::Claude,
            payload,
            None,
            None,
        ))
        .unwrap();
        assert_eq!(
            claude["hookSpecificOutput"]["hookEventName"],
            "PreToolUse"
        );
        assert_eq!(claude["hookSpecificOutput"]["permissionDecision"], "ask");

        let cursor_payload = r#"{"cwd":"/tmp/proj","command":"git push --force origin main"}"#;
        let cursor: Value = serde_json::from_str(&format_pretool_response(
            StopAgent::Cursor,
            cursor_payload,
            None,
            None,
        ))
        .unwrap();
        assert_eq!(cursor["permission"], "ask");
        assert!(cursor["user_message"].as_str().is_some());
        assert!(cursor["agent_message"].as_str().is_some());

        let copilot_stringified =
            r#"{"cwd":"/tmp/proj","toolName":"bash","toolArgs":"{\"command\":\"git clean -fd\"}"}"#;
        let copilot: Value = serde_json::from_str(&format_pretool_response(
            StopAgent::Copilot,
            copilot_stringified,
            None,
            None,
        ))
        .unwrap();
        assert_eq!(copilot["permissionDecision"], "ask");
        assert!(copilot["permissionDecisionReason"].as_str().is_some());

        let grok: Value = serde_json::from_str(&format_pretool_response(
            StopAgent::Grok,
            payload,
            None,
            None,
        ))
        .unwrap();
        assert_eq!(grok["decision"], "deny");

        let failing = make_report(vec![make_finding(1, Severity::Error)]);
        let grok_commit =
            r#"{"toolName":"Bash","toolInput":{"command":"git -C sub commit -m wip"}}"#;
        let grok_commit_denied: Value = serde_json::from_str(&format_pretool_response(
            StopAgent::Grok,
            grok_commit,
            Some(&failing),
            None,
        ))
        .unwrap();
        assert_eq!(grok_commit_denied["decision"], "deny");
        assert!(grok_commit_denied["reason"].as_str().unwrap().contains("Fix:"));

        let grok_fail_closed: Value = serde_json::from_str(&format_pretool_response(
            StopAgent::Grok,
            grok_commit,
            None,
            None,
        ))
        .unwrap();
        assert_eq!(grok_fail_closed["decision"], "deny");
        assert!(
            grok_fail_closed["reason"]
                .as_str()
                .unwrap()
                .contains("failClosed")
        );

        let codex: Value = serde_json::from_str(&format_pretool_response(
            StopAgent::Codex,
            payload,
            None,
            None,
        ))
        .unwrap();
        assert_eq!(codex["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(codex["hookSpecificOutput"]["permissionDecision"], "deny");

        let gemini: Value = serde_json::from_str(&format_pretool_response(
            StopAgent::Gemini,
            payload,
            None,
            None,
        ))
        .unwrap();
        assert_eq!(gemini["decision"], "deny");

        // Fallback cwd is used when payload omits cwd.
        let no_cwd_inside = r#"{"toolInput":{"command":"rm -rf /tmp/proj/dist"}}"#;
        assert_eq!(
            format_pretool_response(
                StopAgent::Claude,
                no_cwd_inside,
                None,
                Some(Path::new("/tmp/proj"))
            ),
            "{}"
        );
        let no_cwd_outside = r#"{"toolInput":{"command":"rm -rf /tmp/other/dist"}}"#;
        let outside: Value = serde_json::from_str(&format_pretool_response(
            StopAgent::Claude,
            no_cwd_outside,
            None,
            Some(Path::new("/tmp/proj")),
        ))
        .unwrap();
        assert_eq!(outside["hookSpecificOutput"]["permissionDecision"], "ask");

        assert_eq!(
            format_pretool_response(
                StopAgent::Grok,
                r#"{"toolInput":{"command":"git status"}}"#,
                None,
                None
            ),
            "{}"
        );
    }

    #[test]
    fn upgrades_legacy_matcherless_pretool_and_grok_installs_cursor_before_shell() {
        let dir = TempDir::new("legacy-pretool");
        write_text_file(
            &dir.path().join(".claude/settings.json"),
            r#"{
  "hooks": {
    "PreToolUse": [{ "hooks": [{ "type": "command", "command": "keenrule hook-pretool --agent claude", "timeout": 15 }] }]
  }
}
"#,
        )
        .unwrap();
        write_text_file(
            &dir.path().join(".codex/hooks.json"),
            r#"{
  "hooks": {
    "PreToolUse": [{ "hooks": [{ "type": "command", "command": "keenrule hook-pretool --agent codex", "timeout": 15 }] }]
  }
}
"#,
        )
        .unwrap();

        let claude_written = install_hooks(dir.path(), HookTarget::Claude).unwrap();
        assert_eq!(claude_written.len(), 1);
        let claude: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap(),
        )
        .unwrap();
        let claude_pre = claude["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(claude_pre.len(), 1);
        assert_eq!(claude_pre[0]["matcher"], "Bash|PowerShell");

        let codex_written = install_hooks(dir.path(), HookTarget::Codex).unwrap();
        assert_eq!(codex_written.len(), 1);
        let codex: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".codex/hooks.json")).unwrap(),
        )
        .unwrap();
        let codex_pre = codex["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(codex_pre.len(), 1);
        assert_eq!(codex_pre[0]["matcher"], "Bash|shell|exec_command");

        install_hooks(dir.path(), HookTarget::Grok).unwrap();
        let cursor: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join(".cursor/hooks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(cursor["hooks"]["stop"][0]["command"], CURSOR_STOP_CMD);
        assert_eq!(
            cursor["hooks"]["beforeShellExecution"][0]["command"],
            CURSOR_PRETOOL_CMD
        );
    }

    #[test]
    fn pretool_with_allow_honors_granular_opt_outs() {
        let allow = vec!["git-force-with-lease".to_string()];
        let lease = r#"{"toolInput":{"command":"git push --force-with-lease origin feat"}}"#;
        let force = r#"{"toolInput":{"command":"git push --force origin main"}}"#;
        let passing = make_report(vec![]);

        assert_eq!(
            format_pretool_response_with_allow(StopAgent::Claude, lease, None, None, &allow),
            "{}"
        );
        assert_eq!(
            format_pretool_response_with_allow(
                StopAgent::Grok,
                lease,
                Some(&passing),
                None,
                &allow,
            ),
            "{}"
        );
        let grok_force: Value = serde_json::from_str(&format_pretool_response_with_allow(
            StopAgent::Grok,
            force,
            Some(&passing),
            None,
            &allow,
        ))
        .unwrap();
        assert_eq!(grok_force["decision"], "deny");
    }

    #[test]
    fn agents_md_merge_and_write_lifecycle() {
        let block = render_agents_md_block();
        assert!(block.starts_with(AGENTS_MD_START_MARKER));
        assert!(block.trim_end().ends_with(AGENTS_MD_END_MARKER));

        let (created, action) = preview_agents_md_merge(None);
        assert_eq!(action, "create");
        assert_eq!(created, block);

        let dir = TempDir::new("agents-md");
        let path = dir.path().join("AGENTS.md");
        assert_eq!(write_agents_md_guidance(&path).unwrap(), "create");
        assert_eq!(fs::read_to_string(&path).unwrap(), block);
        assert_eq!(write_agents_md_guidance(&path).unwrap(), "unchanged");

        let append_path = dir.path().join("append/AGENTS.md");
        write_text_file(&append_path, "# Project\n\nExisting notes.").unwrap();
        let (appended, append_action) =
            preview_agents_md_merge(Some("# Project\n\nExisting notes."));
        assert_eq!(append_action, "append");
        assert!(appended.starts_with("# Project\n\nExisting notes.\n\n"));
        assert!(appended.ends_with(block));
        assert_eq!(write_agents_md_guidance(&append_path).unwrap(), "append");
        assert_eq!(fs::read_to_string(&append_path).unwrap(), appended);
        assert_eq!(write_agents_md_guidance(&append_path).unwrap(), "unchanged");

        let empty_path = dir.path().join("empty/AGENTS.md");
        write_text_file(&empty_path, "").unwrap();
        assert_eq!(write_agents_md_guidance(&empty_path).unwrap(), "append");
        assert_eq!(fs::read_to_string(&empty_path).unwrap(), block);

        let update_path = dir.path().join("update/AGENTS.md");
        let outdated = format!(
            "# Header\n\n{AGENTS_MD_START_MARKER}\nold rules\n{AGENTS_MD_END_MARKER}\n\n# Footer\n"
        );
        write_text_file(&update_path, &outdated).unwrap();
        let (updated, update_action) = preview_agents_md_merge(Some(&outdated));
        assert_eq!(update_action, "update");
        assert_eq!(updated, format!("# Header\n\n{block}\n# Footer\n"));
        assert_eq!(write_agents_md_guidance(&update_path).unwrap(), "update");
        assert_eq!(fs::read_to_string(&update_path).unwrap(), updated);
        assert_eq!(write_agents_md_guidance(&update_path).unwrap(), "unchanged");

        let legacy_path = dir.path().join("legacy/AGENTS.md");
        let legacy = "<!-- keenrule-guardrail -->\n# Custom user notes\nDo not overwrite.\n";
        write_text_file(&legacy_path, legacy).unwrap();
        let (legacy_out, legacy_action) = preview_agents_md_merge(Some(legacy));
        assert_eq!(legacy_action, "unchanged");
        assert_eq!(legacy_out, legacy);
        assert_eq!(write_agents_md_guidance(&legacy_path).unwrap(), "unchanged");
        assert_eq!(fs::read_to_string(&legacy_path).unwrap(), legacy);

        let unclosed_path = dir.path().join("unclosed/AGENTS.md");
        let unclosed = format!("# Header\n{AGENTS_MD_START_MARKER}\nuser content\n");
        write_text_file(&unclosed_path, &unclosed).unwrap();
        let (unclosed_out, unclosed_action) = preview_agents_md_merge(Some(&unclosed));
        assert_eq!(unclosed_action, "unchanged");
        assert_eq!(unclosed_out, unclosed);
        assert_eq!(write_agents_md_guidance(&unclosed_path).unwrap(), "unchanged");

        // Reversed and duplicate start markers must stay untouched.
        let reversed = format!("{AGENTS_MD_END_MARKER}\nuser\n{AGENTS_MD_START_MARKER}\n");
        assert_eq!(preview_agents_md_merge(Some(&reversed)), (reversed.clone(), "unchanged"));
        let dup = format!(
            "{AGENTS_MD_START_MARKER}\nkeep\n{AGENTS_MD_START_MARKER}\nold\n{AGENTS_MD_END_MARKER}\n"
        );
        assert_eq!(preview_agents_md_merge(Some(&dup)), (dup.clone(), "unchanged"));

        // CRLF files preserve CRLF and stay unchanged on re-run.
        let crlf_existing = "# Team Guide\r\nFollow rules.\r\n";
        let (crlf_appended, crlf_action) = preview_agents_md_merge(Some(crlf_existing));
        assert_eq!(crlf_action, "append");
        assert!(crlf_appended.contains("\r\n\r\n<!-- keenrule-guardrail:start -->\r\n"));
        let (crlf_second, crlf_second_action) = preview_agents_md_merge(Some(&crlf_appended));
        assert_eq!(crlf_second_action, "unchanged");
        assert_eq!(crlf_second, crlf_appended);
    }

    #[test]
    fn copilot_instructions_preserves_legacy_marker_file() {
        let dir = TempDir::new("copilot-legacy");
        let path = dir.path().join(".github/copilot-instructions.md");
        let legacy = "<!-- keenrule-guardrail -->\nKeep custom team notes intact.\n";
        write_text_file(&path, legacy).unwrap();

        install_hooks(dir.path(), HookTarget::Copilot).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), legacy);
    }

    #[test]
    fn rule_templates_document_keen001_through_keen025() {
        for template in [
            ANTIGRAVITY_RULE_MD,
            CURSOR_RULE_MDC,
            GROK_AGENT_MD,
            COPILOT_INSTRUCTIONS_MD,
            render_agents_md_block(),
        ] {
            for needle in [
                "KEEN001",
                "KEEN005",
                "KEEN006",
                "KEEN007",
                "KEEN008",
                "KEEN009",
                "KEEN010",
                "KEEN013",
                "KEEN014",
                "KEEN016",
                "KEEN017",
                "KEEN018",
                "KEEN020",
                "KEEN025",
                "RLS",
                "typosquat",
                "as any",
                "except: pass",
                "over-mocked",
                "strictness",
                "unvalidated",
            ] {
                assert!(
                    template.contains(needle),
                    "rule template missing `{needle}`:\n{template}"
                );
            }
        }
    }

    #[test]
    fn harden_claude_merges_baseline_deny_rules_idempotently_and_preserves_existing_keys() {
        let dir = TempDir::new("harden-claude");
        let settings_path = dir.path().join(".claude/settings.json");

        // Without --harden-claude, permissions.deny is NOT created.
        install_hooks(dir.path(), HookTarget::Claude).unwrap();
        let plain: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert!(plain.get("permissions").is_none());

        // Seed existing settings with allow, ask, deny (including a duplicate and overlap), hooks, and custom key.
        write_text_file(
            &settings_path,
            r#"{
  "customFlag": true,
  "permissions": {
    "allow": ["Bash(git status)"],
    "ask": ["Bash(git push *)"],
    "deny": ["Bash(curl *)", "Read(.env)", "Bash(curl *)"]
  },
  "hooks": {
    "Stop": [{ "hooks": [{ "type": "command", "command": "echo existing" }] }]
  }
}
"#,
        )
        .unwrap();

        let opts = InstallOptions {
            harden_claude: true,
        };
        install_hooks_with_options(dir.path(), HookTarget::Claude, opts).unwrap();
        let first_raw = fs::read_to_string(&settings_path).unwrap();
        let first: Value = serde_json::from_str(&first_raw).unwrap();

        assert_eq!(first["customFlag"], true);
        assert_eq!(first["permissions"]["allow"], json!(["Bash(git status)"]));
        assert_eq!(first["permissions"]["ask"], json!(["Bash(git push *)"]));
        let deny: Vec<&str> = first["permissions"]["deny"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        // Existing order preserved and deduplicated, followed by remaining baseline entries.
        assert_eq!(deny[0], "Bash(curl *)");
        assert_eq!(deny[1], "Read(.env)");
        assert_eq!(deny.len(), 1 + CLAUDE_HARDENED_DENY_RULES.len());
        for expected in CLAUDE_HARDENED_DENY_RULES {
            assert!(
                deny.contains(expected),
                "missing baseline deny rule `{expected}`: {deny:?}"
            );
        }
        assert_eq!(first["hooks"]["Stop"].as_array().unwrap().len(), 2);
        assert_eq!(first["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);

        // Re-running with --harden-claude is 100% idempotent (byte-for-byte identical).
        install_hooks_with_options(dir.path(), HookTarget::Claude, opts).unwrap();
        let second_raw = fs::read_to_string(&settings_path).unwrap();
        assert_eq!(first_raw, second_raw);

        // Re-running via HookTarget::All with harden_claude also stays idempotent.
        install_hooks_with_options(dir.path(), HookTarget::All, opts).unwrap();
        let third_raw = fs::read_to_string(&settings_path).unwrap();
        assert_eq!(first_raw, third_raw);

        // Running with a non-Claude target ignores harden_claude and does not touch .claude/.
        let other_dir = TempDir::new("harden-non-claude");
        install_hooks_with_options(other_dir.path(), HookTarget::Cursor, opts).unwrap();
        assert!(!other_dir.path().join(".claude/settings.json").exists());
    }

    #[test]
    fn resolve_git_hooks_dir_follows_worktree_commondir() {
        let base = std::env::temp_dir().join(format!(
            "keenrule-hooks-commondir-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let common_git = base.join("main/.git");
        let worktree_git = common_git.join("worktrees/feat");
        let worktree_root = base.join("wt");
        fs::create_dir_all(common_git.join("hooks")).unwrap();
        fs::create_dir_all(&worktree_git).unwrap();
        fs::create_dir_all(&worktree_root).unwrap();
        fs::write(
            worktree_root.join(".git"),
            format!("gitdir: {}\n", worktree_git.display()),
        )
        .unwrap();
        fs::write(worktree_git.join("commondir"), "../..\n").unwrap();

        let hooks_dir = resolve_git_hooks_dir(&worktree_root).unwrap().unwrap();
        assert_eq!(
            fs::canonicalize(&hooks_dir).unwrap(),
            fs::canonicalize(common_git.join("hooks")).unwrap()
        );
        let _ = fs::remove_dir_all(&base);
    }
}
