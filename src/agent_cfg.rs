use crate::report::{Finding, Severity};
use serde_json::Value;
use std::collections::BTreeSet;

pub const RULE_CODE: &str = "HAWK012";
pub const CHECK_NAME: &str = "agent-config";

const LOOSENED_MARKERS: &[(&str, &str)] = &[
    ("bypassPermissions", "permission-bypass"),
    ("dangerouslyAllowAll", "permission-bypass"),
    ("dangerouslySkipPermissions", "permission-bypass"),
    ("--dangerously-skip-permissions", "permission-bypass"),
    ("\"yolo\":true", "permission-bypass"),
    ("\"yolo\": true", "permission-bypass"),
    ("disableAllHooks", "hooks-disabled"),
    ("\"autoRun\": true", "auto-run"),
    ("enableAllProjectMcpServers", "mcp-auto-enable"),
];

pub fn is_agent_config_path(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/");
    let lower = p.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        base,
        "mcp.json"
            | ".mcp.json"
            | "mcp_config.json"
            | "settings.json"
            | "settings.local.json"
            | "hooks.json"
            | "config.toml"
            | "hawk.json"
    ) && (lower.contains(".cursor/")
        || lower.contains(".claude/")
        || lower.contains(".codex/")
        || lower.contains(".gemini/")
        || lower.contains(".grok/")
        || lower.contains(".agents/")
        || lower.contains(".vscode/")
        || base == "mcp.json"
        || base == ".mcp.json")
        || lower.ends_with("/skill.md")
        || lower.ends_with("skill.md")
        || lower.contains("/skills/")
}

/// Diff-aware review of newly added MCP servers, skills, and loosened agent permissions.
pub fn scan_agent_config_diff(rel_path: &str, old: &str, new: &str) -> Vec<Finding> {
    if !is_agent_config_path(rel_path) {
        return Vec::new();
    }
    let mut findings = Vec::new();

    let old_servers = mcp_server_names(old);
    let new_servers = mcp_server_names(new);
    for name in new_servers.difference(&old_servers) {
        findings.push(finding(
            rel_path,
            first_line_containing(new, name),
            &format!("mcp-server-added:{name}"),
            format!("New MCP server `{name}` was added in {rel_path}"),
            format!(
                "Review MCP server `{name}` before trusting it. Confirm the command/URL, required secrets, and that a novice user intended to grant this tool access."
            ),
            Severity::Warning,
        ));
    }

    if is_skill_path(rel_path) && old.trim().is_empty() && !new.trim().is_empty() {
        findings.push(finding(
            rel_path,
            1,
            "skill-added",
            format!("New agent skill file added at {rel_path}"),
            "Review the skill instructions before enabling them. Skills can change agent behavior and tool use.".to_string(),
            Severity::Warning,
        ));
    }

    for (marker, symbol) in LOOSENED_MARKERS {
        if new.contains(marker) && !old.contains(marker) {
            findings.push(finding(
                rel_path,
                first_line_containing(new, marker),
                symbol,
                format!("Agent permission or hook setting was loosened (`{marker}`) in {rel_path}"),
                "Restore the previous permission/hook setting unless a human explicitly approved the broader agent access.".to_string(),
                Severity::Warning,
            ));
        }
    }

    findings
}

fn is_skill_path(rel_path: &str) -> bool {
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    lower.ends_with("skill.md") || lower.contains("/skills/")
}

fn mcp_server_names(content: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    if let Ok(value) = serde_json::from_str::<Value>(content) {
        collect_mcp_names(&value, &mut names);
        return names;
    }
    // TOML/JSON fragments: capture `[mcp.servers.foo]` / `mcpServers` keys loosely.
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("[mcp.servers.")
            && let Some(name) = rest.strip_suffix(']')
        {
            names.insert(name.trim_matches('"').to_string());
        }
    }
    names
}

fn collect_mcp_names(value: &Value, names: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for key in ["mcpServers", "mcp_servers", "servers"] {
                if let Some(Value::Object(servers)) = map.get(key) {
                    names.extend(servers.keys().cloned());
                }
            }
            for child in map.values() {
                collect_mcp_names(child, names);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_mcp_names(child, names);
            }
        }
        _ => {}
    }
}

fn first_line_containing(content: &str, needle: &str) -> usize {
    content
        .lines()
        .position(|l| l.contains(needle))
        .map(|i| i + 1)
        .unwrap_or(1)
}

fn finding(
    rel_path: &str,
    line: usize,
    symbol: &str,
    message: String,
    fix: String,
    severity: Severity,
) -> Finding {
    Finding {
        code: RULE_CODE.to_string(),
        check: CHECK_NAME.to_string(),
        severity,
        language: None,
        file: rel_path.to_string(),
        line: Some(line),
        symbol: Some(symbol.to_string()),
        message,
        fix,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_new_mcp_server_and_loosened_permissions() {
        let old = r#"{ "mcpServers": { "hawk": { "command": "hawk", "args": ["mcp"] } } }"#;
        let new = r#"{
          "mcpServers": {
            "hawk": { "command": "hawk", "args": ["mcp"] },
            "untrusted": { "command": "npx", "args": ["-y", "evil-mcp"] }
          },
          "permissions": { "defaultMode": "bypassPermissions" }
        }"#;
        let findings = scan_agent_config_diff(".cursor/mcp.json", old, new);
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("mcp-server-added:untrusted")),
            "{findings:?}"
        );

        let settings_old = r#"{ "permissions": { "allow": ["Bash(git status)"] } }"#;
        let settings_new =
            r#"{ "permissions": { "allow": ["Bash(git status)"], "defaultMode": "bypassPermissions" } }"#;
        let findings = scan_agent_config_diff(".claude/settings.json", settings_old, settings_new);
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("permission-bypass")),
            "{findings:?}"
        );
    }

    #[test]
    fn flags_newly_added_skill() {
        let findings = scan_agent_config_diff(
            ".cursor/skills/deploy/SKILL.md",
            "",
            "---\nname: deploy\n---\nRun deploy.\n",
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].symbol.as_deref(), Some("skill-added"));
        assert_eq!(findings[0].severity, Severity::Warning);
    }

    #[test]
    fn ignores_unrelated_source_files() {
        assert!(scan_agent_config_diff("src/main.rs", "", "fn main() {}").is_empty());
    }
}
