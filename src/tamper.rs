use crate::ci_sec;
use crate::config::Config;
use crate::git::{self, FileChange, FileStatus};
use crate::policy::{BaselineEntry, BaselineFile, PolicyConfig, PolicyOverride, RuleLevel};
use crate::report::{Finding, Severity};
use crate::secrets;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;

pub const RULE_CODE: &str = "HAWK010";
pub const CHECK_NAME: &str = "tamper-detection";

const HAWK_WORKFLOW_MARKERS: &[&str] = &[
    "hawk check",
    "hawk hook-",
    "hawk hook-stop",
    "hawk hook-pretool",
    "michaelbrewer/hawk",
    "hawk-guardrail",
];

/// Snapshot of the base revision used so working-tree weakenings cannot hide findings.
#[derive(Debug, Clone)]
pub struct BaseSnapshot {
    pub config: Config,
    pub baseline: Option<BaselineFile>,
    pub config_git_path: String,
    pub baseline_git_path: String,
}

/// Load `.hawk.toml` / baseline from `base_ref` when the scan is inside a git repo.
pub fn load_base_snapshot(
    root: &Path,
    base_ref: &str,
    _staged: bool,
    current_cfg: &Config,
) -> Option<BaseSnapshot> {
    let git_root = git::repo_root(root)?;
    if !git::has_ref(&git_root, base_ref) {
        return None;
    }

    let config_git_path = resolve_config_git_path(root, &git_root);
    let config = match git::file_at_ref(&git_root, base_ref, &config_git_path) {
        Some(raw) => {
            Config::parse(&raw, &format!("{base_ref}:{config_git_path}")).unwrap_or_default()
        }
        None => Config::default(),
    };

    let baseline_rel = current_cfg
        .policy
        .baseline_file
        .clone()
        .or_else(|| config.policy.baseline_file.clone())
        .unwrap_or_else(|| ".hawk-baseline.json".to_string());
    let baseline_git_path = to_git_path(root, &git_root, &baseline_rel);
    let baseline = git::file_at_ref(&git_root, base_ref, &baseline_git_path)
        .and_then(|raw| serde_json::from_str(&raw).ok());

    Some(BaseSnapshot {
        config,
        baseline,
        config_git_path,
        baseline_git_path,
    })
}

/// Checks stay enabled if either revision enables them; new ignore entries do not take effect.
pub fn enforcement_config(base: &Config, current: &Config) -> Config {
    let mut out = current.clone();
    out.checks.require_tests = base.checks.require_tests || current.checks.require_tests;
    out.checks.no_removed_tests = base.checks.no_removed_tests || current.checks.no_removed_tests;
    out.checks.require_assertions =
        base.checks.require_assertions || current.checks.require_assertions;
    out.checks.dead_code = base.checks.dead_code || current.checks.dead_code;
    out.checks.no_secrets = base.checks.no_secrets || current.checks.no_secrets;
    out.checks.ci_supply_chain = base.checks.ci_supply_chain || current.checks.ci_supply_chain;
    out.checks.tamper_detection = base.checks.tamper_detection || current.checks.tamper_detection;
    out.checks.backend_exposure = base.checks.backend_exposure || current.checks.backend_exposure;
    out.checks.agent_config = base.checks.agent_config || current.checks.agent_config;
    out.checks.dependency_review =
        base.checks.dependency_review || current.checks.dependency_review;
    out.checks.test_integrity = base.checks.test_integrity || current.checks.test_integrity;
    out.checks.test_settings = base.checks.test_settings || current.checks.test_settings;
    out.checks.test_special_casing =
        base.checks.test_special_casing || current.checks.test_special_casing;
    out.checks.python_analyzers = base.checks.python_analyzers || current.checks.python_analyzers;
    out.checks.silenced_checks = base.checks.silenced_checks || current.checks.silenced_checks;
    out.ignore = current
        .ignore
        .iter()
        .filter(|entry| {
            base.ignore
                .iter()
                .any(|b| normalize_ignore(b) == normalize_ignore(entry))
        })
        .cloned()
        .collect();
    out.policy = enforcement_policy(&base.policy, &current.policy);
    // Keep base framework/custom-language recognition so new entrypoints cannot hide HAWK006.
    out.frameworks = base.frameworks.clone();
    out.custom_languages = base.custom_languages.clone();
    out
}

pub fn enforcement_policy(base: &PolicyConfig, current: &PolicyConfig) -> PolicyConfig {
    let mut rules = BTreeMap::new();
    let mut keys: BTreeSet<String> = base.rules.keys().cloned().collect();
    keys.extend(current.rules.keys().cloned());
    for key in keys {
        let base_level = lookup_level(&base.rules, &key);
        let current_level = lookup_level(&current.rules, &key);
        rules.insert(key, stricter(base_level, current_level));
    }

    let mut overrides = base.overrides.clone();
    for ov in &current.overrides {
        if override_is_tightening_or_equal(base, ov) {
            overrides.push(ov.clone());
        }
    }

    PolicyConfig {
        rules,
        overrides,
        baseline_file: base
            .baseline_file
            .clone()
            .or_else(|| current.baseline_file.clone()),
    }
}

/// Keep base baseline entries, plus current entries that do not suppress findings in changed files.
pub fn enforcement_baseline(
    base: Option<&BaselineFile>,
    current: Option<&BaselineFile>,
    changed_files: &HashSet<String>,
    findings: &[Finding],
) -> Option<BaselineFile> {
    let current = current?;
    let base_set: HashSet<&BaselineEntry> =
        base.map(|b| b.entries.iter().collect()).unwrap_or_default();

    let finding_keys: HashSet<BaselineEntry> =
        findings.iter().map(BaselineEntry::from_finding).collect();

    let mut kept = Vec::new();
    for entry in &current.entries {
        if entry.code == RULE_CODE {
            continue;
        }
        let added = !base_set.contains(entry);
        if added && finding_keys.contains(entry) && file_is_changed(&entry.file, changed_files) {
            continue;
        }
        kept.push(entry.clone());
    }

    Some(BaselineFile {
        schema_version: current.schema_version.clone(),
        entries: kept,
    })
}

pub fn scan_tamper(
    root: &Path,
    base_ref: &str,
    staged: bool,
    snapshot: &BaseSnapshot,
    current_cfg: &Config,
    changes: &[FileChange],
    findings: &[Finding],
) -> Vec<Finding> {
    let Some(git_root) = git::repo_root(root) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    out.extend(diff_config(
        &snapshot.config,
        current_cfg,
        &snapshot.config_git_path,
    ));
    out.extend(diff_baseline(
        &git_root, base_ref, staged, root, snapshot, changes, findings,
    ));
    out.extend(diff_ignores_and_hooks(
        root, &git_root, base_ref, staged, changes,
    ));
    out
}

pub fn apply_hawk010_level(findings: &mut Vec<Finding>, base_policy: &PolicyConfig) {
    let level = base_policy
        .rules
        .get(RULE_CODE)
        .or_else(|| base_policy.rules.get(CHECK_NAME))
        .copied()
        .unwrap_or(RuleLevel::Error);
    match level {
        RuleLevel::Off => findings.retain(|f| f.code != RULE_CODE),
        RuleLevel::Warn => {
            for f in findings.iter_mut().filter(|f| f.code == RULE_CODE) {
                f.severity = Severity::Warning;
            }
        }
        RuleLevel::Error => {
            // Keep warning-level HAWK010 findings (ordinary inline suppressions) as warnings.
            for f in findings.iter_mut().filter(|f| f.code == RULE_CODE) {
                if f.severity != Severity::Warning {
                    f.severity = Severity::Error;
                }
            }
        }
    }
}

fn diff_config(base: &Config, current: &Config, config_path: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    for (name, was, now) in [
        (
            "require_tests",
            base.checks.require_tests,
            current.checks.require_tests,
        ),
        (
            "no_removed_tests",
            base.checks.no_removed_tests,
            current.checks.no_removed_tests,
        ),
        (
            "require_assertions",
            base.checks.require_assertions,
            current.checks.require_assertions,
        ),
        ("dead_code", base.checks.dead_code, current.checks.dead_code),
        (
            "no_secrets",
            base.checks.no_secrets,
            current.checks.no_secrets,
        ),
        (
            "ci_supply_chain",
            base.checks.ci_supply_chain,
            current.checks.ci_supply_chain,
        ),
        (
            "tamper_detection",
            base.checks.tamper_detection,
            current.checks.tamper_detection,
        ),
        (
            "backend_exposure",
            base.checks.backend_exposure,
            current.checks.backend_exposure,
        ),
        (
            "agent_config",
            base.checks.agent_config,
            current.checks.agent_config,
        ),
        (
            "dependency_review",
            base.checks.dependency_review,
            current.checks.dependency_review,
        ),
        (
            "test_integrity",
            base.checks.test_integrity,
            current.checks.test_integrity,
        ),
        (
            "test_settings",
            base.checks.test_settings,
            current.checks.test_settings,
        ),
        (
            "test_special_casing",
            base.checks.test_special_casing,
            current.checks.test_special_casing,
        ),
        (
            "python_analyzers",
            base.checks.python_analyzers,
            current.checks.python_analyzers,
        ),
        (
            "silenced_checks",
            base.checks.silenced_checks,
            current.checks.silenced_checks,
        ),
    ] {
        if was && !now {
            findings.push(finding(
                config_path,
                1,
                &format!("check-disabled:{name}"),
                format!("Guardrail check `{name}` was disabled in `{config_path}`"),
                format!(
                    "Re-enable `[checks] {name} = true` in `{config_path}`. Policy weakenings are evaluated against the base revision so they cannot hide findings."
                ),
                Severity::Error,
            ));
        }
    }

    let base_ignores: BTreeSet<String> = base.ignore.iter().map(|s| normalize_ignore(s)).collect();
    for entry in &current.ignore {
        let norm = normalize_ignore(entry);
        if !norm.is_empty() && !base_ignores.contains(&norm) {
            findings.push(finding(
                config_path,
                1,
                &format!("ignore-added:{norm}"),
                format!("New ignore `{entry}` added to `{config_path}` weakens scan coverage"),
                format!(
                    "Remove `ignore` entry `{entry}` from `{config_path}`, or land the ignore on the base branch after human review."
                ),
                Severity::Error,
            ));
        }
    }

    findings.extend(diff_policy_rules(
        config_path,
        &base.policy,
        &current.policy,
    ));
    findings.extend(diff_overrides(config_path, &base.policy, &current.policy));

    let base_baseline = base
        .policy
        .baseline_file
        .as_deref()
        .unwrap_or(".hawk-baseline.json");
    let current_baseline = current
        .policy
        .baseline_file
        .as_deref()
        .unwrap_or(".hawk-baseline.json");
    if normalize_ignore(base_baseline) != normalize_ignore(current_baseline) {
        findings.push(finding(
            config_path,
            1,
            "baseline-file-changed",
            format!(
                "`policy.baseline_file` changed from `{base_baseline}` to `{current_baseline}` in `{config_path}`"
            ),
            "Keep the baseline path stable, or review the new baseline file as a ratchet reset.".to_string(),
            Severity::Error,
        ));
    }

    let base_plugins: BTreeSet<&str> = base.plugins.iter().map(|p| p.name.as_str()).collect();
    let current_plugins: BTreeSet<&str> = current.plugins.iter().map(|p| p.name.as_str()).collect();
    for removed in base_plugins.difference(&current_plugins) {
        findings.push(finding(
            config_path,
            1,
            &format!("plugin-removed:{removed}"),
            format!("Plugin `{removed}` was removed from `{config_path}`"),
            format!("Restore the `[[plugins]]` entry for `{removed}` or review the removal as an intentional policy change."),
            Severity::Error,
        ));
    }

    findings
}

fn diff_policy_rules(
    config_path: &str,
    base: &PolicyConfig,
    current: &PolicyConfig,
) -> Vec<Finding> {
    let mut keys: BTreeSet<String> = base.rules.keys().cloned().collect();
    keys.extend(current.rules.keys().cloned());
    let mut findings = Vec::new();
    for key in keys {
        let before = lookup_level(&base.rules, &key);
        let after = lookup_level(&current.rules, &key);
        if rule_rank(after) < rule_rank(before) {
            findings.push(finding(
                config_path,
                1,
                &format!("policy-downgrade:{key}"),
                format!(
                    "Policy rule `{key}` downgraded from {} to {} in `{config_path}`",
                    level_name(before),
                    level_name(after)
                ),
                format!(
                    "Restore `[policy.rules] {key}` to `{}` or stricter. Working-tree policy cannot hide this finding.",
                    level_name(before)
                ),
                Severity::Error,
            ));
        }
    }
    findings
}

fn diff_overrides(config_path: &str, base: &PolicyConfig, current: &PolicyConfig) -> Vec<Finding> {
    let mut findings = Vec::new();
    for ov in &current.overrides {
        if !override_downgrades(ov) {
            continue;
        }
        match find_matching_override(base, ov) {
            None => findings.push(finding(
                config_path,
                1,
                "waiver-added",
                format!(
                    "New policy waiver for paths [{}] added in `{config_path}`",
                    ov.paths.join(", ")
                ),
                "Remove the new `[[policy.overrides]]` waiver, or land it on the base branch after human review with owner, reason, and expiry.".to_string(),
                Severity::Error,
            )),
            Some(prev) => {
                if override_expanded(prev, ov) {
                    findings.push(finding(
                        config_path,
                        1,
                        "waiver-expanded",
                        format!(
                            "Policy waiver for paths [{}] was expanded in `{config_path}`",
                            ov.paths.join(", ")
                        ),
                        "Revert the waiver expansion (paths, downgraded rules, or later/missing expiry).".to_string(),
                        Severity::Error,
                    ));
                }
            }
        }
    }
    findings
}

fn diff_baseline(
    git_root: &Path,
    _base_ref: &str,
    staged: bool,
    root: &Path,
    snapshot: &BaseSnapshot,
    changes: &[FileChange],
    findings: &[Finding],
) -> Vec<Finding> {
    let current_raw = read_current(root, git_root, staged, &snapshot.baseline_git_path);
    let Some(current_raw) = current_raw else {
        return Vec::new();
    };
    let Ok(current) = serde_json::from_str::<BaselineFile>(&current_raw) else {
        return vec![finding(
            &snapshot.baseline_git_path,
            1,
            "baseline-invalid",
            format!(
                "Baseline `{}` is not valid JSON after this change",
                snapshot.baseline_git_path
            ),
            "Restore a valid `.hawk-baseline.json` produced by `hawk baseline`.".to_string(),
            Severity::Error,
        )];
    };

    let base_set: HashSet<&BaselineEntry> = snapshot
        .baseline
        .as_ref()
        .map(|b| b.entries.iter().collect())
        .unwrap_or_default();
    let changed: HashSet<String> = changes.iter().map(|c| c.path.replace('\\', "/")).collect();
    let finding_keys: HashSet<BaselineEntry> =
        findings.iter().map(BaselineEntry::from_finding).collect();

    let mut out = Vec::new();
    for entry in &current.entries {
        if base_set.contains(entry) || entry.code == RULE_CODE {
            continue;
        }
        if finding_keys.contains(entry) && file_is_changed(&entry.file, &changed) {
            out.push(finding(
                &snapshot.baseline_git_path,
                1,
                "baseline-new-finding",
                format!(
                    "Baseline added {} finding in changed file `{}` — new violations cannot be ratcheted away in the same diff",
                    entry.code, entry.file
                ),
                "Remove the new baseline entry and fix the underlying finding. Run `hawk baseline` only on a clean tree of legacy debt.".to_string(),
                Severity::Error,
            ));
        }
    }

    out
}

fn diff_ignores_and_hooks(
    root: &Path,
    git_root: &Path,
    base_ref: &str,
    staged: bool,
    changes: &[FileChange],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for ch in changes {
        let git_path = ch.path.replace('\\', "/");
        let rel = git_path_to_root(root, git_root, &git_path);
        match &ch.status {
            FileStatus::Deleted => {
                if is_hook_or_workflow_path(&git_path)
                    && let Some(old) = git::file_at_ref(git_root, base_ref, &git_path)
                    && file_runs_hawk(&git_path, &old)
                {
                    findings.push(finding(
                        &rel,
                        1,
                        "hawk-runner-deleted",
                        format!("Hawk runner `{rel}` was deleted"),
                        format!("Restore `{rel}` so Hawk continues to run in hooks or CI."),
                        Severity::Error,
                    ));
                }
            }
            FileStatus::Added => {
                if let Some(new) = read_current(root, git_root, staged, &git_path) {
                    findings.extend(scan_new_suppressions(&rel, "", &new));
                    findings.extend(scan_added_runner(&rel, &new));
                }
            }
            FileStatus::Modified | FileStatus::Renamed { .. } => {
                let old_path = match &ch.status {
                    FileStatus::Renamed { old_path } => old_path.replace('\\', "/"),
                    _ => git_path.clone(),
                };
                let old = git::file_at_ref(git_root, base_ref, &old_path).unwrap_or_default();
                let new = read_current(root, git_root, staged, &git_path).unwrap_or_default();
                findings.extend(scan_new_suppressions(&rel, &old, &new));
                if matches!(ch.status, FileStatus::Renamed { .. })
                    && is_hook_or_workflow_path(&old_path)
                    && file_runs_hawk(&old_path, &old)
                    && !(is_hook_or_workflow_path(&git_path) && file_runs_hawk(&git_path, &new))
                {
                    findings.push(finding(
                        &rel,
                        1,
                        "hawk-runner-removed",
                        format!("Hawk runner `{old_path}` was renamed away from a watched hook/CI path"),
                        format!("Keep the Hawk runner at `{old_path}`, or restore an equivalent hook/CI invocation."),
                        Severity::Error,
                    ));
                } else {
                    findings.extend(scan_runner_weakening(&rel, &old, &new));
                }
            }
        }
    }
    findings
}

/// Strip newly added inline ignore markers that were not present on the same line at base so a
/// suppression cannot hide HAWK007/HAWK008 findings in the same diff.
pub fn reveal_new_suppressions(old: &str, new: &str) -> String {
    let old_lines: HashSet<&str> = old.lines().collect();
    new.lines()
        .map(|line| {
            if hawk_ignore_in_comment(line) && !old_lines.contains(line) {
                line.replace("hawk:ignore", "")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// True when a comment on this line is an inline Hawk suppression, not a mention of the marker.
fn hawk_ignore_in_comment(line: &str) -> bool {
    let bytes = line.as_bytes();
    // Track double-quoted strings only. Single quotes are lifetimes/chars in Rust and
    // would otherwise hide a trailing `// hawk:ignore` on lines such as `&'static str`.
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'"' => in_double = !in_double,
            b'/' if !in_double && i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                return comment_is_suppression(&line[i + 2..]);
            }
            b'/' if !in_double && i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                return comment_is_suppression(&line[i + 2..]);
            }
            b'#' if !in_double => return comment_is_suppression(&line[i + 1..]),
            b'-' if !in_double
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'-'
                && (i == 0 || bytes[i - 1].is_ascii_whitespace()) =>
            {
                return comment_is_suppression(&line[i + 2..]);
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn comment_is_suppression(comment: &str) -> bool {
    let body = comment
        .trim()
        .trim_end_matches("*/")
        .trim();
    body == "hawk:ignore" || body.starts_with("hawk:ignore ") || body.ends_with(" hawk:ignore")
}

fn scan_new_suppressions(rel_path: &str, old: &str, new: &str) -> Vec<Finding> {
    let old_ignores: HashSet<&str> = old
        .lines()
        .filter(|l| hawk_ignore_in_comment(l))
        .collect();
    let mut findings = Vec::new();
    let stripped: String = new
        .lines()
        .map(|l| l.replace("hawk:ignore", ""))
        .collect::<Vec<_>>()
        .join("\n");

    for (idx, line) in new.lines().enumerate() {
        if !hawk_ignore_in_comment(line) || old_ignores.contains(line) {
            continue;
        }
        let line_no = idx + 1;
        let secret_hits = secrets::scan_secrets(rel_path, &stripped, None);
        let ci_hits = ci_sec::scan_ci_and_containers(rel_path, &stripped);
        let exposure_hits = crate::exposure::scan_exposure(rel_path, &stripped, true);
        let hid_secret = secret_hits.iter().any(|f| f.line == Some(line_no));
        let hid_ci = ci_hits.iter().any(|f| f.line == Some(line_no));
        let hid_exposure = exposure_hits.iter().any(|f| f.line == Some(line_no));
        if hid_secret || hid_ci || hid_exposure {
            findings.push(finding(
                rel_path,
                line_no,
                "suppress-sensitive",
                format!(
                    "New `hawk:ignore` on {rel_path}:{line_no} suppresses a {} finding",
                    if hid_secret {
                        "HAWK007 secret"
                    } else if hid_ci {
                        "HAWK008 CI/container"
                    } else {
                        "HAWK011 backend-exposure"
                    }
                ),
                "Remove `hawk:ignore` and fix the secret, CI, or backend-exposure issue. Inline suppressions cannot hide HAWK007/HAWK008/HAWK011 in the same diff.".to_string(),
                Severity::Error,
            ));
        } else {
            findings.push(finding(
                rel_path,
                line_no,
                "suppress-added",
                format!("New `hawk:ignore` suppression added at {rel_path}:{line_no}"),
                "Confirm the suppression is a reviewed false-positive waiver (HAWK006 dynamic entrypoint). Do not use `hawk:ignore` to silence secrets or CI findings.".to_string(),
                Severity::Warning,
            ));
        }
    }
    findings
}

fn scan_added_runner(rel_path: &str, new: &str) -> Vec<Finding> {
    if !is_hook_or_workflow_path(rel_path) || !file_runs_hawk(rel_path, new) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for cmd in hawk_commands(new) {
        if command_is_weakened(&cmd) {
            findings.push(finding(
                rel_path,
                first_line_containing(new, &cmd).unwrap_or(1),
                "hawk-runner-weakened",
                format!("Hawk command weakened in `{rel_path}`: `{cmd}`"),
                "Restore a blocking `hawk check` invocation without `--skip`, `--only`, `|| true`, or `fail-on-error: false`.".to_string(),
                Severity::Error,
            ));
        }
    }
    findings
}

fn scan_runner_weakening(rel_path: &str, old: &str, new: &str) -> Vec<Finding> {
    if !is_hook_or_workflow_path(rel_path) || !file_runs_hawk(rel_path, old) {
        return Vec::new();
    }

    let mut findings = Vec::new();
    if file_runs_hawk(rel_path, old) && !file_runs_hawk(rel_path, new) {
        findings.push(finding(
            rel_path,
            1,
            "hawk-runner-removed",
            format!("Hawk invocation was removed from `{rel_path}`"),
            format!("Restore the Hawk hook or CI step in `{rel_path}`."),
            Severity::Error,
        ));
        return findings;
    }

    let old_cmds = hawk_commands(old);
    let new_cmds = hawk_commands(new);
    for cmd in &new_cmds {
        if command_is_weakened(cmd) && !old_cmds.iter().any(|o| o == cmd) {
            findings.push(finding(
                rel_path,
                first_line_containing(new, cmd).unwrap_or(1),
                "hawk-runner-weakened",
                format!("Hawk command weakened in `{rel_path}`: `{cmd}`"),
                "Restore a blocking `hawk check` invocation without `--skip`, `--only`, `|| true`, or `fail-on-error: false`.".to_string(),
                Severity::Error,
            ));
        }
    }

    if newly_added_false_guard(old, new) {
        findings.push(finding(
            rel_path,
            1,
            "hawk-runner-disabled",
            format!("Hawk runner `{rel_path}` gained a disable guard (`if: false` or equivalent)"),
            format!("Remove the disable guard so `{rel_path}` still runs Hawk on pull requests."),
            Severity::Error,
        ));
    }

    if old.contains("hawk hook-pretool") && !new.contains("hawk hook-pretool") {
        findings.push(finding(
            rel_path,
            first_line_containing(old, "hawk hook-pretool").unwrap_or(1),
            "hawk-pretool-removed",
            format!("Destructive-command / pre-tool Hawk hook was removed from `{rel_path}`"),
            format!(
                "Restore `hawk hook-pretool` in `{rel_path}` so dangerous shell commands still ask for human approval."
            ),
            Severity::Error,
        ));
    }

    findings
}

fn file_runs_hawk(path: &str, content: &str) -> bool {
    if is_hook_path(path) && content.contains("hawk") {
        return true;
    }
    HAWK_WORKFLOW_MARKERS
        .iter()
        .any(|m| content.to_ascii_lowercase().contains(m))
}

fn is_hook_or_workflow_path(path: &str) -> bool {
    is_hook_path(path) || is_workflow_path(path)
}

fn is_hook_path(path: &str) -> bool {
    let p = path.replace('\\', "/");
    matches!(
        p.as_str(),
        ".agents/hooks.json"
            | ".claude/settings.json"
            | ".cursor/hooks.json"
            | ".grok/hooks/hawk.json"
            | ".codex/hooks.json"
            | ".gemini/settings.json"
            | ".github/hooks/hawk.json"
    ) || p.ends_with("/.agents/hooks.json")
        || p.ends_with("/.claude/settings.json")
        || p.ends_with("/.cursor/hooks.json")
        || p.ends_with("/.grok/hooks/hawk.json")
        || p.ends_with("/.codex/hooks.json")
        || p.ends_with("/.gemini/settings.json")
        || p.ends_with("/.github/hooks/hawk.json")
}

fn is_workflow_path(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    p.starts_with(".github/workflows/")
        || p.contains("/.github/workflows/")
        || p.ends_with(".gitlab-ci.yml")
        || p.contains("/.gitlab/ci/")
        || p.ends_with(".circleci/config.yml")
        || p.ends_with("azure-pipelines.yml")
        || p.ends_with("azure-pipelines.yaml")
        || p == "action.yml"
        || p.ends_with("/action.yml")
        || p == "templates/hawk.yml"
        || p == "templates/hawk.gitlab-ci.yml"
        || p.ends_with("/templates/hawk.yml")
        || p.ends_with("/templates/hawk.gitlab-ci.yml")
        || p.ends_with("copilot-setup-steps.yml")
}

fn hawk_commands(content: &str) -> Vec<String> {
    let mut cmds = Vec::new();
    if let Ok(json) = serde_json::from_str::<Value>(content) {
        collect_json_strings(&json, &mut cmds);
        cmds.retain(|s| s.contains("hawk"));
        if !cmds.is_empty() {
            return cmds;
        }
    }
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.contains("hawk check")
            || trimmed.contains("hawk hook-")
            || trimmed.contains("michaelbrewer/hawk")
            || trimmed.contains("fail-on-error")
            || trimmed.contains("fail_on_error")
        {
            cmds.push(trimmed.to_string());
        }
    }
    cmds
}

fn collect_json_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_json_strings(v, out);
            }
        }
        _ => {}
    }
}

fn command_is_weakened(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    lower.contains("--skip")
        || lower.contains("--only")
        || lower.contains("|| true")
        || lower.contains("|| :")
        || lower.contains("|| exit 0")
        || lower.contains("fail-on-error: false")
        || lower.contains("fail-on-error:false")
        || (lower.contains("fail_on_error") && lower.contains("false"))
}

fn newly_added_false_guard(old: &str, new: &str) -> bool {
    let is_guard = |line: &str| {
        let t = line.trim().to_ascii_lowercase();
        t == "if: false"
            || t == "if:false"
            || t.contains("if: ${{ false }}")
            || t.contains("if: ${{false}}")
            || t == "when: never"
    };
    let old_count = old.lines().filter(|l| is_guard(l)).count();
    let new_count = new.lines().filter(|l| is_guard(l)).count();
    new_count > old_count && file_runs_hawk("", new)
}

fn lookup_level(rules: &BTreeMap<String, RuleLevel>, key: &str) -> RuleLevel {
    rules.get(key).copied().unwrap_or(RuleLevel::Error)
}

fn stricter(a: RuleLevel, b: RuleLevel) -> RuleLevel {
    if rule_rank(a) >= rule_rank(b) { a } else { b }
}

fn rule_rank(level: RuleLevel) -> u8 {
    match level {
        RuleLevel::Off => 0,
        RuleLevel::Warn => 1,
        RuleLevel::Error => 2,
    }
}

fn level_name(level: RuleLevel) -> &'static str {
    match level {
        RuleLevel::Off => "off",
        RuleLevel::Warn => "warn",
        RuleLevel::Error => "error",
    }
}

fn override_downgrades(ov: &PolicyOverride) -> bool {
    ov.rules.values().any(|lvl| *lvl != RuleLevel::Error)
}

fn find_matching_override<'a>(
    base: &'a PolicyConfig,
    current: &PolicyOverride,
) -> Option<&'a PolicyOverride> {
    base.overrides
        .iter()
        .find(|prev| prev.paths == current.paths)
}

fn override_is_tightening_or_equal(base: &PolicyConfig, current: &PolicyOverride) -> bool {
    match find_matching_override(base, current) {
        Some(prev) => !override_expanded(prev, current),
        None => !override_downgrades(current),
    }
}

fn override_expanded(prev: &PolicyOverride, current: &PolicyOverride) -> bool {
    for (rule, level) in &current.rules {
        let before = prev.rules.get(rule).copied().unwrap_or(RuleLevel::Error);
        if rule_rank(*level) < rule_rank(before) {
            return true;
        }
    }
    expiry_weakened(prev.expires.as_deref(), current.expires.as_deref())
}

fn expiry_weakened(before: Option<&str>, after: Option<&str>) -> bool {
    match (
        before.map(str::trim).filter(|s| !s.is_empty()),
        after.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(_), None) => true,
        (Some(b), Some(a)) => a > b,
        (None, None) | (None, Some(_)) => false,
    }
}

fn resolve_config_git_path(root: &Path, git_root: &Path) -> String {
    let local = root.join(".hawk.toml");
    if local.exists() {
        to_git_path(root, git_root, ".hawk.toml")
    } else {
        ".hawk.toml".to_string()
    }
}

fn to_git_path(root: &Path, git_root: &Path, rel: &str) -> String {
    let rel = rel.trim_start_matches("./").replace('\\', "/");
    if root == git_root {
        return rel;
    }
    let prefix = root
        .canonicalize()
        .ok()
        .zip(git_root.canonicalize().ok())
        .and_then(|(r, g)| {
            r.strip_prefix(&g)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
        })
        .unwrap_or_default();
    if prefix.is_empty() {
        rel
    } else {
        format!("{prefix}/{rel}")
    }
}

fn git_path_to_root(root: &Path, git_root: &Path, git_path: &str) -> String {
    if root == git_root {
        return git_path.to_string();
    }
    let prefix = root
        .canonicalize()
        .ok()
        .zip(git_root.canonicalize().ok())
        .and_then(|(r, g)| {
            r.strip_prefix(&g)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
        })
        .unwrap_or_default();
    git_path
        .strip_prefix(&format!("{prefix}/"))
        .unwrap_or(git_path)
        .to_string()
}

fn read_current(root: &Path, git_root: &Path, staged: bool, git_path: &str) -> Option<String> {
    if staged && let Some(s) = git::file_at_ref(git_root, "", git_path) {
        return Some(s);
    }
    let rel = git_path_to_root(root, git_root, git_path);
    fs::read_to_string(root.join(&rel))
        .or_else(|_| fs::read_to_string(git_root.join(git_path)))
        .ok()
}

fn file_is_changed(file: &str, changed: &HashSet<String>) -> bool {
    let file = file.replace('\\', "/");
    changed.contains(&file)
        || changed
            .iter()
            .any(|c| c.ends_with(&format!("/{file}")) || file.ends_with(c))
}

fn normalize_ignore(raw: &str) -> String {
    raw.trim().trim_start_matches("./").replace('\\', "/")
}

fn first_line_containing(content: &str, needle: &str) -> Option<usize> {
    content
        .lines()
        .position(|l| l.contains(needle) || l.trim() == needle)
        .map(|i| i + 1)
}

fn finding(
    file: &str,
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
        file: file.to_string(),
        line: Some(line),
        symbol: Some(symbol.to_string()),
        message,
        fix,
    }
}

/// Load the working-tree (or staged) config from the same path Hawk normally uses.
pub fn load_current_config(
    root: &Path,
    config_opt: Option<&Path>,
    staged: bool,
) -> Result<Config, String> {
    if let Some(path) = config_opt {
        return Config::load(path);
    }
    let git_root = git::repo_root(root);
    if staged && let Some(ref gr) = git_root {
        let git_path = resolve_config_git_path(root, gr);
        if let Some(raw) = git::file_at_ref(gr, "", &git_path) {
            return Config::parse(&raw, &git_path);
        }
        return Ok(Config::default());
    }
    let cfg_path = {
        let local = root.join(".hawk.toml");
        if local.exists() {
            local
        } else if let Some(gr) = git_root {
            gr.join(".hawk.toml")
        } else {
            local
        }
    };
    Config::load(&cfg_path)
}

pub fn load_current_baseline(
    root: &Path,
    cfg: &Config,
    baseline_opt: Option<&Path>,
    staged: bool,
) -> Result<Option<BaselineFile>, String> {
    if let Some(path) = baseline_opt {
        return crate::policy::load_baseline(path);
    }
    let path = cfg
        .policy
        .baseline_file
        .as_ref()
        .map(|s| root.join(s))
        .unwrap_or_else(|| root.join(".hawk-baseline.json"));
    if staged && let Some(gr) = git::repo_root(root) {
        let git_path = to_git_path(
            root,
            &gr,
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(".hawk-baseline.json"),
        );
        if let Some(raw) = git::file_at_ref(&gr, "", &git_path) {
            let baseline: BaselineFile = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid baseline JSON in {git_path}: {e}"))?;
            return Ok(Some(baseline));
        }
    }
    crate::policy::load_baseline(&path)
}

pub fn changed_file_set(changes: &[FileChange]) -> HashSet<String> {
    changes.iter().map(|c| c.path.replace('\\', "/")).collect()
}

pub fn list_changes(root: &Path, base_ref: &str, staged: bool) -> Result<Vec<FileChange>, String> {
    let Some(git_root) = git::repo_root(root) else {
        return Ok(Vec::new());
    };
    git::changed_files(&git_root, base_ref, staged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PolicyOverride;

    fn cfg_from(toml: &str) -> Config {
        Config::parse(toml, "test").unwrap()
    }

    #[test]
    fn disabling_checks_and_adding_ignores_are_weakenings() {
        let base = cfg_from("[checks]\nno_secrets = true\n");
        let current = cfg_from("ignore = [\"src/\"]\n[checks]\nno_secrets = false\n");
        let findings = diff_config(&base, &current, ".hawk.toml");
        let symbols: Vec<_> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert!(
            symbols
                .iter()
                .any(|s| s.starts_with("check-disabled:no_secrets"))
        );
        assert!(symbols.iter().any(|s| s.starts_with("ignore-added:")));
    }

    #[test]
    fn formatting_only_config_is_not_a_weakening() {
        let base = cfg_from("ignore = [\"examples/\"]\n[checks]\ndead_code = true\n");
        let current =
            cfg_from("# comment\nignore = [\"examples/\"]\n\n[checks]\ndead_code = true\n");
        assert!(diff_config(&base, &current, ".hawk.toml").is_empty());
    }

    #[test]
    fn tightening_policy_is_not_flagged() {
        let base = cfg_from("[policy.rules]\ndead-code = \"warn\"\n");
        let current =
            cfg_from("[policy.rules]\ndead-code = \"error\"\n[checks]\nno_secrets = true\n");
        assert!(diff_config(&base, &current, ".hawk.toml").is_empty());
    }

    #[test]
    fn policy_downgrade_and_new_waiver_are_flagged() {
        let base = Config::default();
        let current = cfg_from(
            "[policy.rules]\nHAWK007 = \"off\"\n\n[[policy.overrides]]\npaths = [\"legacy/**\"]\nexpires = \"2027-01-01\"\n[policy.overrides.rules]\ndead-code = \"off\"\n",
        );
        let findings = diff_config(&base, &current, ".hawk.toml");
        let symbols: Vec<_> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert!(symbols.contains(&"policy-downgrade:HAWK007"));
        assert!(symbols.contains(&"waiver-added"));
    }

    #[test]
    fn enforcement_config_keeps_base_checks_and_ignores() {
        let base = cfg_from("ignore = [\"examples/\"]\n[checks]\nno_secrets = true\n");
        let current =
            cfg_from("ignore = [\"examples/\", \"src/\"]\n[checks]\nno_secrets = false\n");
        let merged = enforcement_config(&base, &current);
        assert!(merged.checks.no_secrets);
        assert_eq!(merged.ignore, vec!["examples/".to_string()]);
    }

    #[test]
    fn hawk_ignore_on_secret_is_error_dead_code_is_warning() {
        let key = format!("{}9999888877776666", "AKIA");
        let new = format!("const KEY = \"{key}\"; // hawk:ignore\n");
        let findings = scan_new_suppressions("src/secret.rs", "", &new);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].symbol.as_deref(), Some("suppress-sensitive"));
        assert_eq!(findings[0].severity, Severity::Error);

        let dead = "fn unused() {} // hawk:ignore\n";
        let findings = scan_new_suppressions("src/lib.rs", "", dead);
        assert_eq!(findings[0].symbol.as_deref(), Some("suppress-added"));
        assert_eq!(findings[0].severity, Severity::Warning);
    }

    #[test]
    fn deleted_or_weakened_hawk_runner_is_flagged() {
        let old = "jobs:\n  hawk:\n    steps:\n      - run: hawk check --base origin/main\n";
        let new = "jobs:\n  hawk:\n    steps:\n      - run: hawk check --skip no-secrets || true\n";
        let findings = scan_runner_weakening(".github/workflows/ci.yml", old, new);
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("hawk-runner-weakened"))
        );

        let removed = scan_runner_weakening(
            ".github/workflows/ci.yml",
            old,
            "jobs:\n  hawk:\n    steps:\n      - run: echo skip\n",
        );
        assert!(
            removed
                .iter()
                .any(|f| f.symbol.as_deref() == Some("hawk-runner-removed"))
        );

        let added = scan_added_runner(
            ".github/workflows/hawk.yml",
            "jobs:\n  hawk:\n    steps:\n      - run: hawk check --skip no-secrets || true\n",
        );
        assert!(
            added
                .iter()
                .any(|f| f.symbol.as_deref() == Some("hawk-runner-weakened"))
        );
        assert!(is_hook_path(".codex/hooks.json"));
        assert!(is_hook_path(".gemini/settings.json"));
        assert!(is_hook_path(".github/hooks/hawk.json"));
        assert!(is_workflow_path("templates/hawk.yml"));
        assert!(is_workflow_path("templates/hawk.gitlab-ci.yml"));
    }

    #[test]
    fn baseline_cannot_absorb_findings_from_changed_files() {
        let current = BaselineFile {
            schema_version: "1.0".into(),
            entries: vec![BaselineEntry {
                code: "HAWK007".into(),
                file: "src/secret.rs".into(),
                symbol: Some("aws-access-key".into()),
                line: Some(1),
            }],
        };
        let finding = Finding {
            code: "HAWK007".into(),
            check: "no-secrets".into(),
            severity: Severity::Error,
            language: None,
            file: "src/secret.rs".into(),
            line: Some(1),
            symbol: Some("aws-access-key".into()),
            message: "secret".into(),
            fix: "fix".into(),
        };
        let changed = HashSet::from(["src/secret.rs".to_string()]);
        let enforced = enforcement_baseline(None, Some(&current), &changed, &[finding]).unwrap();
        assert!(enforced.entries.is_empty());
    }

    #[test]
    fn existing_waiver_expiry_extension_is_expansion() {
        let prev = PolicyOverride {
            paths: vec!["legacy/**".into()],
            rules: BTreeMap::from([("dead-code".into(), RuleLevel::Off)]),
            expires: Some("2026-06-01".into()),
            ..Default::default()
        };
        let next = PolicyOverride {
            expires: Some("2027-06-01".into()),
            ..prev.clone()
        };
        assert!(override_expanded(&prev, &next));
    }
}
